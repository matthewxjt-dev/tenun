#!/usr/bin/env python3
"""Many agents landing work in one repository at once: plain Git vs Tenun.

Every agent edits only its own folder, so nothing conflicts. All agents start
together. Git agents push to one branch and, when refused, `pull --rebase` and
try again at once (the worst case: no waiting between tries). Tenun agents push
to a local tenun-hub, and one export at the end writes a normal Git commit.

    cargo build --release -p tenun-cli -p tenun-hub
    python3 scripts/bench-agents.py --bin target/release --agents 1,5,10,20

Prints one JSON line per run. It checks that every edit landed.
"""
import argparse, json, os, shutil, socket, subprocess as sp, tempfile, threading, time, urllib.request

p = argparse.ArgumentParser()
p.add_argument("--bin", default="target/release")
p.add_argument("--agents", default="1,5,10,20")
p.add_argument("--commits", type=int, default=5)
p.add_argument("--only", choices=["git", "tenun"])
a = p.parse_args()
BIN = os.path.abspath(a.bin)
BASE = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_AUTHOR_NAME="bench", GIT_AUTHOR_EMAIL="bench@example.com",
            GIT_COMMITTER_NAME="bench", GIT_COMMITTER_EMAIL="bench@example.com")


def run(cmd, cwd, env, check=True):
    r = sp.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{cmd} failed: {r.stdout}{r.stderr}")
    return r


def body(i, k):
    return f"def agent{i}():\n    return {k}\n"


def seed(repo, n):
    run(["git", "init", "-q", "-b", "main", repo], None, BASE)
    for i in range(n):
        os.makedirs(f"{repo}/a{i}")
        open(f"{repo}/a{i}/work.py", "w").write(body(i, 0))
    run(["git", "add", "-A"], repo, BASE)
    run(["git", "commit", "-qm", "seed"], repo, BASE)


def race(n, one):
    """Start n agents together; return seconds, pushes and refused pushes."""
    gate, stats, errs = threading.Barrier(n + 1), [[0, 0] for _ in range(n)], []

    def agent(i):
        gate.wait()
        try:
            for k in range(1, a.commits + 1):
                one(i, k, stats[i])
        except BaseException as e:  # noqa: BLE001
            errs.append(str(e))
    ts = [threading.Thread(target=agent, args=(i,)) for i in range(n)]
    [t.start() for t in ts]
    gate.wait()
    t0 = time.monotonic()
    [t.join() for t in ts]
    if errs:
        raise SystemExit(errs[0])
    return time.monotonic() - t0, sum(s[0] for s in stats), sum(s[1] for s in stats)


def landed(repo, n):
    out = [run(["git", "show", f"main:a{i}/work.py"], repo, BASE).stdout for i in range(n)]
    assert out == [body(i, a.commits) for i in range(n)], "an edit is missing"


def git(n, t):
    seed(f"{t}/seed", n)
    run(["git", "clone", "-q", "--bare", f"{t}/seed", f"{t}/hub.git"], None, BASE)
    for i in range(n):
        run(["git", "clone", "-q", f"{t}/hub.git", f"{t}/c{i}"], None, BASE)

    def one(i, k, s):
        d = f"{t}/c{i}"
        open(f"{d}/a{i}/work.py", "w").write(body(i, k))
        run(["git", "commit", "-qam", f"{i}.{k}"], d, BASE)
        while True:
            s[0] += 1
            if run(["git", "push", "-q", "origin", "main"], d, BASE, False).returncode == 0:
                return
            s[1] += 1
            if run(["git", "pull", "-q", "--rebase", "origin", "main"], d, BASE, False).returncode:
                run(["git", "rebase", "--abort"], d, BASE, False)
    secs, pushes, refused = race(n, one)
    landed(f"{t}/hub.git", n)
    return dict(seconds=round(secs, 1), pushes=pushes, refused=refused)


def tenun(n, t):
    T, H = f"{BIN}/tenun", f"{BIN}/tenun-hub"
    reasons = set()
    env = dict(BASE, HOME=t, TENUN_HOME=f"{t}/home")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    admin = run([H, "token", "create", "--data", f"{t}/data", "--label", "admin", "--admin", "--all"], t, env).stdout.split()[-1]
    hub = sp.Popen([H, "--data", f"{t}/data", "--auth", "--listen", f"127.0.0.1:{port}"], env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{url}/api/health", timeout=1).read()
                break
            except OSError:
                time.sleep(0.1)
        urllib.request.urlopen(urllib.request.Request(f"{url}/api/repos", json.dumps({"name": "bench/repo"}).encode(),
                               {"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})).read()
        seed(f"{t}/mirror", n)

        def replica(d, label):
            # One token per agent, as in real use: the hub's write limit is per token.
            os.makedirs(d)
            run([T, "init"], d, env)
            tok = run([H, "token", "create", "--data", f"{t}/data", "--label", label, "--repo", "bench/repo", "--write"], t, env).stdout.split()[-1]
            run([T, "remote", "add", "origin", url, "bench/repo", "--token", tok], d, env)
        replica(f"{t}/main", "main")
        time.sleep(1)  # a running hub picks up new tokens within a second
        run([T, "git", "import", f"{t}/mirror", "--branch", "main"], f"{t}/main", env)
        run([T, "push"], f"{t}/main", env)
        for i in range(n):
            replica(f"{t}/c{i}", f"agent-{i}")
        time.sleep(1)
        for i in range(n):
            run([T, "pull"], f"{t}/c{i}", env)

        def one(i, k, s):
            d = f"{t}/c{i}"
            open(f"{d}/a{i}/work.py", "w").write(body(i, k))
            run([T, "commit", "-m", f"{i}.{k}"], d, env)
            while True:
                s[0] += 1
                r = run([T, "push"], d, env, False)
                if r.returncode == 0:
                    return
                s[1] += 1
                reasons.add((r.stderr or r.stdout).strip()[-200:])
                if s[1] > 1000:
                    raise SystemExit("tenun push keeps failing")
        secs, pushes, refused = race(n, one)
        t0 = time.monotonic()
        run([T, "pull"], f"{t}/main", env)
        run(["git", "checkout", "-q", "--detach"], f"{t}/mirror", BASE)
        run([T, "git", "export", f"{t}/mirror", "--branch", "main"], f"{t}/main", env)
        export = time.monotonic() - t0
        landed(f"{t}/mirror", n)
        out = dict(seconds=round(secs, 1), pushes=pushes, refused=refused, export_seconds=round(export, 1))
        if reasons:
            out["reasons"] = sorted(reasons)[:3]
        return out
    finally:
        hub.terminate()
        hub.wait()


for n in map(int, a.agents.split(",")):
    for name, f in (("git", git), ("tenun", tenun)):
        if a.only in (None, name):
            t = tempfile.mkdtemp(prefix="agents-")
            try:
                r = f(n, t)
                print(json.dumps(dict(tool=name, agents=n, commits=n * a.commits, **r)), flush=True)
            finally:
                shutil.rmtree(t, ignore_errors=True)
