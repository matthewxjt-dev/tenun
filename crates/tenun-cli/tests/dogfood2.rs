//! Findings of the Engine dogfood (Oct 31 2026, second pass): each test drives
//! the real `tenun` binary against an in-process hub and real Git repositories.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value as J};

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tmp() -> tempfile::TempDir {
    match std::env::var_os("TENUN_QA_TMP") {
        Some(d) => {
            std::fs::create_dir_all(&d).unwrap();
            tempfile::tempdir_in(d).unwrap()
        }
        None => tempfile::tempdir().unwrap(),
    }
}

fn run(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(TENUN)
        .args(args)
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("TENUN_TOKEN")
        .env_remove("WEFT_TOKEN")
        .env("USER", "tester")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn tenun(dir: &Path, args: &[&str]) -> String {
    let (ok, o, e) = run(dir, args);
    assert!(ok, "tenun {args:?} failed:\n{o}{e}");
    o
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

fn start_hub() -> String {
    let hub = tenun_hub::Hub::open(None).unwrap();
    hub.create_repo("acme/web", "dogfood").unwrap();
    let app = tenun_hub::router(hub, None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        rt.block_on(async move { axum::serve(listener, app).await.unwrap() })
    });
    format!("http://{addr}")
}

fn agent(root: &Path, name: &str, hub: &str) -> PathBuf {
    let d = root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    tenun(&d, &["key", "new", "--label", name]);
    tenun(&d, &["remote", "add", "hub", hub, "acme/web"]);
    d
}

/// Run MCP tool calls in one session; (text, isError) per call.
fn mcp(dir: &Path, calls: &[(&str, J)]) -> Vec<(String, bool)> {
    let mut child = Command::new(TENUN)
        .arg("mcp")
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("TENUN_TOKEN")
        .env_remove("WEFT_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut send = |v: J| {
        stdin.write_all(format!("{v}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
    };
    let mut recv = || {
        let mut l = String::new();
        out.read_line(&mut l).unwrap();
        serde_json::from_str::<J>(&l).unwrap()
    };
    send(
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
    );
    recv();
    let mut res = Vec::new();
    for (i, (name, args)) in calls.iter().enumerate() {
        send(
            json!({"jsonrpc":"2.0","id":i + 1,"method":"tools/call","params":{"name":name,"arguments":args}}),
        );
        let r = recv();
        let text = r["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        res.push((text, r["result"]["isError"].as_bool().unwrap_or(false)));
    }
    drop(stdin);
    child.wait().unwrap();
    res
}

/// A CLI command named in an MCP result that an MCP tool could have run instead.
fn cli_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("`tenun ") {
        let after = &rest[i + 1..];
        let j = after.find('`').unwrap_or(after.len());
        let tail = &after[j..];
        if !tail.starts_with("` (a CLI command a person runs")
            && !text.contains("(a CLI command a person runs")
        {
            out.push(after[..j].to_string());
        }
        rest = &after[j.min(after.len())..];
    }
    out
}

const PY: &str = "def price(x):\n    return x * 2\n\n\ndef tax(x):\n    return x * 0.1\n";

/// Finding 6: MCP results name MCP tools (tenun_sync, tenun_resolve...), not
/// CLI commands; the CLI's own messages name only CLI commands.
#[test]
fn mcp_results_name_mcp_tools() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    write(&a.join("app/core.py"), PY);
    tenun(&a, &["commit", "-m", "base"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    write(&a.join("app/core.py"), &PY.replace("x * 2", "x * 3"));
    write(&b.join("app/core.py"), &PY.replace("x * 2", "x * 4"));
    tenun(&a, &["commit", "-m", "a"]);
    tenun(&b, &["commit", "-m", "b"]);
    tenun(&a, &["push"]);
    tenun(&b, &["sync"]);
    // A local commit not pushed yet, an edit, and a conflict to look at.
    write(&b.join("app/other.py"), "def other():\n    return 1\n");
    let res = mcp(
        &b,
        &[
            ("tenun_status", json!({})),
            ("tenun_checkout", json!({})),
            (
                "tenun_resolve",
                json!({"name": "nope", "pick_change": "abcdef"}),
            ),
            (
                "tenun_resolve",
                json!({"name": "price", "text": "def price(x):\n    return x * 5\n"}),
            ),
            ("tenun_commit", json!({"message": "tax"})),
            ("tenun_log", json!({"limit": 3})),
            ("tenun_conflicts", json!({})),
            ("tenun_sync", json!({})),
            ("tenun_whoami", json!({})),
        ],
    );
    for (text, _) in &res {
        assert!(
            cli_names(text).is_empty(),
            "CLI command in an MCP result: {:?}\n{text}",
            cli_names(text)
        );
    }
    assert!(res[0].0.contains("tenun_resolve"), "{}", res[0].0);
    assert!(
        res[1].1 && res[1].0.contains("tenun_commit"),
        "{}",
        res[1].0
    );
    assert!(
        res[2].1 && res[2].0.contains("see tenun_conflicts"),
        "{}",
        res[2].0
    );
    // The CLI says the same things in CLI terms, never with MCP tool names.
    let (_, o, e) = run(&b, &["resolve", "nope", "--pick", "abcdef"]);
    assert!(
        e.contains("(see `tenun conflicts`)") && !e.contains("tenun_"),
        "{o}{e}"
    );
}

/// Finding 4: every key has a label in status, conflicts, log and Git
/// exports; the owner's key gets one at `tenun init`.
#[test]
fn keys_are_labelled_everywhere() {
    let t = tmp();
    let hub = start_hub();
    let o = t.path().join("owner");
    std::fs::create_dir_all(&o).unwrap();
    tenun(
        &o,
        &["init", "--label", "matthew (owner)", "--kind", "human"],
    );
    tenun(&o, &["remote", "add", "hub", &hub, "acme/web"]);
    let ok = tenun(&o, &["whoami"]).trim().to_string();
    let a = agent(t.path(), "hq", &hub);
    // Without --label, init labels the key with $USER.
    let d = t.path().join("plain");
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    assert!(read(&d.join(".tenun/config")).contains("\"label\": \"tester\""));

    write(&o.join("app/core.py"), PY);
    tenun(&o, &["commit", "-m", "base"]);
    tenun(&o, &["register"]);
    tenun(&o, &["push"]);
    tenun(&a, &["register"]);
    tenun(&a, &["pull"]);
    write(&o.join("app/core.py"), &PY.replace("x * 2", "x * 3"));
    write(&a.join("app/core.py"), &PY.replace("x * 2", "x * 4"));
    tenun(&o, &["commit", "-m", "owner edit"]);
    tenun(&a, &["commit", "-m", "hq edit"]);
    tenun(&o, &["push"]);
    tenun(&a, &["sync"]);
    // The agent's replica names the owner by the label the hub knows.
    let c = tenun(&a, &["conflicts"]);
    assert!(
        c.contains(&format!("by matthew (owner) (key {})", &ok[..8])) && c.contains("by hq (key "),
        "{c}"
    );
    let st = tenun(&a, &["status"]);
    assert!(
        st.contains("by matthew (owner)") && st.contains("by hq"),
        "{st}"
    );
    let log = tenun(&a, &["log"]);
    assert!(
        log.contains("matthew (owner) (key ") && !log.contains("  key "),
        "{log}"
    );
    // The owner's Git export names its own key by its label.
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("x.txt"), "x\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "x"]);
    tenun(&o, &["pull"]);
    tenun(
        &o,
        &[
            "git",
            "export",
            g.to_str().unwrap(),
            "--branch",
            "tenun/main",
        ],
    );
    let msg = git(&g, &["log", "-1", "--format=%B", "tenun/main"]);
    assert!(
        msg.contains("- matthew (owner) (") && msg.contains("- hq ("),
        "{msg}"
    );
    assert!(!msg.contains("- key "), "{msg}");
}

/// Finding 2: a JSON conflict leaves a valid file in every tree (each keeps
/// its own version), is recorded in .tenun/conflicts.json and in status (CLI
/// and MCP), and `tenun conflicts` shows a compact diff, not both files.
#[test]
fn json_conflicts_keep_every_tree_valid() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "collectors", &hub);
    let b = agent(t.path(), "hq", &hub);
    let keys: String = (0..40).map(|i| format!("  \"key{i}\": {i},\n")).collect();
    let base = format!("{{\n{keys}  \"awsBudgetUsd\": 100\n}}\n");
    write(&a.join("config/portfolio.json"), &base);
    tenun(&a, &["commit", "-m", "base"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    let va = base.replace("\"awsBudgetUsd\": 100", "\"awsBudgetUsd\": 120");
    let vb = base.replace("\"awsBudgetUsd\": 100", "\"awsBudgetUsd\": 150");
    write(&a.join("config/portfolio.json"), &va);
    write(&b.join("config/portfolio.json"), &vb);
    tenun(&a, &["commit", "-m", "120"]);
    tenun(&b, &["commit", "-m", "150"]);
    tenun(&a, &["push"]);
    let out = tenun(&b, &["sync"]);
    assert!(out.contains("keep one version"), "{out}");
    tenun(&a, &["sync"]);
    for (d, want) in [(&a, &va), (&b, &vb)] {
        let got = read(&d.join("config/portfolio.json"));
        assert_eq!(&got, want, "each tree keeps its own version");
        serde_json::from_str::<J>(&got).expect("valid JSON in the tree");
        let rec: J = serde_json::from_str(&read(&d.join(".tenun/conflicts.json"))).unwrap();
        assert_eq!(rec[0]["path"], "config/portfolio.json");
        assert_eq!(rec[0]["candidates"].as_array().unwrap().len(), 2);
        let st = tenun(d, &["status"]);
        assert!(
            st.contains("conflicts: 1")
                && st.contains("the working tree keeps")
                && st.contains("working tree: clean"),
            "{st}"
        );
        assert!(tenun(d, &["commit", "-m", "noop"]).contains("nothing to commit"));
    }
    let m = mcp(
        &a,
        &[("tenun_status", json!({})), ("tenun_conflicts", json!({}))],
    );
    assert!(
        m[0].0
            .contains("the working tree keeps collectors's version"),
        "{}",
        m[0].0
    );
    // `conflicts`: a compact diff per version, not the 40-key file twice.
    let c = tenun(&a, &["conflicts"]);
    assert!(
        c.contains("@@")
            && c.contains("-  \"awsBudgetUsd\": 100")
            && c.contains("+  \"awsBudgetUsd\": 150"),
        "{c}"
    );
    assert!(c.matches("\"key5\"").count() == 0, "{c}");
    assert!(c.contains("[in your working tree]"), "{c}");
    assert!(m[1].0.contains("@@"), "{}", m[1].0);
    // Writing the merged file and committing resolves it everywhere.
    let merged = base.replace("\"awsBudgetUsd\": 100", "\"awsBudgetUsd\": 135");
    write(&b.join("config/portfolio.json"), &merged);
    tenun(&b, &["commit", "-m", "resolve: 135"]);
    tenun(&b, &["sync"]);
    tenun(&a, &["sync"]);
    assert_eq!(read(&a.join("config/portfolio.json")), merged);
    assert!(tenun(&a, &["status"]).contains("conflicts: none"));
    assert!(!a.join(".tenun/conflicts.json").exists());
}

/// Finding 5: a second `git import` of history already imported into the
/// same hub is refused (at import when the hub or the replica knows it, at
/// push otherwise); the replica that imported it keeps importing new commits.
#[test]
fn second_import_of_the_same_history_is_refused() {
    let t = tmp();
    let hub = start_hub();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("app/a.py"), "def a():\n    return 1\n");
    write(&g.join("README.md"), "# App\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "one"]);
    write(&g.join("app/b.py"), "def b():\n    return 2\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "two"]);
    let gs = g.to_str().unwrap();
    let seed = t.path().join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    tenun(&seed, &["init", "--label", "bridge"]);
    tenun(&seed, &["git", "import", gs]);
    tenun(&seed, &["remote", "add", "hub", &hub, "acme/web"]);
    tenun(&seed, &["push"]);
    // A replica with the hub as remote: refused at import.
    let b = agent(t.path(), "b", &hub);
    let (ok, o, e) = run(&b, &["git", "import", gs]);
    assert!(!ok && e.contains("is already in this repository"), "{o}{e}");
    assert!(tenun(&b, &["status"]).contains("changes: 0"));
    // A replica that pulled first: refused from its own changes.
    let d = agent(t.path(), "d", &hub);
    tenun(&d, &["pull"]);
    let (ok, _, e) = run(&d, &["git", "import", gs]);
    assert!(!ok && e.contains("is already in this repository"), "{e}");
    // A replica that imported before it had a remote: refused at push.
    let c = t.path().join("c");
    std::fs::create_dir_all(&c).unwrap();
    tenun(&c, &["init"]);
    tenun(&c, &["git", "import", gs]);
    tenun(&c, &["remote", "add", "hub", &hub, "acme/web"]);
    for cmd in ["push", "sync"] {
        let (ok, o, e) = run(&c, &[cmd]);
        assert!(
            !ok && e.contains("the hub already holds an import of Git commit"),
            "{cmd}: {o}{e}"
        );
    }
    // Nothing duplicated reached the hub.
    let before = tenun(&d, &["status"]);
    tenun(&d, &["pull"]);
    assert_eq!(before.lines().next(), tenun(&d, &["status"]).lines().next());
    // The importing replica goes on importing new commits.
    write(&g.join("app/c.py"), "def c():\n    return 3\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "three"]);
    assert!(tenun(&seed, &["git", "import", gs]).contains("imported 1 commit(s)"));
    tenun(&seed, &["push"]);
}

/// Finding 7 and the bridge identity papercut: `tenun git sync --push` is one
/// bridge cycle (hub work in, Git commits out to the hub), and exports are
/// committed as the identity in .tenun/config.
#[test]
fn git_sync_push_is_one_bridge_cycle() {
    let t = tmp();
    let hub = start_hub();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("app/a.py"), "def a():\n    return 1\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "one"]);
    let gs = g.to_str().unwrap();
    let seed = t.path().join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    tenun(&seed, &["init", "--label", "bridge", "--kind", "bridge"]);
    tenun(&seed, &["remote", "add", "hub", &hub, "acme/web"]);
    let id = tenun(
        &seed,
        &[
            "git",
            "identity",
            "--name",
            "Tenun bridge",
            "--email",
            "bridge@example.com",
            "--repo",
            gs,
        ],
    );
    assert!(id.contains("Tenun bridge <bridge@example.com>"), "{id}");
    let out = tenun(&seed, &["git", "sync", gs, "--branch", "main", "--push"]);
    assert!(out.contains("imported 1 commit(s)"), "{out}");
    // An agent joins through the hub and adds work.
    let a = agent(t.path(), "a", &hub);
    tenun(&a, &["pull"]);
    assert!(read(&a.join("app/a.py")).contains("return 1"));
    write(&a.join("app/b.py"), "def b():\n    return 2\n");
    tenun(&a, &["commit", "-m", "b"]);
    tenun(&a, &["push"]);
    // A human commits on Git meanwhile.
    write(&g.join("README.md"), "# App\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "readme"]);
    // One cycle: the agent's work reaches Git, the human's commit reaches the hub.
    let out = tenun(&seed, &["git", "sync", gs, "--branch", "main", "--push"]);
    assert!(out.contains("imported 1 commit(s); exported"), "{out}");
    assert_eq!(
        git(&g, &["show", "main:app/b.py"]),
        "def b():\n    return 2"
    );
    assert_eq!(git(&g, &["show", "main:README.md"]), "# App");
    assert_eq!(
        git(&g, &["log", "-1", "--format=%an <%ae>", "main"]),
        "Tenun bridge <bridge@example.com>"
    );
    tenun(&a, &["pull"]);
    assert_eq!(read(&a.join("README.md")), "# App\n");
    // Nothing left to do: a second cycle is a no-op.
    let out = tenun(&seed, &["git", "sync", gs, "--branch", "main", "--push"]);
    assert!(
        out.contains("imported 0 commit(s); git already up to date"),
        "{out}"
    );
}

/// Finding 8: two agents inserting definitions at the same spot get a
/// deterministic order on every replica, whatever order their changes
/// arrive in: each agent's block stays whole, blocks come in name order.
#[test]
fn same_spot_inserts_have_a_stable_sensible_order() {
    const FX: &str = "export const rate = (r) => r;\n\nexport const roundCents = (usd) => Math.round(usd * 100) / 100;\n";
    let mut results = Vec::new();
    for first in ["owner", "collectors"] {
        let t = tmp();
        let hub = start_hub();
        let o = agent(t.path(), "owner", &hub);
        let c = agent(t.path(), "collectors", &hub);
        write(&o.join("lib/fx.mjs"), FX);
        tenun(&o, &["commit", "-m", "base"]);
        tenun(&o, &["push"]);
        tenun(&c, &["pull"]);
        write(
            &o.join("lib/fx.mjs"),
            &format!("{FX}\n// True for USD.\nexport const isUsd = (c) => c === \"USD\";\n"),
        );
        write(
            &c.join("lib/fx.mjs"),
            &format!(
                "{FX}\n// Dollars for dashboards.\nexport const formatUsd = (usd) => \"$\" + roundCents(usd);\n\nexport const zeroUsd = () => formatUsd(0);\n"
            ),
        );
        tenun(&o, &["commit", "-m", "isUsd"]);
        tenun(&c, &["commit", "-m", "formatUsd, zeroUsd"]);
        let (a, b) = if first == "owner" { (&o, &c) } else { (&c, &o) };
        tenun(a, &["push"]);
        tenun(b, &["sync"]);
        tenun(a, &["sync"]);
        let fresh = agent(t.path(), "fresh", &hub);
        tenun(&fresh, &["pull"]);
        let got: Vec<String> = [&o, &c, &fresh]
            .iter()
            .map(|d| read(&d.join("lib/fx.mjs")))
            .collect();
        assert!(
            got.iter().all(|g| *g == got[0]),
            "replicas differ:\n{got:?}"
        );
        for d in [&o, &c, &fresh] {
            assert!(tenun(d, &["status"]).contains("working tree: clean"));
        }
        results.push(got[0].clone());
    }
    assert_eq!(
        results[0], results[1],
        "the order does not depend on arrival"
    );
    let f = &results[0];
    let (p_fmt, p_zero, p_is) = (
        f.find("formatUsd = ").unwrap(),
        f.find("zeroUsd = ").unwrap(),
        f.find("isUsd = ").unwrap(),
    );
    assert!(
        f.find("roundCents = ").unwrap() < p_fmt && p_fmt < p_zero && p_zero < p_is,
        "{f}"
    );
}

/// Papercuts: pull and sync print only what changed; `log` says how to see
/// more (`-n`, or `limit` over MCP).
#[test]
fn pull_and_sync_print_only_what_changed() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    for i in 0..30 {
        write(
            &a.join(format!("app/m{i}.py")),
            &format!("def f{i}():\n    return {i}\n"),
        );
    }
    tenun(&a, &["commit", "-m", "many files"]);
    tenun(&a, &["push"]);
    let p = tenun(&b, &["pull"]);
    assert!(
        p.contains("hub: received ") && p.contains("updated 30 of 30 file(s)"),
        "{p}"
    );
    let p = tenun(&b, &["pull"]);
    assert_eq!(p.trim(), "hub: up to date", "{p}");
    let p = tenun(&b, &["sync"]);
    assert_eq!(p.trim(), "hub: up to date", "{p}");
    write(&a.join("app/m3.py"), "def f3():\n    return 33\n");
    tenun(&a, &["commit", "-m", "m3"]);
    let p = tenun(&a, &["sync"]);
    assert_eq!(p.trim(), "hub: sent 1 (hub applied 1)", "{p}");
    let p = tenun(&b, &["sync"]);
    assert!(
        p.contains("received 1")
            && p.contains("  updated app/m3.py")
            && p.contains("updated 1 of 30"),
        "{p}"
    );
    assert!(
        !p.contains("round trips") && !p.contains("pending 0"),
        "{p}"
    );
    // log: a hint when there is more.
    for i in 0..25 {
        write(
            &a.join("app/m3.py"),
            &format!("def f3():\n    return {i}\n"),
        );
        tenun(&a, &["commit", "-m", &format!("edit {i}")]);
    }
    let l = tenun(&a, &["log"]);
    assert!(
        l.contains("older change(s); `tenun log -n ") && l.contains("` shows them all"),
        "{l}"
    );
    assert!(!tenun(&a, &["log", "-n", "1000"]).contains("older change(s)"));
    let m = mcp(&a, &[("tenun_log", json!({}))]);
    assert!(m[0].0.contains("tenun_log with limit="), "{}", m[0].0);
}
