//! Fail-safe hooks (owner rule, Nov 3 2026: "if tenun doesn't work we
//! should be fine too"): only a refusal blocks a commit. A missing binary, a
//! crash or a hang lets Git go ahead and leaves a line in the incident log;
//! `scripts/tenun-off.sh` removes Tenun in one command.

mod trust_common;

use std::path::Path;

use trust_common::*;

/// Point the installed hooks at `exe` (a fake or missing tenun) and keep the
/// real one off PATH.
fn repoint_hooks(e: &Env, exe: &Path) {
    for kind in ["pre-commit", "pre-push"] {
        let p = e.repo.join(".git/hooks").join(kind);
        let s = std::fs::read_to_string(&p).unwrap();
        let line = s
            .lines()
            .find(|l| l.starts_with("TENUN="))
            .unwrap()
            .to_string();
        std::fs::write(&p, s.replace(&line, &format!("TENUN='{}'", exe.display()))).unwrap();
    }
}

fn incidents(e: &Env) -> String {
    std::fs::read_to_string(e.repo.join(".git/tenun/hook-incidents.log")).unwrap_or_default()
}

fn script(e: &Env, name: &str, body: &str) -> std::path::PathBuf {
    let p = e.path(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

#[test]
fn a_refusal_still_blocks_but_a_missing_or_crashing_tenun_does_not() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    // Healthy: out of scope is refused.
    let (ok, out) = e.commit(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 1\n",
        &[],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("refused"), "{out}");
    e.git(&wt, &["checkout", "-q", "HEAD", "--", "billing/charge.py"]);
    e.git(&wt, &["reset", "-q"]);

    // Binary gone: the in-scope commit goes ahead, with a warning and a log line.
    repoint_hooks(&e, &e.path("no-such-tenun"));
    let (ok, out) = e.commit(&wt, "api/routes.py", "def routes():\n    return [1]\n", &[]);
    assert!(ok, "{out}");
    assert!(out.contains("going ahead without the Tenun check"), "{out}");
    assert!(
        incidents(&e).contains("pre-commit\ttenun not found"),
        "{}",
        incidents(&e)
    );

    // Crash (a panic exits 101): goes ahead.
    let crash = script(&e, "crash", "echo boom >&2; exit 101");
    repoint_hooks(&e, &crash);
    let (ok, out) = e.commit(&wt, "api/routes.py", "def routes():\n    return [2]\n", &[]);
    assert!(ok, "{out}");
    assert!(incidents(&e).contains("tenun exited 101"));

    // Guard error (exit 3, "could not decide"): goes ahead.
    let err = script(&e, "err", "exit 3");
    repoint_hooks(&e, &err);
    let (ok, _) = e.commit(&wt, "api/routes.py", "def routes():\n    return [3]\n", &[]);
    assert!(ok);

    // Strict mode for repos that want it: the same failure blocks.
    e.git(&e.repo, &["config", "tenun.hookFailClosed", "true"]);
    let (ok, out) = e.commit(&wt, "api/routes.py", "def routes():\n    return [4]\n", &[]);
    assert!(!ok, "{out}");
    assert!(out.contains("tenun.hookFailClosed"), "{out}");
}

#[test]
fn a_hanging_tenun_times_out_and_git_goes_ahead() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let hang = script(&e, "hang", "sleep 60");
    repoint_hooks(&e, &hang);
    let t = std::time::Instant::now();
    let mut c = std::process::Command::new("git");
    c.current_dir(&wt);
    clean(&mut c, &e.home);
    e.write(&wt, "api/routes.py", "def routes():\n    return [5]\n");
    e.git(&wt, &["add", "-A"]);
    let o = c
        .args(["commit", "-q", "-m", "while tenun hangs"])
        .env("TENUN_HOOK_TIMEOUT", "2")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
    assert!(incidents(&e).contains("timed out"), "{}", incidents(&e));
}

#[test]
fn tenun_off_removes_hooks_and_signing_in_one_command() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let off = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/tenun-off.sh");
    let o = e.run(
        &e.repo,
        "sh",
        &[off.to_str().unwrap(), e.repo.to_str().unwrap()],
        None,
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!e.repo.join(".git/hooks/pre-commit").exists());
    assert!(!e.repo.join(".git/hooks/pre-push").exists());
    assert!(e
        .git_full(&wt, &["config", "--worktree", "commit.gpgsign"])
        .1
        .is_empty());
    // Out of scope now commits: Tenun is off, plain Git is back.
    let (ok, out) = e.commit(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 9\n",
        &[],
    );
    assert!(ok, "{out}");
    // And it comes back with one command.
    e.tenun(&e.repo, &["trust", "install"]);
    assert!(e.repo.join(".git/hooks/pre-commit").exists());
}

#[test]
fn a_broken_trust_file_in_the_working_tree_still_gets_a_decision() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    // The agent breaks the trust file: the guard falls back to HEAD's copy
    // and refuses (the file is outside its scope), instead of failing open.
    let cur = std::fs::read_to_string(wt.join(".tenun-trust.json")).unwrap();
    let (ok, out) = e.commit(&wt, ".tenun-trust.json", &format!("{cur}\njunk\n"), &[]);
    assert!(!ok, "{out}");
    assert!(out.contains("refused"), "{out}");
    assert!(incidents(&e).is_empty(), "{}", incidents(&e));
}
