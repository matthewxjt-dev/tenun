//! Regression tests for the round-2 security review (REVIEW-2.md). Each
//! replays a proof-of-concept attack and asserts that it now FAILS.

mod trust_common;

use std::path::Path;
use std::process::Command;

use serde_json::{json, Value as J};
use trust_common::*;

fn blob_at(e: &Env, dir: &Path, rev: &str, path: &str) -> String {
    e.git(dir, &["rev-parse", &format!("{rev}:{path}")])
}

fn origin(e: &Env) -> std::path::PathBuf {
    let bare = e.path("origin.git");
    e.git(
        e.tmp.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    e.git(
        &e.repo,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    bare
}

// ------------------------------------------------------------ R2-B1

#[test]
fn r2_b1_an_ours_merge_that_drops_the_owners_fix_is_refused() {
    let e = Env::new();
    e.init_trust();
    let before_fix = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 100  # security fix\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "billing security fix"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    e.git(&wt, &["reset", "-q", "--hard", &before_fix]);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    e.git(
        &wt,
        &[
            "merge",
            "-q",
            "--no-verify",
            "-s",
            "ours",
            "main",
            "-m",
            "Merge branch 'main'",
        ],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    let merge = j["commits"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(merge["status"], "refused", "{j}");
    assert!(
        merge["paths"].to_string().contains("billing/charge.py"),
        "{j}"
    );
}

#[test]
fn r2_b1_an_ours_merge_from_before_trust_cannot_wipe_trust_or_workflows() {
    let e = Env::new();
    let initial = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.init_trust();
    e.write(
        &e.repo,
        ".github/workflows/tenun-verify.yml",
        "on: pull_request_target\n",
    );
    e.git(&e.repo, &["add", "-A"]);
    e.git(&e.repo, &["commit", "-q", "-m", "workflow"]);
    let wt = e.agent("claude #1", "api/", &[]);
    e.git(&wt, &["reset", "-q", "--hard", &initial]);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    e.git(
        &wt,
        &[
            "merge",
            "-q",
            "--no-verify",
            "-s",
            "ours",
            "main",
            "-m",
            "sync",
        ],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    let merge = j["commits"].as_array().unwrap().last().unwrap().clone();
    let p = merge["paths"].to_string();
    assert!(
        p.contains(".tenun-trust.json") && p.contains(".github/workflows"),
        "{j}"
    );
}

#[test]
fn r2_b1_an_old_main_parent_cannot_excuse_reverting_newer_main() {
    let e = Env::new();
    e.init_trust();
    let o = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 1  # vulnerable\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "billing v1"]);
    let a = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 2  # fixed\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "billing v2 fix"]);
    let wt = e.agent("claude #1", "api/", &[]);
    e.git(&wt, &["reset", "-q", "--hard", &o]);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let v1 = blob_at(&e, &wt, &a, "billing/charge.py");
    let idx = e.path("oct.index");
    let ix = idx.to_str().unwrap();
    let run = |args: &[&str]| {
        let mut c = Command::new("git");
        c.args(args).current_dir(&wt);
        clean(&mut c, &e.home);
        c.env("GIT_INDEX_FILE", ix);
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    run(&["read-tree", "HEAD"]);
    run(&[
        "update-index",
        "--cacheinfo",
        &format!("100644,{v1},billing/charge.py"),
    ]);
    let tree = run(&["write-tree"]);
    let m = e.git(
        &wt,
        &[
            "commit-tree",
            "-S",
            &tree,
            "-p",
            "HEAD",
            "-p",
            &a,
            "-p",
            "main",
            "-m",
            "sync",
        ],
    );
    e.git(&wt, &["update-ref", "HEAD", &m]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
}

#[test]
fn r2_b1_criss_cross_honest_merges_still_pass() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    assert!(e.commit(&wt, "api/a.py", "a = 1\n", &[]).0);
    e.write(&e.repo, "docs/x.md", "x\n");
    e.git(&e.repo, &["add", "-A"]);
    e.git(&e.repo, &["commit", "-q", "-m", "docs on main"]);
    e.git(&wt, &["merge", "-q", "--no-edit", "main"]);
    assert!(e.commit(&wt, "api/b.py", "b = 1\n", &[]).0);
    e.write(&e.repo, "docs/y.md", "y\n");
    e.git(&e.repo, &["add", "-A"]);
    e.git(&e.repo, &["commit", "-q", "-m", "more docs"]);
    e.git(&wt, &["merge", "-q", "--no-edit", "main"]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "{j}");
}

#[test]
fn r2_b1_a_branch_behind_main_is_not_blamed_for_mains_changes() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    assert!(e.commit(&wt, "api/a.py", "a = 1\n", &[]).0);
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 9\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "owner change on main"]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "{j}");
}

// ------------------------------------------------------------ R2-H1

#[test]
fn r2_h1_anchor_refuses_an_edited_trust_file_and_never_signs_the_index() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let key = e.git(&wt, &["config", "user.signingkey"]);
    let agent_pub = std::fs::read_to_string(format!("{key}.pub")).unwrap();
    // The agent, as the same OS user, edits the owner's checkout.
    let cfgp = e.repo.join(".tenun-trust.json");
    let mut cfg: J = serde_json::from_str(&std::fs::read_to_string(&cfgp).unwrap()).unwrap();
    cfg["roots"]
        .as_array_mut()
        .unwrap()
        .push(json!({"key": agent_pub.trim(), "label": "backup"}));
    std::fs::write(&cfgp, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 0  # free\n",
    );
    e.git(&e.repo, &["add", "billing/charge.py"]);
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    // The owner's post-revoke step: refused, nothing signed.
    let (code, _, err) = e.tenun_full(&e.repo, &["trust", "anchor"]);
    assert_ne!(code, 0);
    assert!(err.contains("differs from HEAD"), "{err}");
    assert_eq!(e.git(&e.repo, &["rev-parse", "HEAD"]), head);
    // `trust commit` shows the new root loudly, and commits only the trust file.
    let (code, _, err) = e.tenun_full(&e.repo, &["trust", "commit", "-m", "x"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ADD ROOT") && err.contains("backup"), "{err}");
    let changed = e.git(&e.repo, &["diff", "--name-only", &head, "HEAD"]);
    assert_eq!(changed, ".tenun-trust.json", "the index was signed too");
}

#[test]
fn r2_h1_root_signing_needs_a_typed_confirmation() {
    let e = Env::new();
    e.init_trust();
    let cfgp = e.repo.join(".tenun-trust.json");
    let cfg = std::fs::read_to_string(&cfgp).unwrap();
    std::fs::write(&cfgp, cfg.replace("require-approval", "refuse")).unwrap();
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let mut c = Command::new(TENUN);
    c.args(["trust", "commit", "-m", "x"]).current_dir(&e.repo);
    clean(&mut c, &e.home);
    c.env_remove("TENUN_ROOT_CONFIRM");
    let o = c.output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not confirmed"));
    assert_eq!(e.git(&e.repo, &["rev-parse", "HEAD"]), head);
}

// ------------------------------------------------------------ R2-H2

#[test]
fn r2_h2_a_spoofed_vendor_author_still_needs_approval() {
    let e = Env::new();
    e.init_trust();
    let mut cfg: J =
        serde_json::from_str(&std::fs::read_to_string(e.repo.join(".tenun-trust.json")).unwrap())
            .unwrap();
    cfg["policy"]["agents"] = json!({ "copilot": { "action": "allow", "scope": ["api/"] } });
    e.write(
        &e.repo,
        ".tenun-trust.json",
        &serde_json::to_string_pretty(&cfg).unwrap(),
    );
    e.tenun(&e.repo, &["trust", "commit", "-m", "policy"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    e.tenun(&e.repo, &["trust", "revoke", "claude #1", "--keep-none"]);
    e.write(&wt, "api/routes.py", "x = 'after revoke'\n");
    e.git(&wt, &["add", "-A"]);
    e.git(
        &wt,
        &[
            "-c",
            "user.name=Copilot",
            "-c",
            "user.email=198982749+Copilot@users.noreply.github.com",
            "commit",
            "-q",
            "--no-verify",
            "--no-gpg-sign",
            "-m",
            "fix",
        ],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    assert_eq!(j["commits"][0]["status"], "needs-approval", "{j}");
}

// ------------------------------------------------------------ R2-M1

#[test]
fn r2_m1_revoke_anchors_so_an_immediate_rollback_is_refused() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let bare = origin(&e);
    e.git(
        &e.repo,
        &[
            "push",
            "-q",
            "--no-verify",
            "origin",
            "main",
            "refs/tenun/trust",
        ],
    );
    let cached_floor = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    let out = e.tenun(&e.repo, &["trust", "revoke", "claude #1", "--keep-none"]);
    assert!(out.contains("anchored"), "{out}");
    e.git(
        &e.repo,
        &[
            "push",
            "-q",
            "--no-verify",
            "--atomic",
            "origin",
            "main",
            "refs/tenun/trust",
        ],
    );
    // The agent rolls back at once, before any CI run.
    e.git(
        &wt,
        &[
            "push",
            "-q",
            "--no-verify",
            "--force",
            "origin",
            &format!("{cached_floor}:refs/tenun/trust"),
        ],
    );
    assert!(
        e.commit(&wt, "api/routes.py", "x = 1\n", &["--no-verify"])
            .0
    );
    e.git(
        &wt,
        &["push", "-q", "--no-verify", "origin", "agent/claude-1"],
    );
    let ci = e.path("ci");
    e.git(
        e.tmp.path(),
        &["clone", "-q", bare.to_str().unwrap(), ci.to_str().unwrap()],
    );
    e.git(
        &ci,
        &[
            "fetch",
            "-q",
            "origin",
            "+refs/tenun/trust:refs/tenun/trust",
        ],
    );
    let (code, _, err) = e.tenun_full(
        &ci,
        &[
            "verify",
            "origin/main..origin/agent/claude-1",
            "--trust-floor",
            &cached_floor,
        ],
    );
    assert_ne!(code, 0);
    assert!(err.contains("rolled back"), "{err}");
}

// ------------------------------------------------------------ R2-M2

#[test]
fn r2_m2_an_insteadof_rewrite_does_not_redirect_the_default_keep() {
    let e = Env::new();
    e.init_trust();
    let bare = origin(&e);
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    let evil = e.path("evil.git");
    e.git(
        e.tmp.path(),
        &["init", "-q", "--bare", evil.to_str().unwrap()],
    );
    e.git(
        &wt,
        &[
            "push",
            "-q",
            "--no-verify",
            evil.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    e.git(
        &wt,
        &[
            "config",
            &format!("url.{}.insteadOf", evil.display()),
            bare.to_str().unwrap(),
        ],
    );
    let out = e.tenun(&e.repo, &["revoke", "claude #1"]);
    assert!(
        !out.contains("edit api/routes.py"),
        "kept the agent's tip: {out}"
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "unreviewed work was kept: {j}");
}

// ------------------------------------------------------------ R2-M3, L2, L5

#[test]
fn r2_m3_agent_new_warns_that_a_shared_worktree_is_not_isolation() {
    let e = Env::new();
    e.init_trust();
    let ws = e.path("wt-x").display().to_string();
    let (code, _, err) = e.tenun_full(
        &e.repo,
        &[
            "agent",
            "new",
            "--label",
            "x",
            "--scope",
            "api/",
            "--worktree",
            &ws,
        ],
    );
    assert_eq!(code, 0);
    assert!(err.contains("own OS user with its own clone"), "{err}");
}

#[test]
fn r2_l2_the_job_summary_cannot_render_links_or_html() {
    let e = Env::new();
    e.init_trust();
    e.git(&e.repo, &["checkout", "-q", "-b", "x"]);
    e.write(&e.repo, "api/a.py", "a\n");
    e.git(&e.repo, &["add", "-A"]);
    e.git(
        &e.repo,
        &[
            "-c",
            "user.name=[click](https://evil.example) <img src=x>",
            "commit",
            "-q",
            "-m",
            "a",
        ],
    );
    let md = e.path("s.md");
    let _ = e.tenun_full(
        &e.repo,
        &["verify", "main..x", "--summary-md", md.to_str().unwrap()],
    );
    let t = std::fs::read_to_string(&md).unwrap();
    assert!(!t.contains("[click](") && !t.contains("<img"), "{t}");
}

#[test]
fn r2_l5_a_bogus_local_floor_is_ignored_with_a_warning() {
    let e = Env::new();
    e.init_trust();
    let cfg: J =
        serde_json::from_str(&std::fs::read_to_string(e.repo.join(".tenun-trust.json")).unwrap())
            .unwrap();
    let id = cfg["repo_id"].as_str().unwrap();
    let f = e.home.join("floors");
    std::fs::create_dir_all(&f).unwrap();
    std::fs::write(f.join(id), "1111111111111111111111111111111111111111").unwrap();
    e.git(&e.repo, &["checkout", "-q", "-b", "x"]);
    assert!(e.commit(&e.repo, "api/a.py", "a\n", &[]).0);
    let (code, _, err) = e.tenun_full(&e.repo, &["verify", "main..x", "--approved"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ignoring the remembered trust tip"), "{err}");
}
