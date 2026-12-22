//! Regression tests for the gap-8 security review (REVIEW.md, Nov 1 2026).
//! Each test replays a proof-of-concept attack from the review and asserts
//! that it now FAILS. The names keep the review's finding ids.

mod trust_common;

use std::path::Path;
use std::process::Command;

use serde_json::{json, Value as J};
use trust_common::*;

fn git_env(e: &Env, dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> String {
    let mut c = Command::new("git");
    c.args(args).current_dir(dir);
    clean(&mut c, &e.home);
    for (k, v) in envs {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// tenun as an agent would run it: no root passphrase in its environment.
fn tenun_as_agent(e: &Env, dir: &Path, args: &[&str]) -> (i32, String) {
    let mut c = Command::new(TENUN);
    c.args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null());
    clean(&mut c, &e.home);
    c.env_remove("TENUN_ROOT_PASSPHRASE");
    let o = c.output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// A signed merge in `wt` with parents HEAD and `other`, whose tree is
/// HEAD's with `edits` applied (path, Some(blob) or None to delete).
fn signed_merge(e: &Env, wt: &Path, others: &[&str], edits: &[(&str, Option<String>)]) -> String {
    let idx = e.path(&format!("evil-{}.index", others.len()));
    let ix = idx.to_str().unwrap();
    git_env(e, wt, &["read-tree", "HEAD"], &[("GIT_INDEX_FILE", ix)]);
    for (p, blob) in edits {
        match blob {
            None => git_env(
                e,
                wt,
                &["rm", "-q", "--cached", p],
                &[("GIT_INDEX_FILE", ix)],
            ),
            Some(b) => git_env(
                e,
                wt,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{b},{p}"),
                ],
                &[("GIT_INDEX_FILE", ix)],
            ),
        };
    }
    let tree = git_env(e, wt, &["write-tree"], &[("GIT_INDEX_FILE", ix)]);
    let mut args = vec!["commit-tree", "-S", tree.as_str(), "-p", "HEAD"];
    for o in others {
        args.push("-p");
        args.push(o);
    }
    args.extend(["-m", "Merge branch 'main' (sync)"]);
    let m = e.git(wt, &args);
    e.git(wt, &["update-ref", "HEAD", &m]);
    m
}

// ------------------------------------------------------------ B1

#[test]
fn b1_evil_merge_with_an_old_parent_is_refused() {
    let e = Env::new();
    let initial = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.init_trust();
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 100  # fixed\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "billing security fix"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(
        e.commit(&wt, "api/routes.py", "def routes():\n    return [1]\n", &[])
            .0
    );
    let old_blob = e.git(&wt, &["rev-parse", &format!("{initial}:billing/charge.py")]);
    signed_merge(
        &e,
        &wt,
        &[&initial],
        &[
            ("billing/charge.py", Some(old_blob)),
            (".tenun-trust.json", None),
        ],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    // The merge is refused, and the whole-range check also reports the
    // unattributed content (round 3).
    assert_eq!(statuses(&j)[..2], ["ok", "refused"], "{j}");
    let paths = j["commits"][1]["paths"].to_string();
    assert!(
        paths.contains("billing/charge.py") && paths.contains(".tenun-trust.json"),
        "{j}"
    );
}

#[test]
fn b1_octopus_merge_cannot_hide_changes_either() {
    let e = Env::new();
    let initial = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.init_trust();
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 100  # fixed\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "billing security fix"]);
    // A side branch from before the fix that only touches docs/.
    e.git(&e.repo, &["checkout", "-q", "-b", "side", &initial]);
    e.write(&e.repo, "docs/x.md", "x\n");
    e.git(&e.repo, &["add", "-A"]);
    e.git(&e.repo, &["commit", "-q", "-m", "docs"]);
    let side = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.git(&e.repo, &["checkout", "-q", "main"]);
    let wt = e.agent("claude #1", "api/", &[]);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let old_blob = e.git(&wt, &["rev-parse", &format!("{initial}:billing/charge.py")]);
    signed_merge(
        &e,
        &wt,
        &[&initial, &side],
        &[("billing/charge.py", Some(old_blob))],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &["--approved"]);
    assert_eq!(code, 1, "{j}");
    let last = j["commits"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["status"], "refused", "{j}");
    assert!(
        last["paths"].to_string().contains("billing/charge.py"),
        "{j}"
    );
}

#[test]
fn b1_an_honest_merge_of_main_is_still_accepted() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    // Main moves on (billing, by the owner); the agent merges main in.
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 7\n",
    );
    e.git(&e.repo, &["commit", "-q", "-am", "billing on main"]);
    e.git(&wt, &["merge", "-q", "--no-edit", "main"]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "{j}");
    let merge = j["commits"].as_array().unwrap().last().unwrap().clone();
    // Main's billing change is explained by main's side: nothing to judge.
    assert_eq!(merge["paths"], json!([]), "{j}");
}

#[test]
fn b1_a_lost_trust_file_never_falls_back_to_bootstrap() {
    let e = Env::new();
    e.init_trust();
    // Suppose the trust file was deleted on main anyway (e.g. merged by hand).
    e.git(&e.repo, &["rm", "-q", ".tenun-trust.json"]);
    e.git(&e.repo, &["commit", "-q", "-m", "oops"]);
    e.git(&e.repo, &["checkout", "-q", "-b", "takeover"]);
    e.write(&e.repo, ".tenun-trust.json", "{\"version\":1}");
    e.git(&e.repo, &["add", "-A"]);
    e.git(&e.repo, &["commit", "-q", "-m", "new roots"]);
    for extra in [&[][..], &["--allow-bootstrap"][..]] {
        let mut args = vec!["verify", "main..takeover"];
        args.extend_from_slice(extra);
        let (code, _, err) = e.tenun_full(&e.repo, &args);
        assert_ne!(code, 0);
        assert!(err.contains("history had one"), "{err}");
    }
}

#[test]
fn b1_only_a_root_signature_changes_the_trust_file() {
    let e = Env::new();
    e.init_trust();
    e.git(&e.repo, &["checkout", "-q", "-b", "policy"]);
    let cfg = std::fs::read_to_string(e.repo.join(".tenun-trust.json")).unwrap();
    e.write(
        &e.repo,
        ".tenun-trust.json",
        &cfg.replace("require-approval", "allow"),
    );
    e.git(&e.repo, &["commit", "-q", "-am", "loosen policy"]);
    // Unsigned: refused even with an approval.
    let (code, j) = e.verify(&e.repo, "main..policy", &["--approved"]);
    assert_eq!(code, 1, "{j}");
    assert!(j["commits"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("only a root key"));
    // Root-signed (tenun trust commit): accepted, and plain Git checks the signature.
    e.git(&e.repo, &["reset", "-q", "--soft", "HEAD~1"]);
    e.tenun(&e.repo, &["trust", "commit", "-m", "loosen policy"]);
    let (code, j) = e.verify(&e.repo, "main..policy", &[]);
    assert_eq!(code, 0, "{j}");
    assert_eq!(j["commits"][0]["signer_kind"], "root");
    let show = e.git(&e.repo, &["log", "--show-signature", "-1"]);
    assert!(show.contains("Good \"git\" signature"), "{show}");
}

// ------------------------------------------------------------ B2

#[test]
fn b2_a_grant_never_covers_workflows_or_codeowners() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("wide", "**", &[]);
    assert!(
        e.commit(&wt, ".github/workflows/tenun-verify.yml", "jobs: {}\n", &[])
            .0
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    assert_eq!(statuses(&j), ["needs-approval"], "{j}");
    assert!(j["commits"][0]["reason"]
        .as_str()
        .unwrap()
        .contains(".github/workflows/"));
}

#[test]
fn b2_example_workflow_never_runs_pr_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/github-action");
    let ex = std::fs::read_to_string(root.join("verify-example.yml")).unwrap();
    assert!(ex.contains("pull_request_target"), "{ex}");
    assert!(!ex.contains("\n  pull_request:\n"), "{ex}");
    let action = std::fs::read_to_string(root.join("verify/action.yml")).unwrap();
    assert!(
        !action.contains("cargo install --locked --path"),
        "never build a workspace path"
    );
    assert!(
        action.contains("refs/pull/"),
        "PR head fetched as data only"
    );
}

// ------------------------------------------------------------ B3

#[test]
fn b3_an_agent_cannot_sign_as_root_or_grant_itself() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let root = e.home.join("root/id_ed25519");
    let root = if root.exists() {
        root
    } else {
        e.home.join(".tenun/root/id_ed25519")
    };
    // The file is encrypted: reading it is not enough.
    let o = Command::new("ssh-keygen")
        .args(["-y", "-P", "", "-f", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!o.status.success(), "root key opened without a passphrase");
    // Git cannot sign with it non-interactively.
    e.write(&wt, "billing/charge.py", "def charge():\n    return -1\n");
    e.git(&wt, &["add", "-A"]);
    let r = root.display().to_string();
    let (ok, _, _) = e.git_full(
        &wt,
        &[
            "-c",
            &format!("user.signingkey={r}"),
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "free",
        ],
    );
    if ok {
        let (code, j) = e.verify(&wt, "main..HEAD", &[]);
        assert_ne!(j["commits"][0]["signer_kind"], "root", "{j}");
        assert_eq!(code, 1);
    }
    // tenun grant as the agent: no passphrase, no grant.
    let pubk = std::fs::read_to_string(format!(
        "{}.pub",
        e.git(&wt, &["config", "user.signingkey"])
    ))
    .unwrap();
    let (code, out) = tenun_as_agent(&e, &wt, &["trust", "grant", pubk.trim(), "--scope", "**"]);
    assert_ne!(code, 0, "{out}");
}

#[test]
fn b3_a_plain_root_key_file_is_refused() {
    let e = Env::new();
    e.init_trust();
    let root = e.home.join("root/id_ed25519");
    let root = if root.exists() {
        root
    } else {
        e.home.join(".tenun/root/id_ed25519")
    };
    let o = Command::new("ssh-keygen")
        .args([
            "-p",
            "-P",
            "test root passphrase",
            "-N",
            "",
            "-f",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let (code, _, err) = e.tenun_full(
        &e.repo,
        &["agent", "new", "--label", "x", "--scope", "api/"],
    );
    assert_ne!(code, 0);
    assert!(err.contains("plain file"), "{err}");
}

// ------------------------------------------------------------ H1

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

fn ci_clone(e: &Env, bare: &Path, name: &str) -> std::path::PathBuf {
    let ci = e.path(name);
    e.git(
        e.tmp.path(),
        &["clone", "-q", bare.to_str().unwrap(), ci.to_str().unwrap()],
    );
    e.git(
        &ci,
        &[
            "fetch",
            "-q",
            "--no-tags",
            "origin",
            "+refs/tenun/trust:refs/tenun/trust",
        ],
    );
    ci
}

#[test]
fn h1_a_rolled_back_trust_ref_is_refused() {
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
    let before = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    e.tenun(&e.repo, &["trust", "revoke", "claude #1", "--keep-none"]);
    let after = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    e.git(
        &e.repo,
        &["push", "-q", "--no-verify", "origin", "refs/tenun/trust"],
    );
    assert!(
        e.commit(&wt, "api/routes.py", "x = 1\n", &["--no-verify"])
            .0
    );
    e.git(
        &wt,
        &["push", "-q", "--no-verify", "origin", "agent/claude-1"],
    );
    // The revoked agent force-pushes the old trust tip.
    e.git(
        &wt,
        &[
            "push",
            "-q",
            "--no-verify",
            "--force",
            "origin",
            &format!("{before}:refs/tenun/trust"),
        ],
    );
    // CI with the floor its cache kept: refused outright.
    let ci = ci_clone(&e, &bare, "ci1");
    let (code, _, err) = e.tenun_full(
        &ci,
        &[
            "verify",
            "origin/main..origin/agent/claude-1",
            "--trust-floor",
            &after,
        ],
    );
    assert_ne!(code, 0);
    assert!(err.contains("rolled back"), "{err}");
    // With the floor anchored in .tenun-trust.json on main: refused without any cache.
    e.git(&e.repo, &["update-ref", "refs/tenun/trust", &after]);
    e.tenun(&e.repo, &["trust", "anchor"]);
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    let ci = ci_clone(&e, &bare, "ci2");
    let (code, _, err) = e.tenun_full(&ci, &["verify", "origin/main..origin/agent/claude-1"]);
    assert_ne!(code, 0);
    assert!(err.contains("rolled back"), "{err}");
}

#[test]
fn h1_a_trust_commit_that_drops_a_revoke_changes_nothing() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    e.tenun(&e.repo, &["trust", "revoke", "claude #1", "--keep-none"]);
    // Append a commit whose tree no longer has the revoke record.
    let tip = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    let first = e.git(&e.repo, &["rev-parse", "refs/tenun/trust~1"]);
    let tree = e.git(&e.repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let c = e.git(&e.repo, &["commit-tree", &tree, "-p", &tip, "-m", "tidy"]);
    e.git(&e.repo, &["update-ref", "refs/tenun/trust", &c]);
    assert!(
        e.commit(&wt, "api/routes.py", "x = 1\n", &["--no-verify"])
            .0
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    assert!(
        j["commits"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("revoked"),
        "{j}"
    );
}

// ------------------------------------------------------------ H2

#[test]
fn h2_an_approval_of_an_earlier_push_does_not_count() {
    let e = Env::new();
    e.init_trust();
    let base = e.git(&e.repo, &["rev-parse", "main"]);
    e.git(&e.repo, &["checkout", "-q", "-b", "pr"]);
    assert!(e.commit(&e.repo, "api/a.py", "a = 1\n", &[]).0);
    let first = e.git(&e.repo, &["rev-parse", "HEAD"]);
    assert!(e.commit(&e.repo, "api/b.py", "b = 1\n", &[]).0);
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let ev = json!({ "pull_request": { "number": 3, "updated_at": "2026-11-01T00:00:00Z",
        "user": {"login": "agent-bot"}, "base": { "sha": base }, "head": { "sha": head } } });
    let evp = e.path("ev.json");
    std::fs::write(&evp, ev.to_string()).unwrap();
    let pp = e.path("perms.json");
    std::fs::write(&pp, json!({"lee": "write"}).to_string()).unwrap();
    let run = |reviews: J| {
        let rp = e.path("reviews.json");
        std::fs::write(&rp, reviews.to_string()).unwrap();
        let mut c = Command::new(TENUN);
        c.args([
            "verify",
            "--json",
            "--github-event",
            evp.to_str().unwrap(),
            "--github-reviews",
            rp.to_str().unwrap(),
            "--github-permissions",
            pp.to_str().unwrap(),
        ])
        .current_dir(&e.repo)
        .env("GITHUB_EVENT_NAME", "pull_request");
        clean(&mut c, &e.home);
        c.output().unwrap().status.code()
    };
    let review = |sha: &str| {
        json!([{ "user": {"login": "lee", "type": "User"}, "state": "APPROVED",
        "commit_id": sha, "author_association": "MEMBER" }])
    };
    assert_eq!(run(review(&first)), Some(1), "stale approval passed");
    assert_eq!(run(review(&head)), Some(0));
}

// ------------------------------------------------------------ H3

#[test]
fn h3_a_forged_vendor_trailer_does_not_bypass_revocation() {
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
    e.git(&e.repo, &["add", "-A"]);
    e.tenun(&e.repo, &["trust", "commit", "-m", "policy"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    e.tenun(&e.repo, &["trust", "revoke", "claude #1", "--keep-none"]);
    e.write(&wt, "api/routes.py", "x = 'after revoke'\n");
    e.git(&wt, &["add", "-A"]);
    e.git(
        &wt,
        &[
            "commit",
            "-q",
            "--no-verify",
            "--no-gpg-sign",
            "-m",
            "fix\n\nCo-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>",
        ],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    assert_eq!(j["commits"][0]["status"], "needs-approval", "{j}");
}

// ------------------------------------------------------------ M1

#[test]
fn m1_an_agent_cannot_choose_what_a_revoke_keeps() {
    let e = Env::new();
    e.init_trust();
    let _bare = origin(&e);
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    e.git(&e.repo, &["remote", "set-head", "origin", "main"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    // The agent moves the shared remote-tracking ref to its own tip.
    e.git(&wt, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    e.git(&wt, &["update-ref", "refs/remotes/origin/HEAD", "HEAD"]);
    let out = e.tenun(&e.repo, &["revoke", "claude #1"]);
    assert!(out.contains("keeping history up to"), "{out}");
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "unreviewed work was kept: {j}");
}

// ------------------------------------------------------------ M2

fn head_hash(e: &Env) -> String {
    e.tenun(&e.repo, &["audit", "head"])
        .split_whitespace()
        .find(|w| w.len() == 64)
        .unwrap()
        .to_string()
}

#[test]
fn m2_cutting_the_start_of_the_audit_log_is_detected() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    let _ = e.commit(&wt, "billing/charge.py", "free\n", &["--no-verify"]);
    let _ = e.verify(&wt, "main..HEAD", &[]);
    let p = e.repo.join(".git/tenun/audit.jsonl");
    let text = std::fs::read_to_string(&p).unwrap();
    let head = head_hash(&e);
    let last = text.lines().last().unwrap();
    std::fs::write(&p, format!("{last}\n")).unwrap();
    let (code, o, er) = e.tenun_full(&e.repo, &["audit", "verify", "--expect-head", &head]);
    assert_eq!(code, 1, "{o}{er}");
    assert!(er.contains("removed from the start"), "{er}");
    // An export that starts later is still checkable as an export.
    assert_eq!(e.tenun_full(&e.repo, &["audit", "verify", "--export"]).0, 0);
}

#[test]
fn m2_expect_head_needs_a_real_entry_not_the_string() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    let _ = e.commit(&wt, "billing/charge.py", "free\n", &["--no-verify"]);
    let _ = e.verify(&wt, "main..HEAD", &[]);
    let p = e.repo.join(".git/tenun/audit.jsonl");
    let head = head_hash(&e);
    std::fs::remove_file(&p).unwrap();
    e.git(&e.repo, &["checkout", "-q", "-b", "x"]);
    e.write(&e.repo, "docs/a.md", "a\n");
    e.git(&e.repo, &["add", "-A"]);
    e.git(
        &e.repo,
        &[
            "-c",
            &format!("user.name={head}"),
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "a",
        ],
    );
    let _ = e.verify(&e.repo, "main..x", &["--approved"]);
    assert!(std::fs::read_to_string(&p).unwrap().contains(&head));
    let (code, o, er) = e.tenun_full(&e.repo, &["audit", "verify", "--expect-head", &head]);
    assert_eq!(code, 1, "{o}{er}");
}

// ------------------------------------------------------------ L2, L3

#[test]
fn l2_claude_hook_refuses_edits_outside_the_agent_worktree() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    let call = |p: &Path| {
        let input = json!({ "tool_name": "Edit", "cwd": wt.display().to_string(),
            "tool_input": { "file_path": p.display().to_string() } })
        .to_string();
        e.run(&wt, TENUN, &["guard", "claude-code"], Some(&input))
            .status
            .code()
    };
    assert_eq!(call(&wt.join("billing/charge.py")), Some(2));
    assert_eq!(
        call(&e.repo.join("api/routes.py")),
        Some(2),
        "owner checkout"
    );
    assert_eq!(call(&wt.join("api/routes.py")), Some(0));
}

#[test]
fn l3_a_gpgsig_sha256_only_commit_is_refused() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    e.write(&wt, "api/routes.py", "y = 2\n");
    e.git(&wt, &["add", "-A"]);
    e.git(
        &wt,
        &["commit", "-q", "--no-verify", "--no-gpg-sign", "-m", "x"],
    );
    let raw = e.git(&wt, &["cat-file", "commit", "HEAD"]) + "\n";
    let payload = e.path("payload");
    std::fs::write(&payload, &raw).unwrap();
    let key = e.git(&wt, &["config", "user.signingkey"]);
    let o = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-n",
            "git",
            "-f",
            &key,
            payload.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let sig = std::fs::read_to_string(format!("{}.sig", payload.display())).unwrap();
    let (hdr, body) = raw.split_once("\n\n").unwrap();
    let sig_hdr: String = sig
        .trim_end()
        .lines()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                format!("gpgsig-sha256 {l}\n")
            } else {
                format!(" {l}\n")
            }
        })
        .collect();
    let f = e.path("obj");
    std::fs::write(&f, format!("{hdr}\n{sig_hdr}\n{body}")).unwrap();
    let sha = e.git(
        &wt,
        &["hash-object", "-t", "commit", "-w", f.to_str().unwrap()],
    );
    e.git(&wt, &["update-ref", "HEAD", &sha]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    assert_eq!(j["commits"][0]["signer_kind"], "bad-signature", "{j}");
}

// ------------------------------------------------------------ L5

#[test]
fn l5_a_400_commit_range_still_verifies() {
    let e = Env::new();
    e.init_trust();
    e.git(&e.repo, &["checkout", "-q", "-b", "big"]);
    let mut stream = String::new();
    for i in 0..400 {
        let body = format!("{i}\n");
        stream.push_str(&format!(
            "commit refs/heads/big\ncommitter X <x@x> {} +0000\ndata 2\nc\n{}M 100644 inline api/f{i}\ndata {}\n{body}\n",
            1_700_000_000 + i,
            if i == 0 { "from refs/heads/main\n" } else { "" },
            body.len()
        ));
    }
    let o = e.run(&e.repo, "git", &["fast-import", "--quiet"], Some(&stream));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let (code, j) = e.verify(&e.repo, "main..big", &["--approved"]);
    assert_eq!(code, 0, "{}", j["summary"]);
}
