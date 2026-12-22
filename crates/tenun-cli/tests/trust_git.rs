//! Trust on plain Git (docs/HOW_IT_WORKS.md): agent keys that sign
//! ordinary commits, grants and revocations on refs/tenun/trust, the local
//! guard hooks, and `tenun verify` with expiry judged at push time.
//!
//! Needs `git` and `ssh-keygen` (Git signs through it).

mod trust_common;

use std::path::{Path, PathBuf};
use std::process::Command;

use trust_common::*;

// ----------------------------------------------------------------

#[test]
fn agent_key_signs_git_commits_that_plain_git_can_check() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &["--expires-in", "8h"]);
    let (ok, out) = e.commit(&wt, "api/routes.py", "def routes():\n    return [1]\n", &[]);
    assert!(ok, "{out}");
    // The commit carries an SSH signature, and plain Git checks it.
    let raw = e.git(&wt, &["cat-file", "commit", "HEAD"]);
    assert!(
        raw.contains("gpgsig -----BEGIN SSH SIGNATURE-----"),
        "{raw}"
    );
    let show = e.git(&wt, &["log", "--show-signature", "-1"]);
    assert!(show.contains("Good \"git\" signature"), "{show}");
    // The key is outside the repository, mode 0600.
    let key = e.git(&wt, &["config", "user.signingkey"]);
    assert!(key.starts_with(e.home.to_str().unwrap()), "{key}");
    assert!(!key.starts_with(e.repo.to_str().unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600, "{m:o}");
    }
    // The main checkout is not turned into the agent.
    assert!(e
        .git_full(&e.repo, &["config", "--worktree", "user.signingkey"])
        .1
        .is_empty());
    // And verify accepts the agent's in-scope commit.
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "{j}");
    assert_eq!(statuses(&j), ["ok"]);
    assert_eq!(j["commits"][0]["signer"], "claude #3");
    assert_eq!(j["commits"][0]["signer_kind"], "agent");
    assert!(
        j["summary"]
            .as_str()
            .unwrap()
            .contains("1 agent, 1 commit, all inside their grants"),
        "{j}"
    );
}

// ----------------------------------------------------------------

#[test]
fn grants_and_revokes_live_on_the_trust_ref_and_travel_with_push() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("docs bot", "docs/,README.md", &[]);
    let _ = wt;
    let tip = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    let files = e.git(&e.repo, &["ls-tree", "-r", "--name-only", &tip]);
    assert!(files.lines().any(|l| l.starts_with("records/")), "{files}");
    let g = e.tenun(&e.repo, &["grants"]);
    assert!(
        g.contains("docs bot") && g.contains("docs/, README.md") && g.contains("valid"),
        "{g}"
    );
    // Push to a bare remote and read it from a fresh clone: no hub needed.
    let bare = e.path("origin.git");
    e.git(
        e.tmp.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    e.git(
        &e.repo,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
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
    let clone = e.path("clone");
    e.git(
        e.tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    e.tenun(&clone, &["trust", "fetch"]);
    let g2 = e.tenun(&clone, &["grants"]);
    assert!(g2.contains("docs bot") && g2.contains("valid"), "{g2}");
    // Revoke in the clone, push, fetch back: both see it revoked.
    e.tenun(&clone, &["revoke", "docs bot"]);
    assert!(e.tenun(&clone, &["grants"]).contains("revoked"));
    e.git(
        &clone,
        &["push", "-q", "--no-verify", "origin", "refs/tenun/trust"],
    );
    e.tenun(&e.repo, &["trust", "fetch"]);
    assert!(e.tenun(&e.repo, &["grants"]).contains("revoked"));
}

#[test]
fn forged_or_foreign_trust_records_are_ignored() {
    let e = Env::new();
    e.init_trust();
    e.agent("a1", "api/", &[]);
    let tip = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    let rec = e.git(&e.repo, &["ls-tree", "-r", "--name-only", &tip]);
    let rec = rec
        .lines()
        .find(|l| l.starts_with("records/"))
        .unwrap()
        .to_string();
    // Flip one byte of the label inside the signed record and store it
    // under its own (new) name: the signature no longer matches.
    let bytes = e
        .run(
            &e.repo,
            "git",
            &["cat-file", "blob", &format!("{tip}:{rec}")],
            None,
        )
        .stdout;
    let mut forged = bytes.clone();
    let pos = forged.windows(2).position(|w| w == b"a1").unwrap();
    forged[pos] = b'b';
    let tmpf = e.path("forged.bin");
    std::fs::write(&tmpf, &forged).unwrap();
    let blob = e.git(&e.repo, &["hash-object", "-w", tmpf.to_str().unwrap()]);
    // Name the forged record after its claimed id (as an attacker would).
    let name = rec.trim_start_matches("records/");
    let tree = e.run(
        &e.repo,
        "git",
        &["mktree"],
        Some(&format!("100644 blob {blob}\t{name}\n")),
    );
    let sub = String::from_utf8_lossy(&tree.stdout).trim().to_string();
    let top = e.run(
        &e.repo,
        "git",
        &["mktree"],
        Some(&format!("040000 tree {sub}\trecords\n")),
    );
    let top = String::from_utf8_lossy(&top.stdout).trim().to_string();
    let c = e.git(&e.repo, &["commit-tree", &top, "-m", "forged"]);
    e.git(&e.repo, &["update-ref", "refs/tenun/trust", &c]);
    let st = e.tenun(&e.repo, &["trust", "status"]);
    assert!(st.contains("ignored"), "{st}");
    assert!(e.tenun(&e.repo, &["grants"]).contains("no grants yet"));
}

// ----------------------------------------------------------------

#[test]
fn pre_commit_refuses_out_of_scope_in_one_line_and_no_verify_skips_it() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &["--expires-in", "8h"]);
    let (ok, out) = e.commit(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 1\n",
        &[],
    );
    assert!(!ok, "out-of-scope commit was made");
    let line = out.lines().find(|l| l.contains("refused")).unwrap();
    assert!(
        line.contains("claude #3") && line.contains("billing/charge.py") && line.contains("api/"),
        "{out}"
    );
    // The hook is a convenience: --no-verify skips it ...
    let (ok, out) = e.commit(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 2\n",
        &["--no-verify"],
    );
    assert!(ok, "{out}");
    // ... and the server check still refuses the commit.
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1);
    assert_eq!(statuses(&j), ["refused"]);
    let s = j["summary"].as_str().unwrap();
    assert!(
        s.contains("claude #3 may not change billing/charge.py") && s.contains("api/"),
        "{s}"
    );
}

#[test]
fn claude_code_hook_blocks_the_edit_before_it_happens() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &[]);
    let settings = std::fs::read_to_string(wt.join(".claude/settings.local.json")).unwrap();
    assert!(
        settings.contains("guard claude-code") && settings.contains("PreToolUse"),
        "{settings}"
    );
    // Not committed by accident.
    let st = e.git(&wt, &["status", "--porcelain"]);
    assert!(!st.contains(".claude"), "{st}");
    let call = |p: &Path| {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "cwd": wt.display().to_string(),
            "tool_input": { "file_path": p.display().to_string(), "old_string": "a", "new_string": "b" }
        })
        .to_string()
    };
    let o = e.run(
        &wt,
        TENUN,
        &["guard", "claude-code"],
        Some(&call(&wt.join("billing/charge.py"))),
    );
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("billing/charge.py") && err.contains("api/"),
        "{err}"
    );
    let o = e.run(
        &wt,
        TENUN,
        &["guard", "claude-code"],
        Some(&call(&wt.join("api/new_file.py"))),
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Relative path resolved against cwd; a file outside any repo is ignored.
    let rel = serde_json::json!({"tool_name":"Write","cwd": wt.display().to_string(),"tool_input":{"file_path":"billing/x.py"}}).to_string();
    assert_eq!(
        e.run(&wt, TENUN, &["guard", "claude-code"], Some(&rel))
            .status
            .code(),
        Some(2)
    );
    let outside = serde_json::json!({"tool_name":"Write","tool_input":{"file_path": e.path("elsewhere/x.py").display().to_string()}}).to_string();
    assert_eq!(
        e.run(&wt, TENUN, &["guard", "claude-code"], Some(&outside))
            .status
            .code(),
        Some(0)
    );
    // `..` cannot walk out of the scope.
    let sneaky = wt.join("api/../billing/charge.py");
    assert_eq!(
        e.run(&wt, TENUN, &["guard", "claude-code"], Some(&call(&sneaky)))
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn pre_push_refuses_commits_made_with_no_verify() {
    let e = Env::new();
    e.init_trust();
    let bare = e.path("origin.git");
    e.git(
        e.tmp.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    e.git(
        &e.repo,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    e.git(&e.repo, &["push", "-q", "origin", "main"]);
    let wt = e.agent("claude #3", "api/", &[]);
    e.git(&e.repo, &["push", "-q", "origin", "refs/tenun/trust"]);
    let (ok, _) = e.commit(&wt, "billing/charge.py", "x = 1\n", &["--no-verify"]);
    assert!(ok);
    let (ok, o, er) = e.git_full(&wt, &["push", "origin", "HEAD:refs/heads/agent"]);
    assert!(!ok, "push went through: {o}{er}");
    assert!(
        er.contains("push refused") && er.contains("billing/charge.py"),
        "{er}"
    );
    // An in-scope branch pushes fine.
    e.git(&wt, &["reset", "-q", "--hard", "main"]);
    let (ok, _) = e.commit(&wt, "api/routes.py", "y = 2\n", &[]);
    assert!(ok);
    let (ok, o, er) = e.git_full(&wt, &["push", "origin", "HEAD:refs/heads/agent2"]);
    assert!(ok, "{o}{er}");
}

#[test]
fn install_keeps_an_existing_hook_and_runs_it_first() {
    let e = Env::new();
    let hook = e.repo.join(".git/hooks/pre-commit");
    std::fs::write(&hook, "#!/bin/sh\necho mine-ran >&2\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    e.init_trust();
    assert!(e.repo.join(".git/hooks/pre-commit.pre-tenun").exists());
    let (ok, out) = e.commit(&e.repo, "x.txt", "x", &[]);
    assert!(ok, "{out}");
    let (_, _, err) = {
        e.write(&e.repo, "y.txt", "y");
        e.git(&e.repo, &["add", "y.txt"]);
        e.git_full(&e.repo, &["commit", "-m", "y"])
    };
    assert!(err.contains("mine-ran"), "{err}");
}

// ----------------------------------------------------------------

#[test]
fn verify_judges_expiry_at_push_time_not_commit_date() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("codex #1", "api/", &["--expires-in", "1h"]);
    // The agent backdates its commit; it does not matter.
    let out = Command::new("git")
        .args(["commit", "--allow-empty", "-q", "-m", "x"])
        .current_dir(&wt)
        .env("TENUN_HOME", &e.home)
        .env("HOME", &e.home)
        .env("GIT_CONFIG_GLOBAL", e.home.join("gitconfig"))
        .env("GIT_COMMITTER_DATE", "2020-01-01T00:00:00Z")
        .env("GIT_AUTHOR_DATE", "2020-01-01T00:00:00Z")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let now = now_s();
    let (code, j) = e.verify(&wt, "main..HEAD", &["--pushed-at", &now.to_string()]);
    assert_eq!(code, 0, "{j}");
    let later = (now + 2 * 3600).to_string();
    let (code, j) = e.verify(&wt, "main..HEAD", &["--pushed-at", &later]);
    assert_eq!(code, 1);
    assert!(
        j["commits"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("expired"),
        "{j}"
    );
    // Pushed before expiry, re-checked later with the original push time: still fine.
    let soon = (now + 60).to_string();
    assert_eq!(e.verify(&wt, "main..HEAD", &["--pushed-at", &soon]).0, 0);
}

#[test]
fn revocation_keeps_history_the_revoker_saw_and_refuses_the_rest() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("cursor #13", "api/", &[]);
    let (ok, _) = e.commit(&wt, "api/routes.py", "a = 1\n", &[]);
    assert!(ok);
    let a = e.git(&wt, &["rev-parse", "HEAD"]);
    // A person merges A into main, then revokes the grant (keeps main).
    let base = e.git(&e.repo, &["rev-parse", "main"]);
    e.git(&e.repo, &["merge", "-q", "--ff-only", &a]);
    // main's tip is A, signed by the agent being revoked: keeping it needs
    // an explicit --keep-anyway (the owner reviewed and merged A).
    let (code, _, err) = e.tenun_full(&e.repo, &["revoke", "cursor #13", "--keep", "main"]);
    assert_ne!(code, 0);
    assert!(err.contains("--keep-anyway"), "{err}");
    e.tenun(
        &e.repo,
        &["revoke", "cursor #13", "--keep", "main", "--keep-anyway"],
    );
    // The agent keeps working with its key: the hook stops it ...
    let (ok, out) = e.commit(&wt, "api/routes.py", "a = 2\n", &[]);
    assert!(!ok && out.contains("revoked"), "{out}");
    // ... and if it skips the hook, verify refuses B but not A.
    let (ok, _) = e.commit(&wt, "api/routes.py", "a = 3\n", &["--no-verify"]);
    assert!(ok);
    let (code, j) = e.verify(&wt, &format!("{base}..HEAD"), &[]);
    assert_eq!(code, 1);
    assert_eq!(statuses(&j), ["ok", "refused"], "{j}");
    assert!(j["commits"][1]["reason"]
        .as_str()
        .unwrap()
        .contains("revoked"));
}

#[test]
fn a_change_cannot_make_itself_root_and_unsigned_work_needs_approval() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("wide agent", "**", &[]);
    // The agent edits the trust file (even with scope everything): refused.
    let cfg = std::fs::read_to_string(wt.join(".tenun-trust.json")).unwrap();
    let (ok, out) = e.commit(&wt, ".tenun-trust.json", &cfg.replace("dana", "evil"), &[]);
    assert!(!ok && out.contains("only a root key"), "{out}");
    let (ok, _) = e.commit(
        &wt,
        ".tenun-trust.json",
        &cfg.replace("dana", "evil"),
        &["--no-verify"],
    );
    assert!(ok);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1);
    assert!(j["commits"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("only a root key"));
    // An unsigned commit (a person, or an agent that does not sign) needs approval.
    e.git(&e.repo, &["checkout", "-q", "-b", "human"]);
    let (ok, _) = e.commit(&e.repo, "billing/charge.py", "z = 1\n", &[]);
    assert!(ok);
    let (code, j) = e.verify(&e.repo, "main..human", &[]);
    assert_eq!(code, 1);
    assert_eq!(statuses(&j), ["needs-approval"]);
    let (code, j) = e.verify(&e.repo, "main..human", &["--approved"]);
    assert_eq!(code, 0, "{j}");
}

#[test]
fn bad_signatures_and_trust_from_the_base_not_the_head() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &[]);
    let (ok, _) = e.commit(&wt, "api/routes.py", "q = 1\n", &[]);
    assert!(ok);
    // Re-create the signed commit with an edited message: signature breaks.
    let raw = e
        .run(&wt, "git", &["cat-file", "commit", "HEAD"], None)
        .stdout;
    let text = String::from_utf8(raw)
        .unwrap()
        .replace("edit api/routes.py", "edit api/routes.py!");
    let f = e.path("c.txt");
    std::fs::write(&f, text).unwrap();
    let forged = e.git(
        &wt,
        &["hash-object", "-t", "commit", "-w", f.to_str().unwrap()],
    );
    let (code, j) = e.verify(&wt, &format!("main..{forged}"), &[]);
    assert_eq!(code, 1);
    assert_eq!(j["commits"][0]["signer_kind"], "bad-signature", "{j}");
    // The human-readable table.
    let table = e.tenun_full(&wt, &["verify", "main..HEAD"]);
    assert_eq!(table.0, 0);
    assert!(
        table.1.contains("COMMIT") && table.1.contains("claude #3"),
        "{}",
        table.1
    );
}

#[test]
fn delegation_needs_delegate_and_cannot_widen() {
    let e = Env::new();
    e.init_trust();
    let lead = e.agent("lead", "api/", &["--delegate", "--expires-in", "8h"]);
    let lead_key = e.git(&lead, &["config", "user.signingkey"]);
    // The lead delegates api/v2/ to a helper: OK.
    let ws = e.path("wt-helper").display().to_string();
    e.tenun(
        &e.repo,
        &[
            "agent",
            "new",
            "--label",
            "helper",
            "--scope",
            "api/v2/",
            "--expires-in",
            "1h",
            "--as",
            &lead_key,
            "--worktree",
            &ws,
        ],
    );
    let helper = PathBuf::from(&ws);
    let (ok, out) = e.commit(&helper, "api/v2/x.py", "x = 1\n", &[]);
    assert!(ok, "{out}");
    assert_eq!(e.verify(&helper, "main..HEAD", &[]).0, 0);
    // It may not grant wider than its own scope.
    let (code, _, err) = e.tenun_full(
        &e.repo,
        &[
            "agent", "new", "--label", "h2", "--scope", "billing/", "--as", &lead_key,
        ],
    );
    assert_ne!(code, 0);
    assert!(err.contains("delegate"), "{err}");
    // Revoking the lead cuts the helper too (keeps nothing).
    e.tenun(&e.repo, &["trust", "revoke", "lead", "--keep-none"]);
    let (code, j) = e.verify(&helper, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
}
