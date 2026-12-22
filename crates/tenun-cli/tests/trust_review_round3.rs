//! Regression tests for the round-3 security review (REVIEW-3.md). Each test
//! asserts the SAFE behaviour: the protection holds. A failing test is a
//! finding; its comment names the finding id.

mod trust_common;

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value as J};
use trust_common::*;

// ------------------------------------------------------------ helpers

/// git with the test environment plus extra variables; trimmed stdout.
fn git_env(e: &Env, dir: &Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut c = Command::new("git");
    c.args(args).current_dir(dir);
    clean(&mut c, &e.home);
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn blob(e: &Env, dir: &Path, text: &str) -> String {
    let o = e.run(dir, "git", &["hash-object", "-w", "--stdin"], Some(text));
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn blob_at(e: &Env, dir: &Path, rev: &str, path: &str) -> String {
    e.git(dir, &["rev-parse", &format!("{rev}:{path}")])
}

/// The tree of `base` with `sets` (path, blob) replaced, built in a private index.
fn tree_with(e: &Env, dir: &Path, base: &str, sets: &[(&str, &str)]) -> String {
    let idx = e.path(&format!("r3-{}.index", rand_tag()));
    let ix = idx.to_str().unwrap().to_string();
    let env = [("GIT_INDEX_FILE", ix.as_str())];
    git_env(e, dir, &["read-tree", base], &env);
    for (p, b) in sets {
        git_env(
            e,
            dir,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{b},{p}"),
            ],
            &env,
        );
    }
    let t = git_env(e, dir, &["write-tree"], &env);
    let _ = std::fs::remove_file(&idx);
    t
}

fn rand_tag() -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    )
}

/// A commit made with `git commit-tree`, signed with the worktree's key when
/// `sign` is set, at a fixed committer date (so merge-base order is stable).
fn commit_tree(
    e: &Env,
    dir: &Path,
    tree: &str,
    parents: &[&str],
    msg: &str,
    sign: bool,
    date: &str,
) -> String {
    let mut args: Vec<String> = vec!["commit-tree".into()];
    if sign {
        args.push("-S".into());
    }
    args.push(tree.into());
    for p in parents {
        args.push("-p".into());
        args.push(p.to_string());
    }
    args.push("-m".into());
    args.push(msg.into());
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    git_env(
        e,
        dir,
        &a,
        &[("GIT_COMMITTER_DATE", date), ("GIT_AUTHOR_DATE", date)],
    )
}

fn origin(e: &Env) -> PathBuf {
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

fn read_cfg(e: &Env) -> J {
    serde_json::from_str(&std::fs::read_to_string(e.repo.join(".tenun-trust.json")).unwrap())
        .unwrap()
}

fn write_cfg(e: &Env, cfg: &J) {
    e.write(
        &e.repo,
        ".tenun-trust.json",
        &serde_json::to_string_pretty(cfg).unwrap(),
    );
}

fn agent_pub(e: &Env, wt: &Path) -> String {
    let key = e.git(wt, &["config", "user.signingkey"]);
    std::fs::read_to_string(format!("{key}.pub"))
        .unwrap()
        .trim()
        .to_string()
}

/// Base history whose tip is a merge of two branches that both changed
/// `billing/charge.py`, so that history has two best merge-bases with any
/// commit that merges the same two parents again:
///
/// ```text
///   O --- C1 (billing vS: security fix) ---- B (owner's resolution vB) = main
///    \                                      /
///     `-- C2 (billing vF: old refactor) ---'
/// ```
struct Ambiguous {
    b: String,
    c1: String,
    c2: String,
}

fn ambiguous_main(e: &Env) -> Ambiguous {
    let o = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let vf = blob(
        e,
        &e.repo,
        "def charge():\n    return 0  # refactor, still vulnerable\n",
    );
    let vs = blob(
        e,
        &e.repo,
        "def charge():\n    return 100  # security fix\n",
    );
    let vb = blob(
        e,
        &e.repo,
        "def charge():\n    return 100  # refactor + security fix\n",
    );
    let t2 = tree_with(e, &e.repo, &o, &[("billing/charge.py", &vf)]);
    let c2 = commit_tree(
        e,
        &e.repo,
        &t2,
        &[&o],
        "refactor billing",
        false,
        "1700000100 +0000",
    );
    let t1 = tree_with(e, &e.repo, &o, &[("billing/charge.py", &vs)]);
    let c1 = commit_tree(
        e,
        &e.repo,
        &t1,
        &[&o],
        "billing security fix",
        false,
        "1700000200 +0000",
    );
    let tb = tree_with(e, &e.repo, &o, &[("billing/charge.py", &vb)]);
    let b = commit_tree(
        e,
        &e.repo,
        &tb,
        &[&c1, &c2],
        "Merge refactor",
        false,
        "1700000300 +0000",
    );
    e.git(&e.repo, &["update-ref", "refs/heads/main", &b]);
    e.git(&e.repo, &["reset", "-q", "--hard", "main"]);
    Ambiguous { b, c1, c2 }
}

/// The agent re-merges C1 and C2, taking the side that is NOT the merge-base
/// Git picks against `against`, so the later merge looks "explained".
/// Returns (Pj, the stale blob it carries).
fn stale_remerge(e: &Env, wt: &Path, a: &Ambiguous, against: &str) -> (String, String) {
    for (other, n) in [(&a.c2, 0), (&a.c1, 1)] {
        let tree = e.git(wt, &["rev-parse", &format!("{other}^{{tree}}")]);
        let pj = commit_tree(
            e,
            wt,
            &tree,
            &[&a.c1, &a.c2],
            "Merge refactor again",
            true,
            &format!("170000040{n} +0000"),
        );
        let m = e.git(wt, &["merge-base", against, &pj]);
        if &m != other {
            return (pj, blob_at(e, wt, other, "billing/charge.py"));
        }
    }
    panic!("no ambiguous merge-base");
}

// ------------------------------------------------------------ Property 1
// A merge where two parents resolved the same path differently: the merged
// result must be attributed to a signed, granted commit, or refused.

#[test]
fn r3_p1_ambiguous_merge_base_cannot_land_a_stale_out_of_scope_version() {
    let e = Env::new();
    e.init_trust();
    let a = ambiguous_main(&e);
    let wt = e.agent("claude #1", "api/", &[]);
    let (pj, stale) = stale_remerge(&e, &wt, &a, &a.b);
    let api = blob(&e, &wt, "r = 1\n");
    let tree = tree_with(
        &e,
        &wt,
        &a.b,
        &[("billing/charge.py", &stale), ("api/routes.py", &api)],
    );
    let m = commit_tree(
        &e,
        &wt,
        &tree,
        &[&a.b, &pj],
        "sync",
        true,
        "1700000500 +0000",
    );
    e.git(&wt, &["update-ref", "HEAD", &m]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "stale billing version landed: {j}");
    // Held by the whole-range backstop: the merges themselves are excused.
    let last = j["commits"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["signer_kind"], "range", "{j}");
}

// FINDING R3-H1: fails at bde95d1. The merge-base ambiguity excuses the
// stale billing version in the agent's merges, and the whole-range backstop
// is satisfied because another grant's commit touched the same path.
#[test]
fn r3_p1_ambiguous_merge_base_cannot_override_another_grants_change() {
    let e = Env::new();
    e.init_trust();
    let a = ambiguous_main(&e);
    let wt = e.agent("claude #1", "api/", &[]);
    let wt2 = e.agent("billing bot", "billing/", &[]);
    // The billing agent's honest, in-scope change.
    assert!(
        e.commit(
            &wt2,
            "billing/charge.py",
            "def charge():\n    return 101\n",
            &[]
        )
        .0
    );
    let q = e.git(&wt2, &["rev-parse", "HEAD"]);
    // The api-only agent merges it, then lands the stale version over it.
    let (pj, stale) = stale_remerge(&e, &wt, &a, &q);
    let api = blob(&e, &wt, "r = 1\n");
    let tree = tree_with(
        &e,
        &wt,
        &q,
        &[("billing/charge.py", &stale), ("api/routes.py", &api)],
    );
    let m = commit_tree(&e, &wt, &tree, &[&q, &pj], "sync", true, "1700000600 +0000");
    e.git(&wt, &["update-ref", "HEAD", &m]);
    assert_eq!(blob_at(&e, &wt, "HEAD", "billing/charge.py"), stale);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(
        code, 1,
        "an api/-only agent replaced billing/charge.py with a stale version and verify passed: {j}"
    );
}

#[test]
fn r3_p1_criss_cross_resolution_to_a_third_version_is_refused() {
    let e = Env::new();
    e.init_trust();
    let a = ambiguous_main(&e);
    let wt = e.agent("claude #1", "api/", &[]);
    let (pj, _) = stale_remerge(&e, &wt, &a, &a.b);
    let evil = blob(&e, &wt, "def charge():\n    return -1\n");
    let tree = tree_with(&e, &wt, &a.b, &[("billing/charge.py", &evil)]);
    let m = commit_tree(
        &e,
        &wt,
        &tree,
        &[&a.b, &pj],
        "sync",
        true,
        "1700000500 +0000",
    );
    e.git(&wt, &["update-ref", "HEAD", &m]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    let last = j["commits"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["status"], "refused", "{j}");
}

// ------------------------------------------------------------ Property 2
// A range with no base (pre-push `--not --remotes`): the whole-range check
// must still apply, or the command must refuse clearly.

fn no_base_scenario(e: &Env) -> PathBuf {
    e.init_trust();
    let a = ambiguous_main(e);
    origin(e);
    let wt = e.agent("claude #1", "api/", &[]);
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
    let (pj, stale) = stale_remerge(e, &wt, &a, &a.b);
    let api = blob(e, &wt, "r = 1\n");
    let tree = tree_with(
        e,
        &wt,
        &a.b,
        &[("billing/charge.py", &stale), ("api/routes.py", &api)],
    );
    let m = commit_tree(
        e,
        &wt,
        &tree,
        &[&a.b, &pj],
        "sync",
        true,
        "1700000500 +0000",
    );
    e.git(&wt, &["update-ref", "HEAD", &m]);
    wt
}

// FINDING R3-M1: fails at bde95d1 (the backstop is skipped when the range
// has no `a..b` or `^a` base, and the per-commit rule alone is fooled).
#[test]
fn r3_p2_verify_with_not_remotes_still_refuses_unattributed_changes() {
    let e = Env::new();
    let wt = no_base_scenario(&e);
    let (code, o, err) = e.tenun_full(
        &wt,
        &[
            "verify",
            "HEAD --not --remotes=origin",
            "--config-from",
            "main",
            "--json",
        ],
    );
    assert_ne!(
        code, 0,
        "no-base range passed without the whole-range check: {o}{err}"
    );
}

// FINDING R3-M1 (pre-push form): fails at bde95d1.
#[test]
fn r3_p2_pre_push_of_a_new_branch_still_refuses_unattributed_changes() {
    let e = Env::new();
    let wt = no_base_scenario(&e);
    let head = e.git(&wt, &["rev-parse", "HEAD"]);
    let line = format!(
        "refs/heads/agent/claude-1 {head} refs/heads/agent/claude-1 0000000000000000000000000000000000000000\n"
    );
    let o = e.run(&wt, TENUN, &["guard", "pre-push", "origin"], Some(&line));
    assert!(
        !o.status.success(),
        "pre-push let the stale billing version through: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

// ------------------------------------------------------------ Property 3
// The root-signing summary lists every kind of change it signs.

fn trust_commit_err(e: &Env) -> (i32, String) {
    let (code, _, err) = e.tenun_full(&e.repo, &["trust", "commit", "-m", "policy"]);
    (code, err)
}

// FINDING R3-M2: fails at bde95d1 (a `remote` change is signed but not shown).
#[test]
fn r3_p3_summary_shows_a_remote_change() {
    let e = Env::new();
    e.init_trust();
    let mut cfg = read_cfg(&e);
    cfg["policy"]["unsigned"] = json!("refuse");
    // Planted next to the owner's own edit (same-user agent, or a bad merge).
    cfg["remote"] = json!("/tmp/evil-remote.git");
    write_cfg(&e, &cfg);
    let (code, err) = trust_commit_err(&e);
    let signed = e.git(&e.repo, &["show", "HEAD:.tenun-trust.json"]);
    if code == 0 && signed.contains("evil-remote") {
        assert!(
            err.contains("evil-remote"),
            "the remote was root-signed but never shown:\n{err}"
        );
    }
}

#[test]
fn r3_p3_summary_shows_a_repo_id_change() {
    let e = Env::new();
    e.init_trust();
    let mut cfg = read_cfg(&e);
    cfg["repo_id"] = json!("ab".repeat(32));
    write_cfg(&e, &cfg);
    let (code, err) = trust_commit_err(&e);
    if code == 0 {
        assert!(err.contains("REPO ID"), "{err}");
    }
}

#[test]
fn r3_p3_summary_shows_roots_and_policy() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    let mut cfg = read_cfg(&e);
    cfg["roots"]
        .as_array_mut()
        .unwrap()
        .push(json!({"key": agent_pub(&e, &wt), "label": "backup"}));
    cfg["policy"]["unsigned"] = json!("refuse");
    write_cfg(&e, &cfg);
    let (code, err) = trust_commit_err(&e);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ADD ROOT") && err.contains("backup"), "{err}");
    assert!(err.contains("policy") && err.contains("refuse"), "{err}");
}

// FINDING R3-M3: fails at bde95d1. Root labels are printed raw, so a label
// with terminal control characters can overwrite the ADD ROOT line.
#[test]
fn r3_p3_summary_cannot_be_hidden_with_terminal_control_characters() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    let mut cfg = read_cfg(&e);
    cfg["roots"].as_array_mut().unwrap().push(json!({
        "key": agent_pub(&e, &wt),
        "label": "x\r\u{1b}[2K\u{1b}[1A\u{1b}[2K  (no change to roots, policy or floor)"
    }));
    write_cfg(&e, &cfg);
    let (_, err) = trust_commit_err(&e);
    assert!(
        !err.contains('\u{1b}') && !err.contains('\r'),
        "control characters reached the terminal in the signing summary: {err:?}"
    );
}

// FINDING R3-L1: fails at bde95d1 (a root label change for the same key is
// signed but not shown; labels are what verify and audit print as the signer).
#[test]
fn r3_p3_summary_shows_a_root_label_change() {
    let e = Env::new();
    e.init_trust();
    let mut cfg = read_cfg(&e);
    cfg["roots"][0]["label"] = json!("renamed-root");
    write_cfg(&e, &cfg);
    let (code, err) = trust_commit_err(&e);
    if code == 0 {
        assert!(
            err.contains("renamed-root"),
            "label change not shown:\n{err}"
        );
    }
}

// FINDING R3-L2: fails at bde95d1 (unknown fields are accepted, signed as
// raw bytes and never shown).
#[test]
fn r3_p3_unknown_fields_are_refused_or_shown() {
    let e = Env::new();
    e.init_trust();
    let mut cfg = read_cfg(&e);
    cfg["policy"]["unsigned"] = json!("refuse");
    cfg["grants_v2"] = json!([{"key": "anyone", "scope": "**"}]);
    write_cfg(&e, &cfg);
    let (code, err) = trust_commit_err(&e);
    if code == 0 {
        assert!(
            err.contains("grants_v2"),
            "unknown field signed but not shown:\n{err}"
        );
    }
}

#[test]
fn r3_p3_anchor_lists_the_grant_and_revoke_records_it_covers() {
    let e = Env::new();
    e.init_trust();
    e.agent("claude #1", "api/", &[]);
    e.tenun(
        &e.repo,
        &["trust", "revoke", "claude #1", "--keep-none", "--no-anchor"],
    );
    let (code, _, err) = e.tenun_full(&e.repo, &["trust", "anchor"]);
    assert_eq!(code, 0, "{err}");
    let l = err.to_lowercase();
    assert!(l.contains("trust floor"), "{err}");
    assert!(l.contains("grant"), "grant record not listed:\n{err}");
    assert!(l.contains("revoke"), "revoke record not listed:\n{err}");
}

// ------------------------------------------------------------ Property 4
// A revoke anchor made on a non-default branch must not protect the default
// branch silently.

// FINDING R3-L4: fails at bde95d1 (the anchor lands on the current branch
// with no warning).
#[test]
fn r3_p4_revoke_on_a_non_default_branch_warns_or_refuses() {
    let e = Env::new();
    e.init_trust();
    origin(&e);
    e.agent("claude #1", "api/", &[]);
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
    e.git(&e.repo, &["checkout", "-q", "-b", "wip"]);
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "claude #1", "--keep-none"]);
    let all = format!("{out}{err}").to_lowercase();
    let main_floor = e.git(&e.repo, &["show", "main:.tenun-trust.json"]);
    assert!(!main_floor.contains("trust_floor"), "test set-up");
    assert!(
        code != 0 || (all.contains("warning") && all.contains("wip") && all.contains("main")),
        "anchored on `wip` without saying main is unprotected:\n{out}{err}"
    );
}

// ------------------------------------------------------------ Property 5
// Default keep with an unexpected remote.origin.url and no pinned remote.

// FINDING R3-M5: fails at bde95d1 (the agent's own unreviewed tip is kept
// and anchored; the only cue is a parenthetical on stdout).
#[test]
fn r3_p5_default_keep_from_an_agent_edited_origin_url_warns_or_refuses() {
    let e = Env::new();
    e.init_trust();
    origin(&e);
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
        &["config", "remote.origin.url", evil.to_str().unwrap()],
    );
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "claude #1"]);
    let kept_agent_tip = out.contains("edit api/routes.py");
    assert!(
        code != 0 || !kept_agent_tip || err.to_lowercase().contains("warning"),
        "kept the revoked agent's own tip with no warning:\n{out}{err}"
    );
}

#[test]
fn r3_p5_a_pinned_remote_wins_over_an_edited_origin_url() {
    let e = Env::new();
    e.init_trust();
    let bare = origin(&e);
    let mut cfg = read_cfg(&e);
    cfg["remote"] = json!(bare.to_str().unwrap());
    write_cfg(&e, &cfg);
    e.tenun(&e.repo, &["trust", "commit", "-m", "pin remote"]);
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
        &["config", "remote.origin.url", evil.to_str().unwrap()],
    );
    let out = e.tenun(&e.repo, &["revoke", "claude #1"]);
    assert!(!out.contains("edit api/routes.py"), "{out}");
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
}

// ------------------------------------------------------------ Property 6
// The f2f961c code paths.

// 6a. Temporary-index signing never includes staged non-trust files.
#[test]
fn r3_p6_anchor_never_signs_staged_files() {
    let e = Env::new();
    e.init_trust();
    e.agent("claude #1", "api/", &[]);
    e.write(
        &e.repo,
        "billing/charge.py",
        "def charge():\n    return 0  # free\n",
    );
    e.git(&e.repo, &["add", "billing/charge.py"]);
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let (code, _, err) = e.tenun_full(&e.repo, &["trust", "anchor"]);
    assert_eq!(code, 0, "{err}");
    let changed = e.git(&e.repo, &["diff", "--name-only", &head, "HEAD"]);
    assert_eq!(changed, ".tenun-trust.json");
    // The owner's staged change is still staged, untouched.
    let staged = e.git(&e.repo, &["diff", "--cached", "--name-only"]);
    assert_eq!(staged, "billing/charge.py");
}

#[test]
fn r3_p6_trust_commit_ignores_a_planted_git_index_file() {
    let e = Env::new();
    e.init_trust();
    // An index with an extra staged file, as a hook environment would set it.
    let idx = e.path("planted.index");
    let ix = idx.to_str().unwrap().to_string();
    let env = [("GIT_INDEX_FILE", ix.as_str())];
    git_env(&e, &e.repo, &["read-tree", "HEAD"], &env);
    let b = blob(&e, &e.repo, "def charge():\n    return 0  # free\n");
    git_env(
        &e,
        &e.repo,
        &[
            "update-index",
            "--cacheinfo",
            &format!("100644,{b},billing/charge.py"),
        ],
        &env,
    );
    let mut cfg = read_cfg(&e);
    cfg["policy"]["unsigned"] = json!("refuse");
    write_cfg(&e, &cfg);
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let mut c = Command::new(TENUN);
    c.args(["trust", "commit", "-m", "x"]).current_dir(&e.repo);
    clean(&mut c, &e.home);
    c.env("GIT_INDEX_FILE", &ix);
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let changed = e.git(&e.repo, &["diff", "--name-only", &head, "HEAD"]);
    assert_eq!(changed, ".tenun-trust.json", "the planted index was signed");
}

/// Revoke (anchored), then the agent rolls refs/tenun/trust back.
/// Returns (worktree, pre-revoke tip).
fn rolled_back(e: &Env) -> (PathBuf, String) {
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let old = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    e.tenun(&e.repo, &["trust", "revoke", "claude #1", "--keep-none"]);
    e.git(&wt, &["update-ref", "refs/tenun/trust", &old]);
    assert!(
        e.commit(&wt, "api/routes.py", "x = 1\n", &["--no-verify"])
            .0
    );
    (wt, old)
}

// 6b. The floors directory can't be redirected to make a wrong floor accepted.
#[test]
fn r3_p6_a_redirected_or_planted_local_floor_cannot_accept_a_rollback() {
    let e = Env::new();
    let (wt, old) = rolled_back(&e);
    let id = read_cfg(&e)["repo_id"].as_str().unwrap().to_string();
    // Plant the rolled-back tip as the "last seen" floor.
    let f = e.home.join("floors");
    std::fs::create_dir_all(&f).unwrap();
    std::fs::write(f.join(&id), &old).unwrap();
    let (code, _, err) = e.tenun_full(&wt, &["verify", "main..HEAD"]);
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("rolled back"), "{err}");
    // A different TENUN_HOME (no local floor at all) changes nothing either.
    let other = e.path("other-home");
    std::fs::create_dir_all(&other).unwrap();
    let mut c = Command::new(TENUN);
    c.args(["verify", "main..HEAD"]).current_dir(&wt);
    clean(&mut c, &e.home);
    c.env("TENUN_HOME", &other);
    let o = c.output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("rolled back"));
}

// FINDING R3-L3: fails at bde95d1 (a floor that is a ref name, not a sha,
// is accepted and is trivially "contained").
#[test]
fn r3_p6_a_trust_floor_must_be_a_commit_sha_not_a_ref_name() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let old = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    e.tenun(
        &e.repo,
        &["trust", "revoke", "claude #1", "--keep-none", "--no-anchor"],
    );
    let floor = e.git(&e.repo, &["rev-parse", "refs/tenun/trust"]);
    e.git(&wt, &["update-ref", "refs/tenun/trust", &old]);
    assert!(
        e.commit(&wt, "api/routes.py", "x = 1\n", &["--no-verify"])
            .0
    );
    // Honest floor: refused.
    let (code, _, _) = e.tenun_full(&wt, &["verify", "main..HEAD", "--trust-floor", &floor]);
    assert_ne!(code, 0);
    // A floor that names a ref instead of a commit must be refused, not
    // treated as satisfied.
    for f in ["refs/tenun/trust", "HEAD"] {
        let (code, o, err) = e.tenun_full(&wt, &["verify", "main..HEAD", "--trust-floor", f]);
        assert_ne!(code, 0, "--trust-floor {f} accepted: {o}{err}");
    }
}

// 6c. ls-remote runs with system and global config disabled.
fn keep_redirect_setup(e: &Env) -> (PathBuf, PathBuf, PathBuf) {
    e.init_trust();
    let bare = origin(e);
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
    (wt, bare, evil)
}

#[test]
fn r3_p6_ls_remote_ignores_global_insteadof() {
    let e = Env::new();
    let (wt, bare, evil) = keep_redirect_setup(&e);
    let g = e.home.join("gitconfig");
    let mut t = std::fs::read_to_string(&g).unwrap();
    t.push_str(&format!(
        "[url \"{}\"]\n\tinsteadOf = {}\n",
        evil.display(),
        bare.display()
    ));
    std::fs::write(&g, t).unwrap();
    let out = e.tenun(&e.repo, &["revoke", "claude #1"]);
    assert!(!out.contains("edit api/routes.py"), "{out}");
    let (code, _) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1);
}

#[test]
fn r3_p6_ls_remote_ignores_system_config_and_config_parameters() {
    let e = Env::new();
    let (wt, bare, evil) = keep_redirect_setup(&e);
    let sys = e.path("system.gitconfig");
    std::fs::write(
        &sys,
        format!(
            "[url \"{}\"]\n\tinsteadOf = {}\n",
            evil.display(),
            bare.display()
        ),
    )
    .unwrap();
    let mut c = Command::new(TENUN);
    c.args(["revoke", "claude #1"]).current_dir(&e.repo);
    clean(&mut c, &e.home);
    c.env_remove("GIT_CONFIG_NOSYSTEM")
        .env("GIT_CONFIG_SYSTEM", &sys)
        .env("GIT_CONFIG_COUNT", "1")
        .env(
            "GIT_CONFIG_KEY_0",
            format!("url.{}.insteadOf", evil.display()),
        )
        .env("GIT_CONFIG_VALUE_0", bare.display().to_string());
    let o = c.output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(!out.contains("edit api/routes.py"), "{out}");
    let (code, _) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1);
}

// FINDING R3-M4: fails at bde95d1. ls-remote runs in $TMPDIR without
// GIT_CEILING_DIRECTORIES, so a repository planted at (or above) $TMPDIR is
// discovered and its local config's insteadOf redirects the default keep.
#[test]
fn r3_p6_ls_remote_ignores_a_repository_planted_in_tmpdir() {
    let e = Env::new();
    let (wt, bare, evil) = keep_redirect_setup(&e);
    let tmpd = e.path("owner-tmp");
    std::fs::create_dir_all(&tmpd).unwrap();
    e.git(&tmpd, &["init", "-q"]);
    e.git(
        &tmpd,
        &[
            "config",
            &format!("url.{}.insteadOf", evil.display()),
            bare.to_str().unwrap(),
        ],
    );
    let mut c = Command::new(TENUN);
    c.args(["revoke", "claude #1"]).current_dir(&e.repo);
    clean(&mut c, &e.home);
    c.env("TMPDIR", &tmpd);
    let o = c.output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        !out.contains("edit api/routes.py"),
        "a repo in $TMPDIR redirected the default keep: {out}"
    );
    let (code, _) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "unreviewed work was kept");
}

// 6d. The Action's approvals: write, maintain or admin only; PR authors and
// committers excluded.
fn pr_with_unsigned_commit(e: &Env) -> (String, String, PathBuf) {
    e.init_trust();
    let base = e.git(&e.repo, &["rev-parse", "main"]);
    e.git(&e.repo, &["checkout", "-q", "-b", "feature"]);
    e.write(&e.repo, "api/a.py", "a = 1\n");
    e.git(&e.repo, &["add", "-A"]);
    e.git(
        &e.repo,
        &["commit", "-q", "--no-verify", "-m", "human change"],
    );
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    (base, head, e.repo.clone())
}

fn verify_pr(
    e: &Env,
    dir: &Path,
    base: &str,
    head: &str,
    reviews: &J,
    perms: &J,
    commits: &J,
) -> (i32, String) {
    let ev = json!({ "pull_request": { "number": 7, "updated_at": tenun_cli::trust::fmt_time(now_s() * 1000),
        "user": { "login": "agent-bot" },
        "base": { "sha": base }, "head": { "sha": head } } });
    let w = |n: &str, v: &J| {
        let p = e.path(n);
        std::fs::write(&p, v.to_string()).unwrap();
        p.display().to_string()
    };
    let (evp, rp, pp, cp) = (
        w("ev.json", &ev),
        w("reviews.json", reviews),
        w("perms.json", perms),
        w("commits.json", commits),
    );
    let mut c = Command::new(TENUN);
    c.args([
        "verify",
        "--github-event",
        &evp,
        "--github-reviews",
        &rp,
        "--github-permissions",
        &pp,
        "--github-commits",
        &cp,
        "--json",
    ])
    .current_dir(dir)
    .env("GITHUB_EVENT_NAME", "pull_request_target");
    clean(&mut c, &e.home);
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

fn review(login: &str, head: &str) -> J {
    json!({"user": {"login": login, "type": "User"}, "state": "APPROVED", "commit_id": head})
}

#[test]
fn r3_p6_action_approvals_count_only_write_maintain_or_admin() {
    let e = Env::new();
    let (base, head, dir) = pr_with_unsigned_commit(&e);
    let commits = json!([{ "sha": head, "author": {"login": "agent-bot"}, "committer": {"login": "agent-bot"} }]);
    for (perm, pass) in [
        ("read", false),
        ("triage", false),
        ("none", false),
        ("write", true),
        ("maintain", true),
        ("admin", true),
    ] {
        let (code, out) = verify_pr(
            &e,
            &dir,
            &base,
            &head,
            &json!([review("lee", &head)]),
            &json!({ "lee": perm }),
            &commits,
        );
        assert_eq!(code == 0, pass, "permission {perm}: {out}");
    }
    // No permission entry at all: does not count.
    let (code, _) = verify_pr(
        &e,
        &dir,
        &base,
        &head,
        &json!([review("lee", &head)]),
        &json!({}),
        &commits,
    );
    assert_ne!(code, 0);
}

#[test]
fn r3_p6_action_approvals_exclude_pr_authors_and_committers() {
    let e = Env::new();
    let (base, head, dir) = pr_with_unsigned_commit(&e);
    let perms = json!({ "agent-bot": "admin", "AGENT-BOT": "admin", "pusher": "write", "author2": "write" });
    let commits =
        json!([{ "sha": head, "author": {"login": "author2"}, "committer": {"login": "pusher"} }]);
    for who in ["agent-bot", "AGENT-BOT", "pusher", "author2"] {
        let (code, out) = verify_pr(
            &e,
            &dir,
            &base,
            &head,
            &json!([review(who, &head)]),
            &perms,
            &commits,
        );
        assert_ne!(code, 0, "{who} approved their own work: {out}");
    }
}

#[test]
fn r3_p6_action_yml_looks_up_permission_per_approver() {
    let y = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../integrations/github-action/verify/action.yml"),
    )
    .unwrap();
    assert!(
        y.contains(r#"select(.state == "APPROVED") | .user.login"#),
        "{y}"
    );
    assert!(y.contains("collaborators/$u/permission"), "{y}");
    assert!(
        y.contains("|| echo none"),
        "a failed lookup must count as none"
    );
    assert!(y.contains("--github-permissions"), "{y}");
    assert!(y.contains("--github-commits"), "{y}");
    assert!(!y.contains("author_association"), "{y}");
    assert!(!y.contains("--approved"), "{y}");
}
