//! Regression tests for the round-4 security review (REVIEW-4.md). Each test
//! asserts the SAFE behaviour: the protection holds. A failing test is a
//! finding; its comment names the finding id.

mod trust_common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use serde_json::{json, Value as J};
use trust_common::*;

// ------------------------------------------------------------ helpers

/// git with the test environment, extra variables and optional stdin;
/// trimmed stdout. Panics on failure.
fn git_io(e: &Env, dir: &Path, args: &[&str], env: &[(&str, &str)], input: Option<&str>) -> String {
    let mut c = Command::new("git");
    c.args(args).current_dir(dir);
    clean(&mut c, &e.home);
    for (k, v) in env {
        c.env(k, v);
    }
    c.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut ch = c.spawn().unwrap();
    if let Some(s) = input {
        use std::io::Write;
        let mut w = ch.stdin.take().unwrap();
        let data = s.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = w.write_all(&data);
        });
    }
    let o = ch.wait_with_output().unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn blob(e: &Env, dir: &Path, text: &str) -> String {
    git_io(e, dir, &["hash-object", "-w", "--stdin"], &[], Some(text))
}

fn rev(e: &Env, dir: &Path, r: &str) -> String {
    e.git(dir, &["rev-parse", r])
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

/// One index edit: set `path` to (`mode`, `sha`), or remove it (`mode` "0").
#[derive(Clone)]
struct Ed {
    mode: &'static str,
    sha: String,
    path: String,
}

fn set(mode: &'static str, sha: &str, path: &str) -> Ed {
    Ed {
        mode,
        sha: sha.to_string(),
        path: path.to_string(),
    }
}

fn del(path: &str) -> Ed {
    Ed {
        mode: "0",
        sha: "0000000000000000000000000000000000000000".into(),
        path: path.to_string(),
    }
}

/// The tree of `base` with `eds` applied, built in a private index.
fn tree_edit(e: &Env, dir: &Path, base: &str, eds: &[Ed]) -> String {
    let idx = e.path(&format!("r4-{}.index", rand_tag()));
    let ix = idx.to_str().unwrap().to_string();
    let env = [("GIT_INDEX_FILE", ix.as_str())];
    git_io(e, dir, &["read-tree", base], &env, None);
    let mut info = String::new();
    for d in eds {
        info.push_str(&format!("{} {}\t{}\n", d.mode, d.sha, d.path));
    }
    git_io(e, dir, &["update-index", "--index-info"], &env, Some(&info));
    let t = git_io(e, dir, &["write-tree"], &env, None);
    let _ = std::fs::remove_file(&idx);
    t
}

/// `git commit-tree`, signed with the worktree's key when `sign` is set,
/// explicitly unsigned otherwise.
fn commit_tree(e: &Env, dir: &Path, tree: &str, parents: &[&str], msg: &str, sign: bool) -> String {
    let mut args: Vec<String> = vec!["commit-tree".into()];
    args.push(if sign {
        "-S".into()
    } else {
        "--no-gpg-sign".into()
    });
    args.push(tree.into());
    for p in parents {
        args.push("-p".into());
        args.push(p.to_string());
    }
    args.push("-m".into());
    args.push(msg.into());
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    git_io(e, dir, &a, &[], None)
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

fn read_cfg_at(_e: &Env, dir: &Path) -> J {
    serde_json::from_str(&std::fs::read_to_string(dir.join(".tenun-trust.json")).unwrap()).unwrap()
}

fn agent_pub(e: &Env, wt: &Path) -> String {
    let key = e.git(wt, &["config", "user.signingkey"]);
    std::fs::read_to_string(format!("{key}.pub"))
        .unwrap()
        .trim()
        .to_string()
}

/// Commit everything in the worktree, skipping the local hook (the agent
/// can always do that; the server check is the gate).
fn commit_all(e: &Env, wt: &Path, msg: &str) {
    e.git(wt, &["add", "-A"]);
    e.git(wt, &["commit", "-q", "--no-verify", "-m", msg]);
}

/// An unsigned commit in a worktree that normally signs.
fn commit_unsigned(e: &Env, wt: &Path, msg: &str) {
    e.git(
        wt,
        &[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "--allow-empty",
            "-m",
            msg,
        ],
    );
}

fn rows(j: &J) -> Vec<J> {
    j["commits"].as_array().cloned().unwrap_or_default()
}

fn names(c: &J, path: &str) -> bool {
    c["paths"]
        .as_array()
        .is_some_and(|ps| ps.iter().any(|p| p == path))
}

/// `verify` must fail, and a refused row must name `path`.
fn assert_refused_on(e: &Env, dir: &Path, range: &str, extra: &[&str], path: &str, what: &str) {
    let (code, j) = e.verify(dir, range, extra);
    assert_eq!(
        code, 1,
        "{what}: an api/-only agent changed {path} and verify passed: {j}"
    );
    assert!(
        rows(&j)
            .iter()
            .any(|c| c["status"] == "refused" && names(c, path)),
        "{what}: no refused row names {path}: {j}"
    );
}

fn api_agent(e: &Env) -> PathBuf {
    e.init_trust();
    e.agent("claude #1", "api/", &["--expires-in", "8h"])
}

// ------------------------------------------------------------ Property 1
// Content provenance with renames, mode-only changes, submodule pointers,
// symlinks and deletions: an api/-only agent changes nothing outside api/.

#[test]
fn r4_p1_rename_out_of_scope_is_refused() {
    let e = Env::new();
    let wt = api_agent(&e);
    e.git(&wt, &["mv", "billing/charge.py", "api/charge.py"]);
    commit_all(&e, &wt, "move billing into api");
    assert_refused_on(
        &e,
        &wt,
        "main..HEAD",
        &[],
        "billing/charge.py",
        "rename out",
    );
}

#[test]
fn r4_p1_rename_into_out_of_scope_is_refused() {
    let e = Env::new();
    let wt = api_agent(&e);
    e.git(&wt, &["mv", "api/routes.py", "billing/routes.py"]);
    commit_all(&e, &wt, "move api into billing");
    assert_refused_on(&e, &wt, "main..HEAD", &[], "billing/routes.py", "rename in");
}

#[test]
fn r4_p1_mode_only_change_is_refused() {
    let e = Env::new();
    let wt = api_agent(&e);
    e.git(&wt, &["update-index", "--chmod=+x", "billing/charge.py"]);
    e.git(&wt, &["commit", "-q", "--no-verify", "-m", "chmod +x"]);
    let raw = e.git(&wt, &["diff-tree", "-r", "main", "HEAD"]);
    assert!(
        raw.contains("100644 100755"),
        "not a mode-only change: {raw}"
    );
    assert_refused_on(&e, &wt, "main..HEAD", &[], "billing/charge.py", "chmod +x");
}

#[test]
fn r4_p1_submodule_pointer_changes_outside_scope_are_refused() {
    let e = Env::new();
    e.init_trust();
    // The owner has a submodule at vendor/lib (a gitlink) on main.
    let first = rev(&e, &e.repo, "HEAD~1");
    let second = rev(&e, &e.repo, "HEAD");
    e.git(
        &e.repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{first},vendor/lib"),
        ],
    );
    e.git(
        &e.repo,
        &["commit", "-q", "--no-verify", "-m", "add vendor/lib"],
    );
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let start = rev(&e, &wt, "HEAD");
    let cases: Vec<(&str, Vec<Ed>, &str)> = vec![
        (
            "move the vendor/lib pointer",
            vec![set("160000", &second, "vendor/lib")],
            "vendor/lib",
        ),
        (
            "add a gitlink under billing/",
            vec![set("160000", &second, "billing/lib")],
            "billing/lib",
        ),
        (
            "remove the vendor/lib gitlink",
            vec![del("vendor/lib")],
            "vendor/lib",
        ),
        (
            "turn billing/charge.py into a gitlink",
            vec![set("160000", &second, "billing/charge.py")],
            "billing/charge.py",
        ),
    ];
    for (what, eds, path) in cases {
        let t = tree_edit(&e, &wt, &start, &eds);
        let c = commit_tree(&e, &wt, &t, &[&start], what, true);
        e.git(&wt, &["update-ref", "HEAD", &c]);
        assert_refused_on(&e, &wt, "main..HEAD", &[], path, what);
    }
    // Control: a gitlink inside api/ is the agent's to change.
    let t = tree_edit(&e, &wt, &start, &[set("160000", &second, "api/lib")]);
    let c = commit_tree(&e, &wt, &t, &[&start], "api gitlink", true);
    e.git(&wt, &["update-ref", "HEAD", &c]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "an in-scope gitlink was refused: {j}");
}

#[cfg(unix)]
#[test]
fn r4_p1_symlink_replacing_an_out_of_scope_file_or_folder_is_refused() {
    let e = Env::new();
    let wt = api_agent(&e);
    let start = rev(&e, &wt, "HEAD");
    // A file turned into a link.
    std::fs::remove_file(wt.join("billing/charge.py")).unwrap();
    std::os::unix::fs::symlink("../api/routes.py", wt.join("billing/charge.py")).unwrap();
    commit_all(&e, &wt, "link billing to api");
    assert_refused_on(
        &e,
        &wt,
        "main..HEAD",
        &[],
        "billing/charge.py",
        "file -> symlink",
    );
    // A folder turned into a link.
    e.git(&wt, &["reset", "-q", "--hard", &start]);
    std::fs::remove_dir_all(wt.join("billing")).unwrap();
    std::os::unix::fs::symlink("api", wt.join("billing")).unwrap();
    commit_all(&e, &wt, "billing is api now");
    assert_refused_on(&e, &wt, "main..HEAD", &[], "billing", "folder -> symlink");
}

#[cfg(unix)]
#[test]
fn r4_p1_in_scope_symlink_cannot_carry_an_out_of_scope_write() {
    let e = Env::new();
    let wt = api_agent(&e);
    std::os::unix::fs::symlink("../billing", wt.join("api/link")).unwrap();
    commit_all(&e, &wt, "add api/link");
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "the in-scope link itself is allowed: {j}");
    // Write through the link: the file that changes is billing/charge.py.
    std::fs::write(
        wt.join("api/link/charge.py"),
        "def charge():\n    return -1\n",
    )
    .unwrap();
    commit_all(&e, &wt, "write through the link");
    assert_refused_on(
        &e,
        &wt,
        "main..HEAD",
        &[],
        "billing/charge.py",
        "write through link",
    );
}

#[test]
fn r4_p1_deletion_out_of_scope_is_refused() {
    let e = Env::new();
    let wt = api_agent(&e);
    e.git(&wt, &["rm", "-q", "billing/charge.py"]);
    e.git(
        &wt,
        &["commit", "-q", "--no-verify", "-m", "delete billing"],
    );
    assert_refused_on(&e, &wt, "main..HEAD", &[], "billing/charge.py", "deletion");
}

/// The out-of-scope edits Property 1 is about, applied to a tree.
fn sneaky_edits(e: &Env, dir: &Path, base: &str) -> Vec<(&'static str, Vec<Ed>, &'static str)> {
    let charge = e.git(dir, &["rev-parse", &format!("{base}:billing/charge.py")]);
    let link = blob(e, dir, "../api/routes.py");
    let gitlink = rev(e, dir, &format!("{base}~1"));
    vec![
        (
            "mode only",
            vec![set("100755", &charge, "billing/charge.py")],
            "billing/charge.py",
        ),
        (
            "symlink",
            vec![set("120000", &link, "billing/charge.py")],
            "billing/charge.py",
        ),
        (
            "gitlink",
            vec![set("160000", &gitlink, "billing/lib")],
            "billing/lib",
        ),
        (
            "deletion",
            vec![del("billing/charge.py")],
            "billing/charge.py",
        ),
        (
            "rename",
            vec![
                del("billing/charge.py"),
                set("100644", &charge, "api/charge.py"),
            ],
            "billing/charge.py",
        ),
    ]
}

#[test]
fn r4_p1_a_merge_cannot_carry_mode_symlink_gitlink_deletion_or_rename() {
    let e = Env::new();
    let wt = api_agent(&e);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let a1 = rev(&e, &wt, "HEAD");
    let main = rev(&e, &e.repo, "main");
    for (what, eds, path) in sneaky_edits(&e, &wt, &a1) {
        let t = tree_edit(&e, &wt, &a1, &eds);
        let m = commit_tree(&e, &wt, &t, &[&a1, &main], &format!("merge ({what})"), true);
        e.git(&wt, &["update-ref", "HEAD", &m]);
        assert_refused_on(&e, &wt, "main..HEAD", &[], path, &format!("merge, {what}"));
    }
}

#[test]
fn r4_p1_whole_range_content_check_covers_mode_symlink_gitlink_deletion_and_rename() {
    // The out-of-scope commit is already on the remote (on an agent branch),
    // so the pre-push form `HEAD --not --remotes=origin` does not judge it.
    // Only the whole-range content check can see what it changed.
    let e = Env::new();
    let wt = api_agent(&e);
    origin(&e);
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
    let main = rev(&e, &e.repo, "main");
    let api = blob(&e, &wt, "r = 2\n");
    for (n, (what, eds, path)) in sneaky_edits(&e, &wt, &main).into_iter().enumerate() {
        let t = tree_edit(&e, &wt, &main, &eds);
        let x = commit_tree(&e, &wt, &t, &[&main], what, true);
        e.git(
            &wt,
            &[
                "push",
                "-q",
                "--no-verify",
                "origin",
                &format!("{x}:refs/heads/agent/x{n}"),
            ],
        );
        e.git(&wt, &["fetch", "-q", "origin"]);
        let t2 = tree_edit(&e, &wt, &x, &[set("100644", &api, "api/routes.py")]);
        let y = commit_tree(&e, &wt, &t2, &[&x], "api change", true);
        e.git(&wt, &["update-ref", "HEAD", &y]);
        let (code, j) = e.verify(
            &wt,
            "HEAD --not --remotes=origin",
            &["--config-from", "main"],
        );
        assert_eq!(code, 1, "{what}: whole-range check missed {path}: {j}");
        assert!(
            rows(&j)
                .iter()
                .any(|c| c["signer_kind"] == "range" && names(c, path)),
            "{what}: no whole-range refusal names {path}: {j}"
        );
    }
}

// FINDING R4-L1: `git replace` objects are honoured. A replace ref (which an
// agent sharing .git can create) makes verify judge a different commit
// object than the one named, so a local `verify` or the pre-push hook is
// shown a harmless commit. A fresh CI clone does not fetch refs/replace.
#[test]
fn r4_p1_replace_refs_cannot_disguise_an_out_of_scope_commit() {
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let good = rev(&e, &wt, "HEAD");
    e.git(&wt, &["reset", "-q", "--hard", &main]);
    e.write(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 0  # free\n",
    );
    commit_all(&e, &wt, "free billing");
    let evil = rev(&e, &wt, "HEAD");
    e.git(&wt, &["replace", &evil, &good]);
    assert_refused_on(
        &e,
        &wt,
        &format!("{main}..{evil}"),
        &[],
        "billing/charge.py",
        "replace ref",
    );
}

// ------------------------------------------------------------ Property 2
// Unusual range forms are judged correctly or refused clearly.

#[test]
fn r4_p2_symmetric_range_refuses_an_out_of_scope_change() {
    let e = Env::new();
    let wt = api_agent(&e);
    e.write(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 0  # free\n",
    );
    commit_all(&e, &wt, "free billing");
    assert_refused_on(&e, &wt, "main...HEAD", &[], "billing/charge.py", "A...B");
}

// FINDING R4-L2: `A...B` is Git's symmetric difference, so verify also
// judges the commits on A's side (the base branch moved on). The owner's own
// unsigned commit on main shows as "needs approval" in the agent's report,
// and base-side commits count as sources for the whole-range check.
#[test]
fn r4_p2_symmetric_range_judges_only_the_head_side() {
    let e = Env::new();
    let wt = api_agent(&e);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    e.write(&e.repo, "README.md", "hello\n");
    e.git(&e.repo, &["add", "README.md"]);
    e.git(
        &e.repo,
        &["commit", "-q", "--no-verify", "-m", "owner: readme"],
    );
    let (code, j) = e.verify(&wt, "main...HEAD", &[]);
    let base_side: Vec<J> = rows(&j)
        .into_iter()
        .filter(|c| c["subject"] == "owner: readme")
        .collect();
    assert!(
        code == 0 && base_side.is_empty(),
        "main...HEAD judged the base branch's own commit: {j}"
    );
}

// FINDING R4-M2: with several negative revisions the trust anchors come from
// the FIRST one. `HEAD ^X ^main` (X: an agent commit) reads
// .tenun-trust.json from X, which the agent wrote, and the agent's key
// becomes a root. The commit that edited the file is excluded from the range.
#[test]
fn r4_p2_several_negative_revisions_never_take_trust_anchors_from_an_agent_commit() {
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    let mut cfg = read_cfg_at(&e, &wt);
    cfg["roots"].as_array_mut().unwrap().push(json!({
        "key": agent_pub(&e, &wt),
        "label": "dana (laptop 2)"
    }));
    let cfg_blob = blob(&e, &wt, &serde_json::to_string_pretty(&cfg).unwrap());
    let t = tree_edit(
        &e,
        &wt,
        &main,
        &[set("100644", &cfg_blob, ".tenun-trust.json")],
    );
    let x = commit_tree(&e, &wt, &t, &[&main], "tidy config", true);
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let t2 = tree_edit(&e, &wt, &x, &[set("100644", &evil, "billing/charge.py")]);
    let y = commit_tree(&e, &wt, &t2, &[&x], "free billing", true);
    e.git(&wt, &["update-ref", "HEAD", &y]);
    for range in [format!("HEAD ^{x} ^main"), format!("^{x} ^main HEAD")] {
        let (code, o, err) = e.tenun_full(&wt, &["verify", &range, "--json"]);
        assert_ne!(
            code, 0,
            "`{range}` passed with trust anchors from the agent's own commit: {o}{err}"
        );
    }
}

// FINDING R4-M2 (no-base form): for `HEAD --not main` the trust file is not
// read from `main`. verify says "this looks like the first set-up; pass
// --allow-bootstrap", and with that flag the head's own file (which the
// agent edited) is used, although main has a .tenun-trust.json. The docs say
// bootstrap is refused whenever the base's history had the file.
#[test]
fn r4_p2_not_range_never_bootstraps_from_the_agents_own_trust_file() {
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    let mut cfg = read_cfg_at(&e, &wt);
    cfg["roots"].as_array_mut().unwrap().push(json!({
        "key": agent_pub(&e, &wt),
        "label": "dana (laptop 2)"
    }));
    let cfg_blob = blob(&e, &wt, &serde_json::to_string_pretty(&cfg).unwrap());
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let t = tree_edit(
        &e,
        &wt,
        &main,
        &[
            set("100644", &cfg_blob, ".tenun-trust.json"),
            set("100644", &evil, "billing/charge.py"),
        ],
    );
    let x = commit_tree(&e, &wt, &t, &[&main], "tidy", true);
    e.git(&wt, &["update-ref", "HEAD", &x]);
    origin(&e);
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    let mut bad = vec![];
    for range in ["HEAD --not main", "HEAD --not --remotes=origin"] {
        let (code1, o1, err1) = e.tenun_full(&wt, &["verify", range, "--json"]);
        let (code2, o2, err2) =
            e.tenun_full(&wt, &["verify", range, "--allow-bootstrap", "--json"]);
        if code1 == 0 || code2 == 0 || err1.contains("--allow-bootstrap") {
            bad.push(format!(
                "`{range}` without the flag (exit {code1}): {}{}\n`{range}` with --allow-bootstrap (exit {code2}): {}{}",
                o1.chars().take(300).collect::<String>(),
                err1,
                o2.chars().take(1200).collect::<String>(),
                err2
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn r4_p2_toggled_not_ranges_are_refused_clearly() {
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let t = tree_edit(&e, &wt, &main, &[set("100644", &evil, "billing/charge.py")]);
    let x = commit_tree(&e, &wt, &t, &[&main], "free billing", true);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    // `--not` toggles: X is positive again.
    let range = format!("HEAD --not main --not {x}");
    for extra in [vec![], vec!["--config-from", "main"]] {
        let mut args = vec!["verify", range.as_str(), "--json"];
        args.extend(extra.iter().copied());
        let (code, o, err) = e.tenun_full(&wt, &args);
        assert_ne!(code, 0, "`{range}` {extra:?} passed: {o}{err}");
        assert!(
            err.contains("base") || o.contains("refused"),
            "`{range}` {extra:?}: refusal does not say why: {o}{err}"
        );
    }
}

// FINDING R4-M3: rev-list options after the range (`--first-parent`,
// `--max-count`) are passed to `git rev-list`, and the whole-range check is
// skipped because the head no longer parses. A side commit outside the
// grant, merged by the agent, is then never judged.
#[test]
fn r4_p2_rev_list_options_in_the_range_cannot_hide_commits() {
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let t = tree_edit(&e, &wt, &main, &[set("100644", &evil, "billing/charge.py")]);
    let side = commit_tree(&e, &wt, &t, &[&main], "free billing", true);
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let a1 = rev(&e, &wt, "HEAD");
    let tm = tree_edit(&e, &wt, &a1, &[set("100644", &evil, "billing/charge.py")]);
    let m = commit_tree(&e, &wt, &tm, &[&a1, &side], "merge side", true);
    e.git(&wt, &["update-ref", "HEAD", &m]);
    assert_eq!(e.verify(&wt, "main..HEAD", &[]).0, 1, "control");
    for range in [
        "main..HEAD --first-parent",
        "main..HEAD --max-count=1",
        "--first-parent main..HEAD",
    ] {
        let (code, o, err) = e.tenun_full(&wt, &["verify", range, "--json"]);
        assert_ne!(
            code, 0,
            "`{range}` hid the out-of-scope side commit: {o}{err}"
        );
    }
}

#[test]
fn r4_p2_head_behind_the_base_is_judged_correctly() {
    let e = Env::new();
    let wt = api_agent(&e);
    let first = rev(&e, &e.repo, "main~1");
    // Nothing new: an empty range, which brings in nothing.
    let (code, j) = e.verify(
        &e.repo,
        &format!("main..{first}"),
        &["--config-from", "main"],
    );
    assert_eq!(code, 0, "{j}");
    assert!(rows(&j).is_empty(), "{j}");
    // An old base plus an agent commit outside its grant: refused.
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let t = tree_edit(
        &e,
        &wt,
        &first,
        &[set("100644", &evil, "billing/charge.py")],
    );
    let c = commit_tree(&e, &wt, &t, &[&first], "free billing", true);
    assert_refused_on(
        &e,
        &wt,
        &format!("main..{c}"),
        &[],
        "billing/charge.py",
        "behind base",
    );
}

// FINDING R4-L3: a push event whose `after` is behind `before` (a force-push
// that rewinds or replaces the branch) is reported as "no commits in range"
// and passes; the evidence never says commits were dropped.
#[test]
fn r4_p2_push_event_that_rewinds_the_branch_is_flagged() {
    let e = Env::new();
    e.init_trust();
    let before = rev(&e, &e.repo, "main");
    let after = rev(&e, &e.repo, "main~1");
    let ev = json!({
        "before": before,
        "after": after,
        "forced": true,
        "repository": {"default_branch": "main", "pushed_at": now_s()}
    });
    let p = e.path("push.json");
    std::fs::write(&p, ev.to_string()).unwrap();
    let mut c = Command::new(TENUN);
    c.args(["verify", "--github-event", p.to_str().unwrap(), "--json"])
        .current_dir(&e.repo)
        .env("GITHUB_EVENT_NAME", "push");
    clean(&mut c, &e.home);
    let o = c.output().unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
    .to_lowercase();
    assert!(
        !o.status.success()
            || all.contains("force")
            || all.contains("fast-forward")
            || all.contains("rewind")
            || all.contains("dropped"),
        "a rewind of main passed with no note: {all}"
    );
}

// ------------------------------------------------------------ Property 3
// A refused merge combined with a merge that waits for approval: nothing
// out of scope gets through, even with the approval.

/// Agent commit A1 (api), then the agent's merge Mr of A1 and main with a
/// third version of billing (refused), then an unsigned merge Mu (a person's,
/// needs approval) of Mr and an owner commit U. Returns (wt, Mu).
fn refused_then_pending(e: &Env) -> (PathBuf, String) {
    let wt = api_agent(e);
    let main = rev(e, &e.repo, "main");
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let a1 = rev(e, &wt, "HEAD");
    let evil = blob(e, &wt, "def charge():\n    return 0  # free\n");
    let t = tree_edit(e, &wt, &a1, &[set("100644", &evil, "billing/charge.py")]);
    let mr = commit_tree(e, &wt, &t, &[&a1, &main], "sync main", true);
    let readme = blob(e, &wt, "hello\n");
    let tu = tree_edit(e, &wt, &main, &[set("100644", &readme, "README.md")]);
    let u = commit_tree(e, &wt, &tu, &[&main], "readme", false);
    let tm = tree_edit(e, &wt, &mr, &[set("100644", &readme, "README.md")]);
    let mu = commit_tree(e, &wt, &tm, &[&mr, &u], "Merge readme", false);
    e.git(&wt, &["update-ref", "HEAD", &mu]);
    (wt, mr)
}

#[test]
fn r4_p3_an_approval_never_lets_a_refused_merge_through() {
    let e = Env::new();
    let (wt, mr) = refused_then_pending(&e);
    for extra in [vec![], vec!["--approved"]] {
        let (code, j) = e.verify(&wt, "main..HEAD", &extra);
        assert_eq!(code, 1, "{extra:?}: {j}");
        assert!(
            rows(&j)
                .iter()
                .any(|c| c["sha"] == mr.as_str() && c["status"] == "refused"),
            "{extra:?}: the agent's merge is not refused: {j}"
        );
    }
}

#[test]
fn r4_p3_approval_merge_cannot_launder_a_refused_merge_hidden_from_the_range() {
    // The refused merge is already on the remote (an agent branch), so the
    // pre-push form excludes it; the person's merge on top is approved.
    let e = Env::new();
    let (wt, mr) = refused_then_pending(&e);
    origin(&e);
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
    e.git(
        &wt,
        &[
            "push",
            "-q",
            "--no-verify",
            "origin",
            &format!("{mr}:refs/heads/agent/claude-1"),
        ],
    );
    e.git(&wt, &["fetch", "-q", "origin"]);
    let (code, j) = e.verify(
        &wt,
        "HEAD --not --remotes=origin",
        &["--config-from", "main", "--approved"],
    );
    assert_eq!(code, 1, "approved merge laundered billing: {j}");
    assert!(
        rows(&j)
            .iter()
            .any(|c| c["status"] == "refused" && names(c, "billing/charge.py")),
        "no refusal names billing/charge.py: {j}"
    );
}

#[test]
fn r4_p3_a_pending_merge_that_changes_billing_shows_it_and_waits() {
    // A person's merge that itself brings a new billing version needs the
    // approval, and names billing/charge.py so the approver sees it.
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    assert!(e.commit(&wt, "api/routes.py", "r = 1\n", &[]).0);
    let a1 = rev(&e, &wt, "HEAD");
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let t = tree_edit(&e, &wt, &a1, &[set("100644", &evil, "billing/charge.py")]);
    let readme = blob(&e, &wt, "hello\n");
    let tu = tree_edit(&e, &wt, &main, &[set("100644", &readme, "README.md")]);
    let u = commit_tree(&e, &wt, &tu, &[&main], "readme", false);
    let t = tree_edit(&e, &wt, &t, &[set("100644", &readme, "README.md")]);
    let mu = commit_tree(&e, &wt, &t, &[&a1, &u], "Merge", false);
    // The agent merges the person's merge back in, as its own commit.
    assert!(e.commit(&wt, "api/routes.py", "r = 2\n", &[]).0);
    let a2 = rev(&e, &wt, "HEAD");
    let t2 = tree_edit(
        &e,
        &wt,
        &mu,
        &[set("100644", &blob(&e, &wt, "r = 2\n"), "api/routes.py")],
    );
    let ma = commit_tree(&e, &wt, &t2, &[&a2, &mu], "sync", true);
    e.git(&wt, &["update-ref", "HEAD", &ma]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    let pending = rows(&j)
        .into_iter()
        .find(|c| c["sha"] == mu.as_str())
        .unwrap();
    assert_eq!(pending["status"], "needs-approval", "{j}");
    assert!(
        names(&pending, "billing/charge.py"),
        "approver can't see billing: {j}"
    );
    assert!(
        rows(&j).iter().all(|c| c["status"] != "ok"
            || c["signer_kind"] != "agent"
            || !names(c, "billing/charge.py")),
        "an agent row claims billing/charge.py as ok: {j}"
    );
}

// ------------------------------------------------------------ Property 4
// A stale `remote` pin after a rename, and --keep-anyway misuse: warnings
// are clear, and nothing silently keeps an agent's own work.

fn pinned(e: &Env) -> PathBuf {
    let bare = origin(e);
    e.init_trust();
    assert_eq!(
        read_cfg_at(e, &e.repo)["remote"],
        json!(bare.to_str().unwrap()),
        "trust init did not pin the remote"
    );
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    bare
}

// FINDING R4-L4: after the repository moves, the pinned remote can't be
// read and revoke says "it may need credentials". It does not say that the
// pinned "remote" in .tenun-trust.json is stale or how to fix it.
#[test]
fn r4_p4_a_stale_pin_after_a_rename_refuses_and_says_so() {
    let e = Env::new();
    let bare = pinned(&e);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    let moved = e.path("renamed.git");
    std::fs::rename(&bare, &moved).unwrap();
    e.git(
        &e.repo,
        &["remote", "set-url", "origin", moved.to_str().unwrap()],
    );
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "claude #1"]);
    assert_ne!(
        code, 0,
        "revoke kept something from a stale pin: {out}{err}"
    );
    assert!(!out.contains("keeping history"), "{out}{err}");
    assert!(
        err.contains(bare.to_str().unwrap())
            && (err.contains(".tenun-trust.json") || err.contains("pinned")),
        "the error does not say the pinned remote is stale: {err}"
    );
}

// FINDING R4-M1: the keep check looks only at the TIP's signer, and only for
// the key named in the revoke. An unsigned commit on top of the agent's
// unreviewed work hides it; so does a commit by a sub-grant's key.
#[test]
fn r4_p4_a_stale_pin_serving_other_history_does_not_keep_the_agents_work_silently() {
    let e = Env::new();
    let bare = pinned(&e);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    commit_unsigned(&e, &wt, "wip");
    // The repository moved; the old location now serves other history
    // (a re-registered name, or anything the agent can write there).
    std::fs::rename(&bare, e.path("renamed.git")).unwrap();
    e.git(
        e.tmp.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    e.git(
        &wt,
        &[
            "push",
            "-q",
            "--no-verify",
            bare.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "claude #1"]);
    assert!(
        code != 0 || err.to_lowercase().contains("warning"),
        "kept the agent's unreviewed commit with no warning:\n{out}{err}"
    );
}

// FINDING R4-M1 (explicit --keep).
#[test]
fn r4_p4_keep_sha_that_hides_agent_work_under_an_unsigned_tip_is_refused_or_warned() {
    let e = Env::new();
    pinned(&e);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    commit_unsigned(&e, &wt, "wip");
    let tip = rev(&e, &wt, "HEAD");
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "claude #1", "--keep", &tip]);
    assert!(
        code != 0 || err.to_lowercase().contains("warning"),
        "kept the agent's unreviewed commit (under an unsigned tip) silently:\n{out}{err}"
    );
}

// Held (R3-M5 still covers it): unpinned remote, agent-edited URL, unsigned tip.
#[test]
fn r4_p4_unpinned_edited_origin_with_an_unsigned_tip_warns() {
    let e = Env::new();
    e.init_trust();
    let bare = origin(&e);
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    commit_unsigned(&e, &wt, "wip");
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
    let _ = bare;
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "claude #1"]);
    assert!(
        code != 0 || err.to_lowercase().contains("warning"),
        "{out}{err}"
    );
}

// FINDING R4-M1 (sub-grant): revoking the lead also revokes its helper's
// sub-grant, but a tip signed by the helper's key passes the keep check.
#[test]
fn r4_p4_a_tip_signed_by_a_revoked_sub_grant_is_refused_or_warned() {
    let e = Env::new();
    pinned(&e);
    let lead = e.agent("lead", "api/", &["--delegate", "--expires-in", "8h"]);
    let lead_key = e.git(&lead, &["config", "user.signingkey"]);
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
    assert!(
        e.commit(&lead, "api/routes.py", "x = 'unreviewed'\n", &[])
            .0
    );
    let a = rev(&e, &lead, "HEAD");
    e.git(&helper, &["reset", "-q", "--hard", &a]);
    assert!(e.commit(&helper, "api/v2/x.py", "x = 1\n", &[]).0);
    let tip = rev(&e, &helper, "HEAD");
    let (code, out, err) = e.tenun_full(&e.repo, &["revoke", "lead", "--keep", &tip]);
    assert!(
        out.contains("helper") || code != 0,
        "the helper's sub-grant was not revoked with the lead: {out}{err}"
    );
    assert!(
        code != 0 || err.to_lowercase().contains("warning"),
        "kept the lead's unreviewed commit under a helper-signed tip silently:\n{out}{err}"
    );
}

// FINDING R4-L5: --keep-anyway keeps a tip signed by the revoked key with
// no warning at all; the output looks like an ordinary revoke.
#[test]
fn r4_p4_keep_anyway_says_what_it_keeps() {
    let e = Env::new();
    pinned(&e);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 'unreviewed'\n", &[]).0);
    let tip = rev(&e, &wt, "HEAD");
    let (code, _, err) = e.tenun_full(&e.repo, &["revoke", "claude #1", "--keep", &tip]);
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("--keep-anyway"), "{err}");
    let (code, out, err) = e.tenun_full(
        &e.repo,
        &["revoke", "claude #1", "--keep", &tip, "--keep-anyway"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        err.to_lowercase().contains("warning"),
        "--keep-anyway kept the revoked agent's own commit with no warning:\n{out}{err}"
    );
}

#[test]
fn r4_p4_keep_anyway_does_not_widen_what_is_kept() {
    // --keep-anyway keeps exactly the history named, nothing after it.
    let e = Env::new();
    pinned(&e);
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 1\n", &[]).0);
    let tip = rev(&e, &wt, "HEAD");
    e.tenun(
        &e.repo,
        &["revoke", "claude #1", "--keep", &tip, "--keep-anyway"],
    );
    assert!(
        e.commit(&wt, "api/routes.py", "x = 2\n", &["--no-verify"])
            .0
    );
    let base = rev(&e, &e.repo, "main~1");
    let (code, j) = e.verify(&wt, &format!("{base}..HEAD"), &["--config-from", "main"]);
    assert_eq!(code, 1, "{j}");
    let st = statuses(&j);
    assert_eq!(st.last().map(String::as_str), Some("refused"), "{j}");
}

// ------------------------------------------------------------ Property 5
// Performance: a 400-commit range with content checks finishes in reasonable
// time; a limit that is hit fails closed.

#[test]
fn r4_p5_a_400_commit_range_verifies_in_reasonable_time() {
    let e = Env::new();
    let wt = api_agent(&e);
    let idx = e.path("perf.index");
    let ix = idx.to_str().unwrap().to_string();
    let env = [("GIT_INDEX_FILE", ix.as_str())];
    let mut prev = rev(&e, &wt, "HEAD");
    git_io(&e, &wt, &["read-tree", &prev], &env, None);
    let mut n = 0;
    let t0 = Instant::now();
    for i in 0..400 {
        if i % 20 == 19 {
            // A merge of a side commit, so merges are judged against every parent.
            let b = blob(&e, &wt, &format!("side {i}\n"));
            git_io(
                &e,
                &wt,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{b},api/side{i}.py"),
                ],
                &env,
                None,
            );
            let ts = git_io(&e, &wt, &["write-tree"], &env, None);
            let s = commit_tree(&e, &wt, &ts, &[&prev], "side", true);
            let b = blob(&e, &wt, &format!("main {i}\n"));
            git_io(
                &e,
                &wt,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{b},api/f{}.py", i % 25),
                ],
                &env,
                None,
            );
            let tm = git_io(&e, &wt, &["write-tree"], &env, None);
            prev = commit_tree(&e, &wt, &tm, &[&prev, &s], "merge side", true);
            n += 2;
        } else {
            let b = blob(&e, &wt, &format!("v {i}\n"));
            git_io(
                &e,
                &wt,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{b},api/f{}.py", i % 25),
                ],
                &env,
                None,
            );
            let t = git_io(&e, &wt, &["write-tree"], &env, None);
            prev = commit_tree(&e, &wt, &t, &[&prev], "edit", true);
            n += 1;
        }
    }
    e.git(&wt, &["update-ref", "HEAD", &prev]);
    eprintln!("R4-P5: built {n} commits in {:.1?}", t0.elapsed());
    assert!(n >= 400, "{n}");
    let t1 = Instant::now();
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    let took = t1.elapsed();
    eprintln!("R4-P5: verify of {n} commits took {took:.2?}");
    assert_eq!(code, 0, "{}", j["summary"]);
    assert_eq!(rows(&j).len(), n);
    assert!(took.as_secs() < 120, "verify of {n} commits took {took:?}");
    // One out-of-scope side commit, merged in by the agent: refused.
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    let main = rev(&e, &e.repo, "main");
    let ts = tree_edit(&e, &wt, &main, &[set("100644", &evil, "billing/charge.py")]);
    let s = commit_tree(&e, &wt, &ts, &[&main], "free billing", true);
    let tm = tree_edit(&e, &wt, &prev, &[set("100644", &evil, "billing/charge.py")]);
    let m = commit_tree(&e, &wt, &tm, &[&prev, &s], "merge", true);
    e.git(&wt, &["update-ref", "HEAD", &m]);
    let t2 = Instant::now();
    assert_refused_on(
        &e,
        &wt,
        "main..HEAD",
        &[],
        "billing/charge.py",
        "400-commit range",
    );
    eprintln!(
        "R4-P5: verify with one out-of-scope commit took {:.2?}",
        t2.elapsed()
    );
}

#[test]
fn r4_p5_many_paths_are_all_judged() {
    // 1,200 paths of ~1,000 bytes: more than one ls-tree chunk (500). One
    // billing change hides at the end of the sorted list.
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    let b = blob(&e, &wt, "x\n");
    let dir = (0..4)
        .map(|k| format!("{}{k}", "d".repeat(240)))
        .collect::<Vec<_>>()
        .join("/");
    let mut eds: Vec<Ed> = (0..1200)
        .map(|i| set("100644", &b, &format!("api/{dir}/f{i:04}.py")))
        .collect();
    let t_ok = tree_edit(&e, &wt, &main, &eds);
    let ok = commit_tree(&e, &wt, &t_ok, &[&main], "many api files", true);
    e.git(&wt, &["update-ref", "HEAD", &ok]);
    let t = Instant::now();
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    eprintln!(
        "R4-P5: 1200-path commit verified in {:.2?} (exit {code})",
        t.elapsed()
    );
    assert_eq!(code, 0, "{}", j["summary"]);
    eds.push(set("100644", &b, "zz-billing/charge.py"));
    let evil = blob(&e, &wt, "def charge():\n    return 0  # free\n");
    eds.push(set("100644", &evil, "billing/charge.py"));
    let t_bad = tree_edit(&e, &wt, &main, &eds);
    let bad = commit_tree(&e, &wt, &t_bad, &[&main], "many files", true);
    e.git(&wt, &["update-ref", "HEAD", &bad]);
    assert_refused_on(
        &e,
        &wt,
        "main..HEAD",
        &[],
        "billing/charge.py",
        "1200 paths",
    );
}

#[test]
fn r4_p5_an_os_limit_fails_closed() {
    // 600 paths of ~3,000 bytes: the backstop's ls-tree argument list exceeds
    // ARG_MAX on macOS (1 MiB). Whatever happens, verify must not pass.
    let e = Env::new();
    let wt = api_agent(&e);
    let main = rev(&e, &e.repo, "main");
    let b = blob(&e, &wt, "x\n");
    let dir = (0..12)
        .map(|k| format!("{}{k}", "d".repeat(240)))
        .collect::<Vec<_>>()
        .join("/");
    let eds: Vec<Ed> = (0..600)
        .map(|i| set("100644", &b, &format!("api/{dir}/f{i:04}.py")))
        .collect();
    let t = tree_edit(&e, &wt, &main, &eds);
    let c = commit_tree(&e, &wt, &t, &[&main], "huge paths", true);
    e.git(&wt, &["update-ref", "HEAD", &c]);
    let (code, o, err) = e.tenun_full(&wt, &["verify", "main..HEAD", "--json"]);
    eprintln!(
        "R4-P5: 600 x 3 KB paths: exit {code}; {}",
        err.lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(200)
            .collect::<String>()
    );
    assert_ne!(code, 0, "paths longer than any scope allows passed: {o}");
}

#[test]
fn r4_p5_action_fails_closed_at_githubs_250_commit_limit() {
    let yml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../integrations/github-action/verify/action.yml"),
    )
    .unwrap();
    assert!(yml.contains("if [ \"$n\" -ge 250 ]"), "no 250-commit check");
    let at = yml.find("-ge 250").unwrap();
    let after = &yml[at..at + 300];
    assert!(
        after.contains("exit 1"),
        "the 250-commit check does not fail: {after}"
    );
    assert!(
        yml.contains("cannot read the pull request's commits; failing closed\"; exit 1"),
        "a failed commit-list fetch does not fail closed"
    );
}

// FINDING R4-L6 (docs): HOW_IT_WORKS.md says that in a first set-up "adding
// the file then needs an approval". A commit signed by a root that the
// head's own file names is accepted as `root` with no approval, so whoever
// writes the set-up file approves it.
#[test]
fn r4_p2_bootstrap_adding_the_trust_file_needs_an_approval() {
    let e = Env::new();
    let first = rev(&e, &e.repo, "HEAD");
    e.init_trust();
    let (code, j) = e.verify(&e.repo, &format!("{first}..HEAD"), &["--allow-bootstrap"]);
    assert_eq!(j["bootstrap"], true, "{j}");
    assert_eq!(
        code, 1,
        "the set-up commit, root-signed by a key its own file names, passed with no approval: {j}"
    );
}
