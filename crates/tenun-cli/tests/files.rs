//! End to end: every kind of file through `tenun` commit / checkout / sync / git.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tenun(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(TENUN)
        .args(args)
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tenun {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tenun-files-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

#[cfg(unix)]
fn set_exec(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = fs::metadata(p).unwrap().permissions();
    perm.set_mode(0o755);
    fs::set_permissions(p, perm).unwrap();
}

#[cfg(unix)]
fn is_exec(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).unwrap().permissions().mode() & 0o111 != 0
}

/// Every regular file under `root` (except `.tenun/`), with its bytes.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn go(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().to_string();
            if rel == ".tenun" || rel == ".weft" || rel == ".git" {
                continue;
            }
            if p.is_dir() {
                go(root, &p, out);
            } else {
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    go(root, root, &mut out);
    out.sort();
    out
}

fn png() -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
    v.extend((0..4000u32).map(|i| (i.wrapping_mul(2654435761u32) >> 13) as u8));
    v
}

const README: &str = "# App\n\nIntro.\n\n## Install\n\n```sh\n# a comment, not a heading\nmake\n```\n\n## Usage\n\nRun it.\n";

fn sample(root: &Path) {
    write(root, "README.md", README.as_bytes());
    write(
        root,
        "config/portfolio.json",
        b"{\n  \"apps\": [\"Slate\"]\n}\n",
    );
    write(
        root,
        "App/Info.plist",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<plist version=\"1.0\"><dict/></plist>",
    );
    write(
        root,
        "App/Assets.xcassets/AppIcon.appiconset/icon.png",
        &png(),
    );
    write(
        root,
        "App/Assets.xcassets/Contents.json",
        b"{\"info\":{\"author\":\"xcode\",\"version\":1}}\n",
    );
    write(root, "scripts/build.sh", b"#!/bin/sh\necho hi\n");
    write(root, "LICENSE", b"MIT\n");
    write(root, "src/app.py", b"def main():\n    return 1\n");
    write(root, ".gitignore", b"*.log\nsecrets/\n");
    write(root, "debug.log", b"ignored\n");
    write(root, "secrets/key.txt", b"ignored\n");
    write(root, "build/out.o", b"ignored by default\n");
    write(root, ".DS_Store", b"\0\0ignored");
    #[cfg(unix)]
    set_exec(&root.join("scripts/build.sh"));
}

#[test]
fn commit_wipe_checkout_is_byte_exact() {
    let d = tmp("exact");
    sample(&d);
    tenun(&d, &["init"]);
    // A file over the configured size limit is reported, not versioned.
    fs::write(d.join(".tenun/config"), "{\"max_file_size\": 100000}").unwrap();
    write(&d, "big.bin", &vec![7u8; 200_000]);
    let out = tenun(&d, &["commit", "-m", "everything"]);
    assert!(out.contains("big.bin not versioned: too large"), "{out}");
    let st = tenun(&d, &["status"]);
    assert!(
        st.contains("working tree: clean") && st.contains("big.bin: too large"),
        "{st}"
    );
    let before = tree(&d);
    // Delete every versioned file, then check out.
    for (p, _) in &before {
        if ![
            "debug.log",
            "secrets/key.txt",
            "build/out.o",
            ".DS_Store",
            "big.bin",
        ]
        .contains(&p.as_str())
        {
            fs::remove_file(d.join(p)).unwrap();
        }
    }
    // Deleted files are uncommitted edits: plain checkout refuses, --force restores.
    tenun(&d, &["checkout", "--force"]);
    assert_eq!(tree(&d), before);
    #[cfg(unix)]
    {
        assert!(is_exec(&d.join("scripts/build.sh")));
        assert!(!is_exec(&d.join("LICENSE")));
    }
    assert!(tenun(&d, &["status"]).contains("working tree: clean"));
    // Log labels.
    write(
        &d,
        "README.md",
        README.replace("Run it.", "Run it now.").as_bytes(),
    );
    write(&d, "config/portfolio.json", b"{}\n");
    let mut p = png();
    p[100] ^= 1;
    write(&d, "App/Assets.xcassets/AppIcon.appiconset/icon.png", &p);
    tenun(&d, &["commit", "-m", "edits"]);
    let log = tenun(&d, &["log", "-n", "5"]);
    assert!(log.contains("edited section 'Usage' in README.md"), "{log}");
    assert!(log.contains("updated config/portfolio.json"), "{log}");
    assert!(
        log.contains("replaced App/Assets.xcassets/AppIcon.appiconset/icon.png"),
        "{log}"
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn rename_delete_and_two_replica_section_merge() {
    let a = tmp("ra");
    let b = tmp("rb");
    sample(&a);
    tenun(&a, &["init"]);
    tenun(&a, &["commit", "-m", "first"]);
    tenun(&b, &["init"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    assert_eq!(fs::read(b.join("README.md")).unwrap(), README.as_bytes());

    // Move and delete whole files in A.
    fs::create_dir_all(a.join("conf")).unwrap();
    fs::rename(a.join("config/portfolio.json"), a.join("conf/apps.json")).unwrap();
    fs::remove_file(a.join("LICENSE")).unwrap();
    let out = tenun(&a, &["commit", "-m", "move and delete"]);
    assert!(out.contains("committed"), "{out}");
    let log = tenun(&a, &["log", "-n", "2"]);
    assert!(
        log.contains("moved config/portfolio.json → conf/apps.json")
            && log.contains("deleted LICENSE"),
        "{log}"
    );

    // Concurrent edits to different sections of README in A and B.
    write(
        &a,
        "README.md",
        README.replace("Intro.", "Intro from A.").as_bytes(),
    );
    write(
        &b,
        "README.md",
        README.replace("Run it.", "Run it from B.").as_bytes(),
    );
    tenun(&a, &["commit", "-m", "a"]);
    tenun(&b, &["commit", "-m", "b"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    tenun(&a, &["checkout"]);
    let want = README
        .replace("Intro.", "Intro from A.")
        .replace("Run it.", "Run it from B.");
    assert_eq!(fs::read_to_string(a.join("README.md")).unwrap(), want);
    let versioned = |d: &Path| {
        tree(d)
            .into_iter()
            .filter(|(p, _)| {
                !["debug.log", "secrets/key.txt", "build/out.o", ".DS_Store"].contains(&p.as_str())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(versioned(&a), versioned(&b));
    assert!(
        !b.join("LICENSE").exists()
            && !b.join("config/portfolio.json").exists()
            && b.join("conf/apps.json").exists()
    );
    let root = |d: &Path| {
        tenun(d, &["status"])
            .lines()
            .find(|l| l.starts_with("state root"))
            .unwrap()
            .to_string()
    };
    assert_eq!(root(&a), root(&b));
    assert!(tenun(&a, &["status"]).contains("conflicts: none"));
    fs::remove_dir_all(&a).ok();
    fs::remove_dir_all(&b).ok();
}

#[test]
fn binary_conflict_then_pick() {
    let a = tmp("ba");
    let b = tmp("bb");
    write(&a, "icon.png", &png());
    tenun(&a, &["init"]);
    tenun(&a, &["commit", "-m", "icon"]);
    tenun(&b, &["init"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    let (mut pa, mut pb) = (png(), png());
    pa[50] = 1;
    pb[50] = 2;
    write(&a, "icon.png", &pa);
    write(&b, "icon.png", &pb);
    tenun(&a, &["commit", "-m", "a icon"]);
    tenun(&b, &["commit", "-m", "b icon"]);
    // The change that wrote B's version (before syncing, which is two-way).
    let b_change = tenun(&b, &["log", "-n", "1"])
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    tenun(&a, &["sync", b.to_str().unwrap()]);
    tenun(&a, &["checkout"]);
    let st = tenun(&a, &["status"]);
    assert!(
        st.contains("conflicts: 1") && st.contains("binary file"),
        "{st}"
    );
    let shown = fs::read(a.join("icon.png")).unwrap();
    assert!(shown == pa || shown == pb);
    // Committing the file as shown doesn't resolve it.
    assert!(tenun(&a, &["commit", "-m", "noop"]).contains("nothing to commit"));
    let cs = tenun(&a, &["conflicts"]);
    assert!(cs.contains("(binary file,"), "{cs}");
    // Pick B's version.
    let out = tenun(&a, &["resolve", "icon.png", "--pick", &b_change]);
    assert!(out.contains("resolved"), "{out}");
    assert_eq!(fs::read(a.join("icon.png")).unwrap(), pb);
    assert!(tenun(&a, &["status"]).contains("conflicts: none"));
    fs::remove_dir_all(&a).ok();
    fs::remove_dir_all(&b).ok();
}

#[test]
fn markdown_conflict_resolved_with_text() {
    let a = tmp("ma");
    let b = tmp("mb");
    write(&a, "notes.md", b"# A\none\n# B\ntwo\n");
    tenun(&a, &["init"]);
    tenun(&a, &["commit", "-m", "notes"]);
    tenun(&b, &["init"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    write(&a, "notes.md", b"# A\none\n# B\ntwo from a\n");
    write(&b, "notes.md", b"# A\none\n# B\ntwo from b\n");
    tenun(&a, &["commit", "-m", "a"]);
    tenun(&b, &["commit", "-m", "b"]);
    tenun(&a, &["sync", b.to_str().unwrap()]);
    tenun(&a, &["checkout"]);
    let t = fs::read_to_string(a.join("notes.md")).unwrap();
    assert!(
        t.contains("<<<<<<< tenun: conflicting versions of section `B`"),
        "{t}"
    );
    assert!(tenun(&a, &["status"]).contains("still has conflict markers"));
    let out = tenun(
        &a,
        &["resolve", "notes.md::B", "--text", "# B\ntwo from a and b"],
    );
    assert!(out.contains("resolved"), "{out}");
    assert_eq!(
        fs::read_to_string(a.join("notes.md")).unwrap(),
        "# A\none\n# B\ntwo from a and b\n"
    );
    fs::remove_dir_all(&a).ok();
    fs::remove_dir_all(&b).ok();
}

/// Two agents edit different lines of one project.pbxproj (a new file entry,
/// a version bump): after a sync the file holds both edits, status shows no
/// conflict and the tree is clean. Then both edit the same line: a conflict.
#[test]
fn pbxproj_line_edits_merge_end_to_end() {
    let a = tmp("pa");
    let b = tmp("pb");
    let base = "{\n\tobjects = {\n\t\tA1 = {isa = PBXFileReference; path = A.swift; };\n\n\t\tC1 = {\n\t\t\tMARKETING_VERSION = 1.2;\n\t\t};\n\t};\n}\n";
    let path = "App.xcodeproj/project.pbxproj";
    write(&a, path, base.as_bytes());
    tenun(&a, &["init"]);
    tenun(&a, &["commit", "-m", "project"]);
    tenun(&b, &["init"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    let add = base.replace(
        "path = A.swift; };\n",
        "path = A.swift; };\n\t\tB1 = {isa = PBXFileReference; path = B.swift; };\n",
    );
    let bump = base.replace("1.2;", "1.3;");
    write(&a, path, add.as_bytes());
    write(&b, path, bump.as_bytes());
    tenun(&a, &["commit", "-m", "add B.swift"]);
    tenun(&b, &["commit", "-m", "bump"]);
    tenun(&a, &["sync", b.to_str().unwrap()]);
    tenun(&a, &["checkout"]);
    let st = tenun(&a, &["status"]);
    assert!(
        st.contains("conflicts: none") && st.contains("working tree: clean"),
        "{st}"
    );
    let got = fs::read_to_string(a.join(path)).unwrap();
    assert_eq!(got, add.replace("1.2;", "1.3;"));
    assert!(tenun(&a, &["commit", "-m", "noop"]).contains("nothing to commit"));
    // The same line on both sides is a real conflict.
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    write(&a, path, got.replace("1.3;", "1.4;").as_bytes());
    write(&b, path, got.replace("1.3;", "2.0;").as_bytes());
    tenun(&a, &["commit", "-m", "1.4"]);
    tenun(&b, &["commit", "-m", "2.0"]);
    tenun(&a, &["sync", b.to_str().unwrap()]);
    tenun(&a, &["checkout"]);
    let st = tenun(&a, &["status"]);
    assert!(st.contains("conflicts: 1"), "{st}");
    // A structured file stays valid: the tree keeps this replica's version
    // (dogfood on Engine, Oct 31), and keeping it is not a resolution.
    let t = fs::read_to_string(a.join(path)).unwrap();
    assert_eq!(t, got.replace("1.3;", "1.4;"));
    assert!(st.contains("the working tree keeps"), "{st}");
    assert!(tenun(&a, &["commit", "-m", "noop"]).contains("nothing to commit"));
    fs::remove_dir_all(&a).ok();
    fs::remove_dir_all(&b).ok();
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn git_import_export_round_trip_is_identical() {
    let g = tmp("git");
    let w = tmp("gw");
    git(&g, &["init", "-q", "-b", "main"]);
    sample(&g);
    // Ignore rules don't apply to what Git already has; drop the ignored samples.
    for p in ["debug.log", "secrets/key.txt", "build/out.o", ".DS_Store"] {
        fs::remove_file(g.join(p)).unwrap();
    }
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "all kinds"]);
    let original = git(&g, &["rev-parse", "main^{tree}"]);

    tenun(&w, &["init"]);
    let out = tenun(&w, &["git", "import", g.to_str().unwrap()]);
    assert!(out.contains("imported 1 commit"), "{out}");
    tenun(&w, &["checkout"]);
    assert_eq!(
        fs::read(w.join("App/Assets.xcassets/AppIcon.appiconset/icon.png")).unwrap(),
        png()
    );
    // Export to a fresh branch: the tree (bytes and modes) is identical.
    let out = tenun(
        &w,
        &["git", "export", g.to_str().unwrap(), "--branch", "mirror"],
    );
    assert!(out.contains("exported"), "{out}");
    assert_eq!(git(&g, &["rev-parse", "mirror^{tree}"]), original);
    // Exporting onto main itself is a no-op (Git already has this content).
    assert!(tenun(&w, &["git", "export", g.to_str().unwrap()]).contains("up to date"));

    // A Weft-side edit to a section and a binary flows back to Git.
    write(
        &w,
        "README.md",
        README
            .replace("Intro.", "Intro, edited in Weft.")
            .as_bytes(),
    );
    tenun(&w, &["commit", "-m", "edit"]);
    tenun(&w, &["git", "export", g.to_str().unwrap()]);
    git(&g, &["checkout", "-q", "main"]);
    git(&g, &["reset", "-q", "--hard"]);
    assert!(fs::read_to_string(g.join("README.md"))
        .unwrap()
        .contains("Intro, edited in Weft."));
    assert_eq!(
        git(&g, &["ls-tree", "main", "scripts/build.sh"])
            .split_whitespace()
            .next(),
        Some("100755")
    );
    fs::remove_dir_all(&g).ok();
    fs::remove_dir_all(&w).ok();
}

/// Dogfood on Engine (Oct 31): `tenun status` names a whole-file conflict in a
/// subfolder by its path (`config/portfolio.json: body has 2 competing
/// versions`) and says `tenun resolve <name>`, but `resolve` only matched
/// `config/portfolio.json::portfolio.json`. The path status prints must work.
#[test]
fn whole_file_conflict_in_subfolder_resolves_by_path() {
    let a = tmp("cfa");
    let b = tmp("cfb");
    write(&a, "config/portfolio.json", b"{\n  \"budget\": 100\n}\n");
    tenun(&a, &["init"]);
    tenun(&a, &["commit", "-m", "config"]);
    tenun(&b, &["init"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    write(&a, "config/portfolio.json", b"{\n  \"budget\": 120\n}\n");
    write(&b, "config/portfolio.json", b"{\n  \"budget\": 150\n}\n");
    tenun(&a, &["commit", "-m", "a"]);
    tenun(&b, &["commit", "-m", "b"]);
    let b_change = tenun(&b, &["log", "-n", "1"])
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    tenun(&a, &["sync", b.to_str().unwrap()]);
    tenun(&a, &["checkout"]);
    let st = tenun(&a, &["status"]);
    assert!(
        st.contains("config/portfolio.json: body has 2 competing"),
        "{st}"
    );
    let out = tenun(
        &a,
        &["resolve", "config/portfolio.json", "--pick", &b_change],
    );
    assert!(out.contains("resolved"), "{out}");
    assert_eq!(
        fs::read_to_string(a.join("config/portfolio.json")).unwrap(),
        "{\n  \"budget\": 150\n}\n"
    );
    assert!(tenun(&a, &["status"]).contains("conflicts: none"));
    fs::remove_dir_all(&a).ok();
    fs::remove_dir_all(&b).ok();
}

/// Dogfood on Engine (Oct 31): the first `push` (or a sync with a peer)
/// re-signs this replica's changes for the hub's repository id, which gives
/// them new ids. `.tenun/git-map` kept the old ones, so the next `git import`
/// no longer knew the Tenun state of the last imported commit, diffed the new
/// Git commit against everything held, and turned every agent edit that Git
/// did not have yet into a revert. Importing an unrelated human commit must
/// leave the agents' work alone.
#[test]
fn git_import_after_resign_keeps_agent_work() {
    let g = tmp("rsg");
    let r = tmp("rsr");
    let p = tmp("rsp");
    git(&g, &["init", "-q", "-b", "main"]);
    write(&g, "billing.py", b"def pay(x):\n    return x\n");
    write(&g, "notes.txt", b"hi\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "base"]);
    // A peer that already belongs to a repository.
    tenun(&p, &["init"]);
    write(&p, "other.py", b"X = 1\n");
    tenun(&p, &["commit", "-m", "p"]);
    // Seed from Git, then join the peer's repository: a re-sign.
    tenun(&r, &["init"]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    tenun(&r, &["sync", p.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    // An agent edit that Git does not have yet.
    write(&r, "billing.py", b"def pay(x):\n    return x * 2\n");
    tenun(&r, &["commit", "-m", "agent"]);
    // A human commits something unrelated on Git.
    write(&g, "notes.txt", b"hi\nthere\n");
    git(&g, &["commit", "-q", "-a", "-m", "human"]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    assert_eq!(
        fs::read_to_string(r.join("billing.py")).unwrap(),
        "def pay(x):\n    return x * 2\n",
        "importing a human commit reverted the agent's edit"
    );
    assert_eq!(
        fs::read_to_string(r.join("notes.txt")).unwrap(),
        "hi\nthere\n"
    );
    assert_eq!(fs::read_to_string(r.join("other.py")).unwrap(), "X = 1\n");
    for d in [g, r, p] {
        fs::remove_dir_all(&d).ok();
    }
}

/// A replica re-signed by an older tenun has a `.tenun/git-map` that names
/// changes it no longer holds. `git import` must stop rather than diff new
/// Git commits against everything held (which reverts agents' work).
#[test]
fn git_import_with_stale_map_fails_closed() {
    let g = tmp("smg");
    let r = tmp("smr");
    git(&g, &["init", "-q", "-b", "main"]);
    write(&g, "billing.py", b"def pay(x):\n    return x\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "base"]);
    tenun(&r, &["init"]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    write(&r, "billing.py", b"def pay(x):\n    return x * 2\n");
    tenun(&r, &["commit", "-m", "agent"]);
    // What an older re-sign left behind: the map names unknown change ids.
    let map = r.join(".tenun/git-map");
    let stale: String = fs::read_to_string(&map)
        .unwrap()
        .lines()
        .map(|l| format!("{} 1e{}\n", l.split(' ').next().unwrap(), "ab".repeat(32)))
        .collect();
    fs::write(&map, stale).unwrap();
    write(&g, "notes.txt", b"later\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "human"]);
    let out = Command::new(TENUN)
        .args(["git", "import", g.to_str().unwrap()])
        .current_dir(&r)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "import with a stale git-map must fail"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot be imported safely"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    tenun(&r, &["checkout"]);
    assert_eq!(
        fs::read_to_string(r.join("billing.py")).unwrap(),
        "def pay(x):\n    return x * 2\n"
    );
    // The remedy the error names: with no Git-only commits since the last
    // import, one export re-anchors the bridge and later imports are safe.
    git(&g, &["reset", "-q", "--hard", "HEAD~1"]);
    tenun(&r, &["git", "export", g.to_str().unwrap()]);
    git(&g, &["reset", "-q", "--hard"]);
    write(&g, "notes.txt", b"later\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "human"]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    assert_eq!(
        fs::read_to_string(r.join("billing.py")).unwrap(),
        "def pay(x):\n    return x * 2\n"
    );
    assert_eq!(fs::read_to_string(r.join("notes.txt")).unwrap(), "later\n");
    fs::remove_dir_all(&g).ok();
    fs::remove_dir_all(&r).ok();
}

/// Dogfood on Engine (Oct 31): `git sync`, the command for keeping a Git
/// mirror in step, exported every change it held while `git export` exports
/// the delegated view when roots are configured. A change no grant covers
/// must not reach the mirror through `git sync` either.
#[test]
fn git_sync_exports_the_policy_view() {
    let g = tmp("gsg");
    let r = tmp("gsr");
    let p = tmp("gsp");
    git(&g, &["init", "-q", "-b", "main"]);
    write(&g, "billing.py", b"def pay(x):\n    return x\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "base"]);
    tenun(&r, &["init"]);
    let me = tenun(&r, &["whoami"]);
    tenun(&r, &["roots", "add", me.trim()]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    // The owner's own (authorized) edit.
    write(&r, "notes.txt", b"from the owner\n");
    tenun(&r, &["commit", "-m", "owner"]);
    // A peer with no grant edits the file; a path sync has no ingress check.
    tenun(&p, &["init"]);
    tenun(&p, &["sync", r.to_str().unwrap()]);
    tenun(&p, &["checkout"]);
    write(&p, "billing.py", b"def pay(x):\n    return 0\n");
    tenun(&p, &["commit", "-m", "not allowed"]);
    tenun(&r, &["sync", p.to_str().unwrap()]);
    tenun(&r, &["git", "sync", g.to_str().unwrap()]);
    git(&g, &["reset", "-q", "--hard"]);
    assert_eq!(
        fs::read_to_string(g.join("billing.py")).unwrap(),
        "def pay(x):\n    return x\n",
        "git sync exported a change no grant covers"
    );
    assert_eq!(
        fs::read_to_string(g.join("notes.txt")).unwrap(),
        "from the owner\n"
    );
    for d in [g, r, p] {
        fs::remove_dir_all(&d).ok();
    }
}

/// Dogfood on Engine (Oct 31): with `git sync --tested`, a human commit on
/// Git main was imported (with no CI attestation, so outside the tested
/// view) and the same sync's export then reverted it on Git. What Git
/// already has stays; untested Tenun-side work still stays out.
#[test]
fn git_sync_tested_keeps_human_commits() {
    let g = tmp("gtg");
    let r = tmp("gtr");
    git(&g, &["init", "-q", "-b", "main"]);
    write(&g, "billing.py", b"def pay(x):\n    return x\n");
    write(&g, "notes.txt", b"hi\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "base"]);
    tenun(&r, &["init"]);
    let me = tenun(&r, &["whoami"]);
    tenun(&r, &["roots", "add", me.trim()]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    tenun(&r, &["attest", "--pass"]);
    tenun(&r, &["git", "sync", g.to_str().unwrap(), "--tested"]);
    // A human commits on Git; Tenun has untested work of its own.
    git(&g, &["reset", "-q", "--hard"]);
    write(&g, "notes.txt", b"hi\nfrom a human\n");
    git(&g, &["commit", "-q", "-a", "-m", "human"]);
    write(&r, "billing.py", b"def pay(x):\n    return x * 2\n");
    tenun(&r, &["commit", "-m", "untested"]);
    tenun(&r, &["git", "sync", g.to_str().unwrap(), "--tested"]);
    git(&g, &["reset", "-q", "--hard"]);
    assert_eq!(
        fs::read_to_string(g.join("notes.txt")).unwrap(),
        "hi\nfrom a human\n",
        "git sync --tested reverted a human commit"
    );
    assert_eq!(
        fs::read_to_string(g.join("billing.py")).unwrap(),
        "def pay(x):\n    return x\n",
        "untested work reached Git"
    );
    // Once CI attests, the work goes out and the human commit is still there.
    tenun(&r, &["attest", "--pass"]);
    tenun(&r, &["git", "sync", g.to_str().unwrap(), "--tested"]);
    git(&g, &["reset", "-q", "--hard"]);
    assert_eq!(
        fs::read_to_string(g.join("billing.py")).unwrap(),
        "def pay(x):\n    return x * 2\n"
    );
    assert_eq!(
        fs::read_to_string(g.join("notes.txt")).unwrap(),
        "hi\nfrom a human\n"
    );
    fs::remove_dir_all(&g).ok();
    fs::remove_dir_all(&r).ok();
}

/// Dogfood on Engine (Oct 31): a Git-tracked file in a folder a built-in
/// default ignores (plugin/skills/build/SKILL.md) is versioned, but every
/// status and commit said the folder was "not versioned".
#[test]
fn tracked_files_in_default_ignored_folder_are_reported_as_versioned() {
    let g = tmp("big");
    let r = tmp("bir");
    git(&g, &["init", "-q", "-b", "main"]);
    write(&g, "skills/build/SKILL.md", b"# Build\n\nSteps.\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-q", "-m", "skill"]);
    tenun(&r, &["init"]);
    tenun(&r, &["git", "import", g.to_str().unwrap()]);
    tenun(&r, &["checkout"]);
    write(&r, "skills/build/SKILL.md", b"# Build\n\nSteps, edited.\n");
    let st = tenun(&r, &["status"]);
    assert!(st.contains("1 tracked file(s) in it are versioned"), "{st}");
    assert!(tenun(&r, &["commit", "-m", "edit"]).contains("skills/build/SKILL.md"));
    fs::remove_dir_all(&g).ok();
    fs::remove_dir_all(&r).ok();
}
