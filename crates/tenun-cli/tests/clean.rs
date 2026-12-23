//! Unchanged files are not read again (`.tenun/clean`), and nothing a file
//! can do to look unchanged hides an edit.
#![cfg(unix)]
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tenun");

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tenun-clean-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("r")).unwrap();
    d.canonicalize().unwrap()
}

fn tenun(d: &Path, args: &[&str]) -> String {
    let o = Command::new(BIN)
        .current_dir(d.join("r"))
        .env("TENUN_HOME", d.join("home"))
        // Debug builds only: remember a file's stat at once, not after 2 s.
        .env("TENUN_CLEAN_GRACE_MS", "0")
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn remembered(d: &Path) -> Vec<String> {
    let t = std::fs::read_to_string(d.join("r/.tenun/clean")).unwrap_or_default();
    t.lines()
        .skip(1)
        .filter_map(|l| l.split_once('\t'))
        .map(|(_, p)| p.to_string())
        .collect()
}

fn start(name: &str) -> PathBuf {
    let d = temp(name);
    std::fs::write(d.join("r/a.py"), "def a():\n    return 1\n").unwrap();
    std::fs::write(d.join("r/b.py"), "def b():\n    return 2\n").unwrap();
    std::fs::write(d.join("r/notes.txt"), "hello\n").unwrap();
    tenun(&d, &["init", "--label", "t"]);
    tenun(&d, &["commit", "-m", "first"]);
    assert!(tenun(&d, &["status"]).contains("working tree: clean"));
    d
}

#[test]
fn unchanged_files_are_remembered_and_a_commit_keeps_them() {
    if !cfg!(debug_assertions) {
        return; // the test knob above exists in debug builds only
    }
    let d = start("kept");
    assert_eq!(remembered(&d), ["a.py", "b.py", "notes.txt"]);
    std::fs::write(d.join("r/notes.txt"), "hello there\n").unwrap();
    let s = tenun(&d, &["status"]);
    assert!(s.contains("notes.txt: 1 ops") && !s.contains(".py"), "{s}");
    tenun(&d, &["commit", "-m", "two"]);
    // The commit moved the base; the files it did not touch are still known.
    assert_eq!(remembered(&d), ["a.py", "b.py"]);
    assert!(tenun(&d, &["status"]).contains("working tree: clean"));
    assert_eq!(remembered(&d), ["a.py", "b.py", "notes.txt"]);
}

#[test]
fn an_edit_that_keeps_size_and_time_is_still_seen() {
    let d = start("sneaky");
    let f = d.join("r/notes.txt");
    let before = std::fs::metadata(&f).unwrap();
    std::fs::write(&f, "jello\n").unwrap();
    let times = std::fs::FileTimes::new()
        .set_modified(before.modified().unwrap())
        .set_accessed(before.accessed().unwrap());
    std::fs::File::options()
        .write(true)
        .open(&f)
        .unwrap()
        .set_times(times)
        .unwrap();
    let after = std::fs::metadata(&f).unwrap();
    assert_eq!(
        (before.len(), before.modified().unwrap()),
        (after.len(), after.modified().unwrap())
    );
    assert!(tenun(&d, &["status"]).contains("notes.txt: 1 ops"));
}

#[test]
fn deleted_replaced_and_new_files_are_seen() {
    let d = start("moves");
    std::fs::remove_file(d.join("r/a.py")).unwrap();
    // A different file moved into a remembered path.
    std::fs::write(d.join("r/other"), "def b():\n    return 3\n").unwrap();
    std::fs::rename(d.join("r/other"), d.join("r/b.py")).unwrap();
    std::fs::write(d.join("r/new.txt"), "new\n").unwrap();
    let s = tenun(&d, &["status"]);
    for m in ["a.py:", "b.py:", "new.txt:"] {
        assert!(s.contains(m), "{m} in {s}");
    }
    assert!(s.contains("3 module(s)"), "{s}");
}

#[test]
fn a_rename_still_reaches_callers_in_unchanged_files() {
    let d = start("rename");
    std::fs::write(
        d.join("r/c.py"),
        "from a import a\n\ndef c():\n    return a()\n",
    )
    .unwrap();
    tenun(&d, &["commit", "-m", "caller"]);
    tenun(&d, &["status"]);
    std::fs::write(d.join("r/a.py"), "def a_new():\n    return 1\n").unwrap();
    tenun(&d, &["commit", "-m", "rename"]);
    let c = std::fs::read_to_string(d.join("r/c.py")).unwrap();
    assert!(c.contains("return a_new()"), "{c}");
}
