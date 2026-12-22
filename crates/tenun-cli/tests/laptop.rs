//! `tenun queue`, `tenun space` and the plugin's hook, through the real binary.
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_tenun");

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tenun-laptop-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

fn tenun(dir: &Path, home: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.current_dir(dir)
        .env("TENUN_HOME", home)
        .env_remove("TENUN_QUEUE_HELD")
        .env("TENUN_QUEUE_SLOTS", "1");
    c
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {}", text(&o));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[cfg(unix)]
#[test]
fn heavy_jobs_take_turns() {
    let d = temp("turns");
    let kids: Vec<_> = (0..4)
        .map(|_| {
            tenun(&d, &d.join("home"))
                .args(["queue", "--", "sh", "-c"])
                // mkdir fails if another job is inside.
                .arg("mkdir busy || exit 9; sleep 0.2; rmdir busy; echo ran >> log")
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut k in kids {
        assert_eq!(k.wait().unwrap().code(), Some(0));
    }
    let log = std::fs::read_to_string(d.join("log")).unwrap();
    assert_eq!(log.lines().count(), 4);
    let left = std::fs::read_dir(d.join("home/queue")).unwrap().flatten();
    assert!(left.into_iter().all(|e| e.file_name() == "slot-0"));
}

#[cfg(unix)]
#[test]
fn a_killed_job_frees_its_slot_and_waiting_can_time_out() {
    let d = temp("killed");
    let home = d.join("home");
    let mut a = tenun(&d, &home)
        .args(["queue", "--", "sleep", "5"])
        .spawn()
        .unwrap();
    let t = Instant::now();
    loop {
        let s = text(
            &tenun(&d, &home)
                .args(["queue", "--status"])
                .output()
                .unwrap(),
        );
        if s.contains("1 of 1 heavy jobs running") {
            assert!(s.contains("sleep in"), "{s}");
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(4), "{s}");
    }
    let o = tenun(&d, &home)
        .args(["queue", "--max-wait", "0", "--", "touch", "ran"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("nothing was run"), "{}", text(&o));
    assert!(!d.join("ran").exists());
    a.kill().unwrap();
    a.wait().unwrap();
    let o = tenun(&d, &home)
        .args(["queue", "--max-wait", "10", "--", "touch", "ran"])
        .output()
        .unwrap();
    assert!(o.status.success() && d.join("ran").exists(), "{}", text(&o));
}

#[cfg(unix)]
#[test]
fn the_exit_code_comes_back_and_a_nested_queue_does_not_hang() {
    let d = temp("nested");
    let o = tenun(&d, &d.join("home"))
        .args([
            "queue",
            "--",
            BIN,
            "queue",
            "--max-wait",
            "1",
            "--",
            "sh",
            "-c",
            "exit 7",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
}

#[test]
fn the_claude_hook_sends_heavy_commands_to_the_queue() {
    use std::io::Write;
    let d = temp("hook");
    let hook = |command: &str| {
        let mut c = tenun(&d, &d.join("home"))
            .args(["guard", "claude-heavy"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let j = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}});
        write!(c.stdin.take().unwrap(), "{j}").unwrap();
        c.wait_with_output().unwrap()
    };
    let o = hook("cd app && cargo test");
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("tenun queue -- <command>"));
    assert_eq!(hook("tenun queue -- cargo test").status.code(), Some(0));
    assert_eq!(hook("ls").status.code(), Some(0));
}

/// A repository with one big file, and a copy named after each of `names`.
fn repo(name: &str, names: &[&str]) -> PathBuf {
    let d = temp(name);
    let r = d.join("main");
    std::fs::create_dir(&r).unwrap();
    git(&r, &["init", "-q", "-b", "main"]);
    let big: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    std::fs::write(r.join("big.bin"), big).unwrap();
    std::fs::write(r.join("a.txt"), "a\n").unwrap();
    std::fs::write(r.join(".gitignore"), "target/\n.env\nnotes.local\n").unwrap();
    git(&r, &["add", "."]);
    git(&r, &["commit", "-qm", "start"]);
    for n in names {
        git(&r, &["worktree", "add", "-q", "-b", n, &format!("../{n}")]);
    }
    r
}

/// Make a copy look unused for two days.
fn age(copy: &Path) {
    let gd = PathBuf::from(git(copy, &["rev-parse", "--absolute-git-dir"]).trim());
    let old = SystemTime::now() - Duration::from_secs(2 * 86_400);
    for p in [
        gd.join("index"),
        gd.join("HEAD"),
        gd.join("logs/HEAD"),
        copy.to_path_buf(),
    ] {
        // Reading is enough to set times on Unix, and works for folders.
        std::fs::File::open(p)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn only_finished_copies_are_removed() {
    let names = [
        "done",
        "edited",
        "untracked",
        "secret",
        "notes",
        "ahead",
        "locked",
        "recent",
    ];
    let r = repo("finished", &names);
    let at = |n: &str| r.parent().unwrap().join(n);
    std::fs::create_dir(at("done").join("target")).unwrap();
    std::fs::write(at("done").join("target/out"), "x").unwrap();
    std::fs::write(at("edited").join("a.txt"), "b\n").unwrap();
    std::fs::write(at("untracked").join("new.txt"), "x").unwrap();
    std::fs::write(at("secret").join(".env"), "K=1").unwrap();
    std::fs::write(at("notes").join("notes.local"), "x").unwrap();
    git(
        &at("ahead"),
        &["commit", "-q", "--allow-empty", "-m", "more"],
    );
    git(&r, &["worktree", "lock", "../locked"]);
    for n in names.iter().filter(|n| **n != "recent") {
        age(&at(n));
    }
    let home = r.join("../home");
    let o = tenun(&r, &home).arg("space").output().unwrap();
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    for (n, why) in [
        ("done", "FINISHED"),
        ("edited", "1 unsaved"),
        ("untracked", "1 unsaved"),
        ("secret", "private file: .env"),
        ("notes", "may matter: notes.local"),
        ("ahead", "aren't merged"),
        ("locked", "locked"),
        ("recent", "used in the last day"),
        ("main", "the main copy"),
    ] {
        let line = t.lines().find(|l| l.contains(&format!("/{n}  "))).unwrap();
        assert!(line.contains(why), "{line}");
    }
    let o = tenun(&r, &home)
        .args(["space", "--remove-finished"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(!at("done").exists(), "{}", text(&o));
    assert!(names[1..].iter().all(|n| at(n).exists()), "{}", text(&o));
    git(&r, &["rev-parse", "--verify", "done"]); // the branch stays
}

#[cfg(target_os = "macos")]
#[test]
fn shared_copies_stay_separate_files() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let r = repo("share", &["one", "two"]);
    let at = |n: &str| r.parent().unwrap().join(n).join("big.bin");
    let original = std::fs::read(r.join("big.bin")).unwrap();
    std::fs::write(at("two"), "my edit").unwrap();
    std::fs::set_permissions(at("one"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = std::fs::metadata(at("one")).unwrap();
    let share = || {
        let o = tenun(&r, &r.join("../home"))
            .args(["space", "--share"])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        text(&o)
    };
    assert!(share().starts_with("1 files now share"));
    let after = std::fs::metadata(at("one")).unwrap();
    assert_ne!(before.ino(), after.ino());
    assert_eq!(before.mode(), after.mode());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_eq!(std::fs::read(at("one")).unwrap(), original);
    assert_eq!(std::fs::read(at("two")).unwrap(), b"my edit");
    assert_eq!(
        git(at("one").parent().unwrap(), &["status", "--porcelain"]),
        ""
    );
    // Writing to one copy never reaches another.
    std::fs::write(at("one"), "changed").unwrap();
    assert_eq!(std::fs::read(r.join("big.bin")).unwrap(), original);
    // Nothing left to do the second time, and no leftovers.
    assert!(share().starts_with("0 files"));
    assert_eq!(
        std::fs::read_dir(at("two").parent().unwrap())
            .unwrap()
            .count(),
        4
    );
}
