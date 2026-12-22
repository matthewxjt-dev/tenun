//! A grant never covers files that control AI tools, and keys pasted into
//! code are caught in the commit hook, in `tenun verify` and in `tenun commit`.

mod trust_common;

use trust_common::*;

/// Built at run time, so this file holds nothing that looks like a key.
fn key() -> String {
    ["AKIA", "Q7RZ2KXM5TWB3NHV"].concat()
}

fn reason(j: &serde_json::Value, i: usize) -> String {
    j["commits"][i]["reason"].as_str().unwrap().to_string()
}

#[test]
fn files_that_control_ai_tools_need_a_person() {
    let e = Env::new();
    e.init_trust();
    // Even an agent allowed to change everything.
    let wt = e.agent("claude #1", "**", &[]);
    let files = [
        ".claude/settings.json",
        "web/.Claude/settings.json",
        ".mcp.json",
        ".cursor/rules/a.mdc",
        ".vscode/tasks.json",
        "web/AGENTS.md",
        ".github/copilot-instructions.md",
        ".github/instructions/api.md",
    ];
    for f in files {
        let (ok, err) = e.commit(&wt, f, "{}\n", &[]);
        assert!(ok, "{f}: {err}");
    }
    assert!(e.commit(&wt, "docs/claude-notes.md", "ok\n", &[]).0);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    let mut want = vec!["needs-approval"; files.len()];
    want.push("ok");
    assert_eq!(statuses(&j), want, "{j}");
    assert!(reason(&j, 0).contains("changes protected .claude/settings.json"));
    let (code, _) = e.verify(&wt, "main..HEAD", &["--approved"]);
    assert_eq!(code, 0);

    // Deleting one, or putting a link where the folder goes, counts too.
    let base = e.git(&wt, &["rev-parse", "HEAD"]);
    e.git(&wt, &["rm", "-q", "web/AGENTS.md"]);
    e.git(&wt, &["commit", "-q", "-m", "delete"]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../docs", wt.join("api/.claude")).unwrap();
        e.git(&wt, &["add", "-A"]);
        e.git(&wt, &["commit", "-q", "-m", "link"]);
    }
    let (_, j) = e.verify(&wt, &format!("{base}..HEAD"), &["--config-from", "main"]);
    assert!(statuses(&j).iter().all(|s| s == "needs-approval"), "{j}");
}

#[test]
fn a_pasted_key_is_stopped_at_commit_and_found_later() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    let text = format!("def routes():\n    return []\nKEY = \"{}\"\n", key());
    let (ok, err) = e.commit(&wt, "api/routes.py", &text, &[]);
    assert!(!ok);
    assert!(
        err.contains("api/routes.py:3") && err.contains("AWS access key"),
        "{err}"
    );
    assert!(!err.contains(&key()), "the key itself is never printed");
    let log = std::fs::read_to_string(e.repo.join(".git/tenun/audit.jsonl")).unwrap();
    assert!(log.contains("AWS access key") && !log.contains(&key()));

    // Skipping the hook, then removing the key: it is still in the history.
    e.git(&wt, &["commit", "-q", "--no-verify", "-m", "leak"]);
    assert!(
        e.commit(&wt, "api/routes.py", "def routes():\n    return []\n", &[])
            .0
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1);
    assert_eq!(statuses(&j), ["needs-approval", "ok"], "{j}");
    assert!(!j.to_string().contains(&key()));
    let (code, j) = e.verify(&wt, "main..HEAD", &["--approved"]);
    assert_eq!(code, 0, "{j}");
    assert!(reason(&j, 0).contains("secret"), "{j}");
}

#[test]
fn a_key_that_was_already_there_is_not_a_new_leak() {
    let e = Env::new();
    e.write(&e.repo, "api/old.py", &format!("K = \"{}\"\n", key()));
    e.git(&e.repo, &["add", "-A"]);
    e.git(&e.repo, &["commit", "-q", "-m", "old key"]);
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    // Edit around it, then move the file.
    let (ok, err) = e.commit(&wt, "api/old.py", &format!("# x\nK = \"{}\"\n", key()), &[]);
    assert!(ok, "{err}");
    e.git(&wt, &["mv", "api/old.py", "api/new.py"]);
    e.git(&wt, &["commit", "-q", "-m", "move"]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "{j}");
}

#[test]
fn a_merge_that_slips_a_key_in_is_found() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &[]);
    e.git(&wt, &["checkout", "-q", "-b", "side"]);
    assert!(e.commit(&wt, "api/a.py", "a = 1\n", &[]).0);
    e.git(&wt, &["checkout", "-q", "-b", "other", "main"]);
    assert!(e.commit(&wt, "api/b.py", "b = 1\n", &[]).0);
    e.git(&wt, &["merge", "-q", "--no-commit", "--no-ff", "side"]);
    e.write(&wt, "api/b.py", &format!("b = \"{}\"\n", key()));
    e.git(&wt, &["add", "-A"]);
    e.git(&wt, &["commit", "-q", "--no-verify", "-m", "merge"]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1, "{j}");
    assert_eq!(statuses(&j).last().unwrap(), "needs-approval", "{j}");
}

#[test]
fn the_hub_commit_stops_a_key_before_it_is_recorded() {
    let e = Env::new();
    let d = e.path("native");
    std::fs::create_dir_all(&d).unwrap();
    e.tenun(&d, &["init"]);
    e.write(&d, "app.py", "a = 1\n");
    e.tenun(&d, &["commit", "-m", "start"]);
    e.write(&d, "app.py", &format!("a = 1\nk = \"{}\"\n", key()));
    let (code, o, err) = e.tenun_full(&d, &["commit", "-m", "leak"]);
    assert_ne!(code, 0);
    let all = format!("{o}{err}");
    assert!(all.contains("app.py:2") && !all.contains(&key()), "{all}");
    // Not a real key? This replica can say so, in a file that is never shared.
    e.write(&d, ".tenun/ignore", "!/app.py\n");
    e.tenun(&d, &["commit", "-m", "test data"]);
}
