//! The free GitHub Action: `tenun verify --github-event` turns push
//! and pull request payloads into the right range, push time and trust base.

mod trust_common;

use std::path::Path;

use serde_json::{json, Value as J};
use trust_common::*;

fn verify_event(e: &Env, dir: &Path, name: &str, ev: &J, extra: &[&str]) -> (i32, J, String) {
    let p = e.path("event.json");
    std::fs::write(&p, ev.to_string()).unwrap();
    let ps = p.display().to_string();
    let mut args = vec!["verify", "--github-event", ps.as_str(), "--json"];
    args.extend_from_slice(extra);
    let mut c = std::process::Command::new(TENUN);
    c.args(&args)
        .current_dir(dir)
        .env("GITHUB_EVENT_NAME", name);
    clean(&mut c, &e.home);
    let o = c.output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    let j: J = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}{err}"));
    (o.status.code().unwrap_or(-1), j, err)
}

#[test]
fn pull_request_event_checks_the_pr_commits_against_the_base_trust() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &["--expires-in", "1h"]);
    let base = e.git(&e.repo, &["rev-parse", "main"]);
    assert!(e.commit(&wt, "api/routes.py", "a = 1\n", &[]).0);
    assert!(
        e.commit(&wt, "billing/charge.py", "b = 1\n", &["--no-verify"])
            .0
    );
    let head = e.git(&wt, &["rev-parse", "HEAD"]);
    let ev = |updated: String| {
        json!({ "pull_request": { "number": 7, "updated_at": updated,
            "base": { "sha": base }, "head": { "sha": head } } })
    };
    let now = now_s();
    let iso = |t: i64| tenun_cli::trust::fmt_time(t * 1000);
    let (code, j, err) = verify_event(&e, &wt, "pull_request", &ev(iso(now)), &[]);
    assert_eq!(code, 1, "{j}");
    assert_eq!(statuses(&j), ["ok", "refused"], "{j}");
    assert!(err.contains("trust anchors from"), "{err}");
    assert_eq!(j["config_from"].as_str().unwrap(), base);
    // Pushed (updated) after the grant expired: the in-scope commit fails too.
    let (_, j, _) = verify_event(&e, &wt, "pull_request", &ev(iso(now + 7200)), &[]);
    assert!(
        j["commits"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("expired"),
        "{j}"
    );
    // --pushed-at on the command line wins over the event.
    let (_, j, _) = verify_event(
        &e,
        &wt,
        "pull_request",
        &ev(iso(now + 7200)),
        &["--pushed-at", &now.to_string()],
    );
    assert_eq!(j["commits"][0]["status"], "ok", "{j}");
}

#[test]
fn push_event_uses_before_after_and_github_push_time() {
    let e = Env::new();
    e.init_trust();
    let before = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let wt = e.agent("docs bot", "docs/", &[]);
    assert!(e.commit(&wt, "docs/a.md", "# a\n", &[]).0);
    let after = e.git(&wt, &["rev-parse", "HEAD"]);
    let ev = json!({ "before": before, "after": after,
        "repository": { "pushed_at": now_s(), "default_branch": "main" } });
    let (code, j, _) = verify_event(&e, &wt, "push", &ev, &[]);
    assert_eq!(code, 0, "{j}");
    assert_eq!(j["range"].as_str().unwrap(), format!("{before}..{after}"));
    // New branch (before = zeros): checked from where it left main.
    let ev = json!({ "before": "0000000000000000000000000000000000000000", "after": after,
        "repository": { "pushed_at": now_s(), "default_branch": "main" } });
    let bare = e.path("o.git");
    e.git(
        e.tmp.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    e.git(
        &e.repo,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    e.git(&e.repo, &["push", "-q", "--no-verify", "origin", "main"]);
    let (code, j, _) = verify_event(&e, &wt, "push", &ev, &[]);
    assert_eq!(code, 0, "{j}");
    assert_eq!(j["commits"].as_array().unwrap().len(), 1, "{j}");
}

#[test]
fn first_setup_pull_request_is_marked_bootstrap() {
    let e = Env::new();
    let base = e.git(&e.repo, &["rev-parse", "HEAD"]);
    e.git(&e.repo, &["checkout", "-q", "-b", "setup"]);
    e.tenun(&e.repo, &["trust", "init"]);
    e.git(&e.repo, &["commit", "-q", "-m", "Set up Tenun trust"]);
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let ev = json!({ "pull_request": { "number": 1, "updated_at": "2026-11-01T00:00:00Z",
        "base": { "sha": base }, "head": { "sha": head } } });
    // Without an explicit opt-in, a base with no trust file is refused.
    let mut c = std::process::Command::new(TENUN);
    let p = e.path("ev0.json");
    std::fs::write(&p, ev.to_string()).unwrap();
    c.args(["verify", "--github-event", p.to_str().unwrap()])
        .current_dir(&e.repo)
        .env("GITHUB_EVENT_NAME", "pull_request");
    clean(&mut c, &e.home);
    let o = c.output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--allow-bootstrap"));
    let (code, j, _) = verify_event(&e, &e.repo, "pull_request", &ev, &["--allow-bootstrap"]);
    assert_eq!(j["bootstrap"], true, "{j}");
    // Adding the trust file needs a person's approval.
    assert_eq!(code, 1);
    assert_eq!(statuses(&j), ["needs-approval"]);
    let (code, _, _) = verify_event(
        &e,
        &e.repo,
        "pull_request",
        &ev,
        &["--approved", "--allow-bootstrap"],
    );
    assert_eq!(code, 0);
}

#[test]
fn summary_markdown_is_appended_for_the_job_page() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &[]);
    assert!(
        e.commit(&wt, "billing/charge.py", "b = 1\n", &["--no-verify"])
            .0
    );
    let md = e.path("summary.md");
    std::fs::write(&md, "earlier step\n").unwrap();
    let ms = md.display().to_string();
    let (code, _, _) = e.tenun_full(&wt, &["verify", "main..HEAD", "--summary-md", &ms]);
    assert_eq!(code, 1);
    let text = std::fs::read_to_string(&md).unwrap();
    assert!(
        text.starts_with("earlier step\n### Tenun verify: Failed"),
        "{text}"
    );
    assert!(
        text.contains("claude \\#3 may not change billing/charge\\.py"),
        "{text}"
    );
}

#[test]
fn action_files_reference_the_verify_flags_that_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/github-action");
    let action = std::fs::read_to_string(root.join("verify/action.yml")).unwrap();
    let help = std::process::Command::new(TENUN)
        .args(["verify", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "--github-event",
        "--json-out",
        "--summary-md",
        "--github-reviews",
        "--github-commits",
        "--trust-floor",
        "--pushed-at",
        "--allow-bootstrap",
    ] {
        assert!(action.contains(flag), "{flag} missing from action.yml");
        assert!(help.contains(flag), "{flag} missing from help");
    }
    // The action never trusts an approval flag it computed itself.
    assert!(!action.contains("--approved"));
    assert!(action.contains("refs/tenun/trust"));
    // Third-party actions are pinned to commit SHAs (finding M3).
    for line in action
        .lines()
        .filter(|l| l.trim_start().starts_with("uses:"))
    {
        let r = line.split('@').nth(1).unwrap_or("");
        let sha = r.split_whitespace().next().unwrap_or("");
        assert!(
            sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
            "{line}"
        );
    }
    assert!(action.contains("--rev \"$REV\""));
    let ex = std::fs::read_to_string(root.join("verify-example.yml")).unwrap();
    assert!(ex.contains("fetch-depth: 0") && ex.contains("pull_request_target"));
}
