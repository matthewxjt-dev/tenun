//! Agents that don't sign with a Tenun key are recognized by vendor from
//! their own records, and the policy decides.

mod trust_common;

use std::path::Path;

use serde_json::Value as J;
use trust_common::*;

/// Commit as someone else (no Tenun key) on the current branch.
fn commit_as(e: &Env, dir: &Path, who: (&str, &str), file: &str, msg: &str) -> String {
    e.write(dir, file, &format!("{msg}\n"));
    e.git(dir, &["add", "-A"]);
    let n = format!("user.name={}", who.0);
    let m = format!("user.email={}", who.1);
    e.git(dir, &["-c", &n, "-c", &m, "commit", "-q", "-m", msg]);
    e.git(dir, &["rev-parse", "HEAD"])
}

fn set_policy(e: &Env, policy: J) {
    let p = e.repo.join(".tenun-trust.json");
    let mut cfg: J = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    cfg["policy"] = policy;
    std::fs::write(&p, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    e.git(&e.repo, &["commit", "-q", "-am", "policy"]);
}

#[test]
fn vendor_commits_are_labelled_and_follow_their_policy() {
    let e = Env::new();
    e.init_trust();
    set_policy(
        &e,
        serde_json::json!({
            "unsigned": "allow",
            "unsigned_agents": "require-approval",
            "agents": {
                "copilot": { "action": "allow", "scope": ["docs/"] },
                "codex": { "action": "refuse" }
            }
        }),
    );
    e.git(&e.repo, &["checkout", "-q", "-b", "work"]);
    let copilot = ("Copilot", "198982749+Copilot@users.noreply.github.com");
    let c1 = commit_as(
        &e,
        &e.repo,
        copilot,
        "docs/guide.md",
        "docs: guide\n\nAgent-Logs-Url: https://github.com/acme/web/sessions/9",
    );
    let c2 = commit_as(&e, &e.repo, copilot, "api/routes.py", "api change");
    commit_as(
        &e,
        &e.repo,
        (
            "chatgpt-codex-connector[bot]",
            "199175422+chatgpt-codex-connector[bot]@users.noreply.github.com",
        ),
        "api/a.py",
        "codex change",
    );
    commit_as(
        &e,
        &e.repo,
        ("Dana", "dana@acme.dev"),
        "api/b.py",
        "by hand\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>",
    );
    commit_as(&e, &e.repo, ("Lee", "lee@acme.dev"), "api/c.py", "a person");
    // Vendor evidence can be forged, so `allow` for a vendor is never
    // honoured (findings H3, R2-H2): Copilot-looking commits need approval.
    let _ = (&c1, &c2);
    let (code, j) = e.verify(&e.repo, "main..work", &[]);
    assert_eq!(code, 1);
    let cs = j["commits"].as_array().unwrap();
    let row = |i: usize| {
        (
            cs[i]["vendor"].as_str().unwrap_or("-").to_string(),
            cs[i]["status"].as_str().unwrap().to_string(),
        )
    };
    assert_eq!(row(0), ("copilot".into(), "needs-approval".into()), "{j}");
    assert_eq!(row(1), ("copilot".into(), "needs-approval".into()));
    assert!(
        cs[0]["reason"].as_str().unwrap().contains("not honoured"),
        "{j}"
    );
    assert_eq!(row(2), ("codex".into(), "refused".into()));
    assert_eq!(row(3), ("claude".into(), "needs-approval".into()));
    assert_eq!(row(4), ("-".into(), "ok".into()));
    assert_eq!(cs[0]["signer_kind"], "vendor-agent");
    assert!(cs[0]["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x.as_str().unwrap().contains("Agent-Logs-Url")));
    assert_eq!(cs[4]["signer_kind"], "unsigned");
    // The table says which kind of evidence each commit has.
    let (_, table, _) = e.tenun_full(&e.repo, &["verify", "main..work"]);
    assert!(table.contains("copilot (no Tenun key)"), "{table}");
}

#[test]
fn git_ai_notes_and_agent_trace_records_are_read() {
    let e = Env::new();
    e.init_trust();
    e.git(&e.repo, &["checkout", "-q", "-b", "work"]);
    let human = ("Dana", "dana@acme.dev");
    let a = commit_as(&e, &e.repo, human, "api/a.py", "plain looking");
    e.git(
        &e.repo,
        &[
            "notes",
            "--ref=ai",
            "add",
            "-m",
            "{\"agent\":\"cursor\",\"lines\":[1,2]}",
            &a,
        ],
    );
    e.write(
        &e.repo,
        ".agent-trace/t1.json",
        r#"{"version":"0.1","tool":{"name":"claude-code"},"files":[]}"#,
    );
    let _b = commit_as(&e, &e.repo, human, "api/b.py", "with a trace record");
    let (_, j) = e.verify(&e.repo, "main..work", &[]);
    let cs = j["commits"].as_array().unwrap();
    assert_eq!(cs[0]["vendor"], "cursor", "{j}");
    assert!(cs[0]["evidence"][0].as_str().unwrap().contains("git-ai"));
    assert_eq!(cs[1]["vendor"], "claude", "{j}");
    assert!(cs[1]["evidence"][0]
        .as_str()
        .unwrap()
        .contains("Agent Trace"));
}

#[test]
fn a_tenun_key_beats_vendor_records() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &[]);
    // A commit by a granted key that also carries a Claude trailer is judged by its grant.
    e.write(&wt, "api/x.py", "x = 1\n");
    e.git(&wt, &["add", "-A"]);
    e.git(
        &wt,
        &[
            "commit",
            "-q",
            "-m",
            "x\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
        ],
    );
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 0, "{j}");
    assert_eq!(j["commits"][0]["signer_kind"], "agent");
    assert!(j["commits"][0].get("vendor").is_none());
}
