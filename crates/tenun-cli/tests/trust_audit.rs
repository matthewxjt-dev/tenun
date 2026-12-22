//! The tamper-evident audit log and the evidence report.

mod trust_common;

use serde_json::Value as J;
use trust_common::*;

fn log_lines(e: &Env) -> Vec<J> {
    let p = e.repo.join(".git/tenun/audit.jsonl");
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn grants_refusals_and_checks_are_logged_in_a_hash_chain() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &["--expires-in", "8h"]);
    assert!(!e.commit(&wt, "billing/charge.py", "x = 1\n", &[]).0);
    assert!(
        e.commit(&wt, "billing/charge.py", "x = 2\n", &["--no-verify"])
            .0
    );
    let _ = e.verify(&wt, "main..HEAD", &[]);
    e.tenun(&e.repo, &["revoke", "claude #3", "--keep", "main"]);
    let kinds: Vec<String> = log_lines(&e)
        .iter()
        .map(|v| v["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        kinds,
        ["grant", "refusal", "verify", "refusal", "revoke"],
        "{kinds:?}"
    );
    let l = log_lines(&e);
    assert_eq!(l[1]["data"]["source"], "pre-commit");
    assert_eq!(l[3]["data"]["source"], "verify");
    let ok = e.tenun(&e.repo, &["audit", "verify"]);
    assert!(
        ok.contains("ok: 5 entries") && ok.contains("chain intact"),
        "{ok}"
    );
}

#[test]
fn editing_removing_or_cutting_the_log_is_detected() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("a1", "api/", &[]);
    assert!(!e.commit(&wt, "billing/charge.py", "x = 1\n", &[]).0);
    assert!(!e.commit(&wt, "billing/charge.py", "x = 2\n", &[]).0);
    let p = e.repo.join(".git/tenun/audit.jsonl");
    let orig = std::fs::read_to_string(&p).unwrap();
    let head = e.tenun(&e.repo, &["audit", "head"]);
    let head = head.split_whitespace().nth(1).unwrap().to_string();
    // Edit: reason text changed.
    std::fs::write(&p, orig.replacen("billing/charge.py", "api/routes.py", 1)).unwrap();
    let (code, _, err) = e.tenun_full(&e.repo, &["audit", "verify"]);
    assert_eq!(code, 1);
    assert!(err.contains("broken at line"), "{err}");
    // Remove the middle entry.
    let lines: Vec<&str> = orig.lines().collect();
    std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
    assert_eq!(e.tenun_full(&e.repo, &["audit", "verify"]).0, 1);
    // Cut the tail: the chain is intact, but the kept head hash is gone.
    std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    assert_eq!(e.tenun_full(&e.repo, &["audit", "verify"]).0, 0);
    let (code, _, err) = e.tenun_full(&e.repo, &["audit", "verify", "--expect-head", &head]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("cut short or replaced"), "{err}");
    // Intact log with the kept head: fine.
    std::fs::write(&p, &orig).unwrap();
    assert_eq!(
        e.tenun_full(&e.repo, &["audit", "verify", "--expect-head", &head])
            .0,
        0
    );
}

#[test]
fn export_jsonl_and_csv_with_since() {
    let e = Env::new();
    e.init_trust();
    e.agent("a1", "api/", &[]);
    let jl = e.tenun(&e.repo, &["audit", "export", "--since", "2020-01-01"]);
    assert_eq!(jl.lines().count(), 1);
    let csv = e.tenun(&e.repo, &["audit", "export", "--format", "csv"]);
    assert!(
        csv.starts_with("seq,time,kind,who,what,hash,prev\n"),
        "{csv}"
    );
    assert!(csv.contains("granted a1 on api/"), "{csv}");
    let none = e.tenun(&e.repo, &["audit", "export", "--since", "2099-01-01"]);
    assert!(none.is_empty());
    // An export is itself checkable.
    let f = e.path("export.jsonl");
    std::fs::write(&f, &jl).unwrap();
    let ok = e.tenun(&e.repo, &["audit", "verify", "--log", f.to_str().unwrap()]);
    assert!(ok.contains("chain intact"), "{ok}");
}

#[test]
fn evidence_report_says_who_authorized_what_and_every_refusal() {
    let e = Env::new();
    e.init_trust();
    let wt = e.agent("claude #3", "api/", &["--expires-in", "8h"]);
    assert!(!e.commit(&wt, "billing/charge.py", "x = 1\n", &[]).0);
    e.git(&wt, &["reset", "-q", "--hard"]);
    assert!(e.commit(&wt, "api/routes.py", "x = 2\n", &[]).0);
    let out = e.path("evidence.md");
    e.tenun(
        &wt,
        &[
            "audit",
            "report",
            "--range",
            "main..HEAD",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    let r = std::fs::read_to_string(&out).unwrap();
    assert!(
        r.starts_with("# Change-management evidence: AI agents"),
        "{r}"
    );
    assert!(r.contains("| dana@acme.dev | `SHA256:"), "{r}");
    assert!(
        r.contains("claude #3") && r.contains("| dana@acme.dev | api/ | write |"),
        "{r}"
    );
    assert!(r.contains("| pre-commit | billing/charge.py |"), "{r}");
    assert!(
        r.contains("1 agent, 1 commit, all inside their grants"),
        "{r}"
    );
    assert!(r.contains("hash chain verifies"), "{r}");
}
