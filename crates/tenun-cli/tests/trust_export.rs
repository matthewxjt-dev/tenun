//! `tenun status --json` and `tenun report --json`: the read-only
//! `tenun.engine-export` documents.

mod trust_common;

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value as J;
use trust_common::Env;

fn json_of(e: &Env, dir: &Path, args: &[&str]) -> (i32, J, String) {
    let (code, o, err) = e.tenun_full(dir, args);
    let j: J = serde_json::from_str(&o).unwrap_or_else(|_| panic!("not JSON: {o}{err}"));
    (code, j, o)
}

/// A scenario with every kind of record: a root set-up, an agent inside its
/// scope, a hook refusal, a commit that skipped the hook (refused), an
/// unsigned commit (needs approval), a second agent that gets revoked, and
/// one `tenun verify` run in the log.
fn scenario() -> (Env, std::path::PathBuf) {
    let e = Env::new();
    // A remote URL with credentials must never reach the export.
    e.git(
        &e.repo,
        &[
            "remote",
            "add",
            "origin",
            "https://dana:s3cretT0ken@example.com/acme.git",
        ],
    );
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--expires-in", "8h"]);
    let (ok, _) = e.commit(&wt, "api/routes.py", "def routes():\n    return [1]\n", &[]);
    assert!(ok);
    let (ok, err) = e.commit(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 1\n",
        &[],
    );
    assert!(!ok, "hook should refuse: {err}");
    let (ok, _) = e.commit(
        &wt,
        "billing/charge.py",
        "def charge():\n    return 1\n",
        &["--no-verify"],
    );
    assert!(ok);
    // A person's unsigned commit on main.
    let (ok, _) = e.commit(&e.repo, "README.md", "hello\n", &[]);
    assert!(ok);
    let wt2 = e.agent("codex #2", "billing/", &["--expires-in", "1h"]);
    let (ok, _) = e.commit(
        &wt2,
        "billing/charge.py",
        "def charge():\n    return 2\n",
        &[],
    );
    assert!(ok);
    e.tenun(&e.repo, &["revoke", "codex #2", "--keep-none"]);
    // One recorded verify run of the first agent's branch.
    let _ = e.tenun_full(&wt, &["verify", "main..HEAD", "--json"]);
    (e, wt)
}

/// Everything the export could possibly write: the audit log, every ref,
/// the index, the working tree status, and TENUN_HOME (keys, floors, signers).
fn snapshot(e: &Env) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    let common = e.git(&e.repo, &["rev-parse", "--git-common-dir"]);
    let common = if Path::new(&common).is_absolute() {
        std::path::PathBuf::from(common)
    } else {
        e.repo.join(common)
    };
    let mut walk = vec![e.home.clone(), common.join("tenun")];
    while let Some(d) = walk.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for x in rd.flatten() {
            let p = x.path();
            if p.is_dir() {
                walk.push(p);
            } else {
                m.insert(
                    p.display().to_string(),
                    std::fs::read(&p).unwrap_or_default(),
                );
            }
        }
    }
    m.insert(
        "refs".into(),
        e.git(
            &e.repo,
            &["for-each-ref", "--format=%(refname) %(objectname)"],
        )
        .into_bytes(),
    );
    m.insert(
        "index".into(),
        std::fs::read(common.join("index")).unwrap_or_default(),
    );
    m.insert(
        "status".into(),
        e.git(&e.repo, &["status", "--porcelain", "--untracked-files=all"])
            .into_bytes(),
    );
    m
}

#[test]
fn status_json_outside_trust_is_a_document() {
    let e = Env::new();
    let (code, j, _) = json_of(&e, &e.repo, &["status", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(j["schema"], "tenun.engine-export");
    assert_eq!(j["schema_version"], 1);
    assert_eq!(j["kind"], "status");
    assert_eq!(j["trust"]["enabled"], false);
    assert!(j["trust"]["reason"]
        .as_str()
        .unwrap()
        .contains("trust init"));
    assert_eq!(j["agents"], serde_json::json!([]));
    assert_eq!(j["conflicts"]["applicable"], false);
    // Not even a Git repository.
    let bare = e.path("not-git");
    std::fs::create_dir_all(&bare).unwrap();
    let (code, j, _) = json_of(&e, &bare, &["status", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(j["trust"]["enabled"], false);
    assert!(j["repo"].is_null());
    // The report degrades the same way.
    let (code, j, _) = json_of(&e, &e.repo, &["report", "--json", "--since", "2026-01-01"]);
    assert_eq!(code, 0);
    assert_eq!(j["kind"], "report");
    assert_eq!(j["trust"]["enabled"], false);
    assert_eq!(j["commits"], serde_json::json!([]));
    assert_eq!(j["totals"]["commits"], 0);
}

#[test]
fn status_json_lists_agents_grants_and_audit_chain() {
    let (e, _wt) = scenario();
    let (code, j, _) = json_of(&e, &e.repo, &["status", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(j["trust"]["enabled"], true);
    assert_eq!(j["trust"]["remote_pinned"], true);
    assert_eq!(j["trust"]["roots"].as_array().unwrap().len(), 1);
    assert!(j["trust"]["roots"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));
    let agents = j["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 2, "{agents:?}");
    let a1 = agents.iter().find(|a| a["label"] == "claude #1").unwrap();
    assert_eq!(a1["status"], "active");
    assert_eq!(a1["revoked"], false);
    assert_eq!(a1["scope"], serde_json::json!(["api/"]));
    assert!(a1["key_fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));
    assert!(a1["expires_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(a1["grants"][0]["actions"], serde_json::json!(["write"]));
    assert!(a1["grants"][0]["granted_at"].is_string());
    let a2 = agents.iter().find(|a| a["label"] == "codex #2").unwrap();
    assert_eq!(a2["status"], "revoked");
    assert_eq!(a2["revoked"], true);
    assert!(a2["grants"][0]["revoked_at"].is_string());
    assert!(a2["grants"][0]["revoked_by"].is_string());
    // The audit chain.
    assert_eq!(j["audit"]["present"], true);
    assert_eq!(j["audit"]["verified"], true);
    assert_eq!(j["audit"]["first_seq"], 1);
    assert!(j["audit"]["entries"].as_u64().unwrap() >= 5);
    let (_, head_line, _) = e.tenun_full(&e.repo, &["audit", "head"]);
    assert!(head_line.contains(j["audit"]["head"].as_str().unwrap()));
}

#[test]
fn report_json_has_activity_refusals_approvals_and_revocations() {
    let (e, _wt) = scenario();
    let (code, j, _) = json_of(&e, &e.repo, &["report", "--json", "--since", "2020-01-01"]);
    assert_eq!(code, 0, "{j}");
    assert_eq!(j["kind"], "report");
    assert_eq!(j["window"]["since"], "2020-01-01T00:00:00Z");
    // main's history: initial (unsigned), set-up (root), README (unsigned), revoke anchor (root).
    let commits = j["commits"].as_array().unwrap();
    let kinds: Vec<&str> = commits
        .iter()
        .map(|c| c["signer_kind"].as_str().unwrap())
        .collect();
    assert!(
        kinds.contains(&"root") && kinds.contains(&"unsigned"),
        "{kinds:?}"
    );
    // The first agent's branch came in through the recorded verify run (log time).
    let agent_rows: Vec<&J> = commits
        .iter()
        .filter(|c| c["agent"] == "claude #1")
        .collect();
    assert_eq!(agent_rows.len(), 2, "{commits:?}");
    assert!(agent_rows.iter().all(|c| c["verdict_from"] == "verify-log"));
    assert!(agent_rows.iter().any(|c| c["status"] == "ok"));
    assert!(agent_rows.iter().any(|c| c["status"] == "refused"));
    // History from before the trust file existed is marked, not "waiting for approval".
    let initial = commits.iter().find(|c| c["subject"] == "initial").unwrap();
    assert_eq!(initial["before_trust"], true);
    assert!(commits
        .iter()
        .filter(|c| c["subject"] != "initial")
        .all(|c| c["before_trust"] == false));
    assert_eq!(j["totals"]["before_trust_commits"], 1);
    let ap = j["approvals_needed"].as_array().unwrap();
    assert_eq!(ap.len(), 1, "{ap:?}");
    assert_eq!(ap[0]["paths"], serde_json::json!(["README.md"]));
    // Activity per day and agent.
    let act = j["activity"].as_array().unwrap();
    let a1 = act.iter().find(|a| a["agent"] == "claude #1").unwrap();
    assert_eq!(a1["commits"], 2);
    assert_eq!(a1["refused"], 1);
    assert_eq!(a1["signer_kind"], "agent");
    assert!(a1["paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "billing/charge.py"));
    assert_eq!(a1["day"].as_str().unwrap().len(), 10);
    // Refusals: the hook's and the check's, each with its reason.
    let refs = j["refusals"].as_array().unwrap();
    assert!(refs.iter().any(|r| r["source"] == "pre-commit"), "{refs:?}");
    assert!(refs.iter().any(|r| r["source"] == "verify"), "{refs:?}");
    assert!(refs.iter().all(|r| r["reason"]
        .as_str()
        .unwrap()
        .contains("may not change billing/charge.py")
        || r["source"] != "pre-commit"));
    assert!(refs.iter().filter(|r| r["audit_seq"].is_u64()).count() >= 2);
    // Unsigned work waits for a person.
    let ap = j["approvals_needed"].as_array().unwrap();
    assert!(!ap.is_empty());
    assert!(ap.iter().all(|a| a["signer_kind"] == "unsigned"));
    // Grants and the revocation in the window.
    assert_eq!(j["grants_issued"].as_array().unwrap().len(), 2);
    let rv = j["revocations"].as_array().unwrap();
    assert_eq!(rv.len(), 1);
    assert_eq!(rv[0]["agent"], "codex #2");
    assert_eq!(j["verify_runs"].as_array().unwrap().len(), 1);
    assert_eq!(j["conflicts"]["applicable"], false);
    assert_eq!(j["totals"]["revocations"], 1);
    assert_eq!(j["audit"]["verified"], true);
    // A window after everything: empty but complete.
    let (code, j, _) = json_of(&e, &e.repo, &["report", "--json", "--since", "2999-01-01"]);
    assert_eq!(code, 0);
    assert_eq!(j["commits"], serde_json::json!([]));
    assert_eq!(
        j["agents"].as_array().unwrap().len(),
        2,
        "agents are always listed"
    );
}

#[test]
fn exports_write_nothing() {
    let (e, wt) = scenario();
    let before = snapshot(&e);
    for dir in [&e.repo, &wt] {
        json_of(&e, dir, &["status", "--json"]);
        json_of(&e, dir, &["report", "--json", "--since", "2020-01-01"]);
        json_of(&e, dir, &["report", "--json"]);
    }
    let after = snapshot(&e);
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    assert!(changed.is_empty(), "the export wrote: {changed:?}");
}

#[test]
fn exports_print_no_secrets() {
    let (e, wt) = scenario();
    let mut out = String::new();
    for dir in [&e.repo, &wt] {
        out.push_str(&json_of(&e, dir, &["status", "--json"]).2);
        out.push_str(&json_of(&e, dir, &["report", "--json", "--since", "2020-01-01"]).2);
    }
    assert!(!out.contains("PRIVATE KEY"));
    assert!(!out.contains("test root passphrase"));
    assert!(!out.contains("s3cretT0ken"), "remote credentials leaked");
    assert!(!out.contains("example.com"), "remote URL leaked");
    assert!(!out.contains("dana@acme.dev>"), "author e-mail leaked");
    // No line of any private key file (agents' or root's) appears.
    let mut keys = vec![];
    let mut walk = vec![e.home.clone()];
    while let Some(d) = walk.pop() {
        for x in std::fs::read_dir(&d).unwrap().flatten() {
            let p = x.path();
            if p.is_dir() {
                walk.push(p);
            } else if p.file_name().unwrap() == "id_ed25519" {
                keys.push(std::fs::read_to_string(&p).unwrap());
            }
        }
    }
    assert!(keys.len() >= 3, "root + 2 agents");
    for k in keys {
        for line in k
            .lines()
            .filter(|l| !l.starts_with("-----") && l.len() > 16)
        {
            assert!(!out.contains(line), "private key material in the export");
        }
    }
}

#[test]
fn status_json_reports_a_broken_audit_chain() {
    let (e, _wt) = scenario();
    let log = e.repo.join(".git/tenun/audit.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    let edited = text.replacen("\"kind\":\"refusal\"", "\"kind\":\"commit\"", 1);
    assert_ne!(text, edited);
    std::fs::write(&log, edited).unwrap();
    let (code, j, _) = json_of(&e, &e.repo, &["status", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(j["audit"]["verified"], false);
    assert!(j["audit"]["broken"]["line"].as_u64().unwrap() >= 1);
    assert!(j["audit"]["broken"]["reason"]
        .as_str()
        .unwrap()
        .contains("edited"));
    // --log reads another file.
    let other = e.path("other.jsonl");
    let (_, j, _) = json_of(
        &e,
        &e.repo,
        &["status", "--json", "--log", other.to_str().unwrap()],
    );
    assert_eq!(j["audit"]["present"], false);
}

#[test]
fn report_json_errors_are_json() {
    let (e, _wt) = scenario();
    let (code, j, _) = json_of(&e, &e.repo, &["report", "--json", "--since", "yesterday"]);
    assert_eq!(code, 1);
    assert_eq!(j["schema"], "tenun.engine-export");
    assert!(j["error"].as_str().unwrap().contains("bad time"));
    let (code, j, _) = json_of(&e, &e.repo, &["report", "--json", "--rev=--all"]);
    assert_eq!(code, 1);
    assert!(j["error"].as_str().unwrap().contains("bad revision"));
}

#[test]
fn report_limit_truncates_to_the_newest() {
    let (e, _wt) = scenario();
    let (_, j, _) = json_of(
        &e,
        &e.repo,
        &["report", "--json", "--since", "2020-01-01", "--limit", "1"],
    );
    assert_eq!(j["commits_truncated"], true);
    let head = e.git(&e.repo, &["rev-parse", "HEAD"]);
    let main_rows: Vec<&J> = j["commits"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["verdict_from"] == "judged-now" || c["time_from"] == "commit-date")
        .collect();
    assert_eq!(main_rows.len(), 1);
    assert_eq!(main_rows[0]["sha"], head);
}

#[test]
fn report_without_json_is_the_evidence_page() {
    let (e, _wt) = scenario();
    let out = e.tenun(&e.repo, &["report", "--since", "2020-01-01"]);
    assert!(out.starts_with("# Change-management evidence: AI agents"));
}
