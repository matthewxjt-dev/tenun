//! Read-only JSON export for dashboards and orchestrators (Engine):
//! `tenun status --json` and `tenun report --json --since <date>`.
//! The schema is `tenun.engine-export`, version [`VERSION`].
//!
//! Rules:
//! - **Read-only.** Nothing here appends to the audit log, moves a ref,
//!   writes `$TENUN_HOME` (not even the remembered trust floor) or touches
//!   the working tree. Commits are judged with [`verify::check_commit`],
//!   which reads only, instead of `verify`, which records its run.
//! - **No secrets.** Only public keys and their fingerprints; never key
//!   files, passphrases, tokens or remote URLs (which can hold credentials).
//!   Person e-mail addresses are dropped too: authors are names only.
//! - **Always a document.** Outside a trust repository the status export is
//!   still valid JSON (`trust.enabled: false`), so a collector never has to
//!   parse an error message.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde_json::{json, Value as J};
use tenun_core::caps::{self, Grant, Key};
use tenun_core::change::ChangeId;
use tenun_core::hash::hex;
use tenun_core::Repo;

use super::audit;
use super::gitx::{find_git, Git};
use super::store::{self, At, Trust, CONFIG_FILE};
use super::verify::{self, Status};
use super::{clean_text, fmt_time, sshkey};
use crate::Result;

pub const SCHEMA: &str = "tenun.engine-export";
/// Bumped only for a change that is not additive (a field removed, renamed or
/// given another meaning). New fields keep the version.
pub const VERSION: u32 = 1;
/// Most commits one report judges (newest kept); `truncated` says when more matched.
pub const DEFAULT_LIMIT: usize = 2000;
const MAX_PATHS_PER_DAY: usize = 50;

pub struct ReportOpts<'a> {
    pub since_ms: i64,
    pub until_ms: Option<i64>,
    /// The revision whose history is walked (default HEAD).
    pub rev: Option<&'a str>,
    pub limit: usize,
    pub log: Option<&'a Path>,
    pub now: i64,
}

fn header(kind: &str, now: i64) -> serde_json::Map<String, J> {
    let mut m = serde_json::Map::new();
    m.insert("schema".into(), json!(SCHEMA));
    m.insert("schema_version".into(), json!(VERSION));
    m.insert("kind".into(), json!(kind));
    m.insert("generated_at".into(), json!(fmt_time(now)));
    m.insert("generated_at_ms".into(), json!(now));
    m.insert("tenun_version".into(), json!(env!("CARGO_PKG_VERSION")));
    m
}

fn time_or_null(ms: Option<i64>) -> J {
    ms.map(|t| json!(fmt_time(t))).unwrap_or(J::Null)
}

fn day_of(ms: i64) -> String {
    fmt_time(ms)[..10].to_string()
}

/// `Name <mail>` → `Name` (e-mail addresses are personal data; not exported).
fn name_only(ident: &str) -> String {
    let s = match ident.find('<') {
        Some(i) => ident[..i].trim(),
        None => ident.trim(),
    };
    clean_text(s)
}

fn key_fp(k: &Key) -> String {
    sshkey::fingerprint(k)
}

/// A signer label from `verify`: an author identity loses its e-mail.
fn signer_label(kind: &str, signer: &str) -> String {
    match kind {
        "root" | "agent" => clean_text(signer),
        _ => name_only(signer),
    }
}

// ---------------------------------------------------------------- repository and trust

fn repo_json(git: &Git) -> J {
    let head = git.resolve("HEAD");
    let branch = git
        .run(&["symbolic-ref", "--quiet", "--short", "HEAD"])
        .ok()
        .map(|b| clean_text(b.trim()));
    let root = git
        .toplevel()
        .ok()
        .and_then(|p| p.file_name().map(|n| clean_text(&n.to_string_lossy())));
    json!({
        "name": root,
        "head": head,
        "branch": branch,
    })
}

/// active, expired, revoked or invalid, judged now.
fn grant_status(t: &Trust, g: &Grant, now: i64) -> &'static str {
    match t.chain_usable(
        &g.id,
        At {
            ms: now,
            commit: None,
        },
    ) {
        Ok(_) => "active",
        Err(e) if e.contains("revoked") => "revoked",
        Err(e) if e.contains("expired") => "expired",
        Err(_) => "invalid",
    }
}

/// The valid revocations of this grant itself: (record id, revoker, signed at).
fn revocations_of(t: &Trust, g: &Grant) -> Vec<(ChangeId, Key, Option<i64>)> {
    t.repo
        .revokes_of(&g.id)
        .iter()
        .filter(|(_, author)| caps::revoke_valid(&t.repo, author, &g.id, &t.roots))
        .map(|(rc, author)| (*rc, *author, audit::signed_at(t, rc)))
        .collect()
}

fn grant_json(t: &Trust, g: &Grant, now: i64) -> J {
    let revs = revocations_of(t, g);
    let status = grant_status(t, g, now);
    let chain = caps::chain(&t.repo, &g.id, &t.roots)
        .map(|ch| {
            ch.iter()
                .map(|x| json!(t.label_of(&x.issuer)))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "id": caps::grant_id_str(&g.id),
        "scope": g.scope.iter().map(|p| caps::scope_display(p)).collect::<Vec<_>>(),
        "actions": caps::actions_list(g.actions),
        "issuer": t.label_of(&g.issuer),
        "issuer_fingerprint": key_fp(&g.issuer),
        "chain": chain,
        "delegated": g.proof.is_some(),
        "granted_at": time_or_null(audit::signed_at(t, &g.id.change)),
        "expires_at": time_or_null(g.not_after.map(|x| x as i64)),
        "expires_at_ms": g.not_after,
        "status": status,
        "revoked": status == "revoked" || !revs.is_empty(),
        "revoked_at": time_or_null(revs.iter().filter_map(|r| r.2).min()),
        "revoked_by": revs.first().map(|r| t.label_of(&r.1)),
    })
}

/// One entry per agent key, with its grants. Agent-level fields summarize
/// them: `status` is the best grant's (active > expired > revoked > invalid),
/// `scope` the union of the active grants' scopes (all grants' when none is
/// active), `expires_at` the latest expiry among active grants (null when an
/// active grant never expires or none is active).
fn agents_json(t: &Trust, now: i64) -> Vec<J> {
    let mut by_key: BTreeMap<String, (Key, Vec<&Grant>)> = BTreeMap::new();
    for g in t.repo.grants() {
        by_key
            .entry(hex(&g.aud))
            .or_insert_with(|| (g.aud, vec![]))
            .1
            .push(g);
    }
    let rank = |s: &str| match s {
        "active" => 0,
        "expired" => 1,
        "revoked" => 2,
        _ => 3,
    };
    let mut out = Vec::new();
    for (khex, (k, gs)) in by_key {
        let grants: Vec<J> = gs.iter().map(|g| grant_json(t, g, now)).collect();
        let status = grants
            .iter()
            .filter_map(|g| g["status"].as_str())
            .min_by_key(|s| rank(s))
            .unwrap_or("invalid")
            .to_string();
        let active: Vec<&J> = grants.iter().filter(|g| g["status"] == "active").collect();
        let pick: Vec<&J> = if active.is_empty() {
            grants.iter().collect()
        } else {
            active.clone()
        };
        let scope: BTreeSet<String> = pick
            .iter()
            .flat_map(|g| g["scope"].as_array().cloned().unwrap_or_default())
            .filter_map(|s| s.as_str().map(str::to_string))
            .collect();
        let expires = if active.is_empty() || active.iter().any(|g| g["expires_at_ms"].is_null()) {
            None
        } else {
            active
                .iter()
                .filter_map(|g| g["expires_at_ms"].as_i64())
                .max()
        };
        out.push(json!({
            "label": t.label_of(&k),
            "key": khex,
            "key_fingerprint": key_fp(&k),
            "status": status,
            "revoked": status == "revoked",
            "scope": scope.into_iter().collect::<Vec<_>>(),
            "expires_at": time_or_null(expires),
            "expires_at_ms": expires,
            "grants": grants,
        }));
    }
    out
}

fn trust_json(t: &Trust) -> J {
    let floor_ok = t.cfg.trust_floor.as_ref().map(|f| match &t.tip {
        None => false,
        Some(tip) => tip == f || t.git.is_ancestor(f, tip),
    });
    json!({
        "enabled": true,
        "config": CONFIG_FILE,
        "repo_id": t.cfg.repo_id,
        "roots": t.cfg.roots.iter().map(|r| json!({
            "label": clean_text(&r.label),
            "fingerprint": sshkey::parse_public(&r.key).map(|k| key_fp(&k)).unwrap_or_default(),
        })).collect::<Vec<_>>(),
        "trust_ref": store::TRUST_REF,
        "trust_tip": t.tip,
        "records": t.repo.len(),
        "ignored_records": t.skipped.iter().map(|s| clean_text(s)).collect::<Vec<_>>(),
        "trust_floor": t.cfg.trust_floor,
        "trust_floor_ok": floor_ok,
        "remote_pinned": t.cfg.remote.is_some(),
        "policy": {
            "unsigned": t.cfg.policy.unsigned.as_str(),
            "unsigned_agents": t.cfg.policy.unsigned_agents.as_str(),
        },
    })
}

fn trust_disabled(reason: &str) -> J {
    json!({ "enabled": false, "reason": reason })
}

// ---------------------------------------------------------------- audit log

fn audit_json(path: Option<&Path>) -> (J, Vec<J>) {
    let Some(p) = path else {
        return (
            json!({"present": false, "entries": 0, "head": audit::GENESIS, "verified": null, "broken": null}),
            vec![],
        );
    };
    let text = match std::fs::read_to_string(p) {
        Ok(t) => t,
        Err(_) => {
            return (
                json!({"present": false, "entries": 0, "head": audit::GENESIS, "verified": null, "broken": null}),
                vec![],
            )
        }
    };
    let c = audit::check_live(&text);
    let entries: Vec<J> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let last = entries.last().and_then(|e| e["at"].as_i64());
    (
        json!({
            "present": true,
            "entries": c.entries,
            "first_seq": c.first_seq,
            "head": c.head,
            "verified": c.broken.is_none(),
            "broken": c.broken.as_ref().map(|(line, why)| json!({"line": line, "reason": clean_text(why)})),
            "last_entry_at": time_or_null(last),
        }),
        entries,
    )
}

fn log_path(git: Option<&Git>, log: Option<&Path>) -> Option<std::path::PathBuf> {
    match log {
        Some(p) => Some(p.to_path_buf()),
        None => audit::log_path(git).ok(),
    }
}

// ---------------------------------------------------------------- conflicts (Tenun store)

/// Open structural conflicts in a Tenun store next to the Git repository,
/// read without the fix-ups `Store::open` does (no truncation, no chmod).
fn conflicts_json(git: &Git, t: Option<&Trust>) -> J {
    let Some(root) = git
        .toplevel()
        .ok()
        .and_then(|p| crate::store::find_root(&p))
    else {
        return json!({"applicable": false, "count": 0, "items": []});
    };
    let bytes = match std::fs::read(crate::store::meta(&root).join("changes")) {
        Ok(b) => b,
        Err(_) => return json!({"applicable": true, "count": 0, "items": []}),
    };
    let mut changes = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        let Some(raw) = bytes.get(i + 4..i + 4 + n) else {
            break;
        };
        if let Ok(c) = tenun_core::Change::decode_before_name_rule(raw.to_vec()) {
            changes.push(std::sync::Arc::new(c));
        }
        i += 4 + n;
    }
    let mut repo = Repo::new();
    repo.insert_all(&changes);
    let label = |k: &[u8; 32]| match t {
        Some(t) => t.label_of(k),
        None => format!("key {}", &hex(k)[..12]),
    };
    let items: Vec<J> = crate::ops::conflicts(&repo)
        .iter()
        .map(|c| {
            json!({
                "name": clean_text(&c.name),
                "module": clean_text(&c.module),
                "field": crate::ops::field_str(c.field),
                "sides": c.candidates.iter().map(|w| json!({
                    "change": w.change.to_hex(),
                    "author": label(&w.author),
                    "deletes": w.value.is_none(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({"applicable": true, "count": items.len(), "items": items})
}

// ---------------------------------------------------------------- status

/// `tenun status --json`: who may change what right now, and the audit chain.
pub fn status(here: &Path, log: Option<&Path>, now: i64) -> J {
    let mut m = header("status", now);
    let git = find_git(here);
    let lp = log_path(git.as_ref(), log);
    let (audit_j, _) = audit_json(lp.as_deref());
    let Some(git) = git else {
        m.insert("repo".into(), J::Null);
        m.insert(
            "trust".into(),
            trust_disabled("not inside a Git repository"),
        );
        m.insert("agents".into(), json!([]));
        m.insert(
            "conflicts".into(),
            json!({"applicable": false, "count": 0, "items": []}),
        );
        m.insert("audit".into(), audit_j);
        return J::Object(m);
    };
    m.insert("repo".into(), repo_json(&git));
    match super::cli::load_trusted(&git) {
        Ok(t) => {
            m.insert("trust".into(), trust_json(&t));
            m.insert("agents".into(), J::Array(agents_json(&t, now)));
            m.insert("conflicts".into(), conflicts_json(&git, Some(&t)));
        }
        Err(e) => {
            let has_cfg =
                git.show_file("HEAD", CONFIG_FILE).is_some() || git.dir.join(CONFIG_FILE).exists();
            m.insert(
                "trust".into(),
                trust_disabled(&if has_cfg {
                    format!("cannot read the trust set: {}", clean_text(&e.0))
                } else {
                    format!("no {CONFIG_FILE} (run `tenun trust init`)")
                }),
            );
            m.insert("agents".into(), json!([]));
            m.insert("conflicts".into(), conflicts_json(&git, None));
        }
    }
    m.insert("audit".into(), audit_j);
    J::Object(m)
}

// ---------------------------------------------------------------- report

struct CommitRow {
    sha: String,
    at_ms: i64,
    /// commit-date (from the commit) or log (when Tenun saw it).
    time_from: &'static str,
    signer: String,
    signer_kind: String,
    key: Option<String>,
    grant: Option<String>,
    vendor: Option<String>,
    status: String,
    reason: String,
    paths: Vec<String>,
    subject: String,
    /// verify-log (a recorded `tenun verify` run) or judged-now (this export).
    verdict_from: &'static str,
    merge: bool,
    /// Made before `.tenun-trust.json` existed in this history: no key could
    /// have signed it, so it is not counted as waiting for approval.
    before_trust: bool,
}

fn row_json(r: &CommitRow, fps: &HashMap<String, String>) -> J {
    json!({
        "sha": r.sha,
        "time": fmt_time(r.at_ms),
        "day": day_of(r.at_ms),
        "time_from": r.time_from,
        "agent": r.signer,
        "signer_kind": r.signer_kind,
        "key_fingerprint": r.key.as_ref().and_then(|k| fps.get(k)),
        "grant": r.grant,
        "vendor": r.vendor,
        "status": r.status,
        "reason": r.reason,
        "verdict_from": r.verdict_from,
        "merge": r.merge,
        "before_trust": r.before_trust,
        "subject": r.subject,
        "paths": r.paths,
    })
}

fn str_list(v: &J) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(J::as_str).map(clean_text).collect())
        .unwrap_or_default()
}

/// `tenun report --json --since <date>`: what every agent changed, by day,
/// what was refused or waits for approval, grants and revocations, the
/// checks that ran, and the audit chain. Judged against the trust set at HEAD.
pub fn report(here: &Path, o: &ReportOpts) -> Result<J> {
    let mut m = header("report", o.now);
    m.insert(
        "window".into(),
        json!({
            "since": fmt_time(o.since_ms),
            "since_ms": o.since_ms,
            "until": time_or_null(o.until_ms),
            "until_ms": o.until_ms,
        }),
    );
    let in_window = |at: i64| at >= o.since_ms && o.until_ms.is_none_or(|u| at < u);
    let git = find_git(here);
    let lp = log_path(git.as_ref(), o.log);
    let (audit_j, entries) = audit_json(lp.as_deref());
    let Some(git) = git else {
        let s = status(here, o.log, o.now);
        for k in ["repo", "trust", "agents", "conflicts"] {
            m.insert(k.into(), s[k].clone());
        }
        empty_report(&mut m, audit_j);
        return Ok(J::Object(m));
    };
    m.insert("repo".into(), repo_json(&git));
    let t = match super::cli::load_trusted(&git) {
        Ok(t) => t,
        Err(_) => {
            let s = status(here, o.log, o.now);
            for k in ["trust", "agents", "conflicts"] {
                m.insert(k.into(), s[k].clone());
            }
            empty_report(&mut m, audit_j);
            return Ok(J::Object(m));
        }
    };
    let agents = agents_json(&t, o.now);
    let fps: HashMap<String, String> = agents
        .iter()
        .filter_map(|a| {
            Some((
                a["key"].as_str()?.to_string(),
                a["key_fingerprint"].as_str()?.to_string(),
            ))
        })
        .chain(t.roots.iter().map(|k| (hex(k), key_fp(k))))
        .collect();

    // Latest recorded verdict per commit, from `tenun verify` runs in the log.
    let mut logged: HashMap<String, &J> = HashMap::new();
    for e in &entries {
        let d = &e["data"];
        if (e["kind"] == "commit" || e["kind"] == "refusal") && d["source"] == "verify" {
            if let Some(sha) = d["sha"].as_str() {
                logged.insert(sha.to_string(), e);
            }
        }
    }

    // The history of `rev` in the window, judged now with check_commit (read-only).
    let rev = o.rev.unwrap_or("HEAD");
    if rev.starts_with('-') {
        crate::bail!("bad revision `{}`", clean_text(rev));
    }
    let mut rows: Vec<CommitRow> = Vec::new();
    let mut truncated = false;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if let Some(tip) = git.resolve(&format!("{rev}^{{commit}}")) {
        let since = format!("--since={}", o.since_ms / 1000);
        let mut spec: Vec<String> = vec![since];
        if let Some(u) = o.until_ms {
            spec.push(format!("--until={}", u / 1000));
        }
        spec.push(tip.clone());
        let spec_ref: Vec<&str> = spec.iter().map(String::as_str).collect();
        // Commits whose tree has the trust file: the commit that added it and
        // its descendants (a side branch started earlier lacks it until merged).
        let mut with_trust: BTreeSet<String> = BTreeSet::new();
        let added = git
            .run(&[
                "log",
                "--format=%H",
                "--diff-filter=A",
                &tip,
                "--",
                CONFIG_FILE,
            ])
            .unwrap_or_default();
        for a in added.lines().filter(|l| !l.is_empty()) {
            with_trust.insert(a.to_string());
            with_trust.extend(git.rev_list(&["--ancestry-path", &format!("{a}..{tip}")])?);
        }
        let mut shas = git.rev_list(&spec_ref)?;
        if shas.len() > o.limit {
            truncated = true;
            shas = shas.split_off(shas.len() - o.limit);
        }
        git.prefetch(&shas);
        for sha in shas {
            let c = git.commit(&sha)?;
            let at = c.committer_time().map(|s| s * 1000).unwrap_or(o.now);
            // Git's --since prunes the walk; this is the exact window.
            if !in_window(at) {
                continue;
            }
            seen.insert(sha.clone());
            if let Some(e) = logged.get(&sha) {
                let d = &e["data"];
                rows.push(CommitRow {
                    sha: sha.clone(),
                    at_ms: at,
                    time_from: "commit-date",
                    signer_kind: d["signer_kind"].as_str().unwrap_or("").to_string(),
                    signer: signer_label(
                        d["signer_kind"].as_str().unwrap_or(""),
                        d["signer"].as_str().unwrap_or(""),
                    ),
                    key: d["key"].as_str().map(str::to_string),
                    grant: d["grant"].as_str().map(str::to_string),
                    vendor: d["vendor"].as_str().map(clean_text),
                    status: d["status"].as_str().unwrap_or("").to_string(),
                    reason: clean_text(d["reason"].as_str().unwrap_or("")),
                    paths: str_list(&d["paths"]),
                    subject: clean_text(&c.subject().chars().take(120).collect::<String>()),
                    verdict_from: "verify-log",
                    merge: c.parents.len() > 1,
                    before_trust: !with_trust.contains(&sha),
                });
                continue;
            }
            // Judge at the commit's own time: it was pushed then or later,
            // and a dashboard should not turn yesterday's work red because
            // a grant expired since. `tenun verify` judges at push time.
            let r = verify::check_commit(
                &t,
                &c,
                &verify::Opts {
                    pushed_at_ms: at,
                    ..Default::default()
                },
            )?;
            rows.push(CommitRow {
                sha: sha.clone(),
                at_ms: at,
                time_from: "commit-date",
                signer: signer_label(&r.signer_kind, &r.signer),
                signer_kind: r.signer_kind.clone(),
                key: r.key.clone(),
                grant: r.grant.clone(),
                vendor: r.vendor.as_deref().map(clean_text),
                status: r.status.as_str().to_string(),
                reason: clean_text(&r.reason),
                paths: r.paths.iter().map(|p| clean_text(p)).collect(),
                subject: clean_text(&r.subject),
                verdict_from: "judged-now",
                merge: r.is_merge,
                before_trust: !with_trust.contains(&sha),
            });
        }
    }
    // Commits a recorded verify run saw that are not in this history (other
    // branches, CI): included at the time Tenun saw them.
    for e in &entries {
        let d = &e["data"];
        let at = e["at"].as_i64().unwrap_or(0);
        if !(e["kind"] == "commit" || e["kind"] == "refusal")
            || d["source"] != "verify"
            || !in_window(at)
        {
            continue;
        }
        let Some(sha) = d["sha"].as_str() else {
            continue;
        };
        if seen.contains(sha)
            || logged
                .get(sha)
                .map(|x| !std::ptr::eq(*x, e))
                .unwrap_or(true)
        {
            continue;
        }
        seen.insert(sha.to_string());
        rows.push(CommitRow {
            sha: sha.to_string(),
            at_ms: at,
            time_from: "log",
            signer_kind: d["signer_kind"].as_str().unwrap_or("").to_string(),
            signer: signer_label(
                d["signer_kind"].as_str().unwrap_or(""),
                d["signer"].as_str().unwrap_or(""),
            ),
            key: d["key"].as_str().map(str::to_string),
            grant: d["grant"].as_str().map(str::to_string),
            vendor: d["vendor"].as_str().map(clean_text),
            status: d["status"].as_str().unwrap_or("").to_string(),
            reason: clean_text(d["reason"].as_str().unwrap_or("")),
            paths: str_list(&d["paths"]),
            subject: String::new(),
            verdict_from: "verify-log",
            merge: false,
            before_trust: false,
        });
    }
    rows.sort_by(|a, b| a.at_ms.cmp(&b.at_ms).then(a.sha.cmp(&b.sha)));

    // Activity: one row per (day, agent, signer kind).
    #[derive(Default)]
    struct Day {
        commits: usize,
        ok: usize,
        needs_approval: usize,
        refused: usize,
        before_trust: usize,
        paths: BTreeSet<String>,
        fp: Option<String>,
    }
    let mut days: BTreeMap<(String, String, String), Day> = BTreeMap::new();
    for r in &rows {
        let d = days
            .entry((day_of(r.at_ms), r.signer.clone(), r.signer_kind.clone()))
            .or_default();
        d.commits += 1;
        match r.status.as_str() {
            "ok" => d.ok += 1,
            _ if r.before_trust => d.before_trust += 1,
            "needs-approval" => d.needs_approval += 1,
            _ => d.refused += 1,
        }
        d.paths.extend(r.paths.iter().cloned());
        if d.fp.is_none() {
            d.fp = r.key.as_ref().and_then(|k| fps.get(k)).cloned();
        }
    }
    let activity: Vec<J> = days
        .into_iter()
        .map(|((day, agent, kind), d)| {
            json!({
                "day": day,
                "agent": agent,
                "signer_kind": kind,
                "key_fingerprint": d.fp,
                "commits": d.commits,
                "ok": d.ok,
                "needs_approval": d.needs_approval,
                "refused": d.refused,
                "before_trust": d.before_trust,
                "paths_changed": d.paths.len(),
                "paths": d.paths.iter().take(MAX_PATHS_PER_DAY).collect::<Vec<_>>(),
                "paths_truncated": d.paths.len() > MAX_PATHS_PER_DAY,
            })
        })
        .collect();

    // Refusals: every refused attempt the log recorded (hooks and checks),
    // plus refused commits this export judged that no run recorded.
    let mut refusals: Vec<J> = Vec::new();
    for e in &entries {
        let at = e["at"].as_i64().unwrap_or(0);
        if e["kind"] != "refusal" || !in_window(at) {
            continue;
        }
        let d = &e["data"];
        let kind = d["signer_kind"].as_str().unwrap_or("agent");
        let who = d["agent"].as_str().or(d["signer"].as_str()).unwrap_or("");
        refusals.push(json!({
            "time": fmt_time(at),
            "day": day_of(at),
            "agent": signer_label(kind, who),
            "key_fingerprint": d["agent_key"].as_str().or(d["key"].as_str()).and_then(|k| fps.get(k)),
            "source": clean_text(d["source"].as_str().unwrap_or("")),
            "sha": d["sha"],
            "paths": str_list(&d["paths"]),
            "reason": clean_text(d["reason"].as_str().unwrap_or("")),
            "audit_seq": e["seq"],
            "audit_hash": e["hash"],
        }));
    }
    for r in rows
        .iter()
        .filter(|r| r.status == "refused" && r.verdict_from == "judged-now" && !r.before_trust)
    {
        refusals.push(json!({
            "time": fmt_time(r.at_ms),
            "day": day_of(r.at_ms),
            "agent": r.signer,
            "key_fingerprint": r.key.as_ref().and_then(|k| fps.get(k)),
            "source": "report",
            "sha": r.sha,
            "paths": r.paths,
            "reason": r.reason,
            "audit_seq": null,
            "audit_hash": null,
        }));
    }
    refusals.sort_by(|a, b| a["time"].as_str().cmp(&b["time"].as_str()));

    let approvals: Vec<J> = rows
        .iter()
        .filter(|r| r.status == Status::NeedsApproval.as_str() && !r.before_trust)
        .map(|r| {
            json!({
                "sha": r.sha,
                "time": fmt_time(r.at_ms),
                "day": day_of(r.at_ms),
                "agent": r.signer,
                "signer_kind": r.signer_kind,
                "vendor": r.vendor,
                "paths": r.paths,
                "reason": r.reason,
            })
        })
        .collect();

    // Grants and revocations signed in the window (from the signed records).
    let mut grants_w = Vec::new();
    let mut revokes_w = Vec::new();
    for g in t.repo.grants() {
        let at = audit::signed_at(&t, &g.id.change);
        if at.is_some_and(in_window) {
            let mut gj = grant_json(&t, g, o.now);
            gj["agent"] = json!(t.label_of(&g.aud));
            gj["key_fingerprint"] = json!(key_fp(&g.aud));
            grants_w.push(gj);
        }
        for (rc, by, at) in revocations_of(&t, g) {
            if at.is_some_and(in_window) {
                revokes_w.push(json!({
                    "record": rc.to_hex(),
                    "time": time_or_null(at),
                    "by": t.label_of(&by),
                    "agent": t.label_of(&g.aud),
                    "key_fingerprint": key_fp(&g.aud),
                    "grant": caps::grant_id_str(&g.id),
                    "keeps": t.revoke_keeps(&rc),
                }));
            }
        }
    }

    let runs: Vec<J> = entries
        .iter()
        .filter(|e| e["kind"] == "verify" && in_window(e["at"].as_i64().unwrap_or(0)))
        .map(|e| {
            let d = &e["data"];
            json!({
                "time": e["time"],
                "range": clean_text(d["range"].as_str().unwrap_or("")),
                "commits": d["commits"],
                "ok": d["ok"],
                "needs_approval": d["needs_approval"],
                "refused": d["refused"],
                "summary": clean_text(d["summary"].as_str().unwrap_or("")),
                "audit_seq": e["seq"],
            })
        })
        .collect();

    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries
        .iter()
        .filter(|e| in_window(e["at"].as_i64().unwrap_or(0)))
    {
        *by_kind
            .entry(e["kind"].as_str().unwrap_or("").to_string())
            .or_default() += 1;
    }
    let mut audit_j = audit_j;
    audit_j["window_entries"] = json!(by_kind.values().sum::<usize>());
    audit_j["window_by_kind"] = json!(by_kind);

    let conflicts = conflicts_json(&git, Some(&t));
    let active_agents: BTreeSet<&str> = rows
        .iter()
        .filter(|r| r.signer_kind == "agent")
        .map(|r| r.signer.as_str())
        .collect();
    m.insert(
        "totals".into(),
        json!({
            "commits": rows.len(),
            "agent_commits": rows.iter().filter(|r| r.signer_kind == "agent").count(),
            "agents_active": active_agents.len(),
            "ok": rows.iter().filter(|r| r.status == "ok").count(),
            "needs_approval": approvals.len(),
            "refused_commits": rows.iter().filter(|r| r.status == "refused" && !r.before_trust).count(),
            "before_trust_commits": rows.iter().filter(|r| r.before_trust).count(),
            "refusals": refusals.len(),
            "conflicts": conflicts["count"],
            "grants_issued": grants_w.len(),
            "revocations": revokes_w.len(),
        }),
    );
    m.insert("trust".into(), trust_json(&t));
    m.insert("agents".into(), J::Array(agents));
    m.insert("activity".into(), J::Array(activity));
    m.insert(
        "commits".into(),
        J::Array(rows.iter().map(|r| row_json(r, &fps)).collect()),
    );
    m.insert("commits_truncated".into(), json!(truncated));
    m.insert("refusals".into(), J::Array(refusals));
    m.insert("approvals_needed".into(), J::Array(approvals));
    m.insert("conflicts".into(), conflicts);
    m.insert("grants_issued".into(), J::Array(grants_w));
    m.insert("revocations".into(), J::Array(revokes_w));
    m.insert("verify_runs".into(), J::Array(runs));
    m.insert("audit".into(), audit_j);
    Ok(J::Object(m))
}

fn empty_report(m: &mut serde_json::Map<String, J>, audit_j: J) {
    m.entry("repo").or_insert(J::Null);
    m.insert(
        "totals".into(),
        json!({"commits": 0, "agent_commits": 0, "agents_active": 0, "ok": 0, "needs_approval": 0,
               "refused_commits": 0, "before_trust_commits": 0, "refusals": 0, "conflicts": 0, "grants_issued": 0, "revocations": 0}),
    );
    for k in [
        "activity",
        "commits",
        "refusals",
        "approvals_needed",
        "grants_issued",
        "revocations",
        "verify_runs",
    ] {
        m.insert(k.into(), json!([]));
    }
    m.insert("commits_truncated".into(), json!(false));
    m.insert("audit".into(), audit_j);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_drop_email_and_controls() {
        assert_eq!(name_only("Dana Q <dana@acme.dev>"), "Dana Q");
        assert_eq!(name_only("plain"), "plain");
        assert_eq!(name_only("x\u{1b}[2J <a@b>"), "x\\u{1b}[2J");
        assert_eq!(signer_label("unsigned", "Dana <d@x>"), "Dana");
        assert_eq!(signer_label("agent", "claude #1"), "claude #1");
    }

    #[test]
    fn days_are_utc() {
        assert_eq!(
            day_of(super::super::parse_time("2026-11-01T23:59:59Z").unwrap()),
            "2026-11-01"
        );
        assert_eq!(
            day_of(super::super::parse_time("2026-11-02T00:00:00Z").unwrap()),
            "2026-11-02"
        );
    }

    #[test]
    fn status_outside_git_is_a_document() {
        let d = std::env::temp_dir().join(format!("tenun-export-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let j = status(&d, Some(&d.join("none.jsonl")), 0);
        assert_eq!(j["schema"], SCHEMA);
        assert_eq!(j["schema_version"], VERSION);
        assert_eq!(j["agents"], json!([]));
        assert_eq!(j["audit"]["present"], false);
        let _ = std::fs::remove_dir_all(d);
    }
}
