//! Tamper-evident audit log.
//!
//! Every grant, revoke, `tenun verify` run, verified commit and refused
//! attempt is appended to a JSON Lines file. Each entry holds the SHA-256 of
//! the entry before it (`prev`) and its own hash over a canonical form
//! (object keys sorted), so editing or deleting an entry, or reordering
//! entries, breaks the chain and `tenun audit verify` says where.
//!
//! Tamper-*evident*, not tamper-proof: someone who can write the file can
//! rewrite the whole chain or cut off its tail. Detecting that needs the
//! head hash kept somewhere else (`tenun audit head`, the evidence report,
//! a CI artifact). The signed grant and revoke records on the trust ref are
//! the authoritative source for who authorized what; the log adds the time
//! line and the refusals.
//!
//! Location: `$TENUN_AUDIT_LOG`, else `<git common dir>/tenun/audit.jsonl`.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value as J};
use sha2::Digest;
use tenun_core::caps::{self, Key};
use tenun_core::change::{Op, OpRef};
use tenun_core::hash::hex;
use tenun_core::Change;

use super::gitx::Git;
use super::store::{self, Trust};
use super::verify::{Report, Status};
use crate::{bail, Result};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn log_path(git: Option<&Git>) -> Result<PathBuf> {
    if let Some(p) = crate::store::env_var("TENUN_AUDIT_LOG") {
        return Ok(PathBuf::from(p));
    }
    match git {
        Some(g) => Ok(g.common_dir()?.join("tenun").join("audit.jsonl")),
        None => bail!("not in a Git repository; set TENUN_AUDIT_LOG or pass --log"),
    }
}

/// JSON with object keys sorted at every level (independent of serde_json features).
pub fn canonical(v: &J) -> String {
    match v {
        J::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", J::String((*k).clone()), canonical(&m[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        J::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        other => other.to_string(),
    }
}

fn sha256_hex(s: &str) -> String {
    hex(&sha2::Sha256::digest(s.as_bytes()))
}

/// Hash of an entry: SHA-256 of its canonical JSON without the `hash` field.
pub fn entry_hash(e: &J) -> String {
    let mut m = e.as_object().cloned().unwrap_or_default();
    m.remove("hash");
    sha256_hex(&canonical(&J::Object(m)))
}

struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn lock(path: &Path) -> Result<Lock> {
    let lp = PathBuf::from(format!("{}.lock", path.display()));
    for _ in 0..500 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lp)
        {
            Ok(_) => return Ok(Lock(lp)),
            Err(_) => {
                // A lock older than 30 s is left over from a crash.
                if let Ok(m) = std::fs::metadata(&lp).and_then(|m| m.modified()) {
                    if m.elapsed().map(|d| d.as_secs() > 30).unwrap_or(false) {
                        let _ = std::fs::remove_file(&lp);
                        continue;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
    bail!("audit log is locked ({})", lp.display())
}

/// The last entry's (seq, hash), or (0, GENESIS) for an empty log.
fn tail(path: &Path) -> Result<(u64, String)> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, GENESIS.into())),
        Err(e) => return Err(e.into()),
    };
    match text.lines().rev().find(|l| !l.trim().is_empty()) {
        None => Ok((0, GENESIS.into())),
        Some(l) => {
            let v: J = serde_json::from_str(l)
                .map_err(|_| crate::Error(format!("{}: last line is not JSON", path.display())))?;
            let seq = v["seq"].as_u64().unwrap_or(0);
            let h = v["hash"].as_str().unwrap_or("").to_string();
            Ok((seq, h))
        }
    }
}

/// Append entries to the log at `path`, chaining each to the one before.
pub fn append_to(path: &Path, entries: Vec<(String, J)>) -> Result<Vec<J>> {
    if entries.is_empty() {
        return Ok(vec![]);
    }
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let _l = lock(path)?;
    let (mut seq, mut prev) = tail(path)?;
    let now = crate::remote::now_ms();
    let mut out = Vec::new();
    let mut buf = String::new();
    for (kind, data) in entries {
        seq += 1;
        let mut m = Map::new();
        m.insert("seq".into(), json!(seq));
        m.insert("at".into(), json!(now));
        m.insert("time".into(), json!(super::fmt_time(now)));
        m.insert("kind".into(), json!(kind));
        m.insert("data".into(), data);
        m.insert("prev".into(), json!(prev));
        let mut e = J::Object(m);
        let h = entry_hash(&e);
        e["hash"] = json!(h);
        buf.push_str(&canonical(&e));
        buf.push('\n');
        prev = h;
        out.push(e);
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    f.write_all(buf.as_bytes())?;
    Ok(out)
}

fn append(git: &Git, entries: Vec<(String, J)>) -> Result<()> {
    append_to(&log_path(Some(git))?, entries).map(|_| ())
}

fn grant_json(t: &Trust, g: &caps::Grant) -> J {
    json!({
        "grant": caps::grant_id_str(&g.id),
        "agent": t.label_of(&g.aud),
        "agent_key": hex(&g.aud),
        "label": &*g.label,
        "scope": caps::scope_list_display(&g.scope),
        "actions": caps::actions_list(g.actions),
        "not_after": g.not_after,
        "issuer": t.label_of(&g.issuer),
        "issuer_key": hex(&g.issuer),
        "proof": g.proof.map(|p| caps::grant_id_str(&p)),
    })
}

pub fn record_grant(git: &Git, t: &Trust, c: &Change) -> Result<()> {
    let mut v = Vec::new();
    for (i, op) in c.body.ops.iter().enumerate() {
        if let Op::Grant { .. } = op {
            if let Some(g) = t.repo.grant(&OpRef {
                change: c.id,
                op: i as u16,
            }) {
                let mut d = grant_json(t, g);
                d["record"] = json!(c.id.to_hex());
                v.push(("grant".to_string(), d));
            }
        }
    }
    append(git, v)
}

pub fn record_revoke(git: &Git, t: &Trust, c: &Change, done: &[OpRef]) -> Result<()> {
    let grants: Vec<J> = done
        .iter()
        .filter_map(|g| t.repo.grant(g))
        .map(|g| grant_json(t, g))
        .collect();
    append(
        git,
        vec![(
            "revoke".into(),
            json!({
                "record": c.id.to_hex(),
                "by": t.label_of(&c.body.author),
                "by_key": hex(&c.body.author),
                "grants": grants,
                "keep": store::parse_keeps(&c.body.msg),
            }),
        )],
    )
}

pub fn record_refusal(
    git: &Git,
    t: &Trust,
    key: &Key,
    paths: &[String],
    why: &str,
    source: &str,
) -> Result<()> {
    append(
        git,
        vec![(
            "refusal".into(),
            json!({
                "source": source,
                "agent": t.label_of(key),
                "agent_key": hex(key),
                "paths": paths,
                "reason": why,
            }),
        )],
    )
}

pub fn record_verify(git: &Git, r: &Report) -> Result<()> {
    let mut v = vec![(
        "verify".to_string(),
        json!({
            "range": r.range,
            "pushed_at": r.pushed_at,
            "config_from": r.config_from,
            "trust_tip": r.trust_tip,
            "bootstrap": r.bootstrap,
            "approved": r.approved,
            "commits": r.commits.len(),
            "ok": r.ok,
            "needs_approval": r.needs_approval,
            "refused": r.refused,
            "summary": r.summary,
        }),
    )];
    for c in &r.commits {
        let kind = if c.status == Status::Refused {
            "refusal"
        } else {
            "commit"
        };
        v.push((
            kind.into(),
            json!({
                "source": "verify",
                "sha": c.sha,
                "signer": c.signer,
                "signer_kind": c.signer_kind,
                "key": c.key,
                "grant": c.grant,
                "vendor": c.vendor,
                "status": c.status.as_str(),
                "paths": c.paths,
                "reason": c.reason,
            }),
        ));
    }
    append(git, v)
}

// ---------------------------------------------------------------- reading

/// Result of checking a log's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub entries: usize,
    pub first_seq: u64,
    pub head: String,
    /// Line number (1-based) and reason of the first break.
    pub broken: Option<(usize, String)>,
    /// Hash of every entry that verified, in order.
    pub hashes: Vec<String>,
}

/// Check the chain in `text`. A log that starts at seq 1 must start from
/// the genesis hash; an export that starts later is checked from its first
/// entry. For a live log use [`check_live`].
pub fn check(text: &str) -> Check {
    let mut prev: Option<String> = None;
    let mut seq: Option<u64> = None;
    let mut n = 0;
    let mut first = 0;
    let mut hashes: Vec<String> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let ln = i + 1;
        let hs = hashes.clone();
        let br = |why: String, n, first, prev: Option<String>| Check {
            entries: n,
            first_seq: first,
            head: prev.unwrap_or_else(|| GENESIS.into()),
            broken: Some((ln, why)),
            hashes: hs,
        };
        let v: J = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return br("not JSON".into(), n, first, prev),
        };
        let s = v["seq"].as_u64().unwrap_or(0);
        let p = v["prev"].as_str().unwrap_or("").to_string();
        let h = v["hash"].as_str().unwrap_or("").to_string();
        match (&seq, &prev) {
            (None, _) => {
                first = s;
                if s == 1 && p != GENESIS {
                    return br(
                        "first entry does not start from the genesis hash".into(),
                        n,
                        first,
                        prev,
                    );
                }
            }
            (Some(q), Some(ph)) => {
                if s != q + 1 {
                    return br(
                        format!("sequence jumps from {q} to {s} (entries removed or reordered)"),
                        n,
                        first,
                        prev,
                    );
                }
                if &p != ph {
                    return br("prev does not match the entry before (an entry was removed, added or edited)".into(), n, first, prev);
                }
            }
            _ => {}
        }
        if entry_hash(&v) != h {
            return br(
                format!("entry {s} was edited (its hash does not match)"),
                n,
                first,
                prev,
            );
        }
        n += 1;
        seq = Some(s);
        hashes.push(h.clone());
        prev = Some(h);
    }
    Check {
        entries: n,
        first_seq: first,
        head: prev.unwrap_or_else(|| GENESIS.into()),
        broken: None,
        hashes,
    }
}

/// [`check`] for a live log: it must start at entry 1 from the genesis hash,
/// so cutting entries off the start is caught too (finding M2).
pub fn check_live(text: &str) -> Check {
    let mut c = check(text);
    if c.broken.is_none() && c.entries > 0 && c.first_seq != 1 {
        c.broken = Some((
            1,
            format!(
                "the log starts at entry {} instead of 1: entries were removed from the start",
                c.first_seq
            ),
        ));
    }
    c
}

pub fn read_entries(path: &Path) -> Result<Vec<J>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect())
}

fn csv_field(s: &str) -> String {
    // Quote always; neutralize spreadsheet formulas.
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn entry_summary(e: &J) -> (String, String) {
    let d = &e["data"];
    let who = d["agent"]
        .as_str()
        .or(d["signer"].as_str())
        .or(d["by"].as_str())
        .unwrap_or("")
        .to_string();
    let what = match e["kind"].as_str().unwrap_or("") {
        "grant" => format!(
            "{} granted {} on {} ({}){}",
            d["issuer"].as_str().unwrap_or(""),
            d["agent"].as_str().unwrap_or(""),
            d["scope"].as_str().unwrap_or(""),
            d["actions"]
                .as_array()
                .map(|a| a.iter().filter_map(J::as_str).collect::<Vec<_>>().join(","))
                .unwrap_or_default(),
            d["not_after"]
                .as_i64()
                .map(|t| format!(", until {}", super::fmt_time(t)))
                .unwrap_or_default()
        ),
        "revoke" => format!(
            "{} revoked {}",
            d["by"].as_str().unwrap_or(""),
            d["grants"]
                .as_array()
                .map(|a| a
                    .iter()
                    .filter_map(|g| g["agent"].as_str())
                    .collect::<Vec<_>>()
                    .join(", "))
                .unwrap_or_default()
        ),
        "verify" => format!(
            "verify {}: {}",
            d["range"].as_str().unwrap_or(""),
            d["summary"].as_str().unwrap_or("")
        ),
        _ => format!(
            "{}{}{}",
            d["sha"]
                .as_str()
                .map(|s| format!("{} ", &s[..7.min(s.len())]))
                .unwrap_or_default(),
            // Which kind of evidence: a Tenun key, a vendor's records, or none.
            match (d["signer_kind"].as_str(), d["vendor"].as_str()) {
                (Some(k), Some(v)) => format!("[{k}: {v}] "),
                (Some(k), None) => format!("[{k}] "),
                _ => String::new(),
            },
            d["reason"].as_str().unwrap_or("")
        ),
    };
    (who, what)
}

/// Export entries at or after `since_ms` (and before `until_ms`) as JSON Lines or CSV.
pub fn export(
    entries: &[J],
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    format: &str,
) -> Result<String> {
    let keep = |e: &&J| {
        let at = e["at"].as_i64().unwrap_or(0);
        since_ms.is_none_or(|s| at >= s) && until_ms.is_none_or(|u| at < u)
    };
    let sel: Vec<&J> = entries.iter().filter(keep).collect();
    match format {
        "jsonl" => Ok(sel.iter().map(|e| format!("{}\n", canonical(e))).collect()),
        "csv" => {
            let mut s = String::from("seq,time,kind,who,what,hash,prev\n");
            for e in sel {
                let (who, what) = entry_summary(e);
                s.push_str(&format!(
                    "{},{},{},{},{},{},{}\n",
                    e["seq"].as_u64().unwrap_or(0),
                    csv_field(e["time"].as_str().unwrap_or("")),
                    csv_field(e["kind"].as_str().unwrap_or("")),
                    csv_field(&who),
                    csv_field(&what),
                    csv_field(e["hash"].as_str().unwrap_or("")),
                    csv_field(e["prev"].as_str().unwrap_or("")),
                ));
            }
            Ok(s)
        }
        other => bail!("unknown format `{other}` (use jsonl or csv)"),
    }
}

// ---------------------------------------------------------------- evidence report

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

pub fn signed_at(t: &Trust, id: &tenun_core::change::ChangeId) -> Option<i64> {
    t.repo.get(id).and_then(|c| {
        c.body
            .msg
            .lines()
            .find_map(|l| l.strip_prefix("at: "))
            .and_then(|x| x.trim().parse().ok())
    })
}

/// The one-page change-management evidence report (Markdown): who
/// authorized which agent, for what, for how long; revocations; every
/// refusal; the checks run; and the integrity of the log itself.
pub fn evidence_report(
    t: &Trust,
    entries: &[J],
    log_check: &Check,
    since_ms: Option<i64>,
    verify: Option<&Report>,
    now: i64,
) -> String {
    let in_window = |at: i64| since_ms.is_none_or(|s| at >= s);
    let mut s = String::new();
    s.push_str("# Change-management evidence: AI agents\n\n");
    s.push_str(&format!(
        "Generated {} by `tenun audit report`{}.\n\n",
        super::fmt_time(now),
        since_ms
            .map(|x| format!(", covering events since {}", super::fmt_time(x)))
            .unwrap_or_default()
    ));
    s.push_str("Source of truth: signed grant and revoke records on `refs/tenun/trust` (each verifiable with `tenun grants`), anchored to the root keys in `.tenun-trust.json`. Refusals and checks come from the hash-chained audit log.\n\n");
    s.push_str(
        "## Who may authorize agents (root keys)\n\n| Root | Key fingerprint |\n|---|---|\n",
    );
    for r in &t.cfg.roots {
        let fp = super::sshkey::parse_public(&r.key)
            .map(|k| super::sshkey::fingerprint(&k))
            .unwrap_or_default();
        s.push_str(&format!("| {} | `{}` |\n", md(&r.label), fp));
    }
    s.push_str(&format!(
        "\nTrust records: {} (ref tip `{}`){}.\n\n",
        t.repo.len(),
        t.tip
            .as_deref()
            .map(|x| &x[..12.min(x.len())])
            .unwrap_or("none"),
        if t.skipped.is_empty() {
            String::new()
        } else {
            format!(", {} ignored as invalid", t.skipped.len())
        }
    ));
    s.push_str("## Agents and their grants\n\n| Agent | Authorized by | May change | Actions | Granted | Expires | Status now |\n|---|---|---|---|---|---|---|\n");
    let gs = t.repo.grants();
    if gs.is_empty() {
        s.push_str("| (none) | | | | | | |\n");
    }
    for g in &gs {
        let chain = caps::chain(&t.repo, &g.id, &t.roots)
            .map(|ch| {
                ch.iter()
                    .map(|x| t.label_of(&x.issuer))
                    .collect::<Vec<_>>()
                    .join(" via ")
            })
            .unwrap_or_else(|e| format!("invalid: {e}"));
        let status = match t.chain_usable(
            &g.id,
            store::At {
                ms: now,
                commit: None,
            },
        ) {
            Ok(_) => "active".to_string(),
            Err(e) if e.contains("revoked") => "revoked".into(),
            Err(e) if e.contains("expired") => "expired".into(),
            Err(_) => "invalid".into(),
        };
        s.push_str(&format!(
            "| {} (`{}`) | {} | {} | {} | {} | {} | {} |\n",
            md(&t.label_of(&g.aud)),
            store::short_key(&g.aud),
            md(&chain),
            md(&caps::scope_list_display(&g.scope)),
            caps::actions_list(g.actions).join(", "),
            signed_at(t, &g.id.change)
                .map(super::fmt_time)
                .unwrap_or_else(|| "?".into()),
            g.not_after
                .map(|x| super::fmt_time(x as i64))
                .unwrap_or_else(|| "never".into()),
            status
        ));
    }
    s.push_str("\n## Revocations\n\n");
    let mut any = false;
    for g in &gs {
        for (rc, author) in t.repo.revokes_of(&g.id) {
            if !caps::revoke_valid(&t.repo, author, &g.id, &t.roots) {
                continue;
            }
            any = true;
            let keeps = t.revoke_keeps(rc);
            s.push_str(&format!(
                "- {} revoked {} at {}; commits already in {} stay accepted.\n",
                md(&t.label_of(author)),
                md(&t.label_of(&g.aud)),
                signed_at(t, rc)
                    .map(super::fmt_time)
                    .unwrap_or_else(|| "?".into()),
                if keeps.is_empty() {
                    "no history".to_string()
                } else {
                    keeps
                        .iter()
                        .map(|k| format!("`{}`", &k[..10]))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ));
        }
    }
    if !any {
        s.push_str("None.\n");
    }
    s.push_str("\n## Refused changes\n\n| When | Agent | Where | Paths | Reason |\n|---|---|---|---|---|\n");
    let refusals: Vec<&J> = entries
        .iter()
        .filter(|e| e["kind"] == "refusal" && in_window(e["at"].as_i64().unwrap_or(0)))
        .collect();
    if refusals.is_empty() {
        s.push_str("| (none recorded) | | | | |\n");
    }
    for e in &refusals {
        let d = &e["data"];
        let paths = d["paths"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(J::as_str)
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            e["time"].as_str().unwrap_or(""),
            md(d["agent"].as_str().or(d["signer"].as_str()).unwrap_or("")),
            md(d["source"].as_str().unwrap_or("")),
            md(&paths),
            md(d["reason"].as_str().unwrap_or(""))
        ));
    }
    s.push_str("\n## Checks run\n\n");
    let runs: Vec<&J> = entries
        .iter()
        .filter(|e| e["kind"] == "verify" && in_window(e["at"].as_i64().unwrap_or(0)))
        .collect();
    if runs.is_empty() && verify.is_none() {
        s.push_str("None recorded in this log.\n");
    }
    for e in &runs {
        let d = &e["data"];
        s.push_str(&format!(
            "- {}: `{}`: {}\n",
            e["time"].as_str().unwrap_or(""),
            md(d["range"].as_str().unwrap_or("")),
            md(d["summary"].as_str().unwrap_or(""))
        ));
    }
    if let Some(r) = verify {
        s.push_str(&format!(
            "\nChecked now: `{}`: {} ({} ok, {} need approval, {} refused).\n",
            md(&r.range),
            md(&r.summary),
            r.ok,
            r.needs_approval,
            r.refused
        ));
    }
    s.push_str("\n## Integrity of this evidence\n\n");
    match &log_check.broken {
        None => s.push_str(&format!(
            "The audit log's hash chain verifies: {} entries, head `{}`. Keep this head hash somewhere else (a ticket, an e-mail, a CI artifact): anyone can later run `tenun audit verify --expect-head <hash>` to show the log was not edited, cut short or replaced since.\n",
            log_check.entries, log_check.head
        )),
        Some((line, why)) => s.push_str(&format!(
            "**The audit log's hash chain is broken at line {line}: {why}.** Entries after that point cannot be trusted.\n"
        )),
    }
    s.push_str("\nLimits: a signature shows which key made a change and who authorized that key, not that the change is correct. Local hooks can be skipped; the required server check is the control.\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempfile_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "tenun-audit-{}-{}",
            std::process::id(),
            crate::remote::now_ms()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn chain_detects_edit_removal_and_reorder() {
        let dir = tempfile_dir();
        let p = dir.join("a.jsonl");
        append_to(&p, vec![("grant".into(), json!({"agent":"a"}))]).unwrap();
        append_to(
            &p,
            vec![
                ("refusal".into(), json!({"agent":"a","reason":"x"})),
                ("verify".into(), json!({"range":"r"})),
            ],
        )
        .unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let ok = check(&text);
        assert_eq!(ok.entries, 3);
        assert!(ok.broken.is_none());
        let lines: Vec<&str> = text.lines().collect();
        let edited = text.replacen("\"reason\":\"x\"", "\"reason\":\"y\"", 1);
        assert!(check(&edited).broken.unwrap().1.contains("edited"));
        let removed = format!("{}\n{}\n", lines[0], lines[2]);
        assert!(check(&removed).broken.is_some());
        let reordered = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]);
        assert!(check(&reordered).broken.is_some());
        // An export that starts after seq 1 is checked from its first entry.
        assert!(check(lines[1]).broken.is_none());
        let es = read_entries(&p).unwrap();
        let csv = export(&es, None, None, "csv").unwrap();
        assert!(csv.starts_with("seq,time,kind,who,what,hash,prev\n"));
        assert_eq!(csv.lines().count(), 4);
        let jl = export(&es, None, None, "jsonl").unwrap();
        assert_eq!(check(&jl).head, ok.head);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn canonical_sorts_keys() {
        let a: J = serde_json::from_str(r#"{"b":1,"a":{"d":2,"c":[3,{"f":1,"e":2}]}}"#).unwrap();
        assert_eq!(
            canonical(&a),
            r#"{"a":{"c":[3,{"e":2,"f":1}],"d":2},"b":1}"#
        );
    }

    #[test]
    fn csv_neutralizes_formulas() {
        assert_eq!(csv_field("=HYPERLINK(1)"), "\"'=HYPERLINK(1)\"");
        assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
    }
}
