//! Entries of a repository's ordered log (shared stores), and how a hub
//! copy applies them.
//!
//! Every mutation is one entry, and applying an entry is a pure function of
//! the state before it and the entry: the entry carries its hub time `t`
//! (receive time of pushed changes, held-change expiry, revocation and export
//! times), so replay never reads the clock. A push entry's segment holds the
//! new, validly signed changes for this repository, which every copy runs
//! through the same insert / authorization / hold steps in the same order.
//! Changes refused before those steps (another repository, bad signature,
//! undecodable, not allowed for a key-bound token) are recorded by id,
//! author and reason only (`notes`, `refused`, `bad`) and never stored.
//!
//! Review 2 (M6, H1, H2, "rejected bytes"):
//! * Every push entry records the replay rules it was decided under
//!   ([`RULES`]) and a digest of its outcome (`od`). A copy replays an entry
//!   with that entry's rules, so a deploy that tightens a rule does not
//!   rewrite history; a copy older than an entry's rules refuses to apply it.
//!   A replay whose outcome differs from the recorded one is a divergence:
//!   the repository's writes stop (503) and `TENUN_REPLAY_DIVERGENCE` is
//!   logged (an alarm), and a `freeze` entry stops every other copy too.
//! * Which applied changes made a conflict is recorded (`mc`), so replay
//!   never runs a line merge again.
//! * A refused change's bytes may be replaced in its segment by a
//!   [`Tomb`] (id, author, reason): replay rejects it for that reason, so
//!   copies still agree. The writer does this itself past
//!   [`MAX_RETAINED_REJECTED`] bytes per repository; the operator's purge
//!   tool (`pack::purge`) does it on request.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as J};
use tenun_core::hash::hex;
use tenun_core::Change;

use crate::auth::TokenRecord;
use crate::state::{parse_key, GitExport, HubError, Ingest, Kind, Note, RepoState};

/// Version of the replay rules this hub applies (review 2, M6). Bump it with
/// every change to what the decoder or the ingress gate accepts, and keep the
/// old behaviour behind `RepoState::rules` for entries recorded before.
/// 1: before review 2 (entries without `rules`). 2: definition-name decoder
/// rule and rename rule (C1), line-merge caps (H2). 3: exact-file grant scope
/// entries (`file:README.md` covers README.md only; dogfood on Engine,
/// Oct 31); before 3 the decoder refuses them, as it always did.
pub const RULES: u32 = 3;

/// Bytes of refused changes a repository's log keeps (rejected-bytes
/// decision). Past it, refused changes are logged as tombstones.
pub const MAX_RETAINED_REJECTED: u64 = 64 << 20;

/// Most entries of `mc` (applied changes that made a conflict) recorded per
/// entry; beyond it replay recomputes them (bounded by the merge caps).
const MAX_MC: usize = 2000;

/// One log entry: hub time and the operation.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    /// Hub time of the operation (ms since the epoch), from the writer's clock.
    pub t: i64,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// `POST /sync/push` (and conflict resolutions the hub signs).
    Push {
        /// Segment blob with the stored changes (none if nothing was stored).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seg: Option<String>,
        /// Changes in the segment.
        #[serde(default)]
        n: usize,
        /// Changes the push applied (checked on replay).
        #[serde(default)]
        applied: usize,
        /// Rejections at ingress, in order.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notes: Vec<Note>,
        #[serde(default)]
        dup: usize,
        /// Changes a key-bound token may not add (`{change, reason}`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        refused: Vec<J>,
        /// Undecodable frames.
        #[serde(default)]
        bad: usize,
        /// Replay rules the push was decided under (0: before versioning, i.e. 1).
        #[serde(default)]
        rules: u32,
        /// Digest of the outcome ([`outcome_digest`]), checked on replay.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        od: Option<String>,
        /// Applied changes (16-hex id prefixes) that made a conflict. `None`:
        /// not recorded, replay works it out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mc: Option<Vec<String>>,
    },
    /// Writes to the repository stop (a replay divergence was found).
    Freeze { why: String },
    /// An operator lifted a freeze (`tenun-compact --unfreeze`).
    Unfreeze { why: String },
    /// `POST /roots`.
    Roots {
        roots: Vec<String>,
        #[serde(default)]
        enforce: Option<bool>,
    },
    /// `POST /agents`.
    Agent {
        key: String,
        label: String,
        kind: Kind,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        expires: Option<i64>,
    },
    /// `POST /agents/:key/revoke`.
    Revoke { key: String },
    /// `POST /git-exports`.
    GitExport {
        state_root: String,
        branch: String,
        commit: String,
    },
    /// A slot that changed nothing (a refused request, or a writer that timed out).
    Noop {
        #[serde(default)]
        why: String,
    },
}

impl Entry {
    pub fn noop(t: i64, why: impl Into<String>) -> Entry {
        Entry {
            t,
            op: Op::Noop { why: why.into() },
        }
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("entries serialize")
    }
    pub fn parse(s: &str) -> Result<Entry, String> {
        serde_json::from_str(s).map_err(|e| format!("bad log entry: {e}"))
    }
    /// The segment this entry needs, if any.
    pub fn segment(&self) -> Option<&str> {
        match &self.op {
            Op::Push { seg, n, .. } if *n > 0 => seg.as_deref(),
            _ => None,
        }
    }
    /// The replay rules of this entry (1 for entries from before versioning).
    pub fn rules(&self) -> u32 {
        match &self.op {
            Op::Push { rules, .. } => (*rules).max(1),
            _ => 1,
        }
    }
}

/// A refused change whose bytes were removed from a segment.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Tomb {
    pub change: String,
    pub author: String,
    pub reason: String,
    /// Refused by the change set itself (`Repo::insert`), not by the gate.
    #[serde(default)]
    pub insert: bool,
}

/// First bytes of a tombstone frame (never the first bytes of a change).
pub const TOMB_MAGIC: &[u8] = b"\xffTENUN-TOMBSTONE\n";

/// One frame of a segment.
#[derive(Clone, Debug)]
pub enum Frame {
    Change(Arc<Change>),
    Tomb(Tomb),
}

impl Frame {
    pub fn id(&self) -> Option<tenun_core::ChangeId> {
        match self {
            Frame::Change(c) => Some(c.id),
            Frame::Tomb(t) => tenun_core::Hash::from_hex(&t.change),
        }
    }
    fn bytes(&self) -> Vec<u8> {
        match self {
            Frame::Change(c) => c.raw.clone(),
            Frame::Tomb(t) => {
                let mut b = TOMB_MAGIC.to_vec();
                b.extend_from_slice(
                    serde_json::to_string(t)
                        .expect("tombs serialize")
                        .as_bytes(),
                );
                b
            }
        }
    }
}

/// Framed segment bytes.
pub fn encode_segment(frames: &[Frame]) -> Vec<u8> {
    let mut buf = Vec::new();
    for f in frames {
        let b = f.bytes();
        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
        buf.extend_from_slice(&b);
    }
    buf
}

/// The stored changes of a push, with tombstones in place of `tombs`.
pub fn segment_frames(
    stored: &[Arc<Change>],
    tombs: &HashMap<tenun_core::ChangeId, Tomb>,
) -> Vec<Frame> {
    stored
        .iter()
        .map(|c| match tombs.get(&c.id) {
            Some(t) => Frame::Tomb(t.clone()),
            None => Frame::Change(c.clone()),
        })
        .collect()
}

/// Digest of a push's outcome: the applied changes, the refused stored
/// changes with their reasons, and how many were held.
pub fn outcome_digest<'a>(
    applied: &[tenun_core::ChangeId],
    refused: impl Iterator<Item = (&'a tenun_core::ChangeId, &'a str)>,
    pending: usize,
) -> String {
    let mut a: Vec<String> = applied.iter().map(|i| i.to_hex()).collect();
    a.sort();
    let mut r: Vec<String> = refused
        .map(|(i, w)| format!("{}\t{w}", i.to_hex()))
        .collect();
    r.sort();
    let mut h = blake3::Hasher::new_derive_key("tenun push outcome v1");
    for x in a {
        h.update(b"a").update(x.as_bytes()).update(b"\n");
    }
    for x in r {
        h.update(b"r").update(x.as_bytes()).update(b"\n");
    }
    h.update(format!("p{pending}").as_bytes());
    h.finalize().to_hex()[..32].to_string()
}

/// Applied changes of `rep` that made a conflict, as `mc` records them.
fn made_conflicts(s: &RepoState, rep: &Ingest) -> Option<Vec<String>> {
    let v: Vec<String> = rep
        .applied
        .iter()
        .filter(|id| s.derived(id).is_some_and(|d| d.made_conflict))
        .map(|id| id.to_hex()[..16].to_string())
        .collect();
    (v.len() <= MAX_MC).then_some(v)
}

/// What applying an entry did (for events and the HTTP reply).
#[derive(Default)]
pub struct Applied {
    /// Push entries: the ingest report.
    pub ingest: Option<Ingest>,
    /// Push entries: the reply body of `POST /sync/push`.
    pub reply: J,
}

/// The `POST /sync/push` reply: the same for the copy that took the push and
/// for any copy that replays it.
pub fn push_reply(rep: &Ingest, dup: usize, refused: &[J], bad: usize) -> J {
    let mut reasons: Vec<J> = rep
        .reasons
        .iter()
        .map(|(c, r)| json!({"change": c.to_hex(), "reason": r}))
        .collect();
    reasons.extend(refused.iter().cloned());
    if bad > 0 {
        reasons.push(json!({"change": null, "reason": format!("{bad} undecodable frame(s)")}));
    }
    json!({
        "applied": rep.applied.len(), "pending": rep.pending,
        "rejected": rep.rejected + refused.len() + bad, "duplicate": dup,
        "rejected_reasons": reasons,
    })
}

/// Placeholder agent entries only for authors whose changes were accepted
/// (verified and admitted), never for a claimed author (finding L4).
fn note_authors(
    s: &mut RepoState,
    rep: &Ingest,
    authors: &HashMap<tenun_core::ChangeId, [u8; 32]>,
) {
    for id in &rep.applied {
        if let Some(a) = authors.get(id) {
            if !s.agents.contains_key(a) {
                let label = format!("key {}", hex(&a[..4]));
                s.ensure_agent(*a, &label, Kind::Agent);
            }
        }
    }
}

/// Take a push at hub time `t`: the token-binding filter, ingest, agent
/// entries. Returns the entry to log (its segment is `rep.stored`), the
/// report and the reply.
pub fn push_live(
    s: &mut RepoState,
    mut cs: Vec<Arc<Change>>,
    bad: usize,
    token: Option<&TokenRecord>,
    t: i64,
) -> (Entry, Ingest, J) {
    // A key-bound token may only add changes signed by its keys (re-sending known ones is fine).
    let mut refused: Vec<J> = Vec::new();
    if let Some(tok) = token {
        cs.retain(|c| {
            let ok = tok.allows_key(&c.body.author) || s.repo.get(&c.id).is_some();
            if !ok {
                let reason = format!(
                    "token {} is not bound to key {}",
                    tok.id,
                    hex(&c.body.author[..6])
                );
                refused.push(json!({"change": c.id.to_hex(), "reason": reason}));
            }
            ok
        });
    }
    let authors: HashMap<_, _> = cs.iter().map(|c| (c.id, c.body.author)).collect();
    s.rules = RULES;
    let mut rep = s.ingest_at(cs.into_iter().map(|c| (c, t)).collect(), t);
    note_authors(s, &rep, &authors);
    let stored: HashMap<tenun_core::ChangeId, &Arc<Change>> =
        rep.stored.iter().map(|c| (c.id, c)).collect();
    let od = outcome_digest(
        &rep.applied,
        rep.reasons
            .iter()
            .filter(|(i, _)| stored.contains_key(i))
            .map(|(i, w)| (i, w.as_str())),
        rep.pending,
    );
    // Refused changes the segment would keep: counted, and past the cap
    // logged as tombstones (rejected-bytes decision).
    let refused_stored: Vec<(&Arc<Change>, &str)> = rep
        .reasons
        .iter()
        .filter_map(|(i, w)| Some((*stored.get(i)?, w.as_str())))
        .collect();
    let bytes: u64 = refused_stored
        .iter()
        .map(|(c, _)| c.wire_size() as u64)
        .sum();
    let mut tombs = HashMap::new();
    if bytes > 0 && s.retained_rejected + bytes > MAX_RETAINED_REJECTED {
        tracing::warn!(
            repo = %s.name, retained = s.retained_rejected, bytes,
            "TENUN_RETAINED_CAP: refused changes past the retained-bytes cap are logged as tombstones"
        );
        for (c, w) in &refused_stored {
            tombs.insert(
                c.id,
                Tomb {
                    change: c.id.to_hex(),
                    author: hex(&c.body.author),
                    reason: w.to_string(),
                    insert: s.repo.is_rejected(&c.id),
                },
            );
        }
    } else {
        s.retained_rejected += bytes;
    }
    rep.tombs = tombs;
    let reply = push_reply(&rep, rep.duplicate, &refused, bad);
    let entry = Entry {
        t,
        op: Op::Push {
            seg: None,
            n: rep.stored.len(),
            applied: rep.applied.len(),
            notes: rep.notes.clone(),
            dup: rep.duplicate,
            refused,
            bad,
            rules: RULES,
            od: Some(od),
            mc: made_conflicts(s, &rep),
        },
    };
    (entry, rep, reply)
}

/// Note a divergence: writes to the repository stop (fail closed).
pub fn diverged(s: &mut RepoState, why: String) {
    tracing::error!(repo = %s.name, seq = s.seq + 1, why = %why, "TENUN_REPLAY_DIVERGENCE: writes to this repository are stopped");
    if s.frozen.is_none() {
        s.frozen = Some(why);
        s.freeze_unrecorded = true;
    }
}

/// Apply one final entry (replay). `frames`: the segment's frames.
pub fn apply(s: &mut RepoState, e: &Entry, frames: Vec<Frame>) -> Result<Applied, HubError> {
    let t = e.t;
    match &e.op {
        Op::Push {
            n,
            applied,
            notes,
            dup,
            refused,
            bad,
            od,
            mc,
            ..
        } => {
            if frames.len() != *n {
                // A change the decoder refuses (under this entry's rules) went missing.
                diverged(
                    s,
                    format!(
                        "a segment has {} valid changes, its entry {n}",
                        frames.len()
                    ),
                );
            }
            let mut changes = Vec::with_capacity(frames.len());
            let mut tombs = Vec::new();
            for f in frames {
                match f {
                    Frame::Change(c) => changes.push(c),
                    Frame::Tomb(t) => tombs.push(t),
                }
            }
            let authors: HashMap<_, _> = changes.iter().map(|c| (c.id, c.body.author)).collect();
            let sizes: HashMap<_, _> = changes
                .iter()
                .map(|c| (c.id, c.wire_size() as u64))
                .collect();
            // The live push noted these first (before any state-dependent step).
            s.replay_notes(notes);
            let mut tomb_reasons = Vec::new();
            for tb in &tombs {
                let Some(id) = tenun_core::Hash::from_hex(&tb.change) else {
                    return Err(HubError(500, "bad tombstone in a segment".into()));
                };
                s.replay_tomb(id, &tb.author, &tb.reason, tb.insert, t);
                tomb_reasons.push((id, tb.reason.clone()));
            }
            s.rules = e.rules();
            s.replay_conflicts = mc
                .as_ref()
                .map(|v| v.iter().cloned().collect::<HashSet<_>>());
            let mut rep = s.ingest_at(changes.into_iter().map(|c| (c, t)).collect(), t);
            s.rules = RULES;
            s.replay_conflicts = None;
            for (i, _) in &rep.reasons {
                // Only refused changes of this entry's segment (held ones from
                // earlier entries refused now were counted nowhere either live).
                s.retained_rejected += sizes.get(i).copied().unwrap_or(0);
            }
            let same = match od {
                Some(want) => {
                    let got = outcome_digest(
                        &rep.applied,
                        rep.reasons
                            .iter()
                            .filter(|(i, _)| sizes.contains_key(i))
                            .chain(tomb_reasons.iter())
                            .map(|(i, w)| (i, w.as_str())),
                        rep.pending,
                    );
                    *want == got && rep.notes.is_empty() && rep.duplicate == 0
                }
                None => rep.notes.is_empty() && rep.applied.len() == *applied && rep.duplicate == 0,
            };
            if !same {
                diverged(
                    s,
                    format!(
                        "push entry {} replayed differently (applied {} of {applied})",
                        s.seq + 1,
                        rep.applied.len()
                    ),
                );
            }
            rep.rejected += tomb_reasons.len();
            let mut reasons: Vec<(tenun_core::ChangeId, String)> = notes
                .iter()
                .filter_map(|n| {
                    Some((tenun_core::Hash::from_hex(&n.r.change)?, n.r.reason.clone()))
                })
                .collect();
            reasons.append(&mut tomb_reasons);
            reasons.append(&mut rep.reasons);
            rep.reasons = reasons;
            rep.rejected += notes.len();
            rep.notes = notes.clone();
            rep.duplicate = *dup;
            note_authors(s, &rep, &authors);
            let reply = push_reply(&rep, *dup, refused, *bad);
            Ok(Applied {
                ingest: Some(rep),
                reply,
            })
        }
        Op::Freeze { why } => {
            tracing::error!(repo = %s.name, why = %why, "TENUN_REPLAY_DIVERGENCE: repository frozen by a freeze entry");
            s.frozen = Some(why.clone());
            s.freeze_unrecorded = false;
            Ok(Applied::default())
        }
        Op::Unfreeze { why } => {
            tracing::warn!(repo = %s.name, why = %why, "repository unfrozen by an operator");
            s.frozen = None;
            s.freeze_unrecorded = false;
            Ok(Applied::default())
        }
        Op::Roots { roots, enforce } => {
            let keys = roots
                .iter()
                .map(|r| parse_key(r).ok_or_else(|| HubError::bad("bad root key in log")))
                .collect::<Result<Vec<_>, _>>()?;
            s.set_roots(keys, *enforce)?;
            Ok(Applied::default())
        }
        Op::Agent {
            key,
            label,
            kind,
            owner,
            scope,
            expires,
        } => {
            let k = parse_key(key).ok_or_else(|| HubError::bad("bad agent key in log"))?;
            s.register_agent(
                k,
                label.clone(),
                *kind,
                owner.clone(),
                scope.clone(),
                *expires,
            );
            Ok(Applied::default())
        }
        Op::Revoke { key } => {
            let k = parse_key(key).ok_or_else(|| HubError::bad("bad agent key in log"))?;
            s.revoke_at(&k, t)?;
            Ok(Applied::default())
        }
        Op::GitExport {
            state_root,
            branch,
            commit,
        } => {
            s.record_git_export(GitExport {
                state_root: state_root.clone(),
                branch: branch.clone(),
                commit: commit.clone(),
                at: t,
            })?;
            Ok(Applied::default())
        }
        Op::Noop { .. } => Ok(Applied::default()),
    }
}

/// Decode a segment (framed raw changes and tombstones) under the replay
/// rules `rules` of its entry. A change the decoder refuses under those
/// rules is left out (and the entry's count then shows a divergence); any
/// other decode error is corruption.
pub fn decode_segment(bytes: &[u8], rules: u32) -> Result<Vec<Frame>, String> {
    let mut out = Vec::new();
    for raw in crate::state::read_framed(bytes)? {
        if let Some(j) = raw.strip_prefix(TOMB_MAGIC) {
            let t: Tomb = serde_json::from_slice(j).map_err(|e| format!("bad tombstone: {e}"))?;
            out.push(Frame::Tomb(t));
            continue;
        }
        let r = Change::decode_under_rules(raw, rules);
        match r {
            Ok(c) => out.push(Frame::Change(Arc::new(c))),
            Err(e) if tenun_core::change::is_policy_error(&e) => {
                tracing::error!(
                    reason = e.0,
                    "a stored change is not valid under its entry's replay rules"
                );
            }
            Err(e) => return Err(format!("corrupt change in segment: {}", e.0)),
        }
    }
    Ok(out)
}

/// Check a segment blob against the content hash in its key.
/// Keys are `<seq>-<blake3>.seg` (review 2, H1) or `<blake3>.seg` (older).
pub fn check_segment(key: &str, bytes: &[u8]) -> Result<(), String> {
    let file = key
        .rsplit('/')
        .next()
        .and_then(|f| f.strip_suffix(".seg"))
        .unwrap_or("");
    let want = file.rsplit('-').next().unwrap_or("");
    if blake3::hash(bytes).to_hex().as_str() != want {
        return Err(format!("segment {key} does not match its content hash"));
    }
    Ok(())
}
