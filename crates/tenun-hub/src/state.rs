//! One hosted repository: the replica, hub-side metadata (receive times,
//! agent labels, revocations) and derived, cached summaries. The state itself
//! is in memory; persistence goes through a [`crate::store::RepoSink`]
//! (the data-directory layout below, `crate::store::fs`) or, on a shared store,
//! through the ordered per-repository log (`crate::store::entry`).
//!
//! Disk layout (FsStore) under `<data>/repos/<name with / replaced by __>/`:
//! * `repo.json`   `{name, description}`
//! * `changes`     append-only log, `u32 LE length || raw change` (same framing as the CLI)
//! * `times`       one line per applied change: `<id hex> <receive ms> <made_conflict 0|1>`
//! * `agents.json` agent metadata (label, kind, owner, scope, expiry, revocation)
//! * `rejected`    one JSON line per change rejected at ingress (reason, author, time)
//!
//! `repo.json` also carries `roots` (trusted root keys, hex) and `enforce`
//!: with roots set and enforcement on, every pushed change
//! must be authorized by a grant chain from a root (checked once it is causally
//! ready, including expiry against the hub clock); rejected changes are not stored.

use crate::RecoverMutex as _;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as J};
use tenun_core::caps;
use tenun_core::hash::{hex, unhex};
use tenun_core::policy::{self, AllOf, Attested, AttestedDelegated, Delegated, Policy};
use tenun_core::repo::{layout, references, resolve_target, Repo, Slot};
use tenun_core::{
    Body, Change, ChangeBody, ChangeId, DefKind, Field, Hash, Keypair, Lineage, Op, OpRef,
    RefTarget, Target, Value,
};

/// A (lineage, field) pair: one conflict slot.
type LineageField = (Lineage, Field);

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// An error carried to the HTTP layer as `{ "error": msg }` with this status.
#[derive(Debug)]
pub struct HubError(pub u16, pub String);

impl HubError {
    pub fn bad(m: impl Into<String>) -> HubError {
        HubError(400, m.into())
    }
    pub fn not_found(m: impl Into<String>) -> HubError {
        HubError(404, m.into())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Agent,
    Human,
    Ci,
    Bridge,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Agent => "agent",
            Kind::Human => "human",
            Kind::Ci => "ci",
            Kind::Bridge => "bridge",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AgentMeta {
    pub key: String,
    pub label: String,
    pub kind: Kind,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub expires: Option<i64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    /// Changes by this key the hub already held when the key was revoked.
    /// Revocation is by causal frontier: these stay valid, later ones are excluded.
    #[serde(default)]
    pub grandfathered: Vec<String>,
}

#[derive(Default, Clone, Copy)]
pub struct AgentStats {
    pub changes: usize,
    pub conflicts_caused: usize,
    pub last_active: i64,
}

/// Hub-derived facts about one applied change (attestations are joined at read time).
pub struct Derived {
    pub id: String,
    pub author: [u8; 32],
    pub msg: String,
    pub deps: Vec<String>,
    pub size: usize,
    pub ops: J,
    pub time: i64,
    pub made_conflict: bool,
    pub attest_only: bool,
}

/// Result of ingesting a batch.
#[derive(Default, Debug)]
pub struct Ingest {
    pub applied: Vec<ChangeId>,
    pub pending: usize,
    pub rejected: usize,
    pub duplicate: usize,
    pub conflicts: Vec<(Lineage, Field)>,
    pub resolved: Vec<(Lineage, Field)>,
    /// Why each rejected change was rejected (`rejected_reasons` in the push reply).
    pub reasons: Vec<(ChangeId, String)>,
    /// Rejections decided before any state-dependent step (wrong repository,
    /// bad signature), in order: a shared store's log records these, not
    /// the changes (crate::store::entry).
    pub notes: Vec<Note>,
    /// The new, validly signed changes of this repository that went through
    /// the order-dependent steps (insert, authorization, holding), in batch
    /// order: what a shared store's log persists so that every hub copy
    /// replays exactly the same input.
    pub stored: Vec<Arc<Change>>,
    /// Stored changes whose bytes the log replaces by a tombstone (refused
    /// changes past the retained-bytes cap of a shared store).
    pub tombs: HashMap<ChangeId, crate::store::entry::Tomb>,
}

/// One rejection at ingress, as the log records it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Note {
    #[serde(flatten)]
    pub r: Rejection,
}

/// A change the hub refused at ingress.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Rejection {
    pub change: String,
    pub author: String,
    pub reason: String,
    pub time: i64,
}

const MAX_REJECTIONS_KEPT: usize = 1000;
/// Limits on changes held for a missing dependency (finding M5).
pub const MAX_HELD: usize = 10_000;
pub const MAX_HELD_PER_AUTHOR: usize = 1_000;
pub const HELD_TTL_MS: i64 = 24 * 3600 * 1000;

#[derive(Default)]
struct Caches {
    summary: Option<((u64, i64), J)>,
    views: Option<(u64, J)>,
}

pub struct RepoState {
    pub name: String,
    pub description: String,
    /// The repository id every new change must be signed for (format 2,
    /// finding H3). Random at creation; given to pre-H3 repos on first load.
    pub id: tenun_core::RepoId,
    /// Accept new legacy format-1 changes (not bound to any repository) at
    /// push. Off by default; `"accept_legacy_v1": true` in repo.json turns it
    /// on for a migration window.
    pub accept_v1: bool,
    /// Where mutations are persisted (FsStore: the data directory). `None` on
    /// shared stores, whose persistence is the ordered log, and in memory.
    pub(crate) sink: Option<Box<dyn crate::store::RepoSink>>,
    /// The last log entry applied (shared stores), or the number of local
    /// mutations published (single-writer stores). Keys `events?after=`.
    pub seq: u64,
    /// The newest log entry time applied (entry times never go backwards).
    pub last_t: i64,
    pub repo: Repo,
    recv: HashMap<ChangeId, i64>,
    /// Applied changes in hub receive order.
    order: Vec<ChangeId>,
    pos: HashMap<ChangeId, usize>,
    derived: HashMap<ChangeId, Derived>,
    pending_ids: HashSet<ChangeId>,
    pub agents: BTreeMap<[u8; 32], AgentMeta>,
    stats: HashMap<[u8; 32], AgentStats>,
    /// Changes that wrote each lineage (including its creation), in receive order.
    touches: HashMap<Lineage, Vec<ChangeId>>,
    /// Structural body hashes that the CI key has already attested as passing.
    tested_content: HashSet<Hash>,
    attested_subjects: HashSet<ChangeId>,
    cache_hits: usize,
    rejected: usize,
    /// Trusted root keys, in the order they were set.
    pub roots: Vec<[u8; 32]>,
    roots_set: HashSet<[u8; 32]>,
    /// Check authorization at ingress (only meaningful with roots).
    pub enforce: bool,
    /// With enforcement on: verified changes waiting for a missing reference.
    /// They are logged but not inserted, so they are checked when they become ready.
    held: HashMap<ChangeId, Arc<Change>>,
    /// Held changes not written to the log yet: they are logged only once
    /// admitted, so unauthorized ones never fill the disk (finding M5).
    held_unlogged: HashSet<ChangeId>,
    /// Changes rejected by the gate in this process (their dependents are rejected too).
    auth_rejected: HashMap<ChangeId, String>,
    rejections: Vec<Rejection>,
    /// Rejections noted by the batch being ingested (moved into [`Ingest::notes`]).
    notes_out: Vec<Note>,
    /// Bumped on every mutation; keys the caches.
    pub version: u64,
    caches: Mutex<Caches>,
    /// Git commits that `tenun git export` reported for a state root (newest last).
    pub git_exports: Vec<GitExport>,
    /// Shared stores: why writes to this repository are stopped (a replay
    /// divergence, or a `freeze` log entry). Reads still work.
    pub frozen: Option<String>,
    /// A divergence this copy found that no `freeze` entry records yet.
    pub freeze_unrecorded: bool,
    /// Shared stores: replay rules of the entry being applied
    /// (`store::entry::RULES` for live writes).
    pub rules: u32,
    /// Shared stores: replaying an entry that recorded which applied changes
    /// made a conflict (so the line merge is not run again on replay).
    pub(crate) replay_conflicts: Option<HashSet<String>>,
    /// Shared stores: bytes of refused changes kept in this repository's log
    /// segments (review 2, "rejected bytes"; capped, see
    /// `store::entry::MAX_RETAINED_REJECTED`).
    pub retained_rejected: u64,
}

/// One reported Git export: the state root it holds, and where it went.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitExport {
    pub state_root: String,
    pub branch: String,
    pub commit: String,
    pub at: i64,
}

/// Git exports remembered per repository.
pub const MAX_GIT_EXPORTS: usize = 200;

impl GitExport {
    /// Display metadata only, but still checked: a state root, a 40- or
    /// 64-hex commit id and a plain branch name.
    pub fn validate(&self) -> Result<(), String> {
        let hex = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
        if self.state_root.len() > 80 || !hex(&self.state_root) {
            return Err("state_root: expected a hex state root".into());
        }
        if !matches!(self.commit.len(), 40 | 64) || !hex(&self.commit) {
            return Err("commit: expected a 40 or 64 hex Git commit id".into());
        }
        let b = &self.branch;
        if b.is_empty()
            || b.len() > 200
            || b.starts_with(['-', '/'])
            || b.contains("..")
            || b.chars()
                .any(|c| c.is_control() || c.is_whitespace() || "~^:?*[\\".contains(c))
        {
            return Err("branch: not a valid Git branch name".into());
        }
        Ok(())
    }
}

/// What [`RepoState::gate`] did with a batch.
#[derive(Default)]
pub(crate) struct Gated {
    applied: Vec<ChangeId>,
    pending: usize,
    rejected: usize,
    reasons: Vec<(ChangeId, String)>,
    /// New changes to append to the log (applied or held).
    logged: Vec<Arc<Change>>,
}

impl Gated {
    fn reject(&mut self, s: &mut RepoState, c: &Change, why: String, t: i64, persist: bool) {
        self.rejected += 1;
        s.note_rejection(c, &why, t, persist);
        s.auth_reject(c.id, why.clone());
        self.reasons.push((c.id, why));
    }
}

pub fn lin(l: &Lineage) -> String {
    format!("{}:{}", l.change.to_hex(), l.op)
}

pub fn parse_lineage(s: &str) -> Option<Lineage> {
    let (c, o) = s.split_once(':')?;
    Some(OpRef {
        change: Hash::from_hex(c)?,
        op: o.parse().ok()?,
    })
}

pub fn parse_key(s: &str) -> Option<[u8; 32]> {
    unhex(s)?.try_into().ok()
}

pub fn field_str(f: Field) -> &'static str {
    match f {
        Field::Body => "body",
        Field::Name => "name",
        Field::Loc => "loc",
    }
}

pub fn parse_field(s: &str) -> Option<Field> {
    match s {
        "body" => Some(Field::Body),
        "name" => Some(Field::Name),
        "loc" => Some(Field::Loc),
        _ => None,
    }
}

pub fn kind_str(k: DefKind) -> &'static str {
    match k {
        DefKind::Function => "function",
        DefKind::Class => "class",
        DefKind::Assign => "assign",
        DefKind::Import => "import",
        DefKind::Other => "other",
        DefKind::Section => "section",
        DefKind::Text | DefKind::TextExec => "file",
        DefKind::Binary | DefKind::BinaryExec => "binary",
        DefKind::Layout => "layout",
    }
}

/// The value written by `w`, with change-relative references made absolute
/// (the same resolution the repo applies when it stores a write).
pub fn write_value(repo: &Repo, w: &OpRef) -> Option<(Lineage, Value)> {
    let c = repo.get(&w.change)?;
    match c.body.ops.get(w.op as usize)? {
        Op::Set { target, value, .. } => {
            let l = resolve_target(c.id, *target);
            Some((l, absolute(value, c.id, l)))
        }
        _ => None,
    }
}

pub fn absolute(v: &Value, change: ChangeId, me: Lineage) -> Value {
    match v {
        Value::Body(b)
            if b.refs
                .iter()
                .any(|r| !matches!(r.target, RefTarget::Def(_))) =>
        {
            let mut nb: Body = (**b).clone();
            for r in &mut nb.refs {
                r.target = match r.target {
                    RefTarget::SelfDef => RefTarget::Def(me),
                    RefTarget::Local(i) => RefTarget::Def(OpRef { change, op: i }),
                    t => t,
                };
            }
            Value::Body(Arc::new(nb))
        }
        _ => v.clone(),
    }
}

/// Where a location candidate puts a definition, in words: "first in
/// src/money.ts" or "after `fromCents` in src/money.ts".
pub fn position_text(
    repo: &Repo,
    lay: &BTreeMap<Arc<str>, Vec<(Arc<str>, Lineage)>>,
    me: &Lineage,
    module: &str,
    order: &str,
) -> String {
    let before = lay.get(module).and_then(|defs| {
        defs.iter()
            .rfind(|(o, l)| l != me && &**o < order && !tenun_lang::docs::is_layout(repo, l))
            .map(|(_, l)| name_of(repo, l))
    });
    match before {
        Some(n) => format!("after `{n}` in {module}"),
        None => format!("first in {module}"),
    }
}

pub fn render_value(repo: &Repo, v: &Value) -> String {
    match v {
        Value::Tombstone => String::new(),
        Value::Body(b) => tenun_lang::docs::preview(repo, b),
        Value::Name(n) => n.to_string(),
        Value::Loc { module, .. } => module.to_string(),
    }
}

pub fn name_of(repo: &Repo, l: &Lineage) -> String {
    repo.name(l)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "?".into())
}

pub fn module_of(repo: &Repo, l: &Lineage) -> String {
    match repo.slot(l, Field::Loc) {
        Some(Slot::Resolved(w)) => match w.value {
            Value::Loc { module, .. } => module.to_string(),
            _ => String::new(),
        },
        Some(Slot::Conflict(ws)) => match &ws[0].value {
            Value::Loc { module, .. } => module.to_string(),
            _ => String::new(),
        },
        None => String::new(),
    }
}

pub fn order_of(repo: &Repo, l: &Lineage) -> Option<Arc<str>> {
    let s = repo.slot(l, Field::Loc)?;
    let w = match s {
        Slot::Resolved(w) => w,
        Slot::Conflict(ws) => ws.into_iter().next()?,
    };
    match w.value {
        Value::Loc { order, .. } => Some(order),
        _ => None,
    }
}

/// Semantic ops of a change, as shown in the UI.
pub fn derive_ops(repo: &Repo, c: &Change) -> J {
    let ops = &c.body.ops;
    let mut out = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        match op {
            Op::Create => {
                let l = OpRef {
                    change: c.id,
                    op: i as u16,
                };
                let (mut name, mut module) = (None, None);
                for o in ops {
                    if let Op::Set {
                        target: Target::Local(j),
                        value,
                        ..
                    } = o
                    {
                        if *j as usize == i {
                            match value {
                                Value::Name(n) => name = Some(n.to_string()),
                                Value::Loc { module: m, .. } => module = Some(m.to_string()),
                                _ => {}
                            }
                        }
                    }
                }
                out.push(json!({
                    "kind": "add", "lineage": lin(&l),
                    "name": name.unwrap_or_else(|| name_of(repo, &l)),
                    "module": module.unwrap_or_else(|| module_of(repo, &l)),
                }));
            }
            Op::Set {
                target: Target::Local(_),
                ..
            } => {} // reported by its `add`
            Op::Set {
                target: Target::Def(l),
                field,
                value,
                base,
            } => {
                let name = name_of(repo, l);
                let prev = base
                    .first()
                    .and_then(|w| write_value(repo, w))
                    .map(|(_, v)| v);
                if base.len() > 1 {
                    out.push(json!({"kind": "resolve", "lineage": lin(l), "name": name, "field": field_str(*field)}));
                    continue;
                }
                match (field, value) {
                    (Field::Body, Value::Tombstone) => out.push(json!({"kind": "delete", "lineage": lin(l), "name": name})),
                    (Field::Body, v) => {
                        let after = render_value(repo, &absolute(v, c.id, *l));
                        let before = prev.map(|p| render_value(repo, &p)).unwrap_or_default();
                        out.push(json!({"kind": "edit", "lineage": lin(l), "name": name, "module": module_of(repo, l),
                                        "before": before, "after": after}));
                    }
                    (Field::Name, Value::Name(to)) => {
                        let from = prev.map(|p| render_value(repo, &p)).unwrap_or_default();
                        out.push(json!({"kind": "rename", "lineage": lin(l), "from": from, "to": to.to_string()}));
                    }
                    (Field::Loc, Value::Loc { module, .. }) => {
                        let from = prev.map(|p| render_value(repo, &p)).unwrap_or_else(|| module.to_string());
                        out.push(json!({"kind": "move", "lineage": lin(l), "name": name, "from_module": from, "to_module": module.to_string()}));
                    }
                    _ => out.push(json!({"kind": "edit", "lineage": lin(l), "name": name, "module": module_of(repo, l), "before": "", "after": ""})),
                }
            }
            Op::Attest {
                subject,
                kind,
                pass,
            } => {
                out.push(json!({"kind": "attest", "subject": subject.to_hex(), "attest_kind": kind.to_string(), "pass": pass}));
            }
            Op::Grant {
                aud,
                label,
                scope,
                actions,
                not_after,
                proof,
            } => {
                out.push(json!({
                    "kind": "grant", "grant": lin(&OpRef { change: c.id, op: i as u16 }),
                    "aud": hex(aud), "label": label, "scope": scope, "actions": caps::actions_list(*actions),
                    "not_after": not_after, "proof": proof.as_ref().map(lin),
                }));
            }
            Op::Revoke { grant } => {
                let aud = repo.grant(grant).map(|g| hex(&g.aud));
                out.push(json!({"kind": "revoke", "grant": lin(grant), "aud": aud}));
            }
        }
    }
    J::Array(out)
}

/// `main`: authors not revoked (by causal frontier) AND tests passed per a CI key.
struct NotRevoked {
    revoked: HashSet<[u8; 32]>,
    grandfathered: HashSet<ChangeId>,
}

impl Policy for NotRevoked {
    fn admit(&self, c: &Change, _: &Repo) -> bool {
        !self.revoked.contains(&c.body.author) || self.grandfathered.contains(&c.id)
    }
    fn describe(&self) -> String {
        format!("not_revoked({})", self.revoked.len())
    }
}

fn read_times(p: &Path) -> Vec<(ChangeId, i64, bool)> {
    let Ok(s) = fs::read_to_string(p) else {
        return vec![];
    };
    s.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let id = Hash::from_hex(it.next()?)?;
            let t = it.next()?.parse().ok()?;
            let flag = it.next() == Some("1");
            Some((id, t, flag))
        })
        .collect()
}

pub fn read_framed(log: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < log.len() {
        if i + 4 > log.len() {
            return Err("truncated length prefix".into());
        }
        let n = u32::from_le_bytes(log[i..i + 4].try_into().unwrap()) as usize;
        let raw = log.get(i + 4..i + 4 + n).ok_or("truncated change")?;
        out.push(raw.to_vec());
        i += 4 + n;
    }
    Ok(out)
}

/// Length of the longest prefix of `log` made of whole frames.
pub fn whole_frames_len(log: &[u8]) -> usize {
    let mut i = 0;
    while i + 4 <= log.len() {
        let n = u32::from_le_bytes(log[i..i + 4].try_into().unwrap()) as usize;
        if i + 4 + n > log.len() {
            break;
        }
        i += 4 + n;
    }
    i
}

/// Read an append-only framed log, truncating a torn trailing record (a crash
/// mid-append) with a warning. Returns the intact bytes.
pub fn recover_log(p: &Path) -> Result<Vec<u8>, String> {
    let mut log = match fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let good = whole_frames_len(&log);
    if good < log.len() {
        tracing::warn!(file = %p.display(), kept = good, dropped = log.len() - good, "truncating torn trailing record in change log");
        let f = OpenOptions::new()
            .write(true)
            .open(p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        f.set_len(good as u64)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}: {e}", p.display()))?;
        log.truncate(good);
    }
    Ok(log)
}

/// Same for a line-oriented log: drop a trailing partial line.
pub fn recover_lines(p: &Path) -> Result<(), String> {
    let Ok(b) = fs::read(p) else { return Ok(()) };
    if b.is_empty() || b.ends_with(b"\n") {
        return Ok(());
    }
    let good = b
        .iter()
        .rposition(|&c| c == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    tracing::warn!(file = %p.display(), dropped = b.len() - good, "truncating partial trailing line");
    let f = OpenOptions::new()
        .write(true)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    f.set_len(good as u64)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", p.display()))
}

pub fn frame(cs: &[Arc<Change>]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(cs.iter().map(|c| c.raw.len() + 4).sum());
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    buf
}

pub fn dir_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c == '/' {
                "__".to_string()
            } else if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c.to_string()
            } else {
                "_".into()
            }
        })
        .collect()
}

impl RepoState {
    /// An empty in-memory repository (no persistence when `dir` is None;
    /// with a directory, persisted in the FsStore layout).
    pub fn create(
        name: &str,
        description: &str,
        dir: Option<PathBuf>,
    ) -> std::io::Result<RepoState> {
        let id = crate::random_seed().map_err(std::io::Error::other)?;
        let mut s = RepoState::with_id(name, description, id);
        if let Some(d) = dir {
            s.attach_dir(d)?;
        }
        Ok(s)
    }

    /// An empty in-memory repository with a known id (shared stores: the id
    /// is stored with the repository, every hub copy uses the same one).
    pub fn with_id(name: &str, description: &str, id: tenun_core::RepoId) -> RepoState {
        let mut s = RepoState {
            name: name.into(),
            description: description.into(),
            id,
            accept_v1: false,
            sink: None,
            seq: 0,
            last_t: 0,
            repo: Repo::new(),
            recv: HashMap::new(),
            order: Vec::new(),
            pos: HashMap::new(),
            derived: HashMap::new(),
            pending_ids: HashSet::new(),
            agents: BTreeMap::new(),
            stats: HashMap::new(),
            touches: HashMap::new(),
            tested_content: HashSet::new(),
            attested_subjects: HashSet::new(),
            cache_hits: 0,
            rejected: 0,
            roots: Vec::new(),
            roots_set: HashSet::new(),
            enforce: false,
            held: HashMap::new(),
            held_unlogged: HashSet::new(),
            frozen: None,
            freeze_unrecorded: false,
            rules: crate::store::entry::RULES,
            replay_conflicts: None,
            retained_rejected: 0,
            auth_rejected: HashMap::new(),
            rejections: Vec::new(),
            notes_out: Vec::new(),
            version: 0,
            caches: Mutex::new(Caches::default()),
            git_exports: Vec::new(),
        };
        s.repo.repo_id = Some(s.id);
        s
    }

    /// `repo.json`: name, description, id, roots, enforce (and the format-1 window).
    pub fn meta_json(&self) -> J {
        let mut j = json!({
            "name": self.name, "description": self.description, "id": hex(&self.id),
            "roots": self.roots.iter().map(|k| hex(k)).collect::<Vec<_>>(), "enforce": self.enforce,
        });
        if self.accept_v1 {
            j["accept_legacy_v1"] = json!(true);
        }
        j
    }

    /// Persist `repo.json` (FsStore: written atomically). No-op without a sink.
    pub fn save_meta(&self) -> std::io::Result<()> {
        match &self.sink {
            Some(k) => k.save_meta(&self.meta_json()),
            None => Ok(()),
        }
    }

    /// Start persisting an in-memory repository under `d` (repo.json, logs).
    pub fn attach_dir(&mut self, d: PathBuf) -> std::io::Result<()> {
        let sink = crate::store::fs::FsSink::new(d)?;
        sink.open_logs()?;
        self.sink = Some(Box::new(sink));
        self.save_meta()?;
        self.save_agents();
        Ok(())
    }

    /// Re-bind this repository to `id` (the demo uses a fixed one). Only for
    /// repositories whose format-2 changes, if any, already carry `id`.
    pub fn set_id(&mut self, id: tenun_core::RepoId) -> std::io::Result<()> {
        if self.id != id {
            self.id = id;
            self.repo.repo_id = Some(id);
            self.save_meta()?;
        }
        Ok(())
    }

    /// Is ingress enforcement active (roots set and `enforce` on)?
    pub fn enforcing(&self) -> bool {
        self.enforce && !self.roots.is_empty()
    }

    pub fn roots_set(&self) -> &HashSet<[u8; 32]> {
        &self.roots_set
    }

    /// Replace the trusted roots. `enforce` defaults to on when roots are set.
    pub fn set_roots(
        &mut self,
        roots: Vec<[u8; 32]>,
        enforce: Option<bool>,
    ) -> Result<(), HubError> {
        let mut seen = HashSet::new();
        let roots: Vec<[u8; 32]> = roots.into_iter().filter(|k| seen.insert(*k)).collect();
        self.enforce = enforce.unwrap_or(!roots.is_empty());
        self.roots_set = roots.iter().copied().collect();
        self.roots = roots;
        for k in self.roots.clone() {
            if !self.agents.contains_key(&k) {
                let label = format!("root {}", hex(&k[..4]));
                self.ensure_agent(k, &label, Kind::Human);
            }
        }
        self.save_meta()
            .map_err(|e| HubError(500, format!("repo.json: {e}")))?;
        self.version += 1;
        Ok(())
    }

    pub fn roots_json(&self) -> J {
        json!({"roots": self.roots.iter().map(|k| hex(k)).collect::<Vec<_>>(), "enforce": self.enforce})
    }

    /// Load a repository directory written by [`RepoState::create`].
    pub fn load(dir: &Path) -> Result<RepoState, String> {
        let meta: J =
            serde_json::from_slice(&fs::read(dir.join("repo.json")).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let name = meta["name"].as_str().ok_or("repo.json: name")?.to_string();
        let description = meta["description"].as_str().unwrap_or("").to_string();
        let stored_id = meta["id"].as_str().and_then(parse_key);
        let id = match stored_id {
            Some(id) => id,
            None => crate::random_seed()?,
        };
        let mut s = RepoState::with_id(&name, &description, id);
        // Files are opened below, once the stored receive times are indexed.
        let sink = crate::store::fs::FsSink::at(dir.to_path_buf());
        s.sink = Some(Box::new(sink.clone()));
        s.accept_v1 = meta["accept_legacy_v1"].as_bool().unwrap_or(false);
        s.repo.repo_id = Some(s.id);
        s.roots = meta["roots"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().and_then(parse_key))
                    .collect()
            })
            .unwrap_or_default();
        s.roots_set = s.roots.iter().copied().collect();
        s.enforce = meta["enforce"].as_bool().unwrap_or(!s.roots.is_empty());
        if let Ok(text) = fs::read_to_string(dir.join("rejected")) {
            for l in text.lines() {
                if let Ok(r) = serde_json::from_str::<Rejection>(l) {
                    s.rejections.push(r);
                    s.rejected += 1;
                }
            }
            let n = s.rejections.len();
            s.rejections.drain(..n.saturating_sub(MAX_REJECTIONS_KEPT));
        }
        if let Ok(b) = fs::read(dir.join("agents.json")) {
            let list: Vec<AgentMeta> =
                serde_json::from_slice(&b).map_err(|e| format!("agents.json: {e}"))?;
            for a in list {
                if let Some(k) = parse_key(&a.key) {
                    s.agents.insert(k, a);
                }
            }
        }
        if let Ok(b) = fs::read(dir.join("git-exports.json")) {
            s.git_exports = serde_json::from_slice(&b).unwrap_or_default();
        }
        if stored_id.is_none() {
            // A repository from before repo ids: keep its (format-1) history, bind new work to a fresh id.
            s.save_meta().map_err(|e| format!("repo.json: {e}"))?;
            tracing::info!(repo = %name, id = %hex(&s.id), "assigned a repository id; new changes must be signed for it");
        }
        let log = recover_log(&dir.join("changes"))?;
        recover_lines(&dir.join("times"))?;
        let mut changes = Vec::new();
        for raw in read_framed(&log)? {
            // Stored or served history: decoded under the rules it was
            // accepted with (the name rule is enforced when a change is
            // signed and when a hub takes a push), so nothing is dropped.
            match Change::decode_before_name_rule(raw) {
                Ok(c) => changes.push(Arc::new(c)),
                Err(e) if tenun_core::change::is_policy_error(&e) => {
                    tracing::warn!(repo = %name, reason = e.0, "ignoring a stored change that is no longer valid");
                }
                Err(e) => return Err(format!("corrupt change: {e:?}")),
            }
        }
        let times = read_times(&dir.join("times"));
        // Changes with no `times` line get a receive time derived from the files,
        // never from the clock, so a restart cannot change what is admitted: the
        // change log's last write (every logged change was received by then), or
        // the newest stored receive time.
        let fallback = fs::metadata(dir.join("changes"))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
            .max(times.iter().map(|(_, t, _)| *t).max().unwrap_or(0));
        // With enforcement, only changes that were accepted (they have a `times` line)
        // are inserted directly; the rest (held for a missing dependency, or torn by a
        // crash) go through the gate again, judged at that receive time.
        let mut regate = Vec::new();
        if s.enforcing() {
            let timed: HashSet<ChangeId> = times.iter().map(|(id, _, _)| *id).collect();
            let (ok, rest): (Vec<_>, Vec<_>) =
                changes.iter().cloned().partition(|c| timed.contains(&c.id));
            s.repo.insert_all(&ok);
            regate = rest;
        } else {
            s.repo.insert_all(&changes);
        }
        let mut seen = HashSet::new();
        for (id, t, flag) in times {
            if s.repo.get(&id).is_some() && seen.insert(id) {
                s.recv.insert(id, t);
                s.on_applied(id, Some(flag));
            }
        }
        // Open the logs now so changes that had no `times` line (e.g. a crash between
        // the two appends) get one, keeping receive times stable across restarts.
        sink.open_logs().map_err(|e| e.to_string())?;
        if !regate.is_empty() {
            let rep = s.gate(
                regate.into_iter().map(|c| (c, fallback)).collect(),
                false,
                fallback,
            );
            for id in rep.applied {
                seen.insert(id);
                s.on_applied(id, None);
            }
        }
        for c in &changes {
            if s.repo.get(&c.id).is_some() && seen.insert(c.id) {
                s.recv.insert(c.id, fallback);
                s.on_applied(c.id, None);
            } else if s.repo.get(&c.id).is_none()
                && !s.held.contains_key(&c.id)
                && !s.auth_rejected.contains_key(&c.id)
            {
                s.pending_ids.insert(c.id);
            }
        }
        crate::store::RepoSink::sync_times(&sink);
        s.notes_out.clear();
        Ok(s)
    }

    /// Remember a Git export (`POST .../git-exports`) and show it on the view
    /// with the same state root.
    pub fn record_git_export(&mut self, e: GitExport) -> Result<(), HubError> {
        e.validate().map_err(HubError::bad)?;
        self.git_exports
            .retain(|x| x.state_root != e.state_root || x.branch != e.branch);
        self.git_exports.push(e);
        let n = self.git_exports.len();
        self.git_exports.drain(..n.saturating_sub(MAX_GIT_EXPORTS));
        if let Some(k) = &self.sink {
            k.save_git_exports(&self.name, &self.git_exports);
        }
        self.version += 1;
        Ok(())
    }

    /// The latest export reported for `state_root`.
    fn git_export_of(&self, state_root: &str) -> Option<&GitExport> {
        self.git_exports
            .iter()
            .rev()
            .find(|e| e.state_root == state_root)
    }

    pub fn save_agents(&self) {
        if let Some(k) = &self.sink {
            let list: Vec<&AgentMeta> = self.agents.values().collect();
            k.save_agents(&self.name, &list);
        }
    }

    pub fn ensure_agent(&mut self, key: [u8; 32], label: &str, kind: Kind) {
        if let std::collections::btree_map::Entry::Vacant(e) = self.agents.entry(key) {
            e.insert(AgentMeta {
                key: hex(&key),
                label: label.into(),
                kind,
                owner: None,
                scope: None,
                expires: None,
                revoked: false,
                revoked_at: None,
                grandfathered: vec![],
            });
            self.save_agents();
            self.version += 1;
        }
    }

    pub fn set_agent(&mut self, meta: AgentMeta) {
        if let Some(k) = parse_key(&meta.key) {
            self.agents.insert(k, meta);
        }
    }

    pub fn ci_keys(&self) -> HashSet<[u8; 32]> {
        self.agents
            .iter()
            .filter(|(_, a)| a.kind == Kind::Ci)
            .map(|(k, _)| *k)
            .collect()
    }

    pub fn label(&self, k: &[u8; 32]) -> String {
        self.agents
            .get(k)
            .map(|a| a.label.clone())
            .unwrap_or_else(|| format!("key {}", hex(&k[..4])))
    }

    pub fn kind_of(&self, k: &[u8; 32]) -> Kind {
        self.agents.get(k).map(|a| a.kind).unwrap_or(Kind::Agent)
    }

    pub fn time_of(&self, id: &ChangeId) -> Option<i64> {
        self.recv.get(id).copied()
    }

    pub fn order(&self) -> &[ChangeId] {
        &self.order
    }

    pub fn derived(&self, id: &ChangeId) -> Option<&Derived> {
        self.derived.get(id)
    }

    // ------------------------------------------------------------ ingest

    /// Insert a batch of changes, each with its hub receive time. Signatures
    /// are verified (in parallel); accepted changes are appended to the log.
    /// With enforcement on, each change is also authorized once it is causally
    /// ready ([`RepoState::gate`]). Held changes expire against the clock.
    pub fn ingest(&mut self, batch: Vec<(Arc<Change>, i64)>) -> Ingest {
        self.ingest_at(batch, now_ms())
    }

    /// [`RepoState::ingest`] at hub time `now` (the time of the log entry on a
    /// shared store: replay never reads the clock).
    pub fn ingest_at(&mut self, batch: Vec<(Arc<Change>, i64)>, now: i64) -> Ingest {
        self.notes_out.clear();
        let mut rep = Ingest::default();
        let mut fresh: Vec<(Arc<Change>, i64)> = Vec::with_capacity(batch.len());
        let mut seen = HashSet::new();
        for (c, t) in batch {
            if self.repo.knows(&c.id) || self.held.contains_key(&c.id) || !seen.insert(c.id) {
                rep.duplicate += 1;
            } else {
                fresh.push((c, t));
            }
        }
        if fresh.is_empty() {
            return rep;
        }
        // Repository binding (finding H3): a change must be signed for this repository.
        let mut bound = Vec::with_capacity(fresh.len());
        for (c, t) in fresh {
            let why = match c.repo {
                Some(r) if r == self.id => None,
                Some(_) => Some("signed for another repository (format-2 changes are bound to one repository id; see GET /api/repos/:repo `id`)"),
                None if self.accept_v1 => None,
                None => Some("legacy format-1 change, not bound to a repository: re-sign it with a current tenun (it signs for this repository)"),
            };
            match why {
                None => bound.push((c, t)),
                Some(w) => {
                    rep.rejected += 1;
                    rep.reasons.push((c.id, w.into()));
                    self.note_rejection(&c, w, t, true);
                }
            }
        }
        let fresh = bound;
        if fresh.is_empty() {
            rep.notes = std::mem::take(&mut self.notes_out);
            self.version += 1;
            return rep;
        }
        let cs: Vec<Arc<Change>> = fresh.iter().map(|(c, _)| c.clone()).collect();
        let ok = tenun_core::change::verify_all(&cs);
        let mut good = Vec::with_capacity(fresh.len());
        for ((c, t), ok) in fresh.into_iter().zip(ok) {
            if ok {
                good.push((c, t));
            } else {
                rep.rejected += 1;
                rep.reasons.push((c.id, "bad signature".into()));
                self.note_rejection(&c, "bad signature", t, true);
            }
        }
        // Everything after this point depends on the repository state.
        rep.notes = std::mem::take(&mut self.notes_out);
        rep.stored = good.iter().map(|(c, _)| c.clone()).collect();
        let logged: Vec<Arc<Change>> = if self.enforcing() {
            let g = self.gate(good, true, now);
            rep.applied = g.applied;
            rep.pending = g.pending;
            rep.rejected += g.rejected;
            rep.reasons.extend(g.reasons);
            g.logged
        } else {
            let was = std::mem::replace(&mut self.repo.trusted_input, true);
            let mut logged = Vec::new();
            let mut maybe_pending = Vec::new();
            for (c, t) in good {
                self.recv.insert(c.id, t);
                match self.repo.insert(c.clone()) {
                    tenun_core::Insert::Applied => {
                        logged.push(c.clone());
                        rep.applied.push(c.id);
                    }
                    tenun_core::Insert::Pending => {
                        logged.push(c.clone());
                        self.pending_ids.insert(c.id);
                        maybe_pending.push(c.id);
                    }
                    tenun_core::Insert::Duplicate => rep.duplicate += 1,
                    tenun_core::Insert::Rejected(e) => {
                        rep.rejected += 1;
                        rep.reasons.push((c.id, e.to_string()));
                        self.note_rejection(&c, e, t, true);
                    }
                }
            }
            self.repo.trusted_input = was;
            // Anything released from pending by this batch, in a deterministic
            // order (receive time, then id) so every hub copy indexes it alike.
            let mut released: Vec<ChangeId> = self
                .pending_ids
                .iter()
                .filter(|id| self.repo.get(id).is_some())
                .copied()
                .collect();
            released.sort_by_key(|id| (self.recv.get(id).copied().unwrap_or(0), *id));
            for id in released {
                self.pending_ids.remove(&id);
                if !rep.applied.contains(&id) {
                    rep.applied.push(id);
                }
            }
            rep.pending = maybe_pending
                .iter()
                .filter(|id| self.pending_ids.contains(id))
                .count();
            logged
        };
        if let Some(k) = &self.sink {
            // One write per batch, then fsync: a batch is durable before we answer.
            k.append_changes(&self.name, &logged);
        }
        for id in rep.applied.clone() {
            let (conf, res) = self.on_applied(id, None);
            rep.conflicts.extend(conf);
            rep.resolved.extend(res);
        }
        if let Some(k) = &self.sink {
            k.sync_times();
            k.sync_rejected();
        }
        self.notes_out.clear();
        self.version += 1;
        rep
    }

    /// Record rejections replayed from the log (refused before any
    /// state-dependent step; their bytes were never stored).
    pub fn replay_notes(&mut self, notes: &[Note]) {
        for n in notes {
            self.note_rejection_raw(n.r.clone(), false);
        }
        self.notes_out.clear();
        if !notes.is_empty() {
            self.version += 1;
        }
    }

    /// Replay a refused change whose bytes the log no longer holds (a
    /// tombstone): rejected for its recorded reason, exactly as when it was
    /// pushed, so every copy still agrees.
    pub(crate) fn replay_tomb(
        &mut self,
        id: ChangeId,
        author: &str,
        reason: &str,
        insert: bool,
        t: i64,
    ) {
        self.note_rejection_raw(
            Rejection {
                change: id.to_hex(),
                author: author.to_string(),
                reason: reason.to_string(),
                time: t,
            },
            false,
        );
        if self.enforcing() {
            self.auth_reject(id, reason.to_string());
        }
        if insert {
            self.repo.mark_rejected(id);
        }
        self.version += 1;
    }

    fn auth_reject(&mut self, id: ChangeId, why: String) {
        self.auth_rejected.insert(id, why);
        if self.auth_rejected.len() > 100_000 {
            self.auth_rejected.clear();
        }
    }

    fn note_rejection(&mut self, c: &Change, reason: &str, t: i64, persist: bool) {
        let r = Rejection {
            change: c.id.to_hex(),
            author: hex(&c.body.author),
            reason: reason.to_string(),
            time: t,
        };
        tracing::warn!(repo = %self.name, change = %c.id.short(), author = %self.label(&c.body.author), reason, "rejected change at ingress");
        self.notes_out.push(Note { r: r.clone() });
        self.note_rejection_raw(r, persist);
    }

    fn note_rejection_raw(&mut self, r: Rejection, persist: bool) {
        self.rejected += 1;
        if persist {
            if let Some(k) = &self.sink {
                // Bounded on disk too (finding L4): past 8 MiB, keep only the recent ones.
                let n = self.rejections.len();
                k.append_rejection(
                    &r,
                    &self.rejections[n.saturating_sub(MAX_REJECTIONS_KEPT)..],
                );
            }
        }
        self.rejections.push(r);
        if self.rejections.len() > MAX_REJECTIONS_KEPT * 2 {
            let n = self.rejections.len() - MAX_REJECTIONS_KEPT;
            self.rejections.drain(..n);
        }
    }

    /// May the hub accept `c` (causally ready) now? Hub-side emergency revocation,
    /// then the grant chain (with expiry at `t`), then the validity of its own
    /// Grant / Revoke ops.
    pub fn admit(&self, c: &Change, t: i64) -> Result<(), String> {
        let a = &c.body.author;
        if self.is_revoked(a) {
            return Err(format!(
                "key {} ({}) is revoked on this hub",
                caps::short(a),
                self.label(a)
            ));
        }
        let now = t.max(0) as u64;
        caps::authorize_ingress_with(&self.repo, c, &self.roots_set, now, self.rules >= 2)?;
        if self.rules >= 2 {
            rename_languages(&self.repo, c)?;
        }
        if let Some(e) = caps::meta_op_errors(&self.repo, c, &self.roots_set, Some(now))
            .into_iter()
            .next()
        {
            return Err(e);
        }
        Ok(())
    }

    /// The enforcement gate. Changes whose references are all applied are
    /// authorized and inserted; ones that are not ready yet are held (logged,
    /// not inserted) and retried on every later batch. Changes in one batch
    /// may authorize each other (a grant and the work it covers), so a ready
    /// but unauthorized change is rejected only once no more progress is made.
    /// Dependents of rejected changes are rejected too.
    ///
    /// `now` is the hub time of the batch (its log entry's time): held changes
    /// older than [`HELD_TTL_MS`] by then are dropped. Never the clock, so
    /// replaying the log on any hub copy makes the same decisions.
    pub(crate) fn gate(
        &mut self,
        items: Vec<(Arc<Change>, i64)>,
        persist: bool,
        now: i64,
    ) -> Gated {
        let mut out = Gated::default();
        let mut work: Vec<(Arc<Change>, i64, bool)> =
            items.into_iter().map(|(c, t)| (c, t, true)).collect();
        // A deterministic order (HashMap drain order differs between processes).
        let mut held: Vec<Arc<Change>> = self.held.drain().map(|(_, c)| c).collect();
        held.sort_by_key(|c| (self.recv.get(&c.id).copied().unwrap_or(now), c.id));
        for c in held {
            let t = self.recv.get(&c.id).copied().unwrap_or(now);
            if now - t > HELD_TTL_MS {
                // Waited a day for its dependency: forget it (a client can push it again).
                self.recv.remove(&c.id);
                self.held_unlogged.remove(&c.id);
                continue;
            }
            work.push((c, t, false));
        }
        let was = std::mem::replace(&mut self.repo.trusted_input, true);
        let ready = |repo: &Repo, c: &Change| references(c).iter().all(|r| repo.get(r).is_some());
        loop {
            let mut progress = false;
            let mut next = Vec::with_capacity(work.len());
            for (c, t, new) in work {
                if ready(&self.repo, &c) && self.admit(&c, t).is_ok() {
                    self.recv.insert(c.id, t);
                    match self.repo.insert(c.clone()) {
                        tenun_core::Insert::Applied => {
                            out.applied.push(c.id);
                            self.auth_rejected.remove(&c.id);
                            if new || self.held_unlogged.remove(&c.id) {
                                out.logged.push(c.clone());
                            }
                        }
                        tenun_core::Insert::Rejected(e) => {
                            self.recv.remove(&c.id);
                            out.reject(self, &c, e.to_string(), t, persist);
                        }
                        tenun_core::Insert::Pending | tenun_core::Insert::Duplicate => {}
                    }
                    progress = true;
                } else {
                    next.push((c, t, new));
                }
            }
            work = next;
            if !progress {
                break;
            }
        }
        // Ready but unauthorized: reject with the reason. Not ready: reject if a
        // reference was rejected, otherwise hold.
        let mut rest = Vec::new();
        for (c, t, new) in work {
            if ready(&self.repo, &c) {
                let why = self
                    .admit(&c, t)
                    .err()
                    .unwrap_or_else(|| "not authorized".into());
                out.reject(self, &c, why, t, persist);
            } else {
                rest.push((c, t, new));
            }
        }
        loop {
            let mut changed = false;
            let mut keep = Vec::new();
            for (c, t, new) in rest {
                let bad = references(&c)
                    .into_iter()
                    .find(|r| self.auth_rejected.contains_key(r) || self.repo.is_rejected(r));
                match bad {
                    Some(r) => {
                        out.reject(
                            self,
                            &c,
                            format!("depends on rejected change {}", r.short()),
                            t,
                            persist,
                        );
                        changed = true;
                    }
                    None => keep.push((c, t, new)),
                }
            }
            rest = keep;
            if !changed {
                break;
            }
        }
        // Hold the rest, within limits: the author must be able to write here at
        // all (a root, a grant, or a grant to it waiting in the same batch), and
        // per-author and per-repo caps apply.
        let granted_in_wait: HashSet<[u8; 32]> = rest
            .iter()
            .flat_map(|(c, _, _)| c.body.ops.iter())
            .chain(self.held.values().flat_map(|c| c.body.ops.iter()))
            .filter_map(|o| match o {
                Op::Grant { aud, .. } => Some(*aud),
                _ => None,
            })
            .collect();
        let mut per_author: HashMap<[u8; 32], usize> = HashMap::new();
        for c in self.held.values() {
            *per_author.entry(c.body.author).or_default() += 1;
        }
        for (c, t, new) in rest {
            let a = c.body.author;
            let why = if self.is_revoked(&a) {
                Some(format!("key {} is revoked on this hub", caps::short(&a)))
            } else if !(self.roots_set.contains(&a)
                || !self.repo.grants_to(&a).is_empty()
                || granted_in_wait.contains(&a))
            {
                Some(format!("author {} has no grant here, so its changes are not held for missing dependencies", caps::short(&a)))
            } else if per_author.get(&a).copied().unwrap_or(0) >= MAX_HELD_PER_AUTHOR
                || self.held.len() >= MAX_HELD
            {
                Some("too many changes waiting for missing dependencies; push the dependencies first".to_string())
            } else {
                None
            };
            if let Some(w) = why {
                if new {
                    out.reject(self, &c, w, t, persist);
                } else {
                    self.held_unlogged.remove(&c.id);
                }
                continue;
            }
            *per_author.entry(a).or_default() += 1;
            self.recv.insert(c.id, t);
            if new {
                out.pending += 1;
                if persist {
                    self.held_unlogged.insert(c.id);
                }
            }
            self.held.insert(c.id, c);
        }
        self.repo.trusted_input = was;
        out
    }

    /// Index a newly applied change. `flag` overrides conflict detection (when reloading).
    fn on_applied(
        &mut self,
        id: ChangeId,
        flag: Option<bool>,
    ) -> (Vec<LineageField>, Vec<LineageField>) {
        let Some(c) = self.repo.get(&id).cloned() else {
            return (vec![], vec![]);
        };
        // Every caller records the receive time first; 0 only if one did not.
        let time = self.recv.get(&id).copied().unwrap_or(0);
        let ops = derive_ops(&self.repo, &c);
        let mut conflicts = Vec::new();
        let mut resolved = Vec::new();
        let mut attest_only = !c.body.ops.is_empty();
        let ci = self.ci_keys();
        for (i, op) in c.body.ops.iter().enumerate() {
            match op {
                Op::Create => {
                    attest_only = false;
                    self.touches
                        .entry(OpRef {
                            change: id,
                            op: i as u16,
                        })
                        .or_default()
                        .push(id);
                }
                Op::Set {
                    target,
                    field,
                    base,
                    ..
                } => {
                    attest_only = false;
                    let l = resolve_target(id, *target);
                    let t = self.touches.entry(l).or_default();
                    if t.last() != Some(&id) {
                        t.push(id);
                    }
                    match self.repo.slot(&l, *field) {
                        Some(Slot::Conflict(_)) => {
                            // Text that merges line by line (docs::auto_merge) is not a
                            // conflict. On replay the log says whether it was (review 2,
                            // H2: replay never runs a line merge again).
                            let recorded = flag.or_else(|| {
                                self.replay_conflicts
                                    .as_ref()
                                    .map(|r| r.contains(&id.to_hex()[..16]))
                            });
                            if self.repo.frontier(&l, *field).contains(&OpRef {
                                change: id,
                                op: i as u16,
                            }) && (*field != Field::Body
                                || recorded.unwrap_or_else(|| {
                                    tenun_lang::docs::auto_merge(&self.repo, &l).is_none()
                                }))
                            {
                                conflicts.push((l, *field));
                            }
                        }
                        Some(Slot::Resolved(_)) if base.len() > 1 => resolved.push((l, *field)),
                        _ => {}
                    }
                }
                Op::Attest {
                    subject,
                    kind,
                    pass,
                } => {
                    if &**kind == "tests" && *pass && ci.contains(&c.body.author) {
                        self.note_ci_pass(subject);
                    }
                }
                // Grants and revocations carry no code (`attest_only` stays true: CI skips them).
                Op::Grant {
                    aud,
                    label,
                    actions,
                    ..
                } => {
                    if !self.agents.contains_key(aud) && *aud != c.body.author {
                        let kind = if actions & caps::ATTEST != 0 && actions & caps::WRITE == 0 {
                            Kind::Ci
                        } else {
                            Kind::Agent
                        };
                        let l = if label.trim().is_empty() {
                            format!("key {}", hex(&aud[..4]))
                        } else {
                            label.clone()
                        };
                        self.ensure_agent(*aud, &l, kind);
                    }
                }
                Op::Revoke { .. } => {}
            }
        }
        let made_conflict = flag
            .or_else(|| {
                self.replay_conflicts
                    .as_ref()
                    .map(|r| r.contains(&id.to_hex()[..16]))
            })
            .unwrap_or(!conflicts.is_empty());
        let st = self.stats.entry(c.body.author).or_default();
        st.changes += 1;
        st.last_active = st.last_active.max(time);
        if made_conflict {
            st.conflicts_caused += 1;
        }
        if let Some(k) = &self.sink {
            k.append_time(&id, time, made_conflict);
        }
        self.derived.insert(
            id,
            Derived {
                id: id.to_hex(),
                author: c.body.author,
                msg: c.body.msg.clone(),
                deps: c.body.deps.iter().map(|d| d.to_hex()).collect(),
                size: c.wire_size(),
                ops,
                time,
                made_conflict,
                attest_only,
            },
        );
        self.pos.insert(id, self.order.len());
        self.order.push(id);
        (conflicts, resolved)
    }

    /// CI-minutes-saved heuristic (deliberately conservative): a passing CI
    /// attestation counts as a cache hit when the subject changes no
    /// definition's structure that CI has not already seen pass. That is:
    /// renames and moves (they write no bodies, and references are by
    /// identity, so every structural hash is unchanged), and conflict
    /// resolutions whose chosen body CI already attested. In Git each of
    /// those is a new tree and a full CI run. Ordinary body edits never
    /// count, even if they happen to recreate a tested body. Each hit is
    /// credited 2 CI minutes (a typical small-service test run).
    fn note_ci_pass(&mut self, subject: &ChangeId) {
        if !self.attested_subjects.insert(*subject) {
            return;
        }
        let Some(c) = self.repo.get(subject) else {
            return;
        };
        let mut bodies = Vec::new();
        let mut writes = false;
        let mut other = false;
        for op in &c.body.ops {
            match op {
                Op::Set {
                    field: Field::Body,
                    value: Value::Body(b),
                    base,
                    ..
                } => {
                    writes = true;
                    if base.len() < 2 {
                        other = true; // an ordinary edit: CI must run
                    }
                    bodies.push(b.content)
                }
                Op::Set {
                    field: Field::Body, ..
                } => other = true, // a delete changes the program
                Op::Set { .. } => writes = true,
                Op::Create | Op::Attest { .. } | Op::Grant { .. } | Op::Revoke { .. } => {}
            }
        }
        if writes && !other && bodies.iter().all(|h| self.tested_content.contains(h)) {
            self.cache_hits += 1;
        }
        self.tested_content.extend(bodies);
    }

    // ------------------------------------------------------------ views

    pub fn ci_minutes_saved(&self) -> usize {
        self.cache_hits * 2
    }

    /// `main`. Without roots (v0.2 repos, the old demo): not hub-revoked AND tests
    /// passed per a CI key. With roots: not hub-revoked AND
    /// `Delegated(roots)` AND tests passed per an ATTEST holder.
    fn main_policy(&self) -> AllOf {
        let revoked: HashSet<[u8; 32]> = self
            .agents
            .iter()
            .filter(|(_, a)| a.revoked)
            .map(|(k, _)| *k)
            .collect();
        let grandfathered: HashSet<ChangeId> = self
            .agents
            .values()
            .filter(|a| a.revoked)
            .flat_map(|a| a.grandfathered.iter().filter_map(|h| Hash::from_hex(h)))
            .collect();
        if self.roots.is_empty() {
            return AllOf(vec![
                Box::new(NotRevoked {
                    revoked,
                    grandfathered,
                }),
                Box::new(Attested {
                    kind: "tests".into(),
                    attesters: self.ci_keys(),
                }),
            ]);
        }
        AllOf(vec![
            Box::new(NotRevoked {
                revoked,
                grandfathered,
            }),
            Box::new(Delegated {
                roots: self.roots_set.clone(),
            }),
            Box::new(AttestedDelegated::new("tests", self.roots_set.clone())),
        ])
    }

    pub fn views(&self) -> J {
        if let Some((v, j)) = &self.caches.lock_ok().views {
            if *v == self.version {
                return j.clone();
            }
        }
        let p = self.main_policy();
        let main = policy::view(&self.repo, &p);
        let excluded = self.repo.len() - main.len() - main.pending_len();
        let ci_label = self
            .ci_keys()
            .iter()
            .next()
            .map(|k| self.label(k))
            .unwrap_or_else(|| "ci".into());
        let text = if self.roots.is_empty() {
            format!("signed by non-revoked org agents or humans AND tests:pass by {ci_label}")
        } else {
            let names: Vec<String> = self.roots.iter().map(|k| self.label(k)).collect();
            format!(
                "authorized by a grant chain from {} AND tests:pass by an ATTEST holder",
                names.join(" or ")
            )
        };
        let main_root = main.state_root().to_hex();
        let all_root = self.repo.state_root().to_hex();
        let (main_branch, main_commit) = match self.git_export_of(&main_root) {
            Some(e) => (json!(e.branch), json!(e.commit)),
            None => (json!("main"), J::Null),
        };
        let (all_branch, all_commit) = match self.git_export_of(&all_root) {
            Some(e) => (json!(e.branch), json!(e.commit)),
            None => (J::Null, J::Null),
        };
        let j = json!([
            {
                "name": "main",
                "policy": text,
                "policy_expr": p.describe(),
                "accepted": main.len(), "pending": main.pending_len(), "excluded": excluded,
                "state_root": main.state_root().to_hex(),
                "conflicts": tenun_lang::docs::open_conflicts(&main).len(),
                "git_branch": main_branch, "git_commit": main_commit,
            },
            {
                "name": "all",
                "policy": "every validly signed change",
                "policy_expr": "all",
                "accepted": self.repo.len(), "pending": self.repo.pending_len(), "excluded": 0,
                "state_root": self.repo.state_root().to_hex(),
                "conflicts": tenun_lang::docs::open_conflicts(&self.repo).len(),
                "git_branch": all_branch, "git_commit": all_commit,
            }
        ]);
        self.caches.lock_ok().views = Some((self.version, j.clone()));
        j
    }

    pub fn summary(&self) -> J {
        let now = now_ms();
        let key = (self.version, now / 5000);
        if let Some((k, j)) = &self.caches.lock_ok().summary {
            if *k == key {
                return j.clone();
            }
        }
        let lay = layout(&self.repo);
        let definitions: usize = lay.values().map(|v| v.len()).sum();
        let ci = self.ci_keys();
        let (mut subjects, mut passing) = (0usize, 0usize);
        for id in &self.order {
            let d = &self.derived[id];
            if d.attest_only {
                continue;
            }
            subjects += 1;
            let mut pass = false;
            let mut fail = false;
            for a in self.repo.attestations(id) {
                if &*a.kind == "tests" && ci.contains(&a.author) {
                    if a.pass {
                        pass = true
                    } else {
                        fail = true
                    }
                }
            }
            if pass && !fail {
                passing += 1;
            }
        }
        let total = self.repo.len();
        let pct = |a: usize, b: usize| {
            if b == 0 {
                100.0
            } else {
                ((a as f64 / b as f64) * 1000.0).round() / 10.0
            }
        };
        let humans = self
            .agents
            .values()
            .filter(|a| a.kind == Kind::Human)
            .count();
        let j = json!({
            "name": self.name, "description": self.description, "id": hex(&self.id),
            "changes": total, "definitions": definitions, "modules": lay.len(),
            "conflicts": tenun_lang::docs::open_conflicts(&self.repo).len(), "pending": self.repo.pending_len() + self.held.len(),
            "agents": self.agents.len() - humans, "humans": humans,
            "heads": self.repo.heads().len(),
            "state_root": self.repo.state_root().to_hex(), "set_digest": self.repo.set_digest().to_hex(),
            // Every change the hub holds passed signature verification on ingest
            // (bad signatures are rejected and counted in `rejected`).
            "verified_pct": pct(total, total), "rejected": self.rejected,
            "tests_passing_pct": pct(passing, subjects),
            "ci_minutes_saved": self.ci_minutes_saved(),
            "activity": self.activity(now),
            "roots": self.roots.len(), "enforce": self.enforcing(),
        });
        self.caches.lock_ok().summary = Some((key, j.clone()));
        j
    }

    /// Last 60 one-minute buckets (oldest first) by hub receive time.
    pub fn activity(&self, now: i64) -> J {
        let start = (now / 60_000) * 60_000 - 59 * 60_000;
        let mut changes = [0usize; 60];
        let mut conflicts = [0usize; 60];
        let mut rejected = [0usize; 60];
        for r in self.rejections.iter().rev() {
            if r.time < start {
                break;
            }
            rejected[(((r.time - start) / 60_000) as usize).min(59)] += 1;
        }
        for id in self.order.iter().rev() {
            let d = &self.derived[id];
            if d.time < start {
                // receive order is (nearly) time order; tolerate small skew
                if d.time < start - 120_000 {
                    break;
                }
                continue;
            }
            let b = (((d.time - start) / 60_000) as usize).min(59);
            changes[b] += 1;
            if d.made_conflict {
                conflicts[b] += 1;
            }
        }
        J::Array(
            (0..60)
                .map(|i| json!({"t": start + i as i64 * 60_000, "changes": changes[i], "conflicts": conflicts[i], "rejected": rejected[i]}))
                .collect(),
        )
    }

    // ------------------------------------------------------------ queries

    pub fn change_json(&self, id: &ChangeId) -> Option<J> {
        let d = self.derived.get(id)?;
        let atts: Vec<J> = self
            .repo
            .attestations(id)
            .iter()
            .map(|a| json!({"kind": a.kind.to_string(), "pass": a.pass, "by": hex(&a.author), "by_label": self.label(&a.author)}))
            .collect();
        let mut ops = d.ops.clone();
        if let J::Array(v) = &mut ops {
            for o in v.iter_mut() {
                if matches!(o["kind"].as_str(), Some("grant") | Some("revoke")) {
                    if let Some(k) = o["aud"].as_str().and_then(parse_key) {
                        o["aud_label"] = J::from(self.label(&k));
                    }
                }
            }
        }
        let (by, err) = self.authorized_by_json(id);
        let summary: Vec<String> = self
            .repo
            .get(id)
            .map(|c| tenun_lang::docs::describe(&self.repo, c))
            .unwrap_or_default();
        Some(json!({
            "summary": summary,
            "id": d.id, "author": hex(&d.author), "author_label": self.label(&d.author),
            "author_kind": self.kind_of(&d.author).as_str(),
            "msg": d.msg, "time": d.time, "deps": d.deps, "size": d.size,
            "ops": ops, "attestations": atts, "verified": true,
            "authorized_by": by, "authorization_error": err,
        }))
    }

    /// `authorized_by` (and, if unauthorized, why) under this repo's roots; null without roots.
    fn authorized_by_json(&self, id: &ChangeId) -> (J, J) {
        if self.roots.is_empty() {
            return (J::Null, J::Null);
        }
        let Some(c) = self.repo.get(id) else {
            return (J::Null, J::Null);
        };
        match caps::authorize(&self.repo, c, &self.roots_set) {
            Ok(by) => (
                json!({"grant": by.grant.as_ref().map(lin), "root": hex(&by.root), "root_label": self.label(&by.root)}),
                J::Null,
            ),
            Err(e) => (J::Null, J::from(e)),
        }
    }

    /// A grant's chain for display, root first. Follows proof links even when invalid.
    fn chain_json(&self, g: &OpRef) -> J {
        let mut links = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = self.repo.grant(g);
        while let Some(x) = cur {
            if !seen.insert(x.id) || links.len() > caps::MAX_CHAIN {
                break;
            }
            links.push(json!({
                "issuer": hex(&x.issuer), "issuer_label": self.label(&x.issuer), "aud": hex(&x.aud),
                "scope": &*x.scope, "actions": caps::actions_list(x.actions), "grant": lin(&x.id),
            }));
            cur = x.proof.as_ref().and_then(|p| self.repo.grant(p));
        }
        links.reverse();
        J::Array(links)
    }

    fn grant_status(&self, g: &OpRef, now: i64) -> caps::GrantStatus {
        caps::grant_status(&self.repo, g, &self.roots_set, Some(now.max(0) as u64))
    }

    /// `authority` of one key.
    fn authority_json(&self, key: &[u8; 32], now: i64) -> J {
        let status = caps::key_status(&self.repo, key, &self.roots_set, Some(now.max(0) as u64));
        let grants: Vec<J> = self
            .repo
            .grants_to(key)
            .iter()
            .map(|g| {
                json!({
                    "id": lin(&g.id), "label": &*g.label, "scope": &*g.scope, "actions": caps::actions_list(g.actions),
                    "not_after": g.not_after, "status": self.grant_status(&g.id, now).as_str(),
                    "chain": self.chain_json(&g.id),
                })
            })
            .collect();
        json!({"status": status, "grants": grants})
    }

    /// The newest valid grant to `key` (by hub receive time), for label/owner/scope defaults.
    fn newest_valid_grant(&self, key: &[u8; 32], now: i64) -> Option<&caps::Grant> {
        self.repo
            .grants_to(key)
            .into_iter()
            .filter(|g| self.grant_status(&g.id, now) == caps::GrantStatus::Valid)
            .max_by_key(|g| (self.recv.get(&g.id.change).copied().unwrap_or(0), g.id))
    }

    /// Every grant, newest first.
    pub fn grants_json(&self) -> J {
        let now = now_ms();
        let mut gs = self.repo.grants();
        gs.sort_by_key(|g| {
            std::cmp::Reverse((self.recv.get(&g.id.change).copied().unwrap_or(0), g.id))
        });
        J::Array(
            gs.iter()
                .map(|g| {
                    let st = self.grant_status(&g.id, now);
                    let revoked_by: Vec<String> =
                        caps::valid_revokes(&self.repo, &g.id, &self.roots_set).iter().map(|c| c.to_hex()).collect();
                    json!({
                        "id": lin(&g.id), "issuer": hex(&g.issuer), "issuer_label": self.label(&g.issuer),
                        "aud": hex(&g.aud), "aud_label": self.label(&g.aud), "label": &*g.label,
                        "scope": &*g.scope, "actions": caps::actions_list(g.actions), "not_after": g.not_after,
                        "proof": g.proof.as_ref().map(lin), "status": st.as_str(),
                        "invalid_reason": match &st { caps::GrantStatus::Invalid(e) => J::from(e.clone()), _ => J::Null },
                        "revoked_by": revoked_by, "time": self.recv.get(&g.id.change),
                        "chain": self.chain_json(&g.id),
                    })
                })
                .collect(),
        )
    }

    /// Recent ingress rejections, newest first.
    pub fn rejections_json(&self, limit: usize) -> J {
        J::Array(
            self.rejections
                .iter()
                .rev()
                .take(limit)
                .map(|r| {
                    let label = parse_key(&r.author).map(|k| self.label(&k));
                    json!({"change": r.change, "author": r.author, "author_label": label, "reason": r.reason, "time": r.time})
                })
                .collect(),
        )
    }

    /// Changes this hub rejected at ingress since it started (and from the `rejected` log).
    pub fn rejected_count(&self) -> usize {
        self.rejected
    }

    /// Hub-side pending changes (enforcement on, waiting for a dependency).
    pub fn held_len(&self) -> usize {
        self.held.len()
    }

    /// Is `id` held, waiting for a missing dependency?
    pub fn holds(&self, id: &ChangeId) -> bool {
        self.held.contains_key(id)
    }

    pub fn changes_json(
        &self,
        limit: usize,
        author: Option<[u8; 32]>,
        before: Option<ChangeId>,
    ) -> Result<J, HubError> {
        let end = match before {
            Some(b) => *self
                .pos
                .get(&b)
                .ok_or_else(|| HubError::not_found("unknown `before` change"))?,
            None => self.order.len(),
        };
        let mut out = Vec::with_capacity(limit.min(500));
        for id in self.order[..end].iter().rev() {
            if out.len() >= limit {
                break;
            }
            if let Some(a) = &author {
                if self.derived[id].author != *a {
                    continue;
                }
            }
            if let Some(j) = self.change_json(id) {
                out.push(j);
            }
        }
        Ok(J::Array(out))
    }

    fn body_slot_kind(&self, l: &Lineage) -> &'static str {
        tenun_lang::current_body(&self.repo, l)
            .map(|b| kind_str(b.kind))
            .unwrap_or("other")
    }

    fn in_conflict(&self, l: &Lineage) -> bool {
        [Field::Body, Field::Name, Field::Loc]
            .iter()
            .any(|f| matches!(self.repo.slot(l, *f), Some(Slot::Conflict(_))))
    }

    pub fn tree_json(&self) -> J {
        let lay = layout(&self.repo);
        let mut out = Vec::new();
        for (module, defs) in lay {
            let ds: Vec<J> = defs
                .iter()
                .map(|(_, l)| {
                    let t = self.touches.get(l);
                    let last = t.and_then(|t| t.last());
                    json!({
                        "lineage": lin(l), "name": name_of(&self.repo, l), "kind": self.body_slot_kind(l),
                        "conflict": self.in_conflict(l),
                        "last_change": last.map(|c| c.to_hex()),
                        "last_author_label": last.and_then(|c| self.derived.get(c)).map(|d| self.label(&d.author)),
                        "edits": t.map(|t| t.len()).unwrap_or(0),
                    })
                })
                .collect();
            out.push(json!({"path": module.to_string(), "defs": ds}));
        }
        J::Array(out)
    }

    pub fn file_json(&self, path: &str) -> Result<J, HubError> {
        let mut files = tenun_lang::docs::render_files(&self.repo);
        let f = files
            .remove(path)
            .ok_or_else(|| HubError::not_found(format!("no module {path}")))?;
        Ok(match String::from_utf8(f.bytes) {
            Ok(text) => json!({"path": path, "text": text}),
            Err(e) => {
                json!({"path": path, "text": format!("(binary file, {} bytes)", e.as_bytes().len()), "binary": true})
            }
        })
    }

    pub fn conflict_json(&self, l: &Lineage, f: Field) -> Option<J> {
        let Some(Slot::Conflict(ws)) = self.repo.slot(l, f) else {
            return None;
        };
        let lay = if f == Field::Loc {
            layout(&self.repo)
        } else {
            Default::default()
        };
        let cands: Vec<J> = ws
            .iter()
            .map(|w| {
                let author = self.repo.get(&w.at.change).map(|c| c.body.author);
                let mut j = json!({
                    "change": w.at.change.to_hex(),
                    "author_label": author.map(|a| self.label(&a)),
                    "author_kind": author.map(|a| self.kind_of(&a).as_str()),
                    "time": self.recv.get(&w.at.change),
                    "value": render_value(&self.repo, &w.value),
                    "deleted": w.value == Value::Tombstone,
                });
                if let Value::Loc { module, order } = &w.value {
                    j["position"] = json!(position_text(&self.repo, &lay, l, module, order));
                }
                j
            })
            .collect();
        // Every candidate in the same file: only the order within it differs.
        let modules: std::collections::BTreeSet<String> = ws
            .iter()
            .filter_map(|w| match &w.value {
                Value::Loc { module, .. } => Some(module.to_string()),
                _ => None,
            })
            .collect();
        let position_only = f == Field::Loc && modules.len() == 1;
        Some(
            json!({"lineage": lin(l), "name": name_of(&self.repo, l), "module": module_of(&self.repo, l),
                    "field": field_str(f), "position_only": position_only, "candidates": cands}),
        )
    }

    pub fn conflicts_json(&self) -> J {
        J::Array(
            tenun_lang::docs::open_conflicts(&self.repo)
                .iter()
                .filter_map(|((l, f), _)| self.conflict_json(l, *f))
                .collect(),
        )
    }

    pub fn def_json(&self, l: &Lineage) -> Result<J, HubError> {
        if !self.repo.lineages().any(|x| x == l) {
            return Err(HubError::not_found("unknown lineage"));
        }
        let body = tenun_lang::current_body(&self.repo, l);
        let text = body
            .as_ref()
            .map(|b| tenun_lang::docs::preview(&self.repo, b))
            .unwrap_or_default();
        let conflict = [Field::Body, Field::Name, Field::Loc]
            .iter()
            .find_map(|f| self.conflict_json(l, *f))
            .unwrap_or(J::Null);
        let history: Vec<J> = self
            .touches
            .get(l)
            .map(|t| t.iter().rev().filter_map(|c| self.change_json(c)).collect())
            .unwrap_or_default();
        let mut refs: Vec<Lineage> = body
            .as_ref()
            .map(|b| {
                b.refs
                    .iter()
                    .filter_map(|r| match r.target {
                        RefTarget::Def(t) if t != *l => Some(t),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        refs.sort();
        refs.dedup();
        let mut by = Vec::new();
        for other in self.repo.live() {
            if other == *l {
                continue;
            }
            if let Some(b) = tenun_lang::current_body(&self.repo, &other) {
                if b.refs.iter().any(|r| r.target == RefTarget::Def(*l)) {
                    by.push(other);
                }
            }
        }
        let named = |v: &[Lineage]| -> Vec<J> {
            v.iter()
                .map(|x| json!({"lineage": lin(x), "name": name_of(&self.repo, x)}))
                .collect()
        };
        let deleted = matches!(self.repo.slot(l, Field::Body), Some(Slot::Resolved(w)) if w.value == Value::Tombstone);
        Ok(json!({
            "lineage": lin(l), "name": name_of(&self.repo, l),
            "kind": body.as_ref().map(|b| kind_str(b.kind)).unwrap_or("other"),
            "module": module_of(&self.repo, l), "text": text, "deleted": deleted,
            "conflict": conflict, "history": history,
            "references": named(&refs), "referenced_by": named(&by),
        }))
    }

    fn agent_entry(&self, k: &[u8; 32], a: &AgentMeta, s: AgentStats, now: i64) -> J {
        // label / owner / scope / expires default to the newest valid grant's (registered metadata wins).
        let (mut label, mut owner, mut scope, mut expires) =
            (a.label.clone(), a.owner.clone(), a.scope.clone(), a.expires);
        if let Some(g) = self.newest_valid_grant(k, now) {
            if label == format!("key {}", hex(&k[..4])) && !g.label.trim().is_empty() {
                label = g.label.to_string();
            }
            if owner.is_none() {
                if let Ok(ch) = caps::chain(&self.repo, &g.id, &self.roots_set) {
                    owner = Some(self.label(&ch.last().unwrap().issuer));
                }
            }
            if scope.is_none() {
                scope = Some(caps::scope_list_display(&g.scope));
            }
            if expires.is_none() {
                expires = g.not_after.map(|t| t as i64);
            }
        }
        json!({
            "key": a.key, "label": label, "kind": a.kind.as_str(), "owner": owner, "scope": scope,
            "expires": expires, "changes": s.changes, "conflicts_caused": s.conflicts_caused,
            "last_active": if s.last_active > 0 { J::from(s.last_active) } else { J::Null },
            "revoked": a.revoked, "revoked_at": a.revoked_at,
            "authority": self.authority_json(k, now),
        })
    }

    pub fn agents_json(&self) -> J {
        let now = now_ms();
        let mut v: Vec<(&[u8; 32], &AgentMeta, AgentStats)> = self
            .agents
            .iter()
            .map(|(k, a)| (k, a, self.stats.get(k).copied().unwrap_or_default()))
            .collect();
        v.sort_by(|a, b| {
            b.2.changes
                .cmp(&a.2.changes)
                .then(a.1.label.cmp(&b.1.label))
        });
        J::Array(
            v.into_iter()
                .map(|(k, a, s)| self.agent_entry(k, a, s, now))
                .collect(),
        )
    }

    pub fn agent_json(&self, key: &[u8; 32]) -> Option<J> {
        self.agents.get(key).map(|a| {
            self.agent_entry(
                key,
                a,
                self.stats.get(key).copied().unwrap_or_default(),
                now_ms(),
            )
        })
    }

    /// Authority of a key now: root, valid, expired, revoked or none.
    pub fn key_status(&self, key: &[u8; 32]) -> &'static str {
        caps::key_status(
            &self.repo,
            key,
            &self.roots_set,
            Some(now_ms().max(0) as u64),
        )
    }

    /// True if `key` holds valid grants and all of them expire within `within_ms`.
    pub fn expires_soon(&self, key: &[u8; 32], within_ms: i64) -> bool {
        let now = now_ms();
        let mut any = false;
        for g in self.repo.grants_to(key) {
            if self.grant_status(&g.id, now) != caps::GrantStatus::Valid {
                continue;
            }
            any = true;
            let Ok(ch) = caps::chain(&self.repo, &g.id, &self.roots_set) else {
                continue;
            };
            match ch.iter().filter_map(|x| x.not_after).min() {
                None => return false,
                Some(t) if t as i64 > now + within_ms => return false,
                _ => {}
            }
        }
        any
    }

    /// Would `c` be accepted at ingress right now? (Always Ok without enforcement.)
    pub fn check(&self, c: &Change) -> Result<(), String> {
        if !self.enforcing() {
            return Ok(());
        }
        self.admit(c, now_ms())
    }

    /// Register or update display/policy metadata for a key.
    /// Revocation state is kept: re-registering a revoked key does not un-revoke it.
    pub fn register_agent(
        &mut self,
        key: [u8; 32],
        label: String,
        kind: Kind,
        owner: Option<String>,
        scope: Option<String>,
        expires: Option<i64>,
    ) -> J {
        let e = self.agents.entry(key).or_insert_with(|| AgentMeta {
            key: hex(&key),
            label: String::new(),
            kind,
            owner: None,
            scope: None,
            expires: None,
            revoked: false,
            revoked_at: None,
            grandfathered: vec![],
        });
        e.label = label;
        e.kind = kind;
        e.owner = owner;
        e.scope = scope;
        e.expires = expires;
        self.save_agents();
        self.version += 1;
        self.agent_json(&key).unwrap()
    }

    /// Revoke by causal frontier: changes by `key` already held stay valid;
    /// anything later signed by it is excluded from `main`.
    pub fn revoke(&mut self, key: &[u8; 32]) -> Result<(), HubError> {
        self.revoke_at(key, now_ms())
    }

    /// [`RepoState::revoke`] at hub time `at` (the log entry's time).
    pub fn revoke_at(&mut self, key: &[u8; 32], at: i64) -> Result<(), HubError> {
        let held: Vec<String> = self
            .order
            .iter()
            .filter(|id| self.derived[*id].author == *key)
            .map(|id| id.to_hex())
            .collect();
        let a = self
            .agents
            .get_mut(key)
            .ok_or_else(|| HubError::not_found("unknown agent key"))?;
        if !a.revoked {
            a.revoked = true;
            a.revoked_at = Some(at);
            a.grandfathered = held;
        }
        self.save_agents();
        self.version += 1;
        Ok(())
    }

    pub fn is_revoked(&self, key: &[u8; 32]) -> bool {
        self.agents.get(key).is_some_and(|a| a.revoked)
    }

    /// Build (unsigned) a change resolving one conflicted slot.
    pub fn resolution(
        &self,
        l: &Lineage,
        f: Field,
        pick: Option<ChangeId>,
        text: Option<&str>,
    ) -> Result<ChangeBody, HubError> {
        let ws = match self.repo.slot(l, f) {
            Some(Slot::Conflict(ws)) => ws,
            Some(Slot::Resolved(_)) => return Err(HubError(409, "slot is not in conflict".into())),
            None => return Err(HubError::not_found("unknown slot")),
        };
        let name = name_of(&self.repo, l);
        let (value, how) = match (pick, text) {
            (Some(p), _) => {
                let w = ws
                    .iter()
                    .find(|w| w.at.change == p)
                    .ok_or_else(|| HubError::bad("`pick` is not a candidate of this conflict"))?;
                let who = self
                    .repo
                    .get(&p)
                    .map(|c| self.label(&c.body.author))
                    .unwrap_or_default();
                (w.value.clone(), format!("keep {who}'s version"))
            }
            (None, Some(t)) => (
                self.value_from_text(l, f, t, &ws)?,
                "edited by hand".to_string(),
            ),
            (None, None) => return Err(HubError::bad("give `pick` or `text`")),
        };
        let doc = tenun_lang::docs::is_doc_def(&self.repo, l);
        let what = match f {
            Field::Body if doc => tenun_lang::docs::def_label(
                tenun_lang::current_body(&self.repo, l).map(|b| b.kind),
                &name,
                &module_of(&self.repo, l),
            ),
            Field::Body => format!("{name}()"),
            Field::Name => format!("the name of {name}"),
            Field::Loc => format!("the location of {name}"),
        };
        Ok(ChangeBody {
            author: [0; 32],
            deps: self.repo.heads(),
            ops: vec![Op::Set {
                target: Target::Def(*l),
                field: f,
                value,
                base: self.repo.frontier(l, f),
            }],
            msg: format!("resolve conflict in {what}: {how}"),
        })
    }

    fn value_from_text(
        &self,
        l: &Lineage,
        f: Field,
        t: &str,
        ws: &[tenun_core::Write],
    ) -> Result<Value, HubError> {
        let doc = tenun_lang::docs::is_doc_def(&self.repo, l);
        match f {
            Field::Body if doc => {
                let b = tenun_lang::docs::resolve_text(&self.repo, l, t)
                    .expect("doc def")
                    .map_err(|e| HubError::bad(e.0))?;
                Ok(Value::Body(Arc::new(b)))
            }
            Field::Name if doc => {
                let n = t.trim();
                if n.contains('\n') {
                    return Err(HubError::bad("a name is one line"));
                }
                Ok(Value::Name(n.into()))
            }
            Field::Body => {
                let module = module_of(&self.repo, l);
                let lang = tenun_lang::lang_for(&module)
                    .ok_or_else(|| HubError::bad(format!("unsupported file type: {module}")))?;
                let s = tenun_lang::parse_def(lang, t.trim_end()).map_err(|e| {
                    HubError::bad(format!("not a single {} definition: {}", lang.name, e.0))
                })?;
                let defs = tenun_lang::module_defs(&self.repo, &module);
                let me = *l;
                let resolve = |n: &str| {
                    defs.iter().find(|(_, dn, _)| &**dn == n).map(|(x, _, _)| {
                        if *x == me {
                            RefTarget::SelfDef
                        } else {
                            RefTarget::Def(*x)
                        }
                    })
                };
                let body = tenun_lang::to_body(&s, &resolve);
                Ok(Value::Body(Arc::new(body)))
            }
            Field::Name => {
                let n = t.trim();
                if n.is_empty()
                    || !n
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
                    || n.chars().next().unwrap().is_ascii_digit()
                {
                    return Err(HubError::bad("not a valid identifier"));
                }
                Ok(Value::Name(n.into()))
            }
            Field::Loc => {
                let m = t.trim();
                if let Err(e) = tenun_core::path::validate(m) {
                    return Err(HubError::bad(format!("bad module path: {e}")));
                }
                if !doc && !tenun_lang::supported(m) {
                    return Err(HubError::bad(format!("unsupported file type: {m}")));
                }
                let order = ws
                    .iter()
                    .find_map(|w| match &w.value {
                        Value::Loc { order, .. } => Some(order.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| tenun_lang::order_key(0));
                Ok(Value::Loc {
                    module: m.into(),
                    order,
                })
            }
        }
    }

    /// Sign `body` with `key`, ingest it now, and return the report.
    pub fn commit(&mut self, key: &Keypair, body: ChangeBody) -> (ChangeId, Ingest) {
        self.commit_at(key, body, now_ms())
    }

    /// [`RepoState::commit`] at hub time `t` (the log entry's time).
    pub fn commit_at(&mut self, key: &Keypair, body: ChangeBody, t: i64) -> (ChangeId, Ingest) {
        let c = Arc::new(key.sign_in(&self.id, body));
        let id = c.id;
        (id, self.ingest_at(vec![(c, t)], t))
    }
}

/// Ingress rule for renames, per language (review 2 round 2, R2-L4): the new
/// name of a referenced definition must be an identifier in the language of
/// every module that references it (`foo$` is not one in Python).
fn rename_languages(repo: &Repo, c: &Change) -> Result<(), String> {
    let renames: Vec<(Lineage, &str)> = c
        .body
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Set {
                target: tenun_core::Target::Def(l),
                field: Field::Name,
                value: Value::Name(n),
                ..
            } => Some((*l, &**n)),
            _ => None,
        })
        .collect();
    if renames.is_empty() {
        return Ok(());
    }
    let targets: HashSet<Lineage> = renames.iter().map(|(l, _)| *l).collect();
    let refs = caps::referencing_modules(repo, &targets);
    for (l, new) in renames {
        for m in refs.get(&l).into_iter().flatten() {
            if let Some(lang) = tenun_lang::lang_for(m) {
                if !tenun_lang::valid_ident(lang, new) {
                    return Err(format!(
                        "rename refused: `{}` is not an identifier in {} ({m} references the definition)",
                        new.escape_debug(),
                        lang.name
                    ));
                }
            }
        }
    }
    Ok(())
}
