//! Replaying a shared store's log: cold loads, catch-up and the compactor.
//!
//! A cold load reads the pack chain (packs cover entries `1..=k`, each with
//! the state root it produces), then every final entry after the last pack
//! (one segment blob per push), and applies them in order. Every hub copy
//! does this the same way, so every copy holds the same state.
//!
//! The compactor (used by shared stores) folds the
//! entries after the last pack into a new pack (or grows the last pack while
//! it is small), records the state root and set digest after it, and deletes
//! the segments of entries that are safely packed. A replay whose state root
//! differs from a pack's is logged as `TENUN_REPLAY_DIVERGENCE` (an alarm in
//! the hosted deployment).

use std::collections::{HashMap, HashSet};

use super::entry::{self, Applied, Entry};
use super::{LogItem, LogStore, PackRef};
use crate::state::{HubError, Kind, RepoState};

const MAGIC: &[u8] = b"TENUNPK1";
/// A pack stops growing past this many bytes.
pub const PACK_MAX: usize = 64 << 20;
/// A pack smaller than this is rewritten together with the next entries.
pub const PACK_TARGET: usize = 16 << 20;
/// Entries after the last pack before compacting is worth it.
pub const MIN_ENTRIES: usize = 64;
/// Log slots read per query.
const PAGE: usize = 500;

/// One entry inside a pack: its sequence number, the entry, its segment bytes.
pub struct Packed {
    pub seq: u64,
    pub entry_json: String,
    pub segment: Vec<u8>,
}

pub fn encode(entries: &[Packed]) -> Vec<u8> {
    let mut out = Vec::from(MAGIC);
    for p in entries {
        out.extend_from_slice(&p.seq.to_le_bytes());
        out.extend_from_slice(&(p.entry_json.len() as u32).to_le_bytes());
        out.extend_from_slice(p.entry_json.as_bytes());
        out.extend_from_slice(&(p.segment.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.segment);
    }
    out
}

pub fn decode(b: &[u8]) -> Result<Vec<Packed>, String> {
    let rest = b.strip_prefix(MAGIC).ok_or("not a pack")?;
    let mut i = 0;
    let mut out = Vec::new();
    let take = |i: &mut usize, n: usize| -> Result<&[u8], String> {
        let s = rest.get(*i..*i + n).ok_or("truncated pack")?;
        *i += n;
        Ok(s)
    };
    while i < rest.len() {
        let seq = u64::from_le_bytes(take(&mut i, 8)?.try_into().unwrap());
        let n = u32::from_le_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
        let entry_json =
            String::from_utf8(take(&mut i, n)?.to_vec()).map_err(|_| "pack: bad entry")?;
        let n = u32::from_le_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
        let segment = take(&mut i, n)?.to_vec();
        out.push(Packed {
            seq,
            entry_json,
            segment,
        });
    }
    Ok(out)
}

/// Check a pack blob against the hash its reference records.
pub fn check_pack(p: &PackRef, b: &[u8]) -> Result<(), String> {
    match &p.hash {
        Some(h) if blake3::hash(b).to_hex().as_str() != h => {
            Err(format!("pack {} does not match its recorded hash", p.key))
        }
        _ => Ok(()),
    }
}

/// The packs to load: from entry 1, at each start the one reaching furthest.
pub fn chain(mut packs: Vec<PackRef>) -> Vec<PackRef> {
    packs.sort_by_key(|p| (p.start, std::cmp::Reverse(p.end)));
    let mut out: Vec<PackRef> = Vec::new();
    let mut next = 1;
    for p in packs {
        if p.start == next {
            next = p.end + 1;
            out.push(p);
        }
    }
    out
}

/// Why catching up failed.
#[derive(Debug)]
pub enum CatchUpError {
    /// A segment is gone (compacted away): reload from the packs.
    Missing(String),
    Store(String),
    Bad(String),
    /// The log has entries recorded under newer replay rules than this copy
    /// knows (a deploy in progress): this copy must not apply them.
    Newer(String),
}

impl From<CatchUpError> for HubError {
    fn from(e: CatchUpError) -> HubError {
        match e {
            CatchUpError::Missing(m) => {
                HubError(503, format!("repository moved to a new pack ({m}); retry"))
            }
            CatchUpError::Store(m) => HubError(503, format!("store unavailable: {m}")),
            CatchUpError::Bad(m) => HubError(500, m),
            CatchUpError::Newer(m) => HubError(
                503,
                format!("this hub copy is older than the repository's log ({m}); retry"),
            ),
        }
    }
}

/// A fresh state for a repository of a shared store, before any entry.
pub fn initial(meta: &super::RepoMeta, hub_key: [u8; 32]) -> Result<RepoState, String> {
    let id = crate::state::parse_key(&meta.id).ok_or("bad repository id in store")?;
    let mut s = RepoState::with_id(&meta.name, &meta.description, id);
    s.accept_v1 = meta.accept_legacy_v1;
    s.ensure_agent(hub_key, crate::HUB_LABEL, Kind::Human);
    Ok(s)
}

/// Apply one final entry with its segment bytes, as entry `seq`.
pub fn apply_one(
    s: &mut RepoState,
    seq: u64,
    e: &Entry,
    segment: Option<&[u8]>,
) -> Result<Applied, CatchUpError> {
    if seq != s.seq + 1 {
        return Err(CatchUpError::Bad(format!(
            "log gap in {}: at {} but next entry is {seq}",
            s.name, s.seq
        )));
    }
    if e.rules() > entry::RULES {
        return Err(CatchUpError::Newer(format!(
            "entry {seq} of {} uses replay rules {} and this hub copy knows {}",
            s.name,
            e.rules(),
            entry::RULES
        )));
    }
    let frames: Vec<entry::Frame> = match segment {
        Some(b) => entry::decode_segment(b, e.rules()).map_err(CatchUpError::Bad)?,
        None => vec![],
    };
    let a = entry::apply(s, e, frames).map_err(|e| CatchUpError::Bad(e.1))?;
    s.seq = seq;
    s.last_t = s.last_t.max(e.t);
    Ok(a)
}

/// Apply every final entry after `s.seq` (stops at a reserved slot).
/// `on` sees each applied entry.
pub fn catch_up(
    store: &dyn LogStore,
    s: &mut RepoState,
    mut on: impl FnMut(u64, &RepoState, &Applied),
) -> Result<(), CatchUpError> {
    let name = s.name.clone();
    loop {
        let items = store
            .log_after(&name, s.seq, PAGE)
            .map_err(CatchUpError::Store)?;
        let full = items.len() == PAGE;
        let mut finals = Vec::new();
        for (seq, it) in items {
            match it {
                LogItem::Final(j) => {
                    finals.push((seq, Entry::parse(&j).map_err(CatchUpError::Bad)?))
                }
                LogItem::Reserved { .. } => break,
            }
        }
        let stopped = finals.len() < PAGE;
        let keys: Vec<String> = finals
            .iter()
            .filter_map(|(_, e)| e.segment().map(str::to_string))
            .collect();
        let blobs = store.get_blobs(&keys).map_err(CatchUpError::Store)?;
        let mut by_key: HashMap<String, Vec<u8>> = HashMap::new();
        for (k, b) in keys.into_iter().zip(blobs) {
            let b = b.ok_or_else(|| CatchUpError::Missing(k.clone()))?;
            entry::check_segment(&k, &b).map_err(CatchUpError::Bad)?;
            by_key.insert(k, b);
        }
        for (seq, e) in finals {
            let seg = e.segment().and_then(|k| by_key.get(k)).map(|v| &v[..]);
            let a = apply_one(s, seq, &e, seg)?;
            on(seq, s, &a);
        }
        if !full || stopped {
            return Ok(());
        }
    }
}

/// What a cold load found: the state, and the packs it used.
pub struct Loaded {
    pub state: RepoState,
    pub chain: Vec<PackRef>,
    /// Decoded entries of the chain's last pack (the compactor may rewrite it).
    pub last_pack: Vec<Packed>,
}

/// Load a repository from a shared store. `None` if it does not exist.
/// `on` sees each entry applied after the packs (events for pollers).
pub fn load(
    store: &dyn LogStore,
    name: &str,
    hub_key: [u8; 32],
    on: impl FnMut(u64, &RepoState, &Applied),
) -> Result<Option<Loaded>, CatchUpError> {
    let Some(meta) = store.get_meta(name).map_err(CatchUpError::Store)? else {
        return Ok(None);
    };
    let mut s = initial(&meta, hub_key).map_err(CatchUpError::Bad)?;
    let chain = chain(store.packs(name).map_err(CatchUpError::Store)?);
    let keys: Vec<String> = chain.iter().map(|p| p.key.clone()).collect();
    let blobs = store.get_blobs(&keys).map_err(CatchUpError::Store)?;
    let mut last_pack = Vec::new();
    for (p, b) in chain.iter().zip(blobs) {
        let b = b.ok_or_else(|| CatchUpError::Missing(p.key.clone()))?;
        check_pack(p, &b).map_err(CatchUpError::Bad)?;
        let entries = decode(&b).map_err(CatchUpError::Bad)?;
        for pe in &entries {
            let e = Entry::parse(&pe.entry_json).map_err(CatchUpError::Bad)?;
            let seg = (!pe.segment.is_empty()).then_some(&pe.segment[..]);
            apply_one(&mut s, pe.seq, &e, seg)?;
        }
        if !check_divergence(&s, p) {
            entry::diverged(
                &mut s,
                format!(
                    "replaying the log does not give the state recorded in pack {}",
                    p.end
                ),
            );
        }
        last_pack = entries;
    }
    catch_up(store, &mut s, on)?;
    Ok(Some(Loaded {
        state: s,
        chain,
        last_pack,
    }))
}

/// Compare the replayed state with what the pack recorded.
pub fn check_divergence(s: &RepoState, p: &PackRef) -> bool {
    let root = s.repo.state_root().to_hex();
    let digest = s.repo.set_digest().to_hex();
    if root != p.state_root || digest != p.set_digest {
        tracing::error!(
            repo = %s.name, pack_end = p.end, want_root = %p.state_root, got_root = %root,
            want_digest = %p.set_digest, got_digest = %digest,
            "TENUN_REPLAY_DIVERGENCE: replaying the log does not give the state recorded in its pack"
        );
        return false;
    }
    true
}

/// Result of one compaction run.
#[derive(Debug, Default)]
pub struct Compacted {
    pub packs_written: Vec<PackRef>,
    pub segments_deleted: usize,
    pub diverged: bool,
}

/// Fold the entries after the last pack into packs (when there are at least
/// `min_entries`), then delete segments that are packed and no longer needed.
pub fn compact(
    store: &dyn LogStore,
    name: &str,
    hub_key: [u8; 32],
    min_entries: usize,
) -> Result<Compacted, String> {
    let mut out = Compacted::default();
    let Some(meta) = store.get_meta(name)? else {
        return Err(format!("no repository {name}"));
    };
    let mut s = initial(&meta, hub_key)?;
    let chain = chain(store.packs(name)?);
    // Replay the chain, keeping the last pack's entries (it may grow), and
    // the segments of the pack before it (superseded twice over: deletable).
    let mut old_segments: Vec<String> = Vec::new();
    let mut tail: Vec<Packed> = Vec::new();
    let mut tail_start = 1;
    for p in &chain {
        let b = store
            .get_blob(&p.key)?
            .ok_or_else(|| format!("pack {} missing", p.key))?;
        check_pack(p, &b)?;
        let entries = decode(&b)?;
        for pe in &entries {
            let e = Entry::parse(&pe.entry_json)?;
            let seg = (!pe.segment.is_empty()).then_some(&pe.segment[..]);
            apply_one(&mut s, pe.seq, &e, seg).map_err(|e| format!("{e:?}"))?;
        }
        if !check_divergence(&s, p) {
            out.diverged = true;
        }
        old_segments = segments_of(&tail);
        tail = entries;
        tail_start = p.start;
    }
    // The final entries after the chain.
    let mut fresh: Vec<Packed> = Vec::new();
    let mut after = s.seq;
    'read: loop {
        let items = store.log_after(name, after, PAGE)?;
        let n = items.len();
        for (seq, it) in items {
            let LogItem::Final(j) = it else { break 'read };
            let e = Entry::parse(&j)?;
            let segment = match e.segment() {
                Some(k) => {
                    let b = store
                        .get_blob(k)?
                        .ok_or_else(|| format!("segment {k} missing"))?;
                    entry::check_segment(k, &b)?;
                    b
                }
                None => vec![],
            };
            fresh.push(Packed {
                seq,
                entry_json: j,
                segment,
            });
            after = seq;
        }
        if n < PAGE {
            break;
        }
    }
    if fresh.len() < min_entries {
        return Ok(out);
    }
    if out.diverged || s.frozen.is_some() {
        // Never pack (or delete anything for) a log that does not replay as recorded.
        out.diverged = true;
        return Ok(out);
    }
    // Grow a small last pack, otherwise start a new one.
    let tail_bytes: usize = tail
        .iter()
        .map(|p| p.segment.len() + p.entry_json.len())
        .sum();
    let mut current: Vec<Packed> = Vec::new();
    let mut start = s.seq + 1;
    if !chain.is_empty() && tail_bytes < PACK_TARGET {
        current = std::mem::take(&mut tail);
        start = tail_start;
    } else {
        old_segments.extend(segments_of(&tail));
    }
    let mut bytes: usize = current
        .iter()
        .map(|p| p.segment.len() + p.entry_json.len())
        .sum();
    let total = fresh.len();
    for (i, pe) in fresh.into_iter().enumerate() {
        let e = Entry::parse(&pe.entry_json)?;
        let seg = (!pe.segment.is_empty()).then_some(&pe.segment[..]);
        apply_one(&mut s, pe.seq, &e, seg).map_err(|e| format!("{e:?}"))?;
        if s.frozen.is_some() {
            out.diverged = true;
            return Ok(out);
        }
        bytes += pe.segment.len() + pe.entry_json.len();
        current.push(pe);
        if bytes >= PACK_MAX || i + 1 == total {
            let blob = encode(&current);
            let end = s.seq;
            let p = PackRef {
                start,
                end,
                key: super::pack_key(name, start, end, &blob),
                state_root: s.repo.state_root().to_hex(),
                set_digest: s.repo.set_digest().to_hex(),
                changes: s.repo.len(),
                bytes: blob.len(),
                hash: Some(blake3::hash(&blob).to_hex().to_string()),
            };
            store.put_blob(&p.key, &blob)?;
            if !store.add_pack(name, &p)? {
                // Another compactor got there first; its pack holds the same entries.
                return Ok(out);
            }
            tracing::info!(repo = %name, start, end, bytes = blob.len(), "wrote pack");
            out.packs_written.push(p);
            start = end + 1;
            bytes = 0;
            current = Vec::new();
        }
    }
    // Segments now inside a pack that is itself covered by a newer one: no
    // copy needs them (a copy that does reloads from the packs). Never one
    // that an entry after the packs still names (review 2, H1; keys are
    // unique per entry, so this is a second line of defence).
    let mut live: HashSet<String> = HashSet::new();
    let mut after = s.seq;
    loop {
        let items = store.log_after(name, after, PAGE)?;
        let n = items.len();
        for (seq, it) in items {
            after = seq;
            if let LogItem::Final(j) = it {
                if let Some(k) = Entry::parse(&j)?.segment() {
                    live.insert(k.to_string());
                }
            }
        }
        if n < PAGE {
            break;
        }
    }
    for k in old_segments.into_iter().filter(|k| !live.contains(k)) {
        if store.delete_blob(&k).is_ok() {
            out.segments_deleted += 1;
        }
    }
    Ok(out)
}

fn segments_of(entries: &[Packed]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|p| {
            Entry::parse(&p.entry_json)
                .ok()?
                .segment()
                .map(str::to_string)
        })
        .collect()
}

// ------------------------------------------------------------------ operator tools

/// Where one entry's segment bytes live.
enum Place {
    /// In a final log entry after the packs (its JSON as stored).
    Log(String),
    /// Inside a pack of the chain (and maybe also still in the log).
    Pack,
}

struct Replayed {
    state: RepoState,
    chain: Vec<PackRef>,
    packs: Vec<Vec<Packed>>,
    /// Every entry with a segment, in order.
    entries: Vec<(u64, Place, Entry, Vec<u8>)>,
    /// Change id -> (entry seq, refused reason in that entry or None).
    seen: HashMap<tenun_core::ChangeId, Vec<(u64, Option<String>)>>,
}

fn replay_all(store: &dyn LogStore, name: &str, hub_key: [u8; 32]) -> Result<Replayed, String> {
    let meta = store
        .get_meta(name)?
        .ok_or_else(|| format!("no repository {name}"))?;
    let mut s = initial(&meta, hub_key)?;
    let chain = chain(store.packs(name)?);
    let mut packs = Vec::new();
    let mut entries = Vec::new();
    let mut seen: HashMap<tenun_core::ChangeId, Vec<(u64, Option<String>)>> = HashMap::new();
    let note = |seq: u64, seg: &[u8], e: &Entry, a: &Applied, seen: &mut HashMap<_, Vec<_>>| {
        let frames = entry::decode_segment(seg, e.rules()).unwrap_or_default();
        let reasons: HashMap<_, _> = a
            .ingest
            .as_ref()
            .map(|r| r.reasons.iter().cloned().collect())
            .unwrap_or_default();
        for f in frames {
            if let entry::Frame::Change(c) = f {
                seen.entry(c.id)
                    .or_default()
                    .push((seq, reasons.get(&c.id).cloned()));
            }
        }
    };
    for p in &chain {
        let b = store
            .get_blob(&p.key)?
            .ok_or_else(|| format!("pack {} missing (try `recover`)", p.key))?;
        check_pack(p, &b)?;
        let pes = decode(&b)?;
        for pe in &pes {
            let e = Entry::parse(&pe.entry_json)?;
            let seg = (!pe.segment.is_empty()).then_some(&pe.segment[..]);
            let a = apply_one(&mut s, pe.seq, &e, seg).map_err(|e| format!("{e:?}"))?;
            if let Some(seg) = seg {
                note(pe.seq, seg, &e, &a, &mut seen);
                entries.push((pe.seq, Place::Pack, e, seg.to_vec()));
            }
        }
        packs.push(pes);
    }
    let mut after = s.seq;
    loop {
        let items = store.log_after(name, after, PAGE)?;
        let n = items.len();
        for (seq, it) in items {
            let LogItem::Final(j) = it else {
                return Err(format!("entry {seq} is still being written; retry"));
            };
            after = seq;
            let e = Entry::parse(&j)?;
            let seg = match e.segment() {
                Some(k) => {
                    let b = store
                        .get_blob(k)?
                        .ok_or_else(|| format!("segment {k} missing (try `recover`)"))?;
                    entry::check_segment(k, &b)?;
                    Some(b)
                }
                None => None,
            };
            let a = apply_one(&mut s, seq, &e, seg.as_deref()).map_err(|e| format!("{e:?}"))?;
            if let Some(b) = seg {
                note(seq, &b, &e, &a, &mut seen);
                entries.push((seq, Place::Log(j), e, b));
            }
        }
        if n < PAGE {
            break;
        }
    }
    Ok(Replayed {
        state: s,
        chain,
        packs,
        entries,
        seen,
    })
}

/// What [`purge`] did.
#[derive(Debug, Default)]
pub struct Purged {
    /// Entries whose segments were rewritten.
    pub entries: Vec<u64>,
    pub packs_rewritten: usize,
    pub bytes_removed: usize,
}

/// Operator tool (rejected-bytes decision): replace every stored copy of the
/// refused changes `ids` with a tombstone (id, author, reason) in the
/// repository's segments and packs. Replay then rejects them for the
/// recorded reason, so the state of every copy is unchanged (checked before
/// returning). Only changes that are not applied or held and that were
/// refused in every entry that stored them can be purged. Deleted objects
/// stay in S3 versions for up to 30 days.
pub fn purge(
    store: &dyn LogStore,
    name: &str,
    hub_key: [u8; 32],
    ids: &[tenun_core::ChangeId],
) -> Result<Purged, String> {
    let r = replay_all(store, name, hub_key)?;
    if let Some(why) = &r.state.frozen {
        return Err(format!("{name} is frozen ({why}); resolve that first"));
    }
    let mut tombs: HashMap<tenun_core::ChangeId, HashMap<u64, entry::Tomb>> = HashMap::new();
    for id in ids {
        if r.state.repo.get(id).is_some() || r.state.holds(id) {
            return Err(format!(
                "change {} is applied or waiting: only refused changes can be purged",
                id.short()
            ));
        }
        let occ = r
            .seen
            .get(id)
            .ok_or_else(|| format!("change {} is not stored in {name}", id.short()))?;
        let mut m = HashMap::new();
        for (seq, why) in occ {
            let Some(why) = why else {
                return Err(format!(
                    "change {} was not refused in entry {seq} (held, then expired): not purged",
                    id.short()
                ));
            };
            m.insert(*seq, why.clone());
        }
        let author = r
            .entries
            .iter()
            .find_map(|(_, _, e, seg)| {
                entry::decode_segment(seg, e.rules())
                    .ok()?
                    .into_iter()
                    .find_map(|f| match f {
                        entry::Frame::Change(c) if c.id == *id => Some(c.body.author),
                        _ => None,
                    })
            })
            .ok_or("change not found")?;
        let insert = r.state.repo.is_rejected(id);
        tombs.insert(
            *id,
            m.into_iter()
                .map(|(seq, reason)| {
                    (
                        seq,
                        entry::Tomb {
                            change: id.to_hex(),
                            author: tenun_core::hash::hex(&author),
                            reason,
                            insert,
                        },
                    )
                })
                .collect(),
        );
    }
    let want = (
        r.state.repo.state_root().to_hex(),
        r.state.repo.set_digest().to_hex(),
    );
    let mut out = Purged::default();
    let mut new_segs: HashMap<u64, (String, Vec<u8>, String)> = HashMap::new(); // seq -> (new key, bytes, old key)
    let mut old_blobs: Vec<String> = Vec::new();
    for (seq, place, e, seg) in &r.entries {
        let frames = entry::decode_segment(seg, e.rules())?;
        let mut changed = false;
        let frames: Vec<entry::Frame> = frames
            .into_iter()
            .map(|f| match &f {
                entry::Frame::Change(c) => match tombs.get(&c.id).and_then(|m| m.get(seq)) {
                    Some(t) => {
                        changed = true;
                        out.bytes_removed += c.wire_size();
                        entry::Frame::Tomb(t.clone())
                    }
                    None => f,
                },
                entry::Frame::Tomb(_) => f,
            })
            .collect();
        if !changed {
            continue;
        }
        let bytes = entry::encode_segment(&frames);
        let key = super::segment_key(name, *seq, &bytes);
        store.put_blob(&key, &bytes)?;
        let old = e.segment().unwrap_or_default().to_string();
        let mut ne = e.clone();
        if let entry::Op::Push { seg, .. } = &mut ne.op {
            *seg = Some(key.clone());
        }
        // The log entry (still there for packed entries too).
        let cur = match place {
            Place::Log(j) => Some(j.clone()),
            Place::Pack => match store.log_get(name, *seq)? {
                Some(LogItem::Final(j)) => Some(j),
                _ => None,
            },
        };
        if let Some(j) = cur {
            if !store.log_rewrite(name, *seq, &j, &ne.to_json())? {
                return Err(format!(
                    "entry {seq} changed during the purge; run it again"
                ));
            }
        }
        old_blobs.push(old.clone());
        new_segs.insert(*seq, (key, bytes, ne.to_json()));
        out.entries.push(*seq);
    }
    for (i, p) in r.chain.iter().enumerate() {
        let pes = &r.packs[i];
        if !pes.iter().any(|pe| new_segs.contains_key(&pe.seq)) {
            continue;
        }
        let rebuilt: Vec<Packed> = pes
            .iter()
            .map(|pe| match new_segs.get(&pe.seq) {
                Some((_, b, j)) => Packed {
                    seq: pe.seq,
                    entry_json: j.clone(),
                    segment: b.clone(),
                },
                None => Packed {
                    seq: pe.seq,
                    entry_json: pe.entry_json.clone(),
                    segment: pe.segment.clone(),
                },
            })
            .collect();
        let blob = encode(&rebuilt);
        let np = PackRef {
            key: super::pack_key(name, p.start, p.end, &blob),
            bytes: blob.len(),
            hash: Some(blake3::hash(&blob).to_hex().to_string()),
            ..p.clone()
        };
        store.put_blob(&np.key, &blob)?;
        if !store.replace_pack(name, p, &np)? {
            return Err(format!(
                "pack {} changed during the purge; run it again",
                p.end
            ));
        }
        old_blobs.push(p.key.clone());
        out.packs_rewritten += 1;
    }
    // Check before deleting anything: a fresh replay gives the same state.
    let check = load(store, name, hub_key, |_, _, _| {}).map_err(|e| format!("{e:?}"))?;
    let l = check.ok_or("repository vanished")?;
    let got = (
        l.state.repo.state_root().to_hex(),
        l.state.repo.set_digest().to_hex(),
    );
    if got != want || l.state.frozen.is_some() {
        return Err(format!(
            "after the purge, replay gives {got:?} instead of {want:?}; old blobs kept: {old_blobs:?}"
        ));
    }
    for k in old_blobs.into_iter().filter(|k| !k.is_empty()) {
        store.delete_blob(&k)?;
    }
    tracing::warn!(repo = %name, entries = ?out.entries, bytes = out.bytes_removed, "purged refused changes");
    Ok(out)
}

/// What [`recover`] did.
#[derive(Debug, Default)]
pub struct Recovered {
    /// Blobs brought back from earlier object versions.
    pub restored: Vec<String>,
    /// Blobs that are missing and have no earlier version.
    pub lost: Vec<String>,
    /// The repository loads again (state root after the last entry).
    pub state_root: Option<String>,
}

/// Recovery tool (review 2, H1): find every pack and segment the repository
/// needs that is missing, and restore it from the store's object versions
/// (S3 keeps deleted versions for 30 days). Then check that it loads.
pub fn recover(store: &dyn LogStore, name: &str, hub_key: [u8; 32]) -> Result<Recovered, String> {
    let mut out = Recovered::default();
    if store.get_meta(name)?.is_none() {
        return Err(format!("no repository {name}"));
    }
    let chain = chain(store.packs(name)?);
    let mut need: Vec<String> = chain.iter().map(|p| p.key.clone()).collect();
    let end = chain.last().map(|p| p.end).unwrap_or(0);
    let mut after = end;
    loop {
        let items = store.log_after(name, after, PAGE)?;
        let n = items.len();
        for (seq, it) in items {
            after = seq;
            if let LogItem::Final(j) = it {
                if let Some(k) = Entry::parse(&j)?.segment() {
                    need.push(k.to_string());
                }
            }
        }
        if n < PAGE {
            break;
        }
    }
    for k in need {
        if store.get_blob(&k)?.is_some() {
            continue;
        }
        if store.restore_blob(&k)? {
            tracing::warn!(repo = %name, key = %k, "restored a missing blob from an earlier version");
            out.restored.push(k);
        } else {
            out.lost.push(k);
        }
    }
    if out.lost.is_empty() {
        let l = load(store, name, hub_key, |_, _, _| {})
            .map_err(|e| format!("{e:?}"))?
            .ok_or("repository vanished")?;
        out.state_root = Some(l.state.repo.state_root().to_hex());
    }
    Ok(out)
}
