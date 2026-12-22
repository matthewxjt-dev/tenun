//! Where a hub keeps its data.
//!
//! Three backends, one behaviour (the conformance tests in
//! `tests/store_conformance.rs` run the same workload against each):
//!
//! * **In memory** (`Hub::open(None)`): nothing is persisted.
//! * [`fs::FsStore`] (`tenun-hub --data DIR`, the default): one hub process
//!   owns the data directory and writes the layout described in
//!   `crate::state` through a [`RepoSink`]. The layout is byte-for-byte the
//!   one hubs have always written, so existing `.tenun-hub/` and `.weft-hub/`
//!   folders keep working.
//! * A shared [`LogStore`] ([`mem::MemStore`], in memory, is the only one
//!   here; the tests use it): any number of hub copies serve the
//!   same repositories. Every mutation of a repository is one entry in that
//!   repository's ordered log (see [`entry`]); each copy applies the entries
//!   in log order, so every copy computes the same state, admission decisions
//!   and push reports. Change bytes live in content-addressed blobs
//!   (segments, then packs written by the compactor, [`pack`]).
//!
//! The log protocol (one writer per sequence number, across copies):
//!
//! 1. catch up: apply every final entry after the copy's `seq`;
//! 2. reserve `seq + 1` with a conditional put (fails if any copy wrote it);
//! 3. apply the mutation to the in-memory state, which is now exactly the
//!    state at `seq`, and build its entry;
//! 4. write the segment blob (create-only), then finalize the reserved slot
//!    with the entry (conditional on still holding the reservation).
//!
//! A slot reserved by a copy that died is finalized as a no-op by the next
//! writer after [`RESERVE_TTL_MS`]. Readers stop at a reserved slot: its push
//! has not been answered yet.

pub mod entry;
pub mod fs;
pub mod mem;
pub mod pack;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value as J;
use tenun_core::{Change, ChangeId};

use crate::auth::TokenRecord;
use crate::state::{AgentMeta, GitExport, Rejection};

/// Persistence of one repository's mutations (FsStore). Every method is
/// best effort except `save_meta`, as the data-directory hub always was.
pub trait RepoSink: Send + Sync {
    fn save_meta(&self, meta: &J) -> std::io::Result<()>;
    fn save_agents(&self, repo: &str, list: &[&AgentMeta]);
    fn save_git_exports(&self, repo: &str, list: &[GitExport]);
    /// Append accepted changes to the change log and fsync.
    fn append_changes(&self, repo: &str, cs: &[Arc<Change>]);
    fn append_time(&self, id: &ChangeId, t: i64, made_conflict: bool);
    /// Append one rejection; `keep` is what to keep if the log is compacted.
    fn append_rejection(&self, r: &Rejection, keep: &[Rejection]);
    fn sync_times(&self);
    fn sync_rejected(&self);
}

/// API tokens: the token file (FsStore) or a shared store.
pub trait TokenBackend: Send + Sync {
    /// The active record for this token, if any.
    fn lookup(&self, token: &str) -> Option<TokenRecord>;
    /// Active tokens (for the "no tokens yet" warning).
    fn count(&self) -> usize;
    /// Create a token; returns it (shown once) and its record.
    fn create(
        &self,
        label: &str,
        repos: Vec<String>,
        write: bool,
        admin: bool,
        keys: Vec<String>,
    ) -> Result<(String, TokenRecord), String>;
    fn list(&self) -> Result<Vec<TokenRecord>, String>;
    fn revoke(&self, which: &str) -> Result<Vec<TokenRecord>, String>;
    /// Register a bootstrap admin token (finding M4: a revoked one stays revoked).
    fn ensure(&self, token: &str, label: &str) -> Result<bool, String>;
}

/// What a shared store keeps about a repository besides its log.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RepoMeta {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Repository id, 64 hex (finding H3).
    pub id: String,
    #[serde(default)]
    pub accept_legacy_v1: bool,
    #[serde(default)]
    pub created: i64,
}

/// Outcome of creating a repository on a shared store.
#[derive(Debug, PartialEq, Eq)]
pub enum Created {
    Yes,
    NameTaken,
    IdTaken,
}

/// One slot of a repository's ordered log.
#[derive(Clone, Debug)]
pub enum LogItem {
    /// Claimed by a hub copy that has not written its entry yet.
    Reserved { writer: String, at: i64 },
    /// A written entry (JSON, see [`entry::Entry`]).
    Final(String),
}

/// A pack: the entries `start..=end` of one repository, with the state they
/// produce (checked on every replay: a mismatch is a replay divergence).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PackRef {
    pub start: u64,
    pub end: u64,
    /// Blob key of the pack.
    pub key: String,
    /// `all` view state root and set digest after applying `end`.
    pub state_root: String,
    pub set_digest: String,
    /// Changes in the repository after `end`.
    pub changes: usize,
    pub bytes: usize,
    /// Full blake3 of the pack blob, checked on every load (review 1 L7).
    /// Absent on packs written before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// A store that hub copies share: ordered per-repository logs, content-
/// addressed blobs, repository metadata, the hub key and tokens.
pub trait LogStore: Send + Sync {
    fn kind(&self) -> &'static str;
    /// The hub's signing seed, created on first use (the same for every copy).
    fn hub_seed(&self) -> Result<[u8; 32], String>;
    fn tokens(&self) -> Arc<dyn TokenBackend>;

    fn repo_names(&self) -> Result<Vec<String>, String>;
    fn get_meta(&self, name: &str) -> Result<Option<RepoMeta>, String>;
    /// Create a repository: fails if the name or the id is taken.
    fn create_meta(&self, m: &RepoMeta) -> Result<Created, String>;

    /// Claim slot `seq` (1-based) of `repo`'s log. `false` if it exists.
    fn log_reserve(&self, repo: &str, seq: u64, writer: &str, at: i64) -> Result<bool, String>;
    /// Write the entry into a slot this writer reserved. `false` if the slot
    /// is not reserved by `writer` any more (taken over). `compact` marks
    /// entries that should wake the compactor.
    fn log_finalize(
        &self,
        repo: &str,
        seq: u64,
        writer: &str,
        entry: &str,
        compact: bool,
    ) -> Result<bool, String>;
    /// Finalize a slot still reserved by `writer` (who timed out) with `entry`.
    fn log_takeover(&self, repo: &str, seq: u64, writer: &str, entry: &str)
        -> Result<bool, String>;
    fn log_get(&self, repo: &str, seq: u64) -> Result<Option<LogItem>, String>;
    /// Slots after `after`, in order, at most `limit` (strongly consistent).
    fn log_after(
        &self,
        repo: &str,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, LogItem)>, String>;

    /// Store a blob once (create-only: an existing key is left as it is).
    fn put_blob(&self, key: &str, bytes: &[u8]) -> Result<(), String>;
    fn get_blob(&self, key: &str) -> Result<Option<Vec<u8>>, String>;
    /// Several blobs (stores fetch them concurrently).
    fn get_blobs(&self, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
        keys.iter().map(|k| self.get_blob(k)).collect()
    }
    fn delete_blob(&self, key: &str) -> Result<(), String>;

    fn packs(&self, repo: &str) -> Result<Vec<PackRef>, String>;
    /// Record a pack (create-only). `false` if one already ends at `p.end`.
    fn add_pack(&self, repo: &str, p: &PackRef) -> Result<bool, String>;

    /// Operator tools only (purge, `pack::purge`): replace the final entry
    /// `seq` if it is still `old`. `false` if it is not.
    fn log_rewrite(&self, _repo: &str, _seq: u64, _old: &str, _new: &str) -> Result<bool, String> {
        Err("this store cannot rewrite log entries".into())
    }
    /// Operator tools only: replace the pack ending at `new.end` if it is
    /// still `old`.
    fn replace_pack(&self, _repo: &str, _old: &PackRef, _new: &PackRef) -> Result<bool, String> {
        Err("this store cannot replace packs".into())
    }
    /// Recovery (`pack::recover`): bring back the newest earlier version of a
    /// deleted blob (S3 versioning keeps them for 30 days). `false` if there
    /// is none.
    fn restore_blob(&self, _key: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// A URL to PUT exactly `size` bytes to blob `key` (staged pushes larger
    /// than one request). `None`: this store has no direct uploads.
    fn presign_put(&self, _key: &str, _size: usize, _ttl_s: u64) -> Result<Option<String>, String> {
        Ok(None)
    }
    /// A URL to GET blob `key` (pull replies larger than one response).
    fn presign_get(&self, _key: &str, _ttl_s: u64) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// A reserved slot older than this is finalized as a no-op by the next
/// writer. Longer than the Lambda timeout (28 s), so a live writer always
/// finishes first; a writer that loses its slot answers 503 and reloads.
pub const RESERVE_TTL_MS: i64 = 45_000;

/// Wake the compactor every this many entries.
pub const COMPACT_EVERY: u64 = 256;

/// Directory-safe name of a repository (the same as the FsStore folder name).
pub fn repo_dir(name: &str) -> String {
    crate::state::dir_name(name)
}

/// Blob key of a segment (the framed changes of log entry `seq`). Unique per
/// entry (review 2, H1): two entries that store the same bytes (a refused
/// change pushed again) never share a key, so deleting one entry's segment
/// can never take another entry's away. The hash part is checked on read.
pub fn segment_key(repo: &str, seq: u64, bytes: &[u8]) -> String {
    format!(
        "repos/{}/seg/{seq:012}-{}.seg",
        repo_dir(repo),
        blake3::hash(bytes).to_hex()
    )
}

/// Blob key of a pack.
pub fn pack_key(repo: &str, start: u64, end: u64, bytes: &[u8]) -> String {
    format!(
        "repos/{}/pack/{start:012}-{end:012}-{}.pack",
        repo_dir(repo),
        &blake3::hash(bytes).to_hex()[..16]
    )
}

/// Prefix of staged uploads for `repo` (deleted after use; a bucket
/// lifecycle rule removes leftovers after a day).
pub fn stage_prefix(repo: &str) -> String {
    format!("stage/{}/", repo_dir(repo))
}

/// Is `key` a staged-upload key the hub could have issued for `repo`?
pub fn valid_stage_key(repo: &str, key: &str) -> bool {
    key.strip_prefix(&stage_prefix(repo)).is_some_and(|rest| {
        rest.len() == 64
            && rest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// Seconds a hosted hub copy trusts a token lookup (a revoked token stops
/// working on every copy within this time).
pub const TOKEN_CACHE_S: u64 = 10;
