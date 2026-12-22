//! MemStore: a shared [`LogStore`] in process memory. Several `Hub`s built on
//! one `Arc<MemStore>` behave like Lambda copies sharing DynamoDB and S3 (the
//! concurrency and determinism tests use it); a `latency` can be set to widen
//! race windows.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{Created, LogItem, LogStore, PackRef, RepoMeta, TokenBackend};
use crate::auth::{self, TokenRecord};
use crate::state::now_ms;
use crate::RecoverMutex as _;

#[derive(Default)]
struct Data {
    meta: BTreeMap<String, RepoMeta>,
    ids: HashMap<String, String>,
    logs: HashMap<String, BTreeMap<u64, LogItem>>,
    blobs: HashMap<String, Vec<u8>>,
    /// Deleted blobs (like S3 noncurrent versions), newest last.
    deleted: HashMap<String, Vec<Vec<u8>>>,
    packs: HashMap<String, BTreeMap<u64, PackRef>>,
    seed: Option<[u8; 32]>,
    /// Calls by kind, for tests that count round trips.
    calls: BTreeMap<&'static str, usize>,
}

#[derive(Default)]
pub struct MemStore {
    d: Mutex<Data>,
    tokens: Arc<MemTokens>,
    /// Sleep this long in every call (widens race windows in tests).
    pub latency: Option<Duration>,
    /// Presigned URLs point here (`<base>/<key>`; tests serve them), else `mem://<key>`.
    presign_base: Mutex<Option<String>>,
}

impl MemStore {
    pub fn new() -> Arc<MemStore> {
        Arc::new(MemStore::default())
    }

    pub fn with_latency(d: Duration) -> Arc<MemStore> {
        Arc::new(MemStore {
            latency: Some(d),
            ..Default::default()
        })
    }

    fn op(&self, kind: &'static str) -> std::sync::MutexGuard<'_, Data> {
        if let Some(l) = self.latency {
            std::thread::sleep(l);
        }
        let mut d = self.d.lock_ok();
        *d.calls.entry(kind).or_default() += 1;
        d
    }

    /// Serve "presigned" URLs from `base` (`<base>/<key>`).
    pub fn set_presign_base(&self, base: &str) {
        *self.presign_base.lock_ok() = Some(base.trim_end_matches('/').to_string());
    }

    fn url(&self, key: &str) -> String {
        match &*self.presign_base.lock_ok() {
            Some(b) => format!("{b}/{key}"),
            None => format!("mem://{key}"),
        }
    }

    /// Calls made so far, by kind (`log_after`, `get_blob`, ...).
    pub fn calls(&self) -> BTreeMap<&'static str, usize> {
        self.d.lock_ok().calls.clone()
    }

    /// Total bytes in blobs whose key starts with `prefix`.
    pub fn blob_bytes(&self, prefix: &str) -> usize {
        self.d
            .lock_ok()
            .blobs
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(_, v)| v.len())
            .sum()
    }

    /// Blob keys starting with `prefix`.
    pub fn blob_keys(&self, prefix: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .d
            .lock_ok()
            .blobs
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        v.sort();
        v
    }
}

impl LogStore for MemStore {
    fn kind(&self) -> &'static str {
        "mem"
    }

    fn hub_seed(&self) -> Result<[u8; 32], String> {
        let mut d = self.op("hub_seed");
        if let Some(s) = d.seed {
            return Ok(s);
        }
        let s = crate::random_seed()?;
        d.seed = Some(s);
        Ok(s)
    }

    fn tokens(&self) -> Arc<dyn TokenBackend> {
        self.tokens.clone()
    }

    fn repo_names(&self) -> Result<Vec<String>, String> {
        Ok(self.op("repo_names").meta.keys().cloned().collect())
    }

    fn get_meta(&self, name: &str) -> Result<Option<RepoMeta>, String> {
        Ok(self.op("get_meta").meta.get(name).cloned())
    }

    fn create_meta(&self, m: &RepoMeta) -> Result<Created, String> {
        let mut d = self.op("create_meta");
        if d.meta.contains_key(&m.name) {
            return Ok(Created::NameTaken);
        }
        if d.ids.contains_key(&m.id) {
            return Ok(Created::IdTaken);
        }
        d.ids.insert(m.id.clone(), m.name.clone());
        d.meta.insert(m.name.clone(), m.clone());
        Ok(Created::Yes)
    }

    fn log_reserve(&self, repo: &str, seq: u64, writer: &str, at: i64) -> Result<bool, String> {
        let mut d = self.op("log_reserve");
        let log = d.logs.entry(repo.to_string()).or_default();
        if log.contains_key(&seq) {
            return Ok(false);
        }
        log.insert(
            seq,
            LogItem::Reserved {
                writer: writer.into(),
                at,
            },
        );
        Ok(true)
    }

    fn log_finalize(
        &self,
        repo: &str,
        seq: u64,
        writer: &str,
        entry: &str,
        _compact: bool,
    ) -> Result<bool, String> {
        let mut d = self.op("log_finalize");
        let log = d.logs.entry(repo.to_string()).or_default();
        match log.get(&seq) {
            Some(LogItem::Reserved { writer: w, .. }) if w == writer => {
                log.insert(seq, LogItem::Final(entry.into()));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn log_takeover(
        &self,
        repo: &str,
        seq: u64,
        writer: &str,
        entry: &str,
    ) -> Result<bool, String> {
        self.log_finalize(repo, seq, writer, entry, false)
    }

    fn log_get(&self, repo: &str, seq: u64) -> Result<Option<LogItem>, String> {
        let d = self.op("log_get");
        Ok(d.logs.get(repo).and_then(|l| l.get(&seq)).cloned())
    }

    fn log_after(
        &self,
        repo: &str,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, LogItem)>, String> {
        let d = self.op("log_after");
        Ok(d.logs
            .get(repo)
            .map(|l| {
                l.range(after + 1..)
                    .take(limit)
                    .map(|(k, v)| (*k, v.clone()))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn put_blob(&self, key: &str, bytes: &[u8]) -> Result<(), String> {
        let mut d = self.op("put_blob");
        d.blobs
            .entry(key.to_string())
            .or_insert_with(|| bytes.to_vec());
        Ok(())
    }

    fn get_blob(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.op("get_blob").blobs.get(key).cloned())
    }

    fn delete_blob(&self, key: &str) -> Result<(), String> {
        let mut d = self.op("delete_blob");
        if let Some(b) = d.blobs.remove(key) {
            d.deleted.entry(key.to_string()).or_default().push(b);
        }
        Ok(())
    }

    fn restore_blob(&self, key: &str) -> Result<bool, String> {
        let mut d = self.op("restore_blob");
        if d.blobs.contains_key(key) {
            return Ok(true);
        }
        match d.deleted.get_mut(key).and_then(|v| v.pop()) {
            Some(b) => {
                d.blobs.insert(key.to_string(), b);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn log_rewrite(&self, repo: &str, seq: u64, old: &str, new: &str) -> Result<bool, String> {
        let mut d = self.op("log_rewrite");
        let log = d.logs.entry(repo.to_string()).or_default();
        match log.get(&seq) {
            Some(LogItem::Final(e)) if e == old => {
                log.insert(seq, LogItem::Final(new.into()));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn replace_pack(&self, repo: &str, old: &PackRef, new: &PackRef) -> Result<bool, String> {
        let mut d = self.op("replace_pack");
        let m = d.packs.entry(repo.to_string()).or_default();
        if old.end != new.end || m.get(&old.end) != Some(old) {
            return Ok(false);
        }
        m.insert(new.end, new.clone());
        Ok(true)
    }

    fn packs(&self, repo: &str) -> Result<Vec<PackRef>, String> {
        let d = self.op("packs");
        Ok(d.packs
            .get(repo)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default())
    }

    fn add_pack(&self, repo: &str, p: &PackRef) -> Result<bool, String> {
        let mut d = self.op("add_pack");
        let m = d.packs.entry(repo.to_string()).or_default();
        if m.contains_key(&p.end) {
            return Ok(false);
        }
        m.insert(p.end, p.clone());
        Ok(true)
    }

    fn presign_get(&self, key: &str, _ttl_s: u64) -> Result<Option<String>, String> {
        Ok(Some(self.url(key)))
    }

    fn presign_put(&self, key: &str, _size: usize, _ttl_s: u64) -> Result<Option<String>, String> {
        // Tests upload with `stage`, or serve the URL (see `set_presign_base`).
        Ok(Some(self.url(key)))
    }
}

impl MemStore {
    /// Stand-in for an HTTP PUT to a presigned URL (tests).
    pub fn stage(&self, key: &str, bytes: &[u8]) {
        self.d
            .lock_ok()
            .blobs
            .insert(key.to_string(), bytes.to_vec());
    }
}

/// Tokens in memory (same records and checks as the token file).
#[derive(Default)]
pub struct MemTokens {
    recs: Mutex<Vec<TokenRecord>>,
}

impl TokenBackend for MemTokens {
    fn lookup(&self, token: &str) -> Option<TokenRecord> {
        let h = auth::hash_token(token);
        self.recs
            .lock_ok()
            .iter()
            .find(|r| r.hash == h && r.revoked_at.is_none())
            .cloned()
    }
    fn count(&self) -> usize {
        self.recs
            .lock_ok()
            .iter()
            .filter(|r| r.revoked_at.is_none())
            .count()
    }
    fn create(
        &self,
        label: &str,
        repos: Vec<String>,
        write: bool,
        admin: bool,
        keys: Vec<String>,
    ) -> Result<(String, TokenRecord), String> {
        let (tok, rec) = auth::new_record(label, repos, write, admin, keys)?;
        self.recs.lock_ok().push(rec.clone());
        Ok((tok, rec))
    }
    fn list(&self) -> Result<Vec<TokenRecord>, String> {
        Ok(self.recs.lock_ok().clone())
    }
    fn revoke(&self, which: &str) -> Result<Vec<TokenRecord>, String> {
        let mut recs = self.recs.lock_ok();
        let hit = auth::revoke_in(&mut recs, which, now_ms());
        if hit.is_empty() {
            return Err(format!("no active token with id or label `{which}`"));
        }
        Ok(hit)
    }
    fn ensure(&self, token: &str, label: &str) -> Result<bool, String> {
        let mut recs = self.recs.lock_ok();
        Ok(auth::ensure_in(&mut recs, token, label))
    }
}
