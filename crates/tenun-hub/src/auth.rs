//! Bearer-token auth.
//!
//! Tokens are random 32-byte secrets shown once at creation (`tenun_<64 hex>`).
//! The hub stores only `blake3(token)` in `<data>/tokens.json`, with a label,
//! a repo scope and a write flag. The file is re-read whenever its mtime
//! changes, so `tenun-hub token create|revoke` takes effect on a running hub
//! without a restart.

use crate::{Recover as _, RecoverMutex as _};
use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Instant, SystemTime};

use serde::{Deserialize, Serialize};
use tenun_core::hash::hex;

use crate::state::now_ms;

pub const TOKEN_PREFIX: &str = "tenun_";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TokenRecord {
    /// Public identifier: the first 12 hex chars of the hash. Safe to show and log.
    pub id: String,
    /// Hex blake3 hash of the full token string.
    pub hash: String,
    pub label: String,
    /// `["*"]` for every repository, otherwise exact names or `owner/*` prefixes.
    pub repos: Vec<String>,
    pub write: bool,
    /// May manage the repo's trust: roots, agent metadata, hub-side revocation (v0.3).
    #[serde(default)]
    pub admin: bool,
    /// Signing keys (hex) this token may push changes for; empty = any key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

impl TokenRecord {
    pub fn allows_repo(&self, repo: &str) -> bool {
        self.repos.iter().any(|p| {
            p == "*"
                || p == repo
                || p.strip_suffix("/*")
                    .is_some_and(|owner| repo.split_once('/').is_some_and(|(o, _)| o == owner))
        })
    }

    pub fn all_repos(&self) -> bool {
        self.repos.iter().any(|p| p == "*")
    }

    /// May this token push changes signed by `author`?
    pub fn allows_key(&self, author: &[u8; 32]) -> bool {
        self.keys.is_empty() || self.keys.iter().any(|k| *k == hex(author))
    }
}

pub fn hash_token(token: &str) -> String {
    hex(blake3::hash(token.trim().as_bytes()).as_bytes())
}

/// A fresh random token (32 bytes from the OS RNG).
pub fn new_token() -> Result<String, String> {
    Ok(format!("{TOKEN_PREFIX}{}", hex(&crate::random_seed()?)))
}

#[derive(Serialize, Deserialize, Default)]
struct TokenFile {
    tokens: Vec<TokenRecord>,
}

pub fn tokens_path(data: &Path) -> PathBuf {
    data.join("tokens.json")
}

pub fn load_records(path: &Path) -> Result<Vec<TokenRecord>, String> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice::<TokenFile>(&b)
            .map(|f| f.tokens)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Atomically replace the token file (write tmp, fsync, rename), mode 0600.
pub fn save_records(path: &Path, recs: &[TokenRecord]) -> Result<(), String> {
    if let Some(d) = path.parent() {
        crate::private_dir(d)?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(&TokenFile {
        tokens: recs.to_vec(),
    })
    .map_err(|e| e.to_string())?;
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600)).ok();
        }
        f.write_all(&body).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Create a token, persist its hash and return `(token, record)`. The token is not stored.
pub fn create_token(
    data: &Path,
    label: &str,
    repos: Vec<String>,
    write: bool,
) -> Result<(String, TokenRecord), String> {
    create_token_with(data, label, repos, write, false)
}

/// [`create_token`] with the `admin` flag. Admin tokens are always write tokens.
pub fn create_token_with(
    data: &Path,
    label: &str,
    repos: Vec<String>,
    write: bool,
    admin: bool,
) -> Result<(String, TokenRecord), String> {
    create_token_bound(data, label, repos, write, admin, vec![])
}

/// [`create_token_with`] bound to signing keys (hex public keys): pushes of new
/// changes signed by any other key are rejected. Empty `keys` = any key.
pub fn create_token_bound(
    data: &Path,
    label: &str,
    repos: Vec<String>,
    write: bool,
    admin: bool,
    keys: Vec<String>,
) -> Result<(String, TokenRecord), String> {
    let (token, rec) = new_record(label, repos, write, admin, keys)?;
    let path = tokens_path(data);
    let mut recs = load_records(&path)?;
    recs.push(rec.clone());
    save_records(&path, &recs)?;
    Ok((token, rec))
}

/// Validate the arguments and mint a token and its record (not stored).
pub fn new_record(
    label: &str,
    repos: Vec<String>,
    write: bool,
    admin: bool,
    keys: Vec<String>,
) -> Result<(String, TokenRecord), String> {
    let write = write || admin;
    let mut keys: Vec<String> = keys.iter().map(|k| k.trim().to_ascii_lowercase()).collect();
    for k in &keys {
        if k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "bad key `{k}` (want a 64-hex-char public key, as `tenun key new` prints)"
            ));
        }
    }
    keys.sort();
    keys.dedup();
    if !keys.is_empty() && !write {
        return Err("--key only makes sense with --write".into());
    }
    if label.trim().is_empty() {
        return Err("--label must not be empty".into());
    }
    if repos.is_empty() {
        return Err("give --repo <owner/name> (repeatable) or --all".into());
    }
    for r in &repos {
        if r != "*"
            && !crate::valid_repo_name(r)
            && !r.strip_suffix("/*").is_some_and(crate::valid_segment)
        {
            return Err(format!(
                "bad repo scope `{r}` (want owner/name, owner/* or *)"
            ));
        }
    }
    let token = new_token()?;
    let hash = hash_token(&token);
    let rec = TokenRecord {
        id: hash[..12].to_string(),
        hash,
        label: label.to_string(),
        repos,
        write,
        admin,
        keys,
        created_at: now_ms(),
        revoked_at: None,
    };
    Ok((token, rec))
}

/// Ensure a record exists for this exact token (used for the bootstrap admin token
/// injected from a secret store). Returns true if it was added. The bootstrap
/// token is an admin token; a pre-v0.3 record for it is upgraded in place.
pub fn ensure_token(data: &Path, token: &str, label: &str) -> Result<bool, String> {
    let path = tokens_path(data);
    let mut recs = load_records(&path)?;
    let changed = ensure_in(&mut recs, token, label);
    if changed {
        save_records(&path, &recs)?;
    }
    Ok(changed)
}

/// [`ensure_token`] on a list of records; true if `recs` changed.
pub fn ensure_in(recs: &mut Vec<TokenRecord>, token: &str, label: &str) -> bool {
    let hash = hash_token(token);
    if let Some(r) = recs
        .iter_mut()
        .find(|r| r.hash == hash && r.revoked_at.is_none())
    {
        if r.admin {
            return false;
        }
        r.admin = true;
        return true;
    }
    // A revoked bootstrap token stays revoked (finding M4): the environment
    // still holds it on every restart, so re-adding it would undo the revoke.
    if let Some(r) = recs
        .iter()
        .find(|r| r.hash == hash && r.revoked_at.is_some())
    {
        tracing::error!(
            token = %r.id,
            "TENUN_BOOTSTRAP_TOKEN was revoked; it is NOT re-registered. Remove it from the environment / secret store (or rotate it)"
        );
        return false;
    }
    recs.push(bootstrap_record(&hash, label));
    true
}

/// The record of a bootstrap admin token with this hash.
pub fn bootstrap_record(hash: &str, label: &str) -> TokenRecord {
    TokenRecord {
        id: hash[..12].to_string(),
        hash: hash.to_string(),
        label: label.to_string(),
        repos: vec!["*".into()],
        write: true,
        admin: true,
        keys: vec![],
        created_at: now_ms(),
        revoked_at: None,
    }
}

/// Revoke by id (hash prefix, at least 6 chars) or exact label. Returns the revoked records.
pub fn revoke_token(data: &Path, which: &str) -> Result<Vec<TokenRecord>, String> {
    let path = tokens_path(data);
    let mut recs = load_records(&path)?;
    let hit = revoke_in(&mut recs, which, now_ms());
    if hit.is_empty() {
        return Err(format!("no active token with id or label `{which}`"));
    }
    save_records(&path, &recs)?;
    Ok(hit)
}

/// Does `which` (an id prefix of at least 6 chars, or an exact label) name `r`?
pub fn names_token(r: &TokenRecord, which: &str) -> bool {
    (which.len() >= 6 && r.id.starts_with(which)) || r.label == which
}

/// [`revoke_token`] on a list of records: the records revoked now.
pub fn revoke_in(recs: &mut [TokenRecord], which: &str, now: i64) -> Vec<TokenRecord> {
    let mut hit = Vec::new();
    for r in recs.iter_mut() {
        if r.revoked_at.is_none() && names_token(r, which) {
            r.revoked_at = Some(now);
            hit.push(r.clone());
        }
    }
    hit
}

/// In-memory view of tokens.json used by the server, refreshed on mtime change.
pub struct TokenStore {
    path: PathBuf,
    inner: RwLock<(Option<SystemTime>, HashMap<String, TokenRecord>)>,
    last_check: Mutex<Instant>,
}

impl TokenStore {
    pub fn open(data: &Path) -> Result<TokenStore, String> {
        let s = TokenStore {
            path: tokens_path(data),
            inner: RwLock::new((None, HashMap::new())),
            last_check: Mutex::new(Instant::now()),
        };
        s.reload()?;
        Ok(s)
    }

    fn mtime(&self) -> Option<SystemTime> {
        fs::metadata(&self.path).and_then(|m| m.modified()).ok()
    }

    fn reload(&self) -> Result<(), String> {
        let m = self.mtime();
        let recs = load_records(&self.path)?;
        let map = recs
            .into_iter()
            .filter(|r| r.revoked_at.is_none())
            .map(|r| (r.hash.clone(), r))
            .collect();
        *self.inner.write_ok() = (m, map);
        Ok(())
    }

    /// Re-read the file if it changed (checked at most every 250 ms).
    fn refresh(&self) {
        {
            let mut lc = self.last_check.lock_ok();
            if lc.elapsed().as_millis() < 250 {
                return;
            }
            *lc = Instant::now();
        }
        let m = self.mtime();
        if m != self.inner.read_ok().0 {
            if let Err(e) = self.reload() {
                tracing::warn!(error = %e, "could not reload tokens; keeping the previous set");
            }
        }
    }

    pub fn lookup(&self, token: &str) -> Option<TokenRecord> {
        self.refresh();
        self.inner.read_ok().1.get(&hash_token(token)).cloned()
    }

    pub fn count(&self) -> usize {
        self.inner.read_ok().1.len()
    }

    fn data_dir(&self) -> PathBuf {
        self.path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    }
}

impl crate::store::TokenBackend for TokenStore {
    fn lookup(&self, token: &str) -> Option<TokenRecord> {
        TokenStore::lookup(self, token)
    }
    fn count(&self) -> usize {
        TokenStore::count(self)
    }
    fn create(
        &self,
        label: &str,
        repos: Vec<String>,
        write: bool,
        admin: bool,
        keys: Vec<String>,
    ) -> Result<(String, TokenRecord), String> {
        create_token_bound(&self.data_dir(), label, repos, write, admin, keys)
    }
    fn list(&self) -> Result<Vec<TokenRecord>, String> {
        load_records(&self.path)
    }
    fn revoke(&self, which: &str) -> Result<Vec<TokenRecord>, String> {
        revoke_token(&self.data_dir(), which)
    }
    fn ensure(&self, token: &str, label: &str) -> Result<bool, String> {
        ensure_token(&self.data_dir(), token, label)
    }
}

/// A simple in-memory token bucket per key (token id), for write endpoints.
pub struct RateLimiter {
    pub per_sec: f64,
    pub burst: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RateLimiter {
    pub fn new(per_sec: f64, burst: f64) -> RateLimiter {
        RateLimiter {
            per_sec,
            burst: burst.max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one unit; on refusal returns the seconds until one is available.
    pub fn check(&self, key: &str) -> Result<(), f64> {
        if self.per_sec <= 0.0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut b = self.buckets.lock_ok();
        if b.len() > 10_000 {
            // Forget buckets that have been full for a while (keyed by client address, they could pile up).
            let full_after = self.burst / self.per_sec;
            b.retain(|_, (_, t)| now.duration_since(*t).as_secs_f64() < full_after);
        }
        let e = b.entry(key.to_string()).or_insert((self.burst, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * self.per_sec).min(self.burst);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            Ok(())
        } else {
            Err((1.0 - e.0) / self.per_sec)
        }
    }
}
