//! FsStore: the data-directory layout (`tenun-hub --data DIR`).
//!
//! ```text
//! DIR/hub.key                 hub signing seed, hex (0600)
//! DIR/tokens.json             token hashes (0600, see crate::auth)
//! DIR/repos/<owner>__<name>/  one folder per repository (0700):
//!     repo.json  changes  times  agents.json  rejected  git-exports.json
//! ```
//!
//! One hub process owns the folder, so writes need no coordination: the
//! order of the `changes` log is the order the hub applied them. These are
//! exactly the files hubs wrote before stores existed (same names, same
//! bytes), so older `.tenun-hub/` and `.weft-hub/` folders open unchanged.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::Value as J;
use tenun_core::hash::{hex, unhex};
use tenun_core::{Change, ChangeId};

use super::{RepoSink, TokenBackend};
use crate::auth::{self, TokenRecord};
use crate::state::{AgentMeta, GitExport, Rejection, RepoState};
use crate::RecoverMutex as _;

/// The writer for one repository folder.
#[derive(Clone)]
pub struct FsSink(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    log: Mutex<Option<File>>,
    times: Mutex<Option<File>>,
    rejected: Mutex<Option<File>>,
}

fn append(p: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(p)
}

/// Write `b` to `dir/name` via a temporary file and a rename.
fn replace(dir: &Path, name: &str, b: &[u8]) -> std::io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    File::create(&tmp).and_then(|mut f| f.write_all(b).and_then(|_| f.sync_all()))?;
    fs::rename(tmp, dir.join(name))
}

impl FsSink {
    /// A writer for `dir`, created 0700 if needed. Logs are not open yet.
    pub fn new(dir: PathBuf) -> std::io::Result<FsSink> {
        crate::private_dir(&dir).map_err(std::io::Error::other)?;
        Ok(FsSink::at(dir))
    }

    /// A writer for an existing folder, with the logs not open yet.
    pub fn at(dir: PathBuf) -> FsSink {
        FsSink(Arc::new(Inner {
            dir,
            log: Mutex::new(None),
            times: Mutex::new(None),
            rejected: Mutex::new(None),
        }))
    }

    pub fn dir(&self) -> &Path {
        &self.0.dir
    }

    /// Open the three append-only logs (created if missing).
    pub fn open_logs(&self) -> std::io::Result<()> {
        let d = &self.0.dir;
        *self.0.log.lock_ok() = Some(append(&d.join("changes"))?);
        *self.0.times.lock_ok() = Some(append(&d.join("times"))?);
        *self.0.rejected.lock_ok() = Some(append(&d.join("rejected"))?);
        Ok(())
    }
}

impl RepoSink for FsSink {
    fn save_meta(&self, meta: &J) -> std::io::Result<()> {
        replace(&self.0.dir, "repo.json", &serde_json::to_vec_pretty(meta)?)
    }

    fn save_agents(&self, repo: &str, list: &[&AgentMeta]) {
        if let Ok(b) = serde_json::to_vec_pretty(&list) {
            if let Err(e) = replace(&self.0.dir, "agents.json", &b) {
                tracing::error!(repo = %repo, error = %e, "agents.json write failed")
            }
        }
    }

    fn save_git_exports(&self, repo: &str, list: &[GitExport]) {
        let b = serde_json::to_vec_pretty(list).unwrap_or_default();
        if let Err(e) = replace(&self.0.dir, "git-exports.json", &b) {
            tracing::error!(repo = %repo, error = %e, "git-exports.json write failed")
        }
    }

    fn append_changes(&self, repo: &str, cs: &[Arc<Change>]) {
        if let Some(f) = &mut *self.0.log.lock_ok() {
            // One write per batch, then fsync: a batch is durable before we answer.
            if let Err(e) = f
                .write_all(&crate::state::frame(cs))
                .and_then(|_| f.sync_data())
            {
                tracing::error!(repo = %repo, error = %e, "change log append failed");
            }
        }
    }

    fn append_time(&self, id: &ChangeId, t: i64, made_conflict: bool) {
        if let Some(f) = &mut *self.0.times.lock_ok() {
            writeln!(f, "{} {} {}", id.to_hex(), t, made_conflict as u8).ok();
        }
    }

    fn append_rejection(&self, r: &Rejection, keep: &[Rejection]) {
        let mut g = self.0.rejected.lock_ok();
        let Some(f) = &mut *g else { return };
        if let Ok(line) = serde_json::to_string(r) {
            writeln!(f, "{line}").ok();
        }
        // Bounded on disk too (finding L4): past 8 MiB, keep only the recent ones.
        if f.metadata().map(|m| m.len() > 8 << 20).unwrap_or(false) {
            let mut s = String::new();
            for r in keep {
                if let Ok(line) = serde_json::to_string(r) {
                    s.push_str(&line);
                    s.push('\n');
                }
            }
            let d = &self.0.dir;
            let tmp = d.join("rejected.tmp");
            if fs::write(&tmp, s)
                .and_then(|_| fs::rename(&tmp, d.join("rejected")))
                .is_ok()
            {
                *g = append(&d.join("rejected")).ok();
            }
        }
    }

    fn sync_times(&self) {
        if let Some(f) = &*self.0.times.lock_ok() {
            f.sync_data().ok();
        }
    }

    fn sync_rejected(&self) {
        if let Some(f) = &*self.0.rejected.lock_ok() {
            f.sync_data().ok();
        }
    }
}

/// A hub data directory.
pub struct FsStore {
    pub dir: PathBuf,
}

impl FsStore {
    /// Open (creating) a data directory: `DIR` and `DIR/repos` are 0700,
    /// looser modes are tightened (finding M3).
    pub fn open(dir: &Path) -> Result<FsStore, String> {
        crate::private_dir(dir)?;
        crate::private_dir(&dir.join("repos"))?;
        crate::tighten(&auth::tokens_path(dir), 0o600);
        Ok(FsStore {
            dir: dir.to_path_buf(),
        })
    }

    /// The hub seed in `hub.key`, created (0600) on first start.
    pub fn hub_seed(&self) -> Result<[u8; 32], String> {
        let kp = self.dir.join("hub.key");
        match fs::read_to_string(&kp) {
            Ok(s) => {
                crate::tighten(&kp, 0o600);
                unhex(s.trim())
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| "bad hub.key".to_string())
            }
            Err(_) => {
                let s = crate::random_seed()?;
                crate::write_private(&kp, hex(&s).as_bytes())?;
                Ok(s)
            }
        }
    }

    /// Every repository folder, loaded (sorted by folder name).
    pub fn load_all(&self) -> Result<Vec<RepoState>, String> {
        let mut dirs: Vec<_> = fs::read_dir(self.dir.join("repos"))
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .collect();
        dirs.sort();
        let mut out = Vec::new();
        for p in dirs {
            if p.join("repo.json").exists() {
                crate::tighten(&p, 0o700);
                out.push(RepoState::load(&p).map_err(|e| format!("{}: {e}", p.display()))?);
            }
        }
        Ok(out)
    }

    /// The folder of repository `name`.
    pub fn repo_dir(&self, name: &str) -> PathBuf {
        self.dir.join("repos").join(crate::state::dir_name(name))
    }

    pub fn tokens(&self) -> FileTokens {
        FileTokens {
            dir: self.dir.clone(),
        }
    }
}

/// Token management on `tokens.json` (the CLI side; the server reads it
/// through [`crate::auth::TokenStore`], which re-reads it on change).
pub struct FileTokens {
    pub dir: PathBuf,
}

impl TokenBackend for FileTokens {
    fn lookup(&self, token: &str) -> Option<TokenRecord> {
        let h = auth::hash_token(token);
        auth::load_records(&auth::tokens_path(&self.dir))
            .ok()?
            .into_iter()
            .find(|r| r.hash == h && r.revoked_at.is_none())
    }
    fn count(&self) -> usize {
        self.list()
            .map(|l| l.iter().filter(|r| r.revoked_at.is_none()).count())
            .unwrap_or(0)
    }
    fn create(
        &self,
        label: &str,
        repos: Vec<String>,
        write: bool,
        admin: bool,
        keys: Vec<String>,
    ) -> Result<(String, TokenRecord), String> {
        auth::create_token_bound(&self.dir, label, repos, write, admin, keys)
    }
    fn list(&self) -> Result<Vec<TokenRecord>, String> {
        auth::load_records(&auth::tokens_path(&self.dir))
    }
    fn revoke(&self, which: &str) -> Result<Vec<TokenRecord>, String> {
        auth::revoke_token(&self.dir, which)
    }
    fn ensure(&self, token: &str, label: &str) -> Result<bool, String> {
        auth::ensure_token(&self.dir, token, label)
    }
}
