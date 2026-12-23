//! A working directory with a Tenun replica.
//!
//! Layout: `.tenun/key` (hex seed of this replica's signing key; the `TENUN_KEY`
//! environment variable overrides it), `.tenun/changes` (append-only log of
//! length-prefixed signed changes), `.tenun/config` (see [`crate::config`]) and
//! `.tenun/base`: the heads of the state the working tree was last checked out
//! or committed at, one change id per line. Commits diff the working tree
//! against that state, never against the latest one, so changes pulled but not
//! yet checked out can never read as local deletions.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tenun_core::change::verify_all;
use tenun_core::hash::{hex, unhex};
use tenun_core::policy::Policy;
use tenun_core::{
    Change, ChangeBody, ChangeId, Keypair, Op, OpRef, RefTarget, Repo, RepoId, Target, Value,
};
use tenun_lang::docs::FileData;

use crate::ignore::Ignore;
use crate::safefs;

use crate::{bail, Result};

/// Environment variable holding a hex seed that overrides `.tenun/key` (for CI).
/// The pre-rename `WEFT_KEY` is still read when it is unset (see [`env_var`]).
pub const KEY_ENV: &str = "TENUN_KEY";

/// The replica folder in a working directory.
pub const META_DIR: &str = ".tenun";
/// The folder's name before the product was renamed from Weft to Tenun. Still
/// read (never created) so existing replicas keep working; see [`meta`].
pub const LEGACY_META_DIR: &str = ".weft";
/// Prefix of environment variables before the rename (`WEFT_KEY`, `WEFT_TOKEN`).
pub const LEGACY_ENV_PREFIX: &str = "WEFT_";

/// Read a `TENUN_*` environment variable; when it is unset or empty, fall back
/// to the same name with the pre-rename `WEFT_` prefix.
pub fn env_var(name: &str) -> Option<String> {
    let set = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
    set(name).or_else(|| {
        name.strip_prefix("TENUN_")
            .and_then(|rest| set(&format!("{LEGACY_ENV_PREFIX}{rest}")))
    })
}

/// The replica folder of the working directory `root`: `.tenun/`, or the
/// legacy `.weft/` when only that one exists (noted once per process on stderr).
pub fn meta(root: &Path) -> PathBuf {
    let m = root.join(META_DIR);
    if !m.is_dir() {
        let legacy = root.join(LEGACY_META_DIR);
        if legacy.is_dir() {
            static NOTE: std::sync::Once = std::sync::Once::new();
            NOTE.call_once(|| {
                eprintln!(
                    "tenun: note: using the legacy {LEGACY_META_DIR}/ folder in {}; rename it to {META_DIR}/ (`mv {LEGACY_META_DIR} {META_DIR}`) when you like",
                    root.display()
                )
            });
            return legacy;
        }
    }
    m
}

/// The nearest ancestor of `start` (inclusive) that contains `.tenun/` (or the legacy `.weft/`).
pub fn find_root(start: &Path) -> Option<PathBuf> {
    let mut p = start.canonicalize().ok()?;
    loop {
        if meta(&p).is_dir() {
            return Some(p);
        }
        if !p.pop() {
            return None;
        }
    }
}

pub fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut seed))
        .map_err(|e| format!("no entropy: {e}"))?;
    Ok(seed)
}

pub fn parse_seed(s: &str) -> Result<[u8; 32]> {
    match unhex(s.trim()).and_then(|v| v.try_into().ok()) {
        Some(seed) => Ok(seed),
        None => bail!("bad key: expected 64 hex characters (a 32-byte Ed25519 seed)"),
    }
}

/// The key from `TENUN_KEY` (else the legacy `WEFT_KEY`), if set (and non-empty).
pub fn env_key() -> Result<Option<Keypair>> {
    match env_var(KEY_ENV) {
        Some(v) => Ok(Some(Keypair::from_seed(
            parse_seed(&v).map_err(|e| format!("{KEY_ENV}: {e}"))?,
        ))),
        None => Ok(None),
    }
}

/// Ops per module that would bring the repo to the working tree.
#[derive(Default)]
pub struct Pending {
    pub modules: Vec<(String, Vec<Op>)>,
    /// Modules skipped because they still contain conflict markers.
    pub conflicted: Vec<String>,
    /// Files that do not parse, with the error (left out of this commit, never deleted).
    pub unparsable: Vec<(String, String)>,
    /// Files not versioned, with the reason (too large, symbolic link, unreadable).
    pub skipped: Vec<(String, String)>,
}

/// Default size limit for one file (`max_file_size` in `.tenun/config` changes it).
pub const DEFAULT_MAX_FILE: u64 = 10 * 1024 * 1024;
/// Hard limit: a body holds at most 16 MiB of base64.
pub const HARD_MAX_FILE: u64 = 12 * 1024 * 1024;

/// The files of a working tree.
#[derive(Default)]
pub struct Scan {
    pub files: BTreeMap<String, FileData>,
    /// Paths present but not versioned, with the reason.
    pub skipped: Vec<(String, String)>,
    /// Files not read because they are known to match the base (see [`Clean`]).
    pub clean: Clean,
    /// What to trust as unchanged, from the last scan.
    known: Clean,
    /// The stat of each file read, and its newest timestamp (ms since the epoch).
    stats: BTreeMap<String, (String, u128)>,
}

/// Files known to hold exactly what the base state holds, by path, with the
/// stat they had then (size, times, inode, mode). A file whose stat is still
/// the same is not read or parsed again. Kept in `.tenun/clean`, bound to one
/// base state.
pub type Clean = BTreeMap<String, String>;

/// A file's stat is only remembered once its last change is this old, so a
/// later write can never land on the same timestamp (Git's "racy" rule).
const CLEAN_GRACE_MS: u128 = 3000;

#[cfg(unix)]
fn stat_of(md: &fs::Metadata) -> Option<(String, u128)> {
    use std::os::unix::fs::MetadataExt;
    let ns = |s: i64, n: i64| s as i128 * 1_000_000_000 + n as i128;
    let (m, c) = (
        ns(md.mtime(), md.mtime_nsec()),
        ns(md.ctime(), md.ctime_nsec()),
    );
    Some((
        format!("{} {m} {c} {} {:o}", md.len(), md.ino(), md.mode()),
        (m.max(c).max(0) / 1_000_000) as u128,
    ))
}

/// Without a change time there is no safe way to tell (a copy can keep the
/// modification time), so every file is read.
#[cfg(not(unix))]
fn stat_of(_: &fs::Metadata) -> Option<(String, u128)> {
    None
}

fn clean_path(root: &Path) -> PathBuf {
    meta(root).join("clean")
}

fn read_clean(root: &Path) -> (String, Clean) {
    let text = fs::read_to_string(clean_path(root)).unwrap_or_default();
    let mut lines = text.lines();
    let key = lines.next().unwrap_or_default().to_string();
    let map = lines
        .filter_map(|l| l.split_once('\t'))
        .map(|(st, p)| (p.to_string(), st.to_string()))
        .collect();
    (key, map)
}

fn write_clean(root: &Path, key: &str, map: &Clean) {
    let mut out = format!("{key}\n");
    for (p, st) in map.iter().filter(|(p, _)| !p.contains(['\n', '\r'])) {
        out.push_str(&format!("{st}\t{p}\n"));
    }
    let tmp = meta(root).join(format!("clean.{}.tmp", std::process::id()));
    if fs::write(&tmp, out).is_err() || fs::rename(&tmp, clean_path(root)).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Does `p` rename a definition? Callers in other files then change too, so
/// every file has to be looked at.
fn renames(p: &Pending) -> bool {
    p.modules.iter().any(|(_, ops)| {
        ops.iter().any(|op| {
            matches!(
                op,
                Op::Set {
                    target: tenun_core::Target::Def(_),
                    field: tenun_core::Field::Name,
                    ..
                }
            )
        })
    })
}

impl Pending {
    pub fn is_clean(&self) -> bool {
        self.modules.is_empty()
    }
}

/// Result of ingesting changes received from a peer.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ingested {
    /// Newly stored (applied or waiting on dependencies).
    pub stored: usize,
    pub duplicate: usize,
    /// Bad signature or undecodable; not stored.
    pub rejected: usize,
}

pub struct Store {
    pub root: PathBuf,
    pub key: Keypair,
    pub repo: Repo,
    /// True when the key came from `TENUN_KEY` rather than `.tenun/key`.
    pub key_from_env: bool,
    /// Heads of the state the working tree reflects (see the module docs).
    pub base: BTreeSet<ChangeId>,
    /// The repository this replica belongs to (`.tenun/repo-id`, finding H3):
    /// new changes are signed for it. `None` until the first commit, or until
    /// it is learned from a hub or peer.
    pub repo_id: Option<RepoId>,
}

fn repo_id_path(root: &Path) -> PathBuf {
    meta(root).join("repo-id")
}

fn read_repo_id(root: &Path) -> Result<Option<RepoId>> {
    match fs::read_to_string(repo_id_path(root)) {
        Ok(s) => match unhex(s.trim()).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
            Some(id) => Ok(Some(id)),
            None => bail!(".tenun/repo-id: expected 64 hex characters"),
        },
        Err(_) => Ok(None),
    }
}

/// Rewrite every change id `c` refers to through `map` (ids not in it stay).
fn remap_body(body: &ChangeBody, map: &HashMap<ChangeId, ChangeId>) -> ChangeBody {
    let m = |id: &ChangeId| *map.get(id).unwrap_or(id);
    let r = |o: &OpRef| OpRef {
        change: m(&o.change),
        op: o.op,
    };
    let ops = body
        .ops
        .iter()
        .map(|op| match op {
            Op::Set {
                target,
                field,
                value,
                base,
            } => Op::Set {
                target: match target {
                    Target::Def(l) => Target::Def(r(l)),
                    t => *t,
                },
                field: *field,
                value: match value {
                    Value::Body(b)
                        if b.refs.iter().any(|x| matches!(x.target, RefTarget::Def(_))) =>
                    {
                        let mut nb = (**b).clone();
                        for x in &mut nb.refs {
                            if let RefTarget::Def(l) = x.target {
                                x.target = RefTarget::Def(r(&l));
                            }
                        }
                        Value::Body(Arc::new(nb))
                    }
                    v => v.clone(),
                },
                base: base.iter().map(r).collect(),
            },
            Op::Attest {
                subject,
                kind,
                pass,
            } => Op::Attest {
                subject: m(subject),
                kind: kind.clone(),
                pass: *pass,
            },
            Op::Grant {
                aud,
                label,
                scope,
                actions,
                not_after,
                proof,
            } => Op::Grant {
                aud: *aud,
                label: label.clone(),
                scope: scope.clone(),
                actions: *actions,
                not_after: *not_after,
                proof: proof.as_ref().map(r),
            },
            Op::Revoke { grant } => Op::Revoke { grant: r(grant) },
            Op::Create => Op::Create,
        })
        .collect();
    ChangeBody {
        author: body.author,
        deps: body.deps.iter().map(m).collect(),
        ops,
        msg: body.msg.clone(),
    }
}

/// Admit exactly the changes in a set (a causally closed history).
struct InSet(HashSet<ChangeId>);

impl Policy for InSet {
    fn admit(&self, c: &Change, _: &Repo) -> bool {
        self.0.contains(&c.id)
    }
    fn describe(&self) -> String {
        "base".into()
    }
}

/// Every change reachable from `heads` through references (deps, targets, bases), inclusive.
pub fn closure(repo: &Repo, heads: impl IntoIterator<Item = ChangeId>) -> HashSet<ChangeId> {
    let mut seen = HashSet::new();
    let mut q: Vec<ChangeId> = heads.into_iter().collect();
    while let Some(id) = q.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(c) = repo.get(&id) {
            q.extend(
                tenun_core::repo::references(c)
                    .into_iter()
                    .filter(|r| !seen.contains(r)),
            );
        }
    }
    seen
}

/// The members of `set` that no other member references.
pub fn heads_of(repo: &Repo, set: &HashSet<ChangeId>) -> BTreeSet<ChangeId> {
    let mut covered = HashSet::new();
    for id in set {
        if let Some(c) = repo.get(id) {
            covered.extend(tenun_core::repo::references(c));
        }
    }
    set.iter()
        .filter(|id| !covered.contains(id))
        .copied()
        .collect()
}

/// The repo restricted to the history of `heads` (a pure function of the set).
pub fn history_view(repo: &Repo, heads: &BTreeSet<ChangeId>) -> Repo {
    let set = closure(repo, heads.iter().copied());
    tenun_core::policy::view(repo, &InSet(set))
}

/// `view` (a view of `repo`) plus the history of `heads`: a policy view that
/// also keeps a state that is already published (e.g. a Git branch tip).
pub fn with_state(repo: &Repo, view: &Repo, heads: &BTreeSet<ChangeId>) -> Repo {
    let mut set = closure(repo, heads.iter().copied());
    set.extend(view.changes().map(|c| c.id));
    tenun_core::policy::view(repo, &InSet(set))
}

/// Diff a tree of files against `repo`: what a commit would record. Modules
/// the repo knows that are absent from `files` are deleted, except those
/// listed in `keep` (present but not versioned, or ignored). A code file that
/// does not parse is left out (and kept as it is), never a reason to block the
/// rest. Code modules get minimal position writes ([`crate::order::settle`]).
pub fn diff_tree(
    repo: &Repo,
    files: &BTreeMap<String, FileData>,
    keep: &BTreeSet<String>,
) -> Result<Pending> {
    let mut files = Cow::Borrowed(files);
    let mut keep = Cow::Borrowed(keep);
    let mut unparsable = Vec::new();
    let settle = |r: &Repo, m: &str, ops: &mut Vec<Op>| crate::order::settle(r, m, ops);
    let imp = loop {
        match tenun_lang::docs::import_files_with(repo, &files, &keep, &settle) {
            Ok(x) => break x,
            Err((m, e)) => {
                if !files.contains_key(&m) {
                    bail!("{m}: {}", e.0);
                }
                files.to_mut().remove(&m);
                keep.to_mut().insert(m.clone());
                unparsable.push((m, e.0));
            }
        }
    };
    let modules = imp
        .modules
        .into_iter()
        .filter(|(m, ops)| (files.contains_key(m) || !keep.contains(m)) && !ops.is_empty())
        .collect();
    Ok(Pending {
        modules,
        conflicted: imp.conflicted,
        unparsable,
        skipped: vec![],
    })
}

/// Keep the replica folder out of Git (finding H5): `.tenun/.gitignore` with
/// `*` works whether or not Git exists yet; when the work tree is a Git
/// repository, `.tenun/` is also added to its `.gitignore`.
fn protect_meta(root: &Path, m: &Path) {
    let gi = m.join(".gitignore");
    if !gi.exists() {
        fs::write(&gi, "# The Tenun replica: private signing key, hub tokens, change log. Never commit it.\n*\n").ok();
    }
    if root.join(".git").exists() {
        let dir = m
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| META_DIR.into());
        let line = format!("/{dir}/");
        let p = root.join(".gitignore");
        let cur = fs::read_to_string(&p).unwrap_or_default();
        let has = cur
            .lines()
            .map(str::trim)
            .any(|l| l == line || l == format!("{dir}/") || l == dir || l == format!("/{dir}"));
        if !has {
            let sep = if cur.is_empty() || cur.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            fs::write(&p, format!("{cur}{sep}{line}\n")).ok();
        }
    }
}

fn base_path(root: &Path) -> PathBuf {
    meta(root).join("base")
}

fn read_base(root: &Path) -> Result<Option<BTreeSet<ChangeId>>> {
    let Ok(text) = fs::read_to_string(base_path(root)) else {
        return Ok(None);
    };
    let mut out = BTreeSet::new();
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        match ChangeId::from_hex(l) {
            Some(id) => {
                out.insert(id);
            }
            None => bail!(".tenun/base: bad change id `{l}`"),
        }
    }
    Ok(Some(out))
}

fn write_base(root: &Path, base: &BTreeSet<ChangeId>) -> Result<()> {
    let mut s = String::from(
        "# heads of the state the working tree was last checked out or committed at\n",
    );
    for id in base {
        s.push_str(&id.to_hex());
        s.push('\n');
    }
    let tmp = meta(root).join("base.tmp");
    fs::write(&tmp, s)?;
    fs::rename(&tmp, base_path(root))?;
    Ok(())
}

impl Store {
    /// Create `.tenun/` in `dir`. Returns the public key now in effect.
    pub fn init(dir: &Path) -> Result<[u8; 32]> {
        let m = meta(dir);
        if m.exists() {
            bail!("already a tenun repository");
        }
        crate::safefs::create_private_dir(&m)?;
        let seed = random_seed()?;
        crate::safefs::write_private(&m.join("key"), hex(&seed).as_bytes())?;
        fs::write(m.join("changes"), b"")?;
        write_base(dir, &BTreeSet::new())?;
        protect_meta(dir, &m);
        Ok(match env_key()? {
            Some(k) => k.public(),
            None => Keypair::from_seed(seed).public(),
        })
    }

    pub fn open(start: &Path) -> Result<Store> {
        let Some(root) = find_root(start) else {
            bail!("not a tenun repository (run `tenun init`)")
        };
        let m = meta(&root);
        // Replicas made before these protections: fix them up on open (findings H5, M3).
        if !m.join(".gitignore").exists() {
            protect_meta(&root, &m);
        }
        crate::safefs::tighten(&m, crate::safefs::PRIVATE_DIR);
        for f in ["key", "config"] {
            crate::safefs::tighten(&m.join(f), crate::safefs::PRIVATE_FILE);
        }
        crate::safefs::tighten(&m.join("keys"), crate::safefs::PRIVATE_DIR);
        let (key, key_from_env) = match env_key()? {
            Some(k) => (k, true),
            None => {
                let seed = fs::read_to_string(meta(&root).join("key"))
                    .map_err(|e| format!(".tenun/key: {e}"))?;
                (Keypair::from_seed(parse_seed(&seed)?), false)
            }
        };
        let changes = read_log(&root)?;
        let mut repo_id = read_repo_id(&root)?;
        if repo_id.is_none() {
            // Signed changes from before `.tenun/repo-id` existed name their repository.
            repo_id = changes.iter().find_map(|c| c.repo);
            if let Some(id) = repo_id {
                fs::write(repo_id_path(&root), hex(&id)).ok();
            }
        }
        let mut repo = Repo::new();
        repo.repo_id = repo_id;
        repo.insert_all(&changes);
        let base = match read_base(&root)? {
            Some(b) => b.into_iter().filter(|id| repo.get(id).is_some()).collect(),
            None => {
                // A replica from before `.tenun/base`: assume the tree reflects what it has now, and pin that.
                let b: BTreeSet<ChangeId> = repo.heads().into_iter().collect();
                write_base(&root, &b).ok();
                b
            }
        };
        Ok(Store {
            root,
            key,
            repo,
            key_from_env,
            base,
            repo_id,
        })
    }

    /// The repository id to sign new changes for; picks a fresh random one
    /// (and records it) if this replica has none yet.
    pub fn signing_id(&mut self) -> Result<RepoId> {
        if let Some(id) = self.repo_id {
            return Ok(id);
        }
        let id = random_seed()?;
        self.set_repo_id(id)?;
        Ok(id)
    }

    fn set_repo_id(&mut self, id: RepoId) -> Result<()> {
        fs::write(repo_id_path(&self.root), hex(&id))?;
        self.repo_id = Some(id);
        self.repo.repo_id = Some(id);
        Ok(())
    }

    /// Make this replica belong to repository `id` (a hub's or a peer's).
    /// * No id yet: adopt it.
    /// * Another id, and every change signed for it is this replica's own
    ///   (the usual "commit first, add the hub later"): re-sign those changes
    ///   for `id` ([`Store::rebind`]).
    /// * Otherwise: an error; the two are different repositories.
    ///
    /// Returns a note for the user when something changed.
    pub fn bind(&mut self, id: RepoId) -> Result<Option<String>> {
        match self.repo_id {
            Some(cur) if cur == id => Ok(None),
            None => {
                self.set_repo_id(id)?;
                Ok(None)
            }
            Some(cur) => {
                let me = self.key.public();
                let foreign = self
                    .repo
                    .changes()
                    .filter(|c| c.repo == Some(cur) && c.body.author != me)
                    .count();
                if foreign > 0 || self.repo.pending_len() > 0 {
                    bail!(
                        "this replica belongs to repository {} but the other side is repository {}; they are different repositories                          ({foreign} change(s) here were signed for {} by other keys). Use a fresh replica (`tenun init`) for the other one",
                        &hex(&cur)[..12],
                        &hex(&id)[..12],
                        &hex(&cur)[..12]
                    );
                }
                let n = self.rebind(cur, id)?;
                Ok(Some(format!("re-signed {n} change(s) of yours for repository {} (they were made before this replica knew it)", &hex(&id)[..12])))
            }
        }
    }

    /// Re-sign every change signed for `from` (all this replica's own) for
    /// `to`, rewriting the references between them. Returns how many.
    pub fn rebind(&mut self, from: RepoId, to: RepoId) -> Result<usize> {
        let mut map: HashMap<ChangeId, ChangeId> = HashMap::new();
        let mut out = Vec::new();
        for c in causal_order(&self.repo) {
            if c.repo == Some(from) {
                let body = remap_body(&c.body, &map);
                let n = Arc::new(self.key.try_sign_in(&to, body)?);
                map.insert(c.id, n.id);
                out.push(n);
            } else {
                out.push(c);
            }
        }
        let tmp = meta(&self.root).join("changes.tmp");
        fs::write(&tmp, encode_log(&out))?;
        fs::rename(&tmp, meta(&self.root).join("changes"))?;
        self.set_repo_id(to)?;
        let mut repo = Repo::new();
        repo.repo_id = Some(to);
        repo.insert_all(&out);
        self.repo = repo;
        let base: BTreeSet<ChangeId> = self
            .base
            .iter()
            .map(|id| *map.get(id).unwrap_or(id))
            .collect();
        self.set_base(base)?;
        self.remap_git_map(&map)?;
        Ok(map.len())
    }

    /// `.tenun/git-map` (written by the Git bridge: `<git sha> <id>,<id>...`
    /// per line) names Tenun states by change id. Re-signing changes those
    /// ids, so rewrite them too; otherwise the next `git import` no longer
    /// knows the state of the last imported commit and diffs new Git commits
    /// against everything this replica holds (dogfood on Engine, Oct 31).
    fn remap_git_map(&self, map: &HashMap<ChangeId, ChangeId>) -> Result<()> {
        let path = meta(&self.root).join("git-map");
        let Ok(text) = fs::read_to_string(&path) else {
            return Ok(());
        };
        let mut out = String::with_capacity(text.len());
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(sha), heads) = (parts.next(), parts.next().unwrap_or("-")) else {
                continue;
            };
            let heads: Vec<String> = heads
                .split(',')
                .map(
                    |h| match ChangeId::from_hex(h).and_then(|id| map.get(&id)) {
                        Some(new) => new.to_hex(),
                        None => h.to_string(),
                    },
                )
                .collect();
            out.push_str(&format!("{sha} {}\n", heads.join(",")));
        }
        let tmp = meta(&self.root).join("git-map.tmp");
        fs::write(&tmp, out)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Record that the working tree now reflects the history of `heads`.
    pub fn set_base(&mut self, heads: BTreeSet<ChangeId>) -> Result<()> {
        write_base(&self.root, &heads)?;
        self.base = heads;
        Ok(())
    }

    /// Record that the working tree reflects the current state.
    pub fn base_to_heads(&mut self) -> Result<()> {
        let h = self.repo.heads().into_iter().collect();
        self.set_base(h)
    }

    /// Is the working tree's base the current state?
    pub fn base_is_current(&self) -> bool {
        self.repo.heads().into_iter().collect::<BTreeSet<_>>() == self.base
    }

    /// The state the working tree was made from.
    pub fn base_repo(&self) -> Cow<'_, Repo> {
        if self.base_is_current() {
            Cow::Borrowed(&self.repo)
        } else {
            Cow::Owned(history_view(&self.repo, &self.base))
        }
    }

    /// Changes with code (not attestations or grants) that the working tree does not reflect yet.
    pub fn behind(&self) -> usize {
        if self.base_is_current() {
            return 0;
        }
        let have = closure(&self.repo, self.base.iter().copied());
        self.repo
            .changes()
            .filter(|c| {
                !have.contains(&c.id)
                    && c.body
                        .ops
                        .iter()
                        .any(|o| matches!(o, Op::Create | Op::Set { .. }))
            })
            .count()
    }

    /// Persist and apply changes this replica made (already known to be valid).
    pub fn append(&mut self, cs: &[Arc<Change>]) -> Result<()> {
        write_log(&self.root, cs)?;
        self.repo.insert_all(cs);
        Ok(())
    }

    /// Verify, dedupe, persist and apply changes received from a peer.
    pub fn ingest(&mut self, cs: Vec<Arc<Change>>) -> Result<Ingested> {
        let mut seen = BTreeSet::new();
        let mut fresh = Vec::new();
        let mut out = Ingested::default();
        for c in cs {
            if self.repo.knows(&c.id) || !seen.insert(c.id) {
                out.duplicate += 1;
            } else {
                fresh.push(c);
            }
        }
        // Changes signed for another repository are refused (finding H3).
        let want = self.repo_id;
        let fresh: Vec<Arc<Change>> = fresh
            .into_iter()
            .filter(|c| want.is_none() || c.repo.is_none() || c.repo == want)
            .collect();
        let ok = verify_all(&fresh);
        let good: Vec<Arc<Change>> = fresh
            .into_iter()
            .zip(ok)
            .filter_map(|(c, ok)| ok.then_some(c))
            .collect();
        out.rejected = seen.len() - good.len();
        out.stored = good.len();
        write_log(&self.root, &good)?;
        let was = std::mem::replace(&mut self.repo.trusted_input, true);
        self.repo.insert_all(&good);
        self.repo.trusted_input = was;
        Ok(out)
    }

    /// The size limit for one file, from `.tenun/config` (capped at [`HARD_MAX_FILE`]).
    pub fn max_file_size(&self) -> u64 {
        crate::config::Config::load(&self.root)
            .ok()
            .and_then(|c| c.max_file_size)
            .unwrap_or(DEFAULT_MAX_FILE)
            .min(HARD_MAX_FILE)
    }

    /// Every versioned file in the working tree (ignore rules applied), by
    /// repo-relative path. Files the tree's base already tracks are read even
    /// if an ignore rule now matches them (as in Git, ignoring doesn't untrack).
    /// Symbolic links are never followed, and paths every replica would refuse
    /// (`.git`, `.tenun`, `..`, control characters...) are never read.
    pub fn scan(&self) -> Scan {
        self.scan_trusting(Clean::new())
    }

    /// [`Store::scan`], leaving out (into `Scan::clean`) each file whose stat
    /// is still the one in `known`.
    fn scan_trusting(&self, known: Clean) -> Scan {
        let max = self.max_file_size();
        let mut out = Scan {
            known,
            ..Scan::default()
        };
        let ig = Ignore::for_tree(&self.root);
        walk(&self.root, "", &ig, max, &mut out);
        let base = self.base_repo();
        for m in tenun_core::repo::layout(&base).keys() {
            if out.files.contains_key(&**m)
                || out.clean.contains_key(&**m)
                || out.skipped.iter().any(|(p, _)| p == &**m)
            {
                continue;
            }
            // A tracked environment file (someone else committed `.env`) is
            // never read back: that would sign this replica's own secrets.
            if ig.secret_blocked(m) {
                out.skipped.push((
                    m.to_string(),
                    format!(
                        "environment file (may hold secrets): allow it in {} with `!{}`",
                        crate::ignore::LOCAL_IGNORE_FILE,
                        m.rsplit('/').next().unwrap_or(m)
                    ),
                ));
                continue;
            }
            if let Some((p, md)) = safefs::regular_file_in(&self.root, m) {
                read_file(&p, &md, m, max, &mut out);
            }
        }
        // A folder hidden by a built-in default whose tracked files were read
        // back above is not "not versioned": only new files in it are (dogfood
        // on Engine, Oct 31: plugin/skills/build/SKILL.md, a Git-tracked skill).
        for (dir, why) in out.skipped.iter_mut() {
            if !(dir.ends_with('/') && why.starts_with("directory ignored by a built-in default")) {
                continue;
            }
            let tracked = out
                .files
                .keys()
                .chain(out.clean.keys())
                .filter(|f| f.starts_with(dir.as_str()))
                .count();
            if tracked > 0 {
                let name = dir.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                *why = format!(
                    "{tracked} tracked file(s) in it are versioned; new files there are not (built-in default ignore; add `!{name}/` to {} to version them)",
                    crate::ignore::IGNORE_FILE
                );
            }
        }
        out
    }

    /// Text of the source files in a supported language (for callers that only want code).
    pub fn sources(&self) -> BTreeMap<String, String> {
        self.scan()
            .files
            .into_iter()
            .filter(|(p, _)| tenun_lang::supported(p))
            .filter_map(|(p, f)| Some((p, String::from_utf8(f.bytes).ok()?)))
            .collect()
    }

    /// What `commit` would record now: the working tree diffed against its base.
    pub fn pending(&self) -> Result<Pending> {
        let key = self.clean_key();
        let (old_key, known) = read_clean(&self.root);
        let known = if old_key == key { known } else { Clean::new() };
        if !known.is_empty() {
            let (p, clean) = self.pending_trusting(known.clone())?;
            // A rename reaches into files that were not read: look at them all.
            if !renames(&p) {
                // Debug builds check the shortcut against the full answer.
                if cfg!(debug_assertions) {
                    let (full, _) = self.pending_trusting(Clean::new())?;
                    assert!(
                        full.modules == p.modules
                            && full.conflicted == p.conflicted
                            && full.unparsable == p.unparsable
                            && full.skipped == p.skipped,
                        "skipping unchanged files changed the result"
                    );
                }
                if clean != known {
                    write_clean(&self.root, &key, &clean);
                }
                return Ok(p);
            }
        }
        let (p, clean) = self.pending_trusting(Clean::new())?;
        if clean != known || old_key != key {
            write_clean(&self.root, &key, &clean);
        }
        Ok(p)
    }

    /// [`Store::pending`] that reads only files whose stat is not in `known`,
    /// and the files that may be skipped next time.
    fn pending_trusting(&self, known: Clean) -> Result<(Pending, Clean)> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let scan = self.scan_trusting(known);
        let base = self.base_repo();
        // Present but not versioned (too large, a link...): never a deletion.
        // Unchanged files are present too, with nothing to record.
        let keep: BTreeSet<String> = scan
            .skipped
            .iter()
            .map(|(p, _)| p.clone())
            .chain(scan.clean.keys().cloned())
            .collect();
        let mut p = diff_tree(&base, &scan.files, &keep)?;
        p.skipped = scan.skipped;
        let grace = std::env::var("TENUN_CLEAN_GRACE_MS")
            .ok()
            .filter(|_| cfg!(debug_assertions))
            .and_then(|v| v.parse().ok())
            .unwrap_or(CLEAN_GRACE_MS);
        let mut clean = scan.clean;
        for (path, (stat, newest)) in scan.stats {
            let settled = now >= newest + grace;
            let recorded = p.modules.iter().any(|(m, _)| *m == path)
                || p.conflicted.contains(&path)
                || p.unparsable.iter().any(|(m, _)| *m == path);
            if settled && !recorded {
                clean.insert(path, stat);
            }
        }
        Ok((p, clean))
    }

    /// Names the base state (and the size limit and version) that `.tenun/clean` is about.
    pub fn clean_key(&self) -> String {
        // The version too: a newer Tenun may read a file differently.
        let v = env!("CARGO_PKG_VERSION");
        let mut b = format!("v1 {v} {}", self.max_file_size()).into_bytes();
        for id in &self.base {
            b.extend_from_slice(id.to_hex().as_bytes());
        }
        tenun_core::hash::Hash::of(&b).to_hex()
    }

    /// After a commit that only recorded what the edited files hold: files
    /// that matched the base `was` still match the new one.
    pub fn carry_clean(&self, was: &str) {
        let (key, map) = read_clean(&self.root);
        if key == was {
            write_clean(&self.root, &self.clean_key(), &map);
        }
    }

    /// Sign and persist one change per module, each on top of the current heads,
    /// and chained (for importers that replay history).
    pub fn commit_ops(
        &mut self,
        pending: Vec<(String, Vec<Op>)>,
        msg: &str,
    ) -> Result<Vec<Arc<Change>>> {
        let mut made = Vec::new();
        for (m, ops) in pending {
            let id = self.signing_id()?;
            let c = Arc::new(
                self.key
                    .try_sign_in(
                        &id,
                        ChangeBody {
                            author: [0; 32],
                            deps: self.repo.heads(),
                            ops,
                            msg: msg.to_string(),
                        },
                    )
                    .map_err(|e| format!("{m}: {e}"))?,
            );
            self.repo.insert(c.clone());
            made.push(c);
        }
        write_log(&self.root, &made)?;
        Ok(made)
    }

    /// Sign and persist one change per module, all directly on `deps` (siblings,
    /// so a change the hub rejects never takes another module's change with it).
    pub fn commit_on(
        &mut self,
        deps: &BTreeSet<ChangeId>,
        pending: Vec<(String, Vec<Op>)>,
        msg: &str,
    ) -> Result<Vec<Arc<Change>>> {
        let deps: Vec<ChangeId> = deps.iter().copied().collect();
        let id = self.signing_id()?;
        let made: Vec<Arc<Change>> = pending
            .into_iter()
            .map(|(m, ops)| {
                self.key
                    .try_sign_in(
                        &id,
                        ChangeBody {
                            author: [0; 32],
                            deps: deps.clone(),
                            ops,
                            msg: msg.to_string(),
                        },
                    )
                    .map(Arc::new)
                    .map_err(|e| format!("{m}: {e}"))
            })
            .collect::<std::result::Result<_, _>>()?;
        write_log(&self.root, &made)?;
        self.repo.insert_all(&made);
        Ok(made)
    }

    /// Commit the working tree's edits on top of its base, then move the base past them.
    /// The follow-up of a commit made on top of `made`: link the definitions
    /// it wrote to the definitions of other modules they import (cross-module
    /// references, so a later rename carries them). `files` are the tree the
    /// commit was made from. Returns the extra changes (none if nothing to link).
    pub fn link_references(
        &mut self,
        made: &[Arc<Change>],
        files: &BTreeMap<String, FileData>,
    ) -> Result<Vec<Arc<Change>>> {
        let only = tenun_lang::docs::written_bodies(made);
        if only.is_empty() {
            return Ok(vec![]);
        }
        let heads: BTreeSet<ChangeId> = made.iter().map(|c| c.id).collect();
        let view = history_view(&self.repo, &heads);
        let ops = tenun_lang::docs::link_files(&view, files, &only);
        if ops.is_empty() {
            return Ok(vec![]);
        }
        self.commit_on(&heads, ops, "link cross-module references")
    }

    pub fn commit_tree(
        &mut self,
        pending: Vec<(String, Vec<Op>)>,
        msg: &str,
    ) -> Result<Vec<Arc<Change>>> {
        let base = self.base.clone();
        let made = self.commit_on(&base, pending, msg)?;
        if !made.is_empty() {
            self.set_base(made.iter().map(|c| c.id).collect())?;
        }
        Ok(made)
    }

    /// Remove changes (and every local change that references them) from the
    /// replica, saving them to `.tenun/<bin>`. The base moves back to what is
    /// left of it, so their edits show up as uncommitted in the working tree.
    /// Returns the removed changes.
    pub fn set_aside(&mut self, ids: &BTreeSet<ChangeId>, bin: &str) -> Result<Vec<Arc<Change>>> {
        let all = read_log(&self.root)?;
        // Transitive dependents, by fixpoint over the log.
        let mut gone: HashSet<ChangeId> = ids
            .iter()
            .copied()
            .filter(|id| all.iter().any(|c| c.id == *id))
            .collect();
        if gone.is_empty() {
            return Ok(vec![]);
        }
        loop {
            let before = gone.len();
            for c in &all {
                if !gone.contains(&c.id)
                    && tenun_core::repo::references(c)
                        .iter()
                        .any(|r| gone.contains(r))
                {
                    gone.insert(c.id);
                }
            }
            if gone.len() == before {
                break;
            }
        }
        let have_base = closure(&self.repo, self.base.iter().copied());
        let (removed, kept): (Vec<_>, Vec<_>) = all.into_iter().partition(|c| gone.contains(&c.id));
        let tmp = meta(&self.root).join("changes.tmp");
        fs::write(&tmp, encode_log(&kept))?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(meta(&self.root).join(bin))?;
        f.write_all(&encode_log(&removed))?;
        f.sync_all().ok();
        fs::rename(&tmp, meta(&self.root).join("changes"))?;
        let mut repo = Repo::new();
        repo.repo_id = self.repo_id;
        repo.insert_all(&kept);
        self.repo = repo;
        let left: HashSet<ChangeId> = have_base
            .into_iter()
            .filter(|id| !gone.contains(id) && self.repo.get(id).is_some())
            .collect();
        let b = heads_of(&self.repo, &left);
        self.set_base(b)?;
        // The working tree keeps what this replica wrote, not a rendering of
        // it under names it never saw (review 2 round 3, R3-M1).
        let me = self.key.public();
        crate::ops::restore_authored_text(self, removed.iter().filter(|c| c.body.author == me));
        Ok(removed)
    }

    /// Sign one change body with this replica's key, persist and apply it.
    pub fn sign_and_append(&mut self, body: ChangeBody) -> Result<Arc<Change>> {
        let id = self.signing_id()?;
        let c = Arc::new(self.key.try_sign_in(&id, body)?);
        self.append(std::slice::from_ref(&c))?;
        Ok(c)
    }

    pub fn public_hex(&self) -> String {
        hex(&self.key.public())
    }
}

pub fn read_log(root: &Path) -> Result<Vec<Arc<Change>>> {
    use std::io::Read;
    let mut changes = Vec::new();
    let path = meta(root).join("changes");
    let Ok(file) = fs::File::open(&path) else {
        return Ok(changes);
    };
    let total = file.metadata()?.len();
    // One record at a time, read straight into the buffer the change keeps:
    // the log is never in memory twice.
    let mut file = std::io::BufReader::with_capacity(1 << 20, file);
    let mut at = 0u64;
    let mut raws = Vec::new();
    // A torn trailing record (crash mid-append): drop it, like the hub does.
    let torn = |at: u64| -> Result<()> {
        eprintln!(
            "tenun: .tenun/changes ends with a torn record ({} bytes); truncating it",
            total - at
        );
        let f = fs::OpenOptions::new().write(true).open(&path)?;
        f.set_len(at)?;
        f.sync_all().ok();
        Ok(())
    };
    while at < total {
        let mut len = [0u8; 4];
        if total - at < 4 {
            torn(at)?;
            break;
        }
        file.read_exact(&mut len)?;
        let n = u32::from_le_bytes(len) as u64;
        if total - at - 4 < n {
            torn(at)?;
            break;
        }
        let mut raw = vec![0u8; n as usize];
        file.read_exact(&mut raw)?;
        raws.push(raw);
        at += 4 + n;
    }
    // Stored or served history: decoded under the rules it was
    // accepted with (the name rule is enforced when a change is
    // signed and when a hub takes a push), so nothing is dropped.
    for r in tenun_core::change::decode_stored(raws) {
        match r {
            Ok(c) => changes.push(Arc::new(c)),
            // Stored before this version refused it (e.g. a path that escapes the tree):
            // leave it out, keep the rest of the replica usable.
            Err(e) if tenun_core::change::is_policy_error(&e) => {
                eprintln!(
                    "tenun: warning: ignoring a stored change that is no longer valid ({})",
                    e.0
                );
            }
            Err(e) => bail!("corrupt change: {e:?}"),
        }
    }
    Ok(changes)
}

fn encode_log(cs: &[Arc<Change>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    buf
}

fn write_log(root: &Path, cs: &[Arc<Change>]) -> Result<()> {
    if cs.is_empty() {
        return Ok(());
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(meta(root).join("changes"))?;
    f.write_all(&encode_log(cs))?;
    f.sync_all().ok();
    Ok(())
}

/// Ignore files read in every directory, in order (a later file wins).
/// `.weftignore` is read only where there is no `.tenunignore` (renamed Oct 2026).
fn ignore_files(dir: &Path) -> Vec<String> {
    let read = |f: &str| {
        let p = dir.join(f);
        // Never follow a link to read an ignore file.
        fs::symlink_metadata(&p)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| fs::read_to_string(&p).ok())
    };
    let mut out: Vec<String> = read(".gitignore").into_iter().collect();
    match read(crate::ignore::IGNORE_FILE) {
        Some(t) => out.push(t),
        None => out.extend(read(crate::ignore::LEGACY_IGNORE_FILE)),
    }
    out
}

fn walk(root: &Path, rel_dir: &str, parent: &Ignore, max: u64, out: &mut Scan) {
    let dir = if rel_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_dir)
    };
    let Ok(rd) = fs::read_dir(&dir) else { return };
    let mut ig = parent.clone();
    for t in ignore_files(&dir) {
        ig.add_file(rel_dir, &t);
    }
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Some(name) = e.file_name().to_str().map(str::to_string) else {
            out.skipped.push((
                format!("{rel_dir}/{}", e.file_name().to_string_lossy()),
                "file name is not UTF-8".into(),
            ));
            continue;
        };
        // Module paths are canonical (NFC); `validate` is the rule every replica applies.
        let name = tenun_core::path::nfc(&name);
        let rel = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir}/{name}")
        };
        if tenun_core::path::is_reserved_segment(&name) {
            continue; // .git, .tenun, .weft (any case): never versioned, never read
        }
        // Never follow symbolic links: a link to a folder outside the tree must
        // not pull outside files into a commit (and checkout never writes through one).
        let Ok(md) = fs::symlink_metadata(e.path()) else {
            continue;
        };
        if md.is_dir() {
            match ig.why(&rel, true) {
                None => walk(root, &rel, &ig, max, out),
                // Say so when only a built-in default hides a directory: it may be real source.
                Some(true) if crate::ignore::NOTED.contains(&name.as_str()) => {
                    out.skipped.push((format!("{rel}/"), format!("directory ignored by a built-in default; add `!{name}/` to {} to version it", crate::ignore::IGNORE_FILE)))
                }
                Some(_) => {}
            }
        } else if ig.ignored(&rel, false) {
            continue;
        } else if md.file_type().is_symlink() {
            out.skipped
                .push((rel, "symbolic link (not versioned)".into()));
        } else if md.is_file() {
            if let Err(err) = tenun_core::path::validate(&rel) {
                out.skipped.push((
                    rel.escape_debug().to_string(),
                    format!("path not allowed ({err})"),
                ));
                continue;
            }
            if md.len() <= max {
                if let Some((stat, newest)) = stat_of(&md) {
                    if out.known.get(&rel) == Some(&stat) {
                        out.clean.insert(rel, stat);
                        continue;
                    }
                    out.stats.insert(rel.clone(), (stat, newest));
                }
            }
            read_file(&e.path(), &md, &rel, max, out);
        }
    }
}

/// Read one regular file (`md` from `symlink_metadata`, so never through a link).
fn read_file(p: &Path, md: &fs::Metadata, rel: &str, max: u64, out: &mut Scan) {
    if md.len() > max {
        out.skipped.push((
            rel.to_string(),
            format!("too large ({} > {} limit)", mb(md.len()), mb(max)),
        ));
        return;
    }
    let exec = safefs::is_exec(md);
    match fs::read(p) {
        Ok(bytes) => {
            out.files.insert(rel.to_string(), FileData { bytes, exec });
        }
        Err(e) => out
            .skipped
            .push((rel.to_string(), format!("unreadable: {e}"))),
    }
}

fn mb(n: u64) -> String {
    format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
}

/// The 12-hex Git commit a `tenun git import` change came from: its message
/// is `git <commit>: <subject> (<author>)`.
pub fn git_import_commit(msg: &str) -> Option<&str> {
    let rest = msg.strip_prefix("git ")?;
    let (sha, tail) = rest.split_at_checked(12)?;
    (tail.starts_with(": ") && sha.bytes().all(|b| b.is_ascii_hexdigit())).then_some(sha)
}

/// Git commits (12-hex) imported by the changes in `cs`, with one change each.
pub fn imported_commits<'a>(
    cs: impl IntoIterator<Item = &'a Arc<Change>>,
) -> HashMap<String, Arc<Change>> {
    let mut out = HashMap::new();
    for c in cs {
        if let Some(sha) = git_import_commit(&c.body.msg) {
            out.entry(sha.to_string()).or_insert_with(|| c.clone());
        }
    }
    out
}

pub fn short_key(k: &[u8; 32]) -> String {
    hex(&k[..4])
}

/// Deterministic causal order (Kahn's algorithm, ties by id).
pub fn causal_order(repo: &Repo) -> Vec<Arc<Change>> {
    let mut indeg: HashMap<_, usize> = HashMap::new();
    let mut children: HashMap<_, Vec<_>> = HashMap::new();
    for c in repo.changes() {
        indeg.entry(c.id).or_insert(0);
        for d in &c.body.deps {
            *indeg.entry(c.id).or_insert(0) += 1;
            children.entry(*d).or_default().push(c.id);
        }
    }
    let mut ready: BTreeSet<_> = indeg
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut out = Vec::new();
    while let Some(id) = ready.pop_first() {
        out.push(repo.get(&id).unwrap().clone());
        for ch in children.get(&id).into_iter().flatten() {
            let n = indeg.get_mut(ch).unwrap();
            *n -= 1;
            if *n == 0 {
                ready.insert(*ch);
            }
        }
    }
    out
}
