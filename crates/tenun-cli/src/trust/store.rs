//! Trust records in plain Git: the repo's trust anchors in a
//! committed file, and signed grant/revoke records on `refs/tenun/trust`.
//!
//! * `.tenun-trust.json` (committed on the protected branch): the repository
//!   id the records are signed for, the root keys, and the policy for commits
//!   that carry no Tenun signature. `tenun verify` reads it from the *base*
//!   of the range it checks, so a pull request cannot make itself a root.
//! * `refs/tenun/trust`: a chain of ordinary Git commits whose tree holds
//!   `records/<change id>`, each the exact wire bytes of a signed Tenun change
//!   carrying `Grant` or `Revoke` ops (the existing encoding, format 2, bound
//!   to the repo id). The records are a set: two clones that both added
//!   grants merge by union ([`merge_ref`]). Who may write the ref does not
//!   matter for forgery (every record is signed and checked against the
//!   roots), but deleting a revoke record would hide it; see
//!   docs/HOW_IT_WORKS.md "Limits".
//!
//! Grant chains, attenuation, delegation and who may revoke are decided by
//! `tenun_core::caps` exactly as in the Tenun store. Two things are specific
//! to Git: expiry is judged at a time the caller gives (push time in `tenun
//! verify`, now in the hooks), and a revocation keeps the commits that were
//! already in the history the revoker named (`keep:` in the record), which is
//! the Git form of "work the revoker had already seen".

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tenun_core::caps::{self, Grant, Key, DELEGATE, WRITE};
use tenun_core::change::{ChangeBody, ChangeId, Op, OpRef, RepoId};
use tenun_core::hash::hex;
use tenun_core::{Change, Keypair, Repo};

use super::gitx::Git;
use super::sshkey;
use crate::{bail, Result};

pub const TRUST_REF: &str = "refs/tenun/trust";
pub const CONFIG_FILE: &str = ".tenun-trust.json";

// ---------------------------------------------------------------- config

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootEntry {
    /// `ssh-ed25519 AAAA…`
    pub key: String,
    #[serde(default)]
    pub label: String,
}

/// What to do with a commit that has no Tenun signature.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Allow,
    #[default]
    RequireApproval,
    Refuse,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::RequireApproval => "require-approval",
            Action::Refuse => "refuse",
        }
    }
}

/// Policy for an agent vendor recognized without a Tenun key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct VendorRule {
    #[serde(default)]
    pub action: Action,
    /// With `allow`: the paths this vendor's commits may change (CLI scope
    /// syntax: `docs/`, `README.md`, `**`). Empty = everywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Commits with no Tenun signature and no recognized agent (usually people).
    #[serde(default)]
    pub unsigned: Action,
    /// Commits recognized as an agent's by vendor records, when the vendor
    /// has no rule below.
    #[serde(default)]
    pub unsigned_agents: Action,
    /// Extra paths whose change needs a root signature or an approval of the
    /// head, on top of `.github/workflows/`, `.github/actions/`, CODEOWNERS and
    /// the files that control AI tools.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected: Vec<String>,
    /// Per vendor: `copilot`, `claude`, `cursor`, `codex`, `devin`, `jules`, …
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub agents: std::collections::BTreeMap<String, VendorRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            unsigned: Action::RequireApproval,
            unsigned_agents: Action::RequireApproval,
            protected: vec![],
            agents: Default::default(),
        }
    }
}

/// Unknown fields are refused (finding R3-L2): nothing may be root-signed
/// that Tenun does not understand and show.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    pub version: u32,
    /// Hex id the trust records are signed for (stops replay from other repos).
    pub repo_id: String,
    pub roots: Vec<RootEntry>,
    #[serde(default)]
    pub policy: Policy,
    /// A `refs/tenun/trust` commit the trust history must still contain
    /// (set with `tenun trust anchor`, a root-signed commit). Protects
    /// revocations against a force-pushed, shortened trust ref (finding H1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_floor: Option<String>,
    /// The canonical remote URL (`tenun revoke` reads its HEAD as the
    /// default keep, never trusting `.git/config` rewrites).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
}

impl TrustConfig {
    pub fn parse(b: &[u8]) -> Result<TrustConfig> {
        let c: TrustConfig = serde_json::from_slice(b)
            .map_err(|e| crate::Error(format!("{CONFIG_FILE} is not valid: {e}")))?;
        if c.version != 1 {
            bail!("{CONFIG_FILE}: unsupported version {}", c.version);
        }
        c.repo_id_bytes()?;
        for r in &c.roots {
            let k = sshkey::parse_public(&r.key)?;
            if sshkey::is_combined(&k) {
                bail!(
                    "root `{}` must be an ssh-ed25519 key: grants are signed with Ed25519",
                    r.label
                );
            }
            if has_control(&r.label) || r.label.len() > 128 {
                bail!("{CONFIG_FILE}: a root label has control characters or is longer than 128 bytes");
            }
        }
        if let Some(f) = &c.trust_floor {
            if !is_full_sha(f) {
                bail!("{CONFIG_FILE}: trust_floor must be a full commit sha");
            }
        }
        if let Some(u) = &c.remote {
            if has_control(u) || u.trim().is_empty() || u.starts_with('-') {
                bail!("{CONFIG_FILE}: remote is not a usable URL");
            }
        }
        Ok(c)
    }

    pub fn repo_id_bytes(&self) -> Result<RepoId> {
        crate::perms::parse_key(&self.repo_id)
            .map_err(|_| crate::Error(format!("{CONFIG_FILE}: repo_id must be 64 hex characters")))
    }

    pub fn to_pretty(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap();
        s.push('\n');
        s
    }
}

// ---------------------------------------------------------------- keys on disk

/// `$TENUN_HOME`, default `~/.tenun`. Agent and root keys live here, outside
/// every repository.
pub fn tenun_home() -> Result<std::path::PathBuf> {
    if let Some(h) = crate::store::env_var("TENUN_HOME") {
        return Ok(h.into());
    }
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        Some(h) => Ok(std::path::PathBuf::from(h).join(".tenun")),
        None => bail!("set HOME or TENUN_HOME (where Tenun keeps keys)"),
    }
}

/// Write a new key pair as `dir/id_ed25519` (0600) + `.pub`; dir is 0700.
pub fn write_keypair(dir: &Path, comment: &str) -> Result<(Keypair, std::path::PathBuf)> {
    let seed = crate::store::random_seed()?;
    let kp = Keypair::from_seed(seed);
    let check = u32::from_le_bytes(crate::store::random_seed()?[..4].try_into().unwrap());
    std::fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)?;
    let path = dir.join("id_ed25519");
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    write_private(&path, &sshkey::private_file(&seed, comment, check))?;
    std::fs::write(
        dir.join("id_ed25519.pub"),
        format!("{}\n", sshkey::public_line(&kp.public(), comment)),
    )?;
    Ok((kp, path))
}

/// Write a new combined (quantum-resistant) key pair in `dir`; its id and file.
pub fn write_combined_keypair(dir: &Path, comment: &str) -> Result<(Key, std::path::PathBuf)> {
    std::fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)?;
    let path = dir.join(super::agent::COMBINED_FILE);
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    match sshkey::generate_combined(&path, comment) {
        Ok(id) => Ok((id, path)),
        Err(e) => {
            let _ = std::fs::remove_dir(dir); // only if nothing was written
            Err(e)
        }
    }
}

#[cfg(unix)]
fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text)?;
    Ok(())
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> Result<()> {
    Ok(())
}

/// Load a signing key from an OpenSSH private key file. Refuses files other
/// users can read (ssh-keygen would too).
pub fn load_key_file(path: &Path) -> Result<Keypair> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(path)
            .map_err(|e| crate::Error(format!("cannot read key {}: {e}", path.display())))?;
        if m.permissions().mode() & 0o077 != 0 {
            bail!(
                "key {} is readable by other users; run: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| crate::Error(format!("cannot read key {}: {e}", path.display())))?;
    Ok(Keypair::from_seed(sshkey::parse_private_file(&text)?))
}

/// Write a new passphrase-protected root key (`dir/id_ed25519`, 0600, plus `.pub`).
pub fn write_root_keypair(
    dir: &Path,
    comment: &str,
    passphrase: &str,
) -> Result<(Keypair, std::path::PathBuf)> {
    let seed = crate::store::random_seed()?;
    let kp = Keypair::from_seed(seed);
    let r = crate::store::random_seed()?;
    let check = u32::from_le_bytes(r[..4].try_into().unwrap());
    let salt: [u8; 16] = r[4..20].try_into().unwrap();
    std::fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)?;
    let path = dir.join("id_ed25519");
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    write_private(
        &path,
        &sshkey::private_file_encrypted(&seed, comment, check, passphrase, &salt),
    )?;
    std::fs::write(
        dir.join("id_ed25519.pub"),
        format!("{}\n", sshkey::public_line(&kp.public(), comment)),
    )?;
    Ok((kp, path))
}

/// Set to `1` to allow a root key stored as a plain (unencrypted) file. Any
/// process running as you, including an agent's shell, can then sign as root.
pub const INSECURE_PLAIN_ROOT_ENV: &str = "TENUN_INSECURE_PLAIN_ROOT";

/// Load a key to sign trust records with. Passphrase-protected keys are
/// decrypted after a prompt on the terminal. A plain file whose key is one of
/// `roots` is refused (finding B3): agents running as the same user could
/// read it and sign as root.
pub fn load_signing_key(path: &Path, roots: &HashSet<Key>) -> Result<Keypair> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| crate::Error(format!("cannot read key {}: {e}", path.display())))?;
    if sshkey::is_encrypted(&text) {
        let pass = super::tty::passphrase(&format!("root key {}", path.display()))?;
        return Ok(Keypair::from_seed(sshkey::parse_private_file_with(
            &text,
            Some(&pass),
        )?));
    }
    let kp = load_key_file(path)?;
    if roots.contains(&kp.public())
        && crate::store::env_var(INSECURE_PLAIN_ROOT_ENV).as_deref() != Some("1")
    {
        bail!(
            "root key {} is a plain file that any program running as you (including an agent's shell) can read and sign with. Protect it: ssh-keygen -p -f {} (Tenun then asks for the passphrase when it signs)",
            path.display(),
            path.display()
        );
    }
    Ok(kp)
}

/// The default root key file: `$TENUN_HOME/root/id_ed25519`.
pub fn default_root_key() -> Result<std::path::PathBuf> {
    Ok(tenun_home()?.join("root").join("id_ed25519"))
}

/// The public key Git signs with in this worktree (`user.signingkey`), when
/// it is a Tenun-style key file or a literal `ssh-ed25519` key.
pub fn signing_key_of(git: &Git) -> Option<(Key, Option<std::path::PathBuf>)> {
    // One `git config` for both keys (perf-1: this runs in every commit hook).
    let cfg = git.config_get_many(&["gpg.format", "user.signingkey"]);
    if cfg.get("gpg.format").map(String::as_str) != Some("ssh") {
        return None;
    }
    let v = cfg
        .get("user.signingkey")
        .filter(|s| !s.is_empty())?
        .clone();
    let v = v.strip_prefix("key::").unwrap_or(&v).to_string();
    if v.starts_with("ssh-") {
        return sshkey::parse_public(&v).ok().map(|k| (k, None));
    }
    let p = std::path::PathBuf::from(shellexpand_home(&v));
    let p = if p.is_absolute() { p } else { git.dir.join(p) };
    let pubf = std::path::PathBuf::from(format!("{}.pub", p.display()));
    if let Ok(t) = std::fs::read_to_string(&pubf) {
        if let Ok(k) = sshkey::parse_public(&t) {
            return Some((k, Some(p)));
        }
    }
    let t = std::fs::read_to_string(&p).ok()?;
    if let Ok(k) = sshkey::parse_public(&t) {
        return Some((k, Some(p)));
    }
    let seed = sshkey::parse_private_file(&t).ok()?;
    Some((Keypair::from_seed(seed).public(), Some(p)))
}

fn shellexpand_home(s: &str) -> String {
    match (s.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(h)) => format!("{h}/{rest}"),
        _ => s.to_string(),
    }
}

// ---------------------------------------------------------------- the trust set

/// Trust anchors plus every record on the trust ref, indexed by tenun-core.
pub struct Trust {
    pub git: Git,
    pub cfg: TrustConfig,
    pub repo_id: RepoId,
    pub roots: HashSet<Key>,
    pub root_labels: HashMap<Key, String>,
    pub repo: Repo,
    /// Records that were ignored, with the reason (bad signature, other repo, …).
    pub skipped: Vec<String>,
    /// Trust ref tip the records were read from.
    pub tip: Option<String>,
    /// Judged in first set-up mode (the head's own trust file).
    pub bootstrap: bool,
}

/// Why a key may (not) change a set of paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authority {
    Root {
        label: String,
    },
    Grant {
        grant: OpRef,
        label: String,
        scope: Vec<String>,
        root: Key,
    },
}

impl Authority {
    pub fn label(&self) -> &str {
        match self {
            Authority::Root { label } | Authority::Grant { label, .. } => label,
        }
    }
}

/// When a decision is made: time (ms) and, for a commit, its sha (for the
/// revocation `keep:` rule).
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    pub ms: i64,
    pub commit: Option<&'a str>,
}

pub fn read_config(git: &Git, rev: Option<&str>) -> Result<Option<TrustConfig>> {
    let bytes = match rev {
        Some(r) => git.show_file(r, CONFIG_FILE),
        None => std::fs::read(git.dir.join(CONFIG_FILE)).ok(),
    };
    bytes.map(|b| TrustConfig::parse(&b)).transpose()
}

/// Read the raw records on `refname`: (record name, bytes).
/// Records read from the trust ref: (tip, [(record name, bytes)]).
pub type Records = (Option<String>, Vec<(String, Vec<u8>)>);

pub fn read_records(git: &Git, refname: &str) -> Result<Records> {
    let Some(tip) = git.ref_sha(refname) else {
        return Ok((None, vec![]));
    };
    // Append-only by construction (finding H1): every record that any commit
    // of the trust history ever held counts, so a later commit that drops a
    // revoke file changes nothing. A shortened history is caught by the
    // floor checks in `Trust::check_floor`.
    //
    // perf-1: three git processes in all, instead of one `ls-tree` per trust
    // commit plus one `cat-file` per record (the trust ref grows by a commit
    // per grant and revoke, and every hook, verify and report loads it).
    // Every entry of a commit's tree either equals its first parent's entry
    // (seen earlier: parents come first) or shows up in the diff against that
    // parent, so the first-seen (name, blob) pairs over `diff-tree --root -m`
    // in rev-list order are exactly those of the old per-commit `ls-tree` walk.
    let commits = git.rev_list(&[&tip])?;
    let mut seen = HashSet::new();
    let mut first: Vec<(String, String)> = Vec::new();
    let input = commits.join("\n") + "\n";
    let raw = git.bytes(
        &[
            "diff-tree",
            "--stdin",
            "-r",
            "-m",
            "--root",
            "--raw",
            "-z",
            "--no-renames",
            "--no-abbrev",
            "--",
            "records/",
        ],
        Some(input.as_bytes()),
    )?;
    for (name, new) in super::gitx::raw_new_entries(&raw)? {
        let Some(n) = name.strip_prefix("records/") else {
            continue;
        };
        let Some(new) = new else { continue };
        if seen.insert(n.to_string()) {
            let sha = new.split_once(':').map(|x| x.1).unwrap_or("").to_string();
            first.push((n.to_string(), sha));
        }
    }
    let ids: Vec<String> = first.iter().map(|(_, s)| s.clone()).collect();
    let objs = git.read_objects(&ids)?;
    let mut out = Vec::with_capacity(first.len());
    for (n, sha) in first {
        let (ty, data) = &objs[&sha];
        if ty != "blob" {
            bail!("trust record {n} is a {ty}, not a file");
        }
        out.push((n, data.clone()));
    }
    Ok((Some(tip), out))
}

/// Where this machine remembers the last trust tip it saw for a repository:
/// `$TENUN_HOME/floors/<repo id>`, outside the repository so that agents
/// in other clones cannot touch it (finding R2-L5). It is a local
/// convenience; CI relies on `--trust-floor` and `trust_floor`.
fn seen_path(repo_id: &RepoId) -> Option<std::path::PathBuf> {
    tenun_home()
        .ok()
        .map(|h| h.join("floors").join(hex(repo_id)))
}

impl Trust {
    /// Load anchors from `.tenun-trust.json` at `rev` (working tree if None)
    /// and records from `refs/tenun/trust`.
    pub fn load(git: &Git, rev: Option<&str>) -> Result<Trust> {
        let Some(cfg) = read_config(git, rev)? else {
            match rev {
                Some(r) => bail!("no {CONFIG_FILE} at {r}; run `tenun trust init` and commit it"),
                None => bail!("no {CONFIG_FILE} here; run `tenun trust init` first"),
            }
        };
        Trust::with_config(git, cfg, TRUST_REF)
    }

    pub fn with_config(git: &Git, cfg: TrustConfig, refname: &str) -> Result<Trust> {
        let repo_id = cfg.repo_id_bytes()?;
        let mut roots = HashSet::new();
        let mut root_labels = HashMap::new();
        for r in &cfg.roots {
            let k = sshkey::parse_public(&r.key)?;
            roots.insert(k);
            root_labels.insert(k, r.label.clone());
        }
        let (tip, raw) = read_records(git, refname)?;
        let mut repo = Repo::new();
        repo.repo_id = Some(repo_id);
        let mut skipped = Vec::new();
        let mut changes = Vec::new();
        for (name, bytes) in raw {
            match Change::decode(bytes) {
                Err(e) => skipped.push(format!("{name}: cannot decode ({})", e.0)),
                Ok(c) if c.repo != Some(repo_id) => {
                    skipped.push(format!("{name}: signed for another repository"))
                }
                Ok(c) if c.id.to_hex() != name => {
                    skipped.push(format!("{name}: name does not match its content"))
                }
                Ok(c)
                    if c.body
                        .ops
                        .iter()
                        .any(|o| !matches!(o, Op::Grant { .. } | Op::Revoke { .. })) =>
                {
                    skipped.push(format!("{name}: not a grant or revoke record"))
                }
                Ok(c) => changes.push(Arc::new(c)),
            }
        }
        repo.insert_all(&changes);
        for c in &changes {
            if repo.is_rejected(&c.id) {
                skipped.push(format!("{}: bad signature", c.id.to_hex()));
            } else if repo.get(&c.id).is_none() {
                skipped.push(format!("{}: refers to a missing grant", c.id.to_hex()));
            }
        }
        Ok(Trust {
            git: git.clone(),
            cfg,
            repo_id,
            roots,
            root_labels,
            repo,
            skipped,
            tip,
            bootstrap: false,
        })
    }

    /// Refuse a trust history that lost commits it had: it must contain the
    /// given floor (from the Action's cache or the command line), the
    /// `trust_floor` anchored in `.tenun-trust.json`, and the last tip this
    /// clone saw. Then remember the current tip.
    pub fn check_floor(&self, floor: Option<&str>) -> Result<()> {
        let local = seen_path(&self.repo_id)
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| is_full_sha(s))
            .filter(|s| {
                let known = self.git.ref_sha(&format!("{s}^{{commit}}")).is_some();
                if !known && !s.is_empty() {
                    eprintln!(
                        "tenun: warning: ignoring the remembered trust tip {} (not in this clone)",
                        &s[..s.len().min(12)]
                    );
                }
                known
            });
        let floors = [
            (
                floor.map(str::to_string),
                "the last trust tip a trusted run saw (--trust-floor)",
            ),
            (
                self.cfg.trust_floor.clone(),
                "the trust_floor anchored in .tenun-trust.json",
            ),
            (
                local
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                "the last trust tip this clone saw",
            ),
        ];
        for (f, what) in floors {
            let Some(f) = f else { continue };
            if !is_full_sha(&f) {
                bail!(
                    "{what} must be a full commit sha, not `{}` (finding R3-L3)",
                    super::clean_text(&f)
                );
            }
            let ok = match &self.tip {
                None => false,
                Some(t) => t == &f || self.git.is_ancestor(&f, t),
            };
            if !ok {
                bail!(
                    "{TRUST_REF} does not contain {} ({what}): the trust history was rolled back or not fetched, so a revocation may be missing. Fetch it (tenun trust fetch) or investigate",
                    &f[..f.len().min(12)]
                );
            }
        }
        if let (Some(t), Some(p)) = (&self.tip, seen_path(&self.repo_id)) {
            let _ = std::fs::create_dir_all(p.parent().unwrap());
            let _ = std::fs::write(p, t);
        }
        Ok(())
    }

    pub fn label_of(&self, k: &Key) -> String {
        super::clean_text(&self.label_of_raw(k))
    }

    fn label_of_raw(&self, k: &Key) -> String {
        if let Some(l) = self.root_labels.get(k).filter(|l| !l.is_empty()) {
            return l.clone();
        }
        if let Some(g) = self.repo.grants_to(k).last() {
            if !g.label.is_empty() {
                return g.label.to_string();
            }
        }
        format!("key {}", &hex(k)[..12])
    }

    /// Commit shas a revoke record keeps (`keep:` line of its message).
    pub fn revoke_keeps(&self, rev: &ChangeId) -> Vec<String> {
        self.repo
            .get(rev)
            .map(|c| parse_keeps(&c.body.msg))
            .unwrap_or_default()
    }

    /// Is the chain of `g` usable at `at`? Checks the chain (tenun-core),
    /// expiry of every link at `at.ms`, and revocation of every link with
    /// the `keep:` rule.
    pub fn chain_usable<'a>(
        &'a self,
        g: &OpRef,
        at: At,
    ) -> std::result::Result<Vec<&'a Grant>, String> {
        let ch = caps::chain(&self.repo, g, &self.roots)?;
        for link in &ch {
            if let Some(t) = link.not_after {
                if at.ms as u64 > t {
                    return Err(format!(
                        "grant {} expired {}",
                        short_grant(&link.id),
                        crate::perms::rel_time(t as i64, at.ms)
                    ));
                }
            }
            for r in caps::valid_revokes(&self.repo, &link.id, &self.roots) {
                let kept = at.commit.is_some_and(|sha| {
                    self.revoke_keeps(&r)
                        .iter()
                        .any(|k| k == sha || self.git.is_ancestor(sha, k))
                });
                if !kept {
                    return Err(format!("grant {} was revoked", short_grant(&link.id)));
                }
            }
        }
        Ok(ch)
    }

    /// May `key` change every path in `paths` at `at`? One grant must cover
    /// all of them (as in the Tenun store). Changing `.tenun-trust.json`
    /// needs a root.
    pub fn authorize(
        &self,
        key: &Key,
        paths: &[String],
        at: At,
    ) -> std::result::Result<Authority, String> {
        if self.roots.contains(key) {
            return Ok(Authority::Root {
                label: self.label_of(key),
            });
        }
        let who = self.label_of(key);
        if let Some(p) = paths.iter().find(|p| *p == CONFIG_FILE) {
            return Err(format!("{who} may not change {p}: only a root key may"));
        }
        let grants = self.repo.grants_to(key);
        if grants.is_empty() {
            return Err(format!(
                "{who} ({}) has no grant in this repository",
                short_key(key)
            ));
        }
        let mut first_err: Option<String> = None;
        let mut out_of_scope: Option<String> = None;
        for g in grants.iter().rev() {
            let ch = match self.chain_usable(&g.id, at) {
                Ok(ch) => ch,
                Err(e) => {
                    first_err.get_or_insert(e);
                    continue;
                }
            };
            if g.actions & WRITE == 0 {
                first_err
                    .get_or_insert(format!("grant {} does not allow write", short_grant(&g.id)));
                continue;
            }
            match paths.iter().find(|p| !caps::scope_covers(&g.scope, p)) {
                None => {
                    return Ok(Authority::Grant {
                        grant: g.id,
                        label: if g.label.is_empty() {
                            who
                        } else {
                            g.label.to_string()
                        },
                        scope: g.scope.to_vec(),
                        root: ch.last().unwrap().issuer,
                    })
                }
                Some(p) => {
                    out_of_scope.get_or_insert(format!(
                        "{who} may not change {p}: grant {} covers {}",
                        short_grant(&g.id),
                        caps::scope_list_display(&g.scope)
                    ));
                }
            }
        }
        Err(out_of_scope
            .or(first_err)
            .unwrap_or_else(|| format!("{who} is not authorized")))
    }

    // ------------------------------------------------------------ writing

    fn sign(&self, kp: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>, msg: String) -> Result<Change> {
        kp.try_sign_in(
            &self.repo_id,
            ChangeBody {
                author: kp.public(),
                deps,
                ops,
                msg,
            },
        )
        .map_err(crate::Error)
    }

    /// Sign a grant from `issuer` to `aud` and append it to the trust ref.
    #[allow(clippy::too_many_arguments)]
    pub fn grant(
        &mut self,
        issuer: &Keypair,
        aud: Key,
        label: &str,
        scope: &[String],
        actions: u8,
        not_after: Option<i64>,
        now: i64,
    ) -> Result<Arc<Change>> {
        let mut sc: Vec<String> = scope.iter().map(|s| caps::normalize_scope(s)).collect();
        sc.sort();
        sc.dedup();
        for s in &sc {
            tenun_core::path::validate_scope_entry(s).map_err(|e| {
                crate::Error(format!("bad scope `{}`: {e}", caps::scope_display(s)))
            })?;
        }
        if label.len() > 128 {
            bail!("label is longer than 128 bytes");
        }
        if has_control(label) {
            bail!("label has control or invisible characters");
        }
        let me = issuer.public();
        let not_after_u = not_after.map(|t| t.max(0) as u64);
        let proof = if self.roots.contains(&me) {
            None
        } else {
            // Find a grant to the issuer that allows delegating this.
            let mut found = None;
            for g in self.repo.grants_to(&me).iter().rev() {
                if g.actions & DELEGATE != 0
                    && actions & !g.actions == 0
                    && caps::scope_subset(&sc, &g.scope)
                    && (g.not_after.is_none()
                        || not_after_u.is_some_and(|t| t <= g.not_after.unwrap()))
                    && self
                        .chain_usable(
                            &g.id,
                            At {
                                ms: now,
                                commit: None,
                            },
                        )
                        .is_ok()
                {
                    found = Some(g.id);
                    break;
                }
            }
            match found {
                Some(p) => Some(p),
                None => bail!(
                    "{} is not a root and holds no usable grant with delegate covering {} (roots are in {CONFIG_FILE})",
                    self.label_of(&me),
                    caps::scope_list_display(&sc)
                ),
            }
        };
        let op = Op::Grant {
            aud,
            label: label.to_string(),
            scope: sc,
            actions,
            not_after: not_after_u,
            proof,
        };
        let deps = proof.map(|p| vec![p.change]).unwrap_or_default();
        let c = self.sign(
            issuer,
            deps,
            vec![op],
            format!("tenun-trust grant\nat: {now}\n"),
        )?;
        let errs = caps::meta_op_errors(&self.repo, &c, &self.roots, Some(now as u64));
        if let Some(e) = errs.first() {
            bail!("grant refused: {e}");
        }
        self.append(&c, &format!("grant {label}"))?;
        Ok(Arc::new(c))
    }

    /// Grants a target names: a grant id (or unique prefix of its change id),
    /// a public key, a key file, or an exact label.
    pub fn resolve_target(&self, target: &str) -> Result<Vec<OpRef>> {
        let t = target.trim();
        if let Ok(k) = sshkey::parse_public(t) {
            return Ok(self.repo.grants_to(&k).iter().map(|g| g.id).collect());
        }
        let p = Path::new(t);
        if p.is_file() {
            if let Ok(text) = std::fs::read_to_string(p) {
                let k = sshkey::parse_public(&text).or_else(|_| {
                    sshkey::parse_private_file(&text).map(|s| Keypair::from_seed(s).public())
                })?;
                return Ok(self.repo.grants_to(&k).iter().map(|g| g.id).collect());
            }
        }
        let (cid, op) = match t.split_once(':') {
            Some((c, o)) => (c, o.parse::<u16>().ok()),
            None => (t, None),
        };
        let by_id: Vec<OpRef> = self
            .repo
            .grants()
            .iter()
            .filter(|g| {
                cid.len() >= 6
                    && g.id.change.to_hex().starts_with(cid)
                    && op.is_none_or(|o| g.id.op == o)
            })
            .map(|g| g.id)
            .collect();
        if !by_id.is_empty() {
            return Ok(by_id);
        }
        let by_label: Vec<OpRef> = self
            .repo
            .grants()
            .iter()
            .filter(|g| &*g.label == t)
            .map(|g| g.id)
            .collect();
        if by_label.is_empty() {
            bail!("no grant matches `{t}` (give a grant id, a public key, a key file or an exact label)");
        }
        Ok(by_label)
    }

    /// Revoke grants (see [`Trust::resolve_target`]) as `revoker`. `keep` are
    /// commits whose history stays accepted (default: the caller passes the
    /// protected branch tips it has).
    pub fn revoke(
        &mut self,
        revoker: &Keypair,
        target: &str,
        keep: &[String],
        now: i64,
    ) -> Result<(Arc<Change>, Vec<OpRef>)> {
        let me = revoker.public();
        let ids = self.resolve_target(target)?;
        let mut ops = Vec::new();
        let mut deps = BTreeSet::new();
        let mut done = Vec::new();
        for g in ids {
            if !caps::revoke_valid(&self.repo, &me, &g, &self.roots) {
                continue;
            }
            if !caps::valid_revokes(&self.repo, &g, &self.roots).is_empty() {
                continue;
            }
            ops.push(Op::Revoke { grant: g });
            deps.insert(g.change);
            done.push(g);
        }
        if ops.is_empty() {
            bail!(
                "nothing to revoke for `{target}`: already revoked, or {} did not issue it and is not a root",
                self.label_of(&me)
            );
        }
        let mut msg = format!("tenun-trust revoke\nat: {now}\n");
        if !keep.is_empty() {
            msg.push_str(&format!("keep: {}\n", keep.join(" ")));
        }
        let c = self.sign(revoker, deps.into_iter().collect(), ops, msg)?;
        self.append(&c, &format!("revoke {target}"))?;
        Ok((Arc::new(c), done))
    }

    /// Write `c` to the trust ref (compare-and-swap on the tip) and index it.
    fn append(&mut self, c: &Change, what: &str) -> Result<()> {
        let tip = self.git.ref_sha(TRUST_REF);
        let mut entries: Vec<(String, String)> = match &tip {
            Some(t) => self.git.ls_tree(t)?,
            None => vec![],
        };
        let blob = self.git.hash_blob(&c.raw)?;
        let name = format!("records/{}", c.id.to_hex());
        entries.retain(|(n, _)| n != &name);
        entries.push((name, blob));
        let tree = write_tree(&self.git, &entries)?;
        let parents: Vec<String> = tip.iter().cloned().collect();
        let commit = self
            .git
            .commit_tree(&tree, &parents, &format!("tenun trust: {what}\n"))?;
        let old = tip.unwrap_or_else(|| super::gitx::ZERO_SHA.to_string());
        self.git
            .run(&["update-ref", "-m", "tenun trust", TRUST_REF, &commit, &old])?;
        self.tip = Some(commit);
        let arc = Arc::new(Change::decode(c.raw.clone()).map_err(|e| crate::Error(e.0.into()))?);
        self.repo.insert(arc);
        Ok(())
    }
}

/// Merge `other` (a ref or sha holding trust records) into `refs/tenun/trust`
/// by set union. Returns the number of records added.
pub fn merge_ref(git: &Git, other: &str) -> Result<usize> {
    let Some(theirs) = git.ref_sha(other) else {
        return Ok(0);
    };
    let ours = git.ref_sha(TRUST_REF);
    if ours.as_deref() == Some(theirs.as_str()) {
        return Ok(0);
    }
    if let Some(o) = &ours {
        if git.is_ancestor(&theirs, o) {
            return Ok(0);
        }
    }
    let mut entries: Vec<(String, String)> = match &ours {
        Some(o) => git.ls_tree(o)?,
        None => vec![],
    };
    let have: HashSet<String> = entries.iter().map(|(n, _)| n.clone()).collect();
    let mut added = 0;
    for (n, sha) in git.ls_tree(&theirs)? {
        if n.starts_with("records/") && !have.contains(&n) {
            entries.push((n, sha));
            added += 1;
        }
    }
    let new = match &ours {
        None => theirs.clone(),
        Some(o) if git.is_ancestor(o, &theirs) => theirs.clone(),
        Some(o) => {
            let tree = write_tree(git, &entries)?;
            git.commit_tree(&tree, &[o.clone(), theirs.clone()], "tenun trust: merge\n")?
        }
    };
    let old = ours.unwrap_or_else(|| super::gitx::ZERO_SHA.to_string());
    git.run(&[
        "update-ref",
        "-m",
        "tenun trust merge",
        TRUST_REF,
        &new,
        &old,
    ])?;
    Ok(added)
}

const README: &str = "Tenun trust records. Each file in records/ is one signed grant or\nrevoke (a Tenun change, format 2). Check them with `tenun grants`.\nRoot keys are in .tenun-trust.json on the protected branch.\n";

fn write_tree(git: &Git, entries: &[(String, String)]) -> Result<String> {
    // records/ subtree first, then the top tree.
    let mut recs: Vec<&(String, String)> = entries
        .iter()
        .filter(|(n, _)| n.starts_with("records/"))
        .collect();
    recs.sort();
    let mut sub = String::new();
    for (n, sha) in &recs {
        sub.push_str(&format!("100644 blob {sha}\t{}\n", &n["records/".len()..]));
    }
    let sub_sha = git.run_in(&["mktree"], sub.as_bytes())?;
    let readme = git.hash_blob(README.as_bytes())?;
    let top = format!("100644 blob {readme}\tREADME\n040000 tree {sub_sha}\trecords\n");
    git.run_in(&["mktree"], top.as_bytes())
}

/// Control characters (C0, DEL, C1, which includes ANSI escapes) in text
/// that Tenun prints (finding R3-M3).
pub fn has_control(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || tenun_core::path::is_invisible(c))
}

/// A full commit id: 40 (SHA-1) or 64 (SHA-256) lowercase hex digits.
pub fn is_full_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

pub fn parse_keeps(msg: &str) -> Vec<String> {
    msg.lines()
        .find_map(|l| l.strip_prefix("keep: "))
        .map(|r| {
            r.split_whitespace()
                .filter(|s| s.len() >= 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn short_grant(g: &OpRef) -> String {
    g.change.to_hex()[..10].to_string()
}

pub fn short_key(k: &Key) -> String {
    hex(&k[..6])
}
