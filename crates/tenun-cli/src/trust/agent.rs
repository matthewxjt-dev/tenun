//! Agent keys that sign ordinary Git commits.
//!
//! `tenun agent new` makes an Ed25519 key outside the repository (mode 0600),
//! records a grant to it from a root (or a delegating agent) on the trust
//! ref, and points the worktree's Git at it with SSH signing:
//! `gpg.format=ssh`, `user.signingkey=<key file>`, `commit.gpgsign=true` and
//! `gpg.ssh.allowedSignersFile`, so `git log --show-signature` works with no
//! Tenun binary. The settings go in the worktree's own config
//! (`extensions.worktreeConfig`), so one clone can host several agents in
//! separate worktrees without them sharing a key.

use std::path::{Path, PathBuf};

use tenun_core::caps::Key;
use tenun_core::hash::hex;

use super::gitx::Git;
use super::sshkey;
use super::store::{self, Trust};
use crate::Result;

/// `claude #3` → `claude-3`.
pub fn slug(label: &str) -> String {
    let mut s = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_lowercase());
        } else if !s.ends_with('-') && !s.is_empty() {
            s.push('-');
        }
    }
    let s = s.trim_end_matches('-').to_string();
    if s.is_empty() {
        "agent".into()
    } else {
        s.chars().take(40).collect()
    }
}

/// The e-mail an agent commits as and its `allowed_signers` principal.
pub fn principal(label: &str, key: &Key) -> String {
    format!("{}.{}@agents.tenun.invalid", slug(label), hex(&key[..4]))
}

fn root_principal(label: &str, key: &Key) -> String {
    let l = label.trim();
    if l.contains('@') && !l.contains(char::is_whitespace) && !l.contains(',') {
        l.to_string()
    } else {
        format!("root.{}@tenun.invalid", hex(&key[..4]))
    }
}

/// `allowed_signers` for every root and every grant audience, so plain Git
/// can show which key signed what (`git log --show-signature`). Validity of
/// grants is not expressed here: that is what `tenun verify` checks.
pub fn allowed_signers(t: &Trust) -> String {
    let mut lines = Vec::new();
    for r in &t.cfg.roots {
        if let Ok(k) = sshkey::parse_public(&r.key) {
            lines.push(format!(
                "{} namespaces=\"git\" {}",
                root_principal(&r.label, &k),
                sshkey::public_line(&k, "")
            ));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for g in t.repo.grants() {
        if t.roots.contains(&g.aud) || !seen.insert(g.aud) {
            continue;
        }
        let label = t.label_of(&g.aud);
        lines.push(format!(
            "{} namespaces=\"git\" {}",
            principal(&label, &g.aud),
            sshkey::public_line(&g.aud, "")
        ));
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

/// Where the shared allowed-signers file lives: `<common git dir>/tenun/allowed_signers`.
pub fn signers_path(git: &Git) -> Result<PathBuf> {
    Ok(git.common_dir()?.join("tenun").join("allowed_signers"))
}

pub fn write_signers(t: &Trust) -> Result<PathBuf> {
    let p = signers_path(&t.git)?;
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, allowed_signers(t))?;
    Ok(p)
}

/// Point `wt`'s Git at `key_file`: SSH signing, every commit signed, the
/// agent's name and principal as the committer.
pub fn configure_signing(
    wt: &Git,
    key_file: &Path,
    label: &str,
    key: &Key,
    signers: &Path,
) -> Result<()> {
    wt.run(&["config", "extensions.worktreeConfig", "true"])?;
    let kf = key_file.display().to_string();
    let sf = signers.display().to_string();
    let email = principal(label, key);
    for (k, v) in [
        ("gpg.format", "ssh"),
        ("user.signingkey", kf.as_str()),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true"),
        ("gpg.ssh.allowedSignersFile", sf.as_str()),
        ("user.name", label),
        ("user.email", email.as_str()),
    ] {
        wt.run(&["config", "--worktree", k, v])?;
    }
    Ok(())
}

/// The directory for a new agent key: `$TENUN_HOME/agents/<slug>-<n>`.
pub fn new_key_dir(label: &str) -> Result<PathBuf> {
    let base = store::tenun_home()?.join("agents");
    let s = slug(label);
    for n in 0..10_000u32 {
        let d = if n == 0 {
            base.join(&s)
        } else {
            base.join(format!("{s}-{n}"))
        };
        if !d.join("id_ed25519").exists() {
            return Ok(d);
        }
    }
    crate::bail!("too many agent keys named {s}")
}
