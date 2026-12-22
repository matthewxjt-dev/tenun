//! `.tenun/config`: a small JSON file with this replica's identity metadata and
//! its hub remotes.
//!
//! ```json
//! { "identity": { "label": "claude-code #1", "kind": "agent" },
//!   "default_remote": "hub",
//!   "remotes": { "hub": { "url": "http://127.0.0.1:7878", "repo": "acme/payments", "token": null } },
//!   "roots": ["<64 hex>"] }
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::store::meta;
use crate::{bail, Result};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `agent`, `human`, `ci` or `bridge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Who `tenun git export` / `git sync` commit as (`tenun git identity`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteCfg {
    /// Hub base URL, e.g. `https://hub.example.com` (no `/api`).
    pub url: String,
    /// Repository name on the hub, e.g. `acme/payments`.
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The token's label as the hub reported it at `remote add` (`/api/whoami`);
    /// clients warn when a hub answers with another one (wrong hub on that port?).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_label: Option<String>,
    /// The hub's id (`/api/health` `hub_id`, its key) at `remote add`; clients
    /// warn when the URL answers with another hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_id: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    #[serde(default)]
    pub identity: Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_remote: Option<String>,
    #[serde(default)]
    pub remotes: BTreeMap<String, RemoteCfg>,
    /// Trusted root keys (hex) for `Delegated` views.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    /// Largest file (bytes) versioned from the working tree; default 10 MiB, at most 12 MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_size: Option<u64>,
    /// The Git author and committer of exports (default: the Git repository's
    /// `user.name` / `user.email`, else this replica's identity label).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitIdentity>,
}

pub const KINDS: [&str; 4] = ["agent", "human", "ci", "bridge"];

fn path(root: &Path) -> PathBuf {
    meta(root).join("config")
}

impl Config {
    pub fn load(root: &Path) -> Result<Config> {
        match fs::read_to_string(path(root)) {
            Ok(s) if !s.trim().is_empty() => {
                serde_json::from_str(&s).map_err(|e| format!(".tenun/config: {e}").into())
            }
            _ => Ok(Config::default()),
        }
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let s = serde_json::to_string_pretty(self).expect("config serializes");
        // Holds hub tokens: owner-only (finding M3).
        crate::safefs::write_private(&path(root), (s + "\n").as_bytes())?;
        Ok(())
    }

    /// The remote called `name`, or the default one.
    pub fn remote(&self, name: Option<&str>) -> Result<(String, RemoteCfg)> {
        let name = match name {
            Some(n) => n.to_string(),
            None => match (&self.default_remote, self.remotes.len()) {
                (Some(d), _) => d.clone(),
                (None, 1) => self.remotes.keys().next().unwrap().clone(),
                (None, 0) => {
                    bail!("no remotes configured (run `tenun remote add <name> <url> <repo>`)")
                }
                (None, _) => bail!(
                    "several remotes configured; name one ({})",
                    self.remotes.keys().cloned().collect::<Vec<_>>().join(", ")
                ),
            },
        };
        match self.remotes.get(&name) {
            Some(r) => Ok((name, r.clone())),
            None => bail!("no remote named `{name}` (see `tenun remote list`)"),
        }
    }
}

pub fn check_kind(kind: &str) -> Result<()> {
    if KINDS.contains(&kind) {
        Ok(())
    } else {
        bail!("kind must be one of {}", KINDS.join(", "))
    }
}
