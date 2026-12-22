//! Display names for keys in status, conflicts, log and Git exports (dogfood
//! on Engine, Oct 31: the owner key showed as `key 1a2b3c4d` everywhere).
//!
//! A key's label is, in order: the label of the newest grant naming it (what
//! the repository itself says), this replica's own identity label
//! (`tenun init --label`, `tenun key new --label`), then the label the hub
//! knows it by (registered or from a grant; cached in `.tenun/labels.json`
//! by `pull` and `sync`). Labels are display only: nothing is decided by them.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value as J;
use tenun_core::hash::{hex, unhex};
use tenun_core::Repo;

use crate::config::Config;
use crate::remote::Client;
use crate::store::{meta, short_key, Store};

pub type Key = [u8; 32];

/// Longest label kept from the hub.
const MAX_LABEL: usize = 128;

#[derive(Clone, Debug, Default)]
pub struct Labels {
    known: HashMap<Key, String>,
}

fn cache_path(root: &Path) -> std::path::PathBuf {
    meta(root).join("labels.json")
}

/// Printable, one line, bounded (labels come from other people's grants and hubs).
fn clean(s: &str) -> Option<String> {
    let t: String = s
        .chars()
        .filter(|c| !c.is_control() && !tenun_core::path::is_invisible(*c))
        .take(MAX_LABEL)
        .collect();
    let t = t.trim().to_string();
    (!t.is_empty()).then_some(t)
}

impl Labels {
    /// The cached hub labels plus this replica's own identity label.
    pub fn load(s: &Store) -> Labels {
        let mut known = read_cache(&s.root);
        if let Ok(cfg) = Config::load(&s.root) {
            if let Some(l) = cfg.identity.label.as_deref().and_then(clean) {
                known.insert(s.key.public(), l);
            }
        }
        Labels { known }
    }

    /// The label of `k`, if anything names it.
    pub fn name(&self, repo: &Repo, k: &Key) -> Option<String> {
        repo.grants_to(k)
            .last()
            .and_then(|g| clean(&g.label))
            .or_else(|| self.known.get(k).cloned())
    }

    /// `claude-code hq (key 1a2b3c4d)`, or `key 1a2b3c4d` without a label.
    pub fn who(&self, repo: &Repo, k: &Key) -> String {
        match self.name(repo, k) {
            Some(l) => format!("{l} (key {})", short_key(k)),
            None => format!("key {}", short_key(k)),
        }
    }

    /// Does any author of `repo` lack a label?
    pub fn missing_any(&self, repo: &Repo) -> bool {
        let mut seen = std::collections::HashSet::new();
        repo.changes()
            .map(|c| c.body.author)
            .filter(|a| seen.insert(*a))
            .any(|a| self.name(repo, &a).is_none())
    }
}

fn read_cache(root: &Path) -> HashMap<Key, String> {
    let Ok(b) = std::fs::read(cache_path(root)) else {
        return HashMap::new();
    };
    let Ok(J::Object(m)) = serde_json::from_slice::<J>(&b) else {
        return HashMap::new();
    };
    m.iter()
        .filter_map(|(k, v)| {
            let key: Key = unhex(k)?.try_into().ok()?;
            Some((key, clean(v.as_str()?)?))
        })
        .collect()
}

/// After a pull: when some author has no label yet, ask the hub for the labels
/// it knows (`GET .../agents`) and cache them. Best effort, never an error.
pub fn refresh_from_hub(s: &Store, c: &Client) {
    if !Labels::load(s).missing_any(&s.repo) {
        return;
    }
    let Ok(J::Array(agents)) = c.get_json("/agents") else {
        return;
    };
    let mut known = read_cache(&s.root);
    for a in &agents {
        let (Some(k), Some(l)) = (a["key"].as_str(), a["label"].as_str()) else {
            continue;
        };
        let Some(key) = unhex(k).and_then(|v| Key::try_from(v).ok()) else {
            continue;
        };
        // The hub's fallback name is not a label.
        if l.starts_with("key ") && l.len() <= 16 {
            continue;
        }
        if let Some(l) = clean(l) {
            known.insert(key, l);
        }
    }
    let m: serde_json::Map<String, J> = known
        .into_iter()
        .map(|(k, l)| (hex(&k), J::from(l)))
        .collect();
    let _ = std::fs::write(
        cache_path(&s.root),
        serde_json::to_vec_pretty(&J::Object(m)).unwrap_or_default(),
    );
}
