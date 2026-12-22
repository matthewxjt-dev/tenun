//! Compatibility with installs from before the rename from Weft to Tenun:
//! `WEFT_*` environment variables and the `.weft-hub` default data folder.

use std::path::{Path, PathBuf};

/// Default `--data` folder.
pub const DEFAULT_DATA: &str = ".tenun-hub";
/// The default data folder before the rename. Used when it exists and the new one does not.
pub const LEGACY_DATA: &str = ".weft-hub";

/// For every `WEFT_<NAME>` variable whose `TENUN_<NAME>` is unset, set
/// `TENUN_<NAME>` to its value, so `WEFT_DATA`, `WEFT_LISTEN`, `WEFT_AUTH`,
/// `WEFT_BOOTSTRAP_TOKEN` and the rest keep working. Call it before any thread starts.
pub fn adopt_legacy_env() {
    for (k, v) in legacy_env_pairs(std::env::vars()) {
        std::env::set_var(k, v);
    }
}

/// The `(TENUN_<NAME>, value)` pairs [`adopt_legacy_env`] would set, given the environment.
pub fn legacy_env_pairs(vars: impl IntoIterator<Item = (String, String)>) -> Vec<(String, String)> {
    let vars: Vec<(String, String)> = vars.into_iter().collect();
    let has = |k: &str| vars.iter().any(|(n, v)| n == k && !v.trim().is_empty());
    let mut out: Vec<(String, String)> = vars
        .iter()
        .filter_map(|(k, v)| Some((format!("TENUN_{}", k.strip_prefix("WEFT_")?), v.clone())))
        .filter(|(k, v)| !v.trim().is_empty() && !has(k))
        .collect();
    out.sort();
    out
}

/// `data`, unless it is the default `.tenun-hub`, missing, while a legacy
/// `.weft-hub` exists next to it: then that folder (with a note on stderr).
pub fn data_dir(data: PathBuf) -> PathBuf {
    if data != Path::new(DEFAULT_DATA) || data.exists() {
        return data;
    }
    let legacy = PathBuf::from(LEGACY_DATA);
    if legacy.is_dir() {
        eprintln!("tenun-hub: note: using the legacy {LEGACY_DATA}/ data folder; rename it to {DEFAULT_DATA}/ when you like");
        return legacy;
    }
    data
}
