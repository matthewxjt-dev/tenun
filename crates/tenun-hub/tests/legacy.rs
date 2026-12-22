//! Hub installs from before the rename from Weft to Tenun keep working:
//! `WEFT_*` variables are read when the `TENUN_*` ones are unset, and the
//! default data folder falls back to an existing `.weft-hub/`.

use std::process::Command;

use tenun_hub::compat::legacy_env_pairs;

const HUB: &str = env!("CARGO_BIN_EXE_tenun-hub");

fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn weft_env_vars_fill_unset_tenun_ones() {
    let env = pairs(&[
        ("WEFT_DATA", "/srv/old"),
        ("WEFT_LISTEN", "0.0.0.0:7878"),
        ("TENUN_LISTEN", "127.0.0.1:9"),
        ("WEFT_AUTH", "true"),
        ("TENUN_AUTH", ""),
        ("WEFT_EMPTY", " "),
        ("PATH", "/bin"),
    ]);
    assert_eq!(
        legacy_env_pairs(env),
        pairs(&[("TENUN_AUTH", "true"), ("TENUN_DATA", "/srv/old")])
    );
}

fn hub(dir: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> (String, String) {
    let mut c = Command::new(HUB);
    c.args(args).current_dir(dir);
    for (k, _) in
        std::env::vars().filter(|(k, _)| k.starts_with("TENUN_") || k.starts_with("WEFT_"))
    {
        c.env_remove(k);
    }
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "tenun-hub {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn weft_data_env_is_used_by_the_binary() {
    let t = tempfile_dir("env");
    let data = t.join("old-data");
    hub(
        &t,
        &["token", "create", "--label", "ci", "--all"],
        &[("WEFT_DATA", data.to_str().unwrap())],
    );
    assert!(data.join("tokens.json").exists(), "WEFT_DATA was ignored");
    assert!(!t.join(".tenun-hub").exists());
}

#[test]
fn default_data_folder_falls_back_to_weft_hub() {
    let t = tempfile_dir("dir");
    std::fs::create_dir_all(t.join(".weft-hub")).unwrap();
    let (_, err) = hub(&t, &["token", "create", "--label", "ci", "--all"], &[]);
    assert!(t.join(".weft-hub/tokens.json").exists());
    assert!(
        !t.join(".tenun-hub").exists(),
        "the fallback must not create .tenun-hub/"
    );
    assert!(err.contains("legacy .weft-hub/"), "{err}");
    let (list, _) = hub(&t, &["token", "list"], &[]);
    assert!(list.contains("ci"), "{list}");

    // A .tenun-hub/ folder wins.
    std::fs::create_dir_all(t.join(".tenun-hub")).unwrap();
    let (list, err) = hub(&t, &["token", "list"], &[]);
    assert!(!list.contains(" ci "), "{list}");
    assert!(!err.contains("legacy"), "{err}");
}

fn tempfile_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("tenun-hub-legacy-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
