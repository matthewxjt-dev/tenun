//! Replicas and environments from before the rename from Weft to Tenun keep
//! working: a `.weft/` folder is used when `.tenun/` is missing (with one note),
//! `WEFT_*` variables are read when the `TENUN_*` ones are unset, and Git
//! exports carrying `Weft-*` trailers are still recognised.

use std::path::{Path, PathBuf};
use std::process::Command;

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

const SEED_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SEED_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// Runs `tenun` with a clean key/token environment plus `env`.
fn run_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (bool, String, String) {
    let mut c = Command::new(TENUN);
    c.args(args).current_dir(dir);
    for k in ["TENUN_KEY", "TENUN_TOKEN", "WEFT_KEY", "WEFT_TOKEN"] {
        c.env_remove(k);
    }
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn tenun_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (String, String) {
    let (ok, o, e) = run_env(dir, args, env);
    assert!(ok, "tenun {args:?} failed:\n{o}{e}");
    (o, e)
}

fn tenun(dir: &Path, args: &[&str]) -> (String, String) {
    tenun_env(dir, args, &[])
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn repo(root: &Path, name: &str) -> PathBuf {
    let d = root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    d
}

/// The public key `init` reports for a seed given in `TENUN_KEY`.
fn public_key_of(root: &Path, seed: &str) -> String {
    let d = root.join(format!("k-{}", &seed[..4]));
    std::fs::create_dir_all(&d).unwrap();
    let (o, _) = tenun_env(&d, &["init"], &[("TENUN_KEY", seed)]);
    o.split("key ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn legacy_weft_folder_is_used_when_tenun_folder_is_missing() {
    let t = tempfile::tempdir().unwrap();
    let d = repo(t.path(), "r");
    write(&d.join("billing.py"), "def charge(x):\n    return x\n");
    tenun(&d, &["commit", "-m", "add charge"]);
    let key = tenun(&d, &["whoami"]).0.lines().next().unwrap().to_string();
    // An existing repository made before the rename.
    std::fs::rename(d.join(".tenun"), d.join(".weft")).unwrap();

    let (log, err) = tenun(&d, &["log"]);
    assert!(log.contains("add charge"), "{log}");
    assert_eq!(
        err.matches("legacy .weft/ folder").count(),
        1,
        "say it once: {err}"
    );
    assert_eq!(
        tenun(&d, &["whoami"]).0.lines().next().unwrap(),
        key,
        "same key from .weft/key"
    );

    // Found from a subdirectory too, and new work lands in .weft/ (no second replica appears).
    write(&d.join("pkg/tax.py"), "def tax(x):\n    return x\n");
    let (c, _) = tenun(&d.join("pkg"), &["commit", "-m", "add tax"]);
    assert!(c.contains("change"), "{c}");
    assert!(
        !d.join(".tenun").exists(),
        "the fallback must not create .tenun/"
    );
    assert!(tenun(&d, &["log"]).0.contains("add tax"));

    // `init` refuses to put a second replica next to a legacy one.
    let (ok, _, e) = run_env(&d, &["init"], &[]);
    assert!(!ok && e.contains("already a tenun repository"), "{e}");

    // Once both exist, .tenun/ wins and nothing is said.
    std::fs::rename(d.join(".weft"), d.join(".tenun")).unwrap();
    let (_, err) = tenun(&d, &["log"]);
    assert!(!err.contains("legacy"), "{err}");
}

#[test]
fn legacy_weft_key_env_is_read_when_tenun_key_is_unset() {
    let t = tempfile::tempdir().unwrap();
    let (pk_a, pk_b) = (
        public_key_of(t.path(), SEED_A),
        public_key_of(t.path(), SEED_B),
    );
    let d = repo(t.path(), "r");
    let file_key = tenun(&d, &["whoami"]).0.lines().next().unwrap().to_string();
    assert_ne!(file_key, pk_a);

    let (o, _) = tenun_env(&d, &["whoami"], &[("WEFT_KEY", SEED_A)]);
    assert_eq!(
        o.lines().next().unwrap(),
        pk_a,
        "WEFT_KEY overrides .tenun/key when TENUN_KEY is unset"
    );
    let (o, _) = tenun_env(
        &d,
        &["whoami"],
        &[("WEFT_KEY", SEED_A), ("TENUN_KEY", SEED_B)],
    );
    assert_eq!(
        o.lines().next().unwrap(),
        pk_b,
        "TENUN_KEY wins over WEFT_KEY"
    );
    let (o, _) = tenun_env(
        &d,
        &["whoami"],
        &[("WEFT_KEY", SEED_A), ("TENUN_KEY", "  ")],
    );
    assert_eq!(
        o.lines().next().unwrap(),
        pk_a,
        "an empty TENUN_KEY counts as unset"
    );
}

#[test]
fn env_var_falls_back_to_the_weft_prefix() {
    // Unique names: tests in this binary run in parallel.
    std::env::set_var("WEFT_LEGACY_TEST_ONLY_OLD", "old");
    assert_eq!(
        tenun_cli::store::env_var("TENUN_LEGACY_TEST_ONLY_OLD").as_deref(),
        Some("old")
    );
    std::env::set_var("WEFT_LEGACY_TEST_BOTH", "old");
    std::env::set_var("TENUN_LEGACY_TEST_BOTH", "new");
    assert_eq!(
        tenun_cli::store::env_var("TENUN_LEGACY_TEST_BOTH").as_deref(),
        Some("new")
    );
    assert_eq!(tenun_cli::store::env_var("TENUN_LEGACY_TEST_NEITHER"), None);
    // The token lookup goes through the same function.
    assert_eq!(tenun_cli::remote::TOKEN_ENV, "TENUN_TOKEN");
}

#[test]
fn git_exports_with_weft_trailers_are_still_recognised() {
    let t = tempfile::tempdir().unwrap();
    let g = t.path().join("g");
    std::fs::create_dir_all(&g).unwrap();
    git(&g, &["init", "-q", "-b", "main"]);
    git(&g, &["config", "user.email", "owner@example.com"]);
    git(&g, &["config", "user.name", "Owner"]);
    write(&g.join("billing.py"), "def charge(x):\n    return x\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let d = repo(t.path(), "r");
    tenun(&d, &["git", "import", g.to_str().unwrap()]);
    tenun(&d, &["checkout"]);
    write(
        &d.join("billing.py"),
        "def charge(x):\n    return x\n\n\ndef refund(x):\n    return -x\n",
    );
    tenun(&d, &["commit", "-m", "add refund"]);
    git(&g, &["branch", "tenun/all", "main"]);
    tenun(
        &d,
        &[
            "git",
            "export",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    let msg = git(&g, &["log", "-1", "--format=%B", "tenun/all"]);
    assert!(
        msg.contains("Tenun-State: ") && msg.contains("Tenun-Heads: "),
        "{msg}"
    );

    // Rewrite the export as an older build wrote it. Amending also changes its
    // SHA, so the replica can recognise it only by the trailers.
    let old = msg.replace("Tenun-", "Weft-");
    git(&g, &["checkout", "-q", "tenun/all"]);
    git(&g, &["commit", "-q", "--amend", "-m", &old]);
    git(&g, &["checkout", "-q", "main"]);
    assert!(git(&g, &["log", "-1", "--format=%B", "tenun/all"]).contains("Weft-Heads: "));

    let n = tenun(&d, &["log", "-n", "1000"]).0.lines().count();
    let (r, _) = tenun(
        &d,
        &[
            "git",
            "import",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    assert!(
        r.contains("imported 0 commit") && r.contains("1 Tenun exports skipped"),
        "{r}"
    );
    assert_eq!(tenun(&d, &["log", "-n", "1000"]).0.lines().count(), n);

    // Exporting the same state again sees the legacy State trailer and writes nothing new.
    let tip = git(&g, &["rev-parse", "tenun/all"]);
    let (e, _) = tenun(
        &d,
        &[
            "git",
            "export",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    assert_eq!(git(&g, &["rev-parse", "tenun/all"]), tip, "{e}");
}

/// `.weftignore` (the ignore file's name before the rename) is still read in a
/// directory without a `.tenunignore`; where both exist, `.tenunignore` is used.
#[test]
fn weftignore_is_read_where_there_is_no_tenunignore() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("r");
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    write(&d.join("keep.txt"), "k\n");
    write(&d.join("old.log"), "x\n");
    write(&d.join(".weftignore"), "/old.log\n");
    write(&d.join("sub/new.tmp"), "x\n");
    write(&d.join("sub/old.log"), "x\n");
    write(&d.join("sub/.weftignore"), "*.log\n");
    write(&d.join("sub/.tenunignore"), "*.tmp\n");
    let (o, e) = tenun(&d, &["commit", "-m", "c"]);
    let out = o + &e;
    let (log, _) = tenun(&d, &["log", "-n", "20"]);
    assert!(
        out.contains("keep.txt") || log.contains("keep.txt"),
        "{out}{log}"
    );
    assert!(
        !out.contains(" old.log:") && !log.contains("added old.log"),
        "{out}{log}"
    );
    // sub/: .tenunignore wins, so *.tmp is ignored and its .weftignore is not read.
    assert!(
        !out.contains("new.tmp") && !log.contains("new.tmp"),
        "{out}{log}"
    );
    assert!(
        out.contains("sub/old.log") || log.contains("sub/old.log"),
        "{out}{log}"
    );
}
