//! Shared set-up for the trust tests: a temp Git repo, a private
//! TENUN_HOME, and helpers to run git and tenun in it.

#![allow(dead_code, clippy::new_without_default)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value as J;

pub const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

pub struct Env {
    pub tmp: tempfile::TempDir,
    pub home: PathBuf,
    pub repo: PathBuf,
}

pub fn clean(c: &mut Command, home: &Path) {
    c.env("TENUN_HOME", home)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .env("TENUN_ROOT_PASSPHRASE", "test root passphrase")
        .env("TENUN_ROOT_CONFIRM", "sign")
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE");
}

impl Env {
    pub fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("gitconfig"),
            "[user]\n\tname = Dana\n\temail = dana@acme.dev\n[init]\n\tdefaultBranch = main\n",
        )
        .unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join("api")).unwrap();
        std::fs::create_dir_all(repo.join("billing")).unwrap();
        std::fs::write(repo.join("api/routes.py"), "def routes():\n    return []\n").unwrap();
        std::fs::write(
            repo.join("billing/charge.py"),
            "def charge():\n    return 0\n",
        )
        .unwrap();
        let e = Env { tmp, home, repo };
        e.git(&e.repo, &["init", "-q"]);
        e.git(&e.repo, &["add", "."]);
        e.git(&e.repo, &["commit", "-q", "-m", "initial"]);
        e
    }

    pub fn path(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    pub fn run(&self, dir: &Path, prog: &str, args: &[&str], stdin: Option<&str>) -> Output {
        let mut c = Command::new(prog);
        c.args(args).current_dir(dir);
        clean(&mut c, &self.home);
        c.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        if let Some(s) = stdin {
            use std::io::Write;
            ch.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        }
        ch.wait_with_output().unwrap()
    }

    pub fn git_full(&self, dir: &Path, args: &[&str]) -> (bool, String, String) {
        let o = self.run(dir, "git", args, None);
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    pub fn git(&self, dir: &Path, args: &[&str]) -> String {
        let (ok, o, e) = self.git_full(dir, args);
        assert!(ok, "git {args:?}: {o}{e}");
        o.trim().to_string()
    }

    pub fn tenun_full(&self, dir: &Path, args: &[&str]) -> (i32, String, String) {
        let o = self.run(dir, TENUN, args, None);
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    pub fn tenun(&self, dir: &Path, args: &[&str]) -> String {
        let (code, o, e) = self.tenun_full(dir, args);
        assert_eq!(code, 0, "tenun {args:?}: {o}{e}");
        o
    }

    /// `trust init` + commit the config on main.
    pub fn init_trust(&self) {
        self.tenun(&self.repo, &["trust", "init"]);
        self.tenun(&self.repo, &["trust", "commit", "-m", "Set up Tenun trust"]);
    }

    /// A new agent in its own worktree.
    pub fn agent(&self, label: &str, scope: &str, extra: &[&str]) -> PathBuf {
        let wt = self.path(&format!("wt-{}", label.replace([' ', '#'], "")));
        let ws = wt.display().to_string();
        let mut args = vec![
            "agent",
            "new",
            "--label",
            label,
            "--scope",
            scope,
            "--worktree",
            &ws,
        ];
        args.extend_from_slice(extra);
        self.tenun(&self.repo, &args);
        wt
    }

    pub fn write(&self, dir: &Path, rel: &str, text: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    /// Edit + commit; returns (committed?, stderr).
    pub fn commit(&self, dir: &Path, rel: &str, text: &str, extra: &[&str]) -> (bool, String) {
        self.write(dir, rel, text);
        self.git(dir, &["add", "-A"]);
        let mut args = vec!["commit", "-q", "-m"];
        let msg = format!("edit {rel}");
        args.push(&msg);
        args.extend_from_slice(extra);
        let (ok, o, e) = self.git_full(dir, &args);
        (ok, format!("{o}{e}"))
    }

    pub fn verify(&self, dir: &Path, range: &str, extra: &[&str]) -> (i32, J) {
        let mut args = vec!["verify", range, "--json"];
        args.extend_from_slice(extra);
        let (code, o, e) = self.tenun_full(dir, &args);
        let j: J = serde_json::from_str(&o).unwrap_or_else(|_| panic!("verify json: {o}{e}"));
        (code, j)
    }
}

pub fn statuses(j: &J) -> Vec<String> {
    j["commits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["status"].as_str().unwrap().to_string())
        .collect()
}

pub fn now_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
