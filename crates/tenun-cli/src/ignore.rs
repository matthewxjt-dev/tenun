//! Which working-tree files Tenun skips: built-in defaults, then `.gitignore`
//! and `.tenunignore` files (in that order, so `.tenunignore` wins), each
//! applying to its own directory and below. A directory without a
//! `.tenunignore` still has its `.weftignore` read (the name before Oct 2026).
//!
//! Syntax is the common subset of gitignore: `#` comments, blank lines,
//! `*`, `?`, `[abc]`, `**`, a trailing `/` for directories only, a leading or
//! middle `/` to anchor a pattern to its file's directory, and `!` to
//! re-include. As in Git, a file inside an ignored directory can't be
//! re-included (the directory isn't read).
//!
//! Whatever the ignore files say, repository folders (`.git`, `.tenun`,
//! `.weft`, in any letter case) are never read: the scanner checks every name
//! with [`tenun_core::path::is_reserved_segment`] before any rule applies.
//!
//! Environment files (`.env`, `.env.*`, see [`is_secret_name`]) usually hold
//! secrets. Ignore files are versioned, so anyone who can write to the
//! repository can change them: a `!.env` in a `.gitignore` or `.tenunignore`
//! does not re-include them (review 2, H3). Only the local, never-versioned
//! override `.tenun/ignore` ([`LOCAL_IGNORE_FILE`]) can.

/// Tenun's own ignore file.
pub const IGNORE_FILE: &str = ".tenunignore";
/// Its name before the rename from Weft; read where there is no [`IGNORE_FILE`].
pub const LEGACY_IGNORE_FILE: &str = ".weftignore";

/// Local ignore rules of one replica (inside `.tenun/`, so never versioned or
/// synced). The only place that can re-include environment files.
pub const LOCAL_IGNORE_FILE: &str = ".tenun/ignore";

/// A file that usually holds secrets: `.env` or `.env.<anything>` (except
/// templates: `.env.example`, `.env.sample`, `.env.template`, `.env.dist`),
/// `.envrc`, `.netrc` / `_netrc`, `.pypirc`, and SSH private keys (`id_rsa`,
/// `id_dsa`, `id_ecdsa`, `id_ed25519`). Matched on the name as a
/// case-insensitive disk sees it (review 2 round 2, R2-H1: `.ENV`, `.env.`
/// and `.env ` are `.env` on macOS and Windows).
pub fn is_secret_name(name: &str) -> bool {
    let n = tenun_core::path::folded(name);
    if matches!(
        n.as_str(),
        ".env"
            | ".envrc"
            | ".netrc"
            | "_netrc"
            | ".pypirc"
            | "id_rsa"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
            | "id_mldsa44_ed25519"
    ) {
        return true;
    }
    let Some(rest) = n.strip_prefix(".env.") else {
        return false;
    };
    !rest.is_empty()
        && ![".example", ".sample", ".template", ".dist"]
            .iter()
            .any(|t| n.ends_with(t))
}

/// Always skipped, whatever the ignore files say.
pub const ALWAYS: &[&str] = &[".git", ".tenun", ".weft"];

/// Skipped unless an ignore file re-includes them with `!`. Environment files
/// (`.env`, `.env.*`) usually hold secrets, so they are skipped too.
pub const DEFAULTS: &[&str] = &[
    "target/",
    "node_modules/",
    ".build/",
    "DerivedData/",
    "build/",
    "dist/",
    "vendor/",
    "xcuserdata/",
    "__pycache__/",
    ".DS_Store",
    "*.xcuserstate",
    ".env",
    ".env.*",
];

/// Default-ignored directories that may hold real source, so the scanner says
/// it skipped them (the others are always build output or caches).
pub const NOTED: &[&str] = &["target", "build", "dist", "vendor"];

#[derive(Clone, Debug)]
struct Rule {
    /// Directory (repo-relative, no trailing slash, "" for the root) the rule came from.
    base: String,
    pat: String,
    negate: bool,
    dir_only: bool,
    /// Match against the path relative to `base` (else against the file name).
    anchored: bool,
    /// A built-in default rather than a line of an ignore file.
    builtin: bool,
    /// From [`LOCAL_IGNORE_FILE`] (this replica only).
    local: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Ignore {
    rules: Vec<Rule>,
}

impl Ignore {
    pub fn with_defaults() -> Ignore {
        let mut ig = Ignore::default();
        for p in DEFAULTS {
            ig.add_line("", p);
        }
        for r in &mut ig.rules {
            r.builtin = true;
        }
        ig
    }

    /// [`Ignore::with_defaults`] plus the replica's local rules
    /// ([`LOCAL_IGNORE_FILE`] under `root`), which alone may re-include
    /// environment files.
    pub fn for_tree(root: &std::path::Path) -> Ignore {
        let mut ig = Ignore::with_defaults();
        let p = root.join(LOCAL_IGNORE_FILE);
        let text = std::fs::symlink_metadata(&p)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| std::fs::read_to_string(&p).ok());
        if let Some(t) = text {
            let n = ig.rules.len();
            ig.add_file("", &t);
            for r in &mut ig.rules[n..] {
                r.local = true;
            }
        }
        ig
    }

    /// Is `rel` an environment file that this replica has not allowed
    /// locally? Such a file is never read, committed or written by checkout,
    /// whatever versioned ignore files say.
    pub fn secret_blocked(&self, rel: &str) -> bool {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        is_secret_name(name) && !self.locally_allowed(rel, name)
    }

    /// Has this replica allowed secrets in `rel` (`!name` in [`LOCAL_IGNORE_FILE`])?
    pub fn secrets_allowed(&self, rel: &str) -> bool {
        self.locally_allowed(rel, rel.rsplit('/').next().unwrap_or(rel))
    }

    fn locally_allowed(&self, rel: &str, name: &str) -> bool {
        let mut allowed = false;
        for r in self.rules.iter().filter(|r| r.local && !r.dir_only) {
            let hit = if r.anchored {
                glob(r.pat.as_bytes(), rel.as_bytes())
            } else {
                glob(r.pat.as_bytes(), name.as_bytes())
            };
            if hit {
                allowed = r.negate;
            }
        }
        allowed
    }

    /// Add the lines of an ignore file found in directory `base`.
    pub fn add_file(&mut self, base: &str, text: &str) {
        for line in text.lines() {
            self.add_line(base, line);
        }
    }

    pub fn add_line(&mut self, base: &str, line: &str) {
        let line = line.trim_end_matches('\r');
        // Trailing spaces are ignored unless escaped.
        let mut line = line.to_string();
        while line.ends_with(' ') && !line.ends_with("\\ ") {
            line.pop();
        }
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        let (negate, mut p) = match line.strip_prefix('!') {
            Some(r) => (true, r.to_string()),
            None => (
                false,
                line.strip_prefix('\\').map(str::to_string).unwrap_or(line),
            ),
        };
        let dir_only = p.ends_with('/');
        if dir_only {
            p.pop();
        }
        if p.is_empty() {
            return;
        }
        let anchored = p.contains('/');
        let p = p.strip_prefix('/').unwrap_or(&p).to_string();
        self.rules.push(Rule {
            base: base.to_string(),
            pat: p,
            negate,
            dir_only,
            anchored,
            builtin: false,
            local: false,
        });
    }

    /// Is the repo-relative path `rel` ignored?
    pub fn ignored(&self, rel: &str, is_dir: bool) -> bool {
        self.why(rel, is_dir).is_some()
    }

    /// `Some(true)` if ignored only by a built-in default, `Some(false)` if by
    /// an ignore file (or always), `None` if not ignored.
    pub fn why(&self, rel: &str, is_dir: bool) -> Option<bool> {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        if ALWAYS.contains(&name) {
            return Some(false);
        }
        let mut out = None;
        for r in &self.rules {
            if r.dir_only && !is_dir {
                continue;
            }
            let sub = if r.base.is_empty() {
                rel
            } else {
                match rel.strip_prefix(&r.base).and_then(|s| s.strip_prefix('/')) {
                    Some(s) => s,
                    None => continue,
                }
            };
            let hit = if r.anchored {
                glob(r.pat.as_bytes(), sub.as_bytes())
            } else {
                glob(r.pat.as_bytes(), name.as_bytes())
            };
            if hit {
                out = (!r.negate).then_some(r.builtin);
            }
        }
        if out.is_none() && !is_dir && self.secret_blocked(rel) {
            return Some(true);
        }
        out
    }
}

/// Glob match: `*` and `?` stop at `/`, `**` crosses directories, `[...]` classes.
pub fn glob(p: &[u8], s: &[u8]) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if p.starts_with(b"**") {
        let rest = &p[2..];
        // `**/x`: zero or more directories.
        if let Some(r) = rest.strip_prefix(b"/") {
            if glob(r, s) {
                return true;
            }
            return (0..s.len()).any(|i| s[i] == b'/' && glob(r, &s[i + 1..]));
        }
        // Trailing or other `**`: anything.
        return (0..=s.len()).any(|i| glob(rest, &s[i..]));
    }
    match p[0] {
        b'*' => (0..=s.len())
            .take_while(|&i| i == 0 || s[i - 1] != b'/')
            .any(|i| glob(&p[1..], &s[i..])),
        b'?' => !s.is_empty() && s[0] != b'/' && glob(&p[1..], &s[1..]),
        b'[' => {
            let Some(close) = p[1..].iter().position(|c| *c == b']').map(|i| i + 1) else {
                return !s.is_empty() && s[0] == b'[' && glob(&p[1..], &s[1..]);
            };
            if s.is_empty() || s[0] == b'/' {
                return false;
            }
            let mut set = &p[1..close];
            let neg = matches!(set.first(), Some(b'!') | Some(b'^'));
            if neg {
                set = &set[1..];
            }
            let c = s[0];
            let mut hit = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == b'-' {
                    hit |= set[i] <= c && c <= set[i + 2];
                    i += 3;
                } else {
                    hit |= set[i] == c;
                    i += 1;
                }
            }
            hit != neg && glob(&p[close + 1..], &s[1..])
        }
        b'\\' if p.len() > 1 => !s.is_empty() && s[0] == p[1] && glob(&p[2..], &s[1..]),
        c => !s.is_empty() && s[0] == c && glob(&p[1..], &s[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob(b"*.png", b"icon.png"));
        assert!(!glob(b"*.png", b"a/icon.png"));
        assert!(glob(b"**/x", b"x") && glob(b"**/x", b"a/b/x"));
        assert!(glob(b"a/**", b"a/b/c") && glob(b"a/**/b", b"a/b") && glob(b"a/**/b", b"a/x/y/b"));
        assert!(glob(b"[ab]?.txt", b"bz.txt") && !glob(b"[!ab]?.txt", b"bz.txt"));
        assert!(glob(b"file[0-9]", b"file7"));
    }

    #[test]
    fn rules() {
        let mut ig = Ignore::with_defaults();
        ig.add_file("", "*.log\n!keep.log\n/secret\ndocs/*.tmp\n# comment\n\n");
        ig.add_file("sub", "local.txt\n/only-here\n");
        assert!(ig.ignored(".git", true) && ig.ignored("a/.weft", true));
        assert!(ig.ignored("build", true) && !ig.ignored("build", false));
        assert!(ig.ignored("x/node_modules", true) && ig.ignored("a/.DS_Store", false));
        assert!(ig.ignored("App.xcodeproj/project.xcworkspace/xcuserdata", true));
        assert!(ig.ignored("a/UserInterfaceState.xcuserstate", false));
        assert!(ig.ignored("a/b.log", false) && !ig.ignored("a/keep.log", false));
        assert!(ig.ignored("secret", false) && !ig.ignored("a/secret", false));
        assert!(ig.ignored("docs/x.tmp", false) && !ig.ignored("docs/a/x.tmp", false));
        assert!(
            ig.ignored("sub/local.txt", false)
                && ig.ignored("sub/deep/local.txt", false)
                && !ig.ignored("local.txt", false)
        );
        assert!(ig.ignored("sub/only-here", false) && !ig.ignored("sub/deep/only-here", false));
        assert_eq!(ig.why("build", true), Some(true));
        assert_eq!(ig.why("a/b.log", false), Some(false));
        let mut ig = Ignore::with_defaults();
        ig.add_file("", "!build/\n");
        assert!(!ig.ignored("build", true));
    }

    #[test]
    fn versioned_files_cannot_re_include_secrets() {
        let mut ig = Ignore::with_defaults();
        ig.add_file("", "!.env\n!.env.*\n!*\n");
        ig.add_file("sub", "!.env.local\n");
        for p in [".env", ".env.production", "sub/.env.local", "a/.env"] {
            assert!(ig.ignored(p, false), "{p}");
            assert!(ig.secret_blocked(p), "{p}");
        }
        // Case and trailing-dot/space variants are the same file on macOS and Windows.
        for p in [
            ".ENV",
            ".Env.local",
            ".env.",
            ".env ",
            "a/.ENV.PRODUCTION",
            ".envrc",
            "id_ed25519",
            ".NETRC",
        ] {
            assert!(ig.ignored(p, false), "{p}");
            assert!(ig.secret_blocked(p), "{p}");
        }
        // Templates are not secrets: a versioned file may still re-include them.
        assert!(!ig.ignored(".env.example", false));
        assert!(!ig.secret_blocked(".env.example"));
        // The local override can.
        let d = std::env::temp_dir().join(format!("tenun-ign-{}", std::process::id()));
        std::fs::create_dir_all(d.join(".tenun")).unwrap();
        std::fs::write(d.join(LOCAL_IGNORE_FILE), "!.env\n").unwrap();
        let mut ig = Ignore::for_tree(&d);
        ig.add_file("", "!.env\n");
        assert!(!ig.ignored(".env", false) && !ig.secret_blocked(".env"));
        assert!(ig.ignored(".env.production", false));
        std::fs::remove_dir_all(&d).ok();
    }
}
