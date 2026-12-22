//! Module paths: the one place that decides what a file path inside a change
//! may look like (security finding C1).
//!
//! A module path names a file relative to the root of a working tree. Every
//! replica (hub, CLI, Git bridge) checks it when a change is decoded, so a
//! change carrying any other path is not a valid change anywhere. The writers
//! check it again before touching the disk (defence in depth).
//!
//! A valid module path:
//! * is non-empty UTF-8 of at most [`MAX_PATH`] bytes, in Unicode NFC;
//! * uses `/` as the only separator: no leading `/`, no `\`, no `:` (drive
//!   letters, NTFS streams), no empty, `.` or `..` segment;
//! * has no control characters (C0, DEL, C1, so no NUL and no newline) and no
//!   invisible or direction-changing characters (zero-width joiners, bidi
//!   overrides, byte-order mark), which some file systems ignore;
//! * has no segment longer than [`MAX_SEGMENT`] bytes;
//! * has no segment that names a repository folder: `.git`, `.tenun` or
//!   `.weft`, compared case-insensitively and ignoring trailing dots and
//!   spaces (Windows) plus the 8.3 alias `git~1`.

use unicode_normalization::{is_nfc_quick, IsNormalized};

/// Longest module path, in bytes.
pub const MAX_PATH: usize = 1024;
/// Longest single path segment, in bytes (common file-system limit).
pub const MAX_SEGMENT: usize = 255;

/// Folder names a module path may never contain (lowercase).
const RESERVED: &[&str] = &[".git", ".tenun", ".weft", "git~1"];

/// Why a path was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathError(pub &'static str);

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

fn bad_char(c: char) -> Option<&'static str> {
    if c.is_control() {
        return Some("control character");
    }
    match c {
        '\\' => Some("backslash"),
        ':' => Some("colon"),
        c if is_invisible(c) => Some("invisible or formatting character"),
        _ => None,
    }
}

/// Invisible or formatting characters that HFS+, APFS or NTFS may ignore or
/// that change how text reads on screen (bidi controls, zero-width marks,
/// fillers, variation selectors, tags).
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{034f}'
        | '\u{061c}'
        | '\u{115f}'
        | '\u{1160}'
        | '\u{17b4}'
        | '\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{fff8}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}')
}

/// A segment as a case-insensitive file system with Windows rules sees it:
/// trailing dots and spaces dropped, Unicode lowercase, NFC.
pub fn folded(seg: &str) -> String {
    nfc(&seg.trim_end_matches(['.', ' ']).to_lowercase())
}

fn check_segment(seg: &str) -> Result<(), PathError> {
    if seg.is_empty() {
        return Err(PathError(
            "empty path segment (`//` or a leading or trailing `/`)",
        ));
    }
    if seg == "." || seg == ".." {
        return Err(PathError("`.` or `..` path segment"));
    }
    if seg.len() > MAX_SEGMENT {
        return Err(PathError("path segment too long"));
    }
    let f = folded(seg);
    if RESERVED.contains(&f.as_str()) {
        return Err(PathError(
            "path names a repository folder (.git, .tenun or .weft)",
        ));
    }
    if f.is_empty() {
        return Err(PathError("path segment of only dots and spaces"));
    }
    Ok(())
}

fn check_chars(p: &str) -> Result<(), PathError> {
    if let Some(why) = p.chars().find_map(bad_char) {
        return Err(PathError(why));
    }
    if !p.is_ascii()
        && is_nfc_quick(p.chars()) != IsNormalized::Yes
        && !unicode_normalization::is_nfc(p)
    {
        return Err(PathError("path is not in Unicode NFC form"));
    }
    Ok(())
}

/// Check a module path (see the module docs).
pub fn validate(p: &str) -> Result<(), PathError> {
    if p.is_empty() {
        return Err(PathError("empty path"));
    }
    if p.len() > MAX_PATH {
        return Err(PathError("path too long"));
    }
    if p.starts_with('/') {
        return Err(PathError("absolute path"));
    }
    check_chars(p)?;
    p.split('/').try_for_each(check_segment)
}

pub fn is_valid(p: &str) -> bool {
    validate(p).is_ok()
}

/// Does this one segment name a repository folder (`.git`, `.tenun`, `.weft`,
/// any case, Windows trailing dots and spaces, `git~1`)?
pub fn is_reserved_segment(seg: &str) -> bool {
    RESERVED.contains(&folded(seg).as_str())
}

/// Check a grant scope prefix: `""` (everything), a directory (`billing/`),
/// a file (`api/routes.py`) or a name prefix inside a directory
/// (`billing/core_`). Every complete segment follows the module path rules;
/// the last, partial one only may not be `.` or `..` and follows the
/// character rules.
pub fn validate_prefix(p: &str) -> Result<(), PathError> {
    if p.is_empty() {
        return Ok(());
    }
    if p.len() > MAX_PATH {
        return Err(PathError("scope prefix too long"));
    }
    if p.starts_with('/') {
        return Err(PathError("absolute scope prefix"));
    }
    check_chars(p)?;
    let (dirs, tail) = match p.rsplit_once('/') {
        Some((d, t)) => (Some(d), t),
        None => (None, p),
    };
    if let Some(d) = dirs {
        d.split('/').try_for_each(check_segment)?;
    }
    if tail == "." || tail == ".." {
        return Err(PathError("`.` or `..` in scope prefix"));
    }
    if tail.len() > MAX_SEGMENT {
        return Err(PathError("path segment too long"));
    }
    Ok(())
}

/// Marks an exact-file scope entry (replay rules 3): `file:README.md` covers
/// `README.md` and nothing else. Entries recorded before rules 3 never hold a
/// `:` (every decoder refused it in a scope prefix), so their meaning, a
/// prefix, is unchanged when they are replayed.
pub const EXACT_FILE: &str = "file:";

/// Check one grant scope entry: an exact file (`file:<module path>`) or a
/// prefix ([`validate_prefix`]).
pub fn validate_scope_entry(p: &str) -> Result<(), PathError> {
    match p.strip_prefix(EXACT_FILE) {
        Some(f) => validate(f),
        None => validate_prefix(p),
    }
}

/// Does scope entry `entry` cover module path `path`? An exact-file entry
/// covers exactly that path; any other entry is a prefix ([`prefix_covers`]).
pub fn scope_entry_covers(entry: &str, path: &str) -> bool {
    match entry.strip_prefix(EXACT_FILE) {
        Some(f) => validate(path).is_ok() && validate(f).is_ok() && f == path,
        None => prefix_covers(entry, path),
    }
}

/// Does scope prefix `prefix` cover module path `path`? Compared segment by
/// segment: every complete segment of the prefix must equal the path's
/// segment at that position, and a trailing partial segment must be a
/// prefix of the path's next segment. Invalid paths and prefixes cover nothing.
pub fn prefix_covers(prefix: &str, path: &str) -> bool {
    if validate(path).is_err() || validate_prefix(prefix).is_err() {
        return false;
    }
    if prefix.is_empty() {
        return true;
    }
    let mut ps = path.split('/');
    let (dirs, tail) = match prefix.rsplit_once('/') {
        Some((d, t)) => (Some(d), t),
        None => (None, prefix),
    };
    if let Some(d) = dirs {
        for seg in d.split('/') {
            if ps.next() != Some(seg) {
                return false;
            }
        }
    }
    if tail.is_empty() {
        // `billing/`: anything below the directory (but not the directory name itself).
        return ps.next().is_some();
    }
    ps.next().is_some_and(|s| s.starts_with(tail))
}

/// `s` in Unicode NFC (file names read back from HFS+ come decomposed).
pub fn nfc(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    if s.is_ascii() {
        s.to_string()
    } else {
        s.nfc().collect()
    }
}

/// The key two module paths collide under on a case-insensitive file system
/// (APFS, NTFS defaults): case-folded per segment, trailing dots and spaces dropped.
pub fn fold_key(p: &str) -> String {
    p.split('/').map(folded).collect::<Vec<_>>().join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_paths() {
        for p in [
            "a.py",
            "billing/core.py",
            "src/lib/x.rs",
            "docs/ünïcode.md",
            ".github/workflows/ci.yml",
            "a..b.py",
            "x/.env.example",
        ] {
            assert!(is_valid(p), "{p}");
        }
    }

    #[test]
    fn rejects_traversal_and_injection() {
        for p in [
            "",
            "/etc/passwd.py",
            "billing/../api/routes.py",
            "../x.py",
            "./x.py",
            "a//b.py",
            "a/",
            "a\\b.py",
            "C:/x.py",
            "c:x.py",
            "a\0.py",
            "billing/a.py\ndata 2\nx\nM 100644 inline .github/workflows/pwn.yml",
            "a\r.py",
            ".git/hooks/pre-commit.sh",
            ".GIT/config.py",
            "x/.git/y.py",
            ".git./y.py",
            ".git /y.py",
            "GIT~1/y.py",
            ".tenun/key.py",
            ".Tenun/changes.py",
            ".weft/key.py",
            "a/\u{200c}.git/x.py",
            ".g\u{200c}it/x.py",
            "e\u{301}.py", // decomposed é: not NFC
            "\u{202e}yp.exe",
            "...",
        ] {
            assert!(!is_valid(p), "{p:?} should be invalid");
        }
        assert!(!is_valid(&"a/".repeat(600)));
        assert!(!is_valid(&format!("{}.py", "a".repeat(300))));
    }

    #[test]
    fn prefix_is_component_wise() {
        assert!(prefix_covers("", "x.py"));
        assert!(prefix_covers("billing/", "billing/core.py"));
        assert!(prefix_covers("billing/", "billing/sub/x.py"));
        assert!(!prefix_covers("billing/", "billing_old/x.py"));
        assert!(!prefix_covers("billing/", "billing/../api/routes.py"));
        assert!(prefix_covers("billing/core_", "billing/core_x.py"));
        assert!(!prefix_covers("billing/core_", "billing/core/x.py"));
        assert!(prefix_covers("api/routes.py", "api/routes.py"));
        assert!(!prefix_covers("billing/../", "billing/x.py"));
        assert!(validate_prefix("billing/..").is_err());
        assert!(validate_prefix(".git/").is_err());
        assert!(validate_prefix("/x").is_err());
    }

    #[test]
    fn exact_file_entries_cover_one_path() {
        // Dogfood on Engine, Oct 31: a `README.md` grant also accepted `README.mdx/a.txt`.
        assert!(scope_entry_covers("file:README.md", "README.md"));
        for p in [
            "README.mdx",
            "README.md.bak",
            "README.mdx/a.txt",
            "docs/README.md",
        ] {
            assert!(!scope_entry_covers("file:README.md", p), "{p}");
        }
        assert!(scope_entry_covers("file:api/routes.py", "api/routes.py"));
        assert!(!scope_entry_covers("file:api/routes.py", "api/routes.pyc"));
        // Old prefix entries keep their meaning.
        assert!(scope_entry_covers("README.md", "README.mdx/a.txt"));
        assert!(scope_entry_covers("billing/", "billing/x.py"));
        assert!(validate_scope_entry("file:README.md").is_ok());
        for bad in [
            "file:",
            "file:a/../b",
            "file:.git/config",
            "file:/x",
            "file:a/",
            "file:file:a",
        ] {
            assert!(validate_scope_entry(bad).is_err(), "{bad}");
            assert!(!scope_entry_covers(bad, "a"), "{bad}");
        }
        // Before rules 3 a `:` was never a valid prefix.
        assert!(validate_prefix("file:README.md").is_err());
    }

    #[test]
    fn fold_key_collides_case_variants() {
        assert_eq!(fold_key("Billing/X.py"), fold_key("billing/x.py"));
        assert_ne!(fold_key("billing/x.py"), fold_key("billing/y.py"));
    }
}
