//! Contained file writes for module paths (security finding C1, defence in depth).
//!
//! Module paths come from changes other people and agents signed. Before a
//! path touches the disk it is checked again ([`tenun_core::path::validate`]),
//! and the write is contained in the target root:
//! * every directory between the root and the file is checked with
//!   `symlink_metadata`; a symbolic link (or anything not a directory) stops the
//!   write, so a link planted in the tree cannot redirect it outside;
//! * missing directories are created one at a time (never `create_dir_all`
//!   through a link);
//! * the file is written to a fresh temporary file in its directory
//!   (`create_new`, which never follows a link) and renamed over the target,
//!   so an existing link at the target is replaced, never followed.
//!
//! This guards against hostile repository content, not against another local
//! process racing to swap directories while the write runs.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::{bail, Result};

/// Private and secret files (keys, tokens): owner read/write only.
pub const PRIVATE_FILE: u32 = 0o600;
/// Folders holding private files: owner only.
pub const PRIVATE_DIR: u32 = 0o700;

fn checked(rel: &str) -> Result<Vec<&str>> {
    if let Err(e) = tenun_core::path::validate(rel) {
        bail!("refusing to write {rel:?}: {e}");
    }
    Ok(rel.split('/').collect())
}

/// The directory `rel` lives in under `root`, checked segment by segment.
/// `create`: make missing directories. `Ok(None)`: a directory is missing.
fn parent(root: &Path, rel: &str, create: bool) -> Result<Option<PathBuf>> {
    let segs = checked(rel)?;
    let mut dir = root.to_path_buf();
    for seg in &segs[..segs.len() - 1] {
        dir.push(seg);
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() => bail!(
                "refusing to write {rel}: {} is a symbolic link",
                dir.display()
            ),
            Ok(m) if !m.is_dir() => bail!(
                "refusing to write {rel}: {} is not a directory",
                dir.display()
            ),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                match fs::create_dir(&dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let m = fs::symlink_metadata(&dir)?;
                        if !m.is_dir() || m.file_type().is_symlink() {
                            bail!(
                                "refusing to write {rel}: {} is not a directory",
                                dir.display()
                            );
                        }
                    }
                    Err(e) => bail!("{}: {e}", dir.display()),
                }
            }
            Err(e) => bail!("{}: {e}", dir.display()),
        }
    }
    Ok(Some(dir))
}

fn tmp_name(dir: &Path) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    dir.join(format!(".tenun-write-{}-{n}.tmp", std::process::id()))
}

/// Write `data` to `root/rel`, contained in `root` (see the module docs).
/// An existing file keeps its permissions.
pub fn write_in(root: &Path, rel: &str, data: &[u8]) -> Result<()> {
    write_file_in(root, rel, data, None)
}

/// [`write_in`], and set the executable bits: `Some(true)` adds `x` wherever
/// `r` is set, `Some(false)` clears every `x`, `None` keeps the existing
/// file's mode. The mode is set on the new regular file's own handle before
/// it is renamed into place, so a symbolic link is never followed and never
/// made executable. Set-user-ID, set-group-ID and sticky bits are always
/// cleared. (On Windows, `exec` is ignored.)
pub fn write_file_in(root: &Path, rel: &str, data: &[u8], exec: Option<bool>) -> Result<()> {
    let dir = parent(root, rel, true)?.expect("created");
    let target = dir.join(rel.rsplit('/').next().unwrap());
    let perms = match fs::symlink_metadata(&target) {
        Ok(m) if m.file_type().is_symlink() => {
            eprintln!("tenun: {rel} was a symbolic link; replacing the link with the file (the link's target is untouched)");
            None
        }
        Ok(m) if m.is_dir() => bail!("refusing to write {rel}: it is a directory"),
        Ok(m) => Some(m.permissions()),
        Err(_) => None,
    };
    let tmp = tmp_name(&dir);
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let base = match perms {
            Some(p) => p,
            None => f.metadata()?.permissions(),
        };
        f.set_permissions(file_mode(base, exec))?;
        f.write_all(data)?;
        f.sync_all().ok();
        fs::rename(&tmp, &target)
    })();
    if let Err(e) = res {
        fs::remove_file(&tmp).ok();
        bail!("{rel}: {e}");
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(p: fs::Permissions, exec: Option<bool>) -> fs::Permissions {
    use std::os::unix::fs::PermissionsExt;
    let mode = p.mode() & 0o777;
    let mode = match exec {
        Some(true) => mode | ((mode & 0o444) >> 2),
        Some(false) => mode & !0o111,
        None => mode,
    };
    fs::Permissions::from_mode(mode)
}

#[cfg(not(unix))]
fn file_mode(p: fs::Permissions, _exec: Option<bool>) -> fs::Permissions {
    p
}

/// Is any executable bit set?
pub fn is_exec(m: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        false
    }
}

/// `root/rel` and its metadata if it is a regular file reached without any
/// symbolic link on the way (and is not one itself).
pub fn regular_file_in(root: &Path, rel: &str) -> Option<(PathBuf, fs::Metadata)> {
    let dir = parent(root, rel, false).ok()??;
    let target = dir.join(rel.rsplit('/').next()?);
    let m = fs::symlink_metadata(&target).ok()?;
    m.is_file().then_some((target, m))
}

/// The bytes and executable bit of `root/rel`, without following symbolic links.
pub fn read_file_in(root: &Path, rel: &str) -> Option<(Vec<u8>, bool)> {
    let (p, m) = regular_file_in(root, rel)?;
    Some((fs::read(p).ok()?, is_exec(&m)))
}

/// Read `root/rel` as UTF-8 without following symbolic links anywhere on the
/// way. `None` if it is missing, a link, or not text.
pub fn read_in(root: &Path, rel: &str) -> Option<String> {
    let dir = parent(root, rel, false).ok()??;
    let target = dir.join(rel.rsplit('/').next()?);
    let m = fs::symlink_metadata(&target).ok()?;
    if !m.is_file() {
        return None;
    }
    fs::read_to_string(target).ok()
}

/// Remove `root/rel` (a link is removed itself, never its target). Missing is fine.
pub fn remove_in(root: &Path, rel: &str) -> Result<()> {
    let Some(dir) = parent(root, rel, false)? else {
        return Ok(());
    };
    let target = dir.join(rel.rsplit('/').next().unwrap());
    match fs::symlink_metadata(&target) {
        Ok(m) if m.is_dir() => bail!("refusing to remove {rel}: it is a directory"),
        Ok(_) => fs::remove_file(&target).map_err(|e| format!("{rel}: {e}").into()),
        Err(_) => Ok(()),
    }
}

/// Create `p` (a private file such as a key or token config) with mode 0600,
/// replacing any existing file atomically.
pub fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    let dir = p.parent().unwrap_or(Path::new("."));
    let tmp = tmp_name(dir);
    let res = (|| -> std::io::Result<()> {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(PRIVATE_FILE);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all().ok();
        fs::rename(&tmp, p)
    })();
    if let Err(e) = res {
        fs::remove_file(&tmp).ok();
        bail!("{}: {e}", p.display());
    }
    Ok(())
}

/// Create a private directory (0700) and any missing parents.
pub fn create_private_dir(p: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(PRIVATE_DIR);
    }
    b.create(p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(())
}

/// Tighten `p` to `mode` if group or others can access it; says so on stderr.
pub fn tighten(p: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::symlink_metadata(p) {
            if m.file_type().is_symlink() {
                return;
            }
            let cur = m.permissions().mode() & 0o777;
            if cur & 0o077 != 0 {
                if fs::set_permissions(p, fs::Permissions::from_mode(mode)).is_ok() {
                    eprintln!("tenun: warning: {} was readable by other users (mode {cur:o}); changed it to {mode:o}", p.display());
                } else {
                    eprintln!("tenun: warning: {} is readable by other users (mode {cur:o}); run `chmod {mode:o}` on it", p.display());
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (p, mode);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_bad_paths_and_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        let outside = t.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        for bad in [
            "../x.py",
            "/tmp/x.py",
            "a/../../x.py",
            ".git/hooks/x.sh",
            "a\nb.py",
            ".tenun/key.py",
        ] {
            assert!(write_in(&root, bad, b"x").is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
            assert!(write_in(&root, "link/evil.py", b"x").is_err());
            assert!(!outside.join("evil.py").exists());
            // A link at the file itself is replaced, its target untouched.
            fs::write(outside.join("target.py"), "keep").unwrap();
            std::os::unix::fs::symlink(outside.join("target.py"), root.join("f.py")).unwrap();
            write_in(&root, "f.py", b"new").unwrap();
            assert_eq!(
                fs::read_to_string(outside.join("target.py")).unwrap(),
                "keep"
            );
            assert_eq!(fs::read_to_string(root.join("f.py")).unwrap(), "new");
            assert!(!fs::symlink_metadata(root.join("f.py"))
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(read_in(&root, "link/target.py").is_none());
        }
        write_in(&root, "a/b/c.py", b"ok").unwrap();
        assert_eq!(read_in(&root, "a/b/c.py").as_deref(), Some("ok"));
        remove_in(&root, "a/b/c.py").unwrap();
        assert!(!root.join("a/b/c.py").exists());
    }
}
