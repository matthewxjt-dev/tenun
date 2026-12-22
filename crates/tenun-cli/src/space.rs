//! `tenun space`: what the working copies (Git worktrees) of a repository
//! cost on disk, and two safe ways to make that less.
//!
//! * `--share`: identical unchanged files in different copies become
//!   copy-on-write clones of one another (APFS). Every copy keeps its own
//!   file: editing one never changes another.
//! * `--remove-finished`: `git worktree remove` for copies with nothing left
//!   in them to lose.

#[cfg(target_os = "macos")]
use std::collections::{BTreeMap, HashSet};
#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::trust::gitx::Git;
use crate::Result;

/// Smaller files save next to nothing.
#[cfg(target_os = "macos")]
const MIN_FILE: u64 = 16 << 10;
/// A copy touched more recently than this may still be in use.
const IDLE: Duration = Duration::from_secs(24 * 3600);

pub struct Copy {
    pub path: PathBuf,
    pub main: bool,
    /// Bytes of its tracked files.
    pub bytes: u64,
    /// Why it can't be removed, or None when it is finished.
    pub keep: Option<String>,
}

struct Tree {
    path: PathBuf,
    head: String,
    locked: bool,
}

/// The working copies that exist on disk, the main one first.
fn trees(git: &Git) -> Result<Vec<Tree>> {
    let out = git.bytes(&["worktree", "list", "--porcelain", "-z"], None)?;
    let mut v: Vec<Tree> = Vec::new();
    for l in out.split(|b| *b == 0) {
        let l = String::from_utf8_lossy(l);
        if let Some(p) = l.strip_prefix("worktree ") {
            v.push(Tree {
                path: p.into(),
                head: String::new(),
                locked: false,
            });
        } else if let Some(t) = v.last_mut() {
            if let Some(h) = l.strip_prefix("HEAD ") {
                t.head = h.to_string();
            } else if l == "locked" || l.starts_with("locked ") {
                t.locked = true;
            }
        }
    }
    v.retain(|t| t.path.join(".git").exists());
    Ok(v)
}

fn lines(b: &[u8]) -> impl Iterator<Item = String> + '_ {
    b.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
}

/// Tracked regular files: (path, blob id).
fn tracked(git: &Git) -> Result<Vec<(String, String)>> {
    let out = git.bytes(&["ls-files", "-s", "-z"], None)?;
    Ok(lines(&out)
        .filter_map(|l| {
            let (meta, path) = l.split_once('\t')?;
            let f: Vec<&str> = meta.split(' ').collect();
            (f.len() == 3 && f[0].starts_with("100") && f[2] == "0")
                .then(|| (path.to_string(), format!("{}:{}", f[0], f[1])))
        })
        .collect())
}

/// Ignored paths that a build or install makes again.
fn is_build_output(path: &str) -> bool {
    const NAMES: &[&str] = &[
        "target",
        "node_modules",
        "build",
        ".build",
        "dist",
        "DerivedData",
        "cdk.out",
        ".kotlin",
        "Pods",
        ".gradle",
        ".next",
        ".turbo",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        ".DS_Store",
        "xcuserdata",
    ];
    path.split('/').any(|p| NAMES.contains(&p))
}

fn why_keep(main: &Git, targets: &[String], t: &Tree, idle: Duration) -> Result<Option<String>> {
    if t.locked {
        return Ok(Some("locked: an agent may be using it".into()));
    }
    let g = Git::new(&t.path);
    let st = g.bytes(
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=all",
            "--ignored=matching",
        ],
        None,
    )?;
    let mut newest = std::fs::metadata(&t.path).and_then(|m| m.modified()).ok();
    if let Ok(d) = g.git_dir() {
        for f in ["index", "HEAD", "logs/HEAD"] {
            newest = newest.max(std::fs::metadata(d.join(f)).and_then(|m| m.modified()).ok());
        }
    }
    let mut changed = 0;
    for l in lines(&st) {
        match l.strip_prefix("!! ") {
            // Ignored files go with the copy: build output may, secrets not.
            Some(p) if p.split('/').any(crate::ignore::is_secret_name) => {
                return Ok(Some(format!("has a private file: {p}")));
            }
            Some(p) if !is_build_output(p) => {
                return Ok(Some(format!("has an ignored file that may matter: {p}")));
            }
            Some(_) => {}
            None => changed += 1,
        }
    }
    if changed > 0 {
        return Ok(Some(format!("{changed} unsaved change(s)")));
    }
    if !targets.iter().any(|m| main.is_ancestor(&t.head, m)) {
        return Ok(Some("has commits that aren't merged".into()));
    }
    let age = newest.and_then(|n| SystemTime::now().duration_since(n).ok());
    if age.is_none_or(|a| a < idle) {
        return Ok(Some("used in the last day".into()));
    }
    Ok(None)
}

pub fn list(here: &Git) -> Result<Vec<Copy>> {
    list_with(here, IDLE)
}

fn list_with(here: &Git, idle: Duration) -> Result<Vec<Copy>> {
    let ts = trees(here)?;
    let targets: Vec<String> = ["origin/HEAD", "main", "master"]
        .iter()
        .filter_map(|r| here.resolve(r))
        .collect();
    let mut v = Vec::new();
    for (i, t) in ts.iter().enumerate() {
        let g = Git::new(&t.path);
        let bytes = tracked(&g)?
            .iter()
            .filter_map(|(p, _)| std::fs::symlink_metadata(t.path.join(p)).ok())
            .map(|m| m.len())
            .sum();
        let keep = if i == 0 {
            Some("the main copy".into())
        } else {
            why_keep(here, &targets, t, idle)?
        };
        v.push(Copy {
            path: t.path.clone(),
            main: i == 0,
            bytes,
            keep,
        });
    }
    Ok(v)
}

/// Remove finished copies. Branches stay. Git itself refuses one that
/// gained changes since it was judged.
pub fn remove_finished(here: &Git) -> Result<Vec<PathBuf>> {
    let mut gone = Vec::new();
    let cwd = here.dir.canonicalize().ok();
    for c in list(here)? {
        if c.keep.is_some() || c.path.canonicalize().ok() == cwd {
            continue;
        }
        let p = c.path.display().to_string();
        match here.run(&["worktree", "remove", "--", &p]) {
            Ok(_) => gone.push(c.path),
            Err(e) => eprintln!("tenun: kept {p}: {e}"),
        }
    }
    Ok(gone)
}

#[derive(Default, Debug)]
pub struct Shared {
    pub files: usize,
    pub bytes: u64,
}

/// Make identical unchanged files in the copies share their disk space.
#[cfg(target_os = "macos")]
pub fn share(here: &Git) -> Result<Shared> {
    use std::os::unix::fs::MetadataExt;
    let memo = here.common_dir()?.join("tenun").join("shared-files");
    let id = |m: &std::fs::Metadata| {
        format!(
            "{}:{}:{}:{}:{}",
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec()
        )
    };
    let before: HashSet<String> = std::fs::read_to_string(&memo)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let mut after: Vec<String> = Vec::new();
    // The first copy of each file version on each disk; later ones share it.
    let mut first: BTreeMap<(u64, String), PathBuf> = BTreeMap::new();
    let mut out = Shared::default();
    for t in trees(here)? {
        let g = Git::new(&t.path);
        let dirty: HashSet<String> =
            lines(&g.bytes(&["diff-files", "--name-only", "-z"], None)?).collect();
        for (p, blob) in tracked(&g)? {
            let full = t.path.join(&p);
            let Ok(m) = std::fs::symlink_metadata(&full) else {
                continue;
            };
            if !m.is_file() || m.len() < MIN_FILE || m.nlink() > 1 || dirty.contains(&p) {
                continue;
            }
            let key = (m.dev(), blob);
            let Some(src) = first.get(&key) else {
                first.insert(key, full);
                continue;
            };
            if before.contains(&id(&m)) {
                after.push(id(&m));
                continue;
            }
            // One file that can't be shared never stops the rest.
            if let Ok(Some(n)) = clone_over(src, &full, &m) {
                after.push(id(&n));
                out.files += 1;
                out.bytes += m.len();
            }
        }
    }
    std::fs::create_dir_all(memo.parent().unwrap())?;
    std::fs::write(&memo, after.join("\n"))?;
    Ok(out)
}

#[cfg(not(target_os = "macos"))]
pub fn share(_: &Git) -> Result<Shared> {
    crate::bail!("sharing space between copies works on macOS (APFS) only for now")
}

/// Replace `dst` (whose metadata was `was`) with a clone of `src`, keeping its
/// mode and times, only if both hold the same bytes and `dst` hasn't changed.
#[cfg(target_os = "macos")]
fn clone_over(
    src: &Path,
    dst: &Path,
    was: &std::fs::Metadata,
) -> std::io::Result<Option<std::fs::Metadata>> {
    use std::os::unix::fs::MetadataExt;
    let name = dst.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dst.with_file_name(format!(".{name}.tenun-{}", std::process::id()));
    let r = (|| {
        // On APFS the standard library's copy is a clone.
        std::fs::copy(src, &tmp)?;
        if std::fs::read(&tmp)? != std::fs::read(dst)? {
            return Ok(None);
        }
        std::fs::set_permissions(&tmp, was.permissions())?;
        let times = std::fs::FileTimes::new()
            .set_modified(was.modified()?)
            .set_accessed(was.accessed()?);
        std::fs::File::open(&tmp)?.set_times(times)?;
        let now = std::fs::symlink_metadata(dst)?;
        if (
            now.ino(),
            now.len(),
            now.mtime(),
            now.mtime_nsec(),
            now.ctime(),
            now.ctime_nsec(),
        ) != (
            was.ino(),
            was.len(),
            was.mtime(),
            was.mtime_nsec(),
            was.ctime(),
            was.ctime_nsec(),
        ) {
            return Ok(None); // edited meanwhile
        }
        std::fs::rename(&tmp, dst)?;
        std::fs::symlink_metadata(dst).map(Some)
    })();
    if !matches!(r, Ok(Some(_))) {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

pub fn human(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GB", b as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MB", b.div_ceil(1 << 20))
    }
}

pub fn report(copies: &[Copy]) -> String {
    let total: u64 = copies.iter().map(|c| c.bytes).sum();
    let mut o = format!(
        "{} working copies, {} of tracked files\n",
        copies.len(),
        human(total)
    );
    for c in copies {
        o.push_str(&format!(
            "  {:>8}  {}  {}\n",
            human(c.bytes),
            c.path.display(),
            c.keep.as_deref().unwrap_or("FINISHED: can be removed")
        ));
    }
    let done = copies.iter().filter(|c| c.keep.is_none()).count();
    if copies.len() > 1 {
        o.push_str("Share identical files between copies: tenun space --share\n");
    }
    if done > 0 {
        o.push_str(&format!(
            "Remove the {done} finished: tenun space --remove-finished\n"
        ));
    }
    o
}
