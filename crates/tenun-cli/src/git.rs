//! Two-way bridge between a Tenun repository and a Git repository.
//!
//! * export: render a Tenun view and write it as a commit on a Git branch
//!   (via `git fast-import`). Every file Tenun versions is written with its exact
//!   bytes and its executable bit (mode 100644 or 100755, never a link); paths
//!   Tenun never versioned (symlinks, submodules, files over the size limit)
//!   are preserved. The commit is authored by the exporter (Git's
//!   `user.name`/`user.email`), dated now, lists the contributing agents as
//!   `Co-authored-by:` trailers, and carries `Tenun-State:` and `Tenun-Heads:` trailers.
//! * import: replay Git commits (first-parent) as signed Tenun changes, every
//!   regular file included (code by definition, Markdown by section, other
//!   files whole). Each
//!   commit is diffed against the Tenun state of its parent commit (never
//!   against everything this replica holds), so work that is in Tenun but not
//!   in Git is never deleted. Exports whose changes this replica already has
//!   are skipped, so the loop is stable; exports from elsewhere are imported
//!   as content, so a fresh replica can be rebuilt from Git.
//!
//! `.tenun/git-map` records, for every Git commit imported or exported, the
//! heads of the matching Tenun state.
//!
//! The Git tree for a given Tenun state is identical on every machine.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use tenun_core::{ChangeId, Repo};

use tenun_cli::labels::Labels;
use tenun_cli::store::{closure, diff_tree, history_view, meta, with_state, Store, HARD_MAX_FILE};
use tenun_lang::docs::FileData;

use crate::die;

const TRAILER: &str = "Tenun-State:";
const HEADS_TRAILER: &str = "Tenun-Heads:";
/// Trailer prefix of commits exported before the rename (`Weft-State:`,
/// `Weft-Heads:`, `Weft-Changes:`). Read, never written.
const LEGACY_PREFIX: &str = "Weft-";

/// The same trailer key as written before the rename (`Tenun-State:` -> `Weft-State:`).
fn legacy_key(key: &str) -> Option<String> {
    key.strip_prefix("Tenun-")
        .map(|rest| format!("{LEGACY_PREFIX}{rest}"))
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| die(format!("git: {e}")));
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn tip(dir: &Path, branch: &str) -> Option<String> {
    git(
        dir,
        &[
            "rev-parse",
            "--verify",
            "-q",
            &format!("refs/heads/{branch}^{{commit}}"),
        ],
    )
}

/// A regular file of a Git tree.
#[derive(Clone, Copy, Debug)]
struct TreeFile {
    exec: bool,
    size: u64,
}

/// Regular files of `commit` (every file type: code, Markdown, other text,
/// binaries), with their executable bit and size. Symbolic links, submodules
/// and paths that are not valid module paths are left out, so import never
/// reads a link target (finding L12) and never names a path no replica accepts.
fn tree_files(dir: &Path, commit: &str) -> BTreeMap<String, TreeFile> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["ls-tree", "-r", "-z", "-l", "--full-tree", commit])
        .output()
        .unwrap_or_else(|e| die(e));
    let mut files = BTreeMap::new();
    for entry in out
        .stdout
        .split(|b| *b == 0)
        .filter_map(|p| std::str::from_utf8(p).ok())
    {
        // `<mode> SP <type> SP <object> SP+ <size> TAB <path>`
        let Some((meta, path)) = entry.split_once('\t') else {
            continue;
        };
        let mut f = meta.split_whitespace();
        let mode = f.next().unwrap_or("");
        let size = f.nth(2).and_then(|n| n.parse().ok()).unwrap_or(u64::MAX);
        if !matches!(mode, "100644" | "100755" | "100664") {
            eprintln!(
                "tenun: note: {} in {} is not a regular file (mode {mode}); not imported",
                path.escape_debug(),
                &commit[..commit.len().min(12)]
            );
            continue;
        }
        if let Err(e) = tenun_core::path::validate(path) {
            eprintln!(
                "tenun: note: {} in {} is not a valid module path ({e}); not imported",
                path.escape_debug(),
                &commit[..commit.len().min(12)]
            );
            continue;
        }
        files.insert(
            path.to_string(),
            TreeFile {
                exec: mode == "100755",
                size,
            },
        );
    }
    files
}

/// A module path quoted for a `git fast-import` file command (C-style, always
/// quoted), or `None` if it is not a valid module path (finding C2). Valid
/// paths never contain control characters or backslashes; quoting escapes `"`
/// and `\` anyway, so the command line can only ever name one path.
pub(crate) fn fast_import_path(p: &str) -> Option<String> {
    tenun_core::path::validate(p).ok()?;
    let mut q = String::with_capacity(p.len() + 2);
    q.push('"');
    for c in p.chars() {
        match c {
            '"' => q.push_str("\\\""),
            '\\' => q.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => q.push_str(&format!("\\{:03o}", c as u32)),
            c => q.push(c),
        }
    }
    q.push('"');
    Some(q)
}

/// Read many blobs (exact bytes) in one `git cat-file --batch` process.
fn read_blobs(dir: &Path, commit: &str, paths: &[String]) -> BTreeMap<String, Vec<u8>> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| die(e));
    let mut stdin = child.stdin.take().unwrap();
    let req: String = paths.iter().map(|p| format!("{commit}:{p}\n")).collect();
    let writer = std::thread::spawn(move || {
        stdin.write_all(req.as_bytes()).ok();
    });
    let mut r = BufReader::new(child.stdout.take().unwrap());
    let mut out = BTreeMap::new();
    for p in paths {
        let mut header = String::new();
        r.read_line(&mut header).unwrap_or_else(|e| die(e));
        let size: usize = header
            .split_whitespace()
            .nth(2)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| die(format!("cat-file: {header}")));
        let mut buf = vec![0u8; size + 1];
        r.read_exact(&mut buf).unwrap_or_else(|e| die(e));
        buf.pop();
        out.insert(p.clone(), buf);
    }
    writer.join().ok();
    child.wait().ok();
    out
}

fn data(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(format!("data {}\n", bytes.len()).as_bytes());
    buf.extend_from_slice(bytes);
    buf.push(b'\n');
}

/// Git commit -> heads of the matching Tenun state.
type GitMap = BTreeMap<String, BTreeSet<ChangeId>>;

fn map_path(root: &Path) -> std::path::PathBuf {
    meta(root).join("git-map")
}

fn read_map(root: &Path) -> GitMap {
    let mut out = GitMap::new();
    for l in std::fs::read_to_string(map_path(root))
        .unwrap_or_default()
        .lines()
    {
        let mut p = l.split_whitespace();
        let Some(sha) = p.next() else { continue };
        let heads = p.next().unwrap_or("-");
        let ids: BTreeSet<ChangeId> = heads
            .split(',')
            .filter(|h| *h != "-" && !h.is_empty())
            .filter_map(ChangeId::from_hex)
            .collect();
        out.insert(sha.to_string(), ids);
    }
    out
}

fn write_map(root: &Path, m: &GitMap) {
    let mut s = String::new();
    for (sha, ids) in m {
        let h: Vec<String> = ids.iter().map(|i| i.to_hex()).collect();
        s.push_str(&format!(
            "{sha} {}\n",
            if h.is_empty() {
                "-".to_string()
            } else {
                h.join(",")
            }
        ));
    }
    std::fs::write(map_path(root), s).unwrap_or_else(|e| die(format!(".tenun/git-map: {e}")));
}

/// A trailer's value; also finds it under its pre-rename `Weft-` key. Only
/// the message's final paragraph (its trailer block) counts (review 2, M4).
fn trailer<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    let block = msg.trim_end().rsplit("\n\n").next().unwrap_or("");
    let find = |k: &str| {
        block
            .lines()
            .find_map(|l| l.trim().strip_prefix(k))
            .map(str::trim)
    };
    find(key).or_else(|| legacy_key(key).and_then(|k| find(&k)))
}

fn parse_heads(v: &str) -> Option<BTreeSet<ChangeId>> {
    v.split_whitespace().map(ChangeId::from_hex).collect()
}

/// The Tenun heads that a Git commit corresponds to, if known: only from this
/// replica's own map of commits it exported or imported. A trailer in a Git
/// commit is never trusted for this (review 2, M4: anyone who can push to Git
/// can copy trailers onto a commit with other content).
fn heads_of_commit(_dir: &Path, map: &GitMap, commit: &str) -> Option<BTreeSet<ChangeId>> {
    map.get(commit).cloned()
}

/// `Name <email>` of exports: `.tenun/config` `git` (`tenun git identity`),
/// else the Git repository's `user.name` / `user.email`, else this replica's
/// identity label (with a no-reply address), else `Tenun`. A field
/// that would break the commit header (`<`, `>`, a line break) is cleaned.
pub fn git_identity(root: &Path, dir: &Path) -> (String, String) {
    let cfg = tenun_cli::config::Config::load(root).unwrap_or_default();
    let clean = |s: &str| s.replace(['<', '>', '\n', '\r'], "").trim().to_string();
    let set = cfg.git.unwrap_or_default();
    let from_git = |k: &str| git(dir, &["config", k]).filter(|n| !n.trim().is_empty());
    let label = cfg.identity.label.filter(|l| !l.trim().is_empty());
    let name = set
        .name
        .or_else(|| from_git("user.name"))
        .or(label)
        .unwrap_or_else(|| "Tenun".into());
    let email = set
        .email
        .or_else(|| from_git("user.email"))
        .unwrap_or_else(|| "tenun@tenun.invalid".into());
    (clean(&name), clean(&email))
}

fn git_ident(root: &Path, dir: &Path) -> String {
    let (name, email) = git_identity(root, dir);
    // Real time; SOURCE_DATE_EPOCH (unix seconds) pins it for reproducible exports.
    let now = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    format!("{name} <{email}> {now} +0000")
}

fn code_change(c: &tenun_core::Change) -> bool {
    c.body
        .ops
        .iter()
        .any(|o| matches!(o, tenun_core::Op::Create | tenun_core::Op::Set { .. }))
}

/// A display name for a key: its grant label, the exporter's own identity
/// label, or the hub's label for it ([`Labels`]), else `key <prefix>`.
fn agent_name(view: &Repo, labels: &Labels, k: &[u8; 32]) -> String {
    match labels.name(view, k) {
        Some(l) => l.replace(['<', '>', '\n'], ""),
        None => format!("key {}", tenun_core::hash::hex(&k[..4])),
    }
}

/// Export `view` as a commit on `branch`. Returns the new commit id, or None if up to date.
/// Modules any definition of `repo` lives (or lived) in.
fn known_modules(repo: &Repo) -> HashSet<String> {
    let mut out = HashSet::new();
    for l in repo.lineages() {
        let vals = match repo.slot(l, tenun_core::Field::Loc) {
            Some(tenun_core::Slot::Resolved(w)) => vec![w.value],
            Some(tenun_core::Slot::Conflict(ws)) => ws.into_iter().map(|w| w.value).collect(),
            None => vec![],
        };
        for v in vals {
            if let tenun_core::Value::Loc { module, .. } = v {
                out.insert(module.to_string());
            }
        }
    }
    out
}

/// Export `view` (a view of `full`) as a commit on `branch`. Returns the new commit id, or None if up to date.
///
/// When the branch tip is a commit whose Tenun state is known (imported or
/// exported here), only files whose rendering differs from that state are
/// written or deleted: files Tenun did not change (unparsable, non-UTF-8, empty,
/// in ignored directories, or formatted differently) stay exactly as Git has
/// them. Otherwise every rendered file is written, and only paths Tenun tracks
/// are ever deleted.
pub fn export(
    root: &Path,
    git_dir: &Path,
    branch: &str,
    view: &Repo,
    full: &Repo,
    label: &str,
    labels: &Labels,
) -> Option<String> {
    let parent = tip(git_dir, branch);
    // What Git already has stays: when this replica knows the Tenun state of
    // the branch tip, it is part of the export. Otherwise a change imported
    // from Git that the policy leaves out (an untested human commit under
    // --tested) is reverted on the Git side by the next export or `git sync`
    // (dogfood on Engine, Oct 31).
    let widened;
    let view = match parent
        .as_deref()
        .and_then(|p| heads_of_commit(git_dir, &read_map(root), p))
        .filter(|h| h.iter().all(|id| full.get(id).is_some()))
    {
        Some(h) if !h.iter().all(|id| view.get(id).is_some()) => {
            widened = with_state(full, view, &h);
            &widened
        }
        _ => view,
    };
    let state = view.state_root().to_hex();
    // Up to date only if the tip is a commit this replica recorded for
    // exactly this view (never on a copied trailer: review 2 round 2, R2-L1).
    if let Some(p) = &parent {
        let mine = read_map(root);
        let heads: BTreeSet<ChangeId> = view.heads().into_iter().collect();
        if mine.get(p) == Some(&heads) {
            let msg = git(git_dir, &["log", "-1", "--format=%B", p]).unwrap_or_default();
            if trailer(&msg, TRAILER) == Some(state.as_str()) {
                return None;
            }
        }
    }
    let files = tenun_lang::docs::render_files(view);
    let old_tree = parent
        .as_deref()
        .map(|p| tree_files(git_dir, p))
        .unwrap_or_default();
    let old: BTreeSet<String> = old_tree.keys().cloned().collect();
    // The Git mode of a rendered file: only ever a plain or an executable
    // regular file. Without mode information (`None`), keep Git's.
    let mode_of = |path: &str, exec: Option<bool>| {
        let x = exec.unwrap_or_else(|| old_tree.get(path).is_some_and(|f| f.exec));
        if x {
            "100755"
        } else {
            "100644"
        }
    };
    let mut map = read_map(root);
    let heads: BTreeSet<ChangeId> = view.heads().into_iter().collect();
    let parent_state = parent
        .as_deref()
        .and_then(|p| heads_of_commit(git_dir, &map, p))
        .filter(|h| h.iter().all(|id| full.get(id).is_some()))
        .map(|h| history_view(full, &h));
    type Writes<'a> = Vec<(&'a String, &'a tenun_lang::docs::Rendered)>;
    let (writes, deletes): (Writes, Vec<String>) = match (&parent, &parent_state) {
        (Some(_), Some(ps)) => {
            let before = tenun_lang::docs::render_files(ps);
            let w = files
                .iter()
                .filter(|(p, r)| {
                    before.get(*p) != Some(*r)
                        || old_tree.get(*p).map(|f| f.exec) != Some(mode_of(p, r.exec) == "100755")
                })
                .collect();
            let d = before
                .keys()
                .filter(|p| !files.contains_key(*p) && old.contains(*p))
                .cloned()
                .collect();
            (w, d)
        }
        (Some(p), None) => {
            // Compare with Git's blobs (never reading one larger than any file Tenun versions).
            let old_list: Vec<String> = old_tree
                .iter()
                .filter(|(p, f)| files.contains_key(*p) && f.size <= HARD_MAX_FILE)
                .map(|(p, _)| p.clone())
                .collect();
            let old_bytes = read_blobs(git_dir, p, &old_list);
            let known = known_modules(full);
            let w = files
                .iter()
                .filter(|(p, r)| {
                    old_bytes.get(*p) != Some(&r.bytes)
                        || old_tree.get(*p).map(|f| f.exec) != Some(mode_of(p, r.exec) == "100755")
                })
                .collect();
            let d = old
                .iter()
                .filter(|p| !files.contains_key(*p) && known.contains(*p))
                .cloned()
                .collect();
            (w, d)
        }
        (None, _) => (files.iter().collect(), vec![]),
    };
    // Git already has exactly this content (e.g. we just imported it): no empty commit.
    if parent.is_some() && writes.is_empty() && deletes.is_empty() {
        return None;
    }

    // Who contributed since the parent's Tenun state (all of the view if unknown).
    let seen: HashSet<ChangeId> = parent
        .as_deref()
        .and_then(|p| heads_of_commit(git_dir, &map, p))
        .map(|h| closure(view, h))
        .unwrap_or_default();
    let mut by_author: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for c in view
        .changes()
        .filter(|c| code_change(c) && !seen.contains(&c.id))
    {
        *by_author.entry(c.body.author).or_default() += 1;
    }
    let mut contributors: Vec<([u8; 32], usize)> = by_author.into_iter().collect();
    contributors.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let authors: BTreeSet<[u8; 32]> = view.changes().map(|c| c.body.author).collect();
    let conflicts = tenun_lang::docs::open_conflicts(view).len();
    let mut message = format!(
        "tenun: {label} ({} changes, {} authors{})\n\n",
        view.len(),
        authors.len(),
        if conflicts > 0 {
            format!(", {conflicts} conflicts")
        } else {
            String::new()
        },
    );
    if !contributors.is_empty() {
        let n: usize = contributors.iter().map(|c| c.1).sum();
        message.push_str(&format!("{n} change(s) since the previous export, by:\n"));
        for (k, n) in &contributors {
            message.push_str(&format!(
                "- {} ({}): {n}\n",
                agent_name(view, labels, k),
                tenun_core::hash::hex(&k[..4])
            ));
        }
        message.push('\n');
        for (k, _) in &contributors {
            message.push_str(&format!(
                "Co-authored-by: {} <{}@agents.tenun.invalid>\n",
                agent_name(view, labels, k),
                tenun_core::hash::hex(&k[..8])
            ));
        }
    }
    message.push_str(&format!(
        "{TRAILER} {state}\nTenun-Changes: {}\n{HEADS_TRAILER} {}\n",
        view.len(),
        heads
            .iter()
            .map(|h| h.to_hex())
            .collect::<Vec<_>>()
            .join(" ")
    ));
    let ident = git_ident(root, git_dir);

    let mut s = Vec::new();
    s.extend_from_slice(
        format!("commit refs/heads/{branch}\nauthor {ident}\ncommitter {ident}\n").as_bytes(),
    );
    data(&mut s, message.as_bytes());
    if let Some(p) = &parent {
        s.extend_from_slice(format!("from {p}\n").as_bytes());
    }
    // Every path is checked and quoted; a bad one skips that file, never the export.
    // Files are always written as regular blobs, 100644 or (for a file whose
    // executable bit Tenun versions) 100755: never a link, never a submodule.
    let mut skipped = 0;
    for path in &deletes {
        match fast_import_path(path) {
            Some(q) => s.extend_from_slice(format!("D {q}\n").as_bytes()),
            None => skipped += 1,
        }
    }
    for (path, r) in writes {
        match fast_import_path(path) {
            Some(q) => {
                let mode = mode_of(path, r.exec);
                s.extend_from_slice(format!("M {mode} inline {q}\n").as_bytes());
                data(&mut s, &r.bytes);
            }
            None => {
                eprintln!(
                    "tenun: error: not exporting {} (not a valid module path)",
                    path.escape_debug()
                );
                skipped += 1;
            }
        }
    }
    if skipped > 0 {
        eprintln!("tenun: {skipped} file(s) left out of the export; the rest was exported");
    }
    s.push(b'\n');

    let mut child = Command::new("git")
        .arg("-C")
        .arg(git_dir)
        .args(["fast-import", "--quiet", "--done"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| die(e));
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&s).unwrap_or_else(|e| die(e));
        stdin.write_all(b"done\n").unwrap_or_else(|e| die(e));
    }
    if !child.wait().unwrap_or_else(|e| die(e)).success() {
        die("git fast-import failed");
    }
    let new = tip(git_dir, branch)?;
    map.insert(new.clone(), heads);
    write_map(root, &map);
    Some(new)
}

fn import_marker(s: &Store, branch: &str) -> std::path::PathBuf {
    let safe: String = branch
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect();
    meta(&s.root).join(format!("git-import-{safe}"))
}

/// Replay new first-parent commits of `branch` as Tenun changes.
/// Returns (commits imported, commits skipped because this replica already has their Tenun changes).
///
/// `elsewhere`: Git commits (12-hex) that some other replica already imported
/// into this repository (changes this replica holds or the hub has), with the
/// change that did. Importing one of them again is refused: it would duplicate
/// every definition (dogfood on Engine, Oct 31).
pub fn import(
    s: &mut Store,
    git_dir: &Path,
    branch: &str,
    elsewhere: &std::collections::HashMap<String, std::sync::Arc<tenun_core::Change>>,
) -> (usize, usize) {
    let Some(tip_id) = tip(git_dir, branch) else {
        die(format!("no branch {branch} in {}", git_dir.display()))
    };
    let marker = import_marker(s, branch);
    let last = std::fs::read_to_string(&marker)
        .ok()
        .map(|x| x.trim().to_string());
    if last.as_deref() == Some(tip_id.as_str()) {
        return (0, 0);
    }
    let mut map = read_map(&s.root);
    let known = |s: &Store, h: &BTreeSet<ChangeId>| h.iter().all(|id| s.repo.get(id).is_some());
    // The Tenun state of the last imported commit: what the next commit is diffed against.
    // `stale`: the map names a state this replica does not hold (changes
    // re-signed by a tenun without the git-map fix). Diffing against
    // everything held would turn work that is not in Git yet into reverts, so
    // a commit that needs diffing stops the import until a known commit (one
    // this replica exported) re-anchors the base (dogfood on Engine, Oct 31).
    let mut stale = false;
    let mut gbase: BTreeSet<ChangeId> = match &last {
        Some(l) => match heads_of_commit(git_dir, &map, l) {
            Some(h) if known(s, &h) => h,
            Some(_) => {
                stale = true;
                BTreeSet::new()
            }
            // Imported by an older tenun (no map): assume everything held came from it.
            None => s.repo.heads().into_iter().collect(),
        },
        None => BTreeSet::new(),
    };
    let mut args = vec!["rev-list", "--reverse", "--first-parent", tip_id.as_str()];
    let not_last;
    if let Some(l) = &last {
        not_last = format!("^{l}");
        args.push(&not_last);
    }
    let list = git(git_dir, &args).unwrap_or_default();
    let (mut imported, mut skipped) = (0, 0);
    let mut prev: Option<String> = None;
    for commit in list.lines().filter(|l| !l.is_empty()) {
        let this = commit.to_string();
        let last_done = prev.replace(this);
        let meta = git(
            git_dir,
            &["log", "-1", "--format=%an <%ae>%x00%s%x00%B", commit],
        )
        .unwrap_or_default();
        let mut parts = meta.splitn(3, '\0');
        let (author, subject, body) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let export = trailer(body, TRAILER).is_some();
        if let Some(h) = map.get(commit).filter(|h| known(s, h)) {
            gbase = h.clone(); // imported before (e.g. via another branch) or exported by us
            stale = false;
            skipped += usize::from(export);
            continue;
        }
        // A commit that claims to be a Tenun export (trailers) but is not in
        // our map: its content is checked, not trusted. Diffed against the
        // claimed heads, a genuine export imports nothing; anything else in
        // it (a Git-side edit with copied trailers) is imported as a change.
        let mut claimed = false;
        if export {
            if let Some(h) = trailer(body, HEADS_TRAILER)
                .and_then(parse_heads)
                .filter(|h| known(s, h))
            {
                gbase = h;
                claimed = true;
                stale = false;
            }
        }
        if !claimed {
            if let Some(c) = elsewhere.get(&commit[..12]) {
                write_map(&s.root, &map);
                if let Some(p) = &last_done {
                    std::fs::write(&marker, p).unwrap_or_else(|e| die(e));
                }
                die(format!(
                    "Git commit {} is already in this repository: change {} (by key {}) imported it from another replica. \
                     Importing the same history again would duplicate every definition, so nothing was imported. \
                     Run `tenun git import` / `tenun git sync` only from the replica that imported it first; \
                     other replicas join with `tenun pull`",
                    &commit[..12],
                    c.id.short(),
                    tenun_cli::store::short_key(&c.body.author)
                ));
            }
        }
        if stale {
            write_map(&s.root, &map);
            if let Some(p) = &last_done {
                std::fs::write(&marker, p).unwrap_or_else(|e| die(e));
            }
            die(format!(
                "the Tenun state of the last imported Git commit {} is not in this replica (its changes were re-signed by an older tenun), \
                 so Git commit {} cannot be imported safely: it could revert work that is not in Git yet. Nothing was imported. \
                 If {branch} has no Git-only commits since then, run `tenun git export <repo> --branch {branch}` once to re-anchor the bridge. \
                 Do not import the same history into a second replica that joins this hub: it duplicates every definition",
                last.as_deref().map_or("?", |l| &l[..l.len().min(12)]),
                &commit[..12]
            ));
        }
        let tree = tree_files(git_dir, commit);
        let max = s.max_file_size();
        let (small, large): (Vec<String>, Vec<String>) =
            tree.keys().cloned().partition(|p| tree[p].size <= max);
        for p in &large {
            eprintln!(
                "tenun: commit {}: {p} is larger than the {max}-byte limit; not imported (never deleted)",
                &commit[..12]
            );
        }
        let files: BTreeMap<String, FileData> = read_blobs(git_dir, commit, &small)
            .into_iter()
            .map(|(p, bytes)| {
                let exec = tree[&p].exec;
                (p, FileData { bytes, exec })
            })
            .collect();
        let not_imported: BTreeSet<String> = large.into_iter().collect();
        let current: BTreeSet<ChangeId> = s.repo.heads().into_iter().collect();
        let base_repo = if gbase == current {
            None
        } else {
            Some(history_view(&s.repo, &gbase))
        };
        let pending = match diff_tree(base_repo.as_ref().unwrap_or(&s.repo), &files, &not_imported)
        {
            Ok(p) => p,
            Err(e) => {
                // Stop here, with everything before this commit recorded, and
                // fail: skipping it would advance past it for good (review 2
                // round 2, R2-M3).
                write_map(&s.root, &map);
                if let Some(p) = &last_done {
                    std::fs::write(&marker, p).unwrap_or_else(|e| die(e));
                }
                die(format!(
                    "cannot import Git commit {} ({e}); fix it on the Git side and run the import again",
                    &commit[..12]
                ));
            }
        };
        for (m, e) in &pending.unparsable {
            eprintln!(
                "tenun: skipping commit {}'s {m} (does not parse: {e}); its other files are imported, and export leaves {m} as Git has it",
                &commit[..12]
            );
        }
        for m in &pending.conflicted {
            eprintln!(
                "tenun: commit {} has conflict markers in {m}; not imported",
                &commit[..12]
            );
        }
        if !pending.is_clean() {
            let what = if claimed {
                " (claimed to be a Tenun export; its content differed)"
            } else {
                ""
            };
            let made = s
                .commit_on(
                    &gbase,
                    pending.modules,
                    &format!("git {}: {subject} ({author}){what}", &commit[..12]),
                )
                .unwrap_or_else(|e| die(e));
            let linked = s.link_references(&made, &files).unwrap_or_else(|e| die(e));
            let made = if linked.is_empty() { made } else { linked };
            gbase = made.iter().map(|c| c.id).collect();
            imported += 1;
        } else if claimed {
            skipped += 1;
        }
        map.insert(commit.to_string(), gbase.clone());
    }
    std::fs::write(&marker, &tip_id).unwrap_or_else(|e| die(e));
    write_map(&s.root, &map);
    // Importing into the Git work tree itself: its files are the imported state.
    let same_dir = git_dir.canonicalize().ok() == Some(s.root.clone());
    if same_dir && git(git_dir, &["rev-parse", "HEAD"]).as_deref() == Some(tip_id.as_str()) {
        s.set_base(gbase).unwrap_or_else(|e| die(e));
    }
    (imported, skipped)
}

#[cfg(test)]
mod tests {
    use super::fast_import_path;

    #[test]
    fn fast_import_paths_are_validated_and_quoted() {
        assert_eq!(
            fast_import_path("billing/a.py").as_deref(),
            Some("\"billing/a.py\"")
        );
        assert_eq!(
            fast_import_path("a \"b\".py").as_deref(),
            Some("\"a \\\"b\\\".py\"")
        );
        for bad in [
            "billing/a.py\ndata 2\nx\nM 100644 inline .github/workflows/pwn.yml",
            "billing/../.github/workflows/pwn.yml",
            ".tenun/key.py",
            "/abs.py",
            "a\\b.py",
        ] {
            assert_eq!(fast_import_path(bad), None, "{bad:?}");
        }
    }
}
