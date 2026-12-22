//! A thin wrapper over the `git` command for the trust layer: read commits
//! and paths, write the trust ref with plumbing, and set config. Runs in the
//! given directory and inherits the environment, so it also works inside Git
//! hooks (which set `GIT_DIR` and `GIT_INDEX_FILE`).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{bail, Result};

pub const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

#[derive(Clone, Debug)]
pub struct Git {
    pub dir: PathBuf,
    /// Per-process memo of immutable objects, keyed by full commit id (perf-1).
    /// Commit ids name their content, so a cached entry can never go stale.
    cache: std::sync::Arc<std::sync::Mutex<GitCache>>,
}

/// Parsed commits, changed paths and the new-side `mode:sha` of each changed
/// path, filled in batches by [`Git::prefetch`] (one `cat-file --batch` and
/// one `diff-tree --stdin` for a whole range instead of 2-3 spawns per commit).
#[derive(Debug, Default)]
struct GitCache {
    commits: std::collections::HashMap<String, CommitObj>,
    changed: std::collections::HashMap<String, Vec<String>>,
    new_blobs: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// The parent side of the same diff: `mode:sha` by path.
    old_blobs: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
}

/// A full object id (SHA-1 or SHA-256), the only kind of key the cache takes.
fn is_full_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// (path, old `mode:sha`, new `mode:sha`).
pub type StagedBlob = (String, Option<String>, Option<String>);

/// One entry of `diff-tree --raw -z` output.
struct RawEntry {
    /// The commit the entry belongs to (the last header seen).
    commit: Option<String>,
    path: String,
    /// `mode:sha` on the old side, None when the path was added.
    old: Option<String>,
    /// `mode:sha` on the new side, None when the path was deleted.
    new: Option<String>,
}

/// Parse `git diff-tree --stdin -r --raw -z --no-renames` output. Each entry is
/// a meta token (`:<old mode> <new mode> <old sha> <new sha> <status>`) followed
/// by exactly one path token, so a path is never read as a header whatever its
/// bytes are; any other token is a commit header (`<sha>`, maybe with a
/// trailing ` (from <parent>)` under `-m`).
fn parse_raw(out: &[u8]) -> Result<(Vec<RawEntry>, std::collections::HashSet<String>)> {
    let mut v = Vec::new();
    let mut headers = std::collections::HashSet::new();
    let mut commit: Option<String> = None;
    let mut toks = out.split(|b| *b == 0);
    while let Some(t) = toks.next() {
        let t = t.strip_prefix(b"\n").unwrap_or(t);
        if t.is_empty() {
            continue;
        }
        if t[0] == b':' {
            let meta = String::from_utf8_lossy(&t[1..]).into_owned();
            let f: Vec<&str> = meta.split_whitespace().collect();
            let Some(path) = toks.next() else {
                bail!("git diff-tree: entry without a path");
            };
            if f.len() < 5 {
                bail!("git diff-tree: unexpected entry `{meta}`");
            }
            let added = f[0].bytes().all(|b| b == b'0');
            let deleted = f[1].bytes().all(|b| b == b'0');
            v.push(RawEntry {
                commit: commit.clone(),
                path: String::from_utf8_lossy(path).into_owned(),
                old: (!added).then(|| format!("{}:{}", f[0], f[2])),
                new: (!deleted).then(|| format!("{}:{}", f[1], f[3])),
            });
        } else {
            let h = String::from_utf8_lossy(t);
            let id = h.split_whitespace().next().unwrap_or("").to_string();
            if !is_full_id(&id) {
                bail!("git diff-tree: unexpected header `{h}`");
            }
            headers.insert(id.clone());
            commit = Some(id);
        }
    }
    Ok((v, headers))
}

/// (path, new `mode:sha` or None if deleted) for every entry of raw
/// `diff-tree -z` output, in order.
pub fn raw_new_entries(out: &[u8]) -> Result<Vec<(String, Option<String>)>> {
    Ok(parse_raw(out)?
        .0
        .into_iter()
        .map(|e| (e.path, e.new))
        .collect())
}

/// Parse `git cat-file --batch` output: (id, type, content) per object, in order.
fn parse_batch(out: &[u8]) -> Result<Vec<(String, String, Vec<u8>)>> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < out.len() {
        let nl = out[i..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|p| i + p)
            .ok_or_else(|| crate::Error("git cat-file --batch: truncated header".into()))?;
        let head = String::from_utf8_lossy(&out[i..nl]).into_owned();
        let f: Vec<&str> = head.split(' ').collect();
        if f.len() != 3 {
            bail!("git cat-file --batch: {head}");
        }
        let size: usize = f[2]
            .parse()
            .map_err(|_| crate::Error(format!("git cat-file --batch: {head}")))?;
        let start = nl + 1;
        let end = start + size;
        if out.get(end) != Some(&b'\n') {
            bail!("git cat-file --batch: truncated object {}", f[0]);
        }
        v.push((f[0].to_string(), f[1].to_string(), out[start..end].to_vec()));
        i = end + 1;
    }
    Ok(v)
}

/// One parsed commit object.
#[derive(Clone, Debug)]
pub struct CommitObj {
    pub sha: String,
    pub parents: Vec<String>,
    pub tree: String,
    pub author: String,
    pub committer: String,
    /// The `gpgsig` header (continuation lines joined), if any.
    pub signature: Option<String>,
    /// The bytes that were signed: the object without its signature headers.
    pub payload: Vec<u8>,
    pub message: String,
    /// Set when signature headers are ambiguous: more than one, only the
    /// SHA-256 one, or an unknown `gpgsig*` header. Git and Tenun could then
    /// disagree about what was signed, so `verify` refuses the commit.
    pub sig_anomaly: Option<String>,
}

impl CommitObj {
    pub fn subject(&self) -> &str {
        self.message.lines().next().unwrap_or("")
    }

    /// `Name <email>` of the author line (without the date).
    pub fn author_ident(&self) -> &str {
        ident(&self.author)
    }

    pub fn committer_ident(&self) -> &str {
        ident(&self.committer)
    }

    /// Committer timestamp (seconds), as the committer claims it. Never used
    /// for expiry: it is set by whoever made the commit.
    pub fn committer_time(&self) -> Option<i64> {
        let l = &self.committer;
        let close = l.rfind('>')?;
        l[close + 1..].split_whitespace().next()?.parse().ok()
    }
}

fn ident(line: &str) -> &str {
    match line.rfind('>') {
        Some(i) => &line[..=i],
        None => line,
    }
}

/// Parse a raw commit object. Signature headers (`gpgsig`, `gpgsig-sha256`)
/// and their continuation lines are removed from the payload, which is what
/// Git signs.
pub fn parse_commit(sha: &str, raw: &[u8]) -> Result<CommitObj> {
    let split = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|i| i + 1)
        .unwrap_or(raw.len());
    let head = &raw[..split];
    let msg = &raw[split..];
    let msg = msg.strip_prefix(b"\n").unwrap_or(msg);
    let mut payload = Vec::with_capacity(raw.len());
    let mut sig: Option<String> = None;
    let mut in_sig = false;
    let mut c = CommitObj {
        sha: sha.to_string(),
        parents: vec![],
        tree: String::new(),
        author: String::new(),
        committer: String::new(),
        signature: None,
        payload: vec![],
        message: String::from_utf8_lossy(msg).into_owned(),
        sig_anomaly: None,
    };
    let mut n_sig = 0;
    let mut n_sha256 = 0;
    for line in head.split_inclusive(|b| *b == b'\n') {
        if let Some(cont) = line.strip_prefix(b" ") {
            if in_sig {
                if let Some(s) = sig.as_mut() {
                    s.push('\n');
                    s.push_str(String::from_utf8_lossy(cont).trim_end_matches('\n'));
                }
                continue;
            }
            payload.extend_from_slice(line);
            continue;
        }
        in_sig = false;
        let text = String::from_utf8_lossy(line);
        let text = text.trim_end_matches('\n');
        let (k, v) = text.split_once(' ').unwrap_or((text, ""));
        if k.starts_with("gpgsig") && k != "gpgsig" && k != "gpgsig-sha256" {
            c.sig_anomaly = Some(format!("unknown signature header `{k}`"));
        }
        match k {
            "gpgsig" | "gpgsig-sha256" => {
                if k == "gpgsig" {
                    n_sig += 1;
                } else {
                    n_sha256 += 1;
                }
                in_sig = true;
                if k == "gpgsig" || sig.is_none() {
                    sig = Some(v.to_string());
                }
                continue;
            }
            "tree" => c.tree = v.to_string(),
            "parent" => c.parents.push(v.to_string()),
            "author" => c.author = v.to_string(),
            "committer" => c.committer = v.to_string(),
            _ => {}
        }
        payload.extend_from_slice(line);
    }
    payload.extend_from_slice(&raw[split..]);
    if n_sig > 1 || n_sha256 > 1 {
        c.sig_anomaly = Some("more than one signature header".into());
    } else if n_sig == 0 && n_sha256 == 1 {
        c.sig_anomaly = Some(
            "only a gpgsig-sha256 signature, which Git does not check in this repository".into(),
        );
    }
    c.signature = sig;
    c.payload = payload;
    Ok(c)
}

impl Git {
    pub fn new(dir: impl Into<PathBuf>) -> Git {
        Git {
            dir: dir.into(),
            cache: Default::default(),
        }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new("git");
        c.current_dir(&self.dir);
        // `git replace` objects and grafts could make Git show one commit in
        // place of another; Tenun always judges the real objects (R4-L1).
        c.env("GIT_NO_REPLACE_OBJECTS", "1");
        c.env_remove("GIT_GRAFT_FILE");
        c
    }

    /// Run git; stdout as bytes on success.
    pub fn bytes(&self, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut c = self.cmd();
        c.args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c
            .spawn()
            .map_err(|e| crate::Error(format!("cannot run git: {e}")))?;
        if let Some(i) = input {
            let mut stdin = child.stdin.take().unwrap();
            let data = i.to_vec();
            let h = std::thread::spawn(move || {
                let _ = stdin.write_all(&data);
            });
            let out = child.wait_with_output()?;
            let _ = h.join();
            return finish(args, out);
        }
        finish(args, child.wait_with_output()?)
    }

    /// Run git; trimmed stdout.
    pub fn run(&self, args: &[&str]) -> Result<String> {
        let b = self.bytes(args, None)?;
        Ok(String::from_utf8_lossy(&b).trim_end().to_string())
    }

    pub fn run_in(&self, args: &[&str], input: &[u8]) -> Result<String> {
        let b = self.bytes(args, Some(input))?;
        Ok(String::from_utf8_lossy(&b).trim_end().to_string())
    }

    /// Run git with extra environment variables; trimmed stdout.
    pub fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Result<String> {
        let mut c = self.cmd();
        c.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            c.env(k, v);
        }
        let out = finish(args, c.output()?)?;
        Ok(String::from_utf8_lossy(&out).trim_end().to_string())
    }

    /// Exit status only (true = 0).
    pub fn ok(&self, args: &[&str]) -> bool {
        self.cmd()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub fn toplevel(&self) -> Result<PathBuf> {
        Ok(PathBuf::from(self.run(&["rev-parse", "--show-toplevel"])?))
    }

    /// The common `.git` directory (shared by linked worktrees), absolute.
    pub fn common_dir(&self) -> Result<PathBuf> {
        let p = PathBuf::from(self.run(&["rev-parse", "--git-common-dir"])?);
        Ok(if p.is_absolute() { p } else { self.dir.join(p) })
    }

    /// This worktree's own `.git` directory, absolute.
    pub fn git_dir(&self) -> Result<PathBuf> {
        let p = PathBuf::from(self.run(&["rev-parse", "--git-dir"])?);
        Ok(if p.is_absolute() { p } else { self.dir.join(p) })
    }

    /// Full sha of a revision, or None.
    pub fn resolve(&self, rev: &str) -> Option<String> {
        self.run(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
        .ok()
        .filter(|s| !s.is_empty())
    }

    pub fn ref_sha(&self, refname: &str) -> Option<String> {
        self.run(&["rev-parse", "--verify", "--quiet", refname])
            .ok()
            .filter(|s| !s.is_empty())
    }

    pub fn is_ancestor(&self, a: &str, b: &str) -> bool {
        self.ok(&["merge-base", "--is-ancestor", a, b])
    }

    /// Commits in a range spec (`a..b`, `a...b`, a single rev = its whole
    /// history), oldest first, parents before children.
    pub fn rev_list(&self, spec: &[&str]) -> Result<Vec<String>> {
        let mut args = vec!["rev-list", "--topo-order", "--reverse"];
        args.extend_from_slice(spec);
        let out = self.run(&args)?;
        Ok(out.lines().map(str::to_string).collect())
    }

    pub fn commit(&self, sha: &str) -> Result<CommitObj> {
        if let Some(c) = self.cache.lock().unwrap().commits.get(sha) {
            return Ok(c.clone());
        }
        let raw = self.bytes(&["cat-file", "commit", sha], None)?;
        let c = parse_commit(sha, &raw)?;
        if is_full_id(sha) {
            self.cache
                .lock()
                .unwrap()
                .commits
                .insert(sha.to_string(), c.clone());
        }
        Ok(c)
    }

    /// Read many objects with one `git cat-file --batch`: (type, content) by id.
    /// A missing object is an error, as with `cat-file <type> <id>`.
    pub fn read_objects(
        &self,
        ids: &[String],
    ) -> Result<std::collections::HashMap<String, (String, Vec<u8>)>> {
        let mut m = std::collections::HashMap::new();
        if ids.is_empty() {
            return Ok(m);
        }
        for id in ids {
            if !is_full_id(id) {
                bail!("not a full object id: {id}");
            }
        }
        let input = ids.join("\n") + "\n";
        let out = self.bytes(&["cat-file", "--batch"], Some(input.as_bytes()))?;
        for (id, ty, data) in parse_batch(&out)? {
            m.insert(id, (ty, data));
        }
        for id in ids {
            if !m.contains_key(id) {
                bail!("git cat-file: object {id} missing");
            }
        }
        Ok(m)
    }

    /// Load the commits of a range in two git processes instead of two or
    /// three per commit: the objects with `cat-file --batch`, and the changed
    /// paths (with their new blob ids) of every non-merge commit with one
    /// `diff-tree --stdin`, each commit given with its parent explicitly.
    /// Merges keep the per-merge analysis in [`Git::changed_paths`]. Any
    /// failure here only skips the cache: the per-commit path still runs
    /// and reports the error the way it always did.
    pub fn prefetch(&self, shas: &[String]) {
        let want: Vec<String> = {
            let c = self.cache.lock().unwrap();
            shas.iter()
                .filter(|s| is_full_id(s) && !c.commits.contains_key(*s))
                .cloned()
                .collect()
        };
        if let Ok(objs) = self.read_objects(&want) {
            let mut c = self.cache.lock().unwrap();
            for (id, (ty, data)) in objs {
                if ty == "commit" {
                    if let Ok(obj) = parse_commit(&id, &data) {
                        c.commits.insert(id, obj);
                    }
                }
            }
        }
        let mut lines = String::new();
        let mut asked = Vec::new();
        {
            let c = self.cache.lock().unwrap();
            for s in shas {
                if c.changed.contains_key(s) {
                    continue;
                }
                let Some(obj) = c.commits.get(s) else {
                    continue;
                };
                match obj.parents.as_slice() {
                    [] => lines.push_str(&format!("{s}\n")),
                    [p] if is_full_id(p) => lines.push_str(&format!("{s} {p}\n")),
                    _ => continue,
                }
                asked.push(s.clone());
            }
        }
        if asked.is_empty() {
            return;
        }
        let Ok(out) = self.bytes(
            &[
                "diff-tree",
                "--stdin",
                "-r",
                "--root",
                "--raw",
                "-z",
                "--no-renames",
                "--no-abbrev",
                "--always",
            ],
            Some(lines.as_bytes()),
        ) else {
            return;
        };
        // `--always` prints a header even for an empty diff, so every commit
        // asked about gets an entry (possibly empty).
        let (entries, headers) = match parse_raw(&out) {
            Ok((e, h)) if e.iter().all(|x| x.commit.is_some()) => (e, h),
            _ => return,
        };
        let mut paths: std::collections::HashMap<String, Vec<String>> = Default::default();
        let mut blobs: std::collections::HashMap<
            String,
            std::collections::HashMap<String, String>,
        > = Default::default();
        let mut old_blobs = blobs.clone();
        for e in entries {
            let id = e.commit.unwrap();
            if let Some(o) = &e.old {
                old_blobs
                    .entry(id.clone())
                    .or_default()
                    .insert(e.path.clone(), o.clone());
            }
            if let Some(n) = &e.new {
                blobs
                    .entry(id.clone())
                    .or_default()
                    .insert(e.path.clone(), n.clone());
            }
            paths.entry(id).or_default().push(e.path);
        }
        let mut c = self.cache.lock().unwrap();
        for s in asked {
            if !headers.contains(&s) {
                continue; // not answered: the per-commit path handles it
            }
            let mut v = paths.remove(&s).unwrap_or_default();
            v.sort();
            v.dedup();
            c.new_blobs
                .insert(s.clone(), blobs.remove(&s).unwrap_or_default());
            c.old_blobs
                .insert(s.clone(), old_blobs.remove(&s).unwrap_or_default());
            c.changed.insert(s, v);
        }
    }

    /// `blobs(c, paths)` for paths `c` changed: from the prefetched diff when
    /// there is one (no `ls-tree`), else `ls-tree` as before.
    pub fn blobs_changed_at(
        &self,
        c: &CommitObj,
        paths: &[String],
    ) -> Result<std::collections::HashMap<String, String>> {
        if c.parents.len() <= 1 {
            let cache = self.cache.lock().unwrap();
            if let (Some(nb), Some(ch)) = (cache.new_blobs.get(&c.sha), cache.changed.get(&c.sha)) {
                if paths.iter().all(|p| ch.binary_search(p).is_ok()) {
                    return Ok(paths
                        .iter()
                        .filter_map(|p| nb.get(p).map(|b| (p.clone(), b.clone())))
                        .collect());
                }
            }
        }
        self.blobs(&c.sha, paths)
    }

    /// What `paths` held (`mode:sha`) before `c`, in every parent.
    pub fn blobs_before(&self, c: &CommitObj, paths: &[String]) -> Result<Vec<String>> {
        if c.parents.len() <= 1 {
            if let Some(m) = self.cache.lock().unwrap().old_blobs.get(&c.sha) {
                return Ok(paths.iter().filter_map(|p| m.get(p).cloned()).collect());
            }
        }
        let mut v = Vec::new();
        for p in &c.parents {
            v.extend(self.blobs(p, paths)?.into_values());
        }
        Ok(v)
    }

    /// Staged changes: (path, old `mode:sha`, new `mode:sha`).
    pub fn staged_blobs(&self) -> Result<Vec<StagedBlob>> {
        let out = self.bytes(
            &[
                "diff",
                "--cached",
                "--raw",
                "--no-renames",
                "--no-abbrev",
                "-z",
            ],
            None,
        )?;
        Ok(parse_raw(&out)?
            .0
            .into_iter()
            .map(|e| (e.path, e.old, e.new))
            .collect())
    }

    /// Hand each of `ids` that is at most `max` bytes to `f`, reading a
    /// bounded amount at a time.
    pub fn each_blob(
        &self,
        ids: &[String],
        max: usize,
        mut f: impl FnMut(&str, &[u8]),
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let out = self.bytes(
            &["cat-file", "--batch-check"],
            Some((ids.join("\n") + "\n").as_bytes()),
        )?;
        let mut group: Vec<String> = Vec::new();
        let mut bytes = 0;
        for l in String::from_utf8_lossy(&out).lines() {
            let w: Vec<&str> = l.split(' ').collect();
            let size: usize = match w.as_slice() {
                [_, "blob", n] => n
                    .parse()
                    .map_err(|_| crate::Error(format!("git cat-file --batch-check: {l}")))?,
                _ => bail!("git cat-file --batch-check: {l}"),
            };
            if size > max {
                continue;
            }
            if bytes + size > (64 << 20) && !group.is_empty() {
                for (id, (_, data)) in self.read_objects(&std::mem::take(&mut group))? {
                    f(&id, &data);
                }
                bytes = 0;
            }
            bytes += size;
            group.push(w[0].to_string());
        }
        for (id, (_, data)) in self.read_objects(&group)? {
            f(&id, &data);
        }
        Ok(())
    }

    /// Paths that differ between two commits (`None` = the empty tree).
    pub fn diff_names(&self, a: Option<&str>, b: &str) -> Result<Vec<String>> {
        let out = match a {
            Some(a) => self.bytes(
                &["diff-tree", "-r", "--no-renames", "--name-only", "-z", a, b],
                None,
            )?,
            None => self.bytes(
                &["ls-tree", "-r", "--name-only", "-z", "--full-tree", b],
                None,
            )?,
        };
        Ok(out
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect())
    }

    /// Blob ids of `paths` at `rev` (absent paths are missing from the map).
    pub fn blobs(
        &self,
        rev: &str,
        paths: &[String],
    ) -> Result<std::collections::HashMap<String, String>> {
        let mut m = std::collections::HashMap::new();
        if paths.is_empty() {
            return Ok(m);
        }
        for chunk in paths.chunks(500) {
            let mut args = vec![
                "--literal-pathspecs",
                "ls-tree",
                "-r",
                "-z",
                "--full-tree",
                rev,
                "--",
            ];
            args.extend(chunk.iter().map(String::as_str));
            let out = self.bytes(&args, None)?;
            for e in out.split(|b| *b == 0).filter(|s| !s.is_empty()) {
                let e = String::from_utf8_lossy(e);
                if let Some((meta, name)) = e.split_once('\t') {
                    let mut f = meta.split_whitespace();
                    let mode = f.next().unwrap_or("");
                    let sha = f.nth(1).unwrap_or("");
                    // The mode is part of the content (a file turned executable or into a link).
                    m.insert(name.to_string(), format!("{mode}:{sha}"));
                }
            }
        }
        Ok(m)
    }

    /// Paths a commit changes.
    ///
    /// A normal commit: against its parent (or the empty tree).
    ///
    /// A merge is judged against **every** parent (review findings B1 and
    /// R2-B1). Path X counts as changed by the merge when the result differs
    /// from some parent Pi's version, unless another parent Pj both holds
    /// exactly the result and changed X on its own side since
    /// `merge-base(Pi, Pj)`. So a merge that drops a parent's change (`-s
    /// ours`, an old first parent, an old "excusing" parent) counts as
    /// changing those paths. `.tenun-trust.json` is never excused.
    #[allow(clippy::needless_range_loop, clippy::map_entry)]
    pub fn changed_paths(&self, c: &CommitObj) -> Result<Vec<String>> {
        if let Some(v) = self.cache.lock().unwrap().changed.get(&c.sha) {
            return Ok(v.clone());
        }
        let v = self.changed_paths_uncached(c)?;
        if is_full_id(&c.sha) {
            self.cache
                .lock()
                .unwrap()
                .changed
                .insert(c.sha.clone(), v.clone());
        }
        Ok(v)
    }

    #[allow(clippy::needless_range_loop, clippy::map_entry)]
    fn changed_paths_uncached(&self, c: &CommitObj) -> Result<Vec<String>> {
        if c.parents.len() <= 1 {
            let mut v = match c.parents.first() {
                None => self.diff_names(None, &c.sha)?,
                Some(p1) => self.diff_names(Some(p1), &c.sha)?,
            };
            v.sort();
            v.dedup();
            return Ok(v);
        }
        // perf-1: one raw diff per parent gives both sides' `mode:sha` of
        // every path that differs, so the merge result and each parent's
        // version of every candidate path come without `ls-tree` (a path
        // missing from parent i's diff is the same in Pi as in the result).
        let mut diffs: Vec<std::collections::HashMap<String, Option<String>>> = Vec::new();
        let mut result: std::collections::HashMap<String, String> = Default::default();
        let mut cand: Vec<String> = Vec::new();
        for p in &c.parents {
            let out = self.bytes(
                &[
                    "diff-tree",
                    "-r",
                    "--raw",
                    "-z",
                    "--no-renames",
                    "--no-abbrev",
                    p,
                    &c.sha,
                ],
                None,
            )?;
            let mut d = std::collections::HashMap::new();
            for e in parse_raw(&out)?.0 {
                if let Some(n) = &e.new {
                    result.insert(e.path.clone(), n.clone());
                }
                cand.push(e.path.clone());
                d.insert(e.path, e.old);
            }
            diffs.push(d);
        }
        cand.sort();
        cand.dedup();
        let mut at: Vec<std::collections::HashMap<String, String>> = Vec::new();
        for d in &diffs {
            let mut m = std::collections::HashMap::new();
            for x in &cand {
                let v = match d.get(x) {
                    Some(old) => old.clone(),
                    None => result.get(x).cloned(),
                };
                if let Some(v) = v {
                    m.insert(x.clone(), v);
                }
            }
            at.push(m);
        }
        type Blobs = std::collections::HashMap<String, String>;
        let mut base_cache: std::collections::HashMap<(usize, usize), Option<Blobs>> =
            Default::default();
        let mut out = Vec::new();
        for x in &cand {
            if x == super::store::CONFIG_FILE {
                out.push(x.clone());
                continue;
            }
            let r = result.get(x);
            let mut changed = false;
            for i in 0..c.parents.len() {
                if at[i].get(x) == r {
                    continue;
                }
                // Differs from Pi: is the difference Pj's own change?
                let mut explained = false;
                for j in 0..c.parents.len() {
                    if j == i || at[j].get(x) != r {
                        continue;
                    }
                    let key = (i.min(j), i.max(j));
                    if !base_cache.contains_key(&key) {
                        // Every best common ancestor (finding R3-H1). With
                        // more than one, "Pj's own side changed X" is
                        // ambiguous, so nothing is excused.
                        let all: Vec<String> = self
                            .run(&["merge-base", "--all", &c.parents[i], &c.parents[j]])
                            .map(|s| s.lines().map(str::to_string).collect())
                            .unwrap_or_default();
                        let m = match all.as_slice() {
                            [] => Some(Default::default()),
                            [b] => Some(self.blobs(b, &cand)?),
                            _ => None,
                        };
                        base_cache.insert(key, m);
                    }
                    if let Some(base) = &base_cache[&key] {
                        if base.get(x) != at[j].get(x) {
                            explained = true;
                            break;
                        }
                    }
                }
                if !explained {
                    changed = true;
                    break;
                }
            }
            if changed {
                out.push(x.clone());
            }
        }
        Ok(out)
    }

    /// Paths staged in the index (added, changed or deleted), relative to the top.
    pub fn staged_paths(&self) -> Result<Vec<String>> {
        let out = self.bytes(
            &["diff", "--cached", "--name-only", "--no-renames", "-z"],
            None,
        )?;
        Ok(out
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect())
    }

    /// File content at a revision, or None if absent.
    pub fn show_file(&self, rev: &str, path: &str) -> Option<Vec<u8>> {
        self.bytes(&["cat-file", "blob", &format!("{rev}:{path}")], None)
            .ok()
    }

    pub fn config_get(&self, key: &str) -> Option<String> {
        self.run(&["config", "--get", key])
            .ok()
            .filter(|s| !s.is_empty())
    }

    /// The last value of each of `keys` (lower-case `section.name`), with one
    /// `git config --get-regexp`; same answers as `config_get` per key.
    pub fn config_get_many(&self, keys: &[&str]) -> std::collections::HashMap<String, String> {
        let mut m = std::collections::HashMap::new();
        let re = format!(
            "^({})$",
            keys.iter()
                .map(|k| k.replace('.', "\\."))
                .collect::<Vec<_>>()
                .join("|")
        );
        if let Ok(out) = self.bytes(&["config", "-z", "--get-regexp", &re], None) {
            for e in out.split(|b| *b == 0).filter(|s| !s.is_empty()) {
                let e = String::from_utf8_lossy(e);
                let (k, v) = e.split_once('\n').unwrap_or((&e, ""));
                if keys.contains(&k) {
                    m.insert(k.to_string(), v.to_string());
                }
            }
        }
        m
    }

    pub fn hash_blob(&self, data: &[u8]) -> Result<String> {
        self.run_in(&["hash-object", "-w", "--stdin"], data)
    }

    pub fn read_blob(&self, sha: &str) -> Result<Vec<u8>> {
        self.bytes(&["cat-file", "blob", sha], None)
    }

    /// Entries (`mode type sha\tname`) of a tree-ish, recursively.
    pub fn ls_tree(&self, treeish: &str) -> Result<Vec<(String, String)>> {
        let out = self.bytes(&["ls-tree", "-r", "-z", treeish], None)?;
        let mut v = Vec::new();
        for e in out.split(|b| *b == 0).filter(|s| !s.is_empty()) {
            let e = String::from_utf8_lossy(e);
            if let Some((meta, name)) = e.split_once('\t') {
                if let Some(sha) = meta.split_whitespace().nth(2) {
                    v.push((name.to_string(), sha.to_string()));
                }
            }
        }
        Ok(v)
    }

    /// Commit `tree` with `parents` and `msg` under a fixed tool identity
    /// (so it works where no user.name is configured).
    pub fn commit_tree(&self, tree: &str, parents: &[String], msg: &str) -> Result<String> {
        let mut args = vec!["commit-tree".to_string(), tree.to_string()];
        for p in parents {
            args.push("-p".into());
            args.push(p.clone());
        }
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut c = self.cmd();
        c.args(&a)
            .env("GIT_AUTHOR_NAME", "tenun")
            .env("GIT_AUTHOR_EMAIL", "tenun@localhost")
            .env("GIT_COMMITTER_NAME", "tenun")
            .env("GIT_COMMITTER_EMAIL", "tenun@localhost")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn()?;
        child.stdin.take().unwrap().write_all(msg.as_bytes())?;
        let out = child.wait_with_output()?;
        let b = finish(&a, out)?;
        Ok(String::from_utf8_lossy(&b).trim().to_string())
    }
}

fn finish(args: &[&str], out: std::process::Output) -> Result<Vec<u8>> {
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr);
        bail!("git {} failed: {}", args.join(" "), e.trim());
    }
    Ok(out.stdout)
}

/// The Git working tree containing `start`, if any.
pub fn find_git(start: &Path) -> Option<Git> {
    let g = Git::new(start);
    g.toplevel().ok().map(Git::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch repository with every shape of history the batched reads
    /// must agree on: a root commit, edits, a delete, a file turned into a
    /// folder, an exec-bit flip, an empty commit, an honest merge and an
    /// `-s ours` merge that drops a side's change.
    fn shapes_repo() -> (PathBuf, Vec<String>) {
        let d = std::env::temp_dir().join(format!(
            "tenun-perf1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let sh = |script: &str| {
            let o = Command::new("sh")
                .arg("-c")
                .arg(script)
                .current_dir(&d)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        };
        sh("git init -q -b main . && git config user.name t && git config user.email t@x && git config commit.gpgsign false \
            && mkdir -p a records && echo 1 > a/x.json && echo r1 > records/one && echo k > f && git add . && git commit -qm root \
            && echo 2 >> a/x.json && git rm -q f && mkdir f && echo in > f/inner && echo r2 > records/two && git add . && git commit -qm edit \
            && chmod +x a/x.json && git commit -qam exec \
            && git commit -q --allow-empty -m empty \
            && git checkout -q -b side && echo s > a/side.txt && echo r3 > records/three && git add . && git commit -qm side \
            && git checkout -q main && echo m > a/main.txt && git add . && git commit -qm main \
            && git merge -q --no-edit side \
            && git checkout -q -b side2 && echo dropped > a/x.json && git commit -qam side2 \
            && git checkout -q main && git merge -q -s ours --no-edit side2 \
            && git update-ref refs/tenun/trust HEAD");
        let g = Git::new(&d);
        let shas = g.rev_list(&["HEAD"]).unwrap();
        (d, shas)
    }

    #[test]
    fn prefetch_agrees_with_the_per_commit_reads() {
        let (d, shas) = shapes_repo();
        let slow = Git::new(&d);
        let fast = Git::new(&d);
        fast.prefetch(&shas);
        assert_eq!(fast.cache.lock().unwrap().commits.len(), shas.len());
        let mut merges = 0;
        for s in &shas {
            let a = slow.commit(s).unwrap();
            let b = fast.commit(s).unwrap();
            assert_eq!(a.payload, b.payload);
            assert_eq!(a.parents, b.parents);
            let pa = Git::new(&d).changed_paths_uncached(&a).unwrap();
            let pb = fast.changed_paths(&b).unwrap();
            assert_eq!(pa, pb, "changed paths of {s}");
            if a.parents.len() > 1 {
                merges += 1;
                continue;
            }
            let want = slow.blobs(s, &pa).unwrap();
            let got = fast.blobs_changed_at(&b, &pa).unwrap();
            assert_eq!(want, got, "blobs of {s}");
        }
        assert_eq!(merges, 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn merge_paths_from_raw_diffs_match_ls_tree() {
        let (d, shas) = shapes_repo();
        let g = Git::new(&d);
        for s in &shas {
            let c = g.commit(s).unwrap();
            if c.parents.len() < 2 {
                continue;
            }
            // Reference: the pre-perf-1 rule, with ls-tree for every side.
            let mut cand: Vec<String> = Vec::new();
            for p in &c.parents {
                cand.extend(g.diff_names(Some(p), s).unwrap());
            }
            cand.sort();
            cand.dedup();
            let result = g.blobs(s, &cand).unwrap();
            let got = g.changed_paths(&c).unwrap();
            for x in &cand {
                let differs_from_some = c
                    .parents
                    .iter()
                    .any(|p| g.blobs(p, std::slice::from_ref(x)).unwrap().get(x) != result.get(x));
                assert!(differs_from_some, "{x}");
            }
            // The -s ours merge keeps main's a/x.json, so it changes it relative to side2.
            if c.message.contains("side2") {
                assert!(got.contains(&"a/x.json".to_string()), "{got:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn batched_trust_records_match_the_ls_tree_walk() {
        let (d, _) = shapes_repo();
        let g = Git::new(&d);
        let (_, recs) = super::super::store::read_records(&g, "refs/tenun/trust").unwrap();
        // Reference: the pre-perf-1 walk.
        let mut seen = std::collections::HashSet::new();
        let mut want = Vec::new();
        for commit in g.rev_list(&["refs/tenun/trust"]).unwrap() {
            for (name, sha) in g.ls_tree(&commit).unwrap() {
                if let Some(n) = name.strip_prefix("records/") {
                    if seen.insert(n.to_string()) {
                        want.push((n.to_string(), g.read_blob(&sha).unwrap()));
                    }
                }
            }
        }
        assert_eq!(recs, want);
        assert_eq!(recs.len(), 3);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn raw_parse_never_reads_a_path_as_a_header() {
        // A path that looks exactly like a commit id stays a path.
        let id = "a".repeat(40);
        let out = format!(
            "{id}\0:100644 100644 {z} {z} M\0{id}\0:000000 100644 {z0} {z} A\0:odd\0",
            z = "b".repeat(40),
            z0 = "0".repeat(40)
        );
        let (v, h) = parse_raw(out.as_bytes()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, id);
        assert_eq!(v[1].path, ":odd");
        assert_eq!(v[1].old, None);
        assert!(h.contains(&id) && h.len() == 1);
        assert!(parse_raw(b"not-a-sha\0").is_err());
    }

    #[test]
    fn config_get_many_matches_config_get() {
        let (d, _) = shapes_repo();
        let g = Git::new(&d);
        let o = Command::new("git")
            .args(["config", "user.signingkey", "key::ssh-ed25519 AAAA"])
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(o.success());
        let m = g.config_get_many(&["gpg.format", "user.signingkey", "user.name"]);
        assert_eq!(
            m.get("user.signingkey").cloned(),
            g.config_get("user.signingkey")
        );
        assert_eq!(m.get("user.name").map(String::as_str), Some("t"));
        assert_eq!(m.get("gpg.format"), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parse_removes_signature_from_payload() {
        let raw = b"tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 5 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NI\n -----END SSH SIGNATURE-----\n\nmsg line\n\nCo-authored-by: x\n";
        let c = parse_commit("abc", raw).unwrap();
        assert_eq!(c.parents, vec!["p"]);
        assert_eq!(
            c.signature.as_deref(),
            Some("-----BEGIN SSH SIGNATURE-----\nU1NI\n-----END SSH SIGNATURE-----")
        );
        assert_eq!(
            String::from_utf8(c.payload.clone()).unwrap(),
            "tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 5 +0000\n\nmsg line\n\nCo-authored-by: x\n"
        );
        assert_eq!(c.subject(), "msg line");
        assert_eq!(c.author_ident(), "A <a@x>");
        assert_eq!(c.committer_time(), Some(5));
    }
}
