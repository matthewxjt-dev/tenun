//! `tenun verify <range>`: check every commit in a Git range against
//! the trust records. This is the check a CI job, the GitHub Action or an
//! auditor runs; it needs only Git, the `.tenun-trust.json` on the base and
//! `refs/tenun/trust`.
//!
//! Per commit:
//! * a Tenun SSH signature must verify over the commit (checked in Rust);
//! * a root's commit is accepted;
//! * an agent key's commit needs one grant whose chain leads to a root, that
//!   allows `write`, covers every path the commit changes, was not expired at
//!   the *push time* (never the commit's own date, which its author sets) and
//!   is not revoked (unless the commit was already in history the revoker
//!   kept);
//! * a commit with no Tenun signature follows the policy in
//!   `.tenun-trust.json`: recognized agents by vendor (see `vendor.rs`),
//!   everything else as `unsigned` (default: needs a human approval).

use serde::Serialize;

use super::gitx::{CommitObj, Git};
use super::store::{Action, At, Authority, Trust, CONFIG_FILE};
use super::{sshkey, vendor};
use crate::{bail, Result};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Ok,
    NeedsApproval,
    Refused,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::NeedsApproval => "needs-approval",
            Status::Refused => "refused",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CommitResult {
    pub sha: String,
    pub subject: String,
    pub author: String,
    /// root, agent, vendor-agent, unsigned, unknown-key, other-signature, bad-signature
    pub signer_kind: String,
    /// Who: a root or grant label, a vendor name, or the author.
    pub signer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// How a vendor was recognized (bot account, trailer, note, …).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    pub paths: Vec<String>,
    pub status: Status,
    pub reason: String,
    #[serde(skip)]
    pub is_merge: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub range: String,
    /// The time expiry was judged at (ms since the epoch).
    pub pushed_at: i64,
    /// Where `.tenun-trust.json` was read from.
    pub config_from: String,
    /// True when the base had no `.tenun-trust.json` and the head's was used.
    pub bootstrap: bool,
    pub trust_tip: Option<String>,
    pub approved: bool,
    pub commits: Vec<CommitResult>,
    pub ok: usize,
    pub needs_approval: usize,
    pub refused: usize,
    /// Distinct agent keys that made commits in the range.
    pub agents: usize,
    pub summary: String,
    /// Records on the trust ref that were ignored, with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_records: Vec<String>,
    /// Things a reader of the evidence should know (e.g. a force-push).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Report {
    pub fn passed(&self) -> bool {
        self.refused == 0 && self.needs_approval == 0
    }
}

#[derive(Default)]
pub struct Opts<'a> {
    pub range: &'a str,
    pub pushed_at_ms: i64,
    /// A person approved exactly this head (e.g. a pull request review bound
    /// to the head sha), so `require-approval` commits pass.
    pub approved: bool,
    /// Read `.tenun-trust.json` from this revision (default: the range base).
    pub config_from: Option<&'a str>,
    /// Allow the first set-up (base without `.tenun-trust.json`) to be judged
    /// by the head's own file. Refused anyway when the base's history ever
    /// had the file (finding B1).
    pub allow_bootstrap: bool,
    /// The trust ref must contain this commit (last tip seen by a trusted
    /// run); refuses a rolled-back trust history (finding H1).
    pub trust_floor: Option<&'a str>,
}

/// Paths whose change needs a root signature or an approval of the head,
/// whatever the grant says: the CI workflows that run the check itself
/// and the code-owner rules (finding B2).
pub const PROTECTED_DEFAULT: &[&str] = &[
    ".github/workflows/",
    ".github/actions/",
    "file:.github/CODEOWNERS",
    "file:CODEOWNERS",
    "file:docs/CODEOWNERS",
];

/// Files and folders, at any depth, that tell AI coding tools what to do or
/// make them (or an editor) run commands. Whoever can change one can steer
/// every agent that opens the repository, so a grant never covers them alone.
const AGENT_CONTROL: &[&str] = &[
    ".claude",
    ".claude-plugin",
    ".codex",
    ".cursor",
    ".gemini",
    ".kiro",
    ".windsurf",
    ".clinerules",
    ".vscode",
    ".devcontainer",
    ".devcontainer.json",
    ".mcp.json",
    ".cursorrules",
    ".windsurfrules",
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agents.override.md",
    "gemini.md",
    "copilot-instructions.md",
];

/// Does `path` control AI tools (see [`AGENT_CONTROL`])? Names compare as a
/// case-insensitive disk sees them. A file or link *named* like one of the
/// folders counts too.
pub fn controls_agents(path: &str) -> bool {
    path.split('/')
        .any(|s| AGENT_CONTROL.contains(&tenun_core::path::folded(s).as_str()))
        || {
            let p = path.to_lowercase();
            p.starts_with(".github/instructions/") || p.starts_with(".github/hooks/")
        }
}

/// Look for keys and tokens the commits add, and ask for a person where one
/// does. Every file version is read and scanned once for the whole range.
fn mark_secrets(git: &Git, commits: &mut [CommitResult], approved: bool) -> Result<()> {
    use crate::secrets::{self, Finding};
    use std::collections::{BTreeSet, HashMap};
    type Sides = (Vec<(String, String)>, Vec<String>);
    // `mode:sha` to the blob id; a submodule's entry is a commit, not a file.
    let blob = |ms: &str| match ms.split_once(':') {
        Some((m, id)) if m != "160000" => Some(id.to_string()),
        _ => None,
    };
    let mut sides: Vec<Option<Sides>> = Vec::with_capacity(commits.len());
    let mut ids = BTreeSet::new();
    for r in commits.iter() {
        // A root signature stands on its own; a refusal already blocks.
        if r.signer_kind == "root" || r.status == Status::Refused || r.paths.is_empty() {
            sides.push(None);
            continue;
        }
        let c = git.commit(&r.sha)?;
        let mut new: Vec<(String, String)> = git
            .blobs_changed_at(&c, &r.paths)?
            .into_iter()
            .filter_map(|(p, ms)| Some((p, blob(&ms)?)))
            .collect();
        new.sort();
        let old: Vec<String> = git
            .blobs_before(&c, &r.paths)?
            .iter()
            .filter_map(|ms| blob(ms))
            .collect();
        ids.extend(new.iter().map(|(_, id)| id.clone()));
        ids.extend(old.iter().cloned());
        sides.push(Some((new, old)));
    }
    let ids: Vec<String> = ids.into_iter().collect();
    let mut found: HashMap<String, Vec<Finding>> = HashMap::new();
    git.each_blob(&ids, secrets::MAX_SCAN, |id, data| {
        let f = secrets::scan(data);
        if !f.is_empty() {
            found.insert(id.to_string(), f);
        }
    })?;
    if found.is_empty() {
        return Ok(());
    }
    for (r, s) in commits.iter_mut().zip(sides) {
        let Some((new, old)) = s else { continue };
        let had: Vec<Finding> = old
            .iter()
            .filter_map(|id| found.get(id))
            .flatten()
            .cloned()
            .collect();
        let hit = new.iter().find_map(|(p, id)| {
            let f = secrets::not_in(found.get(id)?, &had);
            f.first().map(|f| format!("{} at {p}:{}", f.kind, f.line))
        });
        let Some(hit) = hit else { continue };
        if approved {
            r.reason = format!(
                "{}; adds what looks like a secret ({hit}): approved by a reviewer",
                r.reason
            );
        } else {
            let before = if r.status == Status::NeedsApproval {
                format!("; {}", r.reason)
            } else {
                String::new()
            };
            r.status = Status::NeedsApproval;
            r.reason = format!("adds what looks like a secret ({hit}): remove it and replace the key, or get a human approval of this head{before}");
        }
    }
    Ok(())
}

/// The base revision of a range spec: `a..b` → a, `a...b` → merge-base, `^a b` → a.
fn range_base(git: &Git, range: &str) -> Option<String> {
    if let Some((a, b)) = range.split_once("...") {
        let a = if a.is_empty() { "HEAD" } else { a };
        let b = if b.is_empty() { "HEAD" } else { b };
        return git
            .run(&["merge-base", a, b])
            .ok()
            .filter(|s| !s.is_empty());
    }
    if let Some((a, _)) = range.split_once("..") {
        let a = if a.is_empty() { "HEAD" } else { a };
        return git.resolve(a);
    }
    range
        .split_whitespace()
        .find_map(|w| w.strip_prefix('^'))
        .and_then(|a| git.resolve(a))
}

/// Where the head left the protected history, for the whole-range check.
/// `a..b`, `a...b`, `^a b`: merge-base(a, head). `<rev> --not --remotes[=R]`
/// (the pre-push form): merge-base with R's default branch, or the empty
/// tree when R has nothing yet. A single revision: the empty tree (its
/// whole history is checked). Anything else is refused (finding R3-M1).
fn backstop_base(git: &Git, range: &str, head: &str) -> Result<Option<String>> {
    let mb = |b: &str| {
        git.run(&["merge-base", b, head])
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| b.to_string())
    };
    if let Some(b) = range_base(git, range) {
        return Ok(Some(mb(&b)));
    }
    let words: Vec<&str> = range.split_whitespace().collect();
    if words.len() == 1 {
        return Ok(None);
    }
    if words.contains(&"--not") {
        let remote = words
            .iter()
            .find_map(|w| w.strip_prefix("--remotes="))
            .or_else(|| words.contains(&"--remotes").then_some("origin"));
        if let Some(r) = remote {
            for cand in ["HEAD", "main", "master"] {
                if let Some(t) = git.resolve(&format!("refs/remotes/{r}/{cand}")) {
                    return Ok(Some(mb(&t)));
                }
            }
            let any = git
                .run(&[
                    "for-each-ref",
                    "--count=1",
                    "--format=%(refname)",
                    &format!("refs/remotes/{r}/"),
                ])
                .unwrap_or_default();
            if any.is_empty() {
                // Nothing on the remote yet: the whole history is new.
                return Ok(None);
            }
        }
    }
    bail!("cannot check `{range}` as one change: give a base, e.g. origin/main..HEAD")
}

fn range_head(git: &Git, range: &str) -> Option<String> {
    let h = if let Some((_, b)) = range.split_once("...") {
        b
    } else if let Some((_, b)) = range.split_once("..") {
        b
    } else {
        range
            .split_whitespace()
            .find(|w| !w.starts_with('^'))
            .unwrap_or("HEAD")
    };
    git.resolve(if h.is_empty() { "HEAD" } else { h })
}

/// Is `range` the pre-push hook's form, `<rev> --not --remotes[=R]`?
pub fn is_not_remotes_form(range: &str) -> bool {
    let w: Vec<&str> = range.split_whitespace().collect();
    w.len() == 3
        && !w[0].starts_with(['-', '^'])
        && !w[0].contains("..")
        && w[1] == "--not"
        && (w[2] == "--remotes" || (w[2].starts_with("--remotes=") && w[2].len() > 10))
}

/// Accept only range forms whose base Tenun can name (R4-M2, R4-M3):
/// `a..b`, `a...b` (judged as merge-base(a, b)..b, R4-L2), `^a b` / `b ^a`
/// (one negative), a single revision, and the pre-push form. Anything with
/// git options or several negative revisions is refused.
fn normalize_range(git: &Git, range: &str) -> Result<String> {
    if is_not_remotes_form(range) {
        return Ok(range.to_string());
    }
    let w: Vec<&str> = range.split_whitespace().collect();
    if w.is_empty() {
        bail!("give a range to check, e.g. origin/main..HEAD");
    }
    if w.iter()
        .any(|x| x.starts_with('-') || x.split("..").any(|p| p.starts_with('-')))
    {
        bail!("`{range}`: a range may not contain git options; give `base..head` (the pre-push form `<rev> --not --remotes=<remote>` is the only exception)");
    }
    match w.as_slice() {
        [one] if one.contains("...") => {
            let (a, b) = one.split_once("...").unwrap();
            let a = if a.is_empty() { "HEAD" } else { a };
            let b = if b.is_empty() { "HEAD" } else { b };
            let mb = git
                .run(&["merge-base", a, b])
                .ok()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    crate::Error(format!("`{range}`: {a} and {b} have no common history"))
                })?;
            Ok(format!("{mb}..{b}"))
        }
        [one] if one.starts_with('^') => bail!("`{range}`: give the head too, e.g. `^base head`"),
        [_] => Ok(range.to_string()),
        [x, y]
            if (x.starts_with('^') ^ y.starts_with('^'))
                && !x.contains("..")
                && !y.contains("..") =>
        {
            let (neg, pos) = if x.starts_with('^') { (x, y) } else { (y, x) };
            Ok(format!("{}..{pos}", &neg[1..]))
        }
        _ => bail!("`{range}`: give exactly one base, as `base..head`"),
    }
}

/// Does the default branch (local or the remote's) have a trust file?
fn default_branch_has_trust(git: &Git, head: Option<&str>) -> Option<String> {
    for r in [
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
        "refs/heads/main",
        "refs/heads/master",
    ] {
        let Some(sha) = git.resolve(r) else { continue };
        // A default branch that is part of what is being judged (the set-up
        // itself) does not count.
        if head.is_some_and(|h| sha == h || git.is_ancestor(&sha, h)) {
            continue;
        }
        if git.show_file(&sha, CONFIG_FILE).is_some() {
            return Some(
                r.trim_start_matches("refs/heads/")
                    .trim_start_matches("refs/remotes/")
                    .to_string(),
            );
        }
    }
    None
}

pub fn verify(git: &Git, o0: &Opts) -> Result<Report> {
    let norm = normalize_range(git, o0.range)?;
    let not_form = is_not_remotes_form(&norm);
    if not_form && o0.allow_bootstrap {
        bail!("--allow-bootstrap needs a `base..head` range (the first set-up pull request)");
    }
    let o = &Opts {
        range: &norm,
        pushed_at_ms: o0.pushed_at_ms,
        approved: o0.approved,
        config_from: o0.config_from,
        allow_bootstrap: o0.allow_bootstrap,
        trust_floor: o0.trust_floor,
    };
    let base = if not_form {
        // Trust anchors for the pre-push form come from the same base the
        // whole-range check uses (R4-M4).
        match range_head(git, o.range) {
            Some(h) => backstop_base(git, o.range, &h)?,
            None => None,
        }
    } else {
        range_base(git, o.range)
    };
    let want = o.config_from.map(str::to_string).or(base);
    let (cfg_rev, bootstrap) = match want {
        Some(b) if git.show_file(&b, CONFIG_FILE).is_some() => (Some(b), false),
        want => {
            // The base has no trust file. Only an explicit first set-up may
            // use the head's own file, and never on a repository whose
            // protected history ever had one (an evil merge or a deletion
            // must not reset the roots; finding B1).
            if git
                .run(&["rev-parse", "--is-shallow-repository"])
                .as_deref()
                == Ok("true")
            {
                bail!("{CONFIG_FILE} is missing on the base, and this clone is shallow, so Tenun cannot prove the base never had one: fetch the full history (git fetch --unshallow)");
            }
            let ever = want.as_deref().is_some_and(|b| {
                git.run(&["log", "-1", "--format=%H", b, "--", CONFIG_FILE])
                    .map(|s| !s.is_empty())
                    .unwrap_or(true)
            });
            if let Some(d) = default_branch_has_trust(git, range_head(git, o.range).as_deref()) {
                if !ever {
                    bail!(
                        "{CONFIG_FILE} is not on the base of `{}`, but `{d}` has one: check against it, e.g. `{d}..HEAD` (a first set-up is impossible here)",
                        o.range
                    );
                }
            }
            if ever {
                bail!(
                    "{CONFIG_FILE} is missing on the base `{}` but its history had one: refusing (restore it with a root-signed commit)",
                    want.as_deref().unwrap_or("")
                );
            }
            match range_head(git, o.range) {
                Some(h) if o.allow_bootstrap && git.show_file(&h, CONFIG_FILE).is_some() => {
                    (Some(h), true)
                }
                Some(h) if git.show_file(&h, CONFIG_FILE).is_some() => bail!(
                    "no {CONFIG_FILE} on the base of `{}`: this looks like the first set-up; pass --allow-bootstrap to judge it by its own file",
                    o.range
                ),
                _ => bail!(
                    "no {CONFIG_FILE} on the base of `{}`; run `tenun trust init` and merge it first",
                    o.range
                ),
            }
        }
    };
    let mut trust = Trust::load(git, cfg_rev.as_deref())?;
    trust.bootstrap = bootstrap;
    trust.check_floor(o.trust_floor)?;
    let spec: Vec<&str> = o.range.split_whitespace().collect();
    let shas = git.rev_list(&spec)?;
    git.prefetch(&shas);
    let mut commits = Vec::with_capacity(shas.len());
    let mut agents = std::collections::BTreeSet::new();
    for sha in &shas {
        let c = git.commit(sha)?;
        let r = check_commit(&trust, &c, o)?;
        if r.signer_kind == "agent" {
            if let Some(k) = &r.key {
                agents.insert(k.clone());
            }
        }
        commits.push(r);
    }
    mark_secrets(git, &mut commits, o.approved)?;
    // Whole range as one change (findings R2-B1, R3-H1, R3-M1): every path
    // whose CONTENT differs between where the head left the base and the
    // head must end at exactly the version some judged commit in the range
    // produced for it, and was allowed to. Touching the path is not enough.
    if let Some(h) = range_head(git, o.range) {
        let b = backstop_base(git, o.range, &h)?;
        let diff = git.diff_names(b.as_deref(), &h)?;
        let head_blobs = git.blobs(&h, &diff)?;
        let mut produced: std::collections::HashSet<String> = Default::default();
        for c in &commits {
            // A refused merge is not the source of anything: the content it
            // assembles may come from elsewhere, so the range check reports
            // it on its own. Any other commit was judged on the path itself
            // (and if it was refused, verify fails on that commit).
            if c.status == Status::Refused && c.is_merge {
                continue;
            }
            let mine: Vec<String> = c
                .paths
                .iter()
                .filter(|p| diff.contains(p))
                .cloned()
                .collect();
            if mine.is_empty() {
                continue;
            }
            let at = match git.commit(&c.sha) {
                Ok(obj) => git.blobs_changed_at(&obj, &mine)?,
                Err(_) => git.blobs(&c.sha, &mine)?,
            };
            for p in mine {
                if at.get(&p) == head_blobs.get(&p) {
                    produced.insert(p);
                }
            }
        }
        let stray: Vec<String> = diff.into_iter().filter(|p| !produced.contains(p)).collect();
        if !stray.is_empty() {
            commits.push(CommitResult {
                sha: h.clone(),
                subject: "(whole range)".into(),
                author: String::new(),
                signer_kind: "range".into(),
                signer: "(range)".into(),
                key: None,
                grant: None,
                scope: None,
                vendor: None,
                evidence: vec![],
                reason: format!(
                    "{}: the head's version was not produced by any judged commit in the range: refused as unattributable",
                    stray.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                ),
                paths: stray,
                status: Status::Refused,
                is_merge: false,
            });
        }
    }
    let count = |s: Status| commits.iter().filter(|c| c.status == s).count();
    let (ok, na, refused) = (
        count(Status::Ok),
        count(Status::NeedsApproval),
        count(Status::Refused),
    );
    let summary = summary_line(&commits, agents.len());
    Ok(Report {
        range: o.range.to_string(),
        pushed_at: o.pushed_at_ms,
        config_from: cfg_rev.unwrap_or_else(|| "working tree".into()),
        bootstrap,
        trust_tip: trust.tip.clone(),
        approved: o.approved,
        commits,
        ok,
        needs_approval: na,
        refused,
        agents: agents.len(),
        summary,
        skipped_records: trust.skipped.clone(),
        notes: vec![],
    })
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn summary_line(commits: &[CommitResult], agents: usize) -> String {
    if let Some(r) = commits.iter().find(|c| c.status == Status::Refused) {
        let more = commits
            .iter()
            .filter(|c| c.status == Status::Refused)
            .count()
            - 1;
        let extra = if more > 0 {
            format!(
                " (and {} more)",
                plural(more, "refused commit", "refused commits")
            )
        } else {
            String::new()
        };
        return format!("{}: {}{extra}", &r.sha[..7], r.reason);
    }
    let na = commits
        .iter()
        .filter(|c| c.status == Status::NeedsApproval)
        .count();
    let base = format!(
        "{}, {}",
        plural(agents, "agent", "agents"),
        plural(commits.len(), "commit", "commits")
    );
    if na > 0 {
        format!(
            "{base}: {} need a human approval",
            plural(na, "commit", "commits")
        )
    } else if commits.is_empty() {
        "no commits in range".into()
    } else {
        format!("{base}, all inside their grants")
    }
}

/// Judge one commit.
pub fn check_commit(trust: &Trust, c: &CommitObj, o: &Opts) -> Result<CommitResult> {
    let mut r = check_commit_inner(trust, c, o)?;
    // First set-up: the roots come from the head's own file, so even a
    // "root" signature proves nothing yet. A person must approve (R4-L6).
    if trust.bootstrap
        && r.status == Status::Ok
        && r.paths.iter().any(|p| p == CONFIG_FILE)
        && !o.approved
    {
        r.status = Status::NeedsApproval;
        r.reason = format!("adds {CONFIG_FILE} in the first set-up: needs a human approval (its roots vouch for themselves)");
        return Ok(r);
    }
    if r.status != Status::Ok || r.signer_kind == "root" {
        return Ok(r);
    }
    // Workflows, code owners (finding B2) and files that control AI tools: a
    // grant never suffices.
    let mut prot: Vec<String> = PROTECTED_DEFAULT.iter().map(|s| s.to_string()).collect();
    prot.extend(
        trust
            .cfg
            .policy
            .protected
            .iter()
            .map(|s| tenun_core::caps::normalize_scope(s)),
    );
    if let Some(p) = r
        .paths
        .iter()
        .find(|p| tenun_core::caps::scope_covers(&prot, p) || controls_agents(p))
        .cloned()
    {
        if o.approved {
            r.reason = format!(
                "{}; changes protected {p}: approved by a reviewer",
                r.reason
            );
        } else {
            r.status = Status::NeedsApproval;
            r.reason = format!(
                "changes protected {p}: needs a root signature or a human approval of this head"
            );
        }
    }
    Ok(r)
}

fn check_commit_inner(trust: &Trust, c: &CommitObj, o: &Opts) -> Result<CommitResult> {
    let paths = trust.git.changed_paths(c)?;
    let mut r = CommitResult {
        sha: c.sha.clone(),
        subject: c.subject().chars().take(120).collect(),
        author: c.author_ident().to_string(),
        signer_kind: String::new(),
        signer: String::new(),
        key: None,
        grant: None,
        scope: None,
        vendor: None,
        evidence: vec![],
        paths: paths.clone(),
        status: Status::Ok,
        reason: String::new(),
        is_merge: c.parents.len() > 1,
    };
    let at = At {
        ms: o.pushed_at_ms,
        commit: Some(&c.sha),
    };
    if let Some(why) = &c.sig_anomaly {
        // Git and Tenun must agree on what was signed (finding L3).
        r.signer_kind = "bad-signature".into();
        r.signer = r.author.clone();
        r.status = Status::Refused;
        r.reason = format!("refused: {why}");
        return Ok(r);
    }
    if let Some(sig) = c.signature.as_deref().filter(|s| sshkey::is_sshsig(s)) {
        match sshkey::verify_sshsig(sig, sshkey::GIT_NAMESPACE, &c.payload) {
            Err(e) => {
                // A signature that does not verify is never "unsigned".
                r.signer_kind = "bad-signature".into();
                r.signer = r.author.clone();
                r.status = Status::Refused;
                r.reason = format!("bad SSH signature: {e}");
                return Ok(r);
            }
            Ok(key) => {
                let known = trust.roots.contains(&key) || !trust.repo.grants_to(&key).is_empty();
                if known {
                    r.key = Some(tenun_core::hash::hex(&key));
                    match trust.authorize(&key, &paths, at) {
                        Ok(Authority::Root { label }) => {
                            r.signer_kind = "root".into();
                            r.signer = label;
                            r.reason = "signed by a root key".into();
                        }
                        Ok(Authority::Grant {
                            grant,
                            label,
                            scope,
                            ..
                        }) => {
                            r.signer_kind = "agent".into();
                            r.signer = label;
                            r.grant = Some(super::store::short_grant(&grant));
                            r.scope = Some(tenun_core::caps::scope_list_display(&scope));
                            r.reason = format!(
                                "inside grant {} ({})",
                                super::store::short_grant(&grant),
                                r.scope.as_deref().unwrap_or("")
                            );
                        }
                        Err(e) => {
                            r.signer_kind = "agent".into();
                            r.signer = trust.label_of(&key);
                            r.status = Status::Refused;
                            r.reason = e;
                        }
                    }
                    return Ok(r);
                }
                r.key = Some(tenun_core::hash::hex(&key));
                r.signer_kind = "unknown-key".into();
            }
        }
    } else if c.signature.is_some() {
        r.signer_kind = "other-signature".into();
    } else {
        r.signer_kind = "unsigned".into();
    }
    // No Tenun authority: vendor records, then the unsigned policy.
    let pol = &trust.cfg.policy;
    let det = vendor::detect(&trust.git, c);
    let (action, scope) = match &det {
        Some(d) => {
            r.vendor = Some(d.vendor.clone());
            r.evidence = d.evidence.clone();
            r.signer = format!("{} (no Tenun key)", d.vendor);
            r.signer_kind = "vendor-agent".into();
            match pol.agents.get(&d.vendor) {
                Some(rule) => (rule.action, rule.scope.clone()),
                None => (pol.unsigned_agents, vec![]),
            }
        }
        None => {
            r.signer = r.author.clone();
            (pol.unsigned, vec![])
        }
    };
    let what = match (&det, r.signer_kind.as_str()) {
        (Some(d), _) => format!("{} commit without a Tenun key", d.vendor),
        (None, "unknown-key") => "signed by a key with no grant".to_string(),
        (None, "other-signature") => "signed with a non-Tenun signature (not checked)".to_string(),
        _ => "unsigned commit".to_string(),
    };
    if paths.iter().any(|p| p == CONFIG_FILE) {
        // The trust anchors change only with a root signature (finding B1),
        // except in an explicit first set-up, which a person must approve.
        if o.allow_bootstrap && trust.bootstrap && o.approved {
            r.reason = format!("{what} adds {CONFIG_FILE} (first set-up): approved by a reviewer");
        } else if o.allow_bootstrap && trust.bootstrap {
            r.status = Status::NeedsApproval;
            r.reason = format!("{what} adds {CONFIG_FILE} (first set-up): needs a human approval");
        } else {
            r.status = Status::Refused;
            r.reason =
                format!("{what} changes {CONFIG_FILE}: only a root key may (tenun trust commit)");
        }
        return Ok(r);
    }
    match action {
        Action::Refuse => {
            r.status = Status::Refused;
            r.reason = format!("{what}: policy refuses it");
        }
        Action::RequireApproval if o.approved => {
            r.reason = format!("{what}: approved by a reviewer");
        }
        Action::RequireApproval => {
            r.status = Status::NeedsApproval;
            r.reason = format!("{what}: needs a human approval");
        }
        Action::Allow if det.is_some() => {
            // Vendor evidence (bot names, trailers, notes, and even GitHub's
            // author login, which follows the author e-mail anyone can type)
            // cannot prove who made a commit (findings H3, R2-H2). So `allow`
            // for a vendor is never honoured: a person must approve.
            let d = det.as_ref().unwrap();
            if o.approved {
                r.reason = format!("{what}: approved by a reviewer");
            } else {
                r.status = Status::NeedsApproval;
                r.reason = format!(
                    "{what}: needs a human approval (an `allow` rule for {} is not honoured: vendor evidence can be forged)",
                    d.vendor
                );
            }
        }
        Action::Allow => {
            let sc: Vec<String> = scope
                .iter()
                .map(|s| tenun_core::caps::normalize_scope(s))
                .collect();
            match paths
                .iter()
                .find(|p| !sc.is_empty() && !tenun_core::caps::scope_covers(&sc, p))
            {
                Some(p) => {
                    r.status = Status::Refused;
                    r.reason = format!(
                        "{what} changed {p}, outside the policy scope {}",
                        tenun_core::caps::scope_list_display(&sc)
                    );
                }
                None => r.reason = format!("{what}: allowed by policy"),
            }
        }
    }
    Ok(r)
}

/// The table `tenun verify` prints.
pub fn table(rep: &Report) -> String {
    let mut out = String::new();
    let w = rep
        .commits
        .iter()
        .map(|c| c.signer.chars().count())
        .max()
        .unwrap_or(6)
        .clamp(6, 32);
    out.push_str(&format!(
        "{:<8} {:<w$} {:<14} {}\n",
        "COMMIT", "SIGNER", "STATUS", "DETAIL"
    ));
    for c in &rep.commits {
        let signer: String = c.signer.chars().take(w).collect();
        out.push_str(&format!(
            "{:<8} {:<w$} {:<14} {}\n",
            &c.sha[..7.min(c.sha.len())],
            super::clean_text(&signer),
            c.status.as_str(),
            super::clean_text(&c.reason)
        ));
    }
    if rep.bootstrap {
        out.push_str(&format!(
            "note: the base has no {CONFIG_FILE}; this run used the head's copy (first set-up)\n"
        ));
    }
    for s in &rep.skipped_records {
        out.push_str(&format!("note: ignored trust record {s}\n"));
    }
    for n in &rep.notes {
        out.push_str(&format!("note: {}\n", super::clean_text(n)));
    }
    out.push_str(&super::clean_text(&rep.summary));
    out.push('\n');
    out
}

/// Markdown for a CI job summary (GitHub `$GITHUB_STEP_SUMMARY`).
pub fn markdown(rep: &Report) -> String {
    let icon = if rep.passed() { "Passed" } else { "Failed" };
    let mut s = format!(
        "### Tenun verify: {icon}\n\n{}\n\nRange `{}`, expiry judged at push time {}.\n\n| Commit | Signer | Status | Detail |\n|---|---|---|---|\n",
        md_escape(&rep.summary),
        md_escape(&rep.range),
        super::fmt_time(rep.pushed_at)
    );
    for c in &rep.commits {
        s.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            &c.sha[..7.min(c.sha.len())],
            md_escape(&c.signer),
            c.status.as_str(),
            md_escape(&c.reason)
        ));
    }
    if rep.bootstrap {
        s.push_str(&format!("\nThe base branch has no `{CONFIG_FILE}` yet, so this run used the pull request's own copy.\n"));
    }
    s
}

/// Markdown-safe text for the job summary (finding R2-L2): every ASCII
/// punctuation character that Markdown or HTML gives meaning to is escaped,
/// so author names and paths cannot become links, images or HTML.
pub fn md_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' | '\r' => o.push(' '),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '&' => o.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.'
            | '!' | '|' | '~' | '"' | '\'' | ':' | '@' => {
                o.push('\\');
                o.push(c);
            }
            c if c.is_control() => o.push(' '),
            c => o.push(c),
        }
    }
    o
}
