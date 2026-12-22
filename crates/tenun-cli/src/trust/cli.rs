//! Command-line front end of the trust layer: `tenun trust …`, `tenun agent
//! …`, `tenun verify`, `tenun guard …` (and `tenun grant/revoke/grants` in a
//! plain Git repository).

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use tenun_core::caps::{self, DELEGATE};
use tenun_core::hash::hex;
use tenun_core::Keypair;

use super::gitx::{find_git, Git};
use super::store::{self, At, Authority, Trust, TrustConfig, CONFIG_FILE, TRUST_REF};
use super::{agent, fmt_time, guard, sshkey, verify};
use crate::remote::{now_ms, parse_duration_ms};
use crate::{bail, Result};

#[derive(Subcommand)]
pub enum TrustCmd {
    /// Set up agent trust on this Git repository: a root key, .tenun-trust.json and the guard hooks.
    Init {
        /// Who the root key belongs to, e.g. dana@acme.dev (default: git user.email).
        #[arg(long)]
        label: Option<String>,
        /// Use this unencrypted OpenSSH Ed25519 key as the root (default: ~/.tenun/root/id_ed25519, made if missing).
        #[arg(long)]
        key: Option<PathBuf>,
        /// Do not install the pre-commit and pre-push guard hooks.
        #[arg(long)]
        no_hooks: bool,
    },
    /// Install the local guard hooks: Git pre-commit and pre-push, and with --claude the Claude Code PreToolUse hook in this worktree.
    Install {
        #[arg(long)]
        claude: bool,
    },
    /// Show the roots, the trust records and this worktree's signing key and authority.
    Status,
    /// Print (or --write to the shared path) an allowed_signers file for `git log --show-signature`.
    Signers {
        #[arg(long)]
        write: bool,
    },
    /// Commit the staged changes signed with the root key (needed for changes to .tenun-trust.json).
    Commit {
        #[arg(short, long)]
        message: String,
        /// Sign with this root key file (default: ~/.tenun/root/id_ed25519).
        #[arg(long = "as")]
        as_key: Option<PathBuf>,
    },
    /// Record the current trust tip as `trust_floor` in .tenun-trust.json (root-signed
    /// commit), so a rolled-back refs/tenun/trust is refused everywhere.
    Anchor,
    /// Fetch refs/tenun/trust from a remote and merge its records into yours (set union).
    Fetch { remote: Option<String> },
    /// Grant a key the right to write under paths (signed, stored on refs/tenun/trust).
    Grant(GrantArgs),
    /// Revoke a grant, or every grant to a key or label that you may revoke.
    Revoke(RevokeArgs),
    /// List grants with their chain status and expiry.
    Grants(GrantsArgs),
}

#[derive(Args)]
pub struct GrantArgs {
    /// The agent's public key: `ssh-ed25519 AAAA…`, 64 hex, or a key file (.pub or private).
    pub agent: String,
    #[arg(long, default_value = "")]
    pub label: String,
    /// Paths: `api/`, `api/**`, `README.md`, `**` for everything (repeatable or comma-separated).
    #[arg(long, required = true, value_delimiter = ',')]
    pub scope: Vec<String>,
    /// write, attest, delegate (comma-separated).
    #[arg(long, default_value = "write")]
    pub actions: String,
    /// Expiry from now, e.g. 30m, 8h, 7d (judged at push time by `tenun verify`).
    #[arg(long)]
    pub expires_in: Option<String>,
    /// Also allow the agent to grant sub-scopes to other keys.
    #[arg(long)]
    pub delegate: bool,
    /// Sign as this key file (default: the root key, ~/.tenun/root/id_ed25519).
    #[arg(long = "as")]
    pub as_key: Option<PathBuf>,
}

#[derive(Args)]
pub struct RevokeArgs {
    /// A grant id (or prefix), a public key or key file, or an exact label.
    pub target: String,
    /// Commits whose history stays accepted (default: origin/HEAD, else main or master, else HEAD). Repeatable.
    #[arg(long)]
    pub keep: Vec<String>,
    /// Keep nothing: every commit made under the grant is refused from now on.
    #[arg(long, conflicts_with = "keep")]
    pub keep_none: bool,
    #[arg(long = "as")]
    pub as_key: Option<PathBuf>,
    /// Do not record the new trust tip in .tenun-trust.json (a root-signed commit on HEAD).
    #[arg(long)]
    pub no_anchor: bool,
    /// Keep the history even if its tip was signed by the key being revoked (you reviewed it).
    #[arg(long)]
    pub keep_anyway: bool,
}

#[derive(Args)]
pub struct GrantsArgs {
    /// Only grants to this key.
    #[arg(long)]
    pub agent: Option<String>,
}

#[derive(Subcommand)]
pub enum AgentCmd {
    /// Make an agent key, grant it a scope, and make Git sign this worktree's commits with it.
    New(AgentNewArgs),
    /// List agents (grants) in this repository.
    List,
}

#[derive(Args)]
pub struct AgentNewArgs {
    /// Who the agent is, e.g. "claude #3".
    #[arg(long)]
    pub label: String,
    /// Paths it may change: `api/`, `README.md`, `**` (repeatable or comma-separated).
    #[arg(long, required = true, value_delimiter = ',')]
    pub scope: Vec<String>,
    #[arg(long, default_value = "write")]
    pub actions: String,
    /// Expiry from now, e.g. 8h, 7d.
    #[arg(long)]
    pub expires_in: Option<String>,
    #[arg(long)]
    pub delegate: bool,
    /// Experimental: sign with an ML-DSA-44 + Ed25519 key, so a quantum computer can't forge the
    /// agent's commits. Needs OpenSSH 10.5. Grants are still signed with Ed25519.
    #[arg(long, conflicts_with = "delegate")]
    pub quantum_resistant: bool,
    /// Create a new Git worktree here for the agent (recommended), instead of configuring this one.
    #[arg(long)]
    pub worktree: Option<PathBuf>,
    /// Branch for --worktree (default: agent/<label>).
    #[arg(long)]
    pub branch: Option<String>,
    /// Sign the grant as this key file (default: the root key).
    #[arg(long = "as")]
    pub as_key: Option<PathBuf>,
    /// Do not add the Claude Code PreToolUse guard to the worktree.
    #[arg(long)]
    pub no_claude_hook: bool,
}

#[derive(Args)]
pub struct VerifyArgs {
    /// Commits to check: `origin/main..HEAD`; `base...head` (judged as merge-base..head) or `^base head`;
    /// one revision (its whole history); or the pre-push form `<rev> --not --remotes=<remote>`.
    /// Git options and several negative revisions are refused.
    #[arg(required_unless_present = "github_event")]
    pub range: Option<String>,
    /// Take the range, push time and trust base from a GitHub Actions event payload
    /// ($GITHUB_EVENT_PATH; the event name comes from $GITHUB_EVENT_NAME).
    #[arg(long, conflicts_with = "range")]
    pub github_event: Option<PathBuf>,
    /// When the commits were pushed (unix seconds, ms, or 2026-11-01T12:00:00Z). Expiry is judged
    /// at this time, never at the commit's own date. Default: now.
    #[arg(long)]
    pub pushed_at: Option<String>,
    /// A person approved this change (e.g. the pull request review): `require-approval` commits pass.
    #[arg(long)]
    pub approved: bool,
    /// Print JSON instead of the table.
    #[arg(long)]
    pub json: bool,
    /// Also write the JSON report to this file.
    #[arg(long)]
    pub json_out: Option<PathBuf>,
    /// Append a Markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY).
    #[arg(long)]
    pub summary_md: Option<PathBuf>,
    /// Read .tenun-trust.json from this revision (default: the base of the range).
    #[arg(long)]
    pub config_from: Option<String>,
    /// First set-up only: judge a range whose base has no .tenun-trust.json by the
    /// head's own file. Refused if the base's history ever had one.
    #[arg(long)]
    pub allow_bootstrap: bool,
    /// Refuse unless refs/tenun/trust contains this commit (the last trust tip a
    /// trusted run saw): catches a rolled-back trust history.
    #[arg(long)]
    pub trust_floor: Option<String>,
    /// Pull request reviews JSON (GET /repos/{r}/pulls/{n}/reviews). With
    /// --github-event, the change counts as approved only if a reviewer approved this head.
    #[arg(long, requires = "github_event")]
    pub github_reviews: Option<PathBuf>,
    /// Commits JSON from GitHub (GET /repos/{r}/pulls/{n}/commits): their authors
    /// and committers may not approve the pull request.
    #[arg(long, requires = "github_reviews")]
    pub github_commits: Option<PathBuf>,
    /// JSON object {"login": "write"|"read"|…}: each reviewer's repository
    /// permission. Only admin, maintain and write approvals count.
    #[arg(long, requires = "github_reviews")]
    pub github_permissions: Option<PathBuf>,
    /// Report and record, but always exit 0 (for runs after GitHub merged a
    /// pull request, whose re-created commits carry no Tenun keys).
    #[arg(long)]
    pub report_only: bool,
}

#[derive(Subcommand)]
pub enum AuditCmd {
    /// Check the log's hash chain; with --expect-head, also that it still ends at a hash kept elsewhere.
    Verify {
        #[arg(long)]
        log: Option<PathBuf>,
        /// The head hash you kept elsewhere: it must be an entry of the intact chain.
        #[arg(long)]
        expect_head: Option<String>,
        /// The file is an export (`tenun audit export --since`), which may start after entry 1.
        #[arg(long)]
        export: bool,
    },
    /// Print the number of entries and the head hash (keep it somewhere else).
    Head {
        #[arg(long)]
        log: Option<PathBuf>,
    },
    /// Write log entries as JSON Lines or CSV.
    Export {
        /// From this date or time (2026-11-01, 2026-11-01T12:00:00Z).
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        /// jsonl or csv.
        #[arg(long, default_value = "jsonl")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        log: Option<PathBuf>,
    },
    /// The one-page change-management evidence report (Markdown).
    Report {
        #[arg(long)]
        since: Option<String>,
        /// Also verify this range now and include the result.
        #[arg(long)]
        range: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        log: Option<PathBuf>,
    },
}

#[derive(Args)]
pub struct ReportArgs {
    /// Print the `tenun.engine-export` report document instead of the Markdown evidence page.
    #[arg(long)]
    pub json: bool,
    /// From this date or time (2026-11-01, 2026-11-01T12:00:00Z, unix seconds). Default: 7 days ago.
    #[arg(long)]
    pub since: Option<String>,
    /// Up to (not including) this date or time. Default: no end.
    #[arg(long)]
    pub until: Option<String>,
    /// Walk this revision's history (default HEAD). Commits that recorded `tenun verify`
    /// runs saw on other branches are included too.
    #[arg(long, requires = "json")]
    pub rev: Option<String>,
    /// Judge at most this many commits (the newest); `commits_truncated` says when more matched.
    #[arg(long, default_value_t = super::export::DEFAULT_LIMIT, requires = "json")]
    pub limit: usize,
    /// Audit log to read (default: $TENUN_AUDIT_LOG, else .git/tenun/audit.jsonl).
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Without --json: write the evidence page here.
    #[arg(long, conflicts_with = "json")]
    pub out: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum GuardCmd {
    /// Git pre-commit hook: refuse staged paths outside this worktree's grant.
    PreCommit,
    /// Git pre-push hook: verify the pushed commits (refusals only).
    PrePush {
        remote: Option<String>,
        url: Option<String>,
    },
    /// Claude Code PreToolUse hook (reads the tool call on stdin; exit 2 blocks it).
    ClaudeCode,
    /// Claude Code PreToolUse hook for Bash: sends heavy commands back to run through `tenun queue`.
    ClaudeHeavy,
    /// Check paths against this worktree's grant (for other tools' hooks). Exit 1 if refused.
    Path { paths: Vec<String> },
}

pub(crate) fn die(msg: impl std::fmt::Display) -> ! {
    let m = msg.to_string();
    let m: Vec<String> = m.lines().map(super::clean_text).collect();
    eprintln!("tenun: {}", m.join("\n"));
    std::process::exit(1)
}

trait OrDie<T> {
    fn or_die(self) -> T;
}

impl<T, E: std::fmt::Display> OrDie<T> for std::result::Result<T, E> {
    fn or_die(self) -> T {
        self.unwrap_or_else(|e| die(e))
    }
}

fn git_here(here: &Path) -> Git {
    find_git(here).unwrap_or_else(|| die("not inside a Git repository"))
}

/// Is `here` a plain Git repository using trust (and not a Tenun store)?
pub fn trust_mode(here: &Path) -> bool {
    if crate::store::find_root(here).is_some() {
        return false;
    }
    match find_git(here) {
        Some(g) => g.dir.join(CONFIG_FILE).exists() || g.ref_sha(TRUST_REF).is_some(),
        None => false,
    }
}

fn exe() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "tenun".into())
}

fn issuer(
    as_key: Option<&Path>,
    roots: &std::collections::HashSet<tenun_core::caps::Key>,
) -> Result<Keypair> {
    let p = match as_key {
        Some(p) => p.to_path_buf(),
        None => store::default_root_key()?,
    };
    if !p.exists() {
        bail!(
            "no signing key at {} (the root key is made by `tenun trust init`; pass --as <key file> to sign with another)",
            p.display()
        );
    }
    store::load_signing_key(&p, roots)
}

fn parse_agent_key(s: &str) -> Result<tenun_core::caps::Key> {
    if let Ok(k) = sshkey::parse_public(s) {
        return Ok(k);
    }
    let p = Path::new(s.trim());
    let text = std::fs::read_to_string(p)
        .map_err(|_| crate::Error(format!("`{s}` is not a public key or a readable key file")))?;
    sshkey::parse_public(&text).or_else(|_| {
        sshkey::parse_private_file(&text).map(|seed| Keypair::from_seed(seed).public())
    })
}

fn expiry(e: &Option<String>, now: i64) -> Result<Option<i64>> {
    e.as_ref()
        .map(|e| parse_duration_ms(e).map(|d| now + d))
        .transpose()
}

pub fn grant_line(t: &Trust, g: &tenun_core::caps::Grant, now: i64) -> String {
    let status = match t.chain_usable(
        &g.id,
        At {
            ms: now,
            commit: None,
        },
    ) {
        Ok(_) => "valid".to_string(),
        Err(e) if e.contains("revoked") => "revoked".into(),
        Err(e) if e.contains("expired") => "expired".into(),
        Err(e) => format!("invalid ({e})"),
    };
    let exp = match g.not_after {
        Some(t) if (t as i64) > now => format!("expires {}", crate::perms::rel_time(t as i64, now)),
        Some(t) => format!("expired {}", crate::perms::rel_time(t as i64, now)),
        None => "no expiry".into(),
    };
    format!(
        "{}  {:<20} {}  scope {}  [{}]  {}  by {}  {}",
        store::short_grant(&g.id),
        if g.label.is_empty() {
            t.label_of(&g.aud)
        } else {
            super::clean_text(&g.label)
        },
        store::short_key(&g.aud),
        caps::scope_list_display(&g.scope),
        caps::actions_list(g.actions).join(","),
        exp,
        t.label_of(&g.issuer),
        status
    )
}

fn grants_text(t: &Trust, only: Option<&tenun_core::caps::Key>, now: i64) -> String {
    let gs: Vec<_> = t
        .repo
        .grants()
        .into_iter()
        .filter(|g| only.is_none_or(|k| g.aud == *k))
        .collect();
    if gs.is_empty() {
        return "no grants yet (tenun agent new --label \"claude #1\" --scope api/ --expires-in 8h)".into();
    }
    gs.iter()
        .map(|g| grant_line(t, g, now))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What a revoke keeps by default: the remote's HEAD as the remote reports
/// it now (finding M1). The URL comes from `remote` in the committed
/// `.tenun-trust.json` when set (root-signed), else from `remote.origin.url`.
/// `ls-remote` then runs outside the repository with no global or system Git
/// config, so a `url.*.insteadOf` rewrite an agent planted cannot redirect it
/// (finding R2-M2). Credentials helpers are skipped too; if the remote needs
/// them, pass --keep.
fn default_keep(git: &Git, t: &Trust) -> Result<Vec<String>> {
    let (url, from) = match &t.cfg.remote {
        Some(u) => (u.clone(), "remote in .tenun-trust.json"),
        None => (
            git.config_get("remote.origin.url")
                .ok_or_else(|| crate::Error("no origin remote; say what to keep: --keep <commit> (history already reviewed) or --keep-none".into()))?,
            "remote.origin.url in .git/config (agents sharing this clone can change it; pin it with \"remote\" in .tenun-trust.json)",
        ),
    };
    // A fresh, empty, private directory, with Git told not to look above it
    // for a repository: a repository planted in $TMPDIR (or above) and its
    // `url.*.insteadOf` cannot be picked up (finding R3-M4).
    let tmp = std::env::temp_dir().join(format!(
        "tenun-ls-remote-{}-{}",
        std::process::id(),
        hex(&crate::store::random_seed()?[..6])
    ));
    std::fs::create_dir(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
    }
    struct Rm(std::path::PathBuf);
    impl Drop for Rm {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _rm = Rm(tmp.clone());
    let ceiling = tmp
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/".into());
    let out = std::process::Command::new("git")
        .args(["ls-remote", "--symref", &url, "HEAD"])
        .current_dir(&tmp)
        .env("GIT_CEILING_DIRECTORIES", &ceiling)
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .stdin(std::process::Stdio::null())
        .output()?;
    if !out.status.success() {
        if t.cfg.remote.is_some() {
            bail!(
                "the remote pinned in {CONFIG_FILE} ({}) can't be read. If the repository moved, update \"remote\" there and run `tenun trust commit`; or say what to keep: --keep <sha> or --keep-none",
                super::clean_text(&url)
            );
        }
        bail!("cannot read {}'s HEAD without your Git config (it may need credentials); say what to keep: --keep <commit> or --keep-none", super::clean_text(&url));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let sha = text
        .lines()
        .find(|l| !l.starts_with("ref:") && l.ends_with("HEAD"))
        .and_then(|l| l.split_whitespace().next())
        .map(str::to_string)
        .ok_or_else(|| {
            crate::Error(format!(
                "{url} has no HEAD; pass --keep <commit> or --keep-none"
            ))
        })?;
    println!(
        "default keep: {}'s HEAD (URL from {from})",
        super::clean_text(&url)
    );
    if t.cfg.remote.is_none() {
        eprintln!(
            "tenun: warning: the remote URL is NOT pinned. It comes from .git/config, which an agent sharing this clone can change, so the kept history could be the agent's own. Pin it with \"remote\" in .tenun-trust.json (tenun trust commit), or pass --keep <sha> / --keep-none."
        );
    }
    if git.resolve(&sha).is_none() {
        git.run(&["fetch", "-q", "--no-tags", &url, &sha])?;
    }
    Ok(vec![sha])
}

pub fn grant(here: &Path, a: GrantArgs) {
    let git = git_here(here);
    let mut t = load_trusted(&git).or_die();
    let now = now_ms();
    let aud = parse_agent_key(&a.agent).or_die();
    let mut acts = caps::parse_actions(&a.actions).or_die();
    if a.delegate {
        acts |= DELEGATE;
    }
    let me = issuer(a.as_key.as_deref(), &t.roots).or_die();
    let label = if a.label.trim().is_empty() {
        format!("key {}", &hex(&aud)[..8])
    } else {
        a.label.clone()
    };
    let c = t
        .grant(
            &me,
            aud,
            &label,
            &a.scope,
            acts,
            expiry(&a.expires_in, now).or_die(),
            now,
        )
        .or_die();
    let _ = super::audit::record_grant(&git, &t, &c);
    let _ = agent::write_signers(&t);
    let g = t
        .repo
        .grants()
        .into_iter()
        .find(|g| g.id.change == c.id)
        .cloned();
    if let Some(g) = g {
        println!("granted: {}", grant_line(&t, &g, now));
    }
    println!("stored on {TRUST_REF}; share it with: git push origin {TRUST_REF}");
}

pub fn revoke(here: &Path, a: RevokeArgs) {
    let git = git_here(here);
    let mut t = load_trusted(&git).or_die();
    let now = now_ms();
    let me = issuer(a.as_key.as_deref(), &t.roots).or_die();
    let keep: Vec<String> = if a.keep_none {
        vec![]
    } else if a.keep.is_empty() {
        default_keep(&git, &t).or_die()
    } else {
        a.keep
            .iter()
            .map(|r| {
                git.resolve(r)
                    .ok_or_else(|| crate::Error(format!("unknown revision `{r}`")))
            })
            .collect::<Result<_>>()
            .or_die()
    };
    // Keys of the grants being revoked and of every sub-grant below them:
    // all of them lose authority with this revoke (R4-M1).
    let targets: std::collections::HashSet<tenun_core::change::OpRef> = t
        .resolve_target(&a.target)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let mut chain_keys: std::collections::HashSet<tenun_core::caps::Key> = Default::default();
    let mut subs: Vec<String> = vec![];
    for g in t.repo.grants() {
        let below = targets.contains(&g.id)
            || caps::chain(&t.repo, &g.id, &t.roots)
                .map(|ch| ch.iter().any(|x| targets.contains(&x.id)))
                .unwrap_or(false);
        if below {
            chain_keys.insert(g.aud);
            if !targets.contains(&g.id) {
                subs.push(t.label_of(&g.aud));
            }
        }
    }
    if !subs.is_empty() {
        subs.sort();
        subs.dedup();
        println!(
            "this also cuts the sub-grants below it: {}",
            subs.join(", ")
        );
    }
    for k in &keep {
        let line = git
            .run(&["log", "-1", "--format=%h %an <%ae>: %s", k])
            .unwrap_or_default();
        println!("keeping history up to {}", super::clean_text(&line));
        // Walk back from the kept tip through commits that are unsigned or
        // signed by the revoked chain; stop at commits signed by anyone
        // else. Any chain-signed commit found there is the agent's own
        // unreviewed work, possibly hidden under an unsigned tip (R4-M1).
        let found = chain_work_under(&git, k, &chain_keys, 500);
        if !found.is_empty() {
            if !a.keep_anyway {
                die(format!(
                    "the history to keep ({}) contains {} commit(s) signed by the agent being revoked (or one it delegated to), not covered by anyone else's signature: {}. Keeping them would accept that work unreviewed. Pass --keep <reviewed sha>, --keep-none, or --keep-anyway after reviewing them",
                    &k[..10.min(k.len())],
                    found.len(),
                    found.iter().take(5).map(|c| &c[..10]).collect::<Vec<_>>().join(", ")
                ));
            }
            for c in &found {
                let who = git
                    .commit(c)
                    .ok()
                    .and_then(|o| {
                        o.signature.as_deref().and_then(|s| {
                            sshkey::verify_sshsig(s, sshkey::GIT_NAMESPACE, &o.payload).ok()
                        })
                    })
                    .map(|key| t.label_of(&key))
                    .unwrap_or_default();
                eprintln!(
                    "tenun: warning: keeping {} ({}), signed by {who}, an agent being revoked (--keep-anyway)",
                    &c[..10],
                    super::clean_text(&git.run(&["log", "-1", "--format=%s", c]).unwrap_or_default())
                );
            }
        }
    }
    let (c, done) = t.revoke(&me, &a.target, &keep, now).or_die();
    let _ = super::audit::record_revoke(&git, &t, &c, &done);
    // Anchor at once (finding R2-M1): until the floor is on the protected
    // branch, anyone who can push refs/tenun/trust can roll the revoke back.
    let anchored = if a.no_anchor || git.show_file("HEAD", CONFIG_FILE).is_none() {
        None
    } else {
        match anchor(&git, Some(&me)) {
            Ok(sha) => Some(sha),
            Err(e) => {
                eprintln!("tenun: warning: could not anchor the revoke: {e}");
                None
            }
        }
    };
    for g in &done {
        println!(
            "revoked grant {} ({})",
            store::short_grant(g),
            t.label_of(&t.repo.grant(g).unwrap().aud)
        );
    }
    if keep.is_empty() {
        println!("kept: nothing; every commit made under it is refused from now on");
    } else {
        println!(
            "kept: commits already in {} (work made under the grant after that is refused)",
            keep.iter().map(|k| &k[..10]).collect::<Vec<_>>().join(", ")
        );
    }
    match anchored {
        Some(sha) => {
            println!(
                "anchored in {CONFIG_FILE} (commit {}). Push both now: git push --atomic origin HEAD {TRUST_REF}\nThe revoke is protected against a trust-ref rollback once that commit is on your protected branch.",
                &sha[..10]
            );
            let here_branch = git.run(&["symbolic-ref", "--short", "-q", "HEAD"]).unwrap_or_default();
            let default = default_branch(&git);
            if here_branch != default {
                eprintln!(
                    "tenun: warning: the anchor is on `{}`, not `{default}`. `{default}` is NOT protected against a rollback of this revoke until this commit is merged into it.",
                    if here_branch.is_empty() { "a detached HEAD".to_string() } else { super::clean_text(&here_branch) }
                );
            }
        }
        None => println!(
            "NOT PROTECTED YET: anyone who can push {TRUST_REF} can roll this revoke back until you run `tenun trust anchor` and merge it. Push: git push origin {TRUST_REF}"
        ),
    }
}

pub fn grants(here: &Path, a: GrantsArgs) {
    let git = git_here(here);
    let t = load_trusted(&git).or_die();
    let only = a.agent.map(|s| parse_agent_key(&s)).transpose().or_die();
    println!("{}", grants_text(&t, only.as_ref(), now_ms()));
}

pub fn trust(here: &Path, cmd: TrustCmd) {
    match cmd {
        TrustCmd::Init {
            label,
            key,
            no_hooks,
        } => init(here, label, key, no_hooks),
        TrustCmd::Install { claude } => {
            let git = git_here(here);
            for p in guard::install_git_hooks(&git, &exe()).or_die() {
                println!("installed {}", p.display());
            }
            if claude {
                let p = guard::install_claude_hook(&git, &exe()).or_die();
                println!("installed Claude Code PreToolUse hook in {}", p.display());
            }
            println!("These hooks are a convenience: `git commit --no-verify` skips them. The required server check (tenun verify) is the gate.");
        }
        TrustCmd::Status => status(here),
        TrustCmd::Signers { write } => {
            let git = git_here(here);
            let t = load_trusted(&git).or_die();
            if write {
                let p = agent::write_signers(&t).or_die();
                println!("wrote {}", p.display());
            } else {
                print!("{}", agent::allowed_signers(&t));
            }
        }
        TrustCmd::Fetch { remote } => {
            let git = git_here(here);
            let r = remote.unwrap_or_else(|| "origin".into());
            let local = format!("refs/tenun/remotes/{r}/trust");
            git.run(&["fetch", "--no-tags", &r, &format!("+{TRUST_REF}:{local}")])
                .or_die();
            let n = store::merge_ref(&git, &local).or_die();
            println!("merged {n} new trust record(s) from {r}");
            if let Ok(t) = Trust::load(&git, None) {
                let _ = agent::write_signers(&t);
            }
        }
        TrustCmd::Commit { message, as_key } => {
            let git = git_here(here);
            let new = std::fs::read(git.dir.join(CONFIG_FILE))
                .unwrap_or_else(|_| die(format!("no {CONFIG_FILE} in the working tree")));
            let sha = sign_trust_file(&git, &new, &message, as_key.as_deref(), None).or_die();
            println!(
                "committed {} (only {CONFIG_FILE}), signed by your root key",
                &sha[..10]
            );
        }
        TrustCmd::Anchor => {
            let git = git_here(here);
            let sha = anchor(&git, None).or_die();
            println!("anchored the trust floor in {CONFIG_FILE} (commit {}); push both: git push --atomic origin HEAD {TRUST_REF}", &sha[..10]);
        }
        TrustCmd::Grant(a) => grant(here, a),
        TrustCmd::Revoke(a) => revoke(here, a),
        TrustCmd::Grants(a) => grants(here, a),
    }
}

fn init(here: &Path, label: Option<String>, key: Option<PathBuf>, no_hooks: bool) {
    let git = git_here(here);
    let cfg_path = git.dir.join(CONFIG_FILE);
    let label = label
        .or_else(|| git.config_get("user.email"))
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "root".into());
    // The root key is always passphrase-protected (finding B3): a plain file
    // in your home directory is readable by every agent running as you.
    let insecure = crate::store::env_var(store::INSECURE_PLAIN_ROOT_ENV).as_deref() == Some("1");
    let (pk, key_path, made) = match key {
        Some(p) => {
            let text = std::fs::read_to_string(&p).or_die();
            if !sshkey::is_encrypted(&text) && !insecure {
                die(format!(
                    "{} is not passphrase-protected; agents running as you could sign as root with it. Protect it first: ssh-keygen -p -f {}",
                    p.display(),
                    p.display()
                ));
            }
            (sshkey::private_file_public(&text).or_die(), p, false)
        }
        None => {
            let p = store::default_root_key().or_die();
            if p.exists() {
                let text = std::fs::read_to_string(&p).or_die();
                if !sshkey::is_encrypted(&text) && !insecure {
                    die(format!(
                        "{} is a plain key file; protect it with: ssh-keygen -p -f {}",
                        p.display(),
                        p.display()
                    ));
                }
                (sshkey::private_file_public(&text).or_die(), p, false)
            } else {
                eprintln!("Tenun makes your root key now. Only a root key can authorize agents, so it is kept encrypted:\nagents running as you can read the file but cannot use it without this passphrase.");
                let pass = super::tty::new_passphrase("your Tenun root key").or_die();
                let (kp, p) =
                    store::write_root_keypair(p.parent().unwrap(), &label, &pass).or_die();
                (kp.public(), p, true)
            }
        }
    };
    let kp_public = pk;
    let line = sshkey::public_line(&kp_public, "");
    if cfg_path.exists() {
        let cfg = TrustConfig::parse(&std::fs::read(&cfg_path).or_die()).or_die();
        let mine = cfg
            .roots
            .iter()
            .any(|r| sshkey::parse_public(&r.key).ok() == Some(kp_public));
        println!(
            "{CONFIG_FILE} already exists ({} root key(s){})",
            cfg.roots.len(),
            if mine {
                ", including yours"
            } else {
                "; yours is not one of them"
            }
        );
    } else {
        let cfg = TrustConfig {
            version: 1,
            repo_id: hex(&crate::store::random_seed().or_die()),
            roots: vec![store::RootEntry {
                key: line.clone(),
                label: label.clone(),
            }],
            policy: Default::default(),
            trust_floor: None,
            // Pin the remote now, while .git/config is still yours: `tenun
            // revoke` reads the default keep from it (finding R3-M5).
            remote: git
                .config_get("remote.origin.url")
                .filter(|u| !store::has_control(u)),
        };
        if let Some(u) = &cfg.remote {
            println!("pinned remote {} in {CONFIG_FILE} (revokes keep its HEAD by default; edit and tenun trust commit to change)", super::clean_text(u));
        } else {
            println!("no remote yet: once you add one, pin it as \"remote\" in {CONFIG_FILE} (tenun trust commit), so revokes know which history to keep");
        }
        std::fs::write(&cfg_path, cfg.to_pretty()).or_die();
        let _ = git.run(&["add", CONFIG_FILE]);
        println!("wrote {CONFIG_FILE} (staged): commit it to your protected branch, e.g. git commit -m \"Set up Tenun trust\"");
    }
    println!(
        "root key: {} ({label}){}",
        key_path.display(),
        if made { ", new" } else { "" }
    );
    println!("          {} {}", line, sshkey::fingerprint(&kp_public));
    if !no_hooks {
        guard::install_git_hooks(&git, &exe()).or_die();
        println!("guard hooks: pre-commit, pre-push (a convenience: --no-verify skips them; the required server check is the gate)");
    }
    if let Ok(t) = Trust::load(&git, None) {
        show_signatures(&git, &t);
    }
    println!("next: tenun agent new --label \"claude #1\" --scope api/ --expires-in 8h --worktree ../claude-1");
}

pub fn agent_cmd(here: &Path, cmd: AgentCmd) {
    match cmd {
        AgentCmd::List => grants(here, GrantsArgs { agent: None }),
        AgentCmd::New(a) => agent_new(here, a),
    }
}

fn agent_new(here: &Path, a: AgentNewArgs) {
    let git = git_here(here);
    let mut t = load_trusted(&git).or_die();
    let now = now_ms();
    let mut acts = caps::parse_actions(&a.actions).or_die();
    if a.delegate {
        acts |= DELEGATE;
    }
    let me = issuer(a.as_key.as_deref(), &t.roots).or_die();
    let not_after = expiry(&a.expires_in, now).or_die();
    // Check the grant can be made before writing anything.
    let wt = match &a.worktree {
        Some(p) => {
            let branch = a
                .branch
                .clone()
                .unwrap_or_else(|| format!("agent/{}", agent::slug(&a.label)));
            if !p.exists() {
                let ps = p.display().to_string();
                let exists = git.ref_sha(&format!("refs/heads/{branch}")).is_some();
                let args: Vec<&str> = if exists {
                    vec!["worktree", "add", &ps, &branch]
                } else {
                    vec!["worktree", "add", "-b", &branch, &ps]
                };
                git.run(&args).or_die();
            }
            Git::new(p.canonicalize().or_die())
        }
        None => git.clone(),
    };
    let dir = agent::new_key_dir(&a.label).or_die();
    let (key, key_file) = if a.quantum_resistant {
        store::write_combined_keypair(&dir, &a.label)
    } else {
        store::write_keypair(&dir, &a.label).map(|(kp, f)| (kp.public(), f))
    }
    .or_die();
    let c = match t.grant(&me, key, &a.label, &a.scope, acts, not_after, now) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            die(e)
        }
    };
    let _ = super::audit::record_grant(&git, &t, &c);
    let signers = agent::write_signers(&t).or_die();
    agent::configure_signing(&wt, &key_file, &a.label, &key, &signers).or_die();
    let g = t
        .repo
        .grants()
        .into_iter()
        .find(|g| g.id.change == c.id)
        .cloned()
        .unwrap();
    println!("agent {}: key {}", a.label, key_file.display());
    if a.quantum_resistant {
        println!(
            "  quantum-resistant (ML-DSA-44 + Ed25519), id {}",
            tenun_core::hash::hex(&key)
        );
        println!("  note: grants and revokes are still signed with Ed25519 only");
    } else {
        println!("  {}", sshkey::public_line(&key, &a.label));
    }
    println!("  grant {}", grant_line(&t, &g, now));
    println!(
        "  Git in {} now signs every commit with this key (gpg.format=ssh); check with: git log --show-signature",
        wt.dir.display()
    );
    if !a.no_claude_hook {
        match guard::install_claude_hook(&wt, &exe()) {
            Ok(p) => println!("  Claude Code guard: {}", p.display()),
            Err(e) => eprintln!("tenun: warning: Claude Code hook not installed: {e}"),
        }
    }
    eprintln!(
        "tenun: warning: {} shares this repository's .git (config, hooks, refs) with you. An agent with a shell running as your OS user can change them and run code as you, read other agents' keys, or edit your trust file. For real isolation, run each agent as its own OS user with its own clone (git clone), pushing through the remote; see docs/HOW_IT_WORKS.md \"Limits\".",
        if a.worktree.is_some() { "this worktree" } else { "this checkout" }
    );
    if a.worktree.is_none() {
        println!("  note: this checkout itself now commits as {}; use --worktree <dir> to give each agent its own", a.label);
    }
    if not_after.is_none() {
        println!("  note: no expiry; consider --expires-in 8h");
    }
    println!("share the grant with: git push origin {TRUST_REF}");
}

fn status(here: &Path) {
    let git = git_here(here);
    let t = load_trusted(&git).or_die();
    let now = now_ms();
    println!("roots:");
    for r in &t.cfg.roots {
        println!("  {} ({})", r.key, r.label);
    }
    println!(
        "trust ref: {} ({} records{})",
        t.tip.as_deref().map(|s| &s[..10]).unwrap_or("none yet"),
        t.repo.len(),
        if t.skipped.is_empty() {
            String::new()
        } else {
            format!(", {} ignored", t.skipped.len())
        }
    );
    for s in &t.skipped {
        println!("  ignored: {s}");
    }
    match store::signing_key_of(&git) {
        None => println!("this worktree: commits are not signed with an SSH key"),
        Some((k, f)) => {
            println!(
                "this worktree signs as {} ({}{})",
                t.label_of(&k),
                store::short_key(&k),
                f.map(|f| format!(", {}", f.display())).unwrap_or_default()
            );
            match t.authorize(
                &k,
                &[],
                At {
                    ms: now,
                    commit: None,
                },
            ) {
                Ok(Authority::Root { .. }) => println!("  authority: root"),
                Ok(Authority::Grant { scope, .. }) => {
                    println!(
                        "  authority: may change {}",
                        caps::scope_list_display(&scope)
                    )
                }
                Err(e) => println!("  authority: none ({e})"),
            }
        }
    }
    println!(
        "policy: unsigned commits {}, agents without a Tenun key {}",
        t.cfg.policy.unsigned.as_str(),
        t.cfg.policy.unsigned_agents.as_str()
    );
    println!("now: {}", fmt_time(now));
}

pub fn verify_cmd(here: &Path, a: VerifyArgs) {
    let git = git_here(here);
    let mut range = a.range.clone().unwrap_or_default();
    let mut config_from = a.config_from.clone();
    let mut event_time = None;
    let mut approved = a.approved;
    let mut event_notes: Vec<String> = vec![];
    if let Some(p) = &a.github_event {
        let name = std::env::var("GITHUB_EVENT_NAME")
            .unwrap_or_else(|_| die("--github-event needs GITHUB_EVENT_NAME"));
        let ev: serde_json::Value = serde_json::from_slice(&std::fs::read(p).or_die()).or_die();
        let plan = super::github::plan(&git, &name, &ev).or_die();
        eprintln!(
            "tenun: {name} event: checking {}{}",
            plan.range,
            plan.config_from
                .as_deref()
                .map(|c| format!(", trust anchors from {}", &c[..10.min(c.len())]))
                .unwrap_or_default()
        );
        if name == "push" && a.allow_bootstrap {
            die("--allow-bootstrap is only for the set-up pull request, never for a push (finding R2-L4)");
        }
        if let (Some(f), Some(head)) = (&a.github_reviews, &plan.head) {
            let reviews: serde_json::Value =
                serde_json::from_slice(&std::fs::read(f).or_die()).or_die();
            let perms: Option<serde_json::Value> = a
                .github_permissions
                .as_ref()
                .map(|f| serde_json::from_slice(&std::fs::read(f).or_die()).or_die());
            let mut rules = super::github::ApprovalRules {
                pr_author: plan.pr_author.as_deref(),
                permissions: perms.as_ref(),
                ..Default::default()
            };
            if let Some(f) = &a.github_commits {
                let v: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(f).or_die()).or_die();
                for c in super::github::commit_facts(&v).into_values() {
                    rules.pushers.extend(c.author_login);
                    rules.pushers.extend(c.committer_login);
                }
            }
            let (ok, why) = super::github::approval(&reviews, head, &rules);
            eprintln!("tenun: review: {why}");
            approved = approved || ok;
        }
        for n in &plan.notes {
            eprintln!("tenun: note: {}", super::clean_text(n));
        }
        event_notes = plan.notes.clone();
        range = plan.range;
        config_from = config_from.or(plan.config_from);
        event_time = plan.pushed_at_ms;
    }
    let pushed_at = match &a.pushed_at {
        Some(s) if !s.trim().is_empty() => super::parse_time(s).or_die(),
        _ => event_time.unwrap_or_else(now_ms),
    };
    let rep = verify::verify(
        &git,
        &verify::Opts {
            range: &range,
            pushed_at_ms: pushed_at,
            approved,
            config_from: config_from.as_deref(),
            allow_bootstrap: a.allow_bootstrap,
            trust_floor: a.trust_floor.as_deref().filter(|s| !s.trim().is_empty()),
        },
    )
    .or_die();
    let mut rep = rep;
    rep.notes.extend(event_notes);
    let _ = super::audit::record_verify(&git, &rep);
    let json = serde_json::to_string_pretty(&rep).unwrap();
    if let Some(p) = &a.json_out {
        std::fs::write(p, format!("{json}\n")).or_die();
    }
    if let Some(p) = &a.summary_md {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .or_die();
        f.write_all(verify::markdown(&rep).as_bytes()).or_die();
    }
    if a.json {
        println!("{json}");
    } else {
        print!("{}", verify::table(&rep));
    }
    if !rep.passed() && !a.report_only {
        std::process::exit(1);
    }
}

/// A guard that could not reach a decision: exit 3 (not 1), so the hook
/// script can tell it from a refusal and fail open.
fn guard_error(e: impl std::fmt::Display) -> ! {
    eprintln!(
        "tenun: guard error (not a refusal): {}",
        super::clean_text(&e.to_string())
    );
    std::process::exit(3)
}

pub fn guard_cmd(here: &Path, cmd: GuardCmd) {
    let now = now_ms();
    match cmd {
        // Exit codes for the Git hooks: 1 = refused (blocks), 3 = Tenun could
        // not decide (the hook script lets the commit or push go ahead and
        // logs an incident: Tenun must never block work by failing; the
        // required `tenun verify` check stays the gate).
        GuardCmd::ClaudeHeavy => {
            if let Some(e) = crate::queue::claude_code(&guard::read_stdin()) {
                eprintln!("tenun: {e}");
                std::process::exit(2);
            }
        }
        GuardCmd::PreCommit => {
            let Some(git) = find_git(here) else {
                guard_error("not inside a Git repository")
            };
            match guard::pre_commit(&git, now) {
                Ok(Some(e)) => {
                    eprintln!("tenun: refused: {}", super::clean_text(&e));
                    std::process::exit(1);
                }
                Ok(None) => {}
                Err(e) => guard_error(e),
            }
        }
        GuardCmd::PrePush { remote, .. } => {
            let Some(git) = find_git(here) else {
                guard_error("not inside a Git repository")
            };
            let input = guard::read_stdin();
            let remote = remote.unwrap_or_else(|| "origin".into());
            match guard::pre_push(&git, &remote, &input, now) {
                Ok(Some(e)) => {
                    eprintln!("tenun: push refused: {}", super::clean_text(&e));
                    std::process::exit(1);
                }
                Ok(None) => {}
                Err(e) => guard_error(e),
            }
        }
        GuardCmd::ClaudeCode => {
            let input = guard::read_stdin();
            if let Some(e) = guard::claude_code(&input, now).or_die() {
                eprintln!("tenun: refused: {}", super::clean_text(&e));
                std::process::exit(2);
            }
        }
        GuardCmd::Path { paths } => {
            let mut refused = false;
            for p in paths {
                let abs = if Path::new(&p).is_absolute() {
                    PathBuf::from(&p)
                } else {
                    std::env::current_dir().or_die().join(here).join(&p)
                };
                let Some((git, rel)) = guard::locate(&abs) else {
                    continue;
                };
                if let Some(e) = guard::check_paths(&git, &[rel], now, "hook").or_die() {
                    eprintln!("tenun: refused: {}", super::clean_text(&e));
                    refused = true;
                }
            }
            if refused {
                std::process::exit(1);
            }
        }
    }
}

fn audit_log(git: Option<&Git>, log: Option<PathBuf>) -> PathBuf {
    match log {
        Some(p) => p,
        None => super::audit::log_path(git).or_die(),
    }
}

fn write_out(out: Option<&Path>, text: &str) {
    match out {
        Some(p) => {
            std::fs::write(p, text).or_die();
            eprintln!("wrote {}", p.display());
        }
        None => print!("{text}"),
    }
}

pub fn audit_cmd(here: &Path, cmd: AuditCmd) {
    use super::audit;
    let git = find_git(here);
    match cmd {
        AuditCmd::Verify {
            log,
            expect_head,
            export,
        } => {
            let p = audit_log(git.as_ref(), log);
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            let c = if export {
                audit::check(&text)
            } else {
                audit::check_live(&text)
            };
            if let Some((line, why)) = &c.broken {
                eprintln!(
                    "tenun: audit log {} is broken at line {line}: {why}",
                    p.display()
                );
                std::process::exit(1);
            }
            if let Some(h) = expect_head {
                let h = h.trim();
                match c.hashes.iter().position(|x| x == h) {
                    None => {
                        eprintln!("tenun: no entry of the intact chain has hash {h}: the log was cut short or replaced");
                        std::process::exit(1);
                    }
                    Some(i) if i + 1 < c.hashes.len() => println!(
                        "the kept head is entry {} of {}; {} later entries were appended after it",
                        i + 1,
                        c.hashes.len(),
                        c.hashes.len() - i - 1
                    ),
                    Some(_) => {}
                }
            }
            println!(
                "ok: {} entries (from seq {}), chain intact, head {}",
                c.entries, c.first_seq, c.head
            );
        }
        AuditCmd::Head { log } => {
            let p = audit_log(git.as_ref(), log);
            let c = audit::check(&std::fs::read_to_string(&p).unwrap_or_default());
            println!("{} {}", c.entries, c.head);
        }
        AuditCmd::Export {
            since,
            until,
            format,
            out,
            log,
        } => {
            let p = audit_log(git.as_ref(), log);
            let es = audit::read_entries(&p).or_die();
            let since = since.map(|s| super::parse_time(&s)).transpose().or_die();
            let until = until.map(|s| super::parse_time(&s)).transpose().or_die();
            write_out(
                out.as_deref(),
                &audit::export(&es, since, until, &format).or_die(),
            );
        }
        AuditCmd::Report {
            since,
            range,
            out,
            log,
        } => {
            let git = git.unwrap_or_else(|| die("not inside a Git repository"));
            let t = load_trusted(&git).or_die();
            let p = audit_log(Some(&git), log);
            let now = now_ms();
            let rep = range.map(|r| {
                let rep = verify::verify(
                    &git,
                    &verify::Opts {
                        range: &r,
                        pushed_at_ms: now,
                        ..Default::default()
                    },
                )
                .or_die();
                let _ = audit::record_verify(&git, &rep);
                rep
            });
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            let es = audit::read_entries(&p).or_die();
            let since = since.map(|s| super::parse_time(&s)).transpose().or_die();
            let report = audit::evidence_report(
                &t,
                &es,
                &audit::check_live(&text),
                since,
                rep.as_ref(),
                now,
            );
            write_out(out.as_deref(), &report);
        }
    }
}

/// `tenun status --json`: the read-only export (always a JSON document, exit 0).
pub fn status_json_cmd(here: &Path, log: Option<&Path>) {
    let j = super::export::status(here, log, now_ms());
    println!("{}", serde_json::to_string_pretty(&j).unwrap());
}

/// `tenun report [--json]`. With --json, failures are a JSON document with
/// an `error` field and exit 1, so a collector never parses prose.
pub fn report_cmd(here: &Path, a: ReportArgs) {
    let now = now_ms();
    if !a.json {
        audit_cmd(
            here,
            AuditCmd::Report {
                since: a.since,
                range: None,
                out: a.out,
                log: a.log,
            },
        );
        return;
    }
    let fail = |e: String| -> ! {
        let j = serde_json::json!({
            "schema": super::export::SCHEMA,
            "schema_version": super::export::VERSION,
            "kind": "report",
            "error": super::clean_text(&e),
        });
        println!("{}", serde_json::to_string_pretty(&j).unwrap());
        std::process::exit(1);
    };
    let since = match a.since.as_deref().map(super::parse_time).transpose() {
        Ok(s) => s.unwrap_or(now - 7 * 86_400_000),
        Err(e) => fail(e.0),
    };
    let until = match a.until.as_deref().map(super::parse_time).transpose() {
        Ok(u) => u,
        Err(e) => fail(e.0),
    };
    match super::export::report(
        here,
        &super::export::ReportOpts {
            since_ms: since,
            until_ms: until,
            rev: a.rev.as_deref(),
            limit: a.limit.max(1),
            log: a.log.as_deref(),
            now,
        },
    ) {
        Ok(j) => println!("{}", serde_json::to_string_pretty(&j).unwrap()),
        Err(e) => fail(e.0),
    }
}

/// Commit the index with an SSH signature made in-process by `kp` (so a
/// passphrase-protected root key needs no ssh-agent). Plain Git checks it
/// like any other SSH-signed commit.
pub fn root_commit_tree(
    git: &Git,
    kp: &Keypair,
    tree: &str,
    parent: Option<&str>,
    message: &str,
) -> Result<String> {
    let author = git.run(&["var", "GIT_AUTHOR_IDENT"])?;
    let committer = git.run(&["var", "GIT_COMMITTER_IDENT"])?;
    let mut head = format!("tree {tree}\n");
    if let Some(p) = parent {
        head.push_str(&format!("parent {p}\n"));
    }
    head.push_str(&format!("author {author}\ncommitter {committer}\n"));
    let msg = if message.ends_with('\n') {
        message.to_string()
    } else {
        format!("{message}\n")
    };
    let payload = format!("{head}\n{msg}");
    let sig = sshkey::sign_sshsig(&kp.seed(), sshkey::GIT_NAMESPACE, payload.as_bytes());
    let sig_hdr = sig.lines().collect::<Vec<_>>().join("\n ");
    let obj = format!("{head}gpgsig {sig_hdr}\n\n{msg}");
    let sha = git.run_in(
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        obj.as_bytes(),
    )?;
    let old = parent
        .map(str::to_string)
        .unwrap_or_else(|| super::gitx::ZERO_SHA.to_string());
    git.run(&["update-ref", "-m", "tenun trust commit", "HEAD", &sha, &old])?;
    Ok(sha)
}

/// Let plain Git show who signed what in this checkout too: write the
/// allowed-signers file and point `gpg.ssh.allowedSignersFile` at it (only
/// if it is not set already).
fn show_signatures(git: &Git, t: &Trust) {
    if let Ok(p) = agent::write_signers(t) {
        if git.config_get("gpg.ssh.allowedSignersFile").is_none() {
            let _ = git.run(&[
                "config",
                "gpg.ssh.allowedSignersFile",
                &p.display().to_string(),
            ]);
        }
    }
}

/// The trust set with anchors from the committed `.tenun-trust.json` at HEAD
/// (falling back to the working tree before the first commit). The working
/// tree is never trusted for roots when HEAD has a copy (finding R2-H1).
pub fn load_trusted(git: &Git) -> Result<Trust> {
    if git.show_file("HEAD", CONFIG_FILE).is_some() {
        Trust::load(git, Some("HEAD"))
    } else {
        Trust::load(git, None)
    }
}

fn fp_label(r: &store::RootEntry) -> String {
    let fp = sshkey::parse_public(&r.key)
        .map(|k| sshkey::fingerprint(&k))
        .unwrap_or_default();
    format!(
        "{} {fp}",
        if r.label.is_empty() {
            "(no label)"
        } else {
            &r.label
        }
    )
}

/// What a root signature on `new` (replacing `old`) would change, for people.
pub fn describe_trust_change(
    t: Option<&Trust>,
    old: Option<&TrustConfig>,
    new: &TrustConfig,
) -> String {
    let mut s = String::new();
    let old_roots: Vec<&store::RootEntry> =
        old.map(|o| o.roots.iter().collect()).unwrap_or_default();
    let key = |r: &store::RootEntry| sshkey::parse_public(&r.key).ok();
    for r in &new.roots {
        if !old_roots.iter().any(|o| key(o) == key(r)) {
            s.push_str(&format!(
                "  ADD ROOT     {}  (this key could then sign anything and grant anyone)\n",
                fp_label(r)
            ));
        }
    }
    for r in &old_roots {
        if !new.roots.iter().any(|n| key(n) == key(r)) {
            s.push_str(&format!("  remove root  {}\n", fp_label(r)));
        }
    }
    for r in &new.roots {
        if let Some(o) = old_roots.iter().find(|o| key(o) == key(r)) {
            if o.label != r.label {
                s.push_str(&format!(
                    "  RENAME ROOT  {} -> {}  (the name verify and the audit report print)\n",
                    fp_label(o),
                    super::clean_text(&r.label)
                ));
            }
        }
    }
    let old_remote = old.and_then(|o| o.remote.clone());
    if old_remote != new.remote {
        s.push_str(&format!(
            "  CHANGE REMOTE {} -> {}  (decides what `tenun revoke` keeps by default)\n",
            old_remote
                .as_deref()
                .map(super::clean_text)
                .unwrap_or_else(|| "none".into()),
            new.remote
                .as_deref()
                .map(super::clean_text)
                .unwrap_or_else(|| "none".into())
        ));
    }
    // Any other field that differs, generically (finding R3-M2).
    if let (Ok(serde_json::Value::Object(a)), Ok(serde_json::Value::Object(b))) = (
        serde_json::to_value(old.cloned().unwrap_or_else(|| new.clone())),
        serde_json::to_value(new.clone()),
    ) {
        let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            if matches!(
                k.as_str(),
                "roots" | "policy" | "trust_floor" | "remote" | "repo_id"
            ) {
                continue;
            }
            if a.get(k) != b.get(k) {
                s.push_str(&format!(
                    "  CHANGE {}  {} -> {}\n",
                    k.to_uppercase(),
                    super::clean_text(
                        &a.get(k)
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "none".into())
                    ),
                    super::clean_text(
                        &b.get(k)
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "none".into())
                    )
                ));
            }
        }
    }
    if let Some(o) = old {
        if o.repo_id != new.repo_id {
            s.push_str(&format!(
                "  CHANGE REPO ID {} -> {} (all existing grants stop counting)\n",
                &o.repo_id[..12],
                &new.repo_id[..12.min(new.repo_id.len())]
            ));
        }
        if o.policy != new.policy {
            s.push_str(&format!(
                "  policy       {}\n           ->  {}\n",
                super::clean_text(&serde_json::to_string(&o.policy).unwrap_or_default()),
                super::clean_text(&serde_json::to_string(&new.policy).unwrap_or_default())
            ));
        }
    } else {
        s.push_str(&format!(
            "  new trust file: {} root(s), policy {}\n",
            new.roots.len(),
            serde_json::to_string(&new.policy).unwrap_or_default()
        ));
    }
    let of = old.and_then(|o| o.trust_floor.clone());
    if of != new.trust_floor {
        s.push_str(&format!(
            "  trust floor  {} -> {}\n",
            of.as_deref()
                .map(|x| &x[..12.min(x.len())])
                .unwrap_or("none"),
            new.trust_floor
                .as_deref()
                .map(|x| &x[..12.min(x.len())])
                .unwrap_or("none")
        ));
        if let (Some(t), Some(nf)) = (t, &new.trust_floor) {
            // Records added on the trust ref between the two floors.
            let spec = match &of {
                Some(o) => format!("{o}..{nf}"),
                None => nf.clone(),
            };
            if let Ok(commits) = t.git.rev_list(&[&spec]) {
                for c in commits {
                    if let Ok(m) = t.git.run(&["log", "-1", "--format=%s", &c]) {
                        s.push_str(&format!(
                            "               record: {}\n",
                            m.trim_start_matches("tenun trust: ")
                        ));
                    }
                }
            }
        }
    }
    if s.is_empty() {
        s.push_str("  (no change to roots, policy or floor)\n");
    }
    s
}

/// Root-sign a commit whose tree is HEAD's tree with only `.tenun-trust.json`
/// replaced by `new`. The index and every other file are ignored. The change
/// is shown, then a typed confirmation and the passphrase are required
/// (finding R2-H1).
pub fn sign_trust_file(
    git: &Git,
    new: &[u8],
    message: &str,
    as_key: Option<&Path>,
    kp: Option<&Keypair>,
) -> Result<String> {
    let new_cfg = TrustConfig::parse(new)?;
    let head = git.resolve("HEAD");
    let old_cfg = match &head {
        Some(h) => git
            .show_file(h, CONFIG_FILE)
            .map(|b| TrustConfig::parse(&b))
            .transpose()?,
        None => None,
    };
    // Who may sign: a root of the committed file (or of the new one, for the first set-up).
    let anchors = old_cfg.as_ref().unwrap_or(&new_cfg);
    let roots: std::collections::HashSet<tenun_core::caps::Key> = anchors
        .roots
        .iter()
        .filter_map(|r| sshkey::parse_public(&r.key).ok())
        .collect();
    let t = Trust::with_config(git, anchors.clone(), TRUST_REF).ok();
    eprintln!("You are about to sign as root a commit that changes only {CONFIG_FILE}:");
    eprint!(
        "{}",
        describe_trust_change(t.as_ref(), old_cfg.as_ref(), &new_cfg)
    );
    eprintln!("Other staged or changed files are not included.");
    super::tty::confirm("Type `sign` to sign this as root: ", "sign")?;
    let loaded;
    let kp = match kp {
        Some(k) => k,
        None => {
            loaded = issuer(as_key, &roots)?;
            &loaded
        }
    };
    if !roots.contains(&kp.public()) {
        bail!("that key is not a root in the committed {CONFIG_FILE}");
    }
    // Tree: HEAD's, plus the new trust file only.
    let idx = git.git_dir()?.join("tenun-trust-commit.index");
    let ix = idx.display().to_string();
    let _ = std::fs::remove_file(&idx);
    let env = [("GIT_INDEX_FILE", ix.as_str())];
    if let Some(h) = &head {
        git.run_env(&["read-tree", h], &env)?;
    }
    let blob = git.hash_blob(new)?;
    git.run_env(
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob},{CONFIG_FILE}"),
        ],
        &env,
    )?;
    let tree = git.run_env(&["write-tree"], &env)?;
    let _ = std::fs::remove_file(&idx);
    let sha = root_commit_tree(git, kp, &tree, head.as_deref(), message)?;
    // Bring the working tree and index entry of the trust file in line.
    std::fs::write(git.dir.join(CONFIG_FILE), new)?;
    let _ = git.run(&["reset", "-q", "--", CONFIG_FILE]);
    if let Ok(t) = Trust::load(git, Some("HEAD")) {
        show_signatures(git, &t);
    }
    Ok(sha)
}

/// `tenun trust anchor`: HEAD's committed trust file with `trust_floor` set
/// to the current trust tip. Refuses when the working-tree trust file
/// differs from HEAD's (someone edited it; review that first).
pub fn anchor(git: &Git, kp: Option<&Keypair>) -> Result<String> {
    let Some(head_bytes) = git.show_file("HEAD", CONFIG_FILE) else {
        bail!("{CONFIG_FILE} is not committed yet; run tenun trust commit first");
    };
    let wt = std::fs::read(git.dir.join(CONFIG_FILE)).unwrap_or_default();
    if wt != head_bytes {
        bail!("{CONFIG_FILE} in the working tree differs from HEAD's copy. Someone (or something) edited it: review `git diff -- {CONFIG_FILE}` and restore or commit it first");
    }
    let Some(tip) = git.ref_sha(TRUST_REF) else {
        bail!("no trust records yet");
    };
    let mut cfg = TrustConfig::parse(&head_bytes)?;
    cfg.trust_floor = Some(tip.clone());
    sign_trust_file(
        git,
        cfg.to_pretty().as_bytes(),
        &format!("Anchor Tenun trust at {}", &tip[..12]),
        None,
        kp,
    )
}

/// The protected default branch, as far as this clone can tell:
/// origin's HEAD symref, else `main`, else `master`.
fn default_branch(git: &Git) -> String {
    if let Ok(r) = git.run(&["symbolic-ref", "--short", "-q", "refs/remotes/origin/HEAD"]) {
        if let Some(b) = r.strip_prefix("origin/") {
            return b.to_string();
        }
    }
    for b in ["main", "master"] {
        if git.ref_sha(&format!("refs/heads/{b}")).is_some() {
            return b.into();
        }
    }
    "main".into()
}

/// Commits signed by one of `keys`, found by walking back from `tip`
/// through commits that are unsigned or signed by those keys (stopping at
/// commits anyone else signed, and after `limit` commits).
fn chain_work_under(
    git: &Git,
    tip: &str,
    keys: &std::collections::HashSet<tenun_core::caps::Key>,
    limit: usize,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut todo = vec![tip.to_string()];
    while let Some(sha) = todo.pop() {
        if !seen.insert(sha.clone()) || seen.len() > limit {
            continue;
        }
        let Ok(c) = git.commit(&sha) else { continue };
        let signer = c
            .signature
            .as_deref()
            .filter(|s| sshkey::is_sshsig(s))
            .and_then(|s| sshkey::verify_sshsig(s, sshkey::GIT_NAMESPACE, &c.payload).ok());
        match signer {
            Some(k) if keys.contains(&k) => found.push(sha.clone()),
            Some(_) => continue, // someone else signed it: their responsibility
            None if c.signature.is_some() => continue, // PGP etc.: not ours to judge here
            None => {}
        }
        todo.extend(c.parents.iter().cloned());
    }
    found
}
