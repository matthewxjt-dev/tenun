//! `tenun`: the human-facing CLI over a working directory of source files.
//!
//! Layout: `.tenun/key` (hex seed of this replica's signing key, overridden by
//! `TENUN_KEY`), `.tenun/changes` (append-only log of length-prefixed signed
//! changes) and `.tenun/config` (identity label/kind, hub remotes). The logic
//! lives in the `tenun_cli` library so `tenun mcp` can share it.

use std::fs;
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Parser, Subcommand};
use serde_json::json;
use tenun_cli::config::{check_kind, Config, RemoteCfg};
use tenun_cli::remote::{now_ms, parse_duration_ms, Client};

use tenun_cli::store::{find_root, meta, random_seed, Store, KEY_ENV};
use tenun_cli::{affected, ops, perms};
use tenun_core::hash::hex;
use tenun_core::policy::view;
use tenun_core::sync::reconcile;
use tenun_core::Keypair;

mod git;

#[derive(Parser)]
#[command(
    name = "tenun",
    version,
    about = "Version control for many agents: structural, signed, coordination-free"
)]
struct Cli {
    /// Repository root (default: current directory).
    #[arg(long, short = 'C', global = true)]
    dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a repository and a signing key for this replica.
    Init {
        /// Who this key is, shown in status, conflicts, logs and Git exports
        /// (default: $USER). `tenun key new --label` changes it.
        #[arg(long)]
        label: Option<String>,
        /// agent, human, ci or bridge.
        #[arg(long)]
        kind: Option<String>,
    },
    /// Record the working tree's source files as signed structural changes.
    Commit {
        #[arg(short, long, default_value = "")]
        message: String,
    },
    /// Write the merged state to the working tree (refuses to overwrite uncommitted edits).
    Checkout {
        /// Overwrite (discard) uncommitted edits.
        #[arg(long)]
        force: bool,
        /// Also overwrite local files this tree does not track (refused by default).
        #[arg(long)]
        overwrite_untracked: bool,
    },
    /// Show changes, heads, conflicts, and uncommitted edits. With --json: the
    /// read-only agent-trust export for dashboards.
    Status {
        /// Print the `tenun.engine-export` status document (agents, grants, audit chain). Read-only.
        #[arg(long)]
        json: bool,
        /// Audit log to read (default: $TENUN_AUDIT_LOG, else .git/tenun/audit.jsonl).
        #[arg(long, requires = "json")]
        log: Option<PathBuf>,
    },
    /// What agents changed since a date, what was refused or needs approval, and the
    /// audit chain. --json: the read-only `tenun.engine-export` report;
    /// without it, the one-page evidence report (`tenun audit report`).
    Report(tenun_cli::trust::cli::ReportArgs),
    /// List changes in causal order.
    Log {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Two-way sync: with another repository on disk (if TARGET is a path), or
    /// push + pull with a hub remote (TARGET is a remote name; default remote if omitted).
    Sync {
        target: Option<String>,
        /// Hub bearer token (overrides TENUN_TOKEN and the remote's token).
        #[arg(long)]
        token: Option<String>,
        /// Update the working tree after pulling (the default; kept for old scripts).
        #[arg(long, hide = true, conflicts_with = "no_checkout")]
        checkout: bool,
        /// Leave the working tree as it is (it is updated by default when it has no uncommitted edits).
        #[arg(long)]
        no_checkout: bool,
    },
    /// Send changes the hub lacks.
    Push {
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Fetch changes from the hub and update the working tree (unless it has uncommitted edits).
    Pull {
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
        /// Update the working tree after pulling (the default; kept for old scripts).
        #[arg(long, hide = true, conflicts_with = "no_checkout")]
        checkout: bool,
        /// Leave the working tree as it is.
        #[arg(long)]
        no_checkout: bool,
    },
    /// Drop local changes the hub does not have (e.g. rejected ones); they are saved in .tenun/dropped.
    /// Their edits stay in the working tree as uncommitted; `tenun checkout --force` discards them.
    Reset {
        /// Required: reset to what the hub has.
        #[arg(long, required = true)]
        to_remote: bool,
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Show one change: author, deps and its ops.
    Show { change: String },
    /// Manage hub remotes (stored in .tenun/config).
    Remote {
        #[command(subcommand)]
        cmd: RemoteCmd,
    },
    /// Render a policy view: changes signed by trusted keys, attested, and/or
    /// authorized by grant chains from roots (default: .tenun/config roots).
    View {
        /// Comma-separated public keys (hex), as printed by `tenun whoami`.
        #[arg(long)]
        trust: Option<String>,
        /// Apply `Delegated`: only changes authorized by a grant chain from these roots (comma-separated hex).
        #[arg(long)]
        roots: Option<String>,
        /// With roots: also require a passing attestation by an ATTEST holder (like the hub's `main`).
        #[arg(long)]
        tested: bool,
        /// Also require a passing attestation by one of these keys (e.g. your CI key), like the hub's `main`.
        #[arg(long)]
        attested_by: Option<String>,
        /// Attestation kind required by --attested-by.
        #[arg(long, default_value = "tests")]
        attest_kind: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print this replica's public key (stdout) and its authority: grants, scope, expiry (stderr).
    Whoami {
        /// Judge against these roots (comma-separated hex; default: .tenun/config roots).
        #[arg(long)]
        roots: Option<String>,
    },
    /// Manage trusted root keys (.tenun/config; --remote also updates the hub, admin token).
    Roots {
        #[command(subcommand)]
        cmd: RootsCmd,
    },
    /// Grant a key the right to write / attest / delegate under path prefixes (a signed op; push it).
    Grant {
        /// The agent's public key (64 hex).
        agent: String,
        /// Display label, e.g. "claude-code #1".
        #[arg(long, default_value = "")]
        label: String,
        /// Path prefix or glob, e.g. 'billing/**' (repeatable or comma-separated; '**' = everything).
        #[arg(long, required = true, value_delimiter = ',')]
        scope: Vec<String>,
        /// write, attest, delegate (comma-separated).
        #[arg(long, default_value = "write")]
        actions: String,
        /// Expiry from now, e.g. 30m, 8h, 7d (checked by the hub at ingress).
        #[arg(long)]
        expires_in: Option<String>,
        /// Also allow the agent to issue sub-grants (adds `delegate`).
        #[arg(long)]
        delegate: bool,
        /// The grant that lets you delegate (default: found automatically; none if you are a root).
        #[arg(long)]
        proof: Option<String>,
        #[arg(long)]
        roots: Option<String>,
    },
    /// Sign a Revoke for a grant (<change>:<op>) or for every grant to an agent key that you may revoke.
    Revoke {
        target: String,
        #[arg(long)]
        roots: Option<String>,
        /// Plain Git repositories: commits whose history stays accepted (default: origin's HEAD).
        #[arg(long)]
        keep: Vec<String>,
        /// Plain Git repositories: keep nothing.
        #[arg(long, conflicts_with = "keep")]
        keep_none: bool,
        /// Plain Git repositories: keep the history even if its tip was signed by the revoked key.
        #[arg(long)]
        keep_anyway: bool,
        /// Plain Git repositories: do not anchor the revoke in .tenun-trust.json.
        #[arg(long)]
        no_anchor: bool,
    },
    /// List grants with their chains, status and expiry.
    Grants {
        /// Only grants to this key.
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        roots: Option<String>,
    },
    /// Manage this replica's signing key.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Register this key with a hub (label, kind, owner, scope, expiry).
    Register {
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
        /// Who is accountable for this key, e.g. dana@acme.dev (default: $USER).
        #[arg(long)]
        owner: Option<String>,
        /// Path glob the key is meant to touch, e.g. "billing/**".
        #[arg(long)]
        scope: Option<String>,
        /// Expiry from now, e.g. 30m, 4h, 7d.
        #[arg(long)]
        expires_in: Option<String>,
        /// Display label (default: from `tenun key new --label`, else "<kind> <key prefix>").
        #[arg(long)]
        label: Option<String>,
        /// agent, human, ci or bridge (default: from .tenun/config, else agent).
        #[arg(long)]
        kind: Option<String>,
    },
    /// Sign evidence (e.g. tests passed) about changes, as a new change. Push it afterwards.
    #[command(group(ArgGroup::new("result").required(true).args(["pass", "fail"])))]
    Attest {
        /// Kind of evidence; the hub's `main` view requires `tests`.
        #[arg(long, default_value = "tests")]
        kind: String,
        #[arg(long)]
        pass: bool,
        #[arg(long)]
        fail: bool,
        /// Change(s) to attest (full id or unique prefix). Repeatable.
        #[arg(long, conflicts_with = "heads")]
        subject: Vec<String>,
        /// Attest the current heads and every ancestor this key has not attested yet (the default).
        #[arg(long)]
        heads: bool,
    },
    /// List definitions affected by recent changes (one per line).
    Affected {
        /// Start after this change (default: after the last passing `tests` attestation).
        #[arg(long)]
        since: Option<String>,
        /// Print only affected tests: pytest node ids (path::test_name) for Python, test files for other languages.
        #[arg(long)]
        tests: bool,
        /// Append a tab and the reason to each line.
        #[arg(long)]
        explain: bool,
    },
    /// List unresolved conflicts with their candidate values.
    Conflicts,
    /// Resolve a conflict: keep one candidate, or write a merged value.
    #[command(group(ArgGroup::new("how").required(true).args(["pick", "text", "file"])))]
    Resolve {
        /// Definition name, module/path.py::name, or lineage id.
        name: String,
        /// body, name or loc (needed only if several fields conflict).
        #[arg(long)]
        field: Option<String>,
        /// Candidate change id (or unique prefix) to keep.
        #[arg(long)]
        pick: Option<String>,
        /// Merged value.
        #[arg(long)]
        text: Option<String>,
        /// Read the merged value from a file.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Run a Model Context Protocol server on stdio (for Claude Code, Codex, Cursor...).
    Mcp,
    /// Run a heavy command (a build, a test suite) when it's its turn, so agents on one computer don't all
    /// load it at once: `tenun queue -- cargo test`. TENUN_QUEUE_SLOTS sets how many may run together.
    Queue {
        /// Show what is running and how many wait.
        #[arg(long)]
        status: bool,
        /// Give up, without running it, after this many seconds in line.
        #[arg(long)]
        max_wait: Option<u64>,
        #[arg(last = true, required_unless_present = "status")]
        command: Vec<String>,
    },
    /// Disk space used by this Git repository's working copies (worktrees).
    Space {
        /// Let identical files in different copies share disk space (macOS). No copy's contents change.
        #[arg(long)]
        share: bool,
        /// Remove copies that are clean, merged, unlocked and unused for a day. Branches stay.
        #[arg(long)]
        remove_finished: bool,
    },
    /// Agent trust on a plain Git repository: root key, guard hooks, trust records.
    Trust {
        #[command(subcommand)]
        cmd: tenun_cli::trust::cli::TrustCmd,
    },
    /// Agent keys that sign Git commits under a grant (plain Git repositories).
    Agent {
        #[command(subcommand)]
        cmd: tenun_cli::trust::cli::AgentCmd,
    },
    /// Check every commit in a Git range: signature, grant, scope, expiry at push time, revocation.
    Verify(tenun_cli::trust::cli::VerifyArgs),
    /// Tamper-evident audit log: verify, export, head, and the change-management evidence report.
    Audit {
        #[command(subcommand)]
        cmd: tenun_cli::trust::cli::AuditCmd,
    },
    /// Hook entry points (installed by `tenun trust install`); a convenience, not the gate.
    Guard {
        #[command(subcommand)]
        cmd: tenun_cli::trust::cli::GuardCmd,
    },
    /// Git merge driver for JSON, plists and project.pbxproj: keeps both sides' insertions at the same spot when the result still parses; anything else is Git's normal conflict. Use as `tenun merge-driver %O %A %B %P` (docs/MERGE_DRIVER.md).
    #[command(name = "merge-driver")]
    MergeDriver {
        base: std::path::PathBuf,
        ours: std::path::PathBuf,
        theirs: std::path::PathBuf,
        #[arg(default_value = "")]
        path: String,
    },
    /// Bridge to a Git repository (works with GitHub/GitLab and existing CI).
    Git {
        #[command(subcommand)]
        cmd: GitCmd,
    },
}

#[derive(Subcommand)]
enum RemoteCmd {
    /// Add a hub remote: `tenun remote add hub http://127.0.0.1:7878 acme/payments`.
    Add {
        name: String,
        url: String,
        repo: String,
        /// Store a bearer token in .tenun/config (prefer TENUN_TOKEN in shared environments).
        #[arg(long)]
        token: Option<String>,
    },
    /// List remotes.
    List,
    /// Remove a remote.
    Remove { name: String },
    /// Make a remote the default for push/pull/sync.
    Default { name: String },
}

#[derive(Subcommand)]
enum RootsCmd {
    /// Trust a root key locally (for views); with --remote, also add it to the hub's roots.
    Add {
        key: String,
        /// Also POST to this hub remote (default remote if no name is given). Needs an admin token.
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Stop trusting a root key locally (with --remote, also on the hub).
    Remove {
        key: String,
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// List local roots (with --remote, the hub's roots and whether it enforces them).
    List {
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        remote: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Generate a new signing key (the old one is kept in .tenun/keys/) and set label/kind.
    New {
        #[arg(long)]
        label: Option<String>,
        /// agent, human, ci or bridge.
        #[arg(long, default_value = "agent")]
        kind: String,
    },
}

#[derive(Subcommand)]
enum GitCmd {
    /// Show or set who Git exports are committed as (kept in .tenun/config;
    /// default: the Git repository's user.name/user.email, else this key's label).
    Identity {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        email: Option<String>,
        /// The Git repository whose user.name/user.email are the fallback.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Replay new Git commits as signed Tenun changes.
    Import {
        /// Path to the Git repository (work tree or bare).
        repo: PathBuf,
        #[arg(long, default_value = "main")]
        branch: String,
    },
    /// Write a Tenun view as a commit on a Git branch.
    Export {
        repo: PathBuf,
        #[arg(long, default_value = "main")]
        branch: String,
        /// Only include changes signed by these keys (comma-separated hex).
        #[arg(long)]
        trust: Option<String>,
        /// Only include changes with a passing attestation by one of these keys (e.g. CI).
        #[arg(long)]
        attested_by: Option<String>,
        /// Attestation kind required by --attested-by.
        #[arg(long, default_value = "tests")]
        attest_kind: String,
        /// Only include changes authorized by grant chains from these roots (default: .tenun/config roots).
        #[arg(long)]
        roots: Option<String>,
        /// With roots: also require tests attested by an ATTEST holder.
        #[arg(long)]
        tested: bool,
    },
    /// Import, then export: keeps a Git mirror and Tenun in step. Exports the
    /// same view as `git export` (with roots configured: the delegated view).
    /// With --push, one bridge cycle: sync with the hub first (agents' work),
    /// then import and export, then push the imported commits to the hub.
    Sync {
        repo: PathBuf,
        #[arg(long, default_value = "main")]
        branch: String,
        /// Also sync with the hub: pull before importing, push after exporting.
        #[arg(long)]
        push: bool,
        /// Hub remote for --push (default: the default remote).
        #[arg(long)]
        remote: Option<String>,
        /// Hub token for --push (default: the remote's, or TENUN_TOKEN).
        #[arg(long)]
        token: Option<String>,
        /// Only include changes signed by these keys (comma-separated hex).
        #[arg(long)]
        trust: Option<String>,
        /// Only include changes with a passing attestation by one of these keys (e.g. CI).
        #[arg(long)]
        attested_by: Option<String>,
        /// Attestation kind required by --attested-by.
        #[arg(long, default_value = "tests")]
        attest_kind: String,
        /// Only include changes authorized by grant chains from these roots (default: .tenun/config roots).
        #[arg(long)]
        roots: Option<String>,
        /// With roots: also require tests attested by an ATTEST holder.
        #[arg(long)]
        tested: bool,
    },
}

/// The view `git export` / `git sync` write: all changes without trust,
/// attestation or roots (from the flags or `.tenun/config`), else the policy view.
fn export_view(
    s: &Store,
    trust: &Option<String>,
    attested_by: &Option<String>,
    attest_kind: &str,
    roots: &Option<String>,
    tested: bool,
) -> (tenun_core::Repo, &'static str) {
    let roots = view_roots(s, roots.as_deref());
    match (trust, attested_by, &roots) {
        (None, None, None) => (s.repo.clone(), "all changes"),
        (t, a, r) => {
            let label = if r.is_some() {
                "delegated view"
            } else if a.is_some() {
                "attested view"
            } else {
                "trusted view"
            };
            let p = ops::policy_with(t.as_deref(), a.as_deref(), attest_kind, r.clone(), tested)
                .or_die();
            (view(&s.repo, &*p), label)
        }
    }
}

pub(crate) fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("tenun: {msg}");
    std::process::exit(1)
}

trait OrDie<T> {
    fn or_die(self) -> T;
}

impl<T, E: std::fmt::Display> OrDie<T> for Result<T, E> {
    fn or_die(self) -> T {
        self.unwrap_or_else(|e| die(e))
    }
}

fn open(here: &Path) -> Store {
    Store::open(here).or_die()
}

/// Tell the default hub (if any) that `branch` at `commit` holds `view`'s state,
/// so its views show `git_commit`. Best effort: a note on failure.
fn report_git_export(s: &Store, view: &tenun_core::Repo, branch: &str, commit: &str) {
    let Ok(cfg) = tenun_cli::config::Config::load(&s.root) else {
        return;
    };
    let Some(name) = cfg
        .default_remote
        .clone()
        .or_else(|| cfg.remotes.keys().next().cloned())
    else {
        return;
    };
    let Some(r) = cfg.remotes.get(&name) else {
        return;
    };
    let c = Client::new(r, None);
    if let Err(e) = c.report_git_export(&view.state_root().to_hex(), branch, commit) {
        eprintln!(
            "tenun: note: could not tell {name} about the export ({})",
            e.message
        );
    }
}

fn client(s: &Store, remote: Option<&str>, token: Option<&str>) -> (String, Client) {
    let cfg = Config::load(&s.root).or_die();
    let (name, r) = cfg.remote(remote).or_die();
    (name, Client::new(&r, token))
}

/// Check out after a pull, unless that would overwrite uncommitted edits or
/// put an out-of-scope rename into code this replica wrote (R3-M1).
fn checkout_after_pull(s: &mut Store, c: &Client) {
    let p = s.pending().or_die();
    if p.is_clean() {
        let roots = ops::known_roots(s, Some(c));
        match ops::checkout_unless_stale(s, &roots) {
            // Only what changed: nothing when the tree already matched.
            Ok(t) if t.starts_with("working tree up to date") && t.ends_with("file(s))") => {}
            Ok(t) => println!("{t}"),
            Err(e) => eprintln!("tenun: {e}"),
        }
    } else {
        let behind = s.behind();
        eprintln!(
            "tenun: working tree has uncommitted edits in {}; not updated ({behind} change(s) behind).\n\
             tenun: `tenun commit` records only your edits (work pulled from others is kept); then run `tenun checkout`",
            p.modules.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
}

/// Warn about the hub (auth off while we send a token, or an unexpected identity).
fn hub_warnings(c: &Client, r: &RemoteCfg) {
    for w in c.identity_warnings(r) {
        eprintln!("tenun: {w}");
    }
}

/// Set aside our own changes the hub rejected, so they stop blocking later work.
fn after_push(s: &mut Store, rep: &tenun_cli::remote::SyncReport) {
    let t = ops::set_aside_rejected(s, &rep.pushed).or_die();
    if !t.is_empty() {
        println!("{t}");
    }
}

/// Exit non-zero when the hub rejected any change (dogfood on Engine, Oct 31:
/// scripts and CI took a rejected push for a successful one).
fn fail_if_rejected(rep: &tenun_cli::remote::SyncReport) {
    if rep.pushed.rejected > 0 {
        die(format!(
            "the hub rejected {} change(s); see above",
            rep.pushed.rejected
        ));
    }
}

fn conflict_note(s: &Store) {
    let c = tenun_lang::docs::open_conflicts(&s.repo).len();
    if c > 0 {
        println!("{c} conflict(s); run `tenun status` or `tenun conflicts`");
    }
}

fn client_cfg(s: &Store, remote: Option<&str>, token: Option<&str>) -> (String, RemoteCfg, Client) {
    let cfg = Config::load(&s.root).or_die();
    let (name, r) = cfg.remote(remote).or_die();
    let c = Client::new(&r, token);
    (name, r, c)
}

fn hub_sync(here: &Path, remote: Option<&str>, token: Option<&str>, checkout: bool) {
    let mut s = open(here);
    let (name, r, c) = client_cfg(&s, remote, token);
    hub_warnings(&c, &r);
    let rep = c.sync_store(&mut s).or_die();
    tenun_cli::labels::refresh_from_hub(&s, &c);
    println!("{}", rep.summary(&name));
    after_push(&mut s, &rep);
    if checkout {
        checkout_after_pull(&mut s, &c);
    } else if s.behind() > 0 {
        println!("run `tenun checkout` to update the working tree");
    }
    conflict_note(&s);
    fail_if_rejected(&rep);
}

fn dir_sync(here: &Path, other: &Path) {
    let mut a = open(here);
    let mut b = open(other);
    // Both replicas must be the same repository (finding H3): adopt the other's
    // id, or re-sign this side's own changes for it, else the other way round.
    match (a.repo_id, b.repo_id) {
        (Some(x), Some(y)) if x != y => {
            let note = match a.bind(y) {
                Ok(n) => n,
                Err(e) => b.bind(x).map_err(|_| e).or_die(),
            };
            if let Some(n) = note {
                eprintln!("tenun: {n}");
            }
        }
        (Some(x), None) => {
            b.bind(x).or_die();
        }
        (None, Some(y)) => {
            a.bind(y).or_die();
        }
        _ => {}
    }
    let (a_needs, b_needs, st) = reconcile(a.repo.ids(), b.repo.ids());
    let to_a: Vec<_> = a_needs
        .iter()
        .map(|id| b.repo.get(id).unwrap().clone())
        .collect();
    let to_b: Vec<_> = b_needs
        .iter()
        .map(|id| a.repo.get(id).unwrap().clone())
        .collect();
    let (na, nb) = (to_a.len(), to_b.len());
    a.ingest(to_a).or_die();
    b.ingest(to_b).or_die();
    println!(
        "synced: received {na}, sent {nb} ({} round trips, {} protocol bytes)",
        st.rounds, st.protocol_bytes
    );
    if na > 0 {
        println!("run `tenun checkout` to update the working tree");
    }
    let c = tenun_lang::docs::open_conflicts(&a.repo).len();
    if c > 0 {
        println!("{c} conflict(s); run `tenun status`");
    }
}

/// Git commits other replicas already imported into this repository: import
/// changes this replica holds, plus (when a hub remote is configured and
/// answers) those among the hub's changes this replica lacks. A Git commit
/// this replica imported itself is in its git-map and never asked about.
fn imports_elsewhere(
    s: &Store,
) -> std::collections::HashMap<String, std::sync::Arc<tenun_core::Change>> {
    let mut out = tenun_cli::store::imported_commits(s.repo.changes());
    let Ok(cfg) = Config::load(&s.root) else {
        return out;
    };
    if cfg.remotes.is_empty() {
        return out;
    }
    let Ok((name, r)) = cfg.remote(None) else {
        return out;
    };
    let c = Client::new(&r, None);
    match c
        .reconcile(s.repo.ids())
        .and_then(|d| c.imports_elsewhere(&d.to_pull))
    {
        Ok(theirs) => {
            for (k, v) in theirs {
                out.entry(k).or_insert(v);
            }
        }
        Err(e) => eprintln!(
            "tenun: note: could not ask {name} whether this Git history is already there ({e}); \
             `tenun push` checks again"
        ),
    }
    out
}

/// `--roots` if given, else the configured roots; `None` when there are none.
fn view_roots(s: &Store, explicit: Option<&str>) -> Option<std::collections::HashSet<[u8; 32]>> {
    if let Some(e) = explicit {
        return Some(perms::parse_keys(e).or_die());
    }
    let cfg = Config::load(&s.root).or_die();
    let r = perms::config_roots(&cfg).or_die();
    (!r.is_empty()).then_some(r)
}

fn remote_name(r: &str) -> Option<&str> {
    (!r.is_empty()).then_some(r)
}

fn roots_cmd(here: &Path, cmd: RootsCmd) {
    let root = find_root(here).unwrap_or_else(|| die("not a tenun repository (run `tenun init`)"));
    let mut cfg = Config::load(&root).or_die();
    let hub = |remote: &str, token: Option<&str>| {
        let (name, r) = cfg.remote(remote_name(remote)).or_die();
        (name, Client::new(&r, token))
    };
    match cmd {
        RootsCmd::Add { key, remote, token } => {
            let k = hex(&perms::parse_key(&key).or_die());
            if let Some(rm) = &remote {
                let (name, c) = hub(rm, token.as_deref());
                let cur = c.roots().or_die();
                let mut list: Vec<String> = cur["roots"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if !list.contains(&k) {
                    list.push(k.clone());
                }
                let r = c.set_roots(&list, None).or_die();
                println!(
                    "{name}: roots now {} (enforce: {})",
                    r["roots"].as_array().map(|a| a.len()).unwrap_or(0),
                    r["enforce"]
                );
            }
            if !cfg.roots.contains(&k) {
                cfg.roots.push(k.clone());
                cfg.save(&root).or_die();
            }
            println!(
                "trusting root {} locally ({} root(s))",
                &k[..16],
                cfg.roots.len()
            );
        }
        RootsCmd::Remove { key, remote, token } => {
            let k = hex(&perms::parse_key(&key).or_die());
            if let Some(rm) = &remote {
                let (name, c) = hub(rm, token.as_deref());
                let cur = c.roots().or_die();
                let list: Vec<String> = cur["roots"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .filter(|x| *x != k)
                            .collect()
                    })
                    .unwrap_or_default();
                let r = c.set_roots(&list, None).or_die();
                println!(
                    "{name}: roots now {} (enforce: {})",
                    r["roots"].as_array().map(|a| a.len()).unwrap_or(0),
                    r["enforce"]
                );
            }
            cfg.roots.retain(|x| *x != k);
            cfg.save(&root).or_die();
            println!("{} root(s) trusted locally", cfg.roots.len());
        }
        RootsCmd::List { remote, token } => {
            if let Some(rm) = &remote {
                let (name, c) = hub(rm, token.as_deref());
                let r = c.roots().or_die();
                println!("{name}: enforce {}", r["enforce"]);
                for k in r["roots"].as_array().into_iter().flatten() {
                    println!("{}", k.as_str().unwrap_or(""));
                }
            } else if cfg.roots.is_empty() {
                println!("no roots configured (tenun roots add <pk>)");
            } else {
                for k in &cfg.roots {
                    println!("{k}");
                }
            }
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let here = cli.dir.clone().unwrap_or_else(|| PathBuf::from("."));
    match cli.cmd {
        Cmd::Init { label, kind } => {
            if let Some(k) = &kind {
                check_kind(k).or_die();
            }
            let k = Store::init(&here).or_die();
            // The key gets a label at once, so status, conflicts and Git
            // exports name it (dogfood on Engine, Oct 31).
            let label = label
                .filter(|l| !l.trim().is_empty())
                .or_else(|| std::env::var("USER").ok().filter(|u| !u.trim().is_empty()));
            if label.is_some() || kind.is_some() {
                let mut cfg = Config::load(&here).or_die();
                cfg.identity.label = label;
                cfg.identity.kind = kind;
                cfg.save(&here).or_die();
            }
            let env = if tenun_cli::store::env_var(KEY_ENV).is_some() {
                format!(" (from {KEY_ENV})")
            } else {
                String::new()
            };
            println!("initialized tenun repository; key {}{env}", hex(&k));
        }
        Cmd::Whoami { roots } => {
            let s = open(&here);
            println!("{}", s.public_hex());
            let cfg = Config::load(&s.root).or_die();
            let (r, assumed) = perms::effective_roots(&s.repo, &cfg, roots.as_deref()).or_die();
            if !assumed || s.repo.has_permission_ops() {
                eprintln!(
                    "{}",
                    perms::authority_text(&s.repo, &s.key.public(), &r, assumed)
                );
            }
        }
        Cmd::Roots { cmd } => roots_cmd(&here, cmd),
        Cmd::Trust { cmd } => tenun_cli::trust::cli::trust(&here, cmd),
        Cmd::Agent { cmd } => tenun_cli::trust::cli::agent_cmd(&here, cmd),
        Cmd::Queue {
            status,
            max_wait,
            command,
        } => {
            if status {
                println!("{}", tenun_cli::queue::status().or_die());
            } else {
                let w = max_wait.map(std::time::Duration::from_secs);
                std::process::exit(tenun_cli::queue::run(&command, w).or_die());
            }
        }
        Cmd::Space {
            share,
            remove_finished,
        } => {
            use tenun_cli::space;
            let Some(git) = tenun_cli::trust::gitx::find_git(&here) else {
                die("not inside a Git repository");
            };
            if remove_finished {
                for p in space::remove_finished(&git).or_die() {
                    println!("removed {}", p.display());
                }
            }
            if share {
                let s = space::share(&git).or_die();
                println!(
                    "{} files now share disk space with another copy (up to {})",
                    s.files,
                    space::human(s.bytes)
                );
            }
            if !share && !remove_finished {
                print!("{}", space::report(&space::list(&git).or_die()));
            }
        }
        Cmd::Verify(a) => tenun_cli::trust::cli::verify_cmd(&here, a),
        Cmd::Guard { cmd } => tenun_cli::trust::cli::guard_cmd(&here, cmd),
        Cmd::MergeDriver {
            base,
            ours,
            theirs,
            path,
        } => std::process::exit(tenun_cli::trust::mergedrv::run(
            &base, &ours, &theirs, &path,
        )),
        Cmd::Audit { cmd } => tenun_cli::trust::cli::audit_cmd(&here, cmd),
        Cmd::Grant {
            agent,
            label,
            scope,
            actions,
            expires_in,
            delegate,
            ..
        } if tenun_cli::trust::cli::trust_mode(&here) => tenun_cli::trust::cli::grant(
            &here,
            tenun_cli::trust::cli::GrantArgs {
                agent,
                label,
                scope,
                actions,
                expires_in,
                delegate,
                as_key: None,
            },
        ),
        Cmd::Revoke {
            target,
            keep,
            keep_none,
            keep_anyway,
            no_anchor,
            ..
        } if tenun_cli::trust::cli::trust_mode(&here) => tenun_cli::trust::cli::revoke(
            &here,
            tenun_cli::trust::cli::RevokeArgs {
                target,
                keep,
                keep_none,
                as_key: None,
                no_anchor,
                keep_anyway,
            },
        ),
        Cmd::Grants { agent, .. } if tenun_cli::trust::cli::trust_mode(&here) => {
            tenun_cli::trust::cli::grants(&here, tenun_cli::trust::cli::GrantsArgs { agent })
        }
        Cmd::Grant {
            agent,
            label,
            scope,
            actions,
            expires_in,
            delegate,
            proof,
            roots,
        } => {
            let mut s = open(&here);
            let cfg = Config::load(&s.root).or_die();
            let (r, assumed) = perms::effective_roots(&s.repo, &cfg, roots.as_deref()).or_die();
            let aud = perms::parse_key(&agent).or_die();
            let mut acts = tenun_core::caps::parse_actions(&actions).or_die();
            if delegate {
                acts |= tenun_core::caps::DELEGATE;
            }
            let not_after = expires_in
                .map(|e| parse_duration_ms(&e).map(|d| now_ms() + d))
                .transpose()
                .or_die();
            let proof = proof
                .map(|p| perms::find_grant(&s.repo, &p))
                .transpose()
                .or_die();
            let label = if label.trim().is_empty() {
                format!("key {}", &agent[..8.min(agent.len())])
            } else {
                label
            };
            let (_, text) = perms::grant(
                &mut s, &r, assumed, aud, &label, scope, acts, not_after, proof,
            )
            .or_die();
            println!("{text}");
        }
        Cmd::Revoke { target, roots, .. } => {
            let mut s = open(&here);
            let cfg = Config::load(&s.root).or_die();
            let (r, _) = perms::effective_roots(&s.repo, &cfg, roots.as_deref()).or_die();
            let (_, text) = perms::revoke(&mut s, &r, &target).or_die();
            println!("{text}");
        }
        Cmd::Grants { agent, roots } => {
            let s = open(&here);
            let cfg = Config::load(&s.root).or_die();
            let (r, assumed) = perms::effective_roots(&s.repo, &cfg, roots.as_deref()).or_die();
            let agent = agent.map(|a| perms::parse_key(&a)).transpose().or_die();
            println!(
                "{}",
                perms::grants_text(&s.repo, &r, assumed, agent.as_ref(), &s.key.public())
            );
        }
        Cmd::Commit { message } => {
            let mut s = open(&here);
            let (_, text) = ops::commit(&mut s, &message).or_die();
            println!("{text}");
        }
        Cmd::Checkout {
            force,
            overwrite_untracked,
        } => {
            let mut s = open(&here);
            println!(
                "{}",
                ops::checkout_with(&mut s, force, overwrite_untracked).or_die()
            );
        }
        Cmd::Show { change } => {
            let s = open(&here);
            println!("{}", ops::show(&s.repo, &change).or_die());
        }
        Cmd::Reset {
            to_remote: _,
            remote,
            token,
        } => {
            let mut s = open(&here);
            let (name, r, c) = client_cfg(&s, remote.as_deref(), token.as_deref());
            hub_warnings(&c, &r);
            let d = c.reconcile(s.repo.ids()).or_die();
            if d.to_push.is_empty() {
                println!("{name}: nothing to reset (the hub has every local change)");
            } else {
                let gone = s.set_aside(&d.to_push, "dropped").or_die();
                println!(
                    "dropped {} local change(s) the hub lacks (saved in .tenun/dropped):",
                    gone.len()
                );
                for c in &gone {
                    println!("  {}  {}", c.id.short(), c.body.msg);
                }
                let p = s.pending().or_die();
                if p.is_clean() {
                    println!("{}", ops::checkout(&mut s, false).or_die());
                } else {
                    println!(
                        "their edits are still in your working tree ({}): keep and recommit what belongs in your scope, or discard all with `tenun checkout --force`",
                        p.modules.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>().join(", ")
                    );
                }
            }
        }
        Cmd::Status { json: true, log } => {
            tenun_cli::trust::cli::status_json_cmd(&here, log.as_deref())
        }
        Cmd::Report(a) => tenun_cli::trust::cli::report_cmd(&here, a),
        Cmd::Status { .. } => {
            let s = open(&here);
            println!("{}", ops::status(&s).or_die());
        }
        Cmd::Log { limit } => {
            let s = open(&here);
            println!("{}", ops::log(&s, limit));
        }
        Cmd::Sync {
            target,
            token,
            checkout: _,
            no_checkout,
        } => match target {
            Some(t) if Path::new(&t).exists() => dir_sync(&here, Path::new(&t)),
            Some(t) => {
                let s = open(&here);
                let cfg = Config::load(&s.root).or_die();
                if !cfg.remotes.contains_key(&t) {
                    die(format!(
                        "`{t}` is neither a path nor a remote (see `tenun remote list`)"
                    ));
                }
                hub_sync(&here, Some(&t), token.as_deref(), !no_checkout)
            }
            None => hub_sync(&here, None, token.as_deref(), !no_checkout),
        },
        Cmd::Push { remote, token } => {
            let mut s = open(&here);
            let (name, r, c) = client_cfg(&s, remote.as_deref(), token.as_deref());
            hub_warnings(&c, &r);
            let rep = c.push_store(&mut s).or_die();
            println!("{}", rep.summary(&name));
            after_push(&mut s, &rep);
            if !rep.diff.to_pull.is_empty() {
                println!(
                    "the hub has {} change(s) you lack; run `tenun pull`",
                    rep.diff.to_pull.len()
                );
            }
            fail_if_rejected(&rep);
        }
        Cmd::Pull {
            remote,
            token,
            checkout: _,
            no_checkout,
        } => {
            let mut s = open(&here);
            let (name, r, c) = client_cfg(&s, remote.as_deref(), token.as_deref());
            hub_warnings(&c, &r);
            let rep = c.pull_store(&mut s).or_die();
            tenun_cli::labels::refresh_from_hub(&s, &c);
            println!("{}", rep.summary(&name));
            if !no_checkout {
                checkout_after_pull(&mut s, &c);
            } else if s.behind() > 0 {
                println!("run `tenun checkout` to update the working tree");
            }
            if !rep.diff.to_push.is_empty() {
                println!(
                    "you have {} change(s) the hub lacks; run `tenun push`",
                    rep.diff.to_push.len()
                );
            }
            conflict_note(&s);
        }
        Cmd::Remote { cmd } => {
            let root = find_root(&here)
                .unwrap_or_else(|| die("not a tenun repository (run `tenun init`)"));
            let mut cfg = Config::load(&root).or_die();
            match cmd {
                RemoteCmd::Add {
                    name,
                    url,
                    repo,
                    token,
                } => {
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        die("url must start with http:// or https://");
                    }
                    if !repo.contains('/') {
                        die("repo must look like owner/name, e.g. acme/payments");
                    }
                    if cfg.remotes.contains_key(&name) {
                        die(format!("remote `{name}` exists (remove it first)"));
                    }
                    let mut rc = RemoteCfg {
                        url,
                        repo,
                        token,
                        hub_label: None,
                        hub_id: None,
                    };
                    let c = Client::new(&rc, None);
                    rc.hub_id = c.hub_id();
                    match c.whoami() {
                        Ok(w) => {
                            let auth = w["auth"].as_bool();
                            let has_token = c.has_token();
                            if auth == Some(false) && has_token {
                                eprintln!(
                                    "tenun: warning: {} runs without auth (whoami says auth: false), so your token is ignored. \
                                     If you expected an --auth hub, another process may hold that port.",
                                    rc.url
                                );
                            }
                            if auth == Some(true) {
                                rc.hub_label = w["label"].as_str().map(str::to_string);
                                if let Some(l) = &rc.hub_label {
                                    println!("hub knows your token as `{l}`; tenun warns if that ever changes");
                                }
                            }
                        }
                        Err(e) if e.status == 0 => {
                            eprintln!("tenun: note: hub not reachable now ({})", e.message)
                        }
                        Err(_) => {}
                    }
                    cfg.remotes.insert(name.clone(), rc);
                    if cfg.default_remote.is_none() {
                        cfg.default_remote = Some(name.clone());
                    }
                    cfg.save(&root).or_die();
                    println!("added remote {name}");
                }
                RemoteCmd::List => println!("{}", ops::remotes_text(&cfg)),
                RemoteCmd::Remove { name } => {
                    if cfg.remotes.remove(&name).is_none() {
                        die(format!("no remote named `{name}`"));
                    }
                    if cfg.default_remote.as_deref() == Some(&name) {
                        cfg.default_remote = cfg.remotes.keys().next().cloned();
                    }
                    cfg.save(&root).or_die();
                    println!("removed remote {name}");
                }
                RemoteCmd::Default { name } => {
                    if !cfg.remotes.contains_key(&name) {
                        die(format!("no remote named `{name}`"));
                    }
                    cfg.default_remote = Some(name.clone());
                    cfg.save(&root).or_die();
                    println!("default remote: {name}");
                }
            }
        }
        Cmd::Key {
            cmd: KeyCmd::New { label, kind },
        } => {
            check_kind(&kind).or_die();
            let root = find_root(&here)
                .unwrap_or_else(|| die("not a tenun repository (run `tenun init`)"));
            let m = meta(&root);
            if let Ok(old) = fs::read_to_string(m.join("key")) {
                if let Ok(seed) = tenun_cli::store::parse_seed(&old) {
                    let pk = hex(&Keypair::from_seed(seed).public());
                    tenun_cli::safefs::create_private_dir(&m.join("keys")).or_die();
                    tenun_cli::safefs::write_private(
                        &m.join("keys").join(format!("{pk}.seed")),
                        old.trim().as_bytes(),
                    )
                    .or_die();
                }
            }
            let seed = random_seed().or_die();
            tenun_cli::safefs::write_private(&m.join("key"), hex(&seed).as_bytes()).or_die();
            let mut cfg = Config::load(&root).or_die();
            cfg.identity.label = label;
            cfg.identity.kind = Some(kind.clone());
            cfg.save(&root).or_die();
            println!("new {kind} key {}", hex(&Keypair::from_seed(seed).public()));
            if tenun_cli::store::env_var(KEY_ENV).is_some() {
                eprintln!("tenun: note: {KEY_ENV} is set and overrides .tenun/key in this shell");
            }
        }
        Cmd::Register {
            remote,
            token,
            owner,
            scope,
            expires_in,
            label,
            kind,
        } => {
            let s = open(&here);
            let cfg = Config::load(&s.root).or_die();
            let kind = kind
                .or(cfg.identity.kind.clone())
                .unwrap_or_else(|| "agent".into());
            check_kind(&kind).or_die();
            let key = s.public_hex();
            let label = label
                .or(cfg.identity.label.clone())
                .unwrap_or_else(|| format!("{kind} {}", &key[..8]));
            let owner = owner
                .or_else(|| std::env::var("USER").ok())
                .unwrap_or_else(|| "unknown".into());
            let expires = expires_in
                .map(|e| parse_duration_ms(&e).map(|d| now_ms() + d))
                .transpose()
                .or_die();
            let body = json!({ "key": key, "label": label, "kind": kind, "owner": owner, "scope": scope, "expires": expires });
            let (name, c) = client(&s, remote.as_deref(), token.as_deref());
            match c.register(&body).or_die() {
                Some(a) => println!(
                    "{name}: registered {} as {} ({}, owner {}{}{})",
                    &key[..8],
                    a["label"].as_str().unwrap_or(&label),
                    a["kind"].as_str().unwrap_or(&kind),
                    a["owner"].as_str().unwrap_or(&owner),
                    a["scope"]
                        .as_str()
                        .map(|x| format!(", scope {x}"))
                        .unwrap_or_default(),
                    if a["expires"].is_number() {
                        ", expires"
                    } else {
                        ""
                    },
                ),
                None => {
                    eprintln!("tenun: {name}: this hub has no agent registration endpoint yet (POST /api/repos/:repo/agents returned 404)");
                    eprintln!(
                        "tenun: your changes still sync; the hub shows this key as `key {}`",
                        &key[..8]
                    );
                }
            }
        }
        Cmd::Attest {
            kind,
            pass,
            fail: _,
            subject,
            heads: _,
        } => {
            let mut s = open(&here);
            let subjects = if subject.is_empty() {
                ops::unattested(&s.repo, &s.key.public(), &kind)
            } else {
                subject
                    .iter()
                    .map(|x| ops::find_change(&s.repo, x))
                    .collect::<Result<Vec<_>, _>>()
                    .or_die()
            };
            match ops::attest(&mut s, &kind, pass, &subjects).or_die() {
                Some(c) => println!(
                    "attested {} change(s) {kind}={} in change {} (run `tenun push` to publish)",
                    subjects.len(),
                    if pass { "pass" } else { "fail" },
                    c.id.short()
                ),
                None => println!("nothing to attest"),
            }
        }
        Cmd::Affected {
            since,
            tests,
            explain,
        } => {
            let s = open(&here);
            let r = affected::report(&s.repo, since.as_deref(), tests, explain).or_die();
            if !r.is_empty() {
                println!("{r}");
            }
        }
        Cmd::Conflicts => {
            let s = open(&here);
            println!("{}", ops::conflicts_text(&s, 2000));
        }
        Cmd::Resolve {
            name,
            field,
            pick,
            text,
            file,
        } => {
            let mut s = open(&here);
            let field = field.map(|f| ops::parse_field(&f)).transpose().or_die();
            let text = match file {
                Some(f) => Some(fs::read_to_string(f).or_die()),
                None => text,
            };
            let clean = s.pending().or_die().is_clean();
            let c = ops::resolve(&mut s, &name, field, pick.as_deref(), text.as_deref()).or_die();
            println!("resolved in change {} ({})", c.id.short(), c.body.msg);
            if clean {
                println!("{}", ops::checkout(&mut s, false).or_die());
            } else {
                println!("working tree has uncommitted edits; run `tenun checkout` after committing them");
            }
        }
        Cmd::Mcp => {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            if let Err(e) = tenun_cli::mcp::serve(&here, stdin.lock(), stdout.lock()) {
                die(e);
            }
        }
        Cmd::View {
            trust,
            roots,
            tested,
            attested_by,
            attest_kind,
            out,
        } => {
            let s = open(&here);
            let roots = view_roots(&s, roots.as_deref());
            if trust.is_none() && attested_by.is_none() && roots.is_none() {
                die("give --trust, --attested-by or --roots (or configure roots with `tenun roots add`)");
            }
            let p = ops::policy_with(
                trust.as_deref(),
                attested_by.as_deref(),
                &attest_kind,
                roots,
                tested,
            )
            .or_die();
            let v = view(&s.repo, &*p);
            let mut notes = String::new();
            let files = ops::without_case_collisions(
                tenun_lang::docs::render_files(&v),
                &Default::default(),
                &mut notes,
            );
            ops::write_tree(&out, &files, &mut notes).or_die();
            if !notes.is_empty() {
                eprint!("{notes}");
            }
            println!(
                "view: {} of {} changes accepted ({} waiting on excluded dependencies)",
                v.len(),
                s.repo.len(),
                v.pending_len()
            );
        }
        Cmd::Git { cmd } => match cmd {
            GitCmd::Import { repo, branch } => {
                let mut s = open(&here);
                let elsewhere = imports_elsewhere(&s);
                let (n, skipped) = git::import(&mut s, &repo, &branch, &elsewhere);
                println!(
                    "imported {n} commit(s) from {branch}{}",
                    if skipped > 0 {
                        format!(
                            " ({skipped} Tenun exports skipped: this replica has their changes)"
                        )
                    } else {
                        String::new()
                    }
                );
                let behind = s.behind();
                if behind > 0 {
                    println!("the working tree does not have these files yet ({behind} change(s)); run `tenun checkout` to write them");
                }
            }
            GitCmd::Export {
                repo,
                branch,
                trust,
                attested_by,
                attest_kind,
                roots,
                tested,
            } => {
                let s = open(&here);
                let (v, label) =
                    export_view(&s, &trust, &attested_by, &attest_kind, &roots, tested);
                let labels = tenun_cli::labels::Labels::load(&s);
                match git::export(&s.root, &repo, &branch, &v, &s.repo, label, &labels) {
                    Some(c) => {
                        println!("exported {} changes to {branch} as {}", v.len(), &c[..12]);
                        report_git_export(&s, &v, &branch, &c);
                    }
                    None => println!("{branch} is up to date"),
                }
            }
            GitCmd::Identity { name, email, repo } => {
                let root = find_root(&here)
                    .unwrap_or_else(|| die("not a tenun repository (run `tenun init`)"));
                if name.is_some() || email.is_some() {
                    let mut cfg = Config::load(&root).or_die();
                    let mut g = cfg.git.clone().unwrap_or_default();
                    if let Some(n) = name {
                        g.name = Some(n).filter(|n| !n.trim().is_empty());
                    }
                    if let Some(e) = email {
                        g.email = Some(e).filter(|e| !e.trim().is_empty());
                    }
                    cfg.git = Some(g);
                    cfg.save(&root).or_die();
                }
                let (n, e) = git::git_identity(&root, &repo);
                println!("Git exports are committed as {n} <{e}>");
            }
            GitCmd::Sync {
                repo,
                branch,
                push,
                remote,
                token,
                trust,
                attested_by,
                attest_kind,
                roots,
                tested,
            } => {
                let mut s = open(&here);
                // One bridge cycle (--push): the hub's work first, so the export has it.
                let hub = push.then(|| client_cfg(&s, remote.as_deref(), token.as_deref()));
                let mut rejected = 0;
                if let Some((name, r, c)) = &hub {
                    hub_warnings(c, r);
                    let rep = c.sync_store(&mut s).or_die();
                    tenun_cli::labels::refresh_from_hub(&s, c);
                    println!("{}", rep.summary(name));
                    after_push(&mut s, &rep);
                    rejected += rep.pushed.rejected;
                }
                let elsewhere = imports_elsewhere(&s);
                let (n, _) = git::import(&mut s, &repo, &branch, &elsewhere);
                // The same view as `git export`: a mirror must not carry work
                // the policy keeps out of `main` (dogfood on Engine, Oct 31).
                let (v, label) =
                    export_view(&s, &trust, &attested_by, &attest_kind, &roots, tested);
                let labels = tenun_cli::labels::Labels::load(&s);
                let out = git::export(&s.root, &repo, &branch, &v, &s.repo, label, &labels);
                if let Some(c) = &out {
                    report_git_export(&s, &v, &branch, c);
                }
                println!(
                    "imported {n} commit(s); {}",
                    out.map_or("git already up to date".into(), |c| format!(
                        "exported {}",
                        &c[..12]
                    ))
                );
                if let Some((name, _, c)) = &hub {
                    let rep = c.push_store(&mut s).or_die();
                    if rep.sent > 0 {
                        println!("{}", rep.summary(name));
                    }
                    after_push(&mut s, &rep);
                    rejected += rep.pushed.rejected;
                    checkout_after_pull(&mut s, c);
                    if rejected > 0 {
                        die(format!("the hub rejected {rejected} change(s); see above"));
                    }
                }
            }
        },
    }
}
