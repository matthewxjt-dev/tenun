//! `tenun-hub`: serve Tenun repositories over HTTP, optionally
//! with a live demo fleet and the web UI.
//!
//! Production:  tenun-hub --data /var/lib/tenun --listen 0.0.0.0:7878 --auth
//! Tokens:      tenun-hub token create --data /var/lib/tenun --label ci --all --write

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args as ClapArgs, Parser, Subcommand};
use tenun_hub::api::{router_with, Config};
use tenun_hub::auth::TokenStore;
use tenun_hub::store::{LogStore, TokenBackend};
use tenun_hub::{demo, Hub};

#[derive(Parser)]
#[command(
    name = "tenun-hub",
    version,
    about = "Tenun hub: HTTP API, live events and sync for Tenun repositories"
)]
#[command(args_conflicts_with_subcommands = true)]
struct Args {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    serve: Serve,
}

#[derive(ClapArgs)]
struct Serve {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:7878", env = "TENUN_LISTEN")]
    listen: SocketAddr,
    /// Data directory (change logs, metadata, hub key, tokens).
    #[arg(long, default_value = ".tenun-hub", env = "TENUN_DATA")]
    data: PathBuf,
    /// Where repositories live: `dir` (the --data directory) or `dir:PATH`.
    #[arg(long, default_value = "dir", env = "TENUN_STORE")]
    store: String,
    /// Require `Authorization: Bearer <token>` on every API endpoint except health and benchmarks.
    #[arg(long, env = "TENUN_AUTH")]
    auth: bool,
    /// Create the demo repository `acme/payments` (if absent) and keep a simulated fleet editing it.
    /// Its root keys are derived from public source, so it is refused on a non-loopback address.
    #[arg(long)]
    demo: bool,
    /// Allow listening on a non-loopback address WITHOUT --auth (anyone who can reach the hub
    /// can then read, write and administer every repository). Also needed for --demo there.
    #[arg(long)]
    allow_open_network: bool,
    /// Allow browsers on this origin (e.g. https://app.example.com) to call the API
    /// cross-origin (repeatable). Default: none; the web UI is same-origin.
    #[arg(long = "cors-origin")]
    cors_origins: Vec<String>,
    /// Accept this Host name without --auth (repeatable). Default: localhost and IP literals
    /// only, which stops DNS-rebinding pages from reaching an open hub.
    #[arg(long = "allowed-host")]
    allowed_hosts: Vec<String>,
    /// Live events for the web UI: `sse` (a stream) or `poll` (`GET .../events?after=`,
    /// what hosted hubs do). Hubs on a shared store always poll.
    #[arg(long, default_value = "sse", value_parser = ["sse", "poll"])]
    events: String,
    /// Directory with the built web UI. Without it, only
    /// `<binary folder>/../share/tenun/web` is used, never a folder relative
    /// to the current directory (review 2, M1).
    #[arg(long = "static", env = "TENUN_STATIC")]
    static_dir: Option<PathBuf>,
    /// Write requests per second allowed per token (token bucket; 0 = unlimited). Only with --auth.
    #[arg(long, default_value_t = 20.0)]
    write_rate: f64,
    /// Token bucket size (burst) for --write-rate.
    #[arg(long, default_value_t = 100.0)]
    write_burst: f64,
    /// Max request body for sync endpoints, in MiB.
    #[arg(long, default_value_t = 64)]
    max_sync_mb: usize,
    /// Log format: `text` or `json`. Filter with RUST_LOG (default `info`).
    #[arg(long, default_value = "text", env = "TENUN_LOG_FORMAT")]
    log_format: String,
    /// Seconds to wait for in-flight requests on SIGTERM / Ctrl-C before exiting.
    #[arg(long, default_value_t = 10)]
    shutdown_grace: u64,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage API tokens (offline: edits <data>/tokens.json; a running hub picks changes up).
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token and print it once. Only its hash is stored.
    Create {
        #[arg(long, default_value = ".tenun-hub", env = "TENUN_DATA")]
        data: PathBuf,
        /// `dir` (the --data directory) or `dir:PATH`.
        #[arg(long, default_value = "dir", env = "TENUN_STORE")]
        store: String,
        /// Human-readable name (shown by `whoami` and in logs as the token id).
        #[arg(long)]
        label: String,
        /// Repository this token may access (repeatable). `owner/*` matches every repo of an owner.
        #[arg(long = "repo", conflicts_with = "all")]
        repos: Vec<String>,
        /// Access every repository (including creating new ones).
        #[arg(long)]
        all: bool,
        /// Allow POST endpoints (push, resolve, create). Default: read-only.
        #[arg(long)]
        write: bool,
        /// Admin: may also set roots, register agent metadata and revoke on the hub (implies --write).
        #[arg(long)]
        admin: bool,
        /// Bind the token to a signing key (hex public key, repeatable): new changes signed by
        /// other keys are rejected. Default: any key.
        #[arg(long = "key")]
        keys: Vec<String>,
    },
    /// List tokens (ids, labels, scopes; never the secrets).
    List {
        #[arg(long, default_value = ".tenun-hub", env = "TENUN_DATA")]
        data: PathBuf,
        #[arg(long, default_value = "dir", env = "TENUN_STORE")]
        store: String,
        /// Include revoked tokens.
        #[arg(long)]
        all: bool,
    },
    /// Revoke a token by id (from `list`) or exact label.
    Revoke {
        #[arg(long, default_value = ".tenun-hub", env = "TENUN_DATA")]
        data: PathBuf,
        #[arg(long, default_value = "dir", env = "TENUN_STORE")]
        store: String,
        which: String,
    },
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("tenun-hub: {msg}");
    std::process::exit(1)
}

/// A shared store from `--store` (`None` for `dir`).
fn open_log_store(spec: &str) -> Option<Arc<dyn LogStore>> {
    if spec == "dir" || spec.is_empty() || spec.starts_with("dir:") {
        return None;
    }
    die(format!("bad --store `{spec}` (want `dir` or `dir:PATH`)"))
}

/// `--store dir:PATH` is another way to say `--data PATH`.
fn store_dir(spec: &str, data: PathBuf) -> PathBuf {
    match spec.strip_prefix("dir:") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => data,
    }
}

/// The token backend for `tenun-hub token ...`.
fn token_backend(store: &str, data: PathBuf) -> Arc<dyn TokenBackend> {
    match open_log_store(store) {
        Some(s) => s.tokens(),
        None => Arc::new(tenun_hub::store::fs::FileTokens {
            dir: tenun_hub::compat::data_dir(store_dir(store, data)),
        }),
    }
}

fn token_cmd(cmd: TokenCmd) {
    match cmd {
        TokenCmd::Create {
            data,
            store,
            label,
            repos,
            all,
            write,
            admin,
            keys,
        } => {
            let scope = if all { vec!["*".to_string()] } else { repos };
            let (tok, rec) = token_backend(&store, data)
                .create(&label, scope, write, admin, keys)
                .unwrap_or_else(|e| die(e));
            eprintln!(
                "created token {} `{}` (repos: {}, {}, keys: {}). It is shown only once:",
                rec.id,
                rec.label,
                rec.repos.join(","),
                if rec.admin {
                    "admin"
                } else if rec.write {
                    "read+write"
                } else {
                    "read-only"
                },
                if rec.keys.is_empty() {
                    "any".to_string()
                } else {
                    rec.keys
                        .iter()
                        .map(|k| &k[..12])
                        .collect::<Vec<_>>()
                        .join(",")
                }
            );
            println!("{tok}");
        }
        TokenCmd::List { data, store, all } => {
            let recs = token_backend(&store, data)
                .list()
                .unwrap_or_else(|e| die(e));
            println!(
                "{:<12}  {:<24}  {:<5}  {:<5}  {:<13}  {:<8}  {:<5}  REPOS",
                "ID", "LABEL", "WRITE", "ADMIN", "CREATED_MS", "STATUS", "KEYS"
            );
            for r in recs.iter().filter(|r| all || r.revoked_at.is_none()) {
                println!(
                    "{:<12}  {:<24}  {:<5}  {:<5}  {:<13}  {:<8}  {:<5}  {}",
                    r.id,
                    r.label,
                    r.write,
                    r.admin,
                    r.created_at,
                    if r.revoked_at.is_some() {
                        "revoked"
                    } else {
                        "active"
                    },
                    if r.keys.is_empty() {
                        "any".to_string()
                    } else {
                        r.keys.len().to_string()
                    },
                    r.repos.join(",")
                );
            }
        }
        TokenCmd::Revoke { data, store, which } => {
            let hit = token_backend(&store, data)
                .revoke(&which)
                .unwrap_or_else(|e| die(e));
            for r in hit {
                eprintln!("revoked token {} `{}`", r.id, r.label);
            }
        }
    }
}

fn init_logging(format: &str) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if format == "json" {
        b.json().flatten_event(true).with_current_span(true).init();
    } else {
        b.with_target(false).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}

fn main() {
    // Before any thread exists: accept the pre-rename WEFT_* variables.
    tenun_hub::compat::adopt_legacy_env();
    let mut args = Args::parse();
    match args.cmd {
        Some(Cmd::Token { cmd }) => return token_cmd(cmd),
        None => {}
    }
    args.serve.data =
        tenun_hub::compat::data_dir(store_dir(&args.serve.store, args.serve.data.clone()));
    serve(args.serve)
}

#[tokio::main]
async fn serve(args: Serve) {
    init_logging(&args.log_format);

    let shared = open_log_store(&args.store);
    let hub = match &shared {
        Some(s) => {
            let s = s.clone();
            tokio::task::spawn_blocking(move || Hub::open_store(s))
                .await
                .unwrap()
                .unwrap_or_else(|e| die(e))
        }
        None => Hub::open(Some(&args.data)).unwrap_or_else(|e| die(e)),
    };
    let auth: Option<Arc<dyn TokenBackend>> = if args.auth {
        let backend: Arc<dyn TokenBackend> = match &shared {
            Some(s) => s.tokens(),
            None => Arc::new(TokenStore::open(&args.data).unwrap_or_else(|e| die(e))),
        };
        // A bootstrap admin token can be injected from a secret store (e.g. SSM → the environment).
        if let Ok(tok) = std::env::var("TENUN_BOOTSTRAP_TOKEN") {
            if !tok.trim().is_empty() {
                match backend.ensure(&tok, "bootstrap-admin") {
                    Ok(true) => tracing::info!(
                        "registered bootstrap admin token from TENUN_BOOTSTRAP_TOKEN"
                    ),
                    Ok(false) => {}
                    Err(e) => die(e),
                }
            }
        }
        let backend = match &shared {
            Some(_) => backend,
            // Re-open so the bootstrap token just written is in the cached set.
            None => Arc::new(TokenStore::open(&args.data).unwrap_or_else(|e| die(e))),
        };
        if backend.count() == 0 {
            tracing::warn!(
                "--auth is on but there are no tokens; create one with `tenun-hub token create --data {} --label admin --all --admin`",
                args.data.display()
            );
        }
        Some(backend)
    } else {
        if !args.listen.ip().is_loopback() {
            if !args.allow_open_network {
                die(format!(
                    "refusing to listen on {} without --auth: anyone who can reach it could read, write and administer every repository. \
                     Use --auth (and `tenun-hub token create`), listen on 127.0.0.1, or pass --allow-open-network if you really mean it",
                    args.listen
                ));
            }
            for _ in 0..3 {
                tracing::warn!(
                    listen = %args.listen,
                    "!!! OPEN HUB ON THE NETWORK: no --auth, so anyone who can reach {} can read, write and administer every repository !!!",
                    args.listen
                );
            }
        }
        None
    };
    if args.demo && !args.listen.ip().is_loopback() && !args.allow_open_network {
        die("refusing --demo on a non-loopback address: the demo fleet's root keys are public, so anyone could sign as a root. Pass --allow-open-network to override");
    }
    if args.demo && shared.is_some() {
        die("--demo runs on a data directory, not on a shared store");
    }
    if args.demo {
        let h = hub.clone();
        tokio::task::spawn_blocking(move || demo::ensure(&h))
            .await
            .unwrap()
            .unwrap_or_else(|e| die(format!("demo: {e}")));
        tokio::spawn(demo::live(hub.clone()));
    }
    hub.spawn_stats();
    let static_dir = tenun_hub::static_dir(args.static_dir.clone());
    if let Some(d) = &static_dir {
        tracing::info!(dir = %d.display(), "serving UI");
    }
    let cfg = Config {
        staged: shared.is_some(),
        poll_only: args.events == "poll",
        auth,
        write_rate: args.write_rate,
        write_burst: args.write_burst,
        max_sync_body: args.max_sync_mb << 20,
        cors_origins: args.cors_origins.clone(),
        allowed_hosts: args.allowed_hosts.clone(),
        ..Config::default()
    };
    let app = router_with(hub.clone(), static_dir, cfg);
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .unwrap_or_else(|e| die(format!("cannot listen on {}: {e}", args.listen)));
    tracing::info!(
        listen = %args.listen, repos = hub.names().len(), data = %args.data.display(), auth = args.auth, demo = args.demo,
        "tenun-hub listening on http://{}", args.listen
    );
    let h = hub.clone();
    let grace = Duration::from_secs(args.shutdown_grace);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received; draining");
        h.begin_shutdown();
        // Hard stop if draining takes too long.
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            tracing::warn!("grace period elapsed; exiting");
            std::process::exit(0);
        });
    });
    if let Err(e) = server.await {
        die(e);
    }
    tracing::info!("stopped");
}
