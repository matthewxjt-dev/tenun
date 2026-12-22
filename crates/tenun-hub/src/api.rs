//! HTTP handlers implementing docs/API.md.

use crate::Recover as _;
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Extension, MatchedPath, Path, Query, State};
use axum::http::{header, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value as J};
use tenun_core::{Change, Hash};
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};

use crate::auth::{RateLimiter, TokenRecord};
use crate::state::{parse_field, parse_key, parse_lineage, read_framed, HubError, Kind};
use crate::store::entry::{self, Entry, Op};
use crate::store::TokenBackend;
use crate::{events_for, valid_repo_name, Hub, Mutation, RepoHandle};

pub struct ApiErr(HubError);

impl From<HubError> for ApiErr {
    fn from(e: HubError) -> Self {
        ApiErr(e)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let code = StatusCode::from_u16(self.0 .0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (code, Json(json!({"error": self.0 .1}))).into_response()
    }
}

type R<T> = Result<T, ApiErr>;
type S = State<Arc<Hub>>;

/// The repository, up to date (shared stores catch up with the log first).
fn repo(hub: &Hub, name: &str) -> R<Arc<RepoHandle>> {
    Ok(hub.fresh(name)?)
}

/// Limits and modes the hub advertises in `/api/health` (clients size their
/// requests from them) and enforces.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Largest push request body.
    pub max_push_body: usize,
    /// Largest pull reply (more is sent in later replies, `X-Tenun-Partial`).
    pub max_pull_reply: usize,
    /// Live events: `sse` (a stream) or `poll` (`GET .../events?after=<seq>`).
    pub live: &'static str,
    /// Staged pushes via `POST .../sync/upload` are available.
    pub staged: bool,
    /// Largest staged push.
    pub max_staged_body: usize,
    /// Repositories a non-admin token may create within its scope.
    pub max_repos_per_scope: usize,
}

fn body_json<T: for<'de> Deserialize<'de>>(b: &Bytes) -> R<T> {
    serde_json::from_slice(b).map_err(|e| HubError::bad(format!("bad JSON body: {e}")).into())
}

pub const BENCHMARKS: &str = r#"{
  "versus": { "trials": 5000, "git_conflict_pct": 7.8, "tenun_conflict_pct": 2.2, "git_broken_pct": 0.6, "tenun_broken_pct": 0.0 },
  "gossip": { "agents": 1000, "edits": 10000, "conflicts": 896, "replicas_identical": true, "seconds": 34.4 },
  "core": { "sign_per_s": 698000, "verify_per_s": 552000, "materialize_per_s": 873000, "reconcile_10m_mb": 7.15, "reconcile_naive_mb": 660.3 }
}"#;

async fn health(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Extension(lim): Extension<Arc<Limits>>,
) -> Json<J> {
    // The hub id is its public key's first 8 bytes (the key that signs "you
    // (web)" resolutions): clients use it to notice a different hub on a URL.
    let pk = hub.key.public();
    let mut j = json!({
        "ok": true, "version": env!("CARGO_PKG_VERSION"),
        "uptime_s": hub.started.elapsed().as_secs(),
        "auth": !matches!(id, Ident::Open),
        "hub_id": tenun_core::hash::hex(&pk[..8]),
        "hub_key": tenun_core::hash::hex(&pk),
        "live": lim.live, "max_body": lim.max_push_body, "max_pull": lim.max_pull_reply,
        "staged": lim.staged,
        "store": match &hub.backend {
            crate::Backend::Memory => "memory",
            crate::Backend::Fs(_) => "fs",
            crate::Backend::Log(s) => s.kind(),
        },
    });
    // The repository count is not public on a hub with --auth (finding L9).
    if matches!(id, Ident::Open) {
        j["repos"] = json!(hub.repo_count().unwrap_or(0));
    }
    Json(j)
}

/// Repositories a non-admin token may create, counted within its own scope
/// (finding L9; review 2, M7: per team, so one team cannot use up the hub's
/// room for the others). A token scoped `acme/*` counts `acme/` repositories.
pub const MAX_REPOS_NON_ADMIN: usize = 1000;

async fn whoami(Extension(id): Extension<Ident>) -> Json<J> {
    Json(match id {
        Ident::Open => {
            json!({"label": "anonymous", "repos": ["*"], "write": true, "admin": true, "auth": false})
        }
        Ident::Public => {
            json!({"label": "anonymous", "repos": [], "write": false, "admin": false, "auth": true})
        }
        Ident::Token(t) => {
            json!({"label": t.label, "id": t.id, "repos": t.repos, "write": t.write, "admin": t.admin, "keys": t.keys, "auth": true})
        }
    })
}

async fn benchmarks() -> Json<J> {
    Json(serde_json::from_str(BENCHMARKS).unwrap())
}

async fn list_repos(State(hub): S, Extension(id): Extension<Ident>) -> R<Json<J>> {
    let hs: Vec<Arc<RepoHandle>> = if hub.shared().is_some() {
        let mut v = Vec::new();
        for n in hub.names().into_iter().filter(|n| id.allows_repo(n)) {
            match hub.fresh(&n) {
                Ok(h) => v.push(h),
                Err(e) if e.0 == 404 => {}
                Err(e) => return Err(e.into()),
            }
        }
        v
    } else {
        hub.repos
            .read_ok()
            .iter()
            .filter(|(n, _)| id.allows_repo(n))
            .map(|(_, h)| h.clone())
            .collect()
    };
    Ok(Json(J::Array(
        hs.iter().map(|h| h.state.read_ok().summary()).collect(),
    )))
}

#[derive(Deserialize)]
struct CreateRepoReq {
    name: String,
    #[serde(default)]
    description: String,
    /// Optional repository id (64 hex), for a replica that already signed changes
    /// for it. Admin only.
    id: Option<String>,
}

async fn create_repo(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Extension(lim): Extension<Arc<Limits>>,
    b: Bytes,
) -> R<Response> {
    let req: CreateRepoReq = body_json(&b)?;
    if !valid_repo_name(&req.name) {
        return Err(HubError::bad(
            "invalid repository name (want ^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$)",
        )
        .into());
    }
    if req.description.len() > 1000 {
        return Err(HubError::bad("description too long (max 1000 bytes)").into());
    }
    if !id.allows_repo(&req.name) {
        return Err(HubError(403, format!("token is not scoped to {}", req.name)).into());
    }
    let cap = lim.max_repos_per_scope;
    if !id.is_admin() && hub.repo_count_where(|n| id.allows_repo(n))? >= cap {
        return Err(HubError(403, format!("this token's scope already has {cap} repositories; creating more needs an admin token")).into());
    }
    let rid = match &req.id {
        None => None,
        Some(x) => {
            need_admin(&id, "choosing a repository id")?;
            Some(
                parse_key(x)
                    .filter(|_| x.len() == 64)
                    .ok_or_else(|| HubError::bad("id must be 64 hex chars"))?,
            )
        }
    };
    let h = {
        let hub = hub.clone();
        let (n, d) = (req.name.clone(), req.description.clone());
        tokio::task::spawn_blocking(move || hub.create_new_repo_with(&n, &d, rid))
            .await
            .map_err(|e| HubError(500, e.to_string()))??
    };
    tracing::info!(repo = %req.name, "repository created");
    let j = h.state.read_ok().summary();
    Ok((StatusCode::CREATED, Json(j)).into_response())
}

async fn get_repo(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().summary()))
}

async fn list_changes(
    State(hub): S,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let limit = match q.get("limit") {
        Some(l) => l
            .parse::<usize>()
            .map_err(|_| HubError::bad("bad limit"))?
            .clamp(1, 1000),
        None => 50,
    };
    let author = match q.get("author").filter(|s| !s.is_empty()) {
        Some(a) => Some(parse_key(a).ok_or_else(|| HubError::bad("bad author key"))?),
        None => None,
    };
    let before = match q.get("before").filter(|s| !s.is_empty()) {
        Some(b) => Some(Hash::from_hex(b).ok_or_else(|| HubError::bad("bad `before` id"))?),
        None => None,
    };
    let s = h.state.read_ok();
    Ok(Json(s.changes_json(limit, author, before)?))
}

async fn get_change(State(hub): S, Path((name, id)): Path<(String, String)>) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let id = Hash::from_hex(&id).ok_or_else(|| HubError::bad("bad change id"))?;
    let s = h.state.read_ok();
    s.change_json(&id)
        .map(Json)
        .ok_or_else(|| HubError::not_found("unknown change").into())
}

async fn tree(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().tree_json()))
}

async fn file(
    State(hub): S,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let p = q
        .get("path")
        .ok_or_else(|| HubError::bad("missing ?path="))?;
    let s = h.state.read_ok();
    Ok(Json(s.file_json(p)?))
}

async fn def(State(hub): S, Path((name, l)): Path<(String, String)>) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let l = parse_lineage(&l).ok_or_else(|| HubError::bad("bad lineage (want <changeId>:<op>)"))?;
    let s = h.state.read_ok();
    Ok(Json(s.def_json(&l)?))
}

async fn conflicts(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().conflicts_json()))
}

#[derive(Deserialize)]
struct ResolveReq {
    lineage: String,
    #[serde(default = "default_field")]
    field: String,
    pick: Option<String>,
    text: Option<String>,
}

fn default_field() -> String {
    "body".into()
}

async fn resolve(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Path(name): Path<String>,
    b: Bytes,
) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    // The hub signs resolutions with its own key; a key-bound token must be bound to it too.
    if let Ident::Token(t) = &id {
        if !t.allows_key(&hub.key.public()) {
            return Err(HubError(
                403,
                format!(
                    "token {} is bound to other keys and may not resolve through the hub",
                    t.id
                ),
            )
            .into());
        }
    }
    let req: ResolveReq = body_json(&b)?;
    let l = parse_lineage(&req.lineage).ok_or_else(|| HubError::bad("bad lineage"))?;
    let f =
        parse_field(&req.field).ok_or_else(|| HubError::bad("field must be body, name or loc"))?;
    let pick = match &req.pick {
        Some(p) => Some(Hash::from_hex(p).ok_or_else(|| HubError::bad("bad pick id"))?),
        None => None,
    };
    let hub2 = hub.clone();
    let id = blocking(move || {
        let key = &hub2.key;
        Ok(hub2.mutate(&h, |s, t| {
            let body = s.resolution(&l, f, pick, req.text.as_deref())?;
            let probe = key.try_sign_in(&s.id, body.clone()).map_err(HubError::bad)?;
            if let Err(why) = s.check(&probe) {
                return Err(HubError(
                    403,
                    format!("this hub's key ({}) may not write here: {why}. Grant it WRITE (tenun grant {} ...)", crate::HUB_LABEL, tenun_core::hash::hex(&key.public())),
                ));
            }
            let c = Arc::new(key.sign_in(&s.id, body));
            let id = c.id;
            let (entry, rep, _) = entry::push_live(s, vec![c], 0, None, t);
            if !rep.applied.contains(&id) {
                // Nothing was stored for a change that did not apply.
                return Ok(Mutation::new(Entry::noop(t, "resolution did not apply"), None));
            }
            Ok(Mutation {
                entry,
                stored: rep.stored.clone(),
                tombs: rep.tombs.clone(),
                out: Some(id),
                events: events_for(s, &rep),
            })
        })?)
    })
    .await?
    .ok_or_else(|| HubError(500, "resolution did not apply".into()))?;
    Ok(Json(json!({"change": id.to_hex()})))
}

async fn agents(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().agents_json()))
}

#[derive(Deserialize)]
struct RegisterReq {
    key: String,
    label: Option<String>,
    kind: Option<Kind>,
    owner: Option<String>,
    scope: Option<String>,
    expires: Option<i64>,
}

/// 403 unless the caller may administer (always allowed without `--auth`).
fn need_admin(id: &Ident, what: &str) -> R<()> {
    if id.is_admin() {
        Ok(())
    } else {
        Err(HubError(
            403,
            format!("{what} needs an admin token (tenun-hub token create ... --admin)"),
        )
        .into())
    }
}

/// Who may register agent metadata: an admin, for any key (audited), or a
/// write token bound to keys (`token create --key`), for its own keys only and
/// only as kind `agent` (it may not make itself `ci` or `human`, which carry
/// weight in views, nor change an entry an admin gave another kind).
async fn register_agent(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Path(name): Path<String>,
    b: Bytes,
) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let req: RegisterReq = body_json(&b)?;
    let k = parse_key(&req.key)
        .filter(|_| req.key.len() == 64)
        .ok_or_else(|| HubError::bad("key must be 64 hex chars"))?;
    let who = match &id {
        Ident::Token(t) => t.id.clone(),
        _ => "open hub".into(),
    };
    if !id.is_admin() {
        let own =
            matches!(&id, Ident::Token(t) if t.write && !t.keys.is_empty() && t.allows_key(&k));
        if !own {
            return Err(HubError(403, "registering agent metadata needs an admin token, or a write token bound to that key (tenun-hub token create ... --key <key>)".into()).into());
        }
        if req.kind.is_some_and(|kd| kd != Kind::Agent) {
            return Err(HubError(403, "a key-bound token may register its key only as kind `agent`; ask an admin for ci or human".into()).into());
        }
    }
    tracing::info!(audit = true, repo = %name, token = %who, key = %tenun_core::hash::hex(&k), kind = ?req.kind, self_registration = !id.is_admin(), "agent metadata registered");
    let label = req
        .label
        .filter(|l| !l.trim().is_empty())
        .unwrap_or_else(|| format!("key {}", tenun_core::hash::hex(&k[..4])));
    for (what, v, max) in [
        ("label", Some(&label), 200),
        ("owner", req.owner.as_ref(), 200),
        ("scope", req.scope.as_ref(), 500),
    ] {
        if v.is_some_and(|v| v.len() > max) {
            return Err(HubError::bad(format!("{what} too long (max {max})")).into());
        }
    }
    if k == hub.key.public() {
        return Err(HubError(409, "that is the hub's own key".into()).into());
    }
    let admin = id.is_admin();
    let kind = req.kind.unwrap_or(Kind::Agent);
    let hub2 = hub.clone();
    let j = blocking(move || {
        Ok(hub2.mutate(&h, |s, t| {
            if !admin && s.agents.get(&k).is_some_and(|a| a.kind != Kind::Agent) {
                return Err(HubError(403, "this key was registered by an admin with another kind; only an admin may change it".into()));
            }
            let entry = Entry {
                t,
                op: Op::Agent {
                    key: tenun_core::hash::hex(&k),
                    label: label.clone(),
                    kind,
                    owner: req.owner.clone(),
                    scope: req.scope.clone(),
                    expires: req.expires,
                },
            };
            let j = s.register_agent(k, label, kind, req.owner, req.scope, req.expires);
            Ok(Mutation::new(entry, j))
        })?)
    })
    .await?;
    Ok(Json(j))
}

async fn revoke(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Path((name, key)): Path<(String, String)>,
) -> R<Json<J>> {
    need_admin(&id, "hub-side revocation")?;
    let h = repo(&hub, &name)?;
    let k = parse_key(&key).ok_or_else(|| HubError::bad("bad agent key"))?;
    let hub2 = hub.clone();
    blocking(move || {
        Ok(hub2.mutate(&h, |s, t| {
            s.revoke_at(&k, t)?;
            let op = Op::Revoke {
                key: tenun_core::hash::hex(&k),
            };
            Ok(Mutation::new(Entry { t, op }, ()))
        })?)
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

async fn get_roots(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().roots_json()))
}

#[derive(Deserialize)]
struct RootsReq {
    roots: Vec<String>,
    enforce: Option<bool>,
}

async fn set_roots(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Path(name): Path<String>,
    b: Bytes,
) -> R<Json<J>> {
    need_admin(&id, "setting roots")?;
    let h = repo(&hub, &name)?;
    let req: RootsReq = body_json(&b)?;
    if req.roots.len() > 64 {
        return Err(HubError::bad("at most 64 roots").into());
    }
    let mut keys = Vec::new();
    for r in &req.roots {
        let k = parse_key(r.trim())
            .filter(|_| r.trim().len() == 64)
            .ok_or_else(|| HubError::bad(format!("bad root key `{r}` (want 64 hex chars)")))?;
        keys.push(k);
    }
    let hub2 = hub.clone();
    let j = blocking(move || {
        Ok(hub2.mutate(&h, |s, t| {
            let op = Op::Roots {
                roots: keys.iter().map(|k| tenun_core::hash::hex(k)).collect(),
                enforce: req.enforce,
            };
            s.set_roots(keys, req.enforce)?;
            tracing::info!(repo = %name, roots = s.roots.len(), enforce = s.enforcing(), "roots set");
            Ok(Mutation::new(Entry { t, op }, s.roots_json()))
        })?)
    })
    .await?;
    Ok(Json(j))
}

async fn grants(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().grants_json()))
}

async fn rejections(
    State(hub): S,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> R<Json<J>> {
    let limit = match q.get("limit") {
        Some(l) => l
            .parse::<usize>()
            .map_err(|_| HubError::bad("bad limit"))?
            .clamp(1, 1000),
        None => 100,
    };
    Ok(Json(
        repo(&hub, &name)?.state.read_ok().rejections_json(limit),
    ))
}

/// `POST /api/repos/:repo/git-exports {state_root, branch, commit}`: record
/// that a Git export holds this state (shown as `git_commit` on that view).
async fn git_export(State(hub): S, Path(name): Path<String>, b: Bytes) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let req: J = body_json(&b)?;
    let field = |k: &str| req[k].as_str().unwrap_or("").to_string();
    let mut e = crate::state::GitExport {
        state_root: field("state_root"),
        branch: field("branch"),
        commit: field("commit"),
        at: 0,
    };
    e.validate().map_err(HubError::bad)?;
    let hub2 = hub.clone();
    let e = blocking(move || {
        Ok(hub2.mutate(&h, |s, t| {
            e.at = t;
            let op = Op::GitExport {
                state_root: e.state_root.clone(),
                branch: e.branch.clone(),
                commit: e.commit.clone(),
            };
            s.record_git_export(e.clone())?;
            Ok(Mutation::new(Entry { t, op }, e))
        })?)
    })
    .await?;
    Ok(Json(
        json!({"recorded": true, "branch": e.branch, "commit": e.commit}),
    ))
}

/// Single-use tickets for the live event stream (`EventSource` cannot send an
/// `Authorization` header). A ticket is 256 random bits, valid for
/// [`TICKET_TTL_MS`] and one connection, for one repository, and is checked
/// against its token again when used, so a long-lived token never has to
/// appear in a URL (browser history, proxy and load-balancer logs).
pub const TICKET_TTL_MS: i64 = 60_000;
/// Outstanding tickets per process (oldest dropped first).
const MAX_TICKETS: usize = 10_000;

struct Ticket {
    token: String,
    repo: String,
    expires: i64,
}

fn tickets() -> &'static std::sync::Mutex<HashMap<[u8; 32], Ticket>> {
    static T: std::sync::OnceLock<std::sync::Mutex<HashMap<[u8; 32], Ticket>>> =
        std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

fn ticket_key(t: &str) -> [u8; 32] {
    *blake3::hash(t.as_bytes()).as_bytes()
}

/// `POST /api/repos/:repo/events/ticket` (any token with read access to the repo).
async fn events_ticket(
    Path(name): Path<String>,
    Extension(id): Extension<Ident>,
    req_tok: Option<Extension<BearerToken>>,
) -> R<Json<J>> {
    let token = match (&id, req_tok) {
        (Ident::Token(_), Some(Extension(BearerToken(t)))) => t,
        // Without --auth there is nothing to protect: the stream needs no ticket.
        (Ident::Open, _) => return Ok(Json(json!({"ticket": null, "expires_in_s": 0}))),
        _ => return Err(HubError(401, "a ticket needs a bearer token".into()).into()),
    };
    let seed = crate::random_seed().map_err(|e| HubError(500, e))?;
    let ticket = format!("tkt_{}", tenun_core::hash::hex(&seed));
    let now = crate::state::now_ms();
    {
        use crate::RecoverMutex as _;
        let mut t = tickets().lock_ok();
        t.retain(|_, v| v.expires > now);
        if t.len() >= MAX_TICKETS {
            let oldest = t.iter().min_by_key(|(_, v)| v.expires).map(|(k, _)| *k);
            if let Some(k) = oldest {
                t.remove(&k);
            }
        }
        t.insert(
            ticket_key(&ticket),
            Ticket {
                token,
                repo: name,
                expires: now + TICKET_TTL_MS,
            },
        );
    }
    Ok(Json(
        json!({"ticket": ticket, "expires_in_s": TICKET_TTL_MS / 1000}),
    ))
}

/// Redeem a ticket (once) for `repo`: the token it was issued for.
fn redeem_ticket(ticket: &str, repo: &str) -> Option<String> {
    use crate::RecoverMutex as _;
    let t = tickets().lock_ok().remove(&ticket_key(ticket))?;
    (t.expires > crate::state::now_ms() && t.repo == repo).then_some(t.token)
}

/// The bearer token of the request, for handlers that mint tickets.
#[derive(Clone)]
struct BearerToken(String);

async fn views(State(hub): S, Path(name): Path<String>) -> R<Json<J>> {
    Ok(Json(repo(&hub, &name)?.state.read_ok().views()))
}

/// `GET .../events?after=<seq>`: the events since `seq` as JSON (polling; the
/// only mode on a hub with a shared store, where no copy sees every write).
fn poll_events(h: &RepoHandle, after: u64) -> J {
    let p = h.poll(after);
    let events: Vec<J> = p
        .events
        .iter()
        .map(|(seq, (kind, data))| {
            json!({"seq": seq, "type": kind, "data": serde_json::from_str::<J>(data).unwrap_or(J::Null)})
        })
        .collect();
    json!({
        "events": events, "next": p.next, "reset": p.reset,
        "stats": h.state.read_ok().summary(),
    })
}

async fn events(
    State(hub): S,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Extension(lim): Extension<Arc<Limits>>,
) -> R<Response> {
    if let Some(a) = q.get("after") {
        let after: u64 = a
            .parse()
            .map_err(|_| HubError::bad("bad `after` (want a sequence number)"))?;
        let h = repo(&hub, &name)?;
        return Ok(Json(poll_events(&h, after)).into_response());
    }
    if lim.live == "poll" {
        return Err(HubError(
            400,
            "this hub serves live events by polling: GET /api/repos/:repo/events?after=<seq> (see /api/health `live`)".into(),
        )
        .into());
    }
    Ok(sse_events(hub, name).await?.into_response())
}

async fn sse_events(
    hub: Arc<Hub>,
    name: String,
) -> R<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let h = repo(&hub, &name)?;
    // Live streams are long-lived: cap them per repository (finding L6).
    if h.tx.receiver_count() >= MAX_SSE_PER_REPO {
        return Err(HubError(
            503,
            format!(
                "too many live event streams on {name} (limit {MAX_SSE_PER_REPO}); try again later"
            ),
        )
        .into());
    }
    let rx = h.tx.subscribe();
    let first = h.state.read_ok().summary().to_string();
    let init =
        futures_util::stream::once(async move { Ok(Event::default().event("stats").data(first)) });
    let rest = BroadcastStream::new(rx)
        .filter_map(|r| async move { r.ok().map(|(e, d)| Ok(Event::default().event(e).data(d))) });
    // End the stream on graceful shutdown so the server can drain.
    let mut sd = hub.shutdown.subscribe();
    let stop = async move {
        let _ = sd.wait_for(|v| *v).await;
    };
    Ok(Sse::new(init.chain(rest).take_until(stop)).keep_alive(KeepAlive::default()))
}

// ------------------------------------------------------------------ sync

#[derive(Deserialize)]
struct ReconcileReq {
    msg: String,
}

/// The hub answers one round of range-based reconciliation statelessly. Besides
/// the protocol reply it returns what it learned this round: `need` (ids the
/// client has and the hub lacks: push them) and `give` (ids the hub has and the
/// client lacks: pull them).
async fn reconcile(State(hub): S, Path(name): Path<String>, b: Bytes) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    if b.len() > MAX_RECONCILE_BODY {
        return Err(too_large(MAX_RECONCILE_BODY).into());
    }
    // Decoding and answering are CPU work under the repo lock: off the async workers.
    blocking(move || {
        let req: ReconcileReq = body_json(&b)?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(req.msg.trim())
            .map_err(|_| HubError::bad("msg is not base64"))?;
        // Strictly increasing bounds (checked here): the reply and `give` are bounded by the repo size.
        let msg = tenun_core::sync::decode_message(&raw)
            .map_err(|e| HubError::bad(format!("bad message: {}", e.0)))?;
        let s = h.state.read_ok();
        let mut peer = tenun_core::sync::Peer::new(s.repo.ids());
        let reply = peer.respond(&msg);
        let enc = tenun_core::sync::encode_message(&reply);
        Ok(Json(json!({
            "reply": base64::engine::general_purpose::STANDARD.encode(enc),
            "done": reply.is_empty(),
            "need": peer.need.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
            "give": peer.give.iter().map(|h| h.to_hex()).collect::<Vec<_>>(),
        })))
    })
    .await
}

/// Most concurrent `/events` streams per repository.
pub const MAX_SSE_PER_REPO: usize = 512;

/// Largest reconcile request (a JSON-wrapped base64 message), in bytes.
pub const MAX_RECONCILE_BODY: usize = 8 << 20;
/// Most ids in one pull request (the CLI asks for 2,000 at a time).
pub const MAX_PULL_IDS: usize = 10_000;
/// Largest pull reply, in bytes; the rest of the ids can be asked for again.
pub const MAX_PULL_REPLY: usize = 256 << 20;

fn too_large(limit: usize) -> HubError {
    HubError(413, format!("request body too large (limit {limit} bytes)"))
}

/// Run blocking work (decode, verify, lock, serialize) on the blocking pool.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiErr(HubError(500, e.to_string())))?
}

/// Header naming a staged upload (`POST .../sync/upload`) to push instead of the body.
pub const STAGED_HEADER: &str = "x-tenun-staged";
/// Response header: the pull reply holds only part of the asked ids; ask again for the rest.
pub const PARTIAL_HEADER: &str = "x-tenun-partial";

async fn push(
    State(hub): S,
    Extension(id): Extension<Ident>,
    Extension(lim): Extension<Arc<Limits>>,
    Path(name): Path<String>,
    headers: axum::http::HeaderMap,
    b: Bytes,
) -> R<Json<J>> {
    let h = repo(&hub, &name)?;
    let staged = headers
        .get(STAGED_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    blocking(move || {
        let body = match staged {
            None => b.to_vec(),
            Some(key) => {
                let store = hub
                    .shared()
                    .filter(|_| lim.staged)
                    .ok_or_else(|| HubError::bad("this hub takes no staged pushes"))?;
                if !crate::store::valid_stage_key(&name, &key) {
                    return Err(HubError::bad("bad staged upload key").into());
                }
                let body = store
                    .get_blob(&key)
                    .map_err(|e| HubError(503, format!("store unavailable: {e}")))?
                    .ok_or_else(|| {
                        HubError::not_found("no such staged upload (expired, or not uploaded yet)")
                    })?;
                let _ = store.delete_blob(&key);
                if body.len() > lim.max_staged_body {
                    return Err(too_large(lim.max_staged_body).into());
                }
                body
            }
        };
        push_blocking(&hub, &h, id, &body)
    })
    .await
}

fn push_blocking(hub: &Hub, h: &RepoHandle, id: Ident, b: &[u8]) -> R<Json<J>> {
    let frames = read_framed(b).map_err(HubError::bad)?;
    let mut bad = 0;
    let mut cs = Vec::new();
    for raw in frames {
        match Change::decode(raw) {
            Ok(c) => cs.push(Arc::new(c)),
            Err(_) => bad += 1,
        }
    }
    let token = match &id {
        Ident::Token(t) => Some(t.clone()),
        _ => None,
    };
    let reply = hub.mutate(h, |s, t| {
        let (entry, rep, reply) = entry::push_live(s, cs, bad, token.as_ref(), t);
        Ok(Mutation {
            entry,
            stored: rep.stored.clone(),
            tombs: rep.tombs.clone(),
            out: reply,
            events: events_for(s, &rep),
        })
    })?;
    Ok(Json(reply))
}

#[derive(Deserialize)]
struct UploadReq {
    size: usize,
}

/// `POST .../sync/upload {size}`: where to PUT a push too large for one
/// request (hosted hubs: the Lambda request limit). Then `POST .../sync/push`
/// with an empty body and `X-Tenun-Staged: <key>`.
async fn upload(
    State(hub): S,
    Extension(lim): Extension<Arc<Limits>>,
    Path(name): Path<String>,
    b: Bytes,
) -> R<Json<J>> {
    let req: UploadReq = body_json(&b)?;
    let store = hub
        .shared()
        .filter(|_| lim.staged)
        .ok_or_else(|| {
            HubError::not_found("this hub takes pushes of any size directly; no staged uploads")
        })?
        .clone();
    if req.size == 0 || req.size > lim.max_staged_body {
        return Err(too_large(lim.max_staged_body).into());
    }
    repo(&hub, &name)?;
    let seed = crate::random_seed().map_err(|e| HubError(500, e))?;
    let key = format!(
        "{}{}",
        crate::store::stage_prefix(&name),
        tenun_core::hash::hex(&seed)
    );
    let size = req.size;
    let k = key.clone();
    let url = blocking(move || {
        store
            .presign_put(&k, size, 900)
            .map_err(|e| HubError(503, format!("store unavailable: {e}")).into())
    })
    .await?
    .ok_or_else(|| HubError::not_found("this store has no staged uploads"))?;
    Ok(Json(json!({
        "url": url, "method": "PUT", "key": key, "size": size, "expires_in_s": 900,
        "headers": {"content-length": size.to_string()},
    })))
}

#[derive(Deserialize)]
struct PullReq {
    ids: Vec<String>,
}

async fn pull(
    State(hub): S,
    Extension(lim): Extension<Arc<Limits>>,
    Path(name): Path<String>,
    b: Bytes,
) -> R<Response> {
    let h = repo(&hub, &name)?;
    if b.len() > MAX_PULL_IDS * 80 + 1024 {
        return Err(too_large(MAX_PULL_IDS * 80 + 1024).into());
    }
    blocking(move || {
        let req: PullReq = body_json(&b)?;
        if req.ids.len() > MAX_PULL_IDS {
            return Err(HubError(
                413,
                format!(
                    "too many ids in one pull ({}; limit {MAX_PULL_IDS})",
                    req.ids.len()
                ),
            )
            .into());
        }
        let s = h.state.read_ok();
        let mut cs: Vec<Arc<Change>> = Vec::new();
        let mut bytes = 0usize;
        let mut partial = false;
        let cap = lim.max_pull_reply.min(MAX_PULL_REPLY);
        for c in req
            .ids
            .iter()
            .filter_map(|i| Hash::from_hex(i))
            .filter_map(|id| s.repo.get(&id))
        {
            bytes += c.raw.len() + 4;
            if bytes > cap && !cs.is_empty() {
                partial = true;
                break; // the client asks again for what is still missing
            }
            cs.push(c.clone());
        }
        drop(s);
        let buf = crate::state::frame(&cs);
        let mut resp = if buf.len() > cap {
            // One change larger than a reply can be (hosted: the Lambda
            // response limit): hand it out through the store.
            big_pull_reply(&hub, &name, &buf)?
        } else {
            ([(header::CONTENT_TYPE, "application/octet-stream")], buf).into_response()
        };
        if partial {
            resp.headers_mut()
                .insert(PARTIAL_HEADER, HeaderValue::from_static("true"));
        }
        Ok(resp)
    })
    .await
}

/// Response header: fetch the pull reply from this URL (it is too large to send).
pub const REDIRECT_HEADER: &str = "x-tenun-pull-url";

fn big_pull_reply(hub: &Hub, name: &str, buf: &[u8]) -> R<Response> {
    let store = hub
        .shared()
        .ok_or_else(|| HubError(500, "pull reply too large".into()))?;
    let key = format!(
        "{}out-{}",
        crate::store::stage_prefix(name),
        blake3::hash(buf).to_hex()
    );
    let unavailable = |e: String| ApiErr(HubError(503, format!("store unavailable: {e}")));
    store.put_blob(&key, buf).map_err(unavailable)?;
    let url = store
        .presign_get(&key, 900)
        .map_err(unavailable)?
        .ok_or_else(|| HubError(500, "pull reply too large for this hub".into()))?;
    let mut r = (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Vec::<u8>::new(),
    )
        .into_response();
    r.headers_mut().insert(
        REDIRECT_HEADER,
        HeaderValue::from_str(&url).map_err(|_| HubError(500, "bad presigned url".into()))?,
    );
    Ok(r)
}

async fn api_404(uri: Uri) -> ApiErr {
    ApiErr(HubError::not_found(format!(
        "no such endpoint {}",
        uri.path()
    )))
}

/// Accept unencoded repo names too (`/api/repos/acme/payments/changes`) by
/// rewriting them to the encoded form the routes expect.
fn rewrite(hub: &Hub, mut req: Request<Body>) -> Request<Body> {
    let path = req.uri().path();
    if let Some(rest) = path.strip_prefix("/api/repos/") {
        // Shared stores: no listing per request. Every repository name has exactly
        // one `/`, so an unencoded name is the first two segments.
        let names = if hub.shared().is_some() {
            let mut it = rest.splitn(3, '/');
            match (it.next(), it.next()) {
                (Some(o), Some(n)) if crate::valid_segment(o) && crate::valid_segment(n) => {
                    vec![format!("{o}/{n}")]
                }
                _ => vec![],
            }
        } else {
            hub.names()
        };
        for name in names {
            if !name.contains('/') {
                continue;
            }
            if rest == name || rest.starts_with(&format!("{name}/")) {
                let tail = &rest[name.len()..];
                let mut p = format!("/api/repos/{}{tail}", name.replace('/', "%2F"));
                if let Some(q) = req.uri().query() {
                    p.push('?');
                    p.push_str(q);
                }
                if let Ok(u) = p.parse() {
                    *req.uri_mut() = u;
                }
                break;
            }
        }
    }
    req
}

/// Who is calling, as decided by the auth middleware (inserted on every API request).
#[derive(Clone)]
pub enum Ident {
    /// The hub runs without `--auth`: everything is allowed.
    Open,
    /// `--auth` is on and no token was sent (only public endpoints get this far).
    Public,
    Token(TokenRecord),
}

impl Ident {
    /// Admin rights: every caller without `--auth`, admin tokens with it.
    pub fn is_admin(&self) -> bool {
        match self {
            Ident::Open => true,
            Ident::Public => false,
            Ident::Token(t) => t.admin,
        }
    }

    pub fn allows_repo(&self, repo: &str) -> bool {
        match self {
            Ident::Open => true,
            Ident::Public => false,
            Ident::Token(t) => t.allows_repo(repo),
        }
    }
}

/// Server configuration beyond the hub itself.
pub struct Config {
    /// `Some` = `--auth`: every non-public endpoint needs a bearer token.
    pub auth: Option<Arc<dyn TokenBackend>>,
    /// Write requests per second per token (token bucket), and the bucket size. 0 disables.
    pub write_rate: f64,
    pub write_burst: f64,
    /// Body limit for sync endpoints (push/pull/reconcile).
    pub max_sync_body: usize,
    /// Body limit for every other endpoint (JSON).
    pub max_json_body: usize,
    /// Reconcile + pull requests per second per token (per client address
    /// without `--auth`), and the bucket size. 0 disables.
    pub read_rate: f64,
    pub read_burst: f64,
    /// Origins allowed to call the API from a browser on another origin
    /// (`--cors-origin`). Empty (the default): no CORS headers at all; the web
    /// UI is served from the hub's own origin and needs none.
    pub cors_origins: Vec<String>,
    /// Extra `Host` names accepted without `--auth` (`--allowed-host`), on top
    /// of `localhost`, `*.localhost` and IP literals.
    pub allowed_hosts: Vec<String>,
    /// Largest pull reply (hosted: under the Lambda response limit).
    pub max_pull_reply: usize,
    /// Live events by polling only (hosted: no copy sees every write).
    pub poll_only: bool,
    /// Accept staged pushes (`POST .../sync/upload`, shared stores only).
    pub staged: bool,
    /// Repositories a non-admin token may create within its scope
    /// ([`MAX_REPOS_NON_ADMIN`]).
    pub max_repos_per_scope: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            auth: None,
            write_rate: 20.0,
            write_burst: 100.0,
            max_sync_body: 64 << 20,
            max_json_body: 1 << 20,
            read_rate: 50.0,
            read_burst: 500.0,
            cors_origins: vec![],
            allowed_hosts: vec![],
            max_pull_reply: MAX_PULL_REPLY,
            poll_only: false,
            staged: false,
            max_repos_per_scope: MAX_REPOS_NON_ADMIN,
        }
    }
}

struct Gate {
    auth: Option<Arc<dyn TokenBackend>>,
    limiter: RateLimiter,
    /// Reconcile and pull, per token (per client address without `--auth`).
    read_limiter: RateLimiter,
}

fn limited(wait: f64, what: &str) -> Response {
    let mut r = err(
        StatusCode::TOO_MANY_REQUESTS,
        &format!("rate limit exceeded for {what}"),
    );
    let secs = wait.ceil().max(1.0) as u64;
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    r
}

fn peer_key(req: &Request<Body>) -> String {
    req.extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| format!("ip:{}", c.0.ip()))
        .unwrap_or_else(|| "open".into())
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

const PUBLIC: &[&str] = &["/api/health", "/api/benchmarks"];
const EVENTS: &str = "/api/repos/{repo}/events";
/// POST endpoints that only read: allowed for read-only tokens and not rate limited.
const READ_POSTS: &[&str] = &[
    "/api/repos/{repo}/sync/reconcile",
    "/api/repos/{repo}/sync/pull",
    "/api/repos/{repo}/events/ticket",
];

fn bearer(req: &Request<Body>) -> Option<String> {
    let v = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, tok) = v.trim().split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| tok.trim().to_string())
        .filter(|t| !t.is_empty())
}

fn query_param(uri: &Uri, name: &str) -> Option<String> {
    let q = uri.query()?;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name)
            .then(|| percent_decode(v))
            .filter(|t| !t.is_empty())
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn gate(State(g): State<Arc<Gate>>, mut req: Request<Body>, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    let Some(store) = &g.auth else {
        if READ_POSTS.contains(&route.as_str()) {
            if let Err(wait) = g.read_limiter.check(&peer_key(&req)) {
                return limited(wait, "this client");
            }
        }
        req.extensions_mut().insert(Ident::Open);
        return next.run(req).await;
    };
    if PUBLIC.contains(&route.as_str()) {
        req.extensions_mut().insert(Ident::Public);
        return next.run(req).await;
    }
    let tok = bearer(&req)
        .or_else(|| {
            if route != EVENTS {
                return None;
            }
            // A single-use ticket from POST .../events/ticket. A token in the
            // URL (`?token=`) is not accepted (review 2, L2): it would end up
            // in browser history and access logs.
            let t = query_param(req.uri(), "ticket")?;
            let repo = req.uri().path().trim_start_matches("/api/repos/");
            let repo = percent_decode(repo.strip_suffix("/events").unwrap_or(""));
            Some(redeem_ticket(&t, &repo).unwrap_or_default())
        })
        .filter(|t| !t.is_empty());
    let Some(tok) = tok else {
        let mut r = err(
            StatusCode::UNAUTHORIZED,
            "missing bearer token (Authorization: Bearer <token>)",
        );
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    };
    let Some(rec) = store.lookup(&tok) else {
        let mut r = err(StatusCode::UNAUTHORIZED, "invalid or revoked token");
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        return r;
    };
    tracing::Span::current().record("token", tracing::field::display(&rec.id));
    let (mut parts, body) = req.into_parts();
    let params =
        <Path<HashMap<String, String>> as axum::extract::FromRequestParts<()>>::from_request_parts(
            &mut parts,
            &(),
        )
        .await
        .map(|p| p.0)
        .unwrap_or_default();
    if let Some(repo) = params.get("repo") {
        if !rec.allows_repo(repo) {
            return err(
                StatusCode::FORBIDDEN,
                &format!("token `{}` has no access to {repo}", rec.label),
            );
        }
    }
    let reads = parts.method == Method::GET
        || parts.method == Method::HEAD
        || READ_POSTS.contains(&route.as_str());
    if READ_POSTS.contains(&route.as_str()) {
        if let Err(wait) = g.read_limiter.check(&rec.id) {
            return limited(wait, "this token");
        }
    }
    if !reads {
        if !rec.write {
            return err(
                StatusCode::FORBIDDEN,
                &format!("token `{}` is read-only", rec.label),
            );
        }
        if let Err(wait) = g.limiter.check(&rec.id) {
            return limited(wait, "this token");
        }
    }
    parts.extensions.insert(BearerToken(tok));
    parts.extensions.insert(Ident::Token(rec));
    next.run(Request::from_parts(parts, body)).await
}

static REQ_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Request ids + one structured access-log line per request. The query string is
/// not logged (it may carry `?token=` for SSE).
async fn access_log(mut req: Request<Body>, next: Next) -> Response {
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.len() <= 64
                && v.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            format!(
                "{:x}-{}",
                std::process::id(),
                REQ_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        });
    if let Ok(v) = HeaderValue::from_str(&rid) {
        req.headers_mut().insert("x-request-id", v);
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let span = tracing::info_span!("request", id = %rid, method = %method, path = %path, token = tracing::field::Empty);
    let t0 = std::time::Instant::now();
    use tracing::Instrument as _;
    let mut resp = next.run(req).instrument(span.clone()).await;
    let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let status = resp.status().as_u16();
    span.in_scope(|| {
        if path.starts_with("/api/") {
            if status >= 500 {
                tracing::error!(status, ms, "request");
            } else if status >= 400 {
                tracing::info!(status, ms, "request");
            } else {
                tracing::debug!(status, ms, "request");
            }
        }
    });
    if let Ok(v) = HeaderValue::from_str(&rid) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// The open (no auth) router used by the demo and tests.
pub fn router(hub: Arc<Hub>, static_dir: Option<PathBuf>) -> Router {
    router_with(hub, static_dir, Config::default())
}

pub fn router_with(hub: Arc<Hub>, static_dir: Option<PathBuf>, cfg: Config) -> Router {
    let g = Arc::new(Gate {
        auth: cfg.auth.clone(),
        limiter: RateLimiter::new(cfg.write_rate, cfg.write_burst),
        read_limiter: RateLimiter::new(cfg.read_rate, cfg.read_burst),
    });
    let big = DefaultBodyLimit::max(cfg.max_sync_body);
    let poll_only = cfg.poll_only || hub.shared().is_some();
    let limits = Arc::new(Limits {
        max_push_body: cfg.max_sync_body,
        max_pull_reply: cfg.max_pull_reply,
        live: if poll_only { "poll" } else { "sse" },
        staged: cfg.staged && hub.shared().is_some(),
        max_staged_body: 64 << 20,
        max_repos_per_scope: cfg.max_repos_per_scope,
    });
    let api = Router::new()
        .route("/api/health", get(health))
        .route("/api/benchmarks", get(benchmarks))
        .route("/api/whoami", get(whoami))
        .route("/api/repos", get(list_repos).post(create_repo))
        .route("/api/repos/{repo}", get(get_repo))
        .route("/api/repos/{repo}/changes", get(list_changes))
        .route("/api/repos/{repo}/changes/{id}", get(get_change))
        .route("/api/repos/{repo}/tree", get(tree))
        .route("/api/repos/{repo}/file", get(file))
        .route("/api/repos/{repo}/defs/{lineage}", get(def))
        .route("/api/repos/{repo}/conflicts", get(conflicts))
        .route("/api/repos/{repo}/conflicts/resolve", post(resolve))
        .route("/api/repos/{repo}/agents", get(agents).post(register_agent))
        .route("/api/repos/{repo}/agents/{key}/revoke", post(revoke))
        .route("/api/repos/{repo}/views", get(views))
        .route("/api/repos/{repo}/roots", get(get_roots).post(set_roots))
        .route("/api/repos/{repo}/grants", get(grants))
        .route("/api/repos/{repo}/rejections", get(rejections))
        .route("/api/repos/{repo}/events", get(events))
        .route("/api/repos/{repo}/events/ticket", post(events_ticket))
        .route("/api/repos/{repo}/git-exports", post(git_export))
        .route(
            "/api/repos/{repo}/sync/reconcile",
            post(reconcile).layer(big),
        )
        .route("/api/repos/{repo}/sync/push", post(push).layer(big))
        .route("/api/repos/{repo}/sync/pull", post(pull).layer(big))
        .route("/api/repos/{repo}/sync/upload", post(upload))
        .route("/api", any(api_404))
        .route("/api/{*rest}", any(api_404))
        .route_layer(middleware::from_fn_with_state(g, gate))
        .layer(Extension(limits))
        .layer(DefaultBodyLimit::max(cfg.max_json_body))
        .with_state(hub.clone());
    let inner = match static_dir {
        Some(d) => {
            let index = d.join("index.html");
            api.fallback_service(ServeDir::new(d).fallback(ServeFile::new(index)))
        }
        None => api.fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "not found (no --static dir)"})),
            )
        }),
    };
    let h = hub.clone();
    let svc = tower::util::MapRequest::new(inner, move |req| rewrite(&h, req));
    let open = cfg.auth.is_none();
    let guard = Arc::new(Guard {
        open,
        allowed_hosts: cfg
            .allowed_hosts
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
    });
    let mut app = Router::new().fallback_service(svc);
    if !cfg.cors_origins.is_empty() {
        let origins: Vec<HeaderValue> = cfg
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o.trim_end_matches('/')).ok())
            .collect();
        app = app.layer(
            CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([
                    header::AUTHORIZATION,
                    header::CONTENT_TYPE,
                    HeaderName::from_static("x-amz-content-sha256"),
                ]),
        );
    }
    app.layer(middleware::from_fn_with_state(guard, origin_guard))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn(json_errors))
        .layer(middleware::from_fn(access_log))
}

/// Host / Origin checks for a hub without `--auth` (finding H2). Without auth
/// every caller is admin, so the hub must only answer the user's own tools:
/// * `Host` must be absent, `localhost` / `*.localhost`, an IP literal, or an
///   `--allowed-host` name. A DNS-rebinding page has a hostname of its own.
/// * A browser request from another site is refused: `Sec-Fetch-Site:
///   cross-site`, or an `Origin` whose host is not an allowed host.
struct Guard {
    open: bool,
    allowed_hosts: Vec<String>,
}

/// The host part of `host[:port]` (IPv6 literals in brackets).
fn host_part(h: &str) -> &str {
    let h = h.trim();
    if let Some(rest) = h.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("");
    }
    h.rsplit_once(':')
        .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
        .map_or(h, |(n, _)| n)
}

impl Guard {
    fn host_ok(&self, host: &str) -> bool {
        let h = host_part(host).trim_end_matches('.').to_ascii_lowercase();
        h == "localhost"
            || h.ends_with(".localhost")
            || h.parse::<std::net::IpAddr>().is_ok()
            || self.allowed_hosts.contains(&h)
    }
}

async fn origin_guard(State(g): State<Arc<Guard>>, req: Request<Body>, next: Next) -> Response {
    if !g.open {
        return next.run(req).await;
    }
    if let Some(why) = open_refusal(&g, req.headers()) {
        return err(StatusCode::FORBIDDEN, why);
    }
    next.run(req).await
}

fn open_refusal(g: &Guard, headers: &axum::http::HeaderMap) -> Option<&'static str> {
    let hdr = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
    if let Some(host) = hdr("host") {
        if !g.host_ok(host) {
            return Some("unexpected Host header (this hub runs without --auth and only answers local names; see --allowed-host)");
        }
    }
    if hdr("sec-fetch-site") == Some("cross-site") {
        return Some("cross-site request refused (this hub runs without --auth)");
    }
    if let Some(origin) = hdr("origin") {
        let host = origin.split_once("://").map(|(_, r)| r).unwrap_or("");
        if origin == "null" || !g.host_ok(host) {
            return Some("cross-origin request refused (this hub runs without --auth)");
        }
    }
    None
}

/// Browser hardening for the web UI and API (finding L5): no framing
/// (clickjacking of revoke / resolve), no MIME sniffing, no referrer leaks,
/// and a strict content security policy (same-origin scripts, styles, data).
async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; \
             connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    // API answers are per token and change all the time: never cache them (a
    // CDN in front of a hosted hub must not either).
    if api && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// Errors produced by layers rather than handlers (413 from the body limit)
/// come back as JSON like every other error (finding H1).
async fn json_errors(req: Request<Body>, next: Next) -> Response {
    let resp = next.run(req).await;
    if resp.status() == StatusCode::PAYLOAD_TOO_LARGE {
        let is_json = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json"));
        if !is_json {
            return err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    }
    resp
}
