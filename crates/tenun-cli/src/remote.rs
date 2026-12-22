//! Blocking HTTP client for a Tenun hub.
//!
//! Sync is three steps:
//! 1. reconcile: run range-based set reconciliation against
//!    `POST /api/repos/:repo/sync/reconcile` until neither side has more to say;
//! 2. push the ids the hub lacks (`POST .../sync/push`, `u32 LE length || raw change` frames);
//! 3. pull the ids we lack (`POST .../sync/pull`, same framing back).
//!
//! Sizes follow the hub's `/api/health` (`max_body`, `staged`): pushes go in
//! batches of at most 3 MiB (less if the hub says so), a batch the hub
//! refuses with 413 is split in half, and a single change too large for one
//! request goes through a staged upload (hosted hubs). A pull reply marked
//! `X-Tenun-Partial` (or one that left ids out) is followed by another pull
//! for the rest; a reply too large to send comes as a URL (`X-Tenun-Pull-Url`).
//! Hubs from before these headers answer as they always did.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value as J};
use tenun_core::sync::{decode_message, encode_message, message_bytes, Peer};
use tenun_core::{Change, ChangeId, Hash};

use crate::config::RemoteCfg;
use crate::store::{causal_order, Ingested, Store};
use crate::{bail, Error, Result};

/// Environment variable with a hub bearer token.
pub const TOKEN_ENV: &str = "TENUN_TOKEN";

const MAX_ROUNDS: usize = 64;
const PULL_BATCH: usize = 2000;
/// Largest push request the CLI sends (hosted hubs take 4 MiB; Lambda's 6 MB
/// limit applies to the base64-encoded body).
const PUSH_BATCH_BYTES: usize = 3 << 20;
/// Largest hub response the CLI reads (finding L11: was 1 GiB). The hub caps
/// a pull reply at 256 MiB.
const MAX_BODY: u64 = 300 << 20;

pub struct Client {
    agent: ureq::Agent,
    base: String,
    repo: String,
    token: Option<String>,
    /// What `/api/health` said about request sizes (asked once, on first push).
    limits: std::cell::OnceCell<Limits>,
}

/// Push sizes a hub accepts (`/api/health`; older hubs: the defaults).
#[derive(Clone, Copy, Debug)]
struct Limits {
    max_body: usize,
    staged: bool,
}

/// What reconciliation found.
#[derive(Debug, Default)]
pub struct Diff {
    /// Ids we have and the hub lacks.
    pub to_push: BTreeSet<ChangeId>,
    /// Ids the hub has and we lack.
    pub to_pull: BTreeSet<ChangeId>,
    pub rounds: usize,
    pub protocol_bytes: usize,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct PushReport {
    #[serde(default)]
    pub applied: usize,
    #[serde(default)]
    pub pending: usize,
    #[serde(default)]
    pub rejected: usize,
    #[serde(default)]
    pub duplicate: usize,
    /// Why the hub rejected changes (v0.3 hubs; empty from older ones).
    #[serde(default)]
    pub rejected_reasons: Vec<RejectedReason>,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct RejectedReason {
    #[serde(default)]
    pub change: Option<String>,
    #[serde(default)]
    pub reason: String,
}

impl PushReport {
    /// One indented line per rejected change: `  rejected 1e3a4b5c6d7e: <reason>`.
    pub fn reasons_text(&self) -> String {
        self.rejected_reasons
            .iter()
            .map(|r| {
                let id = r
                    .change
                    .as_deref()
                    .and_then(Hash::from_hex)
                    .map(|h| h.short())
                    .unwrap_or_else(|| "-".into());
                format!("  rejected {id}: {}", r.reason)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[derive(Debug, Default)]
pub struct SyncReport {
    pub diff: Diff,
    pub pushed: PushReport,
    pub sent: usize,
    pub received: Ingested,
}

impl SyncReport {
    /// One line of what moved, only what is not zero (dogfood on Engine,
    /// Oct 31): `hub: sent 2 (hub applied 2), received 3`, or `hub: up to date`.
    /// Then one line per change the hub rejected.
    pub fn summary(&self, remote: &str) -> String {
        let mut parts = Vec::new();
        if self.sent > 0 {
            let mut hub = vec![format!("hub applied {}", self.pushed.applied)];
            if self.pushed.pending > 0 {
                hub.push(format!("pending {}", self.pushed.pending));
            }
            if self.pushed.rejected > 0 {
                hub.push(format!("rejected {}", self.pushed.rejected));
            }
            if self.pushed.duplicate > 0 {
                hub.push(format!("already there {}", self.pushed.duplicate));
            }
            parts.push(format!("sent {} ({})", self.sent, hub.join(", ")));
        }
        if self.received.stored > 0 {
            parts.push(format!("received {}", self.received.stored));
        }
        if self.received.rejected > 0 {
            parts.push(format!(
                "{} rejected (bad signature)",
                self.received.rejected
            ));
        }
        let mut out = if parts.is_empty() {
            format!("{remote}: up to date")
        } else {
            format!("{remote}: {}", parts.join(", "))
        };
        if !self.pushed.rejected_reasons.is_empty() {
            out.push('\n');
            out.push_str(&self.pushed.reasons_text());
            if self.pushed.rejected_reasons.iter().any(|r| {
                r.reason.contains("not authorized")
                    || r.reason.contains("no grant")
                    || r.reason.contains("no usable grant")
            }) {
                out.push_str(
                    "\n  (the hub enforces permissions: see `tenun whoami` for your grants)",
                );
            }
        }
        out
    }
}

/// Parsed `{ "error": "..." }` (or raw text) of a failed request.
#[derive(Debug, Clone)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl From<HttpError> for Error {
    fn from(e: HttpError) -> Error {
        Error(match e.status {
            401 => format!("hub: 401 unauthorized ({}); set TENUN_TOKEN, pass --token, or add a token to the remote", e.message),
            403 => format!("hub: 403 forbidden ({}); this token lacks access (write tokens are needed for push/attest; admin tokens for roots/register)", e.message),
            s => format!("hub: HTTP {s}: {}", e.message),
        })
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// Percent-encode a repo name for a path segment (`acme/payments` -> `acme%2Fpayments`).
pub fn encode_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `http://` to a host other than loopback (finding L11).
pub fn insecure_remote(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    let host = if let Some(h) = host.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    !(host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()))
}

impl Client {
    /// `token` precedence: explicit (`--token`) > `TENUN_TOKEN` (else the legacy `WEFT_TOKEN`) > remote config.
    pub fn new(remote: &RemoteCfg, token: Option<&str>) -> Client {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(120)))
            .build()
            .new_agent();
        let token = token
            .map(str::to_string)
            .or_else(|| crate::store::env_var(TOKEN_ENV))
            .or_else(|| remote.token.clone())
            .map(|t| t.trim().to_string());
        let base = remote
            .url
            .trim_end_matches('/')
            .trim_end_matches("/api")
            .to_string();
        if token.is_some() && insecure_remote(&base) {
            static WARN: std::sync::Once = std::sync::Once::new();
            WARN.call_once(|| {
                eprintln!("tenun: warning: sending a hub token over plain http:// to {base}; anyone on the network path can read it. Use https://");
            });
        }
        Client {
            agent,
            base,
            repo: remote.repo.clone(),
            token,
            limits: std::cell::OnceCell::new(),
        }
    }

    fn url(&self, tail: &str) -> String {
        format!(
            "{}/api/repos/{}{tail}",
            self.base,
            encode_segment(&self.repo)
        )
    }

    /// A POST to the hub with `body`, carrying its SHA-256 in
    /// `x-amz-content-sha256`: the hosted hub's function URL sits behind
    /// CloudFront origin access control, which needs it on POST and PUT
    /// (review 2, M7). Self-hosted hubs ignore it.
    fn post_body(
        &self,
        url: &str,
        content_type: &str,
        body: &[u8],
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        self.auth(self.agent.post(url))
            .header("Content-Type", content_type)
            .header("x-amz-content-sha256", &sha256_hex(body))
            .send(body)
    }

    fn auth<B>(&self, r: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        match &self.token {
            Some(t) => r.header("Authorization", &format!("Bearer {t}")),
            None => r,
        }
    }

    fn check(
        &self,
        mut resp: ureq::http::Response<ureq::Body>,
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, HttpError> {
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(resp);
        }
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        let message = serde_json::from_str::<J>(&text)
            .ok()
            .and_then(|j| j.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_else(|| {
                if text.is_empty() {
                    "no body".into()
                } else {
                    text.chars().take(300).collect()
                }
            });
        Err(HttpError { status, message })
    }

    fn net(&self, e: ureq::Error) -> HttpError {
        HttpError {
            status: 0,
            message: format!("cannot reach hub at {}: {e}", self.base),
        }
    }

    fn post_json(&self, url: &str, body: &J) -> std::result::Result<J, HttpError> {
        let bytes = serde_json::to_vec(body).expect("JSON serializes");
        let r = self
            .post_body(url, "application/json", &bytes)
            .map_err(|e| self.net(e))?;
        let mut r = self.check(r)?;
        r.body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_json::<J>()
            .map_err(|e| HttpError {
                status: 0,
                message: format!("bad JSON from hub: {e}"),
            })
    }

    pub fn get_json(&self, url_tail: &str) -> std::result::Result<J, HttpError> {
        let url = if url_tail.starts_with("/api/") {
            format!("{}{url_tail}", self.base)
        } else {
            self.url(url_tail)
        };
        let r = self
            .auth(self.agent.get(&url))
            .call()
            .map_err(|e| self.net(e))?;
        let mut r = self.check(r)?;
        r.body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_json::<J>()
            .map_err(|e| HttpError {
                status: 0,
                message: format!("bad JSON from hub: {e}"),
            })
    }

    /// Run reconciliation rounds until both sides are done.
    pub fn reconcile(&self, ids: &BTreeSet<ChangeId>) -> Result<Diff> {
        let mut peer = Peer::new(ids);
        let mut msg = peer.initiate();
        let mut d = Diff::default();
        let url = self.url("/sync/reconcile");
        loop {
            if d.rounds >= MAX_ROUNDS {
                bail!("reconciliation did not finish in {MAX_ROUNDS} rounds");
            }
            d.rounds += 1;
            d.protocol_bytes += message_bytes(&msg);
            let resp =
                self.post_json(&url, &json!({ "msg": b64().encode(encode_message(&msg)) }))?;
            // The hub reports what it learned from our message...
            d.to_push.extend(hashes(&resp, "need")?);
            d.to_pull.extend(hashes(&resp, "give")?);
            let reply_b64 = resp.get("reply").and_then(|r| r.as_str()).unwrap_or("");
            let reply_raw = b64()
                .decode(reply_b64.trim())
                .map_err(|_| "hub reply is not base64")?;
            let reply =
                decode_message(&reply_raw).map_err(|e| format!("bad reply from hub: {}", e.0))?;
            let done = resp
                .get("done")
                .and_then(|v| v.as_bool())
                .unwrap_or(reply.is_empty());
            if done || reply.is_empty() {
                break;
            }
            d.rounds += 1;
            d.protocol_bytes += message_bytes(&reply);
            // ...and we learn from its reply (ranges it listed explicitly).
            msg = peer.respond(&reply);
            if msg.is_empty() {
                break;
            }
        }
        d.to_push.extend(peer.give.iter().copied());
        d.to_pull.extend(peer.need.iter().copied());
        // Ids we hold but have not applied yet are neither ours to push nor theirs to send twice.
        d.to_push.retain(|id| ids.contains(id));
        Ok(d)
    }

    fn limits(&self) -> Limits {
        *self.limits.get_or_init(|| {
            let h = self.get_json("/api/health").unwrap_or(J::Null);
            Limits {
                max_body: h["max_body"]
                    .as_u64()
                    .map(|v| v as usize)
                    .unwrap_or(64 << 20),
                staged: h["staged"].as_bool().unwrap_or(false),
            }
        })
    }

    /// Push changes (in causal order, batched).
    pub fn push(&self, cs: &[Arc<Change>]) -> Result<PushReport> {
        let lim = self.limits();
        let batch = PUSH_BATCH_BYTES.min(lim.max_body.saturating_sub(1024).max(1 << 20));
        let mut total = PushReport::default();
        let mut i = 0;
        while i < cs.len() {
            let start = i;
            let mut size = 0;
            while i < cs.len() && (i == start || size + cs[i].raw.len() + 4 <= batch) {
                size += cs[i].raw.len() + 4;
                i += 1;
            }
            self.push_batch(&cs[start..i], lim, &mut total)?;
        }
        Ok(total)
    }

    /// One batch; a 413 splits it, a single change too large is staged.
    fn push_batch(&self, cs: &[Arc<Change>], lim: Limits, total: &mut PushReport) -> Result<()> {
        let buf = crate::remote::frame(cs);
        let res = if cs.len() == 1 && buf.len() > lim.max_body && lim.staged {
            self.push_staged(&buf)
        } else {
            self.push_body(&buf)
        };
        let rep = match res {
            Ok(r) => r,
            // A server may refuse an oversized body before reading it all and
            // close the connection: the client then sees a broken pipe, not 413.
            Err(e) if (e.status == 413 || refused_mid_body(&e, buf.len())) && cs.len() > 1 => {
                let (a, b) = cs.split_at(cs.len() / 2);
                self.push_batch(a, lim, total)?;
                return self.push_batch(b, lim, total);
            }
            Err(e) if e.status == 413 && lim.staged => self.push_staged(&buf)?,
            Err(e) if e.status == 413 => bail!(
                "hub: a change of {} bytes is larger than this hub accepts in one request ({})",
                buf.len(),
                e.message
            ),
            Err(e) => return Err(e.into()),
        };
        total.applied += rep.applied;
        total.pending += rep.pending;
        total.rejected += rep.rejected;
        total.duplicate += rep.duplicate;
        total.rejected_reasons.extend(rep.rejected_reasons);
        Ok(())
    }

    fn push_reply(
        &self,
        r: ureq::http::Response<ureq::Body>,
    ) -> std::result::Result<PushReport, HttpError> {
        let mut r = self.check(r)?;
        r.body_mut().read_json().map_err(|e| HttpError {
            status: 0,
            message: format!("bad push reply: {e}"),
        })
    }

    fn push_body(&self, buf: &[u8]) -> std::result::Result<PushReport, HttpError> {
        let r = self
            .post_body(&self.url("/sync/push"), "application/octet-stream", buf)
            .map_err(|e| self.net(e))?;
        self.push_reply(r)
    }

    /// Upload `buf` where the hub says (`POST .../sync/upload`), then push it by key.
    fn push_staged(&self, buf: &[u8]) -> std::result::Result<PushReport, HttpError> {
        let up = self.post_json(&self.url("/sync/upload"), &json!({ "size": buf.len() }))?;
        let (Some(url), Some(key)) = (up["url"].as_str(), up["key"].as_str()) else {
            return Err(HttpError {
                status: 0,
                message: "hub sent no upload URL".into(),
            });
        };
        // A presigned URL: no bearer token (it is not the hub).
        let r = self
            .agent
            .put(url)
            .header("Content-Type", "application/octet-stream")
            .send(buf)
            .map_err(|e| self.net(e))?;
        self.check(r)?;
        let r = self
            .auth(self.agent.post(&self.url("/sync/push")))
            .header("X-Tenun-Staged", key)
            .header("x-amz-content-sha256", &sha256_hex(b""))
            .send_empty()
            .map_err(|e| self.net(e))?;
        self.push_reply(r)
    }

    /// Fetch changes by id. A reply may hold only some of them (hosted hubs
    /// cap replies): ask again for the rest until nothing new arrives.
    pub fn pull(&self, ids: &[ChangeId]) -> Result<Vec<Arc<Change>>> {
        let url = self.url("/sync/pull");
        let mut out = Vec::new();
        for chunk in ids.chunks(PULL_BATCH) {
            let mut want: Vec<ChangeId> = chunk.to_vec();
            while !want.is_empty() {
                let body = json!({ "ids": want.iter().map(|h| h.to_hex()).collect::<Vec<_>>() });
                let bytes = serde_json::to_vec(&body).expect("JSON serializes");
                let r = self
                    .post_body(&url, "application/json", &bytes)
                    .map_err(|e| self.net(e))?;
                let mut r = self.check(r)?;
                let partial = r.headers().contains_key("x-tenun-partial");
                let redirect = r
                    .headers()
                    .get("x-tenun-pull-url")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let mut bytes = r
                    .body_mut()
                    .with_config()
                    .limit(MAX_BODY)
                    .read_to_vec()
                    .map_err(|e| format!("pull: {e}"))?;
                if let Some(u) = redirect {
                    // Too large for one reply: the hub left it at a URL (no token there).
                    let r = self.agent.get(&u).call().map_err(|e| self.net(e))?;
                    bytes = self
                        .check(r)?
                        .body_mut()
                        .with_config()
                        .limit(MAX_BODY)
                        .read_to_vec()
                        .map_err(|e| format!("pull: {e}"))?;
                }
                let got = parse_frames(&bytes)?;
                let n = got.len();
                let have: BTreeSet<ChangeId> = got.iter().map(|c| c.id).collect();
                out.extend(got);
                want.retain(|id| !have.contains(id));
                // Done: the hub sent all it has (no partial flag), or nothing new.
                if n == 0 || !partial {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// The hub repository's id (`GET /api/repos/:repo` `id`); `None` from hubs
    /// that predate repository ids.
    pub fn repo_id(&self) -> Result<Option<tenun_core::RepoId>> {
        let j = self.get_json("").map_err(Error::from)?;
        Ok(j.get("id")
            .and_then(|v| v.as_str())
            .and_then(tenun_core::hash::unhex)
            .and_then(|v| <[u8; 32]>::try_from(v).ok()))
    }

    /// Bind the replica to the hub's repository before syncing (finding H3).
    fn bind(&self, s: &mut Store) -> Result<()> {
        if let Some(id) = self.repo_id()? {
            if let Some(note) = s.bind(id)? {
                eprintln!("tenun: {note}");
            }
        }
        Ok(())
    }

    /// The Git commits (12-hex) the hub already holds an import of, among the
    /// changes it has and this replica lacks, with the change that imported each.
    pub fn imports_elsewhere(
        &self,
        to_pull: &BTreeSet<ChangeId>,
    ) -> Result<std::collections::HashMap<String, Arc<Change>>> {
        if to_pull.is_empty() {
            return Ok(Default::default());
        }
        let ids: Vec<ChangeId> = to_pull.iter().copied().collect();
        let got = self.pull(&ids)?;
        Ok(crate::store::imported_commits(&got))
    }

    /// Refuse to push a second import of Git history the hub already has
    /// (dogfood on Engine, Oct 31: nothing stopped it, and every definition
    /// was duplicated). Only checked when this push carries import changes.
    fn refuse_duplicate_import(&self, cs: &[Arc<Change>], diff: &Diff) -> Result<()> {
        let mine = crate::store::imported_commits(cs);
        if mine.is_empty() {
            return Ok(());
        }
        let theirs = self.imports_elsewhere(&diff.to_pull)?;
        if let Some((sha, c)) = mine.iter().find(|(sha, _)| theirs.contains_key(*sha)) {
            bail!(
                "not pushing: the hub already holds an import of Git commit {sha} (change {}, by key {}), and this replica imported it again (change {}). \
                 Pushing would duplicate every definition. Drop this replica and join the hub with `tenun pull` instead; keep running \
                 `tenun git sync` from the replica that imported the history first",
                theirs[sha].id.short(),
                crate::store::short_key(&theirs[sha].body.author),
                c.id.short()
            );
        }
        Ok(())
    }

    /// Push what the hub lacks.
    pub fn push_store(&self, s: &mut Store) -> Result<SyncReport> {
        self.bind(s)?;
        let diff = self.reconcile(s.repo.ids())?;
        let cs: Vec<Arc<Change>> = causal_order(&s.repo)
            .into_iter()
            .filter(|c| diff.to_push.contains(&c.id))
            .collect();
        self.refuse_duplicate_import(&cs, &diff)?;
        let pushed = if cs.is_empty() {
            PushReport::default()
        } else {
            self.push(&cs)?
        };
        Ok(SyncReport {
            sent: cs.len(),
            pushed,
            diff,
            received: Ingested::default(),
        })
    }

    /// Pull what we lack.
    pub fn pull_store(&self, s: &mut Store) -> Result<SyncReport> {
        self.bind(s)?;
        let diff = self.reconcile(s.repo.ids())?;
        let ids: Vec<ChangeId> = diff.to_pull.iter().copied().collect();
        let received = if ids.is_empty() {
            Ingested::default()
        } else {
            s.ingest(self.pull(&ids)?)?
        };
        Ok(SyncReport {
            diff,
            received,
            ..Default::default()
        })
    }

    /// Push then pull, from one reconciliation.
    pub fn sync_store(&self, s: &mut Store) -> Result<SyncReport> {
        self.bind(s)?;
        let diff = self.reconcile(s.repo.ids())?;
        let cs: Vec<Arc<Change>> = causal_order(&s.repo)
            .into_iter()
            .filter(|c| diff.to_push.contains(&c.id))
            .collect();
        self.refuse_duplicate_import(&cs, &diff)?;
        let pushed = if cs.is_empty() {
            PushReport::default()
        } else {
            self.push(&cs)?
        };
        let ids: Vec<ChangeId> = diff.to_pull.iter().copied().collect();
        let received = if ids.is_empty() {
            Ingested::default()
        } else {
            s.ingest(self.pull(&ids)?)?
        };
        Ok(SyncReport {
            sent: cs.len(),
            pushed,
            diff,
            received,
        })
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// The hub's id from `/api/health` (unauthenticated), if it reports one.
    pub fn hub_id(&self) -> Option<String> {
        self.get_json("/api/health").ok()?["hub_id"]
            .as_str()
            .map(str::to_string)
    }

    /// `POST /api/repos/:repo/git-exports`: this Git commit holds that state.
    pub fn report_git_export(
        &self,
        state_root: &str,
        branch: &str,
        commit: &str,
    ) -> std::result::Result<J, HttpError> {
        self.post_json(
            &self.url("/git-exports"),
            &serde_json::json!({"state_root": state_root, "branch": branch, "commit": commit}),
        )
    }

    /// `GET /api/whoami`.
    pub fn whoami(&self) -> std::result::Result<J, HttpError> {
        self.get_json("/api/whoami")
    }

    /// Warnings about the hub's identity (DOGFOOD.md B7): a token sent to a hub
    /// without auth, or a hub that knows our token under another label than the
    /// one pinned at `remote add`. Best effort: an unreachable hub gives none.
    pub fn identity_warnings(&self, r: &RemoteCfg) -> Vec<String> {
        let Ok(w) = self.whoami() else { return vec![] };
        let mut out = Vec::new();
        if w["auth"].as_bool() == Some(false) && self.has_token() {
            out.push(format!(
                "warning: {} runs without auth (whoami says auth: false), so your token is ignored and anyone can write. \
                 If you expected an --auth hub, another process may hold that port.",
                self.base
            ));
        }
        if let (Some(want), Some(got)) = (&r.hub_id, self.hub_id()) {
            if *want != got {
                out.push(format!(
                    "warning: {} is hub {got}, but it was hub {want} when you added this remote; is this the hub you meant?",
                    self.base
                ));
            }
        }
        if let (Some(want), Some(got)) = (&r.hub_label, w["label"].as_str()) {
            if want != got {
                out.push(format!(
                    "warning: {} knows your token as `{got}`, but it was `{want}` when you added this remote; is this the hub you meant?",
                    self.base
                ));
            }
        }
        out
    }

    /// `GET /api/repos/:repo/roots`: `{ "roots": [...], "enforce": bool }`.
    pub fn roots(&self) -> Result<J> {
        Ok(self.get_json("/roots")?)
    }

    /// `POST /api/repos/:repo/roots` (admin token).
    pub fn set_roots(&self, roots: &[String], enforce: Option<bool>) -> Result<J> {
        let mut body = json!({ "roots": roots });
        if let Some(e) = enforce {
            body["enforce"] = J::from(e);
        }
        Ok(self.post_json(&self.url("/roots"), &body)?)
    }

    /// `POST /api/repos/:repo/agents`. `Ok(None)` if the hub has no such endpoint yet.
    pub fn register(&self, body: &J) -> Result<Option<J>> {
        match self.post_json(&self.url("/agents"), body) {
            Ok(j) => Ok(Some(j)),
            Err(e) if e.status == 404 && e.message.contains("no such endpoint") => Ok(None),
            Err(e) if e.status == 405 => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// A connection the server closed while a large body was still going out.
fn refused_mid_body(e: &HttpError, sent: usize) -> bool {
    let m = e.message.to_ascii_lowercase();
    e.status == 0 && sent > 1 << 20 && (m.contains("broken pipe") || m.contains("connection reset"))
}

/// `u32 LE length || raw change` frames.
fn frame(cs: &[Arc<Change>]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(cs.iter().map(|c| c.raw.len() + 4).sum());
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    buf
}

fn parse_frames(bytes: &[u8]) -> Result<Vec<Arc<Change>>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if i + 4 > bytes.len() {
            bail!("pull: truncated frame");
        }
        let n = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        let Some(raw) = bytes.get(i + 4..i + 4 + n) else {
            bail!("pull: truncated frame")
        };
        out.push(Arc::new(
            // Stored or served history: decoded under the rules it was
            // accepted with (the name rule is enforced when a change is
            // signed and when a hub takes a push), so nothing is dropped.
            Change::decode_before_name_rule(raw.to_vec())
                .map_err(|e| format!("pull: undecodable change: {}", e.0))?,
        ));
        i += 4 + n;
    }
    Ok(out)
}

fn hashes(resp: &J, field: &str) -> Result<Vec<Hash>> {
    let Some(arr) = resp.get(field).and_then(|v| v.as_array()) else {
        return Ok(vec![]);
    };
    arr.iter()
        .map(|v| {
            v.as_str()
                .and_then(Hash::from_hex)
                .ok_or_else(|| Error(format!("hub sent a bad id in `{field}`")))
        })
        .collect()
}

/// Parse durations like `90s`, `30m`, `4h`, `7d`. Returns milliseconds.
pub fn parse_duration_ms(s: &str) -> Result<i64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: i64 = num
        .parse()
        .map_err(|_| format!("bad duration `{s}` (try 30m, 4h, 7d)"))?;
    let mul = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" | "" => 3_600_000,
        "d" => 86_400_000,
        _ => bail!("bad duration unit in `{s}` (use s, m, h or d)"),
    };
    Ok(n * mul)
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Lowercase hex SHA-256 of `b`.
fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
