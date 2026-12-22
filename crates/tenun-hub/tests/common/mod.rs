//! Shared helpers for the store tests: a fleet workload whose outcome depends
//! on arrival order (dependencies, grants, a hub-side revoke, rejections), and
//! a normalized snapshot of everything a repository shows.
#![allow(dead_code)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::caps::{ATTEST, WRITE};
use tenun_core::hash::hex;
use tenun_core::{Change, ChangeBody, ChangeId, Keypair, Op, Repo};
use tenun_hub::RepoHandle;
use tower::ServiceExt;

pub const RID: [u8; 32] = [9; 32];
pub const NAME: &str = "acme/fleet";
pub const R: &str = "/api/repos/acme%2Ffleet";

pub fn sign_for(
    rid: &[u8; 32],
    k: &Keypair,
    deps: Vec<ChangeId>,
    ops: Vec<Op>,
    msg: &str,
) -> Arc<Change> {
    Arc::new(k.sign_in(
        rid,
        ChangeBody {
            author: [0; 32],
            deps,
            ops,
            msg: msg.into(),
        },
    ))
}

pub fn sign(k: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>, msg: &str) -> Arc<Change> {
    sign_for(&RID, k, deps, ops, msg)
}

pub fn grant(
    issuer: &Keypair,
    aud: &Keypair,
    label: &str,
    scope: &[&str],
    actions: u8,
) -> Arc<Change> {
    let op = Op::Grant {
        aud: aud.public(),
        label: label.into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        actions,
        not_after: None,
        proof: None,
    };
    sign(issuer, vec![], vec![op], &format!("grant {label}"))
}

pub fn framed(cs: &[Arc<Change>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    buf
}

pub async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<J>,
) -> (StatusCode, J) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let body = body
        .map(|b| Body::from(b.to_string()))
        .unwrap_or_else(Body::empty);
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(J::Null))
}

pub async fn push_raw(
    app: &Router,
    token: Option<&str>,
    body: Vec<u8>,
    extra: &[(&str, &str)],
) -> (StatusCode, J, axum::http::HeaderMap) {
    let mut req =
        Request::post(format!("{R}/sync/push")).header("content-type", "application/octet-stream");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let s = resp.status();
    let h = resp.headers().clone();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(J::Null), h)
}

pub async fn push(app: &Router, token: Option<&str>, cs: &[Arc<Change>]) -> (StatusCode, J) {
    let (s, j, _) = push_raw(app, token, framed(cs), &[]).await;
    (s, j)
}

/// The fleet: a root, ten agents with one service each, a CI key, an intruder.
pub struct Fleet {
    pub root: Keypair,
    pub agents: Vec<Keypair>,
    pub ci: Keypair,
    pub intruder: Keypair,
}

impl Fleet {
    pub fn new() -> Fleet {
        Fleet {
            root: Keypair::derive("store-fleet", 0),
            agents: (0..10)
                .map(|i| Keypair::derive("store-fleet", 10 + i))
                .collect(),
            ci: Keypair::derive("store-fleet", 99),
            intruder: Keypair::derive("store-fleet", 66),
        }
    }

    /// The changes of the workload, as 50 batches (one per task). Agents each
    /// make 5 dependent edits to their service; grants come from the root;
    /// CI attests some work; the batches also carry an out-of-scope edit, a
    /// change for another repository, a forged signature and a change built
    /// on the out-of-scope one. Batches mix agents, so many changes arrive
    /// before their dependencies or their grant.
    pub fn batches(&self) -> Vec<Vec<Arc<Change>>> {
        let mut all: Vec<Arc<Change>> = Vec::new();
        let mut grants = Vec::new();
        for (i, a) in self.agents.iter().enumerate() {
            let scope = format!("svc{i}/");
            grants.push(grant(
                &self.root,
                a,
                &format!("agent-{i}"),
                &[&scope],
                WRITE,
            ));
        }
        grants.push(grant(&self.root, &self.ci, "ci", &[""], ATTEST));
        let mut per_agent: Vec<Vec<Arc<Change>>> = Vec::new();
        for (i, a) in self.agents.iter().enumerate() {
            let mut local = Repo::new();
            local.repo_id = Some(RID);
            let mut mine = Vec::new();
            for v in 0..5 {
                let path = format!("svc{i}/m.py");
                let mut src = String::new();
                for f in 0..=v {
                    src.push_str(&format!("def f{f}(x):\n    return x + {}\n\n", v * 10 + f));
                }
                let ops = tenun_lang::import_module(&local, &path, &src).unwrap();
                let c = sign(a, local.heads(), ops, &format!("agent {i} v{v}"));
                local.insert(c.clone());
                mine.push(c);
            }
            per_agent.push(mine);
        }
        // Attest the first change of every agent.
        let firsts: Vec<ChangeId> = per_agent.iter().map(|m| m[0].id).collect();
        let att_ops = firsts
            .iter()
            .map(|s| Op::Attest {
                subject: *s,
                kind: "tests".into(),
                pass: true,
            })
            .collect();
        let attest = sign(&self.ci, firsts.clone(), att_ops, "ci");
        // Agent 0 edits agent 1's service (out of scope with roots), then builds on it.
        let mut local = Repo::new();
        local.repo_id = Some(RID);
        let evil = {
            let ops =
                tenun_lang::import_module(&local, "svc1/evil.py", "def evil():\n    return 1\n")
                    .unwrap();
            sign(&self.agents[0], vec![], ops, "out of scope")
        };
        let after_evil = {
            local.insert(evil.clone());
            let ops =
                tenun_lang::import_module(&local, "svc1/evil.py", "def evil():\n    return 2\n")
                    .unwrap();
            sign(&self.agents[0], vec![evil.id], ops, "builds on rejected")
        };
        let foreign = {
            let ops =
                tenun_lang::import_module(&Repo::new(), "svc2/x.py", "def x():\n    return 0\n")
                    .unwrap();
            sign_for(&[1; 32], &self.agents[2], vec![], ops, "wrong repo")
        };
        let forged = {
            let ops =
                tenun_lang::import_module(&Repo::new(), "svc3/y.py", "def y():\n    return 0\n")
                    .unwrap();
            let c = sign(&self.agents[3], vec![], ops, "forged");
            let mut raw = c.raw.clone();
            let n = raw.len();
            raw[n - 1] ^= 1; // flips a signature bit
            Arc::new(Change::decode(raw).expect("a flipped signature bit still decodes"))
        };
        let intruder = {
            let ops =
                tenun_lang::import_module(&Repo::new(), "svc4/z.py", "def z():\n    return 0\n")
                    .unwrap();
            sign(&self.intruder, vec![], ops, "no grant")
        };
        all.extend(grants);
        all.push(attest);
        for v in 0..5 {
            for m in &per_agent {
                all.push(m[v].clone());
            }
        }
        all.extend([evil, after_evil, foreign, forged, intruder]);
        // Deal into 50 batches, round robin from the back, so dependencies
        // and grants land in different batches.
        let mut out: Vec<Vec<Arc<Change>>> = vec![Vec::new(); 50];
        for (i, c) in all.into_iter().rev().enumerate() {
            out[(i * 7) % 50].push(c);
        }
        out
    }
}

/// Everything the API shows about a repository, without what depends on the
/// wall clock (activity buckets).
pub fn snapshot(h: &RepoHandle) -> J {
    let s = h.state.read().unwrap();
    let mut summary = s.summary();
    summary.as_object_mut().unwrap().remove("activity");
    let mut changes = Vec::new();
    let mut before = None;
    loop {
        let page = s.changes_json(500, None, before).unwrap();
        let a = page.as_array().unwrap().clone();
        if a.is_empty() {
            break;
        }
        before = tenun_core::Hash::from_hex(a.last().unwrap()["id"].as_str().unwrap());
        changes.extend(a);
    }
    json!({
        "summary": summary,
        "views": s.views(),
        "agents": s.agents_json(),
        "grants": s.grants_json(),
        "rejections": s.rejections_json(1000),
        "changes": changes,
        "conflicts": s.conflicts_json(),
        "tree": s.tree_json(),
        "held": s.held_len(),
        "state_root": s.repo.state_root().to_hex(),
        "set_digest": s.repo.set_digest().to_hex(),
        "roots": s.roots_json(),
    })
}

pub fn root_hex(f: &Fleet) -> String {
    hex(&f.root.public())
}

/// Sort the JSON replies (multiset comparison).
pub fn sorted(v: &[J]) -> Vec<String> {
    let mut s: Vec<String> = v.iter().map(|j| j.to_string()).collect();
    s.sort();
    s
}

/// The first path where two JSON values differ (for readable failures).
pub fn first_diff(a: &J, b: &J, path: &str) -> Option<String> {
    match (a, b) {
        (J::Object(x), J::Object(y)) => {
            for k in x.keys().chain(y.keys()) {
                let (va, vb) = (x.get(k).unwrap_or(&J::Null), y.get(k).unwrap_or(&J::Null));
                if let Some(d) = first_diff(va, vb, &format!("{path}.{k}")) {
                    return Some(d);
                }
            }
            None
        }
        (J::Array(x), J::Array(y)) => {
            for i in 0..x.len().max(y.len()) {
                let (va, vb) = (x.get(i).unwrap_or(&J::Null), y.get(i).unwrap_or(&J::Null));
                if let Some(d) = first_diff(va, vb, &format!("{path}[{i}]")) {
                    return Some(d);
                }
            }
            None
        }
        _ if a == b => None,
        _ => Some(format!("{path}: {} != {}", short(a), short(b))),
    }
}

fn short(j: &J) -> String {
    let s = j.to_string();
    if s.len() > 300 {
        format!("{}...", &s[..300])
    } else {
        s
    }
}

/// assert_eq for snapshots, reporting the first difference.
pub fn assert_same(a: &J, b: &J, what: &str) {
    if let Some(d) = first_diff(a, b, "") {
        panic!("{what}: {d}");
    }
}
