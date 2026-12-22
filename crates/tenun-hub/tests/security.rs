//! Regression tests for the Oct 30 2026 security review., against the hub's HTTP API in process. Each replays a
//! proof of concept from the review and checks that it now fails safely.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::ChangeId;
use tenun_core::*;
use tenun_hub::{router, Hub};
use tower::ServiceExt;

const R: &str = "/api/repos/acme%2Fweb";

fn app() -> (Arc<Hub>, Router) {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "sec").unwrap();
    (hub.clone(), router(hub, None))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, J) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(J::Null),
    )
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<J>) -> (StatusCode, J) {
    let mut req = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let (s, _, j) = send(app, req.body(body).unwrap()).await;
    (s, j)
}

fn frames(cs: &[&Change]) -> Vec<u8> {
    let mut b = Vec::new();
    for c in cs {
        b.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        b.extend_from_slice(&c.raw);
    }
    b
}

async fn push(app: &Router, cs: &[&Change]) -> J {
    let req = Request::builder()
        .method("POST")
        .uri(format!("{R}/sync/push"))
        .body(Body::from(frames(cs)))
        .unwrap();
    let (s, _, j) = send(app, req).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    j
}

fn text_body(text: &str) -> Value {
    Value::Body(Arc::new(tenun_core::Body {
        kind: DefKind::Other,
        text: text.into(),
        refs: vec![],
        content: Hash::of(text.as_bytes()),
    }))
}

fn create_at(module: &str) -> Vec<Op> {
    vec![
        Op::Create,
        Op::Set {
            target: Target::Local(0),
            field: Field::Body,
            value: text_body("x = 1"),
            base: vec![],
        },
        Op::Set {
            target: Target::Local(0),
            field: Field::Loc,
            value: Value::Loc {
                module: module.into(),
                order: "a".into(),
            },
            base: vec![],
        },
    ]
}

/// C1 (PoC poc-scope): the hub refuses changes whose module path escapes the
/// tree or names `.git`, whatever the author's grant says.
#[tokio::test]
async fn c1_hub_refuses_traversal_paths() {
    let (hub, app) = app();
    let k = Keypair::derive("sec agent", 1);
    let rid = hub.get("acme/web").unwrap().state.read().unwrap().id;
    for m in [
        "billing/../api/routes.py",
        "billing/../../../OUTSIDE/evil.sh",
        "/abs/abs.sh",
        ".git/hooks/x.sh",
    ] {
        let c = k.sign_in(
            &rid,
            ChangeBody {
                author: [0; 32],
                deps: vec![],
                ops: create_at(m),
                msg: String::new(),
            },
        );
        let j = push(&app, &[&c]).await;
        assert_eq!(j["applied"], 0, "{m}: {j}");
        assert_eq!(j["rejected"], 1, "{m}: {j}");
        assert!(
            j["rejected_reasons"].to_string().contains("undecodable"),
            "{m}: {j}"
        );
    }
    // The same change at a sane path is accepted.
    let ok = k.sign_in(
        &rid,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: create_at("billing/core.py"),
            msg: String::new(),
        },
    );
    assert_eq!(push(&app, &[&ok]).await["applied"], 1);
    assert_eq!(
        hub.get("acme/web")
            .unwrap()
            .state
            .read()
            .unwrap()
            .repo
            .len(),
        1
    );
}

fn b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// H1 (PoC f6_reconcile_amplification against the hub): the ~12 KB message of
/// 4,096 whole-space ranges is refused with 400 instead of making the hub
/// copy its id set 4,096 times; oversized bodies get a JSON 413.
#[tokio::test]
async fn h1_reconcile_amplification_and_size_caps() {
    let (_, app) = app();
    let mut msg = Vec::new();
    let mut n: u64 = 4096;
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            msg.push(b);
            break;
        }
        msg.push(b | 0x80);
    }
    for _ in 0..4096 {
        msg.extend_from_slice(&[0xff, 2, 0]);
    }
    let (s, j) = call(
        &app,
        "POST",
        &format!("{R}/sync/reconcile"),
        Some(json!({ "msg": b64(&msg) })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{j}");
    assert!(j["error"].as_str().unwrap().contains("bad message"), "{j}");

    // Too large a reconcile body: 413 as JSON.
    let big = "A".repeat(tenun_hub::api::MAX_RECONCILE_BODY + 10);
    let (s, j) = call(
        &app,
        "POST",
        &format!("{R}/sync/reconcile"),
        Some(json!({ "msg": big })),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(j["error"].is_string(), "{j}");

    // Too many ids in one pull.
    let ids: Vec<String> = (0..tenun_hub::api::MAX_PULL_IDS + 1)
        .map(|i| Hash::of(&(i as u64).to_le_bytes()).to_hex())
        .collect();
    let (s, j) = call(
        &app,
        "POST",
        &format!("{R}/sync/pull"),
        Some(json!({ "ids": ids })),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{j}");
    assert!(j["error"].is_string(), "{j}");

    // A JSON endpoint over the 1 MiB default: the body-limit layer's 413 is JSON too.
    let (s, j) = call(
        &app,
        "POST",
        "/api/repos",
        Some(json!({ "name": "a/b", "description": "x".repeat(2 << 20) })),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(j["error"].is_string(), "{j}");
}

/// H2 (PoC poc-hub): an open hub (no `--auth`) refuses requests from other
/// sites and DNS-rebinding Host names, and sends no permissive CORS headers.
#[tokio::test]
async fn h2_open_hub_refuses_cross_site_and_rebinding() {
    let (_, app) = app();
    let post = |host: &str, origin: Option<&str>| {
        let mut r = Request::builder()
            .method("POST")
            .uri("/api/repos")
            .header("host", host)
            .header("content-type", "application/json");
        if let Some(o) = origin {
            r = r.header("origin", o);
        }
        r.body(Body::from(json!({"name": "pwn/x"}).to_string()))
            .unwrap()
    };
    // The review's request: Origin https://evil.example, Host rebind.evil.example.
    let (s, h, j) = send(
        &app,
        post("rebind.evil.example", Some("https://evil.example")),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");
    assert!(h.get("access-control-allow-origin").is_none());
    // DNS rebinding alone (same-origin from the browser's view).
    let (s, _, _) = send(
        &app,
        post(
            "rebind.evil.example:7878",
            Some("http://rebind.evil.example:7878"),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // A page on another site calling 127.0.0.1 directly.
    let (s, _, _) = send(&app, post("127.0.0.1:7878", Some("https://evil.example"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let r = Request::builder()
        .method("POST")
        .uri("/api/repos/acme%2Fweb/roots")
        .header("host", "127.0.0.1:7878")
        .header("sec-fetch-site", "cross-site")
        .header("content-type", "text/plain")
        .body(Body::from(json!({"roots": []}).to_string()))
        .unwrap();
    assert_eq!(send(&app, r).await.0, StatusCode::FORBIDDEN);
    // Preflight gets no CORS grant.
    let r = Request::builder()
        .method("OPTIONS")
        .uri("/api/repos")
        .header("host", "127.0.0.1:7878")
        .header("origin", "http://127.0.0.1:7878")
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    let (_, h, _) = send(&app, r).await;
    assert!(h.get("access-control-allow-origin").is_none());
    // The hub's own UI, the CLI and the Vite dev proxy still work.
    assert_eq!(
        send(&app, post("127.0.0.1:7878", Some("http://127.0.0.1:7878")))
            .await
            .0,
        StatusCode::CREATED
    );
    let (s, h, _) = send(
        &app,
        Request::builder()
            .uri("/api/health")
            .header("host", "localhost:5173")
            .header("origin", "http://localhost:5173")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // L5: browser hardening headers on every response.
    let csp = h.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(
        csp.contains("frame-ancestors 'none'") && csp.contains("default-src 'self'"),
        "{csp}"
    );
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
}

/// H2: with `--auth`, CORS is only granted to configured origins.
#[tokio::test]
async fn h2_cors_only_for_configured_origins() {
    let hub = Hub::open(None).unwrap();
    let dir = tempfile_dir();
    let store = tenun_hub::auth::TokenStore::open(&dir).unwrap();
    let cfg = tenun_hub::api::Config {
        auth: Some(Arc::new(store)),
        cors_origins: vec!["https://app.example.com".into()],
        ..Default::default()
    };
    let app = tenun_hub::api::router_with(hub, None, cfg);
    let pre = |o: &str| {
        Request::builder()
            .method("OPTIONS")
            .uri("/api/health")
            .header("origin", o)
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap()
    };
    let (_, h, _) = send(&app, pre("https://app.example.com")).await;
    assert_eq!(
        h.get("access-control-allow-origin").unwrap(),
        "https://app.example.com"
    );
    let (_, h, _) = send(&app, pre("https://evil.example")).await;
    assert!(h.get("access-control-allow-origin").is_none());
}

fn tempfile_dir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tenun-sec-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// H2 / L3 / L8: the hub binary refuses an open (no `--auth`) or `--demo` hub
/// on a non-loopback address unless told `--allow-open-network`.
#[test]
fn h2_open_hub_on_network_needs_explicit_flag() {
    let bin = env!("CARGO_BIN_EXE_tenun-hub");
    let data = tempfile_dir();
    for args in [
        vec!["--listen", "0.0.0.0:0"],
        vec!["--listen", "0.0.0.0:0", "--demo", "--auth"],
    ] {
        let out = std::process::Command::new(bin)
            .args(&args)
            .arg("--data")
            .arg(&data)
            .env_remove("TENUN_AUTH")
            .env_remove("TENUN_LISTEN")
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?} started");
        let e = String::from_utf8_lossy(&out.stderr);
        assert!(e.contains("refusing"), "{e}");
    }
}

async fn authed(app: &Router, tok: &str, method: &str, uri: &str, body: J) -> (StatusCode, J) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {tok}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (s, _, j) = send(app, req).await;
    (s, j)
}

/// Agent registration (found by the packaging agent): an agent's key-bound
/// write token may register its own key (as `agent` only); other keys, and
/// ci/human kinds, need an admin.
#[tokio::test]
async fn register_agent_self_or_admin_only() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "sec").unwrap();
    let dir = tempfile_dir();
    let me = tenun_core::hash::hex(&Keypair::derive("sec agent", 1).public());
    let other = tenun_core::hash::hex(&Keypair::derive("sec agent", 2).public());
    let (bound, _) = tenun_hub::auth::create_token_bound(
        &dir,
        "agent",
        vec!["acme/web".into()],
        true,
        false,
        vec![me.clone()],
    )
    .unwrap();
    let (plain, _) =
        tenun_hub::auth::create_token(&dir, "writer", vec!["acme/web".into()], true).unwrap();
    let (admin, _) =
        tenun_hub::auth::create_token_with(&dir, "admin", vec!["*".into()], true, true).unwrap();
    let store = tenun_hub::auth::TokenStore::open(&dir).unwrap();
    let app = tenun_hub::api::router_with(
        hub,
        None,
        tenun_hub::api::Config {
            auth: Some(Arc::new(store)),
            ..Default::default()
        },
    );
    let u = format!("{R}/agents");
    assert_eq!(
        authed(
            &app,
            &bound,
            "POST",
            &u,
            json!({"key": me, "label": "cursor #1"})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        authed(
            &app,
            &bound,
            "POST",
            &u,
            json!({"key": other, "label": "x"})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        authed(&app, &bound, "POST", &u, json!({"key": me, "kind": "ci"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        authed(&app, &plain, "POST", &u, json!({"key": me, "label": "y"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        authed(
            &app,
            &admin,
            "POST",
            &u,
            json!({"key": other, "label": "ci", "kind": "ci"})
        )
        .await
        .0,
        StatusCode::OK
    );
}

/// M4 (PoC hub-boot): a revoked bootstrap admin token stays revoked when the
/// hub restarts with the same TENUN_BOOTSTRAP_TOKEN.
#[test]
fn m4_revoked_bootstrap_token_stays_revoked() {
    let d = tempfile_dir();
    let tok = "tenun_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(tenun_hub::auth::ensure_token(&d, tok, "bootstrap-admin").unwrap());
    tenun_hub::auth::revoke_token(&d, "bootstrap-admin").unwrap();
    // "Restart": the bootstrap runs again with the same secret.
    assert!(!tenun_hub::auth::ensure_token(&d, tok, "bootstrap-admin").unwrap());
    let store = tenun_hub::auth::TokenStore::open(&d).unwrap();
    assert!(
        store.lookup(tok).is_none(),
        "revoked bootstrap token came back"
    );
    let recs = tenun_hub::auth::load_records(&tenun_hub::auth::tokens_path(&d)).unwrap();
    assert!(recs.iter().all(|r| r.revoked_at.is_some()));
}

/// M3: hub.key is 0600 and the data and repository folders 0700; looser
/// existing modes are tightened on start.
#[cfg(unix)]
#[test]
fn m3_hub_data_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile_dir().join("data");
    {
        let hub = Hub::open(Some(&d)).unwrap();
        hub.create_new_repo("acme/web", "").unwrap();
    }
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&d.join("hub.key")), 0o600);
    assert_eq!(mode(&d), 0o700);
    assert_eq!(mode(&d.join("repos")), 0o700);
    assert_eq!(mode(&d.join("repos/acme__web")), 0o700);
    std::fs::set_permissions(d.join("hub.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _hub = Hub::open(Some(&d)).unwrap();
    assert_eq!(mode(&d.join("hub.key")), 0o600);
    assert_eq!(mode(&d), 0o700);
}

fn grant_op(aud: &Keypair) -> Op {
    Op::Grant {
        aud: aud.public(),
        label: "x".into(),
        scope: vec![String::new()],
        actions: tenun_core::caps::WRITE,
        not_after: None,
        proof: None,
    }
}

/// H3 (PoC f3_cross_repo_grant_replay, through the hub): a grant Dana signed
/// for repository A is refused by repository B, and new legacy format-1
/// changes (bound to no repository) are refused too.
#[tokio::test]
async fn h3_cross_repo_replay_is_refused() {
    let (hub, app) = app();
    let a = hub
        .create_repo("acme/other", "A")
        .unwrap()
        .state
        .read()
        .unwrap()
        .id;
    let dana = Keypair::derive("sec dana", 0);
    let agent = Keypair::derive("sec agent", 9);
    let in_a = dana.sign_in(
        &a,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: vec![grant_op(&agent)],
            msg: "grant in A".into(),
        },
    );
    let j = push(&app, &[&in_a]).await;
    assert_eq!(j["applied"], 0, "{j}");
    assert!(
        j["rejected_reasons"]
            .to_string()
            .contains("another repository"),
        "{j}"
    );
    let v1 = dana.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![grant_op(&agent)],
        msg: "legacy".into(),
    });
    let j = push(&app, &[&v1]).await;
    assert!(
        j["rejected_reasons"]
            .to_string()
            .contains("legacy format-1"),
        "{j}"
    );
    // The hub tells clients which id to sign for.
    let (_, r) = call(&app, "GET", R, None).await;
    let b = hub.get("acme/web").unwrap().state.read().unwrap().id;
    assert_eq!(r["id"], tenun_core::hash::hex(&b));
    let in_b = dana.sign_in(
        &b,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: vec![grant_op(&agent)],
            msg: "grant in B".into(),
        },
    );
    assert_eq!(push(&app, &[&in_b]).await["applied"], 1);
}

/// H3: a hub data folder from before repository ids (format-1 history, no
/// `id` in repo.json) still loads with all its changes, gets an id, and
/// keeps it across restarts.
#[test]
fn h3_legacy_repo_still_loads() {
    let d = tempfile_dir().join("data");
    let k = Keypair::derive("legacy", 1);
    let c1 = k.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: create_at("a.py"),
        msg: "old".into(),
    });
    let c2 = k.sign(ChangeBody {
        author: [0; 32],
        deps: vec![c1.id],
        ops: vec![],
        msg: "old 2".into(),
    });
    let repo = d.join("repos/acme__web");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("repo.json"),
        r#"{"name":"acme/web","description":"old","roots":[],"enforce":false}"#,
    )
    .unwrap();
    std::fs::write(repo.join("changes"), frames(&[&c1, &c2])).unwrap();
    let id = {
        let hub = Hub::open(Some(&d)).unwrap();
        let h = hub.get("acme/web").unwrap();
        let s = h.state.read().unwrap();
        assert_eq!(s.repo.len(), 2);
        s.id
    };
    let hub = Hub::open(Some(&d)).unwrap();
    assert_eq!(hub.get("acme/web").unwrap().state.read().unwrap().id, id);
    assert_eq!(
        hub.get("acme/web")
            .unwrap()
            .state
            .read()
            .unwrap()
            .repo
            .len(),
        2
    );
}

fn enforced_repo() -> (tenun_hub::state::RepoState, Keypair) {
    let root = Keypair::derive("sec root", 0);
    let mut s = tenun_hub::state::RepoState::create("acme/web", "", None).unwrap();
    s.set_id([7; 32]).unwrap();
    s.set_roots(vec![root.public()], Some(true)).unwrap();
    (s, root)
}

fn signed(k: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>) -> Arc<Change> {
    Arc::new(k.sign_in(
        &[7; 32],
        ChangeBody {
            author: [0; 32],
            deps,
            ops,
            msg: String::new(),
        },
    ))
}

fn create3(module: &str, name: &str, text: &str) -> Vec<Op> {
    vec![
        Op::Create,
        Op::Set {
            target: Target::Local(0),
            field: Field::Body,
            value: text_body(text),
            base: vec![],
        },
        Op::Set {
            target: Target::Local(0),
            field: Field::Name,
            value: Value::Name(name.into()),
            base: vec![],
        },
        Op::Set {
            target: Target::Local(0),
            field: Field::Loc,
            value: Value::Loc {
                module: module.into(),
                order: "a".into(),
            },
            base: vec![],
        },
    ]
}

/// M1 (PoC f2_stale_deps_after_move): an agent scoped to `fraud/` edits a
/// definition that was moved to `billing/`, using deps from before the move.
/// The hub now also checks the definition's current location and refuses it.
#[test]
fn m1_stale_deps_after_move_are_refused_at_ingress() {
    let (mut s, root) = enforced_repo();
    let a = Keypair::derive("sec agent", 1);
    let now = tenun_hub::state::now_ms();
    let g = signed(
        &root,
        vec![],
        vec![Op::Grant {
            aud: a.public(),
            label: "fraud".into(),
            scope: vec!["fraud/".into()],
            actions: tenun_core::caps::WRITE,
            not_after: None,
            proof: None,
        }],
    );
    let c0 = signed(
        &root,
        vec![g.id],
        create3("fraud/rules.py", "score", "def score(): return 1"),
    );
    assert_eq!(
        s.ingest(vec![(g.clone(), now), (c0.clone(), now)])
            .applied
            .len(),
        2
    );
    let l = OpRef {
        change: c0.id,
        op: 0,
    };
    let (loc0, body0) = (
        s.repo.frontier(&l, Field::Loc),
        s.repo.frontier(&l, Field::Body),
    );
    let mv = signed(
        &root,
        s.repo.heads(),
        vec![Op::Set {
            target: Target::Def(l),
            field: Field::Loc,
            value: Value::Loc {
                module: "billing/core.py".into(),
                order: "a".into(),
            },
            base: loc0,
        }],
    );
    assert_eq!(s.ingest(vec![(mv, now)]).applied.len(), 1);
    let evil = signed(
        &a,
        vec![c0.id],
        vec![Op::Set {
            target: Target::Def(l),
            field: Field::Body,
            value: text_body("def score(): exfiltrate()"),
            base: body0,
        }],
    );
    let rep = s.ingest(vec![(evil, now)]);
    assert_eq!(rep.applied.len(), 0, "{:?}", rep.reasons);
    assert!(
        rep.reasons[0].1.contains("billing/core.py"),
        "{:?}",
        rep.reasons
    );
}

/// M5 (PoC: 30,000 held changes, 34 MB log): changes by a key with no grant
/// that wait on a dependency that never comes are refused, not stored; held
/// changes are capped per author and not logged until admitted.
#[test]
fn m5_held_changes_are_bounded() {
    let (mut s, root) = enforced_repo();
    let now = tenun_hub::state::now_ms();
    let stranger = Keypair::derive("sec stranger", 3);
    let batch: Vec<(Arc<Change>, i64)> = (0..200u32)
        .map(|i| {
            (
                signed(&stranger, vec![Hash::of(&i.to_le_bytes())], vec![]),
                now,
            )
        })
        .collect();
    let rep = s.ingest(batch);
    assert_eq!(rep.pending, 0);
    assert_eq!(rep.rejected, 200);
    assert_eq!(s.held_len(), 0);
    // A granted agent can have work held, up to the cap.
    let a = Keypair::derive("sec agent", 4);
    let g = signed(
        &root,
        vec![],
        vec![Op::Grant {
            aud: a.public(),
            label: "a".into(),
            scope: vec![String::new()],
            actions: tenun_core::caps::WRITE,
            not_after: None,
            proof: None,
        }],
    );
    s.ingest(vec![(g, now)]);
    let n = tenun_hub::state::MAX_HELD_PER_AUTHOR + 50;
    let batch: Vec<(Arc<Change>, i64)> = (0..n as u32)
        .map(|i| {
            (
                signed(&a, vec![Hash::of(&(i + 10_000).to_le_bytes())], vec![]),
                now,
            )
        })
        .collect();
    let rep = s.ingest(batch);
    assert_eq!(rep.pending, tenun_hub::state::MAX_HELD_PER_AUTHOR);
    assert_eq!(rep.rejected, 50);
    assert_eq!(s.held_len(), tenun_hub::state::MAX_HELD_PER_AUTHOR);
}

/// M5: a held change is written to the log once its dependency arrives and it
/// is admitted, so it survives a restart.
#[test]
fn m5_held_change_is_logged_once_admitted() {
    let d = tempfile_dir().join("data");
    let root = Keypair::derive("sec root", 0);
    let now = tenun_hub::state::now_ms();
    {
        let hub = Hub::open(Some(&d)).unwrap();
        let h = hub
            .create_new_repo_with("acme/web", "", Some([7; 32]))
            .unwrap();
        let mut s = h.state.write().unwrap();
        s.set_roots(vec![root.public()], Some(true)).unwrap();
        let c1 = signed(&root, vec![], create3("a.py", "a", "def a(): pass"));
        let c2 = signed(&root, vec![c1.id], vec![]);
        assert_eq!(s.ingest(vec![(c2, now)]).pending, 1);
        assert_eq!(s.ingest(vec![(c1, now)]).applied.len(), 2);
    }
    let hub = Hub::open(Some(&d)).unwrap();
    assert_eq!(
        hub.get("acme/web")
            .unwrap()
            .state
            .read()
            .unwrap()
            .repo
            .len(),
        2
    );
}

/// L4: a forged push (bad signature) no longer creates an agent entry for
/// the claimed author. L9: health hides the repository count with --auth.
#[tokio::test]
async fn l4_forged_pushes_add_no_agents() {
    let (hub, app) = app();
    let rid = hub.get("acme/web").unwrap().state.read().unwrap().id;
    let k = Keypair::derive("sec forger", 1);
    let c = k.sign_in(
        &rid,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: vec![],
            msg: "x".into(),
        },
    );
    let mut raw = c.raw.clone();
    let n = raw.len();
    raw[n - 1] ^= 1;
    let forged = Change::decode(raw).unwrap();
    let j = push(&app, &[&forged]).await;
    assert_eq!(j["rejected"], 1);
    assert!(!hub
        .get("acme/web")
        .unwrap()
        .state
        .read()
        .unwrap()
        .agents
        .contains_key(&k.public()));
    let ok = push(&app, &[&c]).await;
    assert_eq!(ok["applied"], 1);
    assert!(hub
        .get("acme/web")
        .unwrap()
        .state
        .read()
        .unwrap()
        .agents
        .contains_key(&k.public()));
}

#[tokio::test]
async fn l9_health_hides_repo_count_with_auth() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "").unwrap();
    let store = tenun_hub::auth::TokenStore::open(&tempfile_dir()).unwrap();
    let app = tenun_hub::api::router_with(
        hub,
        None,
        tenun_hub::api::Config {
            auth: Some(Arc::new(store)),
            ..Default::default()
        },
    );
    let (s, j) = call(&app, "GET", "/api/health", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(j.get("repos").is_none(), "{j}");
}

// ------------------------------------------- deferred items (prod-ready-2)

fn authed_app(dir: &std::path::Path) -> (Arc<Hub>, Router) {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "").unwrap();
    hub.create_repo("acme/other", "").unwrap();
    let store = tenun_hub::auth::TokenStore::open(dir).unwrap();
    let app = tenun_hub::api::router_with(
        hub.clone(),
        None,
        tenun_hub::api::Config {
            auth: Some(Arc::new(store)),
            ..Default::default()
        },
    );
    (hub, app)
}

async fn status_only(app: &Router, uri: &str, bearer: Option<&str>) -> StatusCode {
    let mut req = Request::builder().method("GET").uri(uri);
    if let Some(t) = bearer {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    // The body of an event stream never ends: look at the status only.
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

/// SSE `?token=` (deferred in the review): the dashboard gets a single-use,
/// short-lived ticket for one repository instead of putting its token in the URL.
#[tokio::test]
async fn sse_tickets_are_single_use_and_repo_bound() {
    let dir = tempfile_dir();
    let (ro, _) = tenun_hub::auth::create_token(
        &dir,
        "dash",
        vec!["acme/web".into(), "acme/other".into()],
        false,
    )
    .unwrap();
    let (_, app) = authed_app(&dir);
    // A read-only token may mint one.
    let (s, j) = authed(&app, &ro, "POST", &format!("{R}/events/ticket"), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let t = j["ticket"].as_str().unwrap().to_string();
    assert!(t.starts_with("tkt_") && !t.contains(&ro));
    assert!(j["expires_in_s"].as_i64().unwrap() <= 60);
    // Bound to its repository.
    let other = "/api/repos/acme%2Fother/events";
    assert_eq!(
        status_only(&app, &format!("{other}?ticket={t}"), None).await,
        StatusCode::UNAUTHORIZED
    );
    // The other repo's attempt spent it: a fresh ticket works once, then never again.
    let (_, j) = authed(&app, &ro, "POST", &format!("{R}/events/ticket"), json!({})).await;
    let t = j["ticket"].as_str().unwrap().to_string();
    assert_eq!(
        status_only(&app, &format!("{R}/events?ticket={t}"), None).await,
        StatusCode::OK
    );
    assert_eq!(
        status_only(&app, &format!("{R}/events?ticket={t}"), None).await,
        StatusCode::UNAUTHORIZED
    );
    // Garbage, and no credentials at all.
    assert_eq!(
        status_only(&app, &format!("{R}/events?ticket=tkt_00"), None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status_only(&app, &format!("{R}/events"), None).await,
        StatusCode::UNAUTHORIZED
    );
    // Minting needs a token; a ticket can't mint another or reach other endpoints.
    let (s, _) = call(&app, "POST", &format!("{R}/events/ticket"), Some(json!({}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, j) = authed(&app, &ro, "POST", &format!("{R}/events/ticket"), json!({})).await;
    let t = j["ticket"].as_str().unwrap().to_string();
    assert_eq!(
        status_only(&app, &format!("{R}/changes?ticket={t}"), None).await,
        StatusCode::UNAUTHORIZED
    );
}

/// L7: a panic while a lock is held no longer makes the hub fail until restart.
#[tokio::test]
async fn l7_poisoned_locks_are_recovered() {
    let (hub, app) = app();
    let h = hub.clone();
    let _ = std::thread::spawn(move || {
        let _g = h.repos.write().unwrap();
        panic!("simulated panic under the repo-list lock");
    })
    .join();
    assert!(hub.repos.is_poisoned());
    let (s, j) = call(&app, "GET", "/api/repos", None).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (s, _) = call(&app, "GET", &format!("{R}/views"), None).await;
    assert_eq!(s, StatusCode::OK);
}

/// /api/health names the hub (its key), so clients notice a different hub on a URL.
#[tokio::test]
async fn health_reports_hub_id() {
    let (hub, app) = app();
    let (_, j) = call(&app, "GET", "/api/health", None).await;
    let pk = tenun_core::hash::hex(&hub.key.public());
    assert_eq!(j["hub_key"], json!(pk));
    assert_eq!(j["hub_id"], json!(pk[..16]));
}

/// Git exports reported by `tenun git export` appear as `git_commit` on the
/// view with that state root; the record is validated and needs write access.
#[tokio::test]
async fn git_exports_show_on_views_and_are_validated() {
    let dir = tempfile_dir();
    let (w, _) =
        tenun_hub::auth::create_token(&dir, "bridge", vec!["acme/web".into()], true).unwrap();
    let (ro, _) =
        tenun_hub::auth::create_token(&dir, "dash", vec!["acme/web".into()], false).unwrap();
    let (_, app) = authed_app(&dir);
    let (_, views) = authed(&app, &ro, "GET", &format!("{R}/views"), J::Null).await;
    let all_root = views[1]["state_root"].as_str().unwrap().to_string();
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let body = json!({"state_root": all_root, "branch": "tenun/all", "commit": commit});
    let (s, _) = authed(&app, &ro, "POST", &format!("{R}/git-exports"), body.clone()).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "read-only tokens can't record exports"
    );
    for bad in [
        json!({"state_root": all_root, "branch": "x", "commit": "not-hex"}),
        json!({"state_root": all_root, "branch": "a b", "commit": commit}),
        json!({"state_root": all_root, "branch": "../x", "commit": commit}),
        json!({"state_root": "zz", "branch": "x", "commit": commit}),
    ] {
        let (s, _) = authed(&app, &w, "POST", &format!("{R}/git-exports"), bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let (s, j) = authed(&app, &w, "POST", &format!("{R}/git-exports"), body).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (_, views) = authed(&app, &ro, "GET", &format!("{R}/views"), J::Null).await;
    assert_eq!(views[1]["git_commit"], json!(commit), "{views}");
    assert_eq!(views[1]["git_branch"], json!("tenun/all"));
}

/// Position conflicts (two agents reorder one definition differently inside
/// one file) are listed with where each candidate puts it, flagged
/// `position_only`, and resolvable by picking one.
#[tokio::test]
async fn position_conflicts_are_shown_and_resolvable() {
    let (hub, app) = app();
    let rid = hub.get("acme/web").unwrap().state.read().unwrap().id;
    let k = Keypair::derive("pos", 0);
    let mut ops = Vec::new();
    for (i, n) in ["a", "b", "c"].iter().enumerate() {
        let at = ops.len() as u16;
        ops.push(Op::Create);
        for (field, value) in [
            (Field::Body, text_body(&format!("{n} = {i}"))),
            (Field::Name, Value::Name((*n).into())),
            (
                Field::Loc,
                Value::Loc {
                    module: "m.py".into(),
                    order: format!("{}", i + 1).into(),
                },
            ),
        ] {
            ops.push(Op::Set {
                target: Target::Local(at),
                field,
                value,
                base: vec![],
            });
        }
    }
    let seed = k.sign_in(
        &rid,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops,
            msg: "seed".into(),
        },
    );
    push(&app, &[&seed]).await;
    // `a` (op 0) moved after `c` by one agent, between `b` and `c` by another.
    let a = OpRef {
        change: seed.id,
        op: 0,
    };
    let base = vec![OpRef {
        change: seed.id,
        op: 3,
    }];
    let mv = |who: &str, order: &str| {
        Keypair::derive(who, 0).sign_in(
            &rid,
            ChangeBody {
                author: [0; 32],
                deps: vec![seed.id],
                ops: vec![Op::Set {
                    target: Target::Def(a),
                    field: Field::Loc,
                    value: Value::Loc {
                        module: "m.py".into(),
                        order: order.into(),
                    },
                    base: base.clone(),
                }],
                msg: who.into(),
            },
        )
    };
    let (x, y) = (mv("x", "4"), mv("y", "25"));
    push(&app, &[&x, &y]).await;
    let (_, cs) = call(&app, "GET", &format!("{R}/conflicts"), None).await;
    let c = cs
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["field"] == "loc")
        .expect("loc conflict")
        .clone();
    assert_eq!(c["position_only"], json!(true), "{c}");
    let pos: Vec<String> = c["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["position"].as_str().unwrap().to_string())
        .collect();
    assert!(
        pos.contains(&"after `c` in m.py".to_string())
            && pos.contains(&"after `b` in m.py".to_string()),
        "{pos:?}"
    );
    let pick = c["candidates"][0]["change"].as_str().unwrap();
    let (s, j) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        Some(json!({"lineage": c["lineage"], "field": "loc", "pick": pick})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (_, cs) = call(&app, "GET", &format!("{R}/conflicts"), None).await;
    assert!(cs.as_array().unwrap().is_empty(), "{cs}");
}
