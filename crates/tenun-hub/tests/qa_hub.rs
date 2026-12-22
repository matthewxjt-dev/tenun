//! QA regression tests for the hub (docs/qa/REPORT.md): durability across a
//! restart, concurrent pushes, malformed requests, key-bound tokens, and
//! confirmed bugs (marked `#[ignore = "bug: ..."]` until fixed).

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::caps::WRITE;
use tenun_core::hash::hex;
use tenun_core::{Change, ChangeBody, ChangeId, Keypair, Op, OpRef, Repo};
use tenun_hub::api::{router_with, Config};
use tenun_hub::auth::{self, TokenStore};
use tenun_hub::{router, Hub};
use tower::ServiceExt;

/// Repository id the test changes are signed for (format 2).
const RID: [u8; 32] = [7; 32];

const R: &str = "/api/repos/acme%2Fweb";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tenun-qa-hub-{tag}-{}-{}",
        std::process::id(),
        tenun_hub::state::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    ctype: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", ctype);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let s = resp.status();
    (
        s,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<J>,
) -> (StatusCode, J) {
    let b = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let (s, bytes) = send(app, method, uri, token, "application/json", b).await;
    (s, serde_json::from_slice(&bytes).unwrap_or(J::Null))
}

fn framed(cs: &[&Arc<Change>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    buf
}

async fn push(app: &Router, token: Option<&str>, cs: &[&Arc<Change>]) -> (StatusCode, J) {
    let (s, b) = send(
        app,
        "POST",
        &format!("{R}/sync/push"),
        token,
        "application/octet-stream",
        framed(cs),
    )
    .await;
    (s, serde_json::from_slice(&b).unwrap_or(J::Null))
}

fn sign(k: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>, msg: &str) -> Arc<Change> {
    Arc::new(k.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps,
            ops,
            msg: msg.into(),
        },
    ))
}

/// A change that brings `repo` to `src` for `path` (like `tenun commit`).
fn edit(k: &Keypair, repo: &Repo, path: &str, src: &str) -> Arc<Change> {
    sign(
        k,
        repo.heads(),
        tenun_lang::import_module(repo, path, src).unwrap(),
        &format!("edit {path}"),
    )
}

fn grant(issuer: &Keypair, aud: &Keypair, scope: &[&str], actions: u8) -> Arc<Change> {
    let op = Op::Grant {
        aud: aud.public(),
        label: "qa".into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        actions,
        not_after: None,
        proof: None,
    };
    sign(issuer, vec![], vec![op], "grant")
}

fn open_app(dir: &std::path::Path) -> (Arc<Hub>, Router) {
    let hub = Hub::open(Some(dir)).unwrap();
    let app = router(hub.clone(), None);
    (hub, app)
}

/// Journey: a hub with roots, grants, an accepted change and a rejected one is
/// restarted; the change set, state root, grants and rejection log survive.
#[tokio::test]
async fn qa_restart_preserves_state_grants_and_rejections() {
    let dir = tmpdir("restart");
    let root = Keypair::derive("qa-restart", 0);
    let agent = Keypair::derive("qa-restart", 1);
    let before = {
        let (hub, app) = open_app(&dir);
        hub.create_repo("acme/web", "qa")
            .unwrap()
            .state
            .write()
            .unwrap()
            .set_id(RID)
            .unwrap();
        let (s, _) = call(
            &app,
            "POST",
            &format!("{R}/roots"),
            None,
            Some(json!({"roots": [hex(&root.public())]})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let g = grant(&root, &agent, &["app/"], WRITE);
        let mut local = Repo::new();
        local.insert(g.clone());
        let ok = edit(&agent, &local, "app/a.py", "def a():\n    return 1\n");
        local.insert(ok.clone());
        let bad = edit(&agent, &local, "lib/b.py", "def b():\n    return 2\n");
        let (s, r) = push(&app, None, &[&g, &ok, &bad]).await;
        assert_eq!(s, StatusCode::OK, "{r}");
        assert_eq!(
            (r["applied"].as_u64(), r["rejected"].as_u64()),
            (Some(2), Some(1)),
            "{r}"
        );
        let (_, sum) = call(&app, "GET", R, None, None).await;
        let (_, grants) = call(&app, "GET", &format!("{R}/grants"), None, None).await;
        let (_, rej) = call(&app, "GET", &format!("{R}/rejections"), None, None).await;
        (sum, grants, rej)
    };
    let (_hub, app) = open_app(&dir);
    let (_, sum) = call(&app, "GET", R, None, None).await;
    let (_, grants) = call(&app, "GET", &format!("{R}/grants"), None, None).await;
    let (_, rej) = call(&app, "GET", &format!("{R}/rejections"), None, None).await;
    for k in [
        "changes",
        "state_root",
        "set_digest",
        "rejected",
        "roots",
        "enforce",
        "definitions",
    ] {
        assert_eq!(
            sum[k], before.0[k],
            "summary field {k} changed across restart"
        );
    }
    assert_eq!(
        grants.as_array().map(|a| a.len()),
        before.1.as_array().map(|a| a.len())
    );
    assert_eq!(grants[0]["status"], "valid");
    assert_eq!(rej.as_array().unwrap().len(), 1);
    assert_eq!(rej, before.2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Journey: many agents push at the same time; the hub ends with every change
/// and the same set digest as a replica that has them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_concurrent_pushes_converge() {
    let dir = tmpdir("conc");
    let (hub, app) = open_app(&dir);
    hub.create_repo("acme/web", "qa")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let base_k = Keypair::derive("qa-conc", 999);
    let base = edit(
        &base_k,
        &Repo::new(),
        "app/shared.py",
        "def shared():\n    return 0\n",
    );
    assert_eq!(push(&app, None, &[&base]).await.0, StatusCode::OK);
    let mut base_repo = Repo::new();
    base_repo.insert(base.clone());
    let mut all = vec![base.clone()];
    let mut tasks = Vec::new();
    for i in 0..32u32 {
        let k = Keypair::derive("qa-conc", i as u64);
        // Each agent adds its own module and edits the shared definition (a 32-way conflict).
        let a = edit(
            &k,
            &base_repo,
            &format!("app/m{i}.py"),
            &format!("def f{i}():\n    return {i}\n"),
        );
        let b = edit(
            &k,
            &base_repo,
            "app/shared.py",
            &format!("def shared():\n    return {}\n", i + 1),
        );
        all.push(a.clone());
        all.push(b.clone());
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            // Push twice, in two orders, to also exercise duplicates under contention.
            let r1 = push(&app, None, &[&b, &a]).await;
            let r2 = push(&app, None, &[&a, &b]).await;
            (r1, r2)
        }));
    }
    for t in tasks {
        let ((s1, r1), (s2, r2)) = t.await.unwrap();
        assert_eq!(s1, StatusCode::OK, "{r1}");
        assert_eq!(s2, StatusCode::OK, "{r2}");
        assert_eq!(r2["duplicate"].as_u64(), Some(2), "{r2}");
    }
    let mut expect = Repo::new();
    expect.insert_all(&all);
    let (_, sum) = call(&app, "GET", R, None, None).await;
    assert_eq!(sum["changes"].as_u64(), Some(all.len() as u64));
    assert_eq!(
        sum["set_digest"].as_str().unwrap(),
        expect.set_digest().to_hex()
    );
    assert_eq!(
        sum["state_root"].as_str().unwrap(),
        expect.state_root().to_hex()
    );
    assert_eq!(sum["conflicts"].as_u64(), Some(1));
    let (_, cs) = call(&app, "GET", &format!("{R}/conflicts"), None, None).await;
    assert_eq!(cs[0]["candidates"].as_array().unwrap().len(), 32);
    // And it survives a restart.
    drop(app);
    drop(hub);
    let (_h, app) = open_app(&dir);
    let (_, sum2) = call(&app, "GET", R, None, None).await;
    assert_eq!(sum2["set_digest"], sum["set_digest"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Malformed requests get a 4xx with a JSON `{error}` and never a 5xx; the hub keeps working.
#[tokio::test]
async fn qa_malformed_requests_are_rejected_cleanly() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "qa")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router(hub, None);
    let j = "application/json";
    let o = "application/octet-stream";
    let cases: Vec<(&str, String, &str, Vec<u8>)> = vec![
        ("POST", format!("{R}/sync/push"), o, b"garbage!!".to_vec()),
        (
            "POST",
            format!("{R}/sync/push"),
            o,
            vec![0xff, 0xff, 0xff, 0x7f, 1, 2, 3],
        ),
        ("POST", format!("{R}/sync/push"), o, vec![5, 0, 0, 0, b'a']),
        (
            "POST",
            format!("{R}/sync/reconcile"),
            j,
            br#"{"msg":"!!!"}"#.to_vec(),
        ),
        (
            "POST",
            format!("{R}/sync/reconcile"),
            j,
            br#"{"msg":""}"#.to_vec(),
        ),
        (
            "POST",
            format!("{R}/sync/reconcile"),
            j,
            br#"{"msg":5}"#.to_vec(),
        ),
        ("POST", format!("{R}/sync/reconcile"), j, b"{".to_vec()),
        (
            "POST",
            format!("{R}/conflicts/resolve"),
            j,
            br#"{"lineage":"nope","field":"body","pick":"x"}"#.to_vec(),
        ),
        (
            "POST",
            format!("{R}/conflicts/resolve"),
            j,
            format!(
                r#"{{"lineage":"{}:0","field":"body","text":"def x(): pass"}}"#,
                ChangeId::from_hex(&format!("1e{}", "0".repeat(64)))
                    .unwrap()
                    .to_hex()
            )
            .into_bytes(),
        ),
        ("POST", format!("{R}/conflicts/resolve"), j, b"[]".to_vec()),
        (
            "POST",
            "/api/repos".into(),
            j,
            br#"{"name":"../../etc"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/repos".into(),
            j,
            br#"{"name":"Acme/Web"}"#.to_vec(),
        ),
        (
            "POST",
            format!("{R}/agents"),
            j,
            br#"{"key":"abc","label":"x","kind":"agent"}"#.to_vec(),
        ),
        (
            "POST",
            format!("{R}/agents"),
            j,
            format!(r#"{{"key":"{}","label":"x","kind":"god"}}"#, "a".repeat(64)).into_bytes(),
        ),
        ("POST", format!("{R}/agents/zzzz/revoke"), j, vec![]),
        (
            "POST",
            format!("{R}/roots"),
            j,
            br#"{"roots":["xyz"]}"#.to_vec(),
        ),
        ("GET", format!("{R}/changes?limit=-1"), j, vec![]),
        ("GET", format!("{R}/changes?before=zz"), j, vec![]),
        ("GET", format!("{R}/changes/zz"), j, vec![]),
        ("GET", format!("{R}/defs/zz"), j, vec![]),
        ("GET", format!("{R}/file?path=../../hub.key"), j, vec![]),
        ("GET", "/api/repos/no%2Fpe".into(), j, vec![]),
    ];
    for (m, uri, ct, body) in cases {
        let (s, b) = send(&app, m, &uri, None, ct, body.clone()).await;
        assert!(
            s.is_client_error(),
            "{m} {uri} {:?}: status {s}, body {}",
            String::from_utf8_lossy(&body),
            String::from_utf8_lossy(&b)
        );
        let v: J = serde_json::from_slice(&b).unwrap_or_else(|_| {
            panic!(
                "{m} {uri}: non-JSON error body {}",
                String::from_utf8_lossy(&b)
            )
        });
        assert!(v["error"].is_string(), "{m} {uri}: {v}");
    }
    let (s, _) = call(&app, "GET", "/api/health", None, None).await;
    assert_eq!(s, StatusCode::OK);
}

/// Journey: `tenun-hub token create --key` binds a write token to signing keys.
#[tokio::test]
async fn qa_key_bound_token_rejects_other_keys_and_resolve() {
    let dir = tmpdir("bound");
    let alice = Keypair::derive("qa-bound", 0);
    let bob = Keypair::derive("qa-bound", 1);
    let (tok, rec) = auth::create_token_bound(
        &dir,
        "alice",
        vec!["acme/web".into()],
        true,
        false,
        vec![hex(&alice.public()).to_uppercase()],
    )
    .unwrap();
    assert_eq!(
        rec.keys,
        vec![hex(&alice.public())],
        "keys are normalized to lowercase"
    );
    assert!(
        auth::create_token_bound(
            &dir,
            "x",
            vec!["*".into()],
            false,
            false,
            vec![hex(&alice.public())]
        )
        .is_err(),
        "--key without --write"
    );
    assert!(
        auth::create_token_bound(&dir, "x", vec!["*".into()], true, false, vec!["abc".into()])
            .is_err(),
        "short key"
    );
    let hub = Hub::open(Some(&dir)).unwrap();
    hub.create_repo("acme/web", "qa")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router_with(
        hub,
        None,
        Config {
            auth: Some(Arc::new(TokenStore::open(&dir).unwrap())),
            ..Config::default()
        },
    );

    let (_, who) = call(&app, "GET", "/api/whoami", Some(&tok), None).await;
    assert_eq!(who["keys"], json!([hex(&alice.public())]));
    let a = edit(&alice, &Repo::new(), "a.py", "def a():\n    return 1\n");
    let b = edit(&bob, &Repo::new(), "b.py", "def b():\n    return 1\n");
    let (s, r) = push(&app, Some(&tok), &[&a, &b]).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (r["applied"].as_u64(), r["rejected"].as_u64()),
        (Some(1), Some(1)),
        "{r}"
    );
    let why = r["rejected_reasons"][0]["reason"].as_str().unwrap();
    assert!(why.contains("is not bound to key"), "{why}");
    assert_eq!(
        r["rejected_reasons"][0]["change"].as_str(),
        Some(b.id.to_hex().as_str())
    );
    // Re-pushing alice's change counts as a duplicate, not a rejection.
    let (_, r) = push(&app, Some(&tok), &[&a]).await;
    assert_eq!(
        (r["duplicate"].as_u64(), r["rejected"].as_u64()),
        (Some(1), Some(0)),
        "{r}"
    );
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        Some(&tok),
        Some(json!({"lineage":"x:0","field":"body","pick":"x"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    let (s, _) = call(&app, "GET", "/api/whoami", Some("tenun_wrong"), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The hub signs UI resolutions with `deps = heads`. With more than 1024 heads
/// (1025 agents editing one definition concurrently, normal for a fleet) that
/// change exceeds the decoder's MAX_DEPS: it is accepted in memory and written
/// to the log, and the repository can no longer be loaded after a restart.
#[tokio::test]
async fn bug_resolve_with_over_1024_heads_bricks_repo_on_restart() {
    let dir = tmpdir("heads");
    {
        let (hub, app) = open_app(&dir);
        hub.create_repo("acme/web", "qa")
            .unwrap()
            .state
            .write()
            .unwrap()
            .set_id(RID)
            .unwrap();
        let k0 = Keypair::derive("qa-heads", 0);
        let base = edit(&k0, &Repo::new(), "app/x.py", "def x():\n    return 0\n");
        let mut base_repo = Repo::new();
        base_repo.insert(base.clone());
        let mut batch = vec![base.clone()];
        for i in 1..=1100u32 {
            let k = Keypair::derive("qa-heads", i as u64);
            batch.push(edit(
                &k,
                &base_repo,
                "app/x.py",
                &format!("def x():\n    return {i}\n"),
            ));
        }
        let refs: Vec<&Arc<Change>> = batch.iter().collect();
        let (s, r) = push(&app, None, &refs).await;
        assert_eq!(s, StatusCode::OK, "{r}");
        let (_, sum) = call(&app, "GET", R, None, None).await;
        assert!(sum["heads"].as_u64().unwrap() > 1024, "{}", sum["heads"]);
        let (_, cs) = call(&app, "GET", &format!("{R}/conflicts"), None, None).await;
        let lineage = cs[0]["lineage"].as_str().unwrap().to_string();
        let pick = cs[0]["candidates"][0]["change"]
            .as_str()
            .unwrap()
            .to_string();
        let (s, r) = call(
            &app,
            "POST",
            &format!("{R}/conflicts/resolve"),
            None,
            Some(json!({"lineage": lineage, "field": "body", "pick": pick})),
        )
        .await;
        // Either refuse cleanly now, or succeed in a way that survives a restart.
        assert!(s == StatusCode::OK || s.is_client_error(), "{s} {r}");
    }
    let reopened = Hub::open(Some(&dir));
    assert!(
        reopened.is_ok(),
        "hub cannot load its own data after the resolve: {:?}",
        reopened.err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Bodies over the 1 MiB limit answer 413 with plain text, not `{error}`.
#[tokio::test]
#[ignore = "bug: 413 from DefaultBodyLimit is plain text 'Failed to buffer the request body', not {error} JSON (api.rs router_with)"]
async fn bug_body_limit_error_is_not_json() {
    let hub = Hub::open(None).unwrap();
    let app = router(hub, None);
    let big = format!(
        r#"{{"name":"a/b","description":"{}"}}"#,
        "x".repeat(2 << 20)
    );
    let (s, b) = send(
        &app,
        "POST",
        "/api/repos",
        None,
        "application/json",
        big.into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let v: J = serde_json::from_slice(&b).unwrap_or(J::Null);
    assert!(
        v["error"].is_string(),
        "body: {}",
        String::from_utf8_lossy(&b)
    );
}

/// A rejected change stays in the agent's replica; the agent's next, in-scope
/// change depends on it and is rejected too, forever ("depends on rejected change").
/// This reproduces the hub half; the CLI has no command to drop the rejected change.
#[tokio::test]
async fn qa_rejected_change_strands_dependents_at_ingress() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "qa")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router(hub, None);
    let root = Keypair::derive("qa-strand", 0);
    let agent = Keypair::derive("qa-strand", 1);
    let (s, _) = call(
        &app,
        "POST",
        &format!("{R}/roots"),
        None,
        Some(json!({"roots": [hex(&root.public())]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let g = grant(&root, &agent, &["lib/"], WRITE);
    let mut local = Repo::new();
    local.insert(g.clone());
    let out_of_scope = edit(&agent, &local, "app/pay.py", "def pay():\n    return 1\n");
    local.insert(out_of_scope.clone());
    let in_scope = edit(&agent, &local, "lib/u.py", "def u():\n    return 1\n");
    let (_, r) = push(&app, None, &[&g, &out_of_scope, &in_scope]).await;
    assert_eq!(r["rejected"].as_u64(), Some(2), "{r}");
    let reasons: Vec<&str> = r["rejected_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["reason"].as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|x| x.starts_with("depends on rejected change")),
        "{reasons:?}"
    );
    let _ = OpRef {
        change: g.id,
        op: 0,
    };
}

/// An undecodable frame is counted as rejected with `change: null`.
#[tokio::test]
async fn qa_undecodable_frame_is_reported() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "qa")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router(hub, None);
    let (s, b) = send(
        &app,
        "POST",
        &format!("{R}/sync/push"),
        None,
        "application/octet-stream",
        vec![8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: J = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["rejected"], 1);
    assert!(v["rejected_reasons"][0]["change"].is_null(), "{v}");
}
