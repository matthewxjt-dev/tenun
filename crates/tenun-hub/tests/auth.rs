//! v0.2: auth, repo creation, agent registration, durability.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::{ChangeBody, Keypair};
use tenun_hub::api::{router_with, Config};
use tenun_hub::auth::{self, TokenStore};
use tenun_hub::{router, Hub};
use tower::ServiceExt;

/// Repository id the test changes are signed for (format 2).
const RID: [u8; 32] = [7; 32];

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tenun-hub-{tag}-{}-{}",
        std::process::id(),
        tenun_hub::state::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn authed(dir: &Path, cfg: Config) -> (Arc<Hub>, Router) {
    let hub = Hub::open(Some(dir)).unwrap();
    let store = Arc::new(TokenStore::open(dir).unwrap());
    (
        hub.clone(),
        router_with(
            hub,
            None,
            Config {
                auth: Some(store),
                ..cfg
            },
        ),
    )
}

async fn call(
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
    let body = match body {
        Some(b) => Body::from(b.to_string()),
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(J::Null))
}

fn framed(cs: &[&tenun_core::Change]) -> Vec<u8> {
    let mut buf = Vec::new();
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    buf
}

async fn push(app: &Router, repo: &str, token: Option<&str>, buf: Vec<u8>) -> (StatusCode, J) {
    let mut req = Request::post(format!("/api/repos/{}/sync/push", repo.replace('/', "%2F")))
        .header("content-type", "application/octet-stream");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(buf)).unwrap())
        .await
        .unwrap();
    let s = resp.status();
    (
        s,
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap_or(J::Null),
    )
}

#[tokio::test]
async fn tokens_401_403_whoami_and_scopes() {
    let dir = tmpdir("auth");
    let (admin, _) = auth::create_token_with(&dir, "admin", vec!["*".into()], true, true).unwrap();
    let (reader, rrec) =
        auth::create_token(&dir, "reader", vec!["acme/web".into()], false).unwrap();
    let (owner, _) = auth::create_token(&dir, "acme-writer", vec!["acme/*".into()], true).unwrap();
    // Only hashes are stored.
    let file = std::fs::read_to_string(auth::tokens_path(&dir)).unwrap();
    assert!(!file.contains(&admin) && !file.contains(&reader));
    assert!(file.contains(&auth::hash_token(&admin)));

    let (_, app) = authed(&dir, Config::default());
    // Public endpoints.
    let (s, h) = call(&app, "GET", "/api/health", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["ok"], true);
    assert_eq!(h["auth"], true);
    assert!(
        h.get("repos").is_none(),
        "the repository count is not public with --auth (L9)"
    );
    assert!(h["uptime_s"].is_u64());
    assert_eq!(
        call(&app, "GET", "/api/benchmarks", None, None).await.0,
        StatusCode::OK
    );
    // 401: missing or bad token, JSON error body.
    let (s, e) = call(&app, "GET", "/api/repos", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(e["error"].is_string());
    assert_eq!(
        call(&app, "GET", "/api/whoami", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/api/repos", Some("tenun_nope"), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // Unknown endpoints are not an oracle without a token.
    assert_eq!(
        call(&app, "GET", "/api/nope", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    // whoami
    let (s, w) = call(&app, "GET", "/api/whoami", Some(&reader), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        w,
        json!({"label": "reader", "id": rrec.id, "repos": ["acme/web"], "write": false, "admin": false, "keys": [], "auth": true})
    );
    let (_, w) = call(&app, "GET", "/api/whoami", Some(&admin), None).await;
    assert_eq!(w["repos"], json!(["*"]));
    assert_eq!(w["write"], true);

    // Create: read-only → 403; out-of-scope → 403; invalid → 400; ok → 201; again → 409.
    let mk = |n: &str| Some(json!({"name": n, "description": "d"}));
    assert_eq!(
        call(&app, "POST", "/api/repos", Some(&reader), mk("acme/web"))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "POST", "/api/repos", Some(&owner), mk("other/web"))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    for bad in [
        "Acme/web",
        "acme",
        "acme/web/x",
        "-a/b",
        "a/",
        "/b",
        "a b/c",
        "a/b%",
    ] {
        let (s, e) = call(&app, "POST", "/api/repos", Some(&admin), mk(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {e}");
    }
    let (s, r) = call(&app, "POST", "/api/repos", Some(&owner), mk("acme/web")).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["name"], "acme/web");
    assert_eq!(r["changes"], 0);
    assert_eq!(
        call(&app, "POST", "/api/repos", Some(&admin), mk("acme/web"))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&app, "POST", "/api/repos", Some(&admin), mk("other/svc"))
            .await
            .0,
        StatusCode::CREATED
    );

    // Listing is filtered by scope; out-of-scope repos are 403 (existing or not).
    let (_, l) = call(&app, "GET", "/api/repos", Some(&reader), None).await;
    assert_eq!(
        l.as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["acme/web"]
    );
    let (_, l) = call(&app, "GET", "/api/repos", Some(&admin), None).await;
    assert_eq!(l.as_array().unwrap().len(), 2);
    assert_eq!(
        call(&app, "GET", "/api/repos/acme%2Fweb", Some(&reader), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "GET", "/api/repos/acme/web/tree", Some(&reader), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "GET", "/api/repos/other%2Fsvc", Some(&reader), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/repos/other/svc/changes",
            Some(&reader),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "GET", "/api/repos/ghost%2Frepo", Some(&reader), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "GET", "/api/repos/ghost%2Frepo", Some(&admin), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Writes need a write token; read-only sync (reconcile/pull) is allowed for readers.
    let key = "ab".repeat(32);
    let reg = Some(
        json!({"key": key, "label": "claude-code #1", "kind": "agent", "owner": "dana@acme.dev", "scope": "billing/**", "expires": null}),
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/repos/acme%2Fweb/agents",
            Some(&reader),
            reg.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/repos/acme%2Fweb/sync/pull",
            Some(&reader),
            Some(json!({"ids": []}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        push(&app, "acme/web", Some(&reader), vec![]).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        push(&app, "acme/web", None, vec![]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        push(&app, "acme/web", Some(&owner), vec![]).await.0,
        StatusCode::OK
    );
    // v0.3: agent metadata needs an admin token.
    let (s, e) = call(
        &app,
        "POST",
        "/api/repos/acme%2Fweb/agents",
        Some(&owner),
        reg.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert!(e["error"].as_str().unwrap().contains("admin"), "{e}");
    let (s, a) = call(
        &app,
        "POST",
        "/api/repos/acme%2Fweb/agents",
        Some(&admin),
        reg,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["label"], "claude-code #1");

    // SSE: a token in the URL is never accepted (review 2, L2); tickets are.
    let sse = |uri: String, tok: Option<String>| {
        let app = app.clone();
        async move {
            let mut req = Request::get(uri);
            if let Some(t) = tok {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
        }
    };
    assert_eq!(
        sse(format!("/api/repos/acme%2Fweb/events?token={reader}"), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let r = sse("/api/repos/acme%2Fweb/events".into(), Some(reader.clone())).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let mut body = r.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(String::from_utf8_lossy(&first).starts_with("event: stats"));
    assert_eq!(
        sse("/api/repos/acme%2Fweb/events".into(), Some(reader.clone()))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        sse("/api/repos/acme%2Fweb/events".into(), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sse("/api/repos/other%2Fsvc/events".into(), Some(reader.clone()))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sse(
            format!("/api/repos/acme%2Fweb/changes?token={reader}"),
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // Revocation applies to the running hub without restart.
    std::thread::sleep(std::time::Duration::from_millis(30));
    auth::revoke_token(&dir, "reader").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        call(&app, "GET", "/api/whoami", Some(&reader), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // ...and so does creation.
    let (late, _) = auth::create_token(&dir, "late", vec!["*".into()], false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        call(&app, "GET", "/api/whoami", Some(&late), None).await.0,
        StatusCode::OK
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn open_mode_is_unchanged() {
    let hub = Hub::open(None).unwrap();
    let app = router(hub, None);
    let (s, w) = call(&app, "GET", "/api/whoami", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(w["auth"], false);
    assert_eq!(w["write"], true);
    assert_eq!(
        call(&app, "GET", "/api/repos", None, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/repos",
            None,
            Some(json!({"name": "a/b"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    // A bogus bearer header is ignored without --auth.
    assert_eq!(
        call(&app, "GET", "/api/repos/a%2Fb", Some("junk"), None)
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn write_rate_limit_and_body_limit() {
    let dir = tmpdir("rate");
    let (t, _) = auth::create_token(&dir, "w", vec!["*".into()], true).unwrap();
    let (t2, _) = auth::create_token(&dir, "w2", vec!["*".into()], true).unwrap();
    let (_, app) = authed(
        &dir,
        Config {
            write_rate: 0.5,
            write_burst: 3.0,
            max_json_body: 4096,
            ..Config::default()
        },
    );
    for i in 0..3 {
        let (s, e) = call(
            &app,
            "POST",
            "/api/repos",
            Some(&t),
            Some(json!({"name": format!("r/n{i}")})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
    }
    let req = Request::post("/api/repos")
        .header("authorization", format!("Bearer {t}"))
        .body(Body::from(json!({"name": "r/n9"}).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key("retry-after"));
    // Reads are not limited; other tokens have their own bucket.
    assert_eq!(
        call(&app, "GET", "/api/repos", Some(&t), None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/repos",
            Some(&t2),
            Some(json!({"name": "r/other"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    // Body limit on JSON endpoints.
    let big = json!({"name": "r/big", "description": "x".repeat(10_000)});
    assert_eq!(
        call(&app, "POST", "/api/repos", Some(&t2), Some(big))
            .await
            .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn created_repos_and_agents_survive_restart() {
    let dir = tmpdir("persist");
    let k = Keypair::derive("persist", 7);
    let c1 = k.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: tenun_lang::import_module(
                &tenun_core::Repo::new(),
                "a.py",
                "def f(x):\n    return x\n",
            )
            .unwrap(),
            msg: "first".into(),
        },
    );
    let stranger = Keypair::derive("persist", 8);
    let c2 = stranger.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps: vec![c1.id],
            ops: vec![],
            msg: "second".into(),
        },
    );
    {
        let hub = Hub::open(Some(&dir)).unwrap();
        let app = router(hub, None);
        assert_eq!(call(&app, "POST", "/api/repos", None, Some(json!({"name": "acme/web", "description": "Web app", "id": tenun_core::hash::hex(&RID)}))).await.0, StatusCode::CREATED);
        let reg = json!({"key": tenun_core::hash::hex(&k.public()), "label": "claude-code #1", "kind": "agent", "owner": "dana@acme.dev", "scope": "web/**", "expires": 1900000000000i64});
        let (s, a) = call(
            &app,
            "POST",
            "/api/repos/acme%2Fweb/agents",
            None,
            Some(reg),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{a}");
        assert_eq!(a["owner"], "dana@acme.dev");
        // Upsert: updating keeps one entry.
        let reg2 = json!({"key": tenun_core::hash::hex(&k.public()), "label": "claude-code #1b", "kind": "ci"});
        let (_, a) = call(
            &app,
            "POST",
            "/api/repos/acme%2Fweb/agents",
            None,
            Some(reg2),
        )
        .await;
        assert_eq!(a["label"], "claude-code #1b");
        assert_eq!(a["kind"], "ci");
        assert_eq!(a["owner"], J::Null);
        // Validation.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/repos/acme%2Fweb/agents",
                None,
                Some(json!({"key": "zz"}))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/repos/acme%2Fweb/agents",
                None,
                Some(json!({"key": "ab".repeat(32), "kind": "robot"}))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/repos/nope%2Fnope/agents",
                None,
                Some(json!({"key": "ab".repeat(32)}))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let (s, r) = push(&app, "acme/web", None, framed(&[&c1, &c2])).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(r["applied"], 2, "{r}");
        // Unregistered keys still sync and get a placeholder label.
        let (_, ags) = call(&app, "GET", "/api/repos/acme%2Fweb/agents", None, None).await;
        let lbl = format!("key {}", &tenun_core::hash::hex(&stranger.public())[..8]);
        assert!(
            ags.as_array()
                .unwrap()
                .iter()
                .any(|a| a["label"] == lbl.as_str() && a["kind"] == "agent"),
            "{ags}"
        );
    }
    let hub = Hub::open(Some(&dir)).unwrap();
    let app = router(hub, None);
    let (_, l) = call(&app, "GET", "/api/repos", None, None).await;
    assert_eq!(l[0]["name"], "acme/web");
    assert_eq!(l[0]["description"], "Web app");
    assert_eq!(l[0]["changes"], 2);
    let (_, ags) = call(&app, "GET", "/api/repos/acme%2Fweb/agents", None, None).await;
    let me = ags
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == tenun_core::hash::hex(&k.public()).as_str())
        .unwrap()
        .clone();
    assert_eq!(me["label"], "claude-code #1b");
    assert_eq!(me["kind"], "ci");
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/repos",
            None,
            Some(json!({"name": "acme/web"}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn torn_trailing_record_is_truncated_on_startup() {
    let dir = tmpdir("torn");
    let k = Keypair::derive("torn", 1);
    let c1 = k.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: tenun_lang::import_module(
                &tenun_core::Repo::new(),
                "a.py",
                "def f(x):\n    return x\n",
            )
            .unwrap(),
            msg: "first".into(),
        },
    );
    let c2 = k.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps: vec![c1.id],
            ops: vec![],
            msg: "second".into(),
        },
    );
    let c3 = k.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps: vec![c2.id],
            ops: vec![],
            msg: "third".into(),
        },
    );
    let repo_dir;
    {
        let hub = Hub::open(Some(&dir)).unwrap();
        let app = router(hub, None);
        call(
            &app,
            "POST",
            "/api/repos",
            None,
            Some(json!({"name": "acme/web", "id": tenun_core::hash::hex(&RID)})),
        )
        .await;
        assert_eq!(
            push(&app, "acme/web", None, framed(&[&c1, &c2])).await.1["applied"],
            2
        );
        repo_dir = dir.join("repos").join("acme__web");
    }
    // Simulate a crash mid-append: half of c3's frame, and half a times line.
    let log = repo_dir.join("changes");
    let good_len = std::fs::metadata(&log).unwrap().len();
    let f3 = framed(&[&c3]);
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(&f3[..f3.len() / 2])
        .unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(repo_dir.join("times"))
        .unwrap()
        .write_all(b"1e0011")
        .unwrap();

    let hub = Hub::open(Some(&dir)).expect("hub must start despite a torn trailing record");
    assert_eq!(std::fs::metadata(&log).unwrap().len(), good_len);
    assert!(std::fs::read(repo_dir.join("times"))
        .unwrap()
        .ends_with(b"\n"));
    let app = router(hub, None);
    let (_, r) = call(&app, "GET", "/api/repos/acme%2Fweb", None, None).await;
    assert_eq!(r["changes"], 2);
    // Appending after recovery works and survives another restart.
    assert_eq!(
        push(&app, "acme/web", None, framed(&[&c3])).await.1["applied"],
        1
    );
    drop(app);
    let hub = Hub::open(Some(&dir)).unwrap();
    let s = hub.get("acme/web").unwrap();
    let s = s.state.read().unwrap();
    assert_eq!(s.repo.len(), 3);
    assert_eq!(s.order().len(), 3);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bootstrap_token_and_revoke_by_id() {
    let dir = tmpdir("boot");
    assert!(auth::ensure_token(&dir, "tenun_secret_from_sm", "bootstrap-admin").unwrap());
    assert!(!auth::ensure_token(&dir, "tenun_secret_from_sm", "bootstrap-admin").unwrap());
    let store = TokenStore::open(&dir).unwrap();
    let r = store.lookup("tenun_secret_from_sm").unwrap();
    assert!(r.write && r.all_repos());
    assert!(auth::revoke_token(&dir, "nope").is_err());
    let hit = auth::revoke_token(&dir, &r.id[..8]).unwrap();
    assert_eq!(hit.len(), 1);
    assert!(TokenStore::open(&dir)
        .unwrap()
        .lookup("tenun_secret_from_sm")
        .is_none());
    assert!(auth::create_token(&dir, "x", vec![], false).is_err());
    assert!(auth::create_token(&dir, "x", vec!["Bad Repo".into()], false).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
