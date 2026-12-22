//! The hosted hub's router, on MemStore: the
//! CDN origin check, Lambda-sized request and reply limits, staged pushes,
//! partial pulls, health fields, and every self-hosted check still in place.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::Router;
use common::*;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::hash::hex;
use tenun_hub::api::router_with;
use tenun_hub::hosted;
use tenun_hub::store::mem::MemStore;
use tenun_hub::store::LogStore;
use tenun_hub::Hub;
use tower::ServiceExt;

const SECRET: &str = "cdn-origin-secret-for-tests";

struct Hosted {
    store: Arc<MemStore>,
    app: Router,
    admin: String,
    reader: String,
}

fn hosted_app() -> Hosted {
    let store = MemStore::new();
    let t = store.tokens();
    let (admin, _) = t
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let (reader, _) = t
        .create("reader", vec![NAME.into()], false, false, vec![])
        .unwrap();
    let hub = Hub::open_store(store.clone()).unwrap();
    let app = hosted::require_origin(router_with(hub, None, hosted::config(t)), SECRET.into());
    Hosted {
        store,
        app,
        admin,
        reader,
    }
}

async fn req(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    origin: bool,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (u16, J, axum::http::HeaderMap, Vec<u8>) {
    let mut r = Request::builder().method(method).uri(uri);
    if origin {
        r = r.header(hosted::ORIGIN_HEADER, SECRET);
    }
    if let Some(t) = token {
        r = r.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(r.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let s = resp.status().as_u16();
    let h = resp.headers().clone();
    let b = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (s, serde_json::from_slice(&b).unwrap_or(J::Null), h, b)
}

async fn setup(h: &Hosted) {
    let (s, j, _, _) = req(
        &h.app,
        "POST",
        "/api/repos",
        Some(&h.admin),
        true,
        &[],
        json!({"name": NAME, "id": hex(&RID)})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(s, 201, "{j}");
}

/// A change with a large text file (a module of `kb` KiB).
fn big_change(k: &tenun_core::Keypair, path: &str, kb: usize) -> Arc<tenun_core::Change> {
    let mut src = String::new();
    let mut i = 0;
    while src.len() < kb * 1024 {
        src.push_str(&format!(
            "line {i} of a large text file, padding padding padding padding\n"
        ));
        i += 1;
    }
    let ops = tenun_lang::import_module(&tenun_core::Repo::new(), path, &src).unwrap();
    sign(k, vec![], ops, "big")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_must_come_through_the_cdn() {
    let h = hosted_app();
    let (s, j, _, _) = req(&h.app, "GET", "/api/health", None, false, &[], vec![]).await;
    assert_eq!(s, 403, "{j}");
    let (s, _, _, _) = req(
        &h.app,
        "GET",
        "/api/health",
        None,
        false,
        &[(hosted::ORIGIN_HEADER, "wrong")],
        vec![],
    )
    .await;
    assert_eq!(s, 403);
    let (s, j, hd, _) = req(&h.app, "GET", "/api/health", None, true, &[], vec![]).await;
    assert_eq!(s, 200);
    assert_eq!(j["live"], "poll");
    assert_eq!(j["max_body"], hosted::MAX_PUSH_BODY);
    assert_eq!(j["max_pull"], hosted::MAX_PULL_REPLY);
    assert_eq!(j["staged"], true);
    assert_eq!(j["auth"], true);
    assert!(
        j.get("repos").is_none(),
        "the repository count stays private with auth (L9)"
    );
    assert_eq!(hd["cache-control"], "no-store");
    assert!(hd.contains_key("content-security-policy"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_and_scopes_hold_on_the_hosted_hub() {
    let h = hosted_app();
    setup(&h).await;
    let (s, _, _, _) = req(&h.app, "GET", R, None, true, &[], vec![]).await;
    assert_eq!(s, 401);
    let (s, _, _, _) = req(&h.app, "GET", R, Some("tenun_bogus"), true, &[], vec![]).await;
    assert_eq!(s, 401);
    let (s, _, _, _) = req(&h.app, "GET", R, Some(&h.reader), true, &[], vec![]).await;
    assert_eq!(s, 200);
    let (s, _, _, _) = req(
        &h.app,
        "GET",
        "/api/repos/acme%2Fother",
        Some(&h.reader),
        true,
        &[],
        vec![],
    )
    .await;
    assert_eq!(
        s, 403,
        "out-of-scope repos answer 403 whether or not they exist"
    );
    let f = Fleet::new();
    let g = grant(
        &f.root,
        &f.agents[0],
        "a",
        &["svc0/"],
        tenun_core::caps::WRITE,
    );
    let (s, _, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/push"),
        Some(&h.reader),
        true,
        &[],
        framed(&[g]),
    )
    .await;
    assert_eq!(s, 403, "read-only tokens cannot push");
    let (s, _, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/roots"),
        Some(&h.reader),
        true,
        &[],
        json!({"roots": []}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 403);
    // A revoked token stops working (here at once: this copy revoked it).
    let t = h.store.tokens();
    let (tok, rec) = t
        .create("tmp", vec!["*".into()], false, false, vec![])
        .unwrap();
    assert_eq!(
        req(&h.app, "GET", R, Some(&tok), true, &[], vec![]).await.0,
        200
    );
    t.revoke(&rec.id).unwrap();
    assert_eq!(
        req(&h.app, "GET", R, Some(&tok), true, &[], vec![]).await.0,
        401
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_pushes_get_a_json_413_and_go_through_a_staged_upload() {
    let h = hosted_app();
    setup(&h).await;
    let f = Fleet::new();
    // 5 MiB in one request: over the Lambda-sized limit.
    let big = big_change(&f.root, "docs/big.txt", 5 * 1024);
    let body = framed(std::slice::from_ref(&big));
    assert!(body.len() > hosted::MAX_PUSH_BODY);
    let (s, j, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/push"),
        Some(&h.admin),
        true,
        &[],
        body.clone(),
    )
    .await;
    assert_eq!(s, 413, "{j}");
    assert!(j["error"].as_str().unwrap().contains("too large"), "{j}");
    // Staged: ask for an upload, PUT the bytes there, push by key.
    let (s, up, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/upload"),
        Some(&h.admin),
        true,
        &[],
        json!({"size": body.len()}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 200, "{up}");
    let key = up["key"].as_str().unwrap().to_string();
    assert!(key.starts_with("stage/acme__fleet/"), "{key}");
    assert_eq!(up["method"], "PUT");
    h.store.stage(&key, &body);
    let (s, j, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/push"),
        Some(&h.admin),
        true,
        &[("x-tenun-staged", &key)],
        vec![],
    )
    .await;
    assert_eq!(s, 200, "{j}");
    assert_eq!(j["applied"], 1, "{j}");
    assert!(
        h.store.get_blob(&key).unwrap().is_none(),
        "staged uploads are deleted after use"
    );
    // Keys the hub did not issue for this repository are refused.
    for bad in [
        "stage/acme__other/".to_string() + &"a".repeat(64),
        "repos/acme__fleet/seg/x.seg".into(),
        key.clone() + "x",
    ] {
        let (s, j, _, _) = req(
            &h.app,
            "POST",
            &format!("{R}/sync/push"),
            Some(&h.admin),
            true,
            &[("x-tenun-staged", &bad)],
            vec![],
        )
        .await;
        assert_eq!(s, 400, "{bad}: {j}");
    }
    // Used once: the same key again is gone.
    let (s, _, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/push"),
        Some(&h.admin),
        true,
        &[("x-tenun-staged", &key)],
        vec![],
    )
    .await;
    assert_eq!(s, 404);
    // Upload sizes are bounded.
    let (s, _, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/upload"),
        Some(&h.admin),
        true,
        &[],
        json!({"size": 65 << 20}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 413);
    // Read-only tokens cannot stage.
    let (s, _, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/upload"),
        Some(&h.reader),
        true,
        &[],
        json!({"size": 10}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pulls_are_capped_and_marked_partial() {
    let h = hosted_app();
    setup(&h).await;
    let f = Fleet::new();
    // 6 changes of ~1 MiB each, pushed in requests under the limit.
    let cs: Vec<_> = (0..6)
        .map(|i| big_change(&f.root, &format!("docs/f{i}.txt"), 1000))
        .collect();
    for pair in cs.chunks(2) {
        let (s, j, _, _) = req(
            &h.app,
            "POST",
            &format!("{R}/sync/push"),
            Some(&h.admin),
            true,
            &[],
            framed(pair),
        )
        .await;
        assert_eq!(s, 200, "{j}");
    }
    let mut want: Vec<String> = cs.iter().map(|c| c.id.to_hex()).collect();
    let mut got = 0;
    let mut rounds = 0;
    while !want.is_empty() {
        rounds += 1;
        let (s, _, hd, body) = req(
            &h.app,
            "POST",
            &format!("{R}/sync/pull"),
            Some(&h.reader),
            true,
            &[],
            json!({"ids": want}).to_string().into_bytes(),
        )
        .await;
        assert_eq!(s, 200);
        assert!(body.len() <= hosted::MAX_PULL_REPLY, "{} bytes", body.len());
        let frames = tenun_hub::state::read_framed(&body).unwrap();
        assert!(!frames.is_empty());
        let ids: Vec<String> = frames
            .iter()
            .map(|r| tenun_core::Change::decode(r.clone()).unwrap().id.to_hex())
            .collect();
        got += ids.len();
        want.retain(|w| !ids.contains(w));
        assert_eq!(
            hd.contains_key("x-tenun-partial"),
            !want.is_empty(),
            "partial flag"
        );
    }
    assert_eq!(got, 6);
    assert!(rounds >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_larger_than_a_reply_is_handed_out_through_the_store() {
    let h = hosted_app();
    setup(&h).await;
    let f = Fleet::new();
    let big = big_change(&f.root, "docs/huge.txt", 3500);
    let (s, up, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/upload"),
        Some(&h.admin),
        true,
        &[],
        json!({"size": framed(std::slice::from_ref(&big)).len()})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(s, 200);
    let key = up["key"].as_str().unwrap().to_string();
    h.store.stage(&key, &framed(std::slice::from_ref(&big)));
    let (s, j, _, _) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/push"),
        Some(&h.admin),
        true,
        &[("x-tenun-staged", &key)],
        vec![],
    )
    .await;
    assert_eq!((s, j["applied"].as_u64()), (200, Some(1)), "{j}");
    let (s, _, hd, body) = req(
        &h.app,
        "POST",
        &format!("{R}/sync/pull"),
        Some(&h.reader),
        true,
        &[],
        json!({"ids": [big.id.to_hex()]}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 200);
    assert!(body.is_empty());
    let url = hd["x-tenun-pull-url"].to_str().unwrap();
    let k = url.strip_prefix("mem://").unwrap();
    let blob = h.store.get_blob(k).unwrap().unwrap();
    let frames = tenun_hub::state::read_framed(&blob).unwrap();
    assert_eq!(
        tenun_core::Change::decode(frames[0].clone()).unwrap().id,
        big.id
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_hosted_limits_are_unchanged() {
    // A data-directory hub still takes 64 MiB pushes and streams events.
    let hub = Hub::open(None).unwrap();
    let app = router_with(hub, None, tenun_hub::api::Config::default());
    let (s, j) = call(&app, "GET", "/api/health", None, None).await;
    assert!(s.is_success());
    assert_eq!(j["live"], "sse");
    assert_eq!(j["max_body"], 64 << 20);
    assert_eq!(j["staged"], false);
    assert_eq!(j["store"], "memory");
    let (s, _) = call(
        &app,
        "POST",
        "/api/repos",
        None,
        Some(json!({"name": NAME, "id": hex(&RID)})),
    )
    .await;
    assert!(s.is_success());
    let f = Fleet::new();
    let big = big_change(&f.root, "docs/big.txt", 5 * 1024);
    let (s, j) = push(&app, None, &[big]).await;
    assert!(s.is_success(), "{j}");
    assert_eq!(j["applied"], 1);
    let (s, j) = call(
        &app,
        "POST",
        &format!("{R}/sync/upload"),
        None,
        Some(json!({"size": 10})),
    )
    .await;
    assert_eq!(s.as_u16(), 404, "{j}");
    // Polling works on a self-hosted hub too.
    let (s, j) = call(&app, "GET", &format!("{R}/events?after=0"), None, None).await;
    assert!(s.is_success(), "{j}");
    assert!(
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "change"),
        "{j}"
    );
}

/// Writes the fleet workload's pushes as framed bodies (`TENUN_DUMP_PUSHES=dir`), for
/// smoke tests of the Lambda binary in the Lambda runtime emulator.
#[test]
#[ignore]
fn dump_fleet_pushes() {
    let Ok(dir) = std::env::var("TENUN_DUMP_PUSHES") else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    for (i, b) in Fleet::new().batches().iter().enumerate() {
        std::fs::write(format!("{dir}/push-{i:02}.bin"), framed(b)).unwrap();
    }
    let f = Fleet::new();
    std::fs::write(format!("{dir}/root.hex"), hex(&f.root.public())).unwrap();
    std::fs::write(format!("{dir}/rid.hex"), hex(&RID)).unwrap();
}
