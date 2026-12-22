//! The CLI against a hosted-style hub (shared store, Lambda-sized limits):
//! a change too large for one request goes through a staged upload, pulls
//! come back in capped parts (and one oversized change by URL), and the
//! replicas end up identical. The presigned URLs point at this test server.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::routing::put;
use axum::Router;
use tenun_hub::store::mem::MemStore;
use tenun_hub::store::LogStore;

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tenun(dir: &Path, args: &[&str], token: &str) -> String {
    let out = Command::new(TENUN)
        .args(args)
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("WEFT_TOKEN")
        .env("TENUN_TOKEN", token)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tenun {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

static PUTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static GETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

async fn blob_put(
    State(s): State<Arc<MemStore>>,
    AxPath(key): AxPath<String>,
    b: Bytes,
) -> StatusCode {
    PUTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    s.stage(&key, &b);
    StatusCode::OK
}

async fn blob_get(
    State(s): State<Arc<MemStore>>,
    AxPath(key): AxPath<String>,
) -> Result<Vec<u8>, StatusCode> {
    GETS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    s.get_blob(&key).ok().flatten().ok_or(StatusCode::NOT_FOUND)
}

/// What Lambda function URLs behind CloudFront origin access control demand
/// (review 2, M7): POST and PUT carry the SHA-256 of their body.
async fn require_body_hash(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use sha2::Digest;
    if req.method() != axum::http::Method::POST && req.method() != axum::http::Method::PUT {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 64 << 20).await.unwrap();
    let want: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let got = parts
        .headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok());
    if got != Some(want.as_str()) {
        return (
            StatusCode::FORBIDDEN,
            "missing or wrong x-amz-content-sha256",
        )
            .into_response();
    }
    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::from(bytes),
    ))
    .await
}

fn start_hosted_hub() -> (String, String) {
    let store = MemStore::new();
    let (admin, _) = store
        .tokens()
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let hub = tenun_hub::Hub::open_store(store.clone()).unwrap();
    hub.create_new_repo("acme/web", "hosted test").unwrap();
    let app = tenun_hub::api::router_with(hub, None, tenun_hub::hosted::config(store.tokens()))
        .layer(axum::middleware::from_fn(require_body_hash));
    let blobs = Router::new()
        .route("/_blob/{*key}", put(blob_put).get(blob_get))
        .layer(axum::extract::DefaultBodyLimit::max(64 << 20))
        .with_state(store.clone());
    let app = blobs.merge(app);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    store.set_presign_base(&format!("http://{addr}/_blob"));
    std::thread::spawn(move || {
        rt.block_on(async move { axum::serve(listener, app).await.unwrap() })
    });
    (format!("http://{addr}"), admin)
}

fn text(mb: f64, tag: &str) -> String {
    let mut s = String::new();
    let mut i = 0;
    while (s.len() as f64) < mb * 1e6 {
        s.push_str(&format!(
            "{tag} line {i}: the quick brown fox jumps over the lazy dog\n"
        ));
        i += 1;
    }
    s
}

#[test]
fn large_changes_sync_through_a_hosted_hub() {
    let (hub, tok) = start_hosted_hub();
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    for d in [&a, &b] {
        std::fs::create_dir_all(d).unwrap();
        tenun(d, &["init"], &tok);
        tenun(
            d,
            &["key", "new", "--label", "agent", "--kind", "agent"],
            &tok,
        );
        tenun(d, &["remote", "add", "hub", &hub, "acme/web"], &tok);
    }
    // 4.5 MB in one change: more than the hosted hub takes in one request.
    std::fs::write(a.join("big.txt"), text(4.5, "big")).unwrap();
    tenun(&a, &["commit", "-m", "big"], &tok);
    // Two 2 MB changes: they push in separate batches and pull in parts.
    std::fs::write(a.join("two.txt"), text(2.0, "two")).unwrap();
    tenun(&a, &["commit", "-m", "two"], &tok);
    std::fs::write(a.join("three.txt"), text(2.0, "three")).unwrap();
    tenun(&a, &["commit", "-m", "three"], &tok);
    let p = tenun(&a, &["push"], &tok);
    assert!(p.contains("sent 3 (hub applied 3"), "{p}");
    let p = tenun(&b, &["pull", "--checkout"], &tok);
    assert!(p.contains("received 3"), "{p}");
    for f in ["big.txt", "two.txt", "three.txt"] {
        assert_eq!(
            std::fs::read(a.join(f)).unwrap(),
            std::fs::read(b.join(f)).unwrap(),
            "{f}"
        );
    }
    assert!(tenun(&b, &["push"], &tok).contains("up to date"));
    // The big change went up staged and came down by URL.
    assert_eq!(PUTS.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(GETS.load(std::sync::atomic::Ordering::SeqCst), 1);
}

static REFUSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Bodies over 1 MiB get a 413 (after the whole body is read, as a function
/// URL does), although `/api/health` promises more: the CLI splits batches.
async fn small_door(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (parts, body) = req.into_parts();
    let b = axum::body::to_bytes(body, 64 << 20).await.unwrap();
    if b.len() > 1 << 20 {
        REFUSED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(serde_json::json!({"error": "request body too large"})),
        )
            .into_response();
    }
    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::from(b),
    ))
    .await
}

#[test]
fn pushes_split_when_the_hub_answers_413() {
    let store = MemStore::new();
    let (tok, _) = store
        .tokens()
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let hub = tenun_hub::Hub::open_store(store.clone()).unwrap();
    hub.create_new_repo("acme/web", "").unwrap();
    let app = tenun_hub::api::router_with(
        hub,
        None,
        tenun_hub::api::Config {
            auth: Some(store.tokens()),
            ..Default::default()
        },
    )
    .layer(axum::middleware::from_fn(small_door));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        rt.block_on(async move { axum::serve(listener, app).await.unwrap() })
    });
    let hub = format!("http://{addr}");
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    std::fs::create_dir_all(&a).unwrap();
    tenun(&a, &["init"], &tok);
    tenun(
        &a,
        &["key", "new", "--label", "agent", "--kind", "agent"],
        &tok,
    );
    tenun(&a, &["remote", "add", "hub", &hub, "acme/web"], &tok);
    for i in 0..6 {
        std::fs::write(a.join(format!("f{i}.txt")), text(0.6, &format!("f{i}"))).unwrap();
        tenun(&a, &["commit", "-m", &format!("f{i}")], &tok);
    }
    let p = tenun(&a, &["push"], &tok);
    assert!(p.contains("sent 6 (hub applied 6"), "{p}");
    assert!(
        REFUSED.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the hub refused big batches"
    );
}
