//! A data directory written by the hub before stores existed (main @ badc9db,
//! `tests/fixtures/legacy-hub-badc9db`, made with that
//! version's `tenun-hub` and `tenun`) opens unchanged with FsStore: the API
//! answers exactly what the old hub answered, opening rewrites no byte, and
//! new writes append in the same formats. Also under the pre-rename name
//! `.weft-hub`.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use axum::Router;
use common::{call, framed};
use serde_json::Value as J;
use tenun_hub::Hub;

const FIX: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/legacy-hub-badc9db"
);
const R: &str = "/api/repos/acme%2Fweb";

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        let t = to.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

fn files(d: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p).unwrap().flatten() {
            let q = e.path();
            if q.is_dir() {
                stack.push(q);
            } else {
                out.insert(
                    q.strip_prefix(d).unwrap().to_path_buf(),
                    std::fs::read(&q).unwrap(),
                );
            }
        }
    }
    out
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tenun-legacy-{tag}-{}-{}",
        std::process::id(),
        tenun_hub::state::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Drop what depends on the wall clock or the process.
fn clean(mut j: J) -> J {
    if let Some(o) = j.as_object_mut() {
        o.remove("activity");
    }
    j
}

async fn same_answers(app: &Router) {
    for (path, file) in [
        ("", "repo"),
        ("/changes?limit=100", "repo_changes_limit_100"),
        ("/agents", "repo_agents"),
        ("/views", "repo_views"),
        ("/grants", "repo_grants"),
        ("/rejections", "repo_rejections"),
        ("/conflicts", "repo_conflicts"),
        ("/tree", "repo_tree"),
    ] {
        let want: J =
            serde_json::from_slice(&std::fs::read(format!("{FIX}/expected/{file}.json")).unwrap())
                .unwrap();
        let (s, got) = call(app, "GET", &format!("{R}{path}"), None, None).await;
        assert!(s.is_success(), "{path}: {s}");
        assert_eq!(
            clean(got),
            clean(want),
            "GET {R}{path} differs from the old hub"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_directory_from_before_stores_opens_unchanged() {
    for name in ["data", ".weft-hub"] {
        let root = tmp(name.trim_start_matches('.'));
        let d = root.join(name);
        copy_dir(&Path::new(FIX).join("data"), &d);
        let before = files(&d);
        let hub = Hub::open(Some(&d)).unwrap();
        let app = tenun_hub::router(hub.clone(), None);
        same_answers(&app).await;
        assert_eq!(
            files(&d),
            before,
            "opening must not rewrite any file ({name})"
        );
        assert!(matches!(hub.backend, tenun_hub::Backend::Fs(_)));
        let (_, h) = call(&app, "GET", "/api/health", None, None).await;
        assert_eq!(h["store"], "fs");
        assert_eq!(h["live"], "sse");

        // A new change is appended in the old framing and times format.
        let id: [u8; 32] = tenun_core::hash::unhex(
            hub.get("acme/web")
                .unwrap()
                .state
                .read()
                .unwrap()
                .meta_json()["id"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let k = tenun_core::Keypair::derive("legacy-new", 1);
        let ops = tenun_lang::import_module(
            &tenun_core::Repo::new(),
            "lib/new.py",
            "def fresh():\n    return 1\n",
        )
        .unwrap();
        let c = common::sign_for(&id, &k, vec![], ops, "new after upgrade");
        let (s, j) = push_web(&app_for(&hub), framed(std::slice::from_ref(&c))).await;
        assert!(s.is_success(), "{j}");
        assert_eq!(j["applied"], 1, "{j}");
        let after = files(&d);
        let rel = |f: &str| PathBuf::from("repos/acme__web").join(f);
        let (old_log, new_log) = (&before[&rel("changes")], &after[&rel("changes")]);
        assert_eq!(
            &new_log[..old_log.len()],
            &old_log[..],
            "the change log is only appended to"
        );
        assert_eq!(
            &new_log[old_log.len()..],
            &framed(std::slice::from_ref(&c))[..]
        );
        let (old_t, new_t) = (&before[&rel("times")], &after[&rel("times")]);
        assert_eq!(&new_t[..old_t.len()], &old_t[..]);
        let line = String::from_utf8(new_t[old_t.len()..].to_vec()).unwrap();
        let parts: Vec<&str> = line.trim_end_matches('\n').split(' ').collect();
        assert!(line.ends_with('\n') && parts.len() == 3, "{line:?}");
        assert_eq!(parts[0], c.id.to_hex());
        assert!(parts[1].parse::<i64>().unwrap() > 0 && parts[2] == "0");
        // agents.json: the same pretty JSON layout, one more entry.
        let a: J = serde_json::from_slice(&after[&rel("agents.json")]).unwrap();
        let a0: J = serde_json::from_slice(&before[&rel("agents.json")]).unwrap();
        assert_eq!(
            a.as_array().unwrap().len(),
            a0.as_array().unwrap().len() + 1
        );
        assert_eq!(
            String::from_utf8(after[&rel("agents.json")].clone())
                .unwrap()
                .lines()
                .nth(1),
            String::from_utf8(before[&rel("agents.json")].clone())
                .unwrap()
                .lines()
                .nth(1),
            "same pretty-printed layout"
        );
        // And it survives a restart.
        drop(app);
        drop(hub);
        let again = Hub::open(Some(&d)).unwrap();
        assert!(again
            .get("acme/web")
            .unwrap()
            .state
            .read()
            .unwrap()
            .repo
            .get(&c.id)
            .is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
}

fn app_for(hub: &std::sync::Arc<Hub>) -> Router {
    tenun_hub::router(hub.clone(), None)
}

async fn push_web(app: &Router, body: Vec<u8>) -> (axum::http::StatusCode, J) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let req = axum::http::Request::post(format!("{R}/sync/push"))
        .header("content-type", "application/octet-stream")
        .body(axum::body::Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(J::Null))
}
