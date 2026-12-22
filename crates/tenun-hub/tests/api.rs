//! In-process tests of the HTTP contract.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::sync::{decode_message, encode_message, Peer};
use tenun_core::{Change, ChangeBody, Hash, Keypair};
use tenun_hub::{demo, router, Hub};
use tower::ServiceExt;

/// Repository id the test changes are signed for (format 2).
const RID: [u8; 32] = [7; 32];

const R: &str = "/api/repos/acme%2Fpayments";

fn app() -> (Arc<Hub>, Router) {
    let hub = Hub::open(None).unwrap();
    demo::ensure(&hub).unwrap();
    (hub.clone(), router(hub, None))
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
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(J::Null))
}

async fn get(app: &Router, uri: &str) -> J {
    let (s, j) = call(app, "GET", uri, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {j}");
    j
}

fn has(j: &J, keys: &[&str]) {
    for k in keys {
        assert!(j.get(k).is_some(), "missing `{k}` in {j}");
    }
}

#[tokio::test]
async fn repos_and_meta() {
    let (_, app) = app();
    assert_eq!(get(&app, "/api/health").await["ok"], true);
    let b = get(&app, "/api/benchmarks").await;
    assert_eq!(b["versus"]["trials"], 5000);
    let repos = get(&app, "/api/repos").await;
    assert_eq!(repos.as_array().unwrap().len(), 1);
    let r = &repos[0];
    has(
        r,
        &[
            "name",
            "description",
            "changes",
            "definitions",
            "modules",
            "conflicts",
            "pending",
            "agents",
            "humans",
            "heads",
            "state_root",
            "set_digest",
            "verified_pct",
            "tests_passing_pct",
            "ci_minutes_saved",
            "activity",
        ],
    );
    assert_eq!(r["name"], "acme/payments");
    assert_eq!(r["activity"].as_array().unwrap().len(), 60);
    assert!(
        r["activity"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["changes"].as_u64().unwrap())
            .sum::<u64>()
            > 1000
    );
    assert_eq!(r["state_root"].as_str().unwrap().len(), 66);
    let one = get(&app, R).await;
    assert_eq!(one["changes"], r["changes"]);
    // Unencoded names are accepted too.
    assert_eq!(
        get(&app, "/api/repos/acme/payments").await["name"],
        "acme/payments"
    );
    let (s, e) = call(&app, "GET", "/api/repos/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(e["error"].is_string());
    let (s, e) = call(&app, "GET", "/api/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(e["error"].is_string());
}

#[tokio::test]
async fn changes_paging_and_shapes() {
    let (_, app) = app();
    let page = get(&app, &format!("{R}/changes?limit=20")).await;
    let page = page.as_array().unwrap();
    assert_eq!(page.len(), 20);
    for c in page {
        has(
            c,
            &[
                "id",
                "author",
                "author_label",
                "author_kind",
                "msg",
                "time",
                "deps",
                "size",
                "ops",
                "attestations",
                "verified",
            ],
        );
        assert_eq!(c["id"].as_str().unwrap().len(), 66);
        assert_eq!(c["author"].as_str().unwrap().len(), 64);
    }
    let times: Vec<i64> = page.iter().map(|c| c["time"].as_i64().unwrap()).collect();
    assert!(times.windows(2).all(|w| w[0] >= w[1]), "newest first");
    let last = page[19]["id"].as_str().unwrap();
    let next = get(&app, &format!("{R}/changes?limit=5&before={last}")).await;
    assert_eq!(next.as_array().unwrap().len(), 5);
    assert!(next[0]["time"].as_i64().unwrap() <= page[19]["time"].as_i64().unwrap());
    assert_ne!(next[0]["id"], page[19]["id"]);

    // Every op kind appears somewhere, with the documented fields.
    // Page through the whole history (pages are capped at 1000).
    let mut all: Vec<serde_json::Value> = Vec::new();
    loop {
        let url = match all.last() {
            Some(c) => format!(
                "{R}/changes?limit=1000&before={}",
                c["id"].as_str().unwrap()
            ),
            None => format!("{R}/changes?limit=1000"),
        };
        let page = get(&app, &url).await;
        let page = page.as_array().unwrap().clone();
        let done = page.len() < 1000;
        all.extend(page);
        if done {
            break;
        }
    }
    let mut kinds = BTreeSet::new();
    for c in &all {
        for op in c["ops"].as_array().unwrap() {
            let k = op["kind"].as_str().unwrap().to_string();
            match k.as_str() {
                "add" => has(op, &["lineage", "name", "module"]),
                "edit" => has(op, &["lineage", "name", "module", "before", "after"]),
                "rename" => has(op, &["lineage", "from", "to"]),
                "move" => has(op, &["lineage", "name", "from_module", "to_module"]),
                "delete" => has(op, &["lineage", "name"]),
                "resolve" => has(op, &["lineage", "name", "field"]),
                "attest" => has(op, &["subject", "attest_kind", "pass"]),
                "grant" => has(op, &["aud", "aud_label", "scope", "actions", "not_after"]),
                "revoke" => has(op, &["grant"]),
                other => panic!("unknown op kind {other}"),
            }
            kinds.insert(k);
        }
    }
    for k in [
        "add", "edit", "rename", "move", "delete", "resolve", "attest", "grant", "revoke",
    ] {
        assert!(
            kinds.contains(k),
            "no `{k}` op in the demo history: {kinds:?}"
        );
    }
    // An agent's own changes.
    let author = page[0]["author"].as_str().unwrap();
    let mine = get(&app, &format!("{R}/changes?author={author}&limit=10")).await;
    assert!(mine
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["author"] == author));
    let id = page[0]["id"].as_str().unwrap();
    assert_eq!(get(&app, &format!("{R}/changes/{id}")).await["id"], id);
    let (s, _) = call(
        &app,
        "GET",
        &format!("{R}/changes/{}", "1e".to_string() + &"00".repeat(32)),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn code_tree_file_def() {
    let (_, app) = app();
    let tree = get(&app, &format!("{R}/tree")).await;
    let mods = tree.as_array().unwrap();
    assert!(mods.len() >= 9);
    let core = mods
        .iter()
        .find(|m| m["path"] == "billing/core.py")
        .expect("billing/core.py");
    let d = &core["defs"][0];
    has(
        d,
        &[
            "lineage",
            "name",
            "kind",
            "conflict",
            "last_change",
            "last_author_label",
            "edits",
        ],
    );
    let f = get(&app, &format!("{R}/file?path=billing/core.py")).await;
    assert!(f["text"].as_str().unwrap().contains("def "));
    // Pick a function with references.
    let charge = core["defs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"].as_str().unwrap().starts_with("charge_with_retry"))
        .unwrap();
    let l = charge["lineage"].as_str().unwrap();
    let def = get(&app, &format!("{R}/defs/{l}")).await;
    has(
        &def,
        &[
            "lineage",
            "name",
            "kind",
            "module",
            "text",
            "conflict",
            "history",
            "references",
            "referenced_by",
        ],
    );
    assert_eq!(def["kind"], "function");
    assert!(!def["history"].as_array().unwrap().is_empty());
    assert!(!def["references"].as_array().unwrap().is_empty(), "{def}");
}

#[tokio::test]
async fn conflicts_and_resolve() {
    let (hub, app) = app();
    let mut rx = hub.get("acme/payments").unwrap().tx.subscribe();
    let cs = get(&app, &format!("{R}/conflicts")).await;
    let cs = cs.as_array().unwrap().clone();
    assert!((3..=6).contains(&cs.len()), "{}", cs.len());
    for c in &cs {
        has(c, &["lineage", "name", "module", "field", "candidates"]);
        for cand in c["candidates"].as_array().unwrap() {
            has(cand, &["change", "author_label", "value", "deleted"]);
        }
    }
    let fields: BTreeSet<&str> = cs.iter().map(|c| c["field"].as_str().unwrap()).collect();
    assert!(
        fields.contains("body") && fields.contains("name") && fields.contains("loc"),
        "{fields:?}"
    );
    assert!(cs.iter().any(|c| c["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["deleted"] == true)));

    // Resolve by picking a candidate.
    let c0 = &cs[0];
    let pick = c0["candidates"][0]["change"].as_str().unwrap();
    let (s, r) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        Some(json!({"lineage": c0["lineage"], "field": c0["field"], "pick": pick})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let id = r["change"].as_str().unwrap();
    let ch = get(&app, &format!("{R}/changes/{id}")).await;
    assert_eq!(ch["author_label"], "you (web)");
    assert_eq!(ch["author_kind"], "human");
    assert_eq!(ch["ops"][0]["kind"], "resolve");
    let after = get(&app, &format!("{R}/conflicts")).await;
    assert_eq!(after.as_array().unwrap().len(), cs.len() - 1);
    let mut seen = Vec::new();
    while let Ok((e, _)) = rx.try_recv() {
        seen.push(e);
    }
    assert!(
        seen.contains(&"change") && seen.contains(&"resolved"),
        "{seen:?}"
    );

    // Resolve a body conflict by hand-written text.
    let body = after.as_array().unwrap().iter().find(|c| {
        c["field"] == "body"
            && c["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| x["deleted"] == false)
    });
    if let Some(c) = body {
        let text = c["candidates"][0]["value"].as_str().unwrap().to_string();
        let (s, r) = call(
            &app,
            "POST",
            &format!("{R}/conflicts/resolve"),
            Some(json!({"lineage": c["lineage"], "field": "body", "text": text})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{r}");
    }
    // Errors.
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        Some(json!({"lineage": c0["lineage"], "field": c0["field"], "pick": pick})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let (s, _) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        Some(json!({"lineage": "x", "field": "body", "text": "def"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn agents_views_and_revoke() {
    let (_, app) = app();
    let agents = get(&app, &format!("{R}/agents")).await;
    let agents = agents.as_array().unwrap().clone();
    assert!(agents.len() >= 30);
    for a in &agents {
        has(
            a,
            &[
                "key",
                "label",
                "kind",
                "owner",
                "scope",
                "expires",
                "changes",
                "conflicts_caused",
                "last_active",
                "revoked",
            ],
        );
    }
    let kinds: BTreeSet<&str> = agents.iter().map(|a| a["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["agent", "bridge", "ci", "human"].into_iter().collect()
    );
    let views = get(&app, &format!("{R}/views")).await;
    let main = &views[0];
    has(
        main,
        &[
            "name",
            "policy",
            "accepted",
            "pending",
            "state_root",
            "git_branch",
            "git_commit",
        ],
    );
    assert_eq!(main["name"], "main");
    assert_eq!(main["git_branch"], "main");
    assert_eq!(views[1]["name"], "all");

    let victim = agents.iter().find(|a| a["kind"] == "agent").unwrap();
    let key = victim["key"].as_str().unwrap();
    let (s, r) = call(&app, "POST", &format!("{R}/agents/{key}/revoke"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r, json!({"ok": true}));
    let agents = get(&app, &format!("{R}/agents")).await;
    assert!(agents
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["key"] == key && a["revoked"] == true));
    let (s, _) = call(
        &app,
        "POST",
        &format!("{R}/agents/{}/revoke", "ab".repeat(32)),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn events_stream_starts() {
    let (_, app) = app();
    let resp = app
        .clone()
        .oneshot(
            Request::get(format!("{R}/events"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let mut body = resp.into_body();
    let frame = body.frame().await.unwrap().unwrap();
    let text = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
    assert!(text.starts_with("event: stats\ndata: {"), "{text}");
}

#[tokio::test]
async fn sync_reconcile_pull_push() {
    let (hub, app) = app();
    // A client with nothing reconciles against the hub and learns every id.
    let empty = BTreeSet::new();
    let mut me = Peer::new(&empty);
    let mut msg = me.initiate();
    let mut give: Vec<String> = Vec::new();
    for _ in 0..20 {
        let b64 = base64::engine::general_purpose::STANDARD.encode(encode_message(&msg));
        let (s, r) = call(
            &app,
            "POST",
            &format!("{R}/sync/reconcile"),
            Some(json!({"msg": b64})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{r}");
        give.extend(
            r["give"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string()),
        );
        let reply = decode_message(
            &base64::engine::general_purpose::STANDARD
                .decode(r["reply"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        if reply.is_empty() {
            break;
        }
        msg = me.respond(&reply);
        if msg.is_empty() {
            break;
        }
    }
    let mut need: Vec<String> = me.need.iter().map(|h| h.to_hex()).collect();
    need.extend(give);
    need.sort();
    need.dedup();
    let total = hub
        .get("acme/payments")
        .unwrap()
        .state
        .read()
        .unwrap()
        .repo
        .len();
    assert_eq!(need.len(), total);

    // Pull a few, then push them to a fresh repository.
    let ids: Vec<String> = need.iter().take(5).cloned().collect();
    let resp = app
        .clone()
        .oneshot(
            Request::post(format!("{R}/sync/pull"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"ids": ids}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let frames = tenun_hub::state::read_framed(&bytes).unwrap();
    assert_eq!(frames.len(), 5);

    hub.create_repo("scratch", "test")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let k = Keypair::derive("test", 1);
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
            deps: vec![],
            ops: vec![],
            msg: "forged".into(),
        },
    );
    let mut tampered = c3.raw.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let push = |cs: Vec<Vec<u8>>| {
        let mut buf = Vec::new();
        for c in cs {
            buf.extend_from_slice(&(c.len() as u32).to_le_bytes());
            buf.extend_from_slice(&c);
        }
        Request::post("/api/repos/scratch/sync/push")
            .header("content-type", "application/octet-stream")
            .body(Body::from(buf))
            .unwrap()
    };
    let read = |r: axum::response::Response| async move {
        serde_json::from_slice::<J>(&r.into_body().collect().await.unwrap().to_bytes()).unwrap()
    };
    // Child first: it waits for its parent.
    let r = read(
        app.clone()
            .oneshot(push(vec![c2.raw.clone(), tampered]))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(r["applied"], 0, "{r}");
    assert_eq!(r["pending"], 1, "{r}");
    assert_eq!(r["rejected"], 1, "{r}");
    let r = read(
        app.clone()
            .oneshot(push(vec![c1.raw.clone()]))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(r["applied"], 2, "{r}");
    let ch = get(
        &app,
        &format!("/api/repos/scratch/changes/{}", c1.id.to_hex()),
    )
    .await;
    assert_eq!(ch["ops"][0]["kind"], "add");
    assert_eq!(ch["ops"][0]["name"], "f");
    let _ = (Change::decode(c1.raw.clone()).unwrap(), Hash::ZERO);
}

#[tokio::test]
async fn persistence_roundtrip() {
    let dir = std::env::temp_dir().join(format!("tenun-hub-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (digest, n, conflicts, key) = {
        let hub = Hub::open(Some(&dir)).unwrap();
        demo::ensure(&hub).unwrap();
        let h = hub.get("acme/payments").unwrap();
        let mut s = h.state.write().unwrap();
        let ((l, f), _) = s.repo.conflicts()[0].clone();
        let pick = match s.repo.slot(&l, f) {
            Some(tenun_core::Slot::Conflict(ws)) => ws[0].at.change,
            _ => unreachable!(),
        };
        let body = s.resolution(&l, f, Some(pick), None).unwrap();
        s.commit(&hub.key, body);
        let victim = *s
            .agents
            .iter()
            .find(|(_, a)| a.kind == tenun_hub::state::Kind::Agent)
            .unwrap()
            .0;
        s.revoke(&victim).unwrap();
        (
            s.repo.set_digest(),
            s.repo.len(),
            s.repo.conflicts().len(),
            victim,
        )
    };
    let hub = Hub::open(Some(&dir)).unwrap();
    let h = hub.get("acme/payments").unwrap();
    let s = h.state.read().unwrap();
    assert_eq!(s.repo.set_digest(), digest);
    assert_eq!(s.repo.len(), n);
    assert_eq!(s.repo.conflicts().len(), conflicts);
    assert!(s.is_revoked(&key));
    let first = s.order()[0];
    let last = *s.order().last().unwrap();
    assert!(s.time_of(&first).unwrap() < s.time_of(&last).unwrap());
    assert!(s.change_json(&last).unwrap()["author_label"] == "you (web)");
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
