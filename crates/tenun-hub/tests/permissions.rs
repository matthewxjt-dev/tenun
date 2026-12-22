//! v0.3 enforced permissions at the hub: roots, admin
//! tokens, ingress enforcement with reasons, expiry, signed revocation, the
//! grants listing and the authority fields.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::caps::{ATTEST, DELEGATE, WRITE};
use tenun_core::hash::hex;
use tenun_core::{Change, ChangeBody, ChangeId, Keypair, Op, OpRef};
use tenun_hub::api::{router_with, Config};
use tenun_hub::auth::{self, TokenStore};
use tenun_hub::{router, Hub};
use tower::ServiceExt;

/// Repository id the test changes are signed for (format 2).
const RID: [u8; 32] = [7; 32];

const R: &str = "/api/repos/acme%2Fweb";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tenun-perm-{tag}-{}-{}",
        std::process::id(),
        tenun_hub::state::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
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
    let body = body
        .map(|b| Body::from(b.to_string()))
        .unwrap_or_else(Body::empty);
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(J::Null))
}

async fn push(app: &Router, token: Option<&str>, cs: &[&Change]) -> (StatusCode, J) {
    let mut buf = Vec::new();
    for c in cs {
        buf.extend_from_slice(&(c.raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&c.raw);
    }
    let mut req =
        Request::post(format!("{R}/sync/push")).header("content-type", "application/octet-stream");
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

fn sign(k: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>, msg: &str) -> Change {
    k.sign_in(
        &RID,
        ChangeBody {
            author: [0; 32],
            deps,
            ops,
            msg: msg.into(),
        },
    )
}

fn module(k: &Keypair, deps: Vec<ChangeId>, path: &str, src: &str) -> Change {
    sign(
        k,
        deps,
        tenun_lang::import_module(&tenun_core::Repo::new(), path, src).unwrap(),
        &format!("add {path}"),
    )
}

fn grant(
    issuer: &Keypair,
    aud: &Keypair,
    label: &str,
    scope: &[&str],
    actions: u8,
    not_after: Option<u64>,
    proof: Option<OpRef>,
) -> Change {
    let op = Op::Grant {
        aud: aud.public(),
        label: label.into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        actions,
        not_after,
        proof,
    };
    sign(issuer, vec![], vec![op], &format!("grant {label}"))
}

fn attest(ci: &Keypair, subjects: &[ChangeId]) -> Change {
    let ops = subjects
        .iter()
        .map(|s| Op::Attest {
            subject: *s,
            kind: "tests".into(),
            pass: true,
        })
        .collect();
    sign(ci, subjects.to_vec(), ops, "ci")
}

fn g0(c: &Change) -> OpRef {
    OpRef {
        change: c.id,
        op: 0,
    }
}

#[tokio::test]
async fn enforcement_end_to_end_in_process() {
    let dir = tmpdir("e2e");
    let (admin, _) = auth::create_token_with(&dir, "admin", vec!["*".into()], true, true).unwrap();
    let (writer, _) = auth::create_token(&dir, "agents", vec!["acme/*".into()], true).unwrap();
    let hub = Hub::open(Some(&dir)).unwrap();
    hub.create_repo("acme/web", "test")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router_with(
        hub.clone(),
        None,
        Config {
            auth: Some(Arc::new(TokenStore::open(&dir).unwrap())),
            ..Config::default()
        },
    );

    let human = Keypair::derive("perm", 0);
    let agent = Keypair::derive("perm", 1);
    let ci = Keypair::derive("perm", 2);
    let sub = Keypair::derive("perm", 3);

    // Admin-only endpoints.
    let roots = json!({"roots": [hex(&human.public())]});
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/roots"),
        Some(&writer),
        Some(roots.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/agents/{}/revoke", hex(&agent.public())),
        Some(&writer),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("{R}/roots"),
            Some(&admin),
            Some(json!({"roots": ["zz"]}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (s, r) = call(
        &app,
        "POST",
        &format!("{R}/roots"),
        Some(&admin),
        Some(roots),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r, json!({"roots": [hex(&human.public())], "enforce": true}));
    let (_, r) = call(&app, "GET", &format!("{R}/roots"), Some(&writer), None).await;
    assert_eq!(r["enforce"], true);
    let (_, w) = call(&app, "GET", "/api/whoami", Some(&admin), None).await;
    assert_eq!(w["admin"], true);

    // The human (a root) seeds the code; grants: agent billing/ WRITE+DELEGATE 8h, CI ATTEST.
    let now = tenun_hub::state::now_ms() as u64;
    let seed_b = module(
        &human,
        vec![],
        "billing/core.py",
        "def charge(x):\n    return x\n",
    );
    let seed_a = module(
        &human,
        vec![],
        "api/routes.py",
        "def route():\n    return 1\n",
    );
    let ga = grant(
        &human,
        &agent,
        "claude-code #1",
        &["billing/"],
        WRITE | DELEGATE,
        Some(now + 8 * 3_600_000),
        None,
    );
    let gci = grant(&human, &ci, "ci", &[""], ATTEST, None, None);
    let (s, r) = push(&app, Some(&writer), &[&seed_b, &seed_a, &ga, &gci]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["applied"], 4, "{r}");
    assert_eq!(r["rejected_reasons"], json!([]));

    // In-scope push accepted; out-of-scope rejected with a reason and not stored.
    let edit = |k: &Keypair, base: &Change, path: &str, src: &str, deps: Vec<ChangeId>| {
        let ops = tenun_lang::import_module(
            &{
                let mut r = tenun_core::Repo::new();
                r.insert(Arc::new(Change::decode(base.raw.clone()).unwrap()));
                r
            },
            path,
            src,
        )
        .unwrap();
        sign(k, deps, ops, &format!("edit {path}"))
    };
    let ok = edit(
        &agent,
        &seed_b,
        "billing/core.py",
        "def charge(x):\n    return x + 1\n",
        vec![seed_b.id, ga.id],
    );
    let bad = edit(
        &agent,
        &seed_a,
        "api/routes.py",
        "def route():\n    return 2\n",
        vec![seed_a.id, ga.id],
    );
    let child_of_bad = sign(
        &agent,
        vec![bad.id],
        vec![],
        "builds on the rejected change",
    );
    let (s, r) = push(&app, Some(&writer), &[&ok, &bad, &child_of_bad]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["applied"], 1, "{r}");
    assert_eq!(r["rejected"], 2, "{r}");
    let reasons = r["rejected_reasons"].as_array().unwrap();
    let why = |id: &ChangeId| {
        reasons
            .iter()
            .find(|x| x["change"] == id.to_hex())
            .map(|x| x["reason"].as_str().unwrap().to_string())
    };
    assert!(
        why(&bad.id)
            .unwrap()
            .contains("not authorized for api/routes.py (needs WRITE)"),
        "{r}"
    );
    assert!(
        why(&child_of_bad.id)
            .unwrap()
            .contains("depends on rejected change"),
        "{r}"
    );
    assert_eq!(
        call(
            &app,
            "GET",
            &format!("{R}/changes/{}", bad.id.to_hex()),
            Some(&writer),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (_, rej) = call(&app, "GET", &format!("{R}/rejections"), Some(&writer), None).await;
    assert!(
        rej.as_array()
            .unwrap()
            .iter()
            .any(|x| x["change"] == bad.id.to_hex()),
        "{rej}"
    );
    let (_, sum) = call(&app, "GET", R, Some(&writer), None).await;
    assert_eq!(sum["rejected"], 2);
    assert_eq!(sum["enforce"], true);
    assert!(
        sum["activity"][59]["rejected"].as_u64().unwrap() >= 2,
        "{}",
        sum["activity"][59]
    );

    // authorized_by, op kinds, /agents authority, /grants.
    let (_, ch) = call(
        &app,
        "GET",
        &format!("{R}/changes/{}", ok.id.to_hex()),
        Some(&writer),
        None,
    )
    .await;
    assert_eq!(
        ch["authorized_by"]["grant"],
        format!("{}:0", ga.id.to_hex())
    );
    assert_eq!(ch["authorized_by"]["root"], hex(&human.public()));
    let (_, gch) = call(
        &app,
        "GET",
        &format!("{R}/changes/{}", ga.id.to_hex()),
        Some(&writer),
        None,
    )
    .await;
    let op = &gch["ops"][0];
    assert_eq!(op["kind"], "grant");
    assert_eq!(op["aud"], hex(&agent.public()));
    assert_eq!(op["aud_label"], "claude-code #1");
    assert_eq!(op["scope"], json!(["billing/"]));
    assert_eq!(op["actions"], json!(["write", "delegate"]));
    let (_, ags) = call(&app, "GET", &format!("{R}/agents"), Some(&writer), None).await;
    let me = ags
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == hex(&agent.public()))
        .unwrap()
        .clone();
    assert_eq!(me["authority"]["status"], "valid", "{me}");
    assert_eq!(
        me["label"], "claude-code #1",
        "label defaults to the grant's"
    );
    assert_eq!(me["scope"], "billing/");
    let chain = &me["authority"]["grants"][0]["chain"];
    assert_eq!(chain[0]["issuer"], hex(&human.public()));
    let ci_entry = ags
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == hex(&ci.public()))
        .unwrap();
    assert_eq!(ci_entry["kind"], "ci");
    let root_entry = ags
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == hex(&human.public()))
        .unwrap();
    assert_eq!(root_entry["authority"]["status"], "root");

    // A delegated sub-grant (chain of two) and an escalating one (rejected at ingress).
    let gsub = grant(
        &agent,
        &sub,
        "codex #2",
        &["billing/refunds/"],
        WRITE,
        Some(now + 3_600_000),
        Some(g0(&ga)),
    );
    let gwide = grant(
        &agent,
        &sub,
        "codex #2",
        &[""],
        WRITE,
        Some(now + 3_600_000),
        Some(g0(&ga)),
    );
    let (_, r) = push(&app, Some(&writer), &[&gsub, &gwide]).await;
    assert_eq!(r["applied"], 1, "{r}");
    assert!(
        r["rejected_reasons"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("wider"),
        "{r}"
    );
    let (_, gs) = call(&app, "GET", &format!("{R}/grants"), Some(&writer), None).await;
    let gs = gs.as_array().unwrap();
    assert_eq!(gs.len(), 3);
    for g in gs {
        for k in [
            "id",
            "issuer",
            "issuer_label",
            "aud",
            "aud_label",
            "label",
            "scope",
            "actions",
            "not_after",
            "proof",
            "status",
        ] {
            assert!(g.get(k).is_some(), "grant missing {k}: {g}");
        }
    }
    let s1 = gs
        .iter()
        .find(|g| g["id"] == format!("{}:0", gsub.id.to_hex()))
        .unwrap();
    assert_eq!(s1["proof"], format!("{}:0", ga.id.to_hex()));
    assert_eq!(s1["status"], "valid");
    assert_eq!(s1["chain"].as_array().unwrap().len(), 2);

    // CI attests and main accepts the agent's billing change.
    let att = attest(&ci, &[seed_b.id, seed_a.id, ok.id]);
    assert_eq!(push(&app, Some(&writer), &[&att]).await.1["applied"], 1);
    let (_, views) = call(&app, "GET", &format!("{R}/views"), Some(&writer), None).await;
    assert!(
        views[0]["policy_expr"]
            .as_str()
            .unwrap()
            .contains("delegated"),
        "{views}"
    );
    let h = hub.get("acme/web").unwrap();
    let in_main = |id: &ChangeId| {
        let s = h.state.read().unwrap();
        let p = tenun_core::policy::AllOf(vec![
            Box::new(tenun_core::policy::Delegated {
                roots: s.roots_set().clone(),
            }),
            Box::new(tenun_core::policy::AttestedDelegated::new(
                "tests",
                s.roots_set().clone(),
            )),
        ]);
        tenun_core::policy::view(&s.repo, &p).get(id).is_some()
    };
    assert!(in_main(&ok.id));

    // The human revokes the agent's grant (signed op): later pushes are rejected at
    // ingress; the change the revoker had seen stays in main; the sub-grant falls too.
    let rv = sign(
        &human,
        vec![ok.id, att.id, gsub.id],
        vec![Op::Revoke { grant: g0(&ga) }],
        "revoke claude-code #1",
    );
    assert_eq!(push(&app, Some(&writer), &[&rv]).await.1["applied"], 1);
    let after = edit(
        &agent,
        &seed_b,
        "billing/core.py",
        "def charge(x):\n    return x + 2\n",
        vec![rv.id],
    );
    let (_, r) = push(&app, Some(&writer), &[&after]).await;
    assert_eq!(r["rejected"], 1, "{r}");
    assert!(
        r["rejected_reasons"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("revoked"),
        "{r}"
    );
    assert!(in_main(&ok.id), "work in the revoker's causal past is kept");
    let (_, ags) = call(&app, "GET", &format!("{R}/agents"), Some(&writer), None).await;
    let st = |k: &Keypair| {
        ags.as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == hex(&k.public()))
            .unwrap()["authority"]["status"]
            .clone()
    };
    assert_eq!(st(&agent), "revoked");
    assert_eq!(st(&sub), "revoked");
    let (_, rvc) = call(
        &app,
        "GET",
        &format!("{R}/changes/{}", rv.id.to_hex()),
        Some(&writer),
        None,
    )
    .await;
    assert_eq!(rvc["ops"][0]["kind"], "revoke");
    assert_eq!(rvc["ops"][0]["grant"], format!("{}:0", ga.id.to_hex()));

    // Expired grant: rejected at ingress (the view itself never evaluates expiry).
    let late = Keypair::derive("perm", 4);
    let gl = grant(
        &human,
        &late,
        "cursor #1",
        &["billing/"],
        WRITE,
        Some(now - 1),
        None,
    );
    let w = edit(
        &late,
        &seed_b,
        "billing/core.py",
        "def charge(x):\n    return x * 3\n",
        vec![seed_b.id],
    );
    let (_, r) = push(&app, Some(&writer), &[&gl, &w]).await;
    assert_eq!(r["applied"], 1, "{r}");
    assert!(
        r["rejected_reasons"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("expired"),
        "{r}"
    );

    // A held change (its parent not pushed yet) is checked when it becomes ready.
    let a2 = Keypair::derive("perm", 5);
    let g2 = grant(&human, &a2, "codex #5", &["billing/"], WRITE, None, None);
    let p1 = edit(
        &a2,
        &seed_b,
        "billing/core.py",
        "def charge(x):\n    return x - 1\n",
        vec![seed_b.id, g2.id],
    );
    let p2 = sign(&a2, vec![p1.id], vec![], "follow-up");
    let (_, r) = push(&app, Some(&writer), &[&g2, &p2]).await;
    assert_eq!(
        (r["applied"].as_u64(), r["pending"].as_u64()),
        (Some(1), Some(1)),
        "{r}"
    );
    let (_, r) = push(&app, Some(&writer), &[&p1]).await;
    assert_eq!(r["applied"], 2, "{r}");

    // The hub's web key may not resolve without a grant.
    // Roots and enforcement survive a restart; the hub-side emergency revoke needs admin and blocks ingress.
    drop(app);
    drop(h);
    drop(hub);
    let hub = Hub::open(Some(&dir)).unwrap();
    let app = router_with(
        hub.clone(),
        None,
        Config {
            auth: Some(Arc::new(TokenStore::open(&dir).unwrap())),
            ..Config::default()
        },
    );
    let (_, r) = call(&app, "GET", &format!("{R}/roots"), Some(&writer), None).await;
    assert_eq!(r["roots"], json!([hex(&human.public())]));
    let (_, sum) = call(&app, "GET", R, Some(&writer), None).await;
    // bad, child_of_bad, gwide, after, w.
    assert_eq!(
        sum["rejected"].as_u64().unwrap(),
        5,
        "rejections are persisted: {sum}"
    );
    assert_eq!(sum["pending"], 0);
    let (s, _) = call(
        &app,
        "POST",
        &format!("{R}/agents/{}/revoke", hex(&a2.public())),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let p3 = sign(&a2, vec![p2.id], vec![], "after hub revoke");
    let (_, r) = push(&app, Some(&writer), &[&p3]).await;
    assert!(
        r["rejected_reasons"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("revoked on this hub"),
        "{r}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn without_enforcement_revoked_work_is_stored_but_excluded_from_main() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "test")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router(hub.clone(), None);
    let human = Keypair::derive("perm2", 0);
    let agent = Keypair::derive("perm2", 1);
    let ci = Keypair::derive("perm2", 2);
    // Open hub (no --auth): everyone is admin. Roots set, enforcement explicitly off.
    let (s, r) = call(
        &app,
        "POST",
        &format!("{R}/roots"),
        None,
        Some(json!({"roots": [hex(&human.public())], "enforce": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["enforce"], false);
    let seed = module(
        &human,
        vec![],
        "billing/core.py",
        "def charge(x):\n    return x\n",
    );
    let ga = grant(&human, &agent, "a", &["billing/"], WRITE, None, None);
    let gci = grant(&human, &ci, "ci", &[""], ATTEST, None, None);
    let stray = module(
        &agent,
        vec![seed.id],
        "api/x.py",
        "def y():\n    return 1\n",
    );
    let (_, r) = push(&app, None, &[&seed, &ga, &gci, &stray]).await;
    assert_eq!(r["applied"], 4, "not enforced at ingress: {r}");
    let rv = sign(
        &human,
        vec![seed.id, ga.id],
        vec![Op::Revoke { grant: g0(&ga) }],
        "revoke",
    );
    let after = module(
        &agent,
        vec![rv.id],
        "billing/more.py",
        "def z():\n    return 2\n",
    );
    let att1 = attest(&ci, &[seed.id]);
    let att2 = attest(&ci, &[stray.id, after.id]);
    let (_, r) = push(&app, None, &[&rv, &after, &att1, &att2]).await;
    assert_eq!(r["applied"], 4, "{r}");
    let (_, views) = call(&app, "GET", &format!("{R}/views"), None, None).await;
    // main: seed, ga, gci, rv, att1. Out: the out-of-scope `stray` and `after` (revoked);
    // att2 waits on them.
    assert_eq!(views[0]["accepted"], 5, "{views}");
    assert_eq!(views[0]["excluded"], 2, "{views}");
    assert_eq!(views[0]["pending"], 1, "{views}");
    let (_, ch) = call(
        &app,
        "GET",
        &format!("{R}/changes/{}", stray.id.to_hex()),
        None,
        None,
    )
    .await;
    assert_eq!(ch["authorized_by"], J::Null);
    // (it is both out of scope and outside the revoke's causal past; the first problem found is reported)
    assert!(ch["authorization_error"].is_string(), "{ch}");
}

#[tokio::test]
async fn hub_key_needs_a_grant_to_resolve_and_repos_without_roots_are_unchanged() {
    let hub = Hub::open(None).unwrap();
    hub.create_repo("acme/web", "test")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router(hub.clone(), None);
    let human = Keypair::derive("perm3", 0);
    let (a, b) = (Keypair::derive("perm3", 1), Keypair::derive("perm3", 2));
    let seed = module(&human, vec![], "app.py", "def f(x):\n    return x\n");
    let repo_of = |c: &Change| {
        let mut r = tenun_core::Repo::new();
        r.insert(Arc::new(Change::decode(c.raw.clone()).unwrap()));
        r
    };
    let ea = sign(
        &a,
        vec![seed.id],
        tenun_lang::import_module(&repo_of(&seed), "app.py", "def f(x):\n    return 1\n").unwrap(),
        "a",
    );
    let eb = sign(
        &b,
        vec![seed.id],
        tenun_lang::import_module(&repo_of(&seed), "app.py", "def f(x):\n    return 2\n").unwrap(),
        "b",
    );
    // No roots: anything signed is accepted (v0.2 behavior).
    assert_eq!(push(&app, None, &[&seed, &ea, &eb]).await.1["applied"], 3);
    let (_, cs) = call(&app, "GET", &format!("{R}/conflicts"), None, None).await;
    let c0 = cs[0].clone();
    // Roots set, the hub key has no grant: the web resolve is refused with a clear message.
    call(
        &app,
        "POST",
        &format!("{R}/roots"),
        None,
        Some(json!({"roots": [hex(&human.public())]})),
    )
    .await;
    let pick = c0["candidates"][0]["change"].clone();
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        None,
        Some(json!({"lineage": c0["lineage"], "field": c0["field"], "pick": pick})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert!(
        e["error"].as_str().unwrap().contains("Grant it WRITE"),
        "{e}"
    );
    // Grant it, and resolving works.
    let g = grant(&human, &hub.key, "you (web)", &[""], WRITE, None, None);
    assert_eq!(push(&app, None, &[&g]).await.1["applied"], 1);
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        None,
        Some(json!({"lineage": c0["lineage"], "field": c0["field"], "pick": pick})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{e}");
}

#[tokio::test]
async fn key_bound_tokens_push_only_their_keys() {
    let dir = tmpdir("bound");
    let human = Keypair::derive("bound", 0);
    let agent = Keypair::derive("bound", 1);
    let other = Keypair::derive("bound", 2);
    let (any, _) = auth::create_token(&dir, "any", vec!["acme/*".into()], true).unwrap();
    let (bound, rec) = auth::create_token_bound(
        &dir,
        "agent-1",
        vec!["acme/web".into()],
        true,
        false,
        vec![hex(&agent.public()).to_uppercase()],
    )
    .unwrap();
    assert_eq!(rec.keys, vec![hex(&agent.public())]);
    assert!(
        auth::create_token_bound(&dir, "x", vec!["*".into()], true, false, vec!["abc".into()])
            .is_err()
    );
    assert!(auth::create_token_bound(
        &dir,
        "x",
        vec!["*".into()],
        false,
        false,
        vec![hex(&agent.public())]
    )
    .is_err());
    let hub = Hub::open(Some(&dir)).unwrap();
    hub.create_repo("acme/web", "test")
        .unwrap()
        .state
        .write()
        .unwrap()
        .set_id(RID)
        .unwrap();
    let app = router_with(
        hub.clone(),
        None,
        Config {
            auth: Some(Arc::new(TokenStore::open(&dir).unwrap())),
            ..Config::default()
        },
    );

    let (_, w) = call(&app, "GET", "/api/whoami", Some(&bound), None).await;
    assert_eq!(w["keys"], json!([hex(&agent.public())]));

    // No roots: scopes aren't enforced, so only the token binding decides.
    let seed = module(
        &human,
        vec![],
        "billing/core.py",
        "def charge(x):\n    return x\n",
    );
    let (s, r) = push(&app, Some(&bound), &[&seed]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["applied"], 0, "{r}");
    assert_eq!(r["rejected"], 1, "{r}");
    assert!(
        r["rejected_reasons"][0]["reason"]
            .as_str()
            .unwrap()
            .contains(&format!("token {} is not bound to key", rec.id)),
        "{r}"
    );
    assert_eq!(
        call(
            &app,
            "GET",
            &format!("{R}/changes/{}", seed.id.to_hex()),
            Some(&any),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // An unbound token adds it; re-sending it with the bound token is a duplicate, not a rejection.
    assert_eq!(push(&app, Some(&any), &[&seed]).await.1["applied"], 1);
    let mine = sign(&agent, vec![seed.id], vec![], "agent change");
    let theirs = sign(&other, vec![seed.id], vec![], "someone else's change");
    let (_, r) = push(&app, Some(&bound), &[&seed, &mine, &theirs]).await;
    assert_eq!(r["applied"], 1, "{r}");
    assert_eq!(r["duplicate"], 1, "{r}");
    assert_eq!(r["rejected"], 1, "{r}");
    assert_eq!(
        r["rejected_reasons"][0]["change"],
        theirs.id.to_hex(),
        "{r}"
    );

    // Hub-signed resolutions are refused for tokens not bound to the hub key.
    let (s, e) = call(
        &app,
        "POST",
        &format!("{R}/conflicts/resolve"),
        Some(&bound),
        Some(json!({"lineage": "x", "field": "body"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
}
