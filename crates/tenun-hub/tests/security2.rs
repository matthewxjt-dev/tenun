//! Regression tests for the second security review (Oct 31 2026): each replays a proof of
//! concept from that review (or the finding's exploit)
//! and checks that it now fails safely.

mod common;

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::Request;
use axum::Router;
use common::*;
use http_body_util::BodyExt;
use serde_json::{json, Value as J};
use tenun_core::hash::hex;
use tenun_core::{Change, ChangeBody, Field, Keypair, Op, Repo, Target, Value};
use tenun_hub::api::{router_with, Config};
use tenun_hub::auth::TokenRecord;
use tenun_hub::store::entry::{self, Entry};
use tenun_hub::store::mem::MemStore;
use tenun_hub::store::{pack, Created, LogItem, LogStore, PackRef, RepoMeta, TokenBackend};
use tenun_hub::{hosted, Hub};
use tower::ServiceExt;

// ------------------------------------------------------------------ helpers

/// MemStore with a hook that runs before the first delete_blob (the PoC's
/// "push during compaction" window).
struct Hooked {
    inner: Arc<MemStore>,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl LogStore for Hooked {
    fn kind(&self) -> &'static str {
        "hooked"
    }
    fn hub_seed(&self) -> Result<[u8; 32], String> {
        self.inner.hub_seed()
    }
    fn tokens(&self) -> Arc<dyn TokenBackend> {
        self.inner.tokens()
    }
    fn repo_names(&self) -> Result<Vec<String>, String> {
        self.inner.repo_names()
    }
    fn get_meta(&self, n: &str) -> Result<Option<RepoMeta>, String> {
        self.inner.get_meta(n)
    }
    fn create_meta(&self, m: &RepoMeta) -> Result<Created, String> {
        self.inner.create_meta(m)
    }
    fn log_reserve(&self, r: &str, s: u64, w: &str, a: i64) -> Result<bool, String> {
        self.inner.log_reserve(r, s, w, a)
    }
    fn log_finalize(&self, r: &str, s: u64, w: &str, e: &str, c: bool) -> Result<bool, String> {
        self.inner.log_finalize(r, s, w, e, c)
    }
    fn log_takeover(&self, r: &str, s: u64, w: &str, e: &str) -> Result<bool, String> {
        self.inner.log_takeover(r, s, w, e)
    }
    fn log_get(&self, r: &str, s: u64) -> Result<Option<LogItem>, String> {
        self.inner.log_get(r, s)
    }
    fn log_after(&self, r: &str, a: u64, l: usize) -> Result<Vec<(u64, LogItem)>, String> {
        self.inner.log_after(r, a, l)
    }
    fn put_blob(&self, k: &str, b: &[u8]) -> Result<(), String> {
        self.inner.put_blob(k, b)
    }
    fn get_blob(&self, k: &str) -> Result<Option<Vec<u8>>, String> {
        self.inner.get_blob(k)
    }
    fn delete_blob(&self, k: &str) -> Result<(), String> {
        let f = self.hook.lock().unwrap().take();
        if let Some(f) = f {
            f();
        }
        self.inner.delete_blob(k)
    }
    fn packs(&self, r: &str) -> Result<Vec<PackRef>, String> {
        self.inner.packs(r)
    }
    fn add_pack(&self, r: &str, p: &PackRef) -> Result<bool, String> {
        self.inner.add_pack(r, p)
    }
}

fn big(k: &Keypair, path: &str, mb: usize) -> Arc<Change> {
    let mut local = Repo::new();
    local.repo_id = Some(RID);
    let s = format!("def f():\n    return '{}'\n", "a".repeat(mb << 20));
    let ops = tenun_lang::import_module(&local, path, &s).unwrap();
    sign(k, vec![], ops, path)
}

fn cfg(store: &Arc<dyn LogStore>) -> Config {
    Config {
        auth: Some(store.tokens()),
        write_rate: 0.0,
        read_rate: 0.0,
        staged: true,
        ..Config::default()
    }
}

struct Shared {
    store: Arc<MemStore>,
    dynstore: Arc<dyn LogStore>,
    app: Router,
    hub: Arc<Hub>,
    admin: String,
    root: Keypair,
    intruder: Keypair,
}

/// One hosted-style copy on a MemStore with `acme/fleet` and a root.
async fn shared() -> Shared {
    let store = MemStore::new();
    let dynstore: Arc<dyn LogStore> = store.clone();
    let (admin, _) = store
        .tokens()
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let hub = Hub::open_store(dynstore.clone()).unwrap();
    let app = router_with(hub.clone(), None, cfg(&dynstore));
    let root = Keypair::derive("rev2", 1);
    let intruder = Keypair::derive("rev2", 2);
    let (s, j) = call(
        &app,
        "POST",
        "/api/repos",
        Some(&admin),
        Some(json!({"name": NAME, "id": hex(&RID)})),
    )
    .await;
    assert_eq!(s.as_u16(), 201, "{j}");
    let (s, _) = call(
        &app,
        "POST",
        &format!("{R}/roots"),
        Some(&admin),
        Some(json!({"roots": [hex(&root.public())]})),
    )
    .await;
    assert!(s.is_success());
    Shared {
        store,
        dynstore,
        app,
        hub,
        admin,
        root,
        intruder,
    }
}

fn cold(store: &Arc<dyn LogStore>) -> Router {
    router_with(Hub::open_store(store.clone()).unwrap(), None, cfg(store))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn log_json(store: &MemStore, seq: u64) -> String {
    match store.log_get(NAME, seq).unwrap() {
        Some(LogItem::Final(j)) => j,
        x => panic!("entry {seq}: {x:?}"),
    }
}

fn last_seq(store: &MemStore) -> u64 {
    store
        .log_after(NAME, 0, 100_000)
        .unwrap()
        .last()
        .map(|(s, _)| *s)
        .unwrap_or(0)
}

// ------------------------------------------------------------------ C1 (hub)

/// The rename PoC through the hub: a `billing/`-only agent's rename of a
/// definition that `api/` calls is refused at ingress.
#[tokio::test]
async fn rev2_c1_hub_refuses_out_of_scope_and_code_renames() {
    let sh = shared().await;
    let agent = Keypair::derive("rev2", 3);
    let mut local = Repo::new();
    local.repo_id = Some(RID);
    let ops =
        tenun_lang::import_module(&local, "billing/core.py", "def charge(x):\n    return x\n")
            .unwrap();
    let c1 = sign(&sh.root, vec![], ops, "billing");
    local.insert(c1.clone());
    let ops = tenun_lang::import_module(
        &local,
        "api/routes.py",
        "from billing.core import charge\n\n\ndef route():\n    return charge(1)\n",
    )
    .unwrap();
    let c2 = sign(&sh.root, local.heads(), ops, "api");
    local.insert(c2.clone());
    let g = grant(
        &sh.root,
        &agent,
        "billing",
        &["billing/"],
        tenun_core::caps::WRITE,
    );
    local.insert(g.clone());
    let (s, j) = push(&sh.app, Some(&sh.admin), &[c1, c2, g]).await;
    assert_eq!(j["applied"], 3, "{s} {j}");
    let l = *local
        .live()
        .iter()
        .find(|l| local.name(l).as_deref() == Some("charge"))
        .unwrap();
    for (to, want) in [
        (
            "charge(1) or __import__('os').system('x')  #",
            "not an identifier",
        ),
        ("charge_v2", "rewrites its references"),
    ] {
        let c = sign(
            &agent,
            local.heads(),
            vec![Op::Set {
                target: Target::Def(l),
                field: Field::Name,
                value: Value::Name(to.into()),
                base: local.frontier(&l, Field::Name),
            }],
            "rename",
        );
        let (_, j) = push(&sh.app, Some(&sh.admin), &[c]).await;
        assert_eq!(j["applied"], 0, "{j}");
        let why = j["rejected_reasons"][0]["reason"].as_str().unwrap();
        assert!(why.contains(want), "{why}");
    }
}

// ------------------------------------------------------------------ H1

/// PoC poc-hub/tests/segment_brick.rs: a refused change pushed again while
/// the compactor runs. Each entry has its own segment key now, so the
/// compactor never deletes a segment a later entry needs: cold copies load,
/// and compaction keeps working.
#[test]
fn rev2_h1_repeated_refused_push_and_compaction_do_not_brick() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mem = MemStore::new();
    let store = Arc::new(Hooked {
        inner: mem.clone(),
        hook: Mutex::new(None),
    });
    let dynstore: Arc<dyn LogStore> = store.clone();
    let tokens = store.tokens();
    let (admin, _) = tokens
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let (_w, _): (String, TokenRecord) = tokens
        .create("w", vec!["acme/*".into()], true, false, vec![])
        .unwrap();
    let hub = Hub::open_store(dynstore.clone()).unwrap();
    let app = router_with(hub.clone(), None, cfg(&dynstore));
    let root = Keypair::derive("poc", 1);
    let intruder = Keypair::derive("poc", 2);
    rt.block_on(async {
        let (s, j) = call(
            &app,
            "POST",
            "/api/repos",
            Some(&admin),
            Some(json!({"name": NAME, "id": hex(&RID)})),
        )
        .await;
        assert_eq!(s.as_u16(), 201, "{j}");
        let (s, _) = call(
            &app,
            "POST",
            &format!("{R}/roots"),
            Some(&admin),
            Some(json!({"roots": [hex(&root.public())]})),
        )
        .await;
        assert!(s.is_success());
        let (_, j) = push(&app, Some(&admin), &[big(&intruder, "x.py", 0)]).await;
        assert_eq!(j["rejected"], 1, "{j}");
        for p in ["b1.py", "b2.py"] {
            let (s, j) = push(&app, Some(&admin), &[big(&root, p, 9)]).await;
            assert!(s.is_success(), "{j}");
        }
    });
    let key = hub.key.public();
    pack::compact(store.as_ref(), NAME, key, 1).unwrap();
    rt.block_on(async {
        let (s, _) = push(&app, Some(&admin), &[big(&root, "c.py", 0)]).await;
        assert!(s.is_success());
    });
    let (app2, x2, admin2) = (app.clone(), big(&intruder, "x.py", 0), admin.clone());
    *store.hook.lock().unwrap() = Some(Box::new(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (_, j) = push(&app2, Some(&admin2), &[x2]).await;
            assert_eq!(j["rejected"], 1, "{j}");
        });
    }));
    let c2 = std::thread::spawn({
        let store = store.clone();
        move || pack::compact(store.as_ref(), NAME, key, 1)
    })
    .join()
    .unwrap()
    .unwrap();
    assert!(c2.segments_deleted > 0, "{c2:?}");
    // Two entries stored the same bytes under different keys.
    let segs = mem.blob_keys("repos/acme__fleet/seg/");
    assert!(segs.iter().all(|k| k.contains('-')), "{segs:?}");
    let app3 = cold(&dynstore);
    rt.block_on(async {
        let (s, j) = call(&app3, "GET", R, Some(&admin), None).await;
        assert_eq!(s.as_u16(), 200, "cold copy loads: {j}");
        let (s, j) = push(&app, Some(&admin), &[big(&root, "d.py", 0)]).await;
        assert!(s.is_success(), "{j}");
    });
    pack::compact(store.as_ref(), NAME, key, 1).expect("compaction keeps working");
    let app4 = cold(&dynstore);
    rt.block_on(async {
        let (s, j) = call(&app4, "GET", R, Some(&admin), None).await;
        assert_eq!(s.as_u16(), 200, "{j}");
    });
}

/// The recovery tool: a segment deleted by mistake is restored from the
/// store's object versions and the repository loads again.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_h1_recover_restores_missing_segments() {
    let sh = shared().await;
    let (s, _) = push(&sh.app, Some(&sh.admin), &[big(&sh.root, "a.py", 0)]).await;
    assert!(s.is_success());
    let seq = last_seq(&sh.store);
    let e = Entry::parse(&log_json(&sh.store, seq)).unwrap();
    let k = e.segment().unwrap().to_string();
    sh.store.delete_blob(&k).unwrap();
    let (s, _) = call(&cold(&sh.dynstore), "GET", R, Some(&sh.admin), None).await;
    assert_eq!(s.as_u16(), 503, "bricked before recovery");
    let key = sh.hub.key.public();
    let r = tokio::task::spawn_blocking({
        let st = sh.dynstore.clone();
        move || pack::recover(st.as_ref(), NAME, key)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(r.restored, vec![k]);
    assert!(r.lost.is_empty() && r.state_root.is_some());
    let (s, j) = call(&cold(&sh.dynstore), "GET", R, Some(&sh.admin), None).await;
    assert_eq!(s.as_u16(), 200, "{j}");
}

// ------------------------------------------------------------------ rejected bytes

/// The purge path: a refused change's bytes are replaced by a tombstone in
/// every segment and pack; replay gives the same state and rejections.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_purge_replaces_refused_bytes_with_tombstones() {
    let sh = shared().await;
    let marker = "SECRET_TOKEN_sk_live_0123456789";
    let mut local = Repo::new();
    local.repo_id = Some(RID);
    let ops = tenun_lang::import_module(&local, "x.py", &format!("KEY = '{marker}'\n")).unwrap();
    let x = sign(&sh.intruder, vec![], ops, "oops");
    let (_, j) = push(&sh.app, Some(&sh.admin), std::slice::from_ref(&x)).await;
    let why = j["rejected_reasons"][0]["reason"]
        .as_str()
        .unwrap()
        .to_string();
    for i in 0..3 {
        let (s, _) = push(
            &sh.app,
            Some(&sh.admin),
            &[big(&sh.root, &format!("ok{i}.py"), 0)],
        )
        .await;
        assert!(s.is_success());
    }
    let key = sh.hub.key.public();
    let st = sh.dynstore.clone();
    tokio::task::spawn_blocking(move || pack::compact(st.as_ref(), NAME, key, 1).unwrap())
        .await
        .unwrap();
    // Pushed again after the pack: the bytes are in a pack and a segment.
    let (_, j) = push(&sh.app, Some(&sh.admin), std::slice::from_ref(&x)).await;
    assert_eq!(j["rejected"], 1);
    let all_blobs = |m: &MemStore| -> Vec<Vec<u8>> {
        m.blob_keys("repos/")
            .iter()
            .filter_map(|k| m.get_blob(k).unwrap())
            .collect()
    };
    assert!(all_blobs(&sh.store)
        .iter()
        .any(|b| contains(b, marker.as_bytes())));
    let before = {
        let h = sh.hub.fresh(NAME).unwrap();
        let s = h.state.read().unwrap();
        (
            s.repo.state_root(),
            s.repo.set_digest(),
            s.retained_rejected,
        )
    };
    assert!(before.2 > 0, "refused bytes are counted");
    // An applied change cannot be purged.
    let applied = {
        let h = sh.hub.fresh(NAME).unwrap();
        let s = h.state.read().unwrap();
        *s.repo.ids().iter().next().unwrap()
    };
    let st = sh.dynstore.clone();
    let e = tokio::task::spawn_blocking(move || pack::purge(st.as_ref(), NAME, key, &[applied]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(e.contains("only refused changes"), "{e}");
    let st = sh.dynstore.clone();
    let id = x.id;
    let p = tokio::task::spawn_blocking(move || pack::purge(st.as_ref(), NAME, key, &[id]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p.entries.len(), 2, "{p:?}");
    assert!(p.packs_rewritten >= 1, "{p:?}");
    assert!(
        !all_blobs(&sh.store)
            .iter()
            .any(|b| contains(b, marker.as_bytes())),
        "no stored copy of the refused bytes is left"
    );
    // A cold copy: same state, the rejection still listed with its reason.
    let hub2 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h = hub2.fresh(NAME).unwrap();
    {
        let s = h.state.read().unwrap();
        assert_eq!(
            (s.repo.state_root(), s.repo.set_digest()),
            (before.0, before.1)
        );
        assert!(s.frozen.is_none());
        let rej = s.rejections_json(1000);
        assert!(rej.to_string().contains(&x.id.to_hex()), "{rej}");
        assert!(rej.to_string().contains(&why), "{rej}");
    }
    // And the original copy keeps working.
    let (s, j) = push(&sh.app, Some(&sh.admin), &[big(&sh.root, "after.py", 0)]).await;
    assert!(s.is_success(), "{j}");
}

/// Past the retained-bytes cap, refused changes are logged as tombstones.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_retained_refused_bytes_are_capped() {
    let sh = shared().await;
    // Fill the counter (as if 64 MiB had been refused already).
    {
        let h = sh.hub.fresh(NAME).unwrap();
        h.state.write().unwrap().retained_rejected = entry::MAX_RETAINED_REJECTED - 10;
    }
    let marker = "PAST_THE_CAP_0123456789";
    let mut local = Repo::new();
    local.repo_id = Some(RID);
    let ops = tenun_lang::import_module(&local, "y.py", &format!("K = '{marker}'\n")).unwrap();
    let y = sign(&sh.intruder, vec![], ops, "refused");
    let (_, j) = push(&sh.app, Some(&sh.admin), &[y]).await;
    assert_eq!(j["rejected"], 1, "{j}");
    let segs = sh.store.blob_keys("repos/acme__fleet/seg/");
    for k in &segs {
        assert!(!contains(
            &sh.store.get_blob(k).unwrap().unwrap(),
            marker.as_bytes()
        ));
    }
    // Replay agrees (the tombstone replays as the same rejection).
    let hub2 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h2 = hub2.fresh(NAME).unwrap();
    assert!(h2.state.read().unwrap().frozen.is_none());
    let h = sh.hub.fresh(NAME).unwrap();
    assert_eq!(
        h.state.read().unwrap().repo.state_root(),
        h2.state.read().unwrap().repo.state_root()
    );
}

// ------------------------------------------------------------------ M6

fn put_entry(store: &MemStore, op: entry::Op, frames: &[Arc<Change>]) -> u64 {
    let seq = last_seq(store) + 1;
    let mut op = op;
    if let entry::Op::Push { seg, n, .. } = &mut op {
        if !frames.is_empty() {
            let b = framed(frames);
            let k = tenun_hub::store::segment_key(NAME, seq, &b);
            store.put_blob(&k, &b).unwrap();
            *seg = Some(k);
            *n = frames.len();
        }
    }
    assert!(store.log_reserve(NAME, seq, "test", 1).unwrap());
    let t = tenun_hub::state::now_ms();
    assert!(store
        .log_finalize(NAME, seq, "test", &Entry { t, op }.to_json(), false)
        .unwrap());
    seq
}

fn push_op(applied: usize, rules: u32, od: Option<&str>) -> entry::Op {
    entry::Op::Push {
        seg: None,
        n: 0,
        applied,
        notes: vec![],
        dup: 0,
        refused: vec![],
        bad: 0,
        rules,
        od: od.map(str::to_string),
        mc: None,
    }
}

/// A replay that does not give the recorded outcome stops writes on every
/// copy (503 with a clear message, a freeze entry, the alarm log line);
/// an operator can lift it.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_m6_divergence_stops_writes_on_every_copy() {
    let sh = shared().await;
    // A warm copy that has the repository loaded before the bad entry.
    let (s, _) = call(&sh.app, "GET", R, Some(&sh.admin), None).await;
    assert!(s.is_success());
    let c = big(&sh.root, "a.py", 0);
    put_entry(
        &sh.store,
        push_op(1, entry::RULES, Some("not-the-real-outcome")),
        &[c],
    );
    let app2 = cold(&sh.dynstore);
    let (s, j) = push(&app2, Some(&sh.admin), &[big(&sh.root, "b.py", 0)]).await;
    assert_eq!(s.as_u16(), 503, "{j}");
    assert!(
        j["error"]
            .as_str()
            .unwrap()
            .contains("writes to this repository are stopped"),
        "{j}"
    );
    let freeze = log_json(&sh.store, last_seq(&sh.store));
    assert!(freeze.contains("\"op\":\"freeze\""), "{freeze}");
    // The warm copy also refuses writes now (it applies the freeze entry).
    let (s, j) = push(&sh.app, Some(&sh.admin), &[big(&sh.root, "c.py", 0)]).await;
    assert_eq!(s.as_u16(), 503, "{j}");
    // Reads still work.
    let (s, _) = call(&sh.app, "GET", R, Some(&sh.admin), None).await;
    assert!(s.is_success());
    let hub = sh.hub.clone();
    tokio::task::spawn_blocking(move || hub.unfreeze(NAME, "test: cause understood"))
        .await
        .unwrap()
        .unwrap();
    let (s, j) = push(&sh.app, Some(&sh.admin), &[big(&sh.root, "d.py", 0)]).await;
    assert!(s.is_success(), "{j}");
}

/// A copy older than an entry's replay rules does not apply it (a deploy in
/// progress): 503, not a different history.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_m6_entries_from_newer_rules_are_not_applied() {
    let sh = shared().await;
    put_entry(&sh.store, push_op(0, entry::RULES + 1, None), &[]);
    let (s, j) = call(&cold(&sh.dynstore), "GET", R, Some(&sh.admin), None).await;
    assert_eq!(s.as_u16(), 503, "{j}");
    assert!(
        j["error"]
            .as_str()
            .unwrap()
            .contains("older than the repository's log"),
        "{j}"
    );
}

/// Entries decided before a rule change replay with their own rules: a
/// rename the new rule refuses, accepted under rules 1, stays applied; the
/// same entry under the current rules would diverge.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_m6_rule_changes_do_not_rewrite_history() {
    let sh = shared().await;
    let mut local = Repo::new();
    local.repo_id = Some(RID);
    let ops = tenun_lang::import_module(&local, "m.py", "def charge(x):\n    return charge(x)\n")
        .unwrap();
    let c1 = sign(&sh.root, vec![], ops, "one");
    local.insert(c1.clone());
    let (_, j) = push(&sh.app, Some(&sh.admin), std::slice::from_ref(&c1)).await;
    assert_eq!(j["applied"], 1);
    let l = *local
        .live()
        .iter()
        .find(|l| local.name(l).as_deref() == Some("charge"))
        .unwrap();
    let rename = |to: &str| {
        Arc::new(sh.root.sign_in(
            &RID,
            ChangeBody {
                author: [0; 32],
                deps: local.heads(),
                ops: vec![Op::Set {
                    target: Target::Def(l),
                    field: Field::Name,
                    value: Value::Name(to.into()),
                    base: local.frontier(&l, Field::Name),
                }],
                msg: "old rules".into(),
            },
        ))
    };
    // Rules 1 (an entry from before review 2): a name with a line break was
    // valid then, and the root's rename was applied.
    let old = rename("charge\nx");
    put_entry(&sh.store, push_op(1, 1, None), std::slice::from_ref(&old));
    let hub2 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h = hub2.fresh(NAME).unwrap();
    {
        let s = h.state.read().unwrap();
        assert!(s.frozen.is_none(), "{:?}", s.frozen);
        assert!(s.repo.get(&old.id).is_some(), "applied under its own rules");
    }
    // The same kind of entry claiming the current rules diverges.
    let newer = rename("charge(1) or x  #");
    put_entry(&sh.store, push_op(1, entry::RULES, None), &[newer]);
    let hub3 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h3 = hub3.fresh(NAME).unwrap();
    assert!(h3.state.read().unwrap().frozen.is_some());
}

/// Exact-file grant entries (replay rules 3, dogfood on Engine): live pushes
/// take `file:README.md` and enforce it exactly; an old prefix grant
/// (`README.md`) keeps covering `README.mdx/...` on replay; and an entry
/// recorded under rules 2 replays with the rules-2 decoder, which refuses a
/// `file:` entry (so such an entry never existed, and claiming one diverges).
#[tokio::test(flavor = "multi_thread")]
async fn rules3_file_grants_are_exact_and_old_entries_replay_the_old_way() {
    let sh = shared().await;
    let grant = |aud: &Keypair, scope: &str, msg: &str| {
        sign(
            &sh.root,
            vec![],
            vec![Op::Grant {
                aud: aud.public(),
                label: msg.into(),
                scope: vec![scope.into()],
                actions: tenun_core::caps::WRITE,
                not_after: None,
                proof: None,
            }],
            msg,
        )
    };
    let file_ops = |path: &str| {
        let local = Repo::new();
        tenun_lang::docs::import_files(
            &local,
            &[(
                path.to_string(),
                tenun_lang::docs::FileData::new(b"hello\n".to_vec()),
            )]
            .into(),
            &Default::default(),
        )
        .unwrap()
        .modules
        .into_iter()
        .flat_map(|(_, o)| o)
        .collect::<Vec<_>>()
    };
    // Live (rules 3): exact.
    let a = Keypair::derive("rules3", 1);
    let g = grant(&a, "file:README.md", "a");
    let ok = sign(&a, vec![g.id], file_ops("README.md"), "readme");
    let bad = sign(&a, vec![g.id], file_ops("README.mdx/a.txt"), "mdx");
    let (_, j) = push(&sh.app, Some(&sh.admin), &[g, ok, bad]).await;
    assert_eq!(j["applied"], 2, "{j}");
    assert_eq!(j["rejected"], 1, "{j}");
    // An old prefix grant still covers README.mdx/a.txt.
    let b = Keypair::derive("rules3", 2);
    let g2 = grant(&b, "README.md", "b");
    let old = sign(&b, vec![g2.id], file_ops("README.mdx/b.txt"), "old prefix");
    let (_, j) = push(&sh.app, Some(&sh.admin), &[g2, old]).await;
    assert_eq!(j["applied"], 2, "{j}");
    // A cold copy replays both entries to the same state.
    let hub2 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h2 = hub2.fresh(NAME).unwrap();
    let h1 = sh.hub.fresh(NAME).unwrap();
    assert!(h2.state.read().unwrap().frozen.is_none());
    assert_eq!(
        h1.state.read().unwrap().repo.state_root(),
        h2.state.read().unwrap().repo.state_root()
    );
    // An entry recorded under rules 2 with a `file:` grant: its decoder refuses
    // it, so the replay does not reproduce the entry and writes stop.
    let c = Keypair::derive("rules3", 3);
    put_entry(
        &sh.store,
        push_op(1, 2, None),
        &[grant(&c, "file:x.md", "c")],
    );
    let hub3 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h3 = hub3.fresh(NAME).unwrap();
    assert!(h3.state.read().unwrap().frozen.is_some());
}

// ------------------------------------------------------------------ H2 (hub)

/// Which applied changes made a conflict is recorded in the entry, so replay
/// does not run the line merge again.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_h2_push_entries_record_conflicts() {
    let sh = shared().await;
    let mut base = Repo::new();
    base.repo_id = Some(RID);
    let fs = |t: &str| -> std::collections::BTreeMap<String, tenun_lang::docs::FileData> {
        [(
            "notes.txt".to_string(),
            tenun_lang::docs::FileData::new(t.as_bytes().to_vec()),
        )]
        .into()
    };
    let imp = |r: &Repo, t: &str| {
        tenun_lang::docs::import_files(r, &fs(t), &Default::default())
            .unwrap()
            .modules
            .into_iter()
            .flat_map(|(_, o)| o)
            .collect::<Vec<_>>()
    };
    let c0 = sign(&sh.root, vec![], imp(&base, "a\nb\nc\n"), "base");
    base.insert(c0.clone());
    let ca = sign(&sh.root, base.heads(), imp(&base, "A\nb\nc\n"), "a");
    let cb = sign(&sh.root, base.heads(), imp(&base, "a\nb\nC\n"), "b");
    let cc = sign(&sh.root, base.heads(), imp(&base, "a\nX\nc\n"), "c");
    let (_, j) = push(&sh.app, Some(&sh.admin), &[c0, ca, cb, cc]).await;
    assert_eq!(j["applied"], 4, "{j}");
    let e = log_json(&sh.store, last_seq(&sh.store));
    assert!(e.contains("\"mc\":["), "{e}");
    assert!(
        e.contains(&format!("\"rules\":{}", entry::RULES)) && e.contains("\"od\":"),
        "{e}"
    );
    let hub2 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h2 = hub2.fresh(NAME).unwrap();
    let h1 = sh.hub.fresh(NAME).unwrap();
    assert_same(&snapshot(&h1), &snapshot(&h2), "cold copy");
}

// ------------------------------------------------------------------ M1, L1, M7

/// The hub never serves `./web/dist` from the folder it was started in.
#[test]
fn rev2_m1_no_web_ui_from_the_current_folder() {
    let t = std::env::temp_dir().join(format!("tenun-rev2-m1-{}", std::process::id()));
    std::fs::create_dir_all(t.join("web/dist")).unwrap();
    std::fs::write(t.join("web/dist/index.html"), "<script>evil()</script>").unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_tenun-hub"))
        .args(["--data", "data", "--listen", &format!("127.0.0.1:{port}")])
        .current_dir(&t)
        .env_remove("TENUN_STATIC")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut body = String::new();
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            use std::io::{Read, Write};
            write!(
                s,
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            s.read_to_string(&mut body).ok();
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&t);
    assert!(body.starts_with("HTTP/1.1 404"), "{body}");
    assert!(!body.contains("evil()"), "{body}");
}

/// PoC poc-hub/tests/dir_collision.rs: names whose folders would collide
/// are not valid repository names any more.
#[test]
fn rev2_l1_repository_folders_cannot_collide() {
    assert!(!tenun_hub::valid_repo_name("acme__x/y"));
    assert!(!tenun_hub::valid_repo_name("acme/x__y"));
    assert!(tenun_hub::valid_repo_name("acme_x/y_z"));
}

/// The repository cap counts each token's own scope, so one team cannot use
/// up the hub for the others.
#[tokio::test]
async fn rev2_m7_repo_cap_is_per_team() {
    let store = MemStore::new();
    let dynstore: Arc<dyn LogStore> = store.clone();
    let t = store.tokens();
    let (a, _) = t
        .create("a", vec!["teama/*".into()], true, false, vec![])
        .unwrap();
    let (b, _) = t
        .create("b", vec!["teamb/*".into()], true, false, vec![])
        .unwrap();
    let hub = Hub::open_store(dynstore.clone()).unwrap();
    let app = router_with(
        hub,
        None,
        Config {
            max_repos_per_scope: 2,
            ..cfg(&dynstore)
        },
    );
    for n in ["teama/one", "teama/two"] {
        let (s, j) = call(
            &app,
            "POST",
            "/api/repos",
            Some(&a),
            Some(json!({"name": n})),
        )
        .await;
        assert_eq!(s.as_u16(), 201, "{j}");
    }
    let (s, j) = call(
        &app,
        "POST",
        "/api/repos",
        Some(&a),
        Some(json!({"name": "teama/three"})),
    )
    .await;
    assert_eq!(s.as_u16(), 403, "{j}");
    let (s, j) = call(
        &app,
        "POST",
        "/api/repos",
        Some(&b),
        Some(json!({"name": "teamb/one"})),
    )
    .await;
    assert_eq!(s.as_u16(), 201, "other teams are not affected: {j}");
}

/// Hosted: with CloudFront origin access control the client's token arrives
/// in `x-tenun-authorization`; CloudFront's own SigV4 header is never taken
/// for a token, and `?token=` does not work.
#[tokio::test]
async fn rev2_hosted_token_header_behind_origin_access_control() {
    let store = MemStore::new();
    let t = store.tokens();
    let (admin, _) = t
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let hub = Hub::open_store(store.clone()).unwrap();
    let app = hosted::require_origin(router_with(hub, None, hosted::config(t)), "s".repeat(20));
    let send = |hdrs: Vec<(&'static str, String)>, uri: &'static str| {
        let app = app.clone();
        async move {
            let mut r = Request::get(uri).header(hosted::ORIGIN_HEADER, "s".repeat(20));
            for (k, v) in hdrs {
                r = r.header(k, v);
            }
            let resp = app.oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
            let s = resp.status().as_u16();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            (s, serde_json::from_slice::<J>(&b).unwrap_or(J::Null))
        }
    };
    let sig = "AWS4-HMAC-SHA256 Credential=AKIA/x, SignedHeaders=host, Signature=00".to_string();
    let (s, j) = send(
        vec![
            ("authorization", sig.clone()),
            ("x-tenun-authorization", format!("Bearer {admin}")),
        ],
        "/api/whoami",
    )
    .await;
    assert_eq!((s, j["label"].as_str()), (200, Some("admin")), "{j}");
    let (s, _) = send(vec![("authorization", sig)], "/api/whoami").await;
    assert_eq!(s, 401);
    let (s, _) = send(vec![], "/api/repos?token=x").await;
    assert_eq!(s, 401);
}

/// R2-M2: one push carrying 1,000 conflicts at the per-merge cap stays far
/// under the hosted 28 s limit (total merge budget per state), and a cold
/// copy agrees.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_r2m2_push_with_many_capped_conflicts_is_bounded() {
    let sh = shared().await;
    let files = |tag: &str| -> std::collections::BTreeMap<String, tenun_lang::docs::FileData> {
        (0..1000)
            .map(|f| {
                (
                    format!("d/f{f}.txt"),
                    tenun_lang::docs::FileData::new(
                        format!("{tag}{f}\n").repeat(1000).into_bytes(),
                    ),
                )
            })
            .collect()
    };
    let mut base = Repo::new();
    base.repo_id = Some(RID);
    let per_module = |r: &Repo, t: &str, k: &Keypair, deps: Vec<tenun_core::ChangeId>| {
        tenun_lang::docs::import_files(r, &files(t), &Default::default())
            .unwrap()
            .modules
            .into_iter()
            .map(|(_, o)| sign(k, deps.clone(), o, t))
            .collect::<Vec<_>>()
    };
    let c0 = per_module(&base, "a", &sh.root, vec![]);
    for c in &c0 {
        base.insert(c.clone());
    }
    for chunk in c0.chunks(400) {
        let (s, j) = push(&sh.app, Some(&sh.admin), chunk).await;
        assert!(s.is_success(), "{j}");
    }
    let mut two = per_module(&base, "b", &sh.root, base.heads());
    two.extend(per_module(&base, "c", &sh.intruder.clone(), base.heads()));
    // Both versions by the root (the intruder key only makes the ids differ).
    let two: Vec<_> = two
        .into_iter()
        .map(|c| {
            if c.body.author == sh.root.public() {
                c
            } else {
                sign(&sh.root, c.body.deps.clone(), c.body.ops.clone(), "c")
            }
        })
        .collect();
    // Interleave the two versions so every push makes conflicts.
    let (b, c) = two.split_at(1000);
    let mut order = Vec::new();
    for i in 0..1000 {
        order.push(b[i].clone());
        order.push(c[i].clone());
    }
    let mut worst = 0f64;
    for chunk in order.chunks(400) {
        let t = std::time::Instant::now();
        let (s, j) = push(&sh.app, Some(&sh.admin), chunk).await;
        worst = worst.max(t.elapsed().as_secs_f64());
        assert!(s.is_success(), "{j}");
        assert_eq!(j["applied"], 400, "{j}");
    }
    eprintln!("slowest push with 200 capped conflicts: {worst:.2}s");
    assert!(worst < 10.0, "push took {worst:.1}s");
    let conflicts = h_conflicts(&sh).await;
    assert!(
        conflicts >= 1000 - tenun_lang::docs::MAX_MERGES,
        "{conflicts}"
    );
    let hub2 = Hub::open_store(sh.dynstore.clone()).unwrap();
    let h2 = hub2.fresh(NAME).unwrap();
    let h1 = sh.hub.fresh(NAME).unwrap();
    assert_eq!(
        h1.state.read().unwrap().repo.state_root(),
        h2.state.read().unwrap().repo.state_root()
    );
    assert!(h2.state.read().unwrap().frozen.is_none());
}

async fn h_conflicts(sh: &Shared) -> usize {
    let (_, j) = call(
        &sh.app,
        "GET",
        &format!("{R}/conflicts"),
        Some(&sh.admin),
        None,
    )
    .await;
    j.as_array().map(|a| a.len()).unwrap_or(0)
}

/// L7: a pack blob is checked against the hash its reference records.
#[tokio::test(flavor = "multi_thread")]
async fn rev2_l7_packs_are_hash_checked() {
    let sh = shared().await;
    for i in 0..3 {
        let (s, _) = push(
            &sh.app,
            Some(&sh.admin),
            &[big(&sh.root, &format!("p{i}.py"), 0)],
        )
        .await;
        assert!(s.is_success());
    }
    let key = sh.hub.key.public();
    let st = sh.dynstore.clone();
    let c = tokio::task::spawn_blocking(move || pack::compact(st.as_ref(), NAME, key, 1).unwrap())
        .await
        .unwrap();
    let p = c.packs_written[0].clone();
    assert!(p.hash.is_some());
    let mut b = sh.store.get_blob(&p.key).unwrap().unwrap();
    let n = b.len();
    b[n - 1] ^= 1;
    sh.store.stage(&p.key, &b);
    let (s, j) = call(&cold(&sh.dynstore), "GET", R, Some(&sh.admin), None).await;
    assert_eq!(s.as_u16(), 500, "{j}");
    assert!(
        j.to_string().contains("does not match its recorded hash"),
        "{j}"
    );
}
