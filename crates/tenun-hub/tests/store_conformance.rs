//! Store conformance: every backend behaves the same.
//!
//! * `LogStore` primitives (conditional log slots, create-only blobs, packs,
//!   repository metadata, hub seed, tokens) on MemStore.
//! * The same API workload on every backend (in memory, FsStore, MemStore) shows the same repository, before and after a restart / cold
//!   load (times and the hub's own key aside).

mod common;

use std::sync::Arc;

use axum::Router;
use common::*;
use serde_json::{json, Value as J};
use tenun_core::hash::hex;
use tenun_hub::api::{router_with, Config};
use tenun_hub::store::entry::Entry;
use tenun_hub::store::mem::MemStore;
use tenun_hub::store::{Created, LogItem, LogStore, PackRef, RepoMeta};
use tenun_hub::Hub;

fn meta(name: &str, id: &str) -> RepoMeta {
    RepoMeta {
        name: name.into(),
        description: "d".into(),
        id: id.into(),
        accept_legacy_v1: false,
        created: 1,
    }
}

/// The primitives every shared store must provide.
fn log_store_conformance(st: &dyn LogStore) {
    // Hub seed: created once, then stable.
    let a = st.hub_seed().unwrap();
    assert_eq!(st.hub_seed().unwrap(), a);

    // Repository metadata: unique names and ids.
    assert_eq!(
        st.create_meta(&meta("o/a", &"11".repeat(32))).unwrap(),
        Created::Yes
    );
    assert_eq!(
        st.create_meta(&meta("o/a", &"22".repeat(32))).unwrap(),
        Created::NameTaken
    );
    assert_eq!(
        st.create_meta(&meta("o/b", &"11".repeat(32))).unwrap(),
        Created::IdTaken
    );
    assert_eq!(
        st.create_meta(&meta("o/b", &"22".repeat(32))).unwrap(),
        Created::Yes
    );
    let mut names = st.repo_names().unwrap();
    names.sort();
    assert_eq!(names, vec!["o/a".to_string(), "o/b".to_string()]);
    assert_eq!(
        st.get_meta("o/a").unwrap().unwrap(),
        meta("o/a", &"11".repeat(32))
    );
    assert!(st.get_meta("o/zz").unwrap().is_none());

    // Log slots: one writer per slot, finalize only by the reserving writer.
    assert!(st.log_reserve("o/a", 1, "w1", 100).unwrap());
    assert!(!st.log_reserve("o/a", 1, "w2", 101).unwrap());
    match st.log_get("o/a", 1).unwrap() {
        Some(LogItem::Reserved { writer, at }) => assert_eq!((writer.as_str(), at), ("w1", 100)),
        other => panic!("{other:?}"),
    }
    assert!(!st.log_finalize("o/a", 1, "w2", "{}", false).unwrap());
    let e1 = Entry::noop(5, "one").to_json();
    assert!(st.log_finalize("o/a", 1, "w1", &e1, false).unwrap());
    assert!(
        !st.log_finalize("o/a", 1, "w1", &e1, false).unwrap(),
        "final slots stay final"
    );
    assert!(st.log_reserve("o/a", 2, "w2", 200).unwrap());
    // Takeover of a dead writer's slot.
    let e2 = Entry::noop(6, "taken over").to_json();
    assert!(!st.log_takeover("o/a", 2, "w9", &e2).unwrap());
    assert!(st.log_takeover("o/a", 2, "w2", &e2).unwrap());
    for i in 3..=12 {
        assert!(st.log_reserve("o/a", i, "w", i as i64).unwrap());
        assert!(st
            .log_finalize("o/a", i, "w", &Entry::noop(i as i64, "x").to_json(), i == 8)
            .unwrap());
    }
    assert!(st.log_reserve("o/a", 13, "w", 13).unwrap());
    let all = st.log_after("o/a", 0, 100).unwrap();
    assert_eq!(
        all.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        (1..=13).collect::<Vec<_>>()
    );
    assert!(matches!(&all[0].1, LogItem::Final(j) if *j == e1));
    assert!(matches!(&all[12].1, LogItem::Reserved { .. }));
    let page = st.log_after("o/a", 4, 3).unwrap();
    assert_eq!(
        page.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        vec![5, 6, 7]
    );
    assert!(
        st.log_after("o/b", 0, 10).unwrap().is_empty(),
        "logs are per repository"
    );

    // Blobs: create-only (the first bytes win), missing is None, delete.
    st.put_blob("t/x", b"first").unwrap();
    st.put_blob("t/x", b"second").unwrap();
    assert_eq!(st.get_blob("t/x").unwrap().unwrap(), b"first");
    assert!(st.get_blob("t/missing").unwrap().is_none());
    st.put_blob("t/y", &vec![7u8; 3 << 20]).unwrap();
    let got = st
        .get_blobs(&["t/y".into(), "t/missing".into(), "t/x".into()])
        .unwrap();
    assert_eq!(got[0].as_ref().unwrap().len(), 3 << 20);
    assert!(got[1].is_none());
    assert_eq!(got[2].as_deref(), Some(&b"first"[..]));
    st.delete_blob("t/x").unwrap();
    assert!(st.get_blob("t/x").unwrap().is_none());
    st.delete_blob("t/x").unwrap();

    // Packs: one per end.
    let p = PackRef {
        start: 1,
        end: 10,
        key: "k".into(),
        state_root: "r".into(),
        set_digest: "d".into(),
        changes: 3,
        bytes: 9,
        hash: None,
    };
    assert!(st.add_pack("o/a", &p).unwrap());
    assert!(!st.add_pack("o/a", &p).unwrap());
    let p2 = PackRef {
        start: 1,
        end: 20,
        ..p.clone()
    };
    assert!(st.add_pack("o/a", &p2).unwrap());
    let mut ps = st.packs("o/a").unwrap();
    ps.sort_by_key(|p| p.end);
    assert_eq!(ps, vec![p, p2.clone()]);
    assert!(st.packs("o/b").unwrap().is_empty());

    // Operator tools (review 2): replace a pack only if unchanged, rewrite a
    // final entry only if unchanged, restore a deleted blob from its versions.
    let p3 = PackRef {
        key: "k3".into(),
        ..p2.clone()
    };
    assert!(!st.replace_pack("o/a", &p3, &p3).unwrap(), "old must match");
    assert!(st.replace_pack("o/a", &p2, &p3).unwrap());
    assert!(st.packs("o/a").unwrap().contains(&p3));
    assert!(st.log_reserve("o/op", 1, "w", 1).unwrap());
    assert!(st.log_finalize("o/op", 1, "w", "e1", false).unwrap());
    assert!(!st.log_rewrite("o/op", 1, "other", "e2").unwrap());
    assert!(st.log_rewrite("o/op", 1, "e1", "e2").unwrap());
    assert!(matches!(st.log_get("o/op", 1).unwrap(), Some(LogItem::Final(e)) if e == "e2"));
    st.put_blob("repos/o__op/seg/x.seg", b"bytes").unwrap();
    st.delete_blob("repos/o__op/seg/x.seg").unwrap();
    assert!(st.get_blob("repos/o__op/seg/x.seg").unwrap().is_none());
    assert!(st.restore_blob("repos/o__op/seg/x.seg").unwrap());
    assert_eq!(
        st.get_blob("repos/o__op/seg/x.seg").unwrap().as_deref(),
        Some(&b"bytes"[..])
    );
    assert!(!st.restore_blob("repos/o__op/seg/never.seg").unwrap());

    // Tokens: hashes only, revocation, bootstrap tokens stay revoked (M4).
    let t = st.tokens();
    let (tok, rec) = t
        .create("ci", vec!["o/*".into()], true, false, vec![])
        .unwrap();
    assert!(tok.starts_with("tenun_"));
    assert_eq!(t.lookup(&tok).unwrap().id, rec.id);
    assert!(t.lookup("tenun_nope").is_none());
    assert!(
        t.create("x", vec![], true, false, vec![]).is_err(),
        "validates like the CLI"
    );
    assert!(t.list().unwrap().iter().all(|r| r.hash != tok));
    assert!(t.ensure("tenun_boot", "bootstrap-admin").unwrap());
    assert!(!t.ensure("tenun_boot", "bootstrap-admin").unwrap());
    let boot_id = tenun_hub::auth::hash_token("tenun_boot")[..12].to_string();
    assert_eq!(t.revoke(&boot_id).unwrap().len(), 1);
    assert!(
        !t.ensure("tenun_boot", "bootstrap-admin").unwrap(),
        "M4: stays revoked"
    );
    assert!(t.revoke(&boot_id).is_err());
    assert_eq!(t.count(), 1);
}

#[test]
fn memstore_conformance() {
    log_store_conformance(MemStore::new().as_ref());
}

// ---------------------------------------------------------------- the API workload

/// Run the fleet workload in a fixed order through the API (no auth).
async fn workload(app: &Router) -> Vec<J> {
    let (s, j) = call(
        app,
        "POST",
        "/api/repos",
        None,
        Some(json!({"name": NAME, "id": hex(&RID)})),
    )
    .await;
    assert_eq!(s.as_u16(), 201, "{j}");
    let f = Fleet::new();
    let (s, _) = call(
        app,
        "POST",
        &format!("{R}/roots"),
        None,
        Some(json!({"roots": [root_hex(&f)]})),
    )
    .await;
    assert!(s.is_success());
    let mut replies = Vec::new();
    let mut batches = f.batches();
    // Grants and the CI attestation first, in a fixed order, so most work is admitted.
    batches.sort_by_key(|b| {
        std::cmp::Reverse(b.iter().filter(|c| c.body.msg.starts_with("grant")).count())
    });
    for (i, b) in batches.iter().enumerate() {
        let (s, j) = push(app, None, b).await;
        assert!(s.is_success(), "{j}");
        replies.push(j);
        if i == 20 {
            let key = hex(&f.agents[7].public());
            let (s, j) = call(app, "POST", &format!("{R}/agents/{key}/revoke"), None, None).await;
            assert!(s.is_success(), "{j}");
        }
    }
    let key = hex(&f.agents[5].public());
    let (s, _) = call(
        app,
        "POST",
        &format!("{R}/agents"),
        None,
        Some(json!({"key": key, "label": "five", "kind": "ci", "owner": "ops"})),
    )
    .await;
    assert!(s.is_success());
    let (s, _) = call(app, "POST", &format!("{R}/git-exports"), None,
        Some(json!({"state_root": "ab".repeat(32), "branch": "tenun/main", "commit": "cd".repeat(20)}))).await;
    assert!(s.is_success());
    replies
}

/// Snapshot without times and with the hub's key replaced.
fn normalized(hub: &Hub) -> J {
    let mut j = snapshot(&hub.fresh(NAME).unwrap());
    let hk = hex(&hub.key.public());
    strip(&mut j, &hk);
    // Grants are listed newest first by receive time (wall clock): order by id.
    if let Some(g) = j["grants"].as_array_mut() {
        g.sort_by_key(|x| x["id"].to_string());
    }
    j
}

fn strip(j: &mut J, hub_key: &str) {
    match j {
        J::Object(m) => {
            for k in ["time", "last_active", "revoked_at", "at"] {
                m.remove(k);
            }
            for v in m.values_mut() {
                strip(v, hub_key);
            }
        }
        J::Array(a) => {
            for v in a {
                strip(v, hub_key);
            }
            // The agent list is ordered by change count, then label: stable.
        }
        J::String(s) if s.contains(hub_key) => *s = s.replace(hub_key, "HUB"),
        J::String(s) if s.contains(&hub_key[..8]) => *s = s.replace(&hub_key[..8], "HUB8"),
        _ => {}
    }
}

fn open_app(hub: Arc<Hub>) -> Router {
    router_with(
        hub,
        None,
        Config {
            write_rate: 0.0,
            read_rate: 0.0,
            ..Config::default()
        },
    )
}

/// Workload on a backend, its snapshot, and the snapshot after a reopen.
async fn run_backend(open: impl Fn() -> Arc<Hub>) -> (J, J, Vec<J>) {
    let hub = open();
    let replies = workload(&open_app(hub.clone())).await;
    let before = normalized(&hub);
    drop(hub);
    let again = open();
    (before, normalized(&again), replies)
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tenun-conf-{tag}-{}-{}",
        std::process::id(),
        tenun_hub::state::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_backend_shows_the_same_repository() {
    // In memory (no restart possible: compare with itself).
    let mem = Hub::open(None).unwrap();
    let r_mem = workload(&open_app(mem.clone())).await;
    let s_mem = normalized(&mem);
    // FsStore, then a restart.
    let dir = tmpdir("fs");
    let (s_fs, s_fs2, r_fs) = run_backend(|| Hub::open(Some(&dir)).unwrap()).await;
    assert_same(&s_fs, &s_fs2, "FsStore after restart");
    assert_same(&s_mem, &s_fs, "in memory vs FsStore");
    // MemStore (shared log), then a cold load on a new copy.
    let store = MemStore::new();
    let (s_log, s_log2, r_log) = run_backend(|| Hub::open_store(store.clone()).unwrap()).await;
    assert_same(&s_log, &s_log2, "MemStore after cold load");
    assert_same(&s_mem, &s_log, "in memory vs MemStore");
    // Packed, then loaded again.
    let key = Hub::open_store(store.clone()).unwrap().key.public();
    tenun_hub::store::pack::compact(store.as_ref(), NAME, key, 1).unwrap();
    assert_same(
        &s_log,
        &normalized(&Hub::open_store(store.clone()).unwrap()),
        "MemStore from packs",
    );
    // Same push reports everywhere.
    assert_eq!(r_mem, r_fs);
    assert_eq!(r_mem, r_log);
    // The workload exercised enforcement, rejections and a hub revoke.
    let sum = &s_mem["summary"];
    assert!(sum["rejected"].as_u64().unwrap() >= 4, "{sum}");
    assert!(sum["changes"].as_u64().unwrap() >= 40, "{sum}");
    assert!(s_mem["agents"].to_string().contains("\"revoked\":true"));
}
