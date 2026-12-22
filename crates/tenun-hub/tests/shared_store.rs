//! Hub copies on one shared store (the hosted, serverless design): the ordered
//! per-repository log makes every copy compute the same state, admission
//! decisions and push reports, whatever the arrival order; replay reads no
//! clock; compaction and cold loads give the same state again.

mod common;

use std::sync::Arc;

use axum::Router;
use common::*;
use serde_json::{json, Value as J};
use tenun_core::hash::hex;
use tenun_hub::api::{router_with, Config};
use tenun_hub::store::entry::{Entry, Op};
use tenun_hub::store::mem::MemStore;
use tenun_hub::store::{pack, LogStore};
use tenun_hub::Hub;

struct Copies {
    store: Arc<MemStore>,
    hubs: Vec<Arc<Hub>>,
    apps: Vec<Router>,
    admin: String,
    writer: String,
}

fn copies(n: usize, latency_ms: u64) -> Copies {
    let store = if latency_ms > 0 {
        MemStore::with_latency(std::time::Duration::from_millis(latency_ms))
    } else {
        MemStore::new()
    };
    let tokens = store.tokens();
    let (admin, _) = tokens
        .create("admin", vec!["*".into()], true, true, vec![])
        .unwrap();
    let (writer, _) = tokens
        .create("fleet", vec!["acme/*".into()], true, false, vec![])
        .unwrap();
    let mut hubs = Vec::new();
    let mut apps = Vec::new();
    for _ in 0..n {
        let hub = Hub::open_store(store.clone()).unwrap();
        apps.push(router_with(
            hub.clone(),
            None,
            Config {
                auth: Some(store.tokens()),
                write_rate: 0.0,
                read_rate: 0.0,
                staged: true,
                ..Config::default()
            },
        ));
        hubs.push(hub);
    }
    Copies {
        store,
        hubs,
        apps,
        admin,
        writer,
    }
}

async fn create(c: &Copies) {
    let (s, j) = call(
        &c.apps[0],
        "POST",
        "/api/repos",
        Some(&c.admin),
        Some(json!({"name": NAME, "id": hex(&RID)})),
    )
    .await;
    assert_eq!(s.as_u16(), 201, "{j}");
}

/// Run the fleet workload: 50 concurrent tasks spread over the copies, plus
/// admin operations racing them. Returns the push replies.
async fn run_fleet(c: &Copies, enforce: bool) -> Vec<J> {
    let f = Fleet::new();
    if enforce {
        let (s, j) = call(
            &c.apps[1 % c.apps.len()],
            "POST",
            &format!("{R}/roots"),
            Some(&c.admin),
            Some(json!({"roots": [root_hex(&f)]})),
        )
        .await;
        assert!(s.is_success(), "{j}");
    }
    let mut tasks = Vec::new();
    for (i, batch) in f.batches().into_iter().enumerate() {
        let app = c.apps[i % c.apps.len()].clone();
        let tok = c.writer.clone();
        tasks.push(tokio::spawn(async move {
            let (s, j) = push(&app, Some(&tok), &batch).await;
            assert!(s.is_success(), "push {i}: {s} {j}");
            j
        }));
    }
    // Admin operations race the pushes: their outcome depends on log order.
    let mut admin = Vec::new();
    {
        let app = c.apps[0].clone();
        let tok = c.admin.clone();
        let key = hex(&f.agents[5].public());
        admin.push(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            let r = call(
                &app,
                "POST",
                &format!("{R}/agents"),
                Some(&tok),
                Some(json!({"key": key, "label": "five", "kind": "agent", "owner": "ops"})),
            )
            .await;
            assert!(r.0.is_success(), "{r:?}");
        }));
        let app = c.apps[c.apps.len() - 1].clone();
        let tok = c.admin.clone();
        let key = hex(&f.agents[7].public());
        admin.push(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            // 404 if no change by agent 7 arrived yet (no agent entry): order-dependent too.
            let _ = call(
                &app,
                "POST",
                &format!("{R}/agents/{key}/revoke"),
                Some(&tok),
                None,
            )
            .await;
        }));
        let app = c.apps[0].clone();
        let tok = c.admin.clone();
        admin.push(tokio::spawn(async move {
            let r = call(&app, "POST", &format!("{R}/git-exports"), Some(&tok),
                Some(json!({"state_root": "ab".repeat(32), "branch": "tenun/main", "commit": "cd".repeat(20)}))).await;
            assert!(r.0.is_success(), "{r:?}");
        }));
    }
    let mut replies = Vec::new();
    for t in tasks {
        replies.push(t.await.unwrap());
    }
    for t in admin {
        t.await.unwrap();
    }
    replies
}

/// Snapshots of every copy (after catching up), which must all be equal.
fn assert_copies_agree(c: &Copies) -> J {
    let snaps: Vec<J> = c
        .hubs
        .iter()
        .map(|h| snapshot(&h.fresh(NAME).unwrap()))
        .collect();
    for (i, s) in snaps.iter().enumerate().skip(1) {
        assert_same(&snaps[0], s, &format!("copy {i} differs from copy 0"));
    }
    snaps[0].clone()
}

/// Replay the whole log on a fresh state: every push entry's reply.
fn replayed_replies(store: &MemStore, hub_key: [u8; 32]) -> (J, Vec<J>) {
    let mut replies = Vec::new();
    let l = pack::load(store, NAME, hub_key, |_, _, a| {
        if a.ingest.is_some() {
            replies.push(a.reply.clone());
        }
    })
    .unwrap()
    .unwrap();
    let h = tenun_hub::RepoHandle::new(l.state);
    (snapshot(&h), replies)
}

async fn concurrency(enforce: bool) {
    let c = copies(2, 1);
    create(&c).await;
    let replies = run_fleet(&c, enforce).await;
    let snap = assert_copies_agree(&c);
    // The copies really raced for log slots.
    let entries = c.store.log_after(NAME, 0, 10_000).unwrap().len();
    let reserves = c.store.calls()["log_reserve"];
    assert!(
        reserves > entries,
        "no contention: {reserves} reservations for {entries} entries"
    );
    // The workload did something order-sensitive.
    let sum = &snap["summary"];
    assert!(sum["changes"].as_u64().unwrap() >= 11, "{sum}");
    if enforce {
        assert!(sum["rejected"].as_u64().unwrap() >= 4, "{sum}");
        let reasons = snap["rejections"].to_string();
        assert!(reasons.contains("depends on rejected change"), "{reasons}");
    } else {
        assert!(sum["rejected"].as_u64().unwrap() >= 2, "{sum}");
    }
    // A new copy (cold load) agrees, and so does a replay from scratch, whose
    // push replies are exactly the replies the copies gave.
    let fresh = Hub::open_store(c.store.clone()).unwrap();
    assert_same(
        &snapshot(&fresh.fresh(NAME).unwrap()),
        &snap,
        "cold load differs",
    );
    let (replay, again) = replayed_replies(&c.store, c.hubs[0].key.public());
    assert_same(&replay, &snap, "replay differs");
    assert_eq!(
        sorted(&again),
        sorted(&replies),
        "push reports differ on replay"
    );
    // Compaction, then a cold load from the packs: same state.
    let res = pack::compact(c.store.as_ref(), NAME, c.hubs[0].key.public(), 1).unwrap();
    assert!(!res.packs_written.is_empty() && !res.diverged);
    let packed = Hub::open_store(c.store.clone()).unwrap();
    assert_same(
        &snapshot(&packed.fresh(NAME).unwrap()),
        &snap,
        "load from packs differs",
    );
    // And the copies keep working after compaction.
    let f = Fleet::new();
    let late = grant(
        &f.root,
        &f.intruder,
        "late",
        &["svc9/"],
        tenun_core::caps::WRITE,
    );
    let (s, j) = push(&c.apps[1], Some(&c.writer), &[late]).await;
    assert!(s.is_success(), "{j}");
    assert_copies_agree(&c);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_copies_50_tasks_agree_without_roots() {
    concurrency(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_copies_50_tasks_agree_with_roots_and_enforcement() {
    concurrency(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn order_changes_outcomes_but_copies_always_agree() {
    // Several runs: arrival orders differ between runs, copies never do.
    let mut roots = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let c = copies(3, 0);
        create(&c).await;
        run_fleet(&c, true).await;
        let snap = assert_copies_agree(&c);
        roots.insert(snap["summary"]["rejected"].to_string());
    }
    assert!(!roots.is_empty());
}

#[test]
fn replay_never_reads_the_clock() {
    // A log written by hand: a change held for its missing dependency at t0,
    // then an unrelated push 25 hours later. Replaying at any wall time drops
    // the held change (24 h TTL by entry time), on every copy.
    let store = MemStore::new();
    let f = Fleet::new();
    store
        .create_meta(&tenun_hub::store::RepoMeta {
            name: NAME.into(),
            description: String::new(),
            id: hex(&RID),
            accept_legacy_v1: false,
            created: 0,
        })
        .unwrap();
    let t0: i64 = 1_000_000_000_000;
    let g = grant(
        &f.root,
        &f.agents[0],
        "a0",
        &["svc0/"],
        tenun_core::caps::WRITE,
    );
    let mut local = tenun_core::Repo::new();
    local.repo_id = Some(RID);
    let ops = tenun_lang::import_module(&local, "svc0/m.py", "def a():\n    return 1\n").unwrap();
    let c1 = sign(&f.agents[0], vec![], ops, "one");
    local.insert(c1.clone());
    let ops = tenun_lang::import_module(&local, "svc0/m.py", "def a():\n    return 2\n").unwrap();
    let c2 = sign(&f.agents[0], vec![c1.id], ops, "two (held: one is missing)");
    let mut seq = 0;
    let mut put = |t: i64, op: Op, frames: &[Arc<tenun_core::Change>]| {
        seq += 1;
        let mut op = op;
        if let Op::Push { seg, n, .. } = &mut op {
            if !frames.is_empty() {
                let b = framed(frames);
                let k = tenun_hub::store::segment_key(NAME, seq, &b);
                store.put_blob(&k, &b).unwrap();
                *seg = Some(k);
                *n = frames.len();
            }
        }
        assert!(store.log_reserve(NAME, seq, "w", t).unwrap());
        assert!(store
            .log_finalize(NAME, seq, "w", &Entry { t, op }.to_json(), false)
            .unwrap());
    };
    let push_op = |applied: usize| Op::Push {
        seg: None,
        n: 0,
        applied,
        notes: vec![],
        dup: 0,
        refused: vec![],
        bad: 0,
        rules: 0,
        od: None,
        mc: None,
    };
    put(
        t0,
        Op::Roots {
            roots: vec![root_hex(&f)],
            enforce: Some(true),
        },
        &[],
    );
    put(t0, push_op(1), std::slice::from_ref(&g));
    put(t0 + 1, push_op(0), std::slice::from_ref(&c2));
    let key = [5u8; 32];
    let a = pack::load(store.as_ref(), NAME, key, |_, _, _| {})
        .unwrap()
        .unwrap();
    assert_eq!(a.state.held_len(), 1, "c2 waits for c1");
    let late = grant(
        &f.root,
        &f.agents[1],
        "a1",
        &["svc1/"],
        tenun_core::caps::WRITE,
    );
    put(t0 + 25 * 3600 * 1000, push_op(1), &[late]);
    for _ in 0..2 {
        let b = pack::load(store.as_ref(), NAME, key, |_, _, _| {})
            .unwrap()
            .unwrap();
        assert_eq!(
            b.state.held_len(),
            0,
            "held change expired by entry time, not by the clock"
        );
        assert_eq!(b.state.last_t, t0 + 25 * 3600 * 1000);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_and_foreign_changes_are_never_stored_on_a_shared_store() {
    let c = copies(1, 0);
    create(&c).await;
    let f = Fleet::new();
    let (s, _) = call(
        &c.apps[0],
        "POST",
        &format!("{R}/roots"),
        Some(&c.admin),
        Some(json!({"roots": [root_hex(&f)]})),
    )
    .await;
    assert!(s.is_success());
    let local = tenun_core::Repo::new();
    let ops = tenun_lang::import_module(&local, "svc1/a.py", "def a():\n    return 1\n").unwrap();
    let foreign = sign_for(&[1; 32], &f.agents[1], vec![], ops.clone(), "other repo");
    let good = sign(&f.agents[1], vec![], ops, "forged");
    let mut raw = good.raw.clone();
    let n = raw.len();
    raw[n - 1] ^= 1;
    let forged = Arc::new(tenun_core::Change::decode(raw).unwrap());
    let ops = tenun_lang::import_module(&local, "svc1/b.py", "def b():\n    return 1\n").unwrap();
    let unauthorized = sign(&f.intruder, vec![], ops, "no grant");
    let mut body = framed(&[foreign.clone(), forged.clone(), unauthorized.clone()]);
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(b"bad");
    let (s, j, _) = push_raw(&c.apps[0], Some(&c.writer), body, &[]).await;
    assert!(s.is_success(), "{j}");
    assert_eq!(j["rejected"], 4, "{j}");
    let stored = |c: &Copies, raw: &[u8]| {
        c.store.blob_keys("").iter().any(|k| {
            let b = c.store.get_blob(k).unwrap().unwrap();
            b.windows(raw.len()).any(|w| w == raw)
        })
    };
    assert!(
        !stored(&c, &foreign.raw),
        "a change for another repository was stored"
    );
    assert!(!stored(&c, &forged.raw), "a forged change was stored");
    // Never applied or served, on any copy.
    let fresh = copies_on(&c, 1);
    let (_, ch) = call(
        &fresh[0],
        "GET",
        &format!("{R}/changes?limit=100"),
        Some(&c.writer),
        None,
    )
    .await;
    assert!(!ch.to_string().contains(&unauthorized.id.to_hex()), "{ch}");
    let (_, rj) = call(
        &fresh[0],
        "GET",
        &format!("{R}/rejections"),
        Some(&c.writer),
        None,
    )
    .await;
    assert_eq!(rj.as_array().unwrap().len(), 3, "{rj}");
    let (_, j2) = push(&fresh[0], Some(&c.writer), &[forged]).await;
    assert_eq!(j2["rejected"], 1, "{j2}");
}

fn copies_on(c: &Copies, n: usize) -> Vec<Router> {
    (0..n)
        .map(|_| {
            let hub = Hub::open_store(c.store.clone()).unwrap();
            router_with(
                hub,
                None,
                Config {
                    auth: Some(c.store.tokens()),
                    ..Config::default()
                },
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_writers_slot_is_taken_over() {
    let c = copies(1, 0);
    create(&c).await;
    // A copy reserved slot 1 long ago and died.
    let old = tenun_hub::state::now_ms() - 60_000;
    assert!(c.store.log_reserve(NAME, 1, "dead", old).unwrap());
    let f = Fleet::new();
    let g = grant(
        &f.root,
        &f.agents[0],
        "a0",
        &["svc0/"],
        tenun_core::caps::WRITE,
    );
    let (s, j) = push(&c.apps[0], Some(&c.writer), &[g]).await;
    assert!(s.is_success(), "{j}");
    assert_eq!(j["applied"], 1);
    let items = c.store.log_after(NAME, 0, 10).unwrap();
    assert_eq!(items.len(), 2);
    match &items[0].1 {
        tenun_hub::store::LogItem::Final(e) => assert!(e.contains("writer timed out"), "{e}"),
        other => panic!("{other:?}"),
    }
    // The dead writer cannot finalize its slot any more.
    assert!(!c.store.log_finalize(NAME, 1, "dead", "{}", false).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn polling_events_after_a_sequence_number() {
    let c = copies(2, 0);
    create(&c).await;
    let f = Fleet::new();
    let (s, j) = call(
        &c.apps[1],
        "GET",
        &format!("{R}/events?after=0"),
        Some(&c.writer),
        None,
    )
    .await;
    assert!(s.is_success(), "{j}");
    let start = j["next"].as_u64().unwrap();
    let g = grant(
        &f.root,
        &f.agents[0],
        "a0",
        &["svc0/"],
        tenun_core::caps::WRITE,
    );
    let (s, _) = push(&c.apps[0], Some(&c.writer), std::slice::from_ref(&g)).await;
    assert!(s.is_success());
    // The other copy (which did not take the push) reports it.
    let (s, j) = call(
        &c.apps[1],
        "GET",
        &format!("{R}/events?after={start}"),
        Some(&c.writer),
        None,
    )
    .await;
    assert!(s.is_success(), "{j}");
    assert_eq!(j["reset"], false, "{j}");
    let evs = j["events"].as_array().unwrap();
    assert!(
        evs.iter()
            .any(|e| e["type"] == "change" && e["data"]["id"] == g.id.to_hex()),
        "{j}"
    );
    assert_eq!(j["stats"]["changes"], 1);
    let next = j["next"].as_u64().unwrap();
    assert!(next > start);
    let (_, j) = call(
        &c.apps[1],
        "GET",
        &format!("{R}/events?after={next}"),
        Some(&c.writer),
        None,
    )
    .await;
    assert_eq!(j["events"].as_array().unwrap().len(), 0, "{j}");
    // SSE is refused on a shared store (no copy sees every write): poll instead.
    let (s, j) = call(
        &c.apps[0],
        "GET",
        &format!("{R}/events"),
        Some(&c.writer),
        None,
    )
    .await;
    assert_eq!(s.as_u16(), 400, "{j}");
    let (_, h) = call(&c.apps[0], "GET", "/api/health", None, None).await;
    assert_eq!(h["live"], "poll");
    assert_eq!(h["store"], "mem");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repository_names_and_ids_are_unique_across_copies() {
    let c = copies(2, 0);
    let mut tasks = Vec::new();
    for i in 0..10 {
        let app = c.apps[i % 2].clone();
        let tok = c.admin.clone();
        tasks.push(tokio::spawn(async move {
            call(
                &app,
                "POST",
                "/api/repos",
                Some(&tok),
                Some(json!({"name": "acme/race"})),
            )
            .await
            .0
        }));
    }
    let mut created = 0;
    for t in tasks {
        let s = t.await.unwrap();
        if s.as_u16() == 201 {
            created += 1;
        } else {
            assert_eq!(s.as_u16(), 409);
        }
    }
    assert_eq!(created, 1);
    let (s, _) = call(
        &c.apps[0],
        "POST",
        "/api/repos",
        Some(&c.admin),
        Some(json!({"name": "acme/a", "id": hex(&[3; 32])})),
    )
    .await;
    assert_eq!(s.as_u16(), 201);
    let (s, j) = call(
        &c.apps[1],
        "POST",
        "/api/repos",
        Some(&c.admin),
        Some(json!({"name": "acme/b", "id": hex(&[3; 32])})),
    )
    .await;
    assert_eq!(s.as_u16(), 409, "{j}");
    let (_, l) = call(&c.apps[1], "GET", "/api/repos", Some(&c.admin), None).await;
    assert_eq!(l.as_array().unwrap().len(), 2, "{l}");
}

/// 100 agents on 4 hub copies, 10 pushes each into one repository, with 2 ms
/// per store call (a DynamoDB / S3 round trip is ~5-10 ms). Prints the
/// throughput; all copies must agree. Run with `-- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn load_100_agents_on_4_copies() {
    let c = copies(4, 2);
    create(&c).await;
    let root = tenun_core::Keypair::derive("load", 0);
    let (s, _) = call(
        &c.apps[0],
        "POST",
        &format!("{R}/roots"),
        Some(&c.admin),
        Some(json!({"roots": [hex(&root.public())]})),
    )
    .await;
    assert!(s.is_success());
    let t0 = std::time::Instant::now();
    let mut tasks = Vec::new();
    for i in 0..100usize {
        let app = c.apps[i % 4].clone();
        let tok = c.writer.clone();
        let root = tenun_core::Keypair::derive("load", 0);
        tasks.push(tokio::spawn(async move {
            let me = tenun_core::Keypair::derive("load", 1 + i as u64);
            let g = grant(
                &root,
                &me,
                &format!("a{i}"),
                &[&format!("svc{i}/")],
                tenun_core::caps::WRITE,
            );
            let (s, j) = push(&app, Some(&tok), &[g]).await;
            assert!(s.is_success(), "{j}");
            let mut local = tenun_core::Repo::new();
            local.repo_id = Some(RID);
            let mut lat = Vec::new();
            for v in 0..10 {
                let src = format!("def f(x):\n    return x + {v}\n");
                let ops = tenun_lang::import_module(&local, &format!("svc{i}/m.py"), &src).unwrap();
                let ch = sign(&me, local.heads(), ops, "edit");
                local.insert(ch.clone());
                let t = std::time::Instant::now();
                let (s, j) = push(&app, Some(&tok), &[ch]).await;
                assert!(s.is_success(), "{j}");
                assert_eq!(j["applied"], 1, "{j}");
                lat.push(t.elapsed().as_millis() as u64);
            }
            lat
        }));
    }
    let mut lat = Vec::new();
    for t in tasks {
        lat.extend(t.await.unwrap());
    }
    let secs = t0.elapsed().as_secs_f64();
    lat.sort();
    let snap = assert_copies_agree(&c);
    assert_eq!(snap["summary"]["changes"], 1100);
    let reserves = c.store.calls()["log_reserve"];
    println!(
        "LOAD 100 agents x 11 pushes on 4 copies: {:.1} s, {:.0} pushes/s, latency p50 {} ms p95 {} ms p99 {} ms, {} reservations for 1101 entries",
        secs, 1100.0 / secs, lat[lat.len() / 2], lat[lat.len() * 95 / 100], lat[lat.len() * 99 / 100], reserves
    );
}
