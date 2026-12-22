//! Cold-load time of a repository (the hosted design's biggest risk: a hub
//! copy that has not seen a repository must replay it before answering).
//! In-process proxy: MemStore (no network), packed by the compactor, with
//! roots and enforcement, 500 agents each editing their own module.
//!
//! Run (release-like test profile):
//!   cargo test -p tenun-hub --test cold_load -- --ignored --nocapture
//! `TENUN_COLD_SIZES=10000,100000` picks the sizes.

mod common;

use std::sync::Arc;
use std::time::Instant;

use common::*;
use tenun_core::caps::WRITE;
use tenun_core::{Keypair, Repo};
use tenun_hub::store::entry;
use tenun_hub::store::mem::MemStore;
use tenun_hub::store::pack;
use tenun_hub::{Hub, Mutation};

const AGENTS: usize = 500;
const PER_PUSH: usize = 50;

/// `n` changes: grants, then agents' edits, as pushes of 50 changes.
fn workload(n: usize) -> (Keypair, Vec<Vec<Arc<tenun_core::Change>>>) {
    let root = Keypair::derive("cold", 0);
    let agents: Vec<Keypair> = (0..AGENTS)
        .map(|i| Keypair::derive("cold", 1 + i as u64))
        .collect();
    let mut all = Vec::with_capacity(n);
    for (i, a) in agents.iter().enumerate() {
        all.push(grant(
            &root,
            a,
            &format!("agent-{i}"),
            &[&format!("svc{i}/")],
            WRITE,
        ));
    }
    let mut locals: Vec<Repo> = (0..AGENTS)
        .map(|_| {
            let mut r = Repo::new();
            r.repo_id = Some(RID);
            r
        })
        .collect();
    let mut v = 0;
    while all.len() < n {
        let i = v % AGENTS;
        let path = format!("svc{i}/m.py");
        let src = format!(
            "def handler(x):\n    return x + {v}\n\ndef helper(y):\n    return y * {}\n\nLIMIT = {}\n",
            v / AGENTS,
            v % 97
        );
        let ops = tenun_lang::import_module(&locals[i], &path, &src).unwrap();
        let c = sign(&agents[i], locals[i].heads(), ops, &format!("edit {v}"));
        locals[i].insert(c.clone());
        all.push(c);
        v += 1;
    }
    let batches = all.chunks(PER_PUSH).map(|c| c.to_vec()).collect();
    (root, batches)
}

fn measure(n: usize) {
    let store = MemStore::new();
    measure_on(n, store.clone(), Some(store), true);
}

fn measure_on(
    n: usize,
    store: Arc<dyn tenun_hub::store::LogStore>,
    mem: Option<Arc<MemStore>>,
    with_fs: bool,
) {
    let t = Instant::now();
    let (root, batches) = workload(n);
    let gen = t.elapsed();
    let hub = Hub::open_store(store.clone()).unwrap();
    let h = hub.create_new_repo_with(NAME, "", Some(RID)).unwrap();
    hub.mutate(&h, |s, t| {
        let op = entry::Op::Roots {
            roots: vec![tenun_core::hash::hex(&root.public())],
            enforce: Some(true),
        };
        s.set_roots(vec![root.public()], Some(true))?;
        Ok(Mutation::new(entry::Entry { t, op }, ()))
    })
    .unwrap();
    let t = Instant::now();
    for b in batches {
        hub.mutate(&h, |s, t| {
            let (e, rep, out) = entry::push_live(s, b, 0, None, t);
            Ok(Mutation {
                entry: e,
                stored: rep.stored.clone(),
                tombs: rep.tombs.clone(),
                out,
                events: vec![],
            })
        })
        .unwrap();
    }
    let ingest = t.elapsed();
    let (changes, root_hash) = {
        let s = h.state.read().unwrap();
        (s.repo.len(), s.repo.state_root())
    };
    assert_eq!(changes, n, "every change admitted");
    let key = hub.key.public();
    let seg_bytes = mem.as_ref().map(|m| m.blob_bytes("repos/")).unwrap_or(0);
    // Unpacked: one segment per push entry.
    let t = Instant::now();
    let l = pack::load(store.as_ref(), NAME, key, |_, _, _| {})
        .unwrap()
        .unwrap();
    let unpacked = t.elapsed();
    assert_eq!(l.state.repo.state_root(), root_hash);
    let t = Instant::now();
    let c = pack::compact(store.as_ref(), NAME, key, 1).unwrap();
    let compact = t.elapsed();
    let pack_bytes: usize = c.packs_written.iter().map(|p| p.bytes).sum();
    let calls = |m: &Option<Arc<MemStore>>| {
        m.as_ref()
            .and_then(|m| m.calls().get("get_blob").copied())
            .unwrap_or(0)
    };
    let gets_before = calls(&mem);
    let t = Instant::now();
    let l = pack::load(store.as_ref(), NAME, key, |_, _, _| {})
        .unwrap()
        .unwrap();
    let packed = t.elapsed();
    let gets = calls(&mem) - gets_before;
    assert_eq!(l.state.repo.state_root(), root_hash);
    // The same history as a data directory (FsStore) for comparison.
    let mut fs_load = std::time::Duration::ZERO;
    if with_fs {
        let dir = std::env::temp_dir().join(format!("tenun-cold-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let fs = Hub::open(Some(&dir)).unwrap();
            let fh = fs.create_new_repo_with(NAME, "", Some(RID)).unwrap();
            let mut s = fh.state.write().unwrap();
            s.set_roots(vec![root.public()], Some(true)).unwrap();
            let (_, b) = workload(n);
            for b in b {
                s.ingest(b.into_iter().map(|c| (c, 1)).collect());
            }
        }
        let t = Instant::now();
        let fs = Hub::open(Some(&dir)).unwrap();
        fs_load = t.elapsed();
        assert_eq!(fs.get(NAME).unwrap().state.read().unwrap().repo.len(), n);
        let _ = std::fs::remove_dir_all(&dir);
    }
    println!(
        "COLD-LOAD ({}) n={n}: entries={} segments={:.1} MB packs={} ({:.1} MB) | generate {:.1}s, ingest {:.1}s ({:.0}/s) | \
         cold load from segments {:.2}s, compact {:.2}s, cold load from packs {:.2}s ({} blob GETs) | FsStore load {:.2}s",
        store.kind(),
        n.div_ceil(PER_PUSH) + 1,
        seg_bytes as f64 / 1e6,
        c.packs_written.len(),
        pack_bytes as f64 / 1e6,
        gen.as_secs_f64(),
        ingest.as_secs_f64(),
        n as f64 / ingest.as_secs_f64(),
        unpacked.as_secs_f64(),
        compact.as_secs_f64(),
        packed.as_secs_f64(),
        gets,
        fs_load.as_secs_f64(),
    );
}

#[test]
#[ignore]
fn cold_load_times() {
    let sizes = std::env::var("TENUN_COLD_SIZES").unwrap_or_else(|_| "10000,100000".into());
    for n in sizes.split(',').filter_map(|s| s.trim().parse().ok()) {
        measure(n);
    }
}

#[test]
fn cold_load_small() {
    measure(1000);
}
