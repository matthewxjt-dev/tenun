//! Headline demo: N agents, each with its own replica, edit concurrently and
//! sync by random pairwise gossip (range-based reconciliation). Every replica
//! must converge to byte-identical state and byte-identical rendered source.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use tenun_core::sync::reconcile;
use tenun_core::{Hash, Keypair, Lineage, Repo};

use crate::world::{seed_repo, Agent, EditCfg, EditKind, Rng};

pub struct GossipCfg {
    pub agents: usize,
    pub edits: usize,
    pub edit_rounds: usize,
    pub modules: usize,
    pub defs: usize,
    pub skew: f64,
    pub seed: u64,
}

#[derive(Default)]
struct Traffic {
    protocol: AtomicUsize,
    payload: AtomicUsize,
    sessions: AtomicUsize,
    transferred: AtomicUsize,
}

fn sync_pair(a: &mut Agent, b: &mut Agent, t: &Traffic) {
    let (a_needs, b_needs, st) = reconcile(a.repo.ids(), b.repo.ids());
    t.protocol.fetch_add(st.protocol_bytes, Ordering::Relaxed);
    t.sessions.fetch_add(1, Ordering::Relaxed);
    let to_a: Vec<_> = a_needs
        .iter()
        .map(|id| b.repo.get(id).unwrap().clone())
        .collect();
    let to_b: Vec<_> = b_needs
        .iter()
        .map(|id| a.repo.get(id).unwrap().clone())
        .collect();
    let bytes: usize = to_a.iter().chain(&to_b).map(|c| c.wire_size() + 4).sum();
    t.payload.fetch_add(bytes, Ordering::Relaxed);
    t.transferred
        .fetch_add(to_a.len() + to_b.len(), Ordering::Relaxed);
    a.repo.insert_all(&to_a); // signatures verified in parallel batches
    b.repo.insert_all(&to_b);
}

/// One round of disjoint random pairings, synced in parallel.
fn gossip_round(agents: &mut Vec<Agent>, rng: &mut Rng, t: &Traffic) {
    let mut order: Vec<usize> = (0..agents.len()).collect();
    rng.shuffle(&mut order);
    let mut slots: Vec<Option<Agent>> = agents.drain(..).map(Some).collect();
    let mut pairs: Vec<(Agent, Agent)> = order
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (slots[p[0]].take().unwrap(), slots[p[1]].take().unwrap()))
        .collect();
    pairs.par_iter_mut().for_each(|(a, b)| sync_pair(a, b, t));
    for (a, b) in pairs {
        let (ia, ib) = (a.idx, b.idx);
        slots[ia] = Some(a);
        slots[ib] = Some(b);
    }
    agents.extend(slots.into_iter().map(|s| s.unwrap()));
}

fn converged(agents: &[Agent]) -> bool {
    let d = agents[0].repo.set_digest();
    agents.iter().all(|a| a.repo.set_digest() == d)
}

fn gossip_until_converged(agents: &mut Vec<Agent>, rng: &mut Rng, t: &Traffic) -> usize {
    let mut rounds = 0;
    while !converged(agents) {
        gossip_round(agents, rng, t);
        rounds += 1;
        assert!(rounds < 10_000, "no convergence");
    }
    rounds
}

pub fn run(cfg: &GossipCfg) {
    let t0 = Instant::now();
    let seeder = Keypair::derive("sim seed", 0);
    let (base, seed_changes) = seed_repo(&seeder, cfg.modules, cfg.defs);
    let mut agents: Vec<Agent> = (0..cfg.agents)
        .map(|i| Agent::new(i, cfg.seed, &base))
        .collect();
    let mut rng = Rng::new(cfg.seed);
    let traffic = Traffic::default();
    let ecfg = EditCfg { skew: cfg.skew };
    println!("tenun gossip simulation");
    println!(
        "  agents={} edits/agent={} modules={} defs/module={} seed={} threads={}",
        cfg.agents,
        cfg.edits,
        cfg.modules,
        cfg.defs,
        cfg.seed,
        rayon::current_num_threads()
    );
    println!(
        "  seed codebase: {} changes, {} definitions",
        seed_changes.len(),
        base.live().len()
    );

    // Phase 1: concurrent editing interleaved with gossip.
    let t_edit = Instant::now();
    let kinds: Vec<std::sync::Mutex<[usize; 7]>> = (0..1).map(|_| Default::default()).collect();
    let per_round = cfg.edits.div_ceil(cfg.edit_rounds);
    let mut made = 0;
    let mut edit_time = 0.0;
    let mut sync_time = 0.0;
    let mut peak_conflicts = 0;
    for _ in 0..cfg.edit_rounds {
        let te = Instant::now();
        let m = cfg.modules;
        let count: usize = agents
            .par_iter_mut()
            .map(|a| {
                let mut local = [0usize; 7];
                let mut k = 0;
                for _ in 0..per_round {
                    if let Some((_, kind)) = a.edit(m, &ecfg, None) {
                        local[kind as usize] += 1;
                        k += 1;
                    }
                }
                let mut g = kinds[0].lock().unwrap();
                for i in 0..7 {
                    g[i] += local[i];
                }
                k
            })
            .sum();
        made += count;
        edit_time += te.elapsed().as_secs_f64();
        let ts = Instant::now();
        gossip_round(&mut agents, &mut rng, &traffic);
        sync_time += ts.elapsed().as_secs_f64();
        peak_conflicts = peak_conflicts.max(agents[0].repo.conflicts().len());
    }
    let ts = Instant::now();
    let r1 = gossip_until_converged(&mut agents, &mut rng, &traffic);
    sync_time += ts.elapsed().as_secs_f64();
    let after_edit = t_edit.elapsed();
    let total_changes = agents[0].repo.len();
    let conflicts = agents[0].repo.conflicts().len();
    let k = kinds[0].lock().unwrap();
    println!("\nphase 1: concurrent structural edits + gossip");
    println!(
        "  edits made: {made}  (body {} | add-call {} | rename {} | add-def {} | move {} | delete {})",
        k[EditKind::Body as usize],
        k[EditKind::Call as usize],
        k[EditKind::Rename as usize],
        k[EditKind::Add as usize],
        k[EditKind::Move as usize],
        k[EditKind::Delete as usize]
    );
    println!("  extra gossip rounds to converge after editing stopped: {r1}");
    println!("  total changes in every replica: {total_changes}");
    println!("  conflicts (true same-slot concurrent writes): {conflicts}  (peak seen mid-run on replica 0: {peak_conflicts})");
    println!(
        "  time: {:.2}s  (editing {:.2}s incl. parse+sign, syncing {:.2}s incl. verify)",
        after_edit.as_secs_f64(),
        edit_time,
        sync_time
    );

    // Phase 2: conflicts are resolved by their deterministic owner (one agent per slot).
    let t_res = Instant::now();
    let n = cfg.agents;
    let owner = |l: &Lineage, idx: usize| {
        (l.change.digest[0] as usize * 256 + l.change.digest[1] as usize + l.op as usize) % n == idx
    };
    let resolved: usize = agents
        .par_iter_mut()
        .map(|a| {
            let idx = a.idx;
            let mut k = 0;
            while a
                .edit(cfg.modules, &ecfg, Some(&|l: &Lineage| owner(l, idx)))
                .is_some()
            {
                k += 1;
            }
            k
        })
        .sum();
    let r2 = gossip_until_converged(&mut agents, &mut rng, &traffic);
    println!("\nphase 2: owners resolve conflicts (a resolution is just another change)");
    println!(
        "  resolutions: {resolved}, gossip rounds to re-converge: {r2}, remaining conflicts: {}",
        agents[0].repo.conflicts().len()
    );
    println!("  time: {:.2}s", t_res.elapsed().as_secs_f64());

    // Phase 3: verify convergence: identical set, state root and rendered source everywhere.
    let t_v = Instant::now();
    let digests: BTreeSet<Hash> = agents
        .par_iter()
        .map(|a| a.repo.set_digest())
        .collect::<Vec<_>>()
        .into_iter()
        .collect();
    let roots: BTreeSet<Hash> = agents
        .par_iter()
        .map(|a| a.repo.state_root())
        .collect::<Vec<_>>()
        .into_iter()
        .collect();
    let renders: BTreeSet<Hash> = agents
        .par_iter()
        .map(|a| render_hash(&a.repo))
        .collect::<Vec<_>>()
        .into_iter()
        .collect();
    let files = tenun_lang::render_all(&agents[0].repo);
    let parse_ok = files
        .values()
        .all(|s| tenun_lang::parse_module(&tenun_lang::PYTHON, s).is_ok());
    let lines: usize = files.values().map(|s| s.lines().count()).sum();
    println!(
        "\nphase 3: convergence check across all {} replicas",
        agents.len()
    );
    println!("  distinct change-set digests: {}", digests.len());
    println!("  distinct state roots:        {}", roots.len());
    println!("  distinct rendered codebases: {}", renders.len());
    println!(
        "  rendered output: {} files, {} lines, all valid Python: {parse_ok}",
        files.len(),
        lines
    );
    println!("  check time: {:.2}s", t_v.elapsed().as_secs_f64());

    let proto = traffic.protocol.load(Ordering::Relaxed);
    let payload = traffic.payload.load(Ordering::Relaxed);
    let sessions = traffic.sessions.load(Ordering::Relaxed);
    let moved = traffic.transferred.load(Ordering::Relaxed);
    let avg_change = agents[0]
        .repo
        .changes()
        .map(|c| c.wire_size())
        .sum::<usize>() as f64
        / total_changes as f64;
    println!("\nnetwork");
    println!("  sync sessions: {sessions}, changes transferred: {moved}");
    println!(
        "  reconciliation protocol bytes: {:.1} MB, change payload bytes: {:.1} MB",
        proto as f64 / 1e6,
        payload as f64 / 1e6
    );
    println!(
        "  avg change size: {:.0} B; protocol overhead per transferred change: {:.0} B",
        avg_change,
        proto as f64 / moved.max(1) as f64
    );
    let ok = digests.len() == 1 && roots.len() == 1 && renders.len() == 1 && parse_ok;
    println!(
        "\nRESULT: {}  (total wall time {:.2}s)",
        if ok {
            "CONVERGED - all replicas identical"
        } else {
            "DIVERGED"
        },
        t0.elapsed().as_secs_f64()
    );
    if !ok {
        std::process::exit(1);
    }
}

pub fn render_hash(repo: &Repo) -> Hash {
    let mut w = tenun_core::enc::Writer::default();
    for (k, v) in tenun_lang::render_all(repo) {
        w.str(&k);
        w.str(&v);
    }
    Hash::of(&w.buf)
}
