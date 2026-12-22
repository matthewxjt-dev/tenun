//! Raw throughput of the core: sign, verify, ingest/materialize, state root,
//! and range-based reconciliation at scale.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use rayon::prelude::*;
use tenun_core::change::verify_all;
use tenun_core::sync::reconcile;
use tenun_core::*;

use crate::world::Rng;

fn body(n: u64) -> Value {
    let text = format!("def f(x):\n    return x + {n}");
    Value::Body(Arc::new(Body {
        kind: DefKind::Function,
        content: Hash::of(text.as_bytes()),
        text,
        refs: vec![],
    }))
}

fn rate(n: usize, secs: f64) -> String {
    let r = n as f64 / secs;
    if r > 1e6 {
        format!("{:.2} M/s", r / 1e6)
    } else {
        format!("{:.0} k/s", r / 1e3)
    }
}

/// Generate `n` edit changes over `lineages` definitions from `writers` keys.
/// 10% of writes are concurrent with the current frontier (they supersede nothing),
/// so frontiers hold multiple values and conflicts exist, like real fleets.
fn generate(n: usize, lineages: usize, writers: usize, seed: u64) -> (Vec<Arc<Change>>, f64) {
    let keys: Vec<Keypair> = (0..writers)
        .map(|i| Keypair::derive("bench", i as u64))
        .collect();
    let mut rng = Rng::new(seed);
    let mut repo = Repo::new();
    repo.trusted_input = true;
    let mut out = Vec::with_capacity(n + lineages / 100 + 1);
    // Create lineages in batches of 100 per change.
    let mut ls: Vec<Lineage> = Vec::with_capacity(lineages);
    for chunk in 0..lineages.div_ceil(100) {
        let k = 100.min(lineages - chunk * 100);
        let mut ops = Vec::with_capacity(k * 2);
        for i in 0..k {
            ops.push(Op::Create);
            let _ = i;
        }
        for i in 0..k {
            ops.push(Op::Set {
                target: Target::Local(i as u16),
                field: Field::Body,
                value: body(0),
                base: vec![],
            });
        }
        let c = Arc::new(keys[0].sign(ChangeBody {
            author: [0; 32],
            deps: repo.heads(),
            ops,
            msg: String::new(),
        }));
        repo.insert(c.clone());
        ls.extend((0..k).map(|i| OpRef {
            change: c.id,
            op: i as u16,
        }));
        out.push(c);
    }
    // Signing dominates generation, so plan sequentially and sign in parallel batches.
    let t = Instant::now();
    let mut sign_secs = 0.0;
    let batch = 4096;
    let mut made = 0;
    while made < n {
        let k = batch.min(n - made);
        let plans: Vec<(usize, ChangeBody)> = (0..k)
            .map(|j| {
                let l = ls[rng.hot(ls.len(), 1.5)];
                let concurrent = rng.chance(0.10);
                let base = if concurrent {
                    vec![]
                } else {
                    repo.frontier(&l, Field::Body)
                };
                let w = rng.below(writers);
                let deps = if concurrent {
                    vec![]
                } else {
                    base.iter().map(|b| b.change).collect()
                };
                (
                    w,
                    ChangeBody {
                        author: [0; 32],
                        deps,
                        ops: vec![Op::Set {
                            target: Target::Def(l),
                            field: Field::Body,
                            value: body((made + j) as u64),
                            base,
                        }],
                        msg: String::new(),
                    },
                )
            })
            .collect();
        // Plans inside one batch don't see each other: that is genuine concurrency.
        let ts = Instant::now();
        let signed: Vec<Arc<Change>> = plans
            .into_par_iter()
            .map(|(w, b)| Arc::new(keys[w].sign(b)))
            .collect();
        sign_secs += ts.elapsed().as_secs_f64();
        for c in &signed {
            repo.insert(c.clone());
        }
        out.extend(signed);
        made += k;
    }
    let _ = t;
    (out, sign_secs)
}

pub fn run(n: usize, lineages: usize, sync_n: usize, diff: f64) {
    println!(
        "tenun core benchmarks  (threads={})",
        rayon::current_num_threads()
    );

    // Sign + generate.
    let (cs, sign_secs) = generate(n, lineages, 64, 7);
    println!(
        "\n  signed changes:     {:>10}  in {:.2}s  -> {} (parallel ed25519 + blake3)",
        n,
        sign_secs,
        rate(n, sign_secs)
    );
    let avg = cs.iter().map(|c| c.wire_size()).sum::<usize>() as f64 / cs.len() as f64;
    println!("  avg change size:    {:>10.0} B", avg);

    // Verify.
    let t = Instant::now();
    let ok = verify_all(&cs);
    let s = t.elapsed().as_secs_f64();
    assert!(ok.iter().all(|x| *x));
    println!(
        "  verify (batch):     {:>10}  in {:.2}s  -> {}",
        cs.len(),
        s,
        rate(cs.len(), s)
    );

    // Ingest/materialize in causal order.
    let t = Instant::now();
    let mut r = Repo::new();
    r.trusted_input = true;
    for c in &cs {
        r.insert(c.clone());
    }
    let s = t.elapsed().as_secs_f64();
    println!(
        "  materialize (in order):   {:>4} changes in {:.2}s -> {}  ({:.2} us/change)",
        cs.len(),
        s,
        rate(cs.len(), s),
        s * 1e6 / cs.len() as f64
    );
    let conflicts = r.conflicts().len();

    // Ingest in a random order: dependents arrive before dependencies.
    let mut shuffled = cs.clone();
    Rng::new(99).shuffle(&mut shuffled);
    let t = Instant::now();
    let mut r2 = Repo::new();
    r2.trusted_input = true;
    for c in &shuffled {
        r2.insert(c.clone());
    }
    let s = t.elapsed().as_secs_f64();
    println!(
        "  materialize (shuffled):   {:>4} changes in {:.2}s -> {}",
        cs.len(),
        s,
        rate(cs.len(), s)
    );

    let t = Instant::now();
    let root = r.state_root();
    let s = t.elapsed().as_secs_f64();
    assert_eq!(root, r2.state_root(), "order independence");
    assert_eq!(r.set_digest(), r2.set_digest());
    println!(
        "  state root over {} slots: {:.0} ms  (identical for both orders; {} conflicts present)",
        lineages,
        s * 1e3,
        conflicts
    );

    // Range-based set reconciliation at scale.
    let mk = |i: u64| Hash::of(&i.to_le_bytes());
    let t = Instant::now();
    let shared: Vec<Hash> = (0..sync_n as u64).into_par_iter().map(mk).collect();
    let d = ((sync_n as f64) * diff / 2.0) as u64;
    let mut a: BTreeSet<Hash> = shared.iter().copied().collect();
    let mut b = a.clone();
    a.extend((0..d).map(|i| mk(u64::MAX - i)));
    b.extend((0..d).map(|i| mk(u64::MAX / 2 - i)));
    let setup = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (an, bn, st) = reconcile(&a, &b);
    let s = t.elapsed().as_secs_f64();
    assert_eq!(an.len() as u64, d);
    assert_eq!(bn.len() as u64, d);
    let ideal = (2 * d as usize) * 33;
    println!(
        "\n  reconcile {}+{} ids, {} differ: {} round trips, {:.2} MB protocol ({:.1}x the {:.2} MB of differing ids), {:.2}s  (setup {:.1}s)",
        a.len(),
        b.len(),
        2 * d,
        st.rounds,
        st.protocol_bytes as f64 / 1e6,
        st.protocol_bytes as f64 / ideal as f64,
        ideal as f64 / 1e6,
        s,
        setup
    );
    let naive = (a.len() + b.len()) * 33;
    println!(
        "  (naive 'send all ids' would be {:.1} MB: {:.0}x more)",
        naive as f64 / 1e6,
        naive as f64 / st.protocol_bytes as f64
    );
}
