//! Property tests: the materialized state is a pure function of the change set.

use std::sync::Arc;

use proptest::prelude::*;
use tenun_core::*;

fn body(text: &str) -> Value {
    Value::Body(Arc::new(Body {
        kind: DefKind::Function,
        text: text.into(),
        refs: vec![],
        content: Hash::of(text.as_bytes()),
    }))
}

#[derive(Debug, Clone)]
enum Step {
    Create {
        agent: usize,
    },
    Edit {
        agent: usize,
        pick: usize,
        field: u8,
        val: u8,
    },
    Delete {
        agent: usize,
        pick: usize,
    },
    Sync {
        a: usize,
        b: usize,
    },
    /// `agent` grants `aud` (agent 0 is the root; others use a grant they hold as proof).
    Grant {
        agent: usize,
        aud: usize,
        scope: u8,
        actions: u8,
        expiry: u8,
        pick: usize,
    },
    Revoke {
        agent: usize,
        pick: usize,
    },
}

const SCOPES: [&str; 5] = ["", "m0/", "m1/", "m2/", "m0/f"];

fn step(agents: usize) -> impl Strategy<Value = Step> {
    prop_oneof![
        1 => (0..agents).prop_map(|agent| Step::Create { agent }),
        6 => (0..agents, any::<usize>(), 0u8..3, 0u8..4)
            .prop_map(|(agent, pick, field, val)| Step::Edit { agent, pick, field, val }),
        1 => (0..agents, any::<usize>()).prop_map(|(agent, pick)| Step::Delete { agent, pick }),
        3 => (0..agents, 0..agents).prop_map(|(a, b)| Step::Sync { a, b }),
        2 => (0..agents, 0..agents, 0u8..5, 0u8..8, 0u8..4, any::<usize>())
            .prop_map(|(agent, aud, scope, actions, expiry, pick)| Step::Grant { agent, aud, scope, actions, expiry, pick }),
        2 => (0..agents, any::<usize>()).prop_map(|(agent, pick)| Step::Revoke { agent, pick }),
    ]
}

/// Run a random multi-agent history; return every change produced.
fn history(agents: usize, steps: &[Step]) -> Vec<Arc<Change>> {
    let keys: Vec<Keypair> = (0..agents)
        .map(|i| Keypair::derive("prop", i as u64))
        .collect();
    let mut reps: Vec<Repo> = (0..agents).map(|_| Repo::new()).collect();
    let mut all = Vec::new();
    let mut n = 0u32;
    for s in steps {
        let (agent, ops) = match *s {
            Step::Sync { a, b } => {
                if a != b {
                    let ab: Vec<_> = reps[a].missing_from(reps[b].ids());
                    let ba: Vec<_> = reps[b].missing_from(reps[a].ids());
                    for c in ab {
                        reps[b].insert(c);
                    }
                    for c in ba {
                        reps[a].insert(c);
                    }
                }
                continue;
            }
            Step::Create { agent } => (
                agent,
                vec![
                    Op::Create,
                    Op::Set {
                        target: Target::Local(0),
                        field: Field::Body,
                        value: body("pass"),
                        base: vec![],
                    },
                    Op::Set {
                        target: Target::Local(0),
                        field: Field::Name,
                        value: Value::Name("f".into()),
                        base: vec![],
                    },
                    Op::Set {
                        target: Target::Local(0),
                        field: Field::Loc,
                        value: Value::Loc {
                            module: format!("m{}/f.py", agent % 3).into(),
                            order: "0".into(),
                        },
                        base: vec![],
                    },
                ],
            ),
            Step::Grant {
                agent,
                aud,
                scope,
                actions,
                expiry,
                pick,
            } => {
                let own = reps[agent].grants_to(&keys[agent].public());
                let proof = if agent == 0 || own.is_empty() {
                    None
                } else {
                    Some(own[pick % own.len()].id)
                };
                let op = Op::Grant {
                    aud: keys[aud].public(),
                    label: format!("a{aud}"),
                    scope: vec![SCOPES[scope as usize].to_string()],
                    actions: actions % 8,
                    not_after: if expiry == 0 {
                        None
                    } else {
                        Some(expiry as u64 * 1000)
                    },
                    proof,
                };
                (agent, vec![op])
            }
            Step::Revoke { agent, pick } => {
                let all = reps[agent].grants();
                if all.is_empty() {
                    continue;
                }
                (
                    agent,
                    vec![Op::Revoke {
                        grant: all[pick % all.len()].id,
                    }],
                )
            }
            Step::Edit {
                agent,
                pick,
                field,
                val,
            } => {
                let ls: Vec<Lineage> = reps[agent].lineages().copied().collect();
                if ls.is_empty() {
                    continue;
                }
                let l = ls[pick % ls.len()];
                let (field, value) = match field {
                    0 => (Field::Body, body(&format!("v{val}"))),
                    1 => (Field::Name, Value::Name(format!("n{val}").into())),
                    _ => (
                        Field::Loc,
                        Value::Loc {
                            module: format!("m{}/f.py", val % 3).into(),
                            order: format!("{val}").into(),
                        },
                    ),
                };
                let base = reps[agent].frontier(&l, field);
                (
                    agent,
                    vec![Op::Set {
                        target: Target::Def(l),
                        field,
                        value,
                        base,
                    }],
                )
            }
            Step::Delete { agent, pick } => {
                let ls: Vec<Lineage> = reps[agent].lineages().copied().collect();
                if ls.is_empty() {
                    continue;
                }
                let l = ls[pick % ls.len()];
                let base = reps[agent].frontier(&l, Field::Body);
                (
                    agent,
                    vec![Op::Set {
                        target: Target::Def(l),
                        field: Field::Body,
                        value: Value::Tombstone,
                        base,
                    }],
                )
            }
        };
        n += 1;
        let c = Arc::new(keys[agent].sign(ChangeBody {
            author: [0; 32],
            deps: reps[agent].heads(),
            ops,
            msg: format!("{n}"),
        }));
        assert_eq!(reps[agent].insert(c.clone()), Insert::Applied);
        all.push(c);
    }
    all
}

fn materialize(cs: &[Arc<Change>]) -> Repo {
    let mut r = Repo::new();
    for c in cs {
        r.insert(c.clone());
    }
    r
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Any delivery order (including dependents before their dependencies)
    /// yields the identical set and the identical materialized state.
    #[test]
    fn order_independent(steps in prop::collection::vec(step(4), 1..80), seed in any::<u64>()) {
        let cs = history(4, &steps);
        let base = materialize(&cs);
        prop_assert_eq!(base.len(), cs.len());
        prop_assert_eq!(base.pending_len(), 0);

        let mut shuffled = cs.clone();
        let mut rng = seed;
        for i in (1..shuffled.len()).rev() {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            shuffled.swap(i, (rng >> 33) as usize % (i + 1));
        }
        let other = materialize(&shuffled);
        prop_assert_eq!(base.set_digest(), other.set_digest());
        prop_assert_eq!(base.state_root(), other.state_root());
        prop_assert_eq!(base.conflicts().len(), other.conflicts().len());
    }

    /// The Delegated view (grants, sub-grants, revocations by causal frontier,
    /// touched paths over moves) is a pure function of the set: any delivery
    /// order gives the same authorization of every change and the same view.
    #[test]
    fn delegated_view_order_independent(steps in prop::collection::vec(step(4), 1..90), seed in any::<u64>()) {
        use std::collections::HashSet;
        use tenun_core::caps;
        use tenun_core::policy::{view, AllOf, AttestedDelegated, Delegated};
        let cs = history(4, &steps);
        let roots: HashSet<[u8; 32]> = [Keypair::derive("prop", 0).public()].into_iter().collect();
        let base = materialize(&cs);
        let mut shuffled = cs.clone();
        let mut rng = seed;
        for i in (1..shuffled.len()).rev() {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            shuffled.swap(i, (rng >> 33) as usize % (i + 1));
        }
        let other = materialize(&shuffled);
        for c in &cs {
            prop_assert_eq!(caps::touched_paths(&base, c), caps::touched_paths(&other, c));
            prop_assert_eq!(caps::authorize(&base, c, &roots), caps::authorize(&other, c, &roots));
            prop_assert_eq!(caps::authorize_at(&base, c, &roots, 2500), caps::authorize_at(&other, c, &roots, 2500));
        }
        let p = Delegated { roots: roots.clone() };
        let (va, vb) = (view(&base, &p), view(&other, &p));
        prop_assert_eq!(va.set_digest(), vb.set_digest());
        prop_assert_eq!(va.state_root(), vb.state_root());
        // Everything a view admits is authorized.
        for c in va.changes() {
            prop_assert!(caps::authorize(&base, c, &roots).is_ok());
        }
        let main = AllOf(vec![Box::new(Delegated { roots: roots.clone() }), Box::new(AttestedDelegated::new("tests", roots.clone()))]);
        prop_assert_eq!(view(&base, &main).state_root(), view(&other, &main).state_root());
        for g in base.grants() {
            prop_assert_eq!(caps::grant_status(&base, &g.id, &roots, Some(1500)), caps::grant_status(&other, &g.id, &roots, Some(1500)));
        }
    }

    /// Merge (set union) is commutative, associative and idempotent.
    #[test]
    fn union_is_aci(steps in prop::collection::vec(step(3), 1..60), cut1 in any::<usize>(), cut2 in any::<usize>()) {
        let cs = history(3, &steps);
        let n = cs.len();
        let (i, j) = { let a = cut1 % (n + 1); let b = cut2 % (n + 1); (a.min(b), a.max(b)) };
        let (a, b, c) = (&cs[..i], &cs[i..j], &cs[j..]);
        let cat = |parts: &[&[Arc<Change>]]| -> Vec<Arc<Change>> { parts.iter().flat_map(|p| p.iter().cloned()).collect() };
        let abc = materialize(&cat(&[a, b, c]));
        let cba = materialize(&cat(&[c, b, a]));
        let bac = materialize(&cat(&[b, a, c]));
        let twice = materialize(&cat(&[a, b, c, a, b, c]));
        prop_assert_eq!(abc.state_root(), cba.state_root());
        prop_assert_eq!(abc.state_root(), bac.state_root());
        prop_assert_eq!(abc.state_root(), twice.state_root());
        prop_assert_eq!(abc.len(), twice.len());
    }

    /// Wire encoding round-trips exactly and ids are stable.
    #[test]
    fn encoding_roundtrip(steps in prop::collection::vec(step(2), 1..30)) {
        for c in history(2, &steps) {
            let d = Change::decode(c.raw.clone()).unwrap();
            prop_assert_eq!(d.id, c.id);
            prop_assert_eq!(&d.body, &c.body);
            prop_assert!(d.verify());
        }
    }
}

#[test]
fn concurrent_edits_conflict_and_resolve() {
    let (ka, kb) = (Keypair::derive("t", 0), Keypair::derive("t", 1));
    let mut a = Repo::new();
    let create = Arc::new(ka.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![
            Op::Create,
            Op::Set {
                target: Target::Local(0),
                field: Field::Body,
                value: body("v0"),
                base: vec![],
            },
        ],
        msg: String::new(),
    }));
    a.insert(create.clone());
    let mut b = a.clone();
    let l = OpRef {
        change: create.id,
        op: 0,
    };
    let edit = |k: &Keypair, r: &Repo, f: Field, v: Value| {
        Arc::new(k.sign(ChangeBody {
            author: [0; 32],
            deps: r.heads(),
            ops: vec![Op::Set {
                target: Target::Def(l),
                field: f,
                value: v,
                base: r.frontier(&l, f),
            }],
            msg: String::new(),
        }))
    };
    // Concurrent body edits -> conflict. Concurrent rename -> no conflict with body.
    let ea = edit(&ka, &a, Field::Body, body("from a"));
    let eb = edit(&kb, &b, Field::Body, body("from b"));
    let rn = edit(&kb, &b, Field::Name, Value::Name("renamed".into()));
    a.insert(ea.clone());
    b.insert(eb.clone());
    b.insert(rn.clone());
    for c in [eb, rn] {
        a.insert(c);
    }
    b.insert(ea);
    assert_eq!(a.state_root(), b.state_root());
    let cs = a.conflicts();
    assert_eq!(cs.len(), 1, "only the body conflicts");
    assert!(matches!(a.slot(&l, Field::Name), Some(Slot::Resolved(_))));
    // Identical concurrent values are not a conflict.
    // Resolution is an ordinary write superseding both candidates.
    let fix = edit(&ka, &a, Field::Body, body("merged"));
    a.insert(fix.clone());
    b.insert(fix);
    assert!(a.conflicts().is_empty());
    assert_eq!(a.state_root(), b.state_root());
}

#[test]
fn tampered_change_is_rejected() {
    let k = Keypair::derive("t", 0);
    let c = k.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![Op::Create],
        msg: "x".into(),
    });
    let mut raw = c.raw.clone();
    let n = raw.len();
    raw[n - 70] ^= 1; // flip a bit in the message
    let bad = Change::decode(raw).unwrap();
    assert!(!bad.verify());
    let mut r = Repo::new();
    assert!(matches!(r.insert(Arc::new(bad)), Insert::Rejected(_)));
}

#[test]
fn reconcile_finds_exact_difference() {
    use std::collections::BTreeSet;
    let mk = |i: u64| Hash::of(&i.to_le_bytes());
    let shared: BTreeSet<Hash> = (0..20_000).map(mk).collect();
    let mut a = shared.clone();
    let mut b = shared;
    let only_a: Vec<Hash> = (100_000..100_050).map(mk).collect();
    let only_b: Vec<Hash> = (200_000..200_070).map(mk).collect();
    a.extend(&only_a);
    b.extend(&only_b);
    let (a_needs, b_needs, st) = tenun_core::sync::reconcile(&a, &b);
    let mut ob = only_b.clone();
    ob.sort();
    let mut oa = only_a.clone();
    oa.sort();
    eprintln!(
        "a_needs {} ob {} b_needs {} oa {} {:?}",
        a_needs.len(),
        ob.len(),
        b_needs.len(),
        oa.len(),
        st
    );
    assert_eq!(a_needs, ob);
    assert_eq!(b_needs, oa);
    assert!(
        st.protocol_bytes < 120 * 33 * 40,
        "bandwidth ~ O(d log n): {st:?}"
    );
}
