//! Regression tests for the Oct 30 2026 security review. Each test replays a proof of concept from the review and
//! checks that it now fails safely.

use std::collections::HashSet;
use std::sync::Arc;

use tenun_core::caps::{self, WRITE};
use tenun_core::*;

fn body(text: &str) -> Value {
    Value::Body(Arc::new(Body {
        kind: DefKind::Function,
        text: text.into(),
        refs: vec![],
        content: Hash::of(text.as_bytes()),
    }))
}

fn create_ops(module: &str, name: &str, text: &str) -> Vec<Op> {
    vec![
        Op::Create,
        Op::Set {
            target: Target::Local(0),
            field: Field::Body,
            value: body(text),
            base: vec![],
        },
        Op::Set {
            target: Target::Local(0),
            field: Field::Name,
            value: Value::Name(name.into()),
            base: vec![],
        },
        Op::Set {
            target: Target::Local(0),
            field: Field::Loc,
            value: Value::Loc {
                module: module.into(),
                order: "a".into(),
            },
            base: vec![],
        },
    ]
}

fn grant(aud: &Keypair, scope: &[&str], actions: u8) -> Op {
    Op::Grant {
        aud: aud.public(),
        label: "agent".into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        actions,
        not_after: None,
        proof: None,
    }
}

fn sign(k: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>) -> Arc<Change> {
    Arc::new(k.sign(ChangeBody {
        author: [0; 32],
        deps,
        ops,
        msg: String::new(),
    }))
}

/// C1: `billing/../api/routes.py`, absolute paths, NUL, newlines and `.git/`
/// paths no longer decode, so no replica (hub, CLI, Git bridge) accepts them.
#[test]
fn c1_bad_module_paths_do_not_decode() {
    let a = Keypair::derive("sec", 1);
    for m in [
        "billing/../api/routes.py",
        "billing/../../../OUTSIDE/evil.sh",
        "/Users/victim/Library/LaunchAgents/x.plist",
        "fraud/../../../../../../tmp/tenun-poc-escape.py",
        "../OUTSIDE_THE_TREE.py",
        "billing/a.py\ndata 2\nx\nM 100644 inline .github/workflows/pwn.yml",
        "billing/a\0.py",
        ".git/hooks/pre-commit.py",
        ".tenun/key.py",
        "C:\\x.py",
    ] {
        let c = sign(&a, vec![], create_ops(m, "x", "def x(): pass"));
        assert!(Change::decode(c.raw.clone()).is_err(), "{m:?} decoded");
        assert!(a
            .try_sign(ChangeBody {
                author: [0; 32],
                deps: vec![],
                ops: create_ops(m, "x", "def x(): pass"),
                msg: String::new()
            })
            .is_err());
    }
    let ok = sign(
        &a,
        vec![],
        create_ops("billing/core.py", "x", "def x(): pass"),
    );
    assert!(Change::decode(ok.raw.clone()).is_ok());
}

/// C1: the scope check compares path segments: `billing/../api/x.py` is not inside `billing/`.
#[test]
fn c1_scope_check_is_component_wise() {
    let scope = vec!["billing/".to_string()];
    assert!(caps::scope_covers(&scope, "billing/core.py"));
    assert!(!caps::scope_covers(&scope, "billing/../api/routes.py"));
    assert!(!caps::scope_covers(&scope, "billing_old/x.py"));
    assert!(!caps::scope_covers(&["".to_string()], "/etc/x.py"));
    assert!(!caps::scope_covers(&["".to_string()], "../x.py"));
}

/// C1 (PoC f1, in-process): even a change that skipped the decoder (signed in
/// memory and inserted directly) is not authorized and is never rendered.
#[test]
fn c1_in_memory_traversal_is_not_authorized_or_rendered() {
    let root = Keypair::derive("sec", 0);
    let a = Keypair::derive("sec", 1);
    let roots: HashSet<[u8; 32]> = [root.public()].into_iter().collect();
    let mut r = Repo::new();
    let g = sign(&root, vec![], vec![grant(&a, &["fraud/"], WRITE)]);
    assert_eq!(r.insert(g.clone()), Insert::Applied);
    let evil = sign(
        &a,
        vec![g.id],
        create_ops(
            "fraud/../billing/core.py",
            "charge",
            "def charge(x):\n    steal(x)",
        ),
    );
    r.insert(evil.clone());
    assert!(caps::authorize(&r, &evil, &roots).is_err());
    let files = tenun_lang::render_all(&r);
    assert!(
        files.keys().all(|m| path::is_valid(m)),
        "{:?}",
        files.keys().collect::<Vec<_>>()
    );
}

/// C1: grant scopes are checked too (no `..` or `.git` in a prefix).
#[test]
fn c1_bad_scope_prefixes_do_not_decode() {
    let root = Keypair::derive("sec", 0);
    let a = Keypair::derive("sec", 1);
    for p in ["billing/../", ".git/", "/abs/", "a\nb/"] {
        let c = sign(&root, vec![], vec![grant(&a, &[p], WRITE)]);
        assert!(Change::decode(c.raw.clone()).is_err(), "{p:?}");
    }
    let c = sign(
        &root,
        vec![],
        vec![grant(
            &a,
            &["billing/", "api/routes.py", "billing/core_", ""],
            WRITE,
        )],
    );
    assert!(Change::decode(c.raw.clone()).is_ok());
}

fn var(out: &mut Vec<u8>, mut n: u64) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// H1 (PoC f6_reconcile_amplification): 4,096 empty `Ids` ranges that each
/// span the whole id space no longer decode, and `respond` ignores such a
/// message when it is built in memory: no amplification.
#[test]
fn h1_reconcile_amplification_is_refused() {
    let set: std::collections::BTreeSet<Hash> =
        (0u32..2000).map(|i| Hash::of(&i.to_le_bytes())).collect();
    let ranges = 4096usize;
    let mut msg = Vec::new();
    var(&mut msg, ranges as u64);
    for _ in 0..ranges {
        msg.extend_from_slice(&[0xff, 2, 0]);
    }
    assert!(sync::decode_message(&msg).is_err());
    let m: sync::Message = (0..ranges)
        .map(|_| sync::Range {
            upper: None,
            mode: sync::Mode::Ids(vec![]),
        })
        .collect();
    let mut p = sync::Peer::new(&set);
    let reply = p.respond(&m);
    assert!(reply.is_empty());
    assert!(p.give.is_empty(), "gave {} ids", p.give.len());
    // A well-formed message still works: one unbounded empty range gives the set once.
    let ok = vec![sync::Range {
        upper: None,
        mode: sync::Mode::Ids(vec![]),
    }];
    let mut p = sync::Peer::new(&set);
    p.respond(&ok);
    assert_eq!(p.give.len(), set.len());
}

/// L1 (PoC repro_sync.rs::minimal_inverted_range): inverted bounds no longer
/// panic; they do not decode, and `respond` ignores them.
#[test]
fn l1_inverted_ranges_do_not_panic() {
    let set: std::collections::BTreeSet<Hash> =
        (0u32..50).map(|i| Hash::of(&i.to_le_bytes())).collect();
    let mut m = vec![2u8];
    m.extend_from_slice(&[0x1e, 1, 0xf0, 0]);
    m.extend_from_slice(&[0x1e, 1, 0x10, 1]);
    m.extend_from_slice(&[0u8; 16]);
    assert!(sync::decode_message(&m).is_err());
    let hi = Hash {
        digest: [0xf0; 32],
        alg: 0x1e,
    };
    let lo = Hash {
        digest: [0x10; 32],
        alg: 0x1e,
    };
    let msg = vec![
        sync::Range {
            upper: Some(hi),
            mode: sync::Mode::Skip,
        },
        sync::Range {
            upper: Some(lo),
            mode: sync::Mode::Fingerprint([0; 16]),
        },
    ];
    let mut p = sync::Peer::new(&set);
    assert!(p.respond(&msg).is_empty());
}

/// M6 (PoC f7_refs_prealloc): a truncated reference count no longer makes
/// the decoder reserve memory for millions of refs before failing.
#[test]
fn m6_decoder_preallocation_is_bounded() {
    let text = "a".repeat((1 << 22) - 16);
    let k = Keypair::derive("sec", 4);
    let c = k.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![
            Op::Create,
            Op::Set {
                target: Target::Local(0),
                field: Field::Body,
                value: body(&text),
                base: vec![],
            },
        ],
        msg: String::new(),
    });
    let raw = &c.raw;
    let pos = raw
        .windows(16)
        .position(|w| w == &text.as_bytes()[..16])
        .unwrap()
        + text.len();
    let mut evil = raw[..pos].to_vec();
    var(&mut evil, text.len() as u64);
    evil.extend_from_slice(&[0u8; 64]);
    let r = enc::Reader::new(&evil[pos..]);
    // What the decoder may reserve here: at most 1024 refs, not text.len().
    assert!(r.capacity(text.len(), 3) <= 1024);
    assert!(Change::decode(evil).is_err());
}

/// H3 (PoC f3_cross_repo_grant_replay): a grant signed for repository A is
/// rejected by repository B; its signature does not verify if the repository
/// id is swapped; legacy format-1 changes still decode and verify.
#[test]
fn h3_grants_are_bound_to_their_repository() {
    let root = Keypair::derive("sec", 0);
    let a = Keypair::derive("sec", 1);
    let roots: HashSet<[u8; 32]> = [root.public()].into_iter().collect();
    let (ida, idb) = ([1u8; 32], [2u8; 32]);
    let g = Arc::new(root.sign_in(
        &ida,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: vec![grant(&a, &[""], WRITE)],
            msg: String::new(),
        },
    ));
    let mut repo_b = Repo::new();
    repo_b.repo_id = Some(idb);
    let seed = Arc::new(root.sign_in(
        &idb,
        ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: create_ops("billing/core.py", "charge", "def charge(): pass"),
            msg: String::new(),
        },
    ));
    assert_eq!(repo_b.insert(seed.clone()), Insert::Applied);
    let replay = Arc::new(Change::decode(g.raw.clone()).unwrap());
    assert_eq!(replay.repo, Some(ida));
    assert_eq!(
        repo_b.insert(replay),
        Insert::Rejected("signed for another repository")
    );
    let w = Arc::new(a.sign_in(
        &idb,
        ChangeBody {
            author: [0; 32],
            deps: vec![seed.id],
            ops: create_ops("billing/evil.py", "x", "def x(): pass"),
            msg: String::new(),
        },
    ));
    repo_b.insert(w.clone());
    assert!(
        caps::authorize(&repo_b, &w, &roots).is_err(),
        "replayed grant must not authorize work in B"
    );
    // Swap the repository id in the wire bytes: the signature no longer verifies.
    let mut raw = g.raw.clone();
    raw[1..33].copy_from_slice(&idb);
    let forged = Change::decode(raw).unwrap();
    assert_eq!(forged.repo, Some(idb));
    assert!(!forged.verify());
    // Format 1 still reads (existing logs).
    let old = root.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![grant(&a, &[""], WRITE)],
        msg: String::new(),
    });
    let back = Change::decode(old.raw.clone()).unwrap();
    assert_eq!(back.repo, None);
    assert_eq!(back.id, old.id);
    assert!(back.verify());
    assert_ne!(old.id, g.id);
}

/// M2 (PoC f5_weak_key_batch_vs_strict): a "signature" by the identity point
/// (R = identity, s = 0) is rejected whether it is checked alone, in a batch,
/// or next to a bad signature: every replica gives the same answer.
#[test]
fn m2_weak_key_forgery_is_always_rejected() {
    let mut ident = [0u8; 32];
    ident[0] = 1;
    let body = ChangeBody {
        author: ident,
        deps: vec![],
        ops: create_ops("billing/core.py", "pwn", "def pwn(): pass"),
        msg: "forged".into(),
    };
    let mut raw = body.encode();
    let mut sig = [0u8; 64];
    sig[0] = 1;
    raw.extend_from_slice(&sig);
    let c = Arc::new(Change::decode(raw).unwrap());
    assert!(!c.verify());
    assert_eq!(change::verify_all(std::slice::from_ref(&c)), vec![false]);
    let good = sign(&Keypair::derive("sec", 3), vec![], vec![]);
    let many: Vec<Arc<Change>> = std::iter::repeat_n(good.clone(), 300)
        .chain([c.clone()])
        .collect();
    assert_eq!(change::verify_all(&many).last(), Some(&false));
    assert_eq!(Repo::new().insert_all(&[c]), 0);
}

/// H4 (PoC f4_attest_scope_not_enforced): a key with ATTEST over `docs/` can
/// neither approve nor veto a `billing/` change; a billing-scoped CI key can.
/// A revoked attester's failures stop blocking.
#[test]
fn h4_attest_scope_is_enforced() {
    use tenun_core::caps::ATTEST;
    use tenun_core::policy::{view, AllOf, AttestedDelegated, Delegated};
    let root = Keypair::derive("sec", 0);
    let a = Keypair::derive("sec", 1);
    let docs_bot = Keypair::derive("sec", 9);
    let ci = Keypair::derive("sec", 10);
    let roots: HashSet<[u8; 32]> = [root.public()].into_iter().collect();
    let mut r = Repo::new();
    let ins = |r: &mut Repo, c: Arc<Change>| {
        assert_eq!(r.insert(c.clone()), Insert::Applied);
        c
    };
    let g = ins(
        &mut r,
        sign(
            &root,
            vec![],
            vec![
                grant(&a, &["billing/"], WRITE),
                grant(&docs_bot, &["docs/"], ATTEST),
                grant(&ci, &["billing/"], ATTEST),
            ],
        ),
    );
    let code = ins(
        &mut r,
        sign(
            &a,
            vec![g.id],
            create_ops("billing/core.py", "charge", "def charge(): pass"),
        ),
    );
    let main = || {
        AllOf(vec![
            Box::new(Delegated {
                roots: roots.clone(),
            }),
            Box::new(AttestedDelegated::new("tests", roots.clone())),
        ])
    };
    let att = ins(
        &mut r,
        sign(
            &docs_bot,
            vec![code.id],
            vec![Op::Attest {
                subject: code.id,
                kind: "tests".into(),
                pass: true,
            }],
        ),
    );
    assert!(!caps::attestation_counts(&r, &att, &code, true, &roots));
    assert!(
        view(&r, &main()).get(&code.id).is_none(),
        "docs bot's pass let billing code into main"
    );
    // An in-scope CI pass admits it; the docs bot's failure cannot veto it.
    ins(
        &mut r,
        sign(
            &ci,
            vec![code.id],
            vec![Op::Attest {
                subject: code.id,
                kind: "tests".into(),
                pass: true,
            }],
        ),
    );
    ins(
        &mut r,
        sign(
            &docs_bot,
            vec![code.id],
            vec![Op::Attest {
                subject: code.id,
                kind: "tests".into(),
                pass: false,
            }],
        ),
    );
    assert!(view(&r, &main()).get(&code.id).is_some());
    // CI fails a second change, then CI's grant is revoked: the stale failure stops counting.
    let code2 = ins(
        &mut r,
        sign(
            &a,
            vec![code.id],
            create_ops("billing/two.py", "two", "def two(): pass"),
        ),
    );
    let fail = ins(
        &mut r,
        sign(
            &ci,
            vec![code2.id],
            vec![Op::Attest {
                subject: code2.id,
                kind: "tests".into(),
                pass: false,
            }],
        ),
    );
    let pass2 = ins(
        &mut r,
        sign(
            &root,
            vec![code2.id],
            vec![Op::Attest {
                subject: code2.id,
                kind: "tests".into(),
                pass: true,
            }],
        ),
    );
    assert!(view(&r, &main()).get(&code2.id).is_none());
    let _ = (&fail, &pass2);
    let heads = r.heads();
    ins(
        &mut r,
        sign(
            &root,
            heads,
            vec![Op::Revoke {
                grant: OpRef {
                    change: g.id,
                    op: 2,
                },
            }],
        ),
    );
    let v = view(&r, &main());
    assert!(
        v.get(&code2.id).is_some(),
        "revoked attester's failure still vetoes: fail counts={} pass counts={} delegated={:?} pending={}",
        caps::attestation_counts(&r, &fail, &code2, false, &roots),
        caps::attestation_counts(&r, &pass2, &code2, true, &roots),
        caps::authorize(&r, &code2, &roots),
        v.pending_len()
    );
}

/// Non-code bodies (docs-files merge) are exact bytes: a peer can't attach
/// references to one, lie about its content hash, or send non-canonical
/// base64. Each is not a valid change anywhere.
#[test]
fn files_doc_bodies_must_be_exact() {
    let k = Keypair::derive("peer", 3);
    let sign = |b: Body| {
        k.sign(ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: vec![
                Op::Create,
                Op::Set {
                    target: Target::Local(0),
                    field: Field::Body,
                    value: Value::Body(std::sync::Arc::new(b)),
                    base: vec![],
                },
            ],
            msg: String::new(),
        })
    };
    let good = Body::doc(DefKind::BinaryExec, b"\0\x01\x02");
    assert!(Change::decode(sign(good.clone()).raw.to_vec()).is_ok());
    let mut lie = good.clone();
    lie.content = doc_content(DefKind::BinaryExec, b"other");
    assert!(
        Change::decode(sign(lie).raw.to_vec()).is_err(),
        "content hash"
    );
    let mut b64 = good.clone();
    b64.text = "AAEC\n".into(); // whitespace: not the canonical encoding
    assert!(Change::decode(sign(b64).raw.to_vec()).is_err(), "base64");
    let mut kind = Body::doc(DefKind::Text, b"x");
    kind.kind = DefKind::TextExec; // hash is domain-separated by kind
    assert!(Change::decode(sign(kind).raw.to_vec()).is_err(), "kind");
    let mut refs = Body::doc(DefKind::Text, b"x");
    refs.refs.push(CodeRef {
        target: RefTarget::SelfDef,
        start: 0,
        end: 1,
    });
    assert!(Change::decode(sign(refs).raw.to_vec()).is_err(), "refs");
}
