//! Enforced permissions: chains, attenuation, scope,
//! revocation by causal frontier, expiry at ingress, encoding.

use std::collections::HashSet;
use std::sync::Arc;

use tenun_core::caps::{self, ATTEST, DELEGATE, WRITE};
use tenun_core::policy::{view, AllOf, AttestedDelegated, Delegated};
use tenun_core::*;

fn body(text: &str) -> Value {
    Value::Body(Arc::new(Body {
        kind: DefKind::Function,
        text: text.into(),
        refs: vec![],
        content: Hash::of(text.as_bytes()),
    }))
}

struct W {
    repo: Repo,
}

impl W {
    fn new() -> W {
        W { repo: Repo::new() }
    }
    fn commit(&mut self, k: &Keypair, deps: Vec<ChangeId>, ops: Vec<Op>) -> Arc<Change> {
        let c = Arc::new(k.sign(ChangeBody {
            author: [0; 32],
            deps,
            ops,
            msg: String::new(),
        }));
        assert_eq!(self.repo.insert(c.clone()), Insert::Applied);
        c
    }
    fn heads(&self) -> Vec<ChangeId> {
        self.repo.heads()
    }
    /// A new function `name` in `module`.
    fn create(&mut self, k: &Keypair, module: &str, name: &str) -> Arc<Change> {
        let deps = self.heads();
        self.commit(k, deps, create_ops(module, name))
    }
    fn edit(&mut self, k: &Keypair, deps: Vec<ChangeId>, l: Lineage, text: &str) -> Arc<Change> {
        let base = self.repo.frontier(&l, Field::Body);
        self.commit(
            k,
            deps,
            vec![Op::Set {
                target: Target::Def(l),
                field: Field::Body,
                value: body(text),
                base,
            }],
        )
    }
    fn grant(
        &mut self,
        issuer: &Keypair,
        aud: &Keypair,
        scope: &[&str],
        actions: u8,
        not_after: Option<u64>,
        proof: Option<OpRef>,
    ) -> OpRef {
        let deps = self.heads();
        let c = self.commit(
            issuer,
            deps,
            vec![grant_op(aud, scope, actions, not_after, proof)],
        );
        OpRef {
            change: c.id,
            op: 0,
        }
    }
    fn revoke(&mut self, who: &Keypair, deps: Vec<ChangeId>, g: OpRef) -> Arc<Change> {
        self.commit(who, deps, vec![Op::Revoke { grant: g }])
    }
    fn authz(&self, c: &Change, roots: &HashSet<[u8; 32]>) -> Result<caps::AuthorizedBy, String> {
        caps::authorize(&self.repo, c, roots)
    }
}

fn create_ops(module: &str, name: &str) -> Vec<Op> {
    vec![
        Op::Create,
        Op::Set {
            target: Target::Local(0),
            field: Field::Body,
            value: body(&format!("def {name}(): pass")),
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

fn grant_op(
    aud: &Keypair,
    scope: &[&str],
    actions: u8,
    not_after: Option<u64>,
    proof: Option<OpRef>,
) -> Op {
    Op::Grant {
        aud: aud.public(),
        label: "agent".into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        actions,
        not_after,
        proof,
    }
}

fn keys() -> (Keypair, Keypair, Keypair, HashSet<[u8; 32]>) {
    let root = Keypair::derive("caps", 0);
    let a = Keypair::derive("caps", 1);
    let b = Keypair::derive("caps", 2);
    let roots: HashSet<[u8; 32]> = [root.public()].into_iter().collect();
    (root, a, b, roots)
}

#[test]
fn scope_and_actions_are_enforced() {
    let (root, a, _, roots) = keys();
    let mut w = W::new();
    let base = w.create(&root, "billing/core.py", "charge");
    let api = w.create(&root, "api/routes.py", "route");
    let g = w.grant(&root, &a, &["billing/"], WRITE, None, None);
    let ok = w.edit(
        &a,
        w.heads(),
        OpRef {
            change: base.id,
            op: 0,
        },
        "def charge(): return 1",
    );
    let by = w.authz(&ok, &roots).unwrap();
    assert_eq!(
        by,
        caps::AuthorizedBy {
            grant: Some(g),
            root: root.public()
        }
    );
    let bad = w.edit(
        &a,
        w.heads(),
        OpRef {
            change: api.id,
            op: 0,
        },
        "def route(): return 2",
    );
    let e = w.authz(&bad, &roots).unwrap_err();
    assert!(
        e.contains("not authorized for api/routes.py (needs WRITE)"),
        "{e}"
    );
    // A new module outside scope.
    let deps = w.heads();
    let made = w.commit(&a, deps, create_ops("api/new.py", "x"));
    assert!(w.authz(&made, &roots).unwrap_err().contains("api/new.py"));
    // WRITE does not allow attesting.
    let deps = w.heads();
    let att = w.commit(
        &a,
        deps,
        vec![Op::Attest {
            subject: ok.id,
            kind: "tests".into(),
            pass: true,
        }],
    );
    assert!(w.authz(&att, &roots).unwrap_err().contains("needs ATTEST"));
    // Roots may do anything; unknown keys nothing.
    assert!(w.authz(&api, &roots).is_ok());
    let stranger = Keypair::derive("caps", 9);
    let deps = w.heads();
    let s = w.commit(&stranger, deps, create_ops("billing/x.py", "y"));
    assert!(w.authz(&s, &roots).unwrap_err().contains("has no grant"));
    // Without roots nothing but... nothing is authorized.
    assert!(w.authz(&ok, &HashSet::new()).is_err());
}

#[test]
fn escalation_is_rejected() {
    let (root, a, b, roots) = keys();
    let mut w = W::new();
    let f = w.create(&root, "billing/refunds/core.py", "refund");
    let fl = OpRef {
        change: f.id,
        op: 0,
    };
    let ga = w.grant(
        &root,
        &a,
        &["billing/"],
        WRITE | DELEGATE,
        Some(1_000),
        None,
    );
    // Each escalation: grant op invalid, so the sub-grant change is unauthorized and B gets nothing.
    let cases: Vec<(&str, Vec<&str>, u8, Option<u64>)> = vec![
        ("wider scope", vec![""], WRITE, Some(500)),
        ("sibling scope", vec!["api/"], WRITE, Some(500)),
        ("extra actions", vec!["billing/"], WRITE | ATTEST, Some(500)),
        ("later expiry", vec!["billing/"], WRITE, Some(2_000)),
        (
            "no expiry under an expiring proof",
            vec!["billing/"],
            WRITE,
            None,
        ),
    ];
    for (what, scope, actions, na) in cases {
        let deps = w.heads();
        let gc = w.commit(&a, deps, vec![grant_op(&b, &scope, actions, na, Some(ga))]);
        assert!(
            w.authz(&gc, &roots).is_err(),
            "{what}: the grant change must be unauthorized"
        );
        assert!(
            !caps::meta_op_errors(&w.repo, &gc, &roots, None).is_empty(),
            "{what}"
        );
        let gid = OpRef {
            change: gc.id,
            op: 0,
        };
        assert!(
            matches!(
                caps::grant_status(&w.repo, &gid, &roots, None),
                caps::GrantStatus::Invalid(_)
            ),
            "{what}"
        );
    }
    let e = w.edit(&b, w.heads(), fl, "def refund(): 1");
    assert!(w.authz(&e, &roots).is_err(), "B has only invalid grants");

    // A valid attenuated sub-grant works, but only inside its narrower scope.
    let gb = w.grant(&a, &b, &["billing/refunds/"], WRITE, Some(900), Some(ga));
    let e = w.edit(&b, w.heads(), fl, "def refund(): 2");
    let by = w.authz(&e, &roots).unwrap();
    assert_eq!(
        by,
        caps::AuthorizedBy {
            grant: Some(gb),
            root: root.public()
        }
    );
    let chain = caps::chain(&w.repo, &gb, &roots).unwrap();
    assert_eq!(chain.iter().map(|g| g.id).collect::<Vec<_>>(), vec![gb, ga]);
    let other = w.create(&root, "billing/core.py", "charge");
    let e = w.edit(
        &b,
        w.heads(),
        OpRef {
            change: other.id,
            op: 0,
        },
        "def charge(): 3",
    );
    assert!(w.authz(&e, &roots).unwrap_err().contains("billing/core.py"));

    // Delegating without DELEGATE.
    let c = Keypair::derive("caps", 3);
    let gc = w.grant(&root, &c, &["billing/"], WRITE, None, None);
    let deps = w.heads();
    let sub = w.commit(
        &c,
        deps,
        vec![grant_op(&b, &["billing/"], WRITE, None, Some(gc))],
    );
    assert!(w.authz(&sub, &roots).unwrap_err().contains("DELEGATE"));
    // A proof that was given to someone else.
    let deps = w.heads();
    let stolen = w.commit(
        &b,
        deps,
        vec![grant_op(&c, &["billing/"], WRITE, Some(10), Some(ga))],
    );
    assert!(w
        .authz(&stolen, &roots)
        .unwrap_err()
        .contains("not given to issuer"));
    // A non-root may not issue proof-less grants.
    let deps = w.heads();
    let fake = w.commit(&a, deps, vec![grant_op(&b, &[""], WRITE, None, None)]);
    assert!(w.authz(&fake, &roots).is_err());
    let fid = OpRef {
        change: fake.id,
        op: 0,
    };
    assert!(matches!(
        caps::grant_status(&w.repo, &fid, &roots, None),
        caps::GrantStatus::Invalid(_)
    ));
}

#[test]
fn chain_depth_is_bounded_and_self_proof_impossible() {
    let root = Keypair::derive("depth", 0);
    let roots: HashSet<[u8; 32]> = [root.public()].into_iter().collect();
    let ks: Vec<Keypair> = (1..=10).map(|i| Keypair::derive("depth", i)).collect();
    let mut w = W::new();
    let mut proof = w.grant(&root, &ks[0], &[""], WRITE | DELEGATE, None, None);
    let mut ids = vec![proof];
    for i in 1..10 {
        proof = w.grant(
            &ks[i - 1],
            &ks[i],
            &[""],
            WRITE | DELEGATE,
            None,
            Some(proof),
        );
        ids.push(proof);
    }
    for (i, g) in ids.iter().enumerate() {
        let ok = caps::chain(&w.repo, g, &roots).is_ok();
        assert_eq!(ok, i < caps::MAX_CHAIN, "grant at depth {}", i + 1);
    }
    let deps = w.heads();
    let e = w.commit(&ks[9], deps, create_ops("a.py", "f"));
    assert!(w.authz(&e, &roots).is_err());
    let deps = w.heads();
    let e = w.commit(&ks[7], deps, create_ops("a.py", "g"));
    assert!(w.authz(&e, &roots).is_ok());

    // A grant cannot name itself (or anything not yet existing) as its proof: ids are
    // content hashes, so cycles cannot be built; a proof must point at a Grant op.
    let not_grant = OpRef {
        change: e.id,
        op: 0,
    };
    let c = Arc::new(root.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![grant_op(&ks[0], &[""], WRITE, None, Some(not_grant))],
        msg: String::new(),
    }));
    assert_eq!(
        w.repo.insert(c),
        Insert::Rejected("grant reference is not a grant")
    );
}

#[test]
fn revocation_by_causal_frontier() {
    let (root, a, b, roots) = keys();
    let mut w = W::new();
    let f = w.create(&root, "billing/core.py", "charge");
    let fl = OpRef {
        change: f.id,
        op: 0,
    };
    let ga = w.grant(&root, &a, &["billing/"], WRITE | DELEGATE, None, None);
    let gb = w.grant(&a, &b, &["billing/"], WRITE, None, Some(ga));
    let before = w.edit(&a, w.heads(), fl, "def charge(): 1");
    let b_before = w.edit(&b, w.heads(), fl, "def charge(): 2");
    let pre_revoke = w.heads();
    // A forger (not in the chain, not a root) cannot revoke.
    let forged = w.revoke(&Keypair::derive("caps", 7), pre_revoke.clone(), ga);
    assert!(w.authz(&forged, &roots).is_err());
    assert!(w.authz(&before, &roots).is_ok());
    assert_eq!(
        caps::grant_status(&w.repo, &ga, &roots, None),
        caps::GrantStatus::Valid
    );
    // The root revokes A's grant having seen `before` and `b_before`.
    let r = w.revoke(&root, pre_revoke.clone(), ga);
    assert!(w.authz(&r, &roots).is_ok());
    assert!(
        w.authz(&before, &roots).is_ok(),
        "work the revoker had seen is kept"
    );
    assert!(
        w.authz(&b_before, &roots).is_ok(),
        "sub-grant work the revoker had seen is kept"
    );
    // Later work by A is excluded.
    let after = w.edit(&a, w.heads(), fl, "def charge(): 3");
    assert!(w.authz(&after, &roots).unwrap_err().contains("revoked"));
    // Backdated work (built only on what preceded the revoke, as a stolen key would) is excluded too.
    let backdated = w.edit(&a, vec![before.id], fl, "def charge(): 4");
    assert!(w.authz(&backdated, &roots).is_err());
    // The sub-grant falls with its parent.
    let b_after = w.edit(&b, w.heads(), fl, "def charge(): 5");
    assert!(w.authz(&b_after, &roots).is_err());
    assert_eq!(
        caps::grant_status(&w.repo, &gb, &roots, None),
        caps::GrantStatus::Revoked
    );
    assert_eq!(
        caps::key_status(&w.repo, &b.public(), &roots, None),
        "revoked"
    );
    // A new sub-grant issued after the revocation is unauthorized.
    let deps = w.heads();
    let regrant = w.commit(
        &a,
        deps,
        vec![grant_op(&b, &["billing/"], WRITE, None, Some(ga))],
    );
    assert!(w.authz(&regrant, &roots).is_err());
    // An issuer up the chain may revoke a sub-grant directly; a fresh grant restores A.
    let c = Keypair::derive("caps", 4);
    let gc = w.grant(&root, &c, &["billing/"], WRITE | DELEGATE, None, None);
    let gd = w.grant(&c, &a, &["billing/"], WRITE, None, Some(gc));
    let renewed = w.edit(&a, w.heads(), fl, "def charge(): 6");
    assert_eq!(w.authz(&renewed, &roots).unwrap().grant, Some(gd));
    let deps = w.heads();
    let r2 = w.revoke(&c, deps, gd);
    assert!(
        w.authz(&r2, &roots).is_ok(),
        "the issuer may revoke its own grant"
    );
    let deps = w.heads();
    let r3 = w.revoke(&a, deps, gc);
    assert!(
        w.authz(&r3, &roots).is_err(),
        "an audience may not revoke grants above it"
    );

    // The Delegated view keeps exactly the authorized changes (and what depends only on them).
    let v = view(
        &w.repo,
        &Delegated {
            roots: roots.clone(),
        },
    );
    for id in [before.id, b_before.id, r.id] {
        assert!(v.get(&id).is_some());
    }
    // `renewed` is authorized, but it was built on excluded work, so the view holds it back.
    assert!(v.get(&renewed.id).is_none());
    for id in [
        after.id,
        backdated.id,
        b_after.id,
        forged.id,
        regrant.id,
        r3.id,
    ] {
        assert!(v.get(&id).is_none());
    }
}

#[test]
fn expiry_is_an_ingress_rule() {
    let (root, a, _, roots) = keys();
    let mut w = W::new();
    let f = w.create(&root, "billing/core.py", "charge");
    w.grant(&root, &a, &["billing/"], WRITE, Some(5_000), None);
    let e = w.edit(
        &a,
        w.heads(),
        OpRef {
            change: f.id,
            op: 0,
        },
        "def charge(): 1",
    );
    assert!(caps::authorize_at(&w.repo, &e, &roots, 4_999).is_ok());
    assert!(caps::authorize_at(&w.repo, &e, &roots, 5_001)
        .unwrap_err()
        .contains("expired"));
    assert!(
        caps::authorize(&w.repo, &e, &roots).is_ok(),
        "views never evaluate expiry"
    );
    assert_eq!(
        caps::key_status(&w.repo, &a.public(), &roots, Some(6_000)),
        "expired"
    );
    assert_eq!(
        caps::key_status(&w.repo, &a.public(), &roots, Some(1_000)),
        "valid"
    );
    assert_eq!(
        caps::key_status(&w.repo, &root.public(), &roots, None),
        "root"
    );
}

#[test]
fn touched_paths_follow_the_changes_causal_past() {
    let (root, a, _, roots) = keys();
    let mut w = W::new();
    let f = w.create(&root, "billing/core.py", "fee");
    let fl = OpRef {
        change: f.id,
        op: 0,
    };
    w.grant(&root, &a, &["billing/"], WRITE, None, None);
    let snapshot = w.heads();
    // Root moves fee() out of billing/.
    let base = w.repo.frontier(&fl, Field::Loc);
    let deps = w.heads();
    let mv = w.commit(
        &root,
        deps,
        vec![Op::Set {
            target: Target::Def(fl),
            field: Field::Loc,
            value: Value::Loc {
                module: "util/fees.py".into(),
                order: "a".into(),
            },
            base,
        }],
    );
    assert_eq!(
        caps::touched_paths(&w.repo, &mv)
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        ["billing/core.py", "util/fees.py"]
    );
    // A's concurrent edit (has not seen the move) touches billing/ only.
    let concurrent = w.edit(&a, snapshot, fl, "def fee(): 1");
    assert_eq!(
        caps::touched_paths(&w.repo, &concurrent)
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        ["billing/core.py"]
    );
    assert!(w.authz(&concurrent, &roots).is_ok());
    // An edit after the move touches util/ and is out of scope.
    let later = w.edit(&a, vec![mv.id], fl, "def fee(): 2");
    assert!(w
        .authz(&later, &roots)
        .unwrap_err()
        .contains("util/fees.py"));
    // Independent of delivery order.
    let all: Vec<Arc<Change>> = w.repo.changes().cloned().collect();
    let mut rev = all.clone();
    rev.reverse();
    let mut r2 = Repo::new();
    for c in rev {
        r2.insert(c);
    }
    for c in &all {
        assert_eq!(caps::touched_paths(&w.repo, c), caps::touched_paths(&r2, c));
        assert_eq!(
            caps::authorize(&w.repo, c, &roots),
            caps::authorize(&r2, c, &roots)
        );
    }
}

#[test]
fn main_policy_admits_delegated_and_attested_work() {
    let (root, a, _, roots) = keys();
    let ci = Keypair::derive("caps", 5);
    let mut w = W::new();
    let f = w.create(&root, "billing/core.py", "charge");
    w.grant(&root, &a, &["billing/"], WRITE, None, None);
    let gci = w.grant(&root, &ci, &[""], ATTEST, None, None);
    let e = w.edit(
        &a,
        w.heads(),
        OpRef {
            change: f.id,
            op: 0,
        },
        "def charge(): 1",
    );
    let subjects = [f.id, e.id];
    let deps = w.heads();
    let att = w.commit(
        &ci,
        deps,
        subjects
            .iter()
            .map(|s| Op::Attest {
                subject: *s,
                kind: "tests".into(),
                pass: true,
            })
            .collect(),
    );
    let main = AllOf(vec![
        Box::new(Delegated {
            roots: roots.clone(),
        }),
        Box::new(AttestedDelegated::new("tests", roots.clone())),
    ]);
    let v = view(&w.repo, &main);
    assert!(v.get(&e.id).is_some() && v.get(&att.id).is_some());
    assert_eq!(v.pending_len(), 0);
    assert_eq!(v.len(), w.repo.len(), "grant changes need no tests");
    // After the CI grant is revoked, its later attestations stop counting; earlier ones stay.
    let deps = w.heads();
    w.revoke(&root, deps, gci);
    let e2 = w.edit(
        &a,
        w.heads(),
        OpRef {
            change: f.id,
            op: 0,
        },
        "def charge(): 2",
    );
    let deps = w.heads();
    w.commit(
        &ci,
        deps,
        vec![Op::Attest {
            subject: e2.id,
            kind: "tests".into(),
            pass: true,
        }],
    );
    let v = view(&w.repo, &main);
    assert!(v.get(&e.id).is_some());
    assert!(v.get(&e2.id).is_none());
}

#[test]
fn grant_encoding_is_strict() {
    let (root, a, _, _) = keys();
    let c = root.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![
            grant_op(&a, &["b/", "a/", "b/"], WRITE | ATTEST, Some(123), None),
            Op::Revoke {
                grant: OpRef {
                    change: Hash::ZERO,
                    op: 3,
                },
            },
        ],
        msg: "g".into(),
    });
    let d = Change::decode(c.raw.clone()).unwrap();
    assert_eq!(d.body, c.body);
    assert!(d.verify());
    match &d.body.ops[0] {
        Op::Grant { scope, .. } => assert_eq!(
            scope,
            &["a/".to_string(), "b/".to_string()],
            "sign() sorts and dedups"
        ),
        _ => unreachable!(),
    }
    // Hand-encode bad variants (encode() does not normalize).
    let bad = |op: Op| -> Result<Change, tenun_core::enc::DecodeError> {
        let body = ChangeBody {
            author: root.public(),
            deps: vec![],
            ops: vec![op],
            msg: String::new(),
        };
        let mut raw = body.encode();
        raw.extend_from_slice(&[0u8; 64]);
        Change::decode(raw)
    };
    let unsorted = Op::Grant {
        aud: a.public(),
        label: "x".into(),
        scope: vec!["b/".into(), "a/".into()],
        actions: 1,
        not_after: None,
        proof: None,
    };
    assert!(bad(unsorted).is_err());
    let dup = Op::Grant {
        aud: a.public(),
        label: "x".into(),
        scope: vec!["a/".into(), "a/".into()],
        actions: 1,
        not_after: None,
        proof: None,
    };
    assert!(bad(dup).is_err());
    let many = Op::Grant {
        aud: a.public(),
        label: "x".into(),
        scope: (0..65).map(|i| format!("{i:03}/")).collect(),
        actions: 1,
        not_after: None,
        proof: None,
    };
    assert!(bad(many).is_err());
    let sixty_four = Op::Grant {
        aud: a.public(),
        label: "x".into(),
        scope: (0..64).map(|i| format!("{i:03}/")).collect(),
        actions: 1,
        not_after: None,
        proof: None,
    };
    assert!(bad(sixty_four).is_ok());
    let long = Op::Grant {
        aud: a.public(),
        label: "x".repeat(129),
        scope: vec![],
        actions: 1,
        not_after: None,
        proof: None,
    };
    assert!(bad(long).is_err());
    let acts = Op::Grant {
        aud: a.public(),
        label: "x".into(),
        scope: vec![],
        actions: 8,
        not_after: None,
        proof: None,
    };
    assert!(bad(acts).is_err());
    // Old encodings still decode.
    let old = root.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: create_ops("a.py", "f"),
        msg: "old".into(),
    });
    assert_eq!(Change::decode(old.raw.clone()).unwrap().id, old.id);
}

#[test]
fn cli_helpers() {
    assert_eq!(caps::normalize_scope("billing/**"), "billing/");
    assert_eq!(caps::normalize_scope("**"), "");
    assert_eq!(caps::normalize_scope("/"), "");
    assert_eq!(caps::normalize_scope("api/v1/*"), "api/v1/");
    assert_eq!(caps::normalize_scope("billing"), "billing/");
    assert_eq!(caps::normalize_scope("./api/v1"), "api/v1/");
    assert_eq!(caps::normalize_scope("billing/"), "billing/");
    assert_eq!(caps::normalize_scope("api/routes.py"), "file:api/routes.py");
    assert_eq!(caps::normalize_scope("README.md"), "file:README.md");
    assert_eq!(caps::normalize_scope("file:README.md"), "file:README.md");
    assert_eq!(caps::normalize_scope("README.md*"), "README.md");
    assert_eq!(caps::normalize_scope("billing/core_*"), "billing/core_");
    assert_eq!(caps::normalize_scope(""), "");
    assert_eq!(caps::parse_actions("write,attest").unwrap(), WRITE | ATTEST);
    assert!(caps::parse_actions("fly").is_err());
    assert!(caps::scope_subset(
        &["billing/refunds/".into()],
        &["billing/".into()]
    ));
    assert!(!caps::scope_subset(&["".into()], &["billing/".into()]));
    // Exact files: inside a folder that covers them, or the same file.
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(caps::scope_subset(
        &v(&["file:billing/a.py"]),
        &v(&["billing/"])
    ));
    assert!(caps::scope_subset(
        &v(&["file:README.md"]),
        &v(&["file:README.md"])
    ));
    assert!(caps::scope_subset(&v(&["file:README.md"]), &v(&["README"])));
    assert!(!caps::scope_subset(
        &v(&["file:README.mdx"]),
        &v(&["file:README.md"])
    ));
    assert!(!caps::scope_subset(
        &v(&["README.md"]),
        &v(&["file:README.md"])
    ));
    assert!(!caps::scope_subset(
        &v(&["billing/"]),
        &v(&["file:billing/a.py"])
    ));
    assert!(!caps::scope_subset(&v(&["file:a/../b"]), &v(&[""])));
    // Display: no `**`; a folder ends with `/`, a file is itself, a prefix ends with `*`.
    assert_eq!(caps::scope_display(""), "everything");
    assert_eq!(caps::scope_display("billing/"), "billing/");
    assert_eq!(caps::scope_display("file:README.md"), "README.md");
    assert_eq!(caps::scope_display("billing/core_"), "billing/core_*");
    assert_eq!(
        caps::scope_list_display(&v(&["docs/", "file:README.md"])),
        "docs/, README.md"
    );
}

/// Exact-file grants (replay rules 3; dogfood on Engine, Oct 31): a grant for
/// `README.md` covers README.md only, never README.mdx or README.md.bak; a
/// folder grant stays a prefix with a segment boundary; a grant written before
/// (a bare `README.md` prefix) keeps its old meaning.
#[test]
fn file_grants_match_exactly() {
    let (root, a, b, roots) = keys();
    let mut w = W::new();
    w.grant(&root, &a, &["file:README.md", "docs/"], WRITE, None, None);
    let deps = w.heads();
    let ok = w.commit(&a, deps, create_ops("README.md", "top"));
    assert!(w.authz(&ok, &roots).is_ok());
    for p in [
        "README.mdx",
        "README.md.bak",
        "README.mdx/a.txt",
        "x/README.md",
        "docs_old/a.md",
    ] {
        let deps = w.heads();
        let c = w.commit(&a, deps, create_ops(p, "x"));
        let e = w.authz(&c, &roots).unwrap_err();
        assert!(e.contains(p), "{p}: {e}");
    }
    let deps = w.heads();
    let c = w.commit(&a, deps, create_ops("docs/sub/a.md", "x"));
    assert!(w.authz(&c, &roots).is_ok());
    // A prefix entry (a grant signed before exact files) keeps covering README.mdx.
    w.grant(&root, &b, &["README.md"], WRITE, None, None);
    let deps = w.heads();
    let old = w.commit(&b, deps, create_ops("README.mdx/a.txt", "y"));
    assert!(w.authz(&old, &roots).is_ok());
    // Delegation: an exact file inside the delegator's folder is fine; a
    // folder inside an exact file is not.
    let g = w.grant(&root, &a, &["docs/"], WRITE | DELEGATE, None, None);
    w.grant(&a, &b, &["file:docs/x.md"], WRITE, None, Some(g));
    let deps = w.heads();
    let c = w.commit(&b, deps, create_ops("docs/x.md", "z"));
    assert!(w.authz(&c, &roots).is_ok());
}

/// Before replay rules 3 a `file:` entry was a bad scope prefix; hubs replay
/// entries recorded under rules 1 and 2 that way.
#[test]
fn exact_file_entries_decode_under_rules_3_only() {
    let (root, a, _, _) = keys();
    let c = root.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![grant_op(&a, &["file:README.md"], WRITE, None, None)],
        msg: "grant".into(),
    });
    assert!(Change::decode(c.raw.clone()).is_ok());
    assert!(Change::decode_under_rules(c.raw.clone(), 3).is_ok());
    assert!(Change::decode_before_name_rule(c.raw.clone()).is_ok());
    for r in [0, 1, 2] {
        let e = Change::decode_under_rules(c.raw.clone(), r).unwrap_err();
        assert!(change::is_policy_error(&e), "{r}: {e:?}");
    }
    // A bad exact entry is refused everywhere.
    let bad = root.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops: vec![grant_op(&a, &["file:a/../b"], WRITE, None, None)],
        msg: "grant".into(),
    });
    assert!(Change::decode(bad.raw.clone()).is_err());
}
