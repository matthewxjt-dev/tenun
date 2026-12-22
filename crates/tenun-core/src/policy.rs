//! Policy views: "main" is not a branch, it is `materialize(changes accepted by P)`.
//!
//! The accepted set is causally closed: a change whose references were not
//! accepted stays pending in the view, so a view never materializes a state
//! built on something it rejected. The view is a pure function of
//! (change set, policy), so every replica computes the same "main".

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::caps;
use crate::change::{Change, ChangeId, Op};
use crate::repo::Repo;

pub trait Policy: Send + Sync {
    fn admit(&self, c: &Change, all: &Repo) -> bool;
    fn describe(&self) -> String;
}

/// Accept everything that is validly signed.
pub struct All;

impl Policy for All {
    fn admit(&self, _: &Change, _: &Repo) -> bool {
        true
    }
    fn describe(&self) -> String {
        "all".into()
    }
}

/// Accept changes authored by one of these keys.
pub struct Authors(pub HashSet<[u8; 32]>);

impl Policy for Authors {
    fn admit(&self, c: &Change, _: &Repo) -> bool {
        self.0.contains(&c.body.author)
    }
    fn describe(&self) -> String {
        format!("authors({})", self.0.len())
    }
}

/// Accept a change only if a trusted attester signed a passing `kind` result
/// for it and no trusted attester signed a failing one. Attestation-only
/// changes from trusted attesters are themselves accepted.
pub struct Attested {
    pub kind: Arc<str>,
    pub attesters: HashSet<[u8; 32]>,
}

/// What a change carries, for evidence policies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// Has `Create` or `Set` ops (or is empty): needs test evidence.
    Code,
    /// Only `Attest` ops (plus possibly grants/revokes): evidence itself.
    Attestation,
    /// Only `Grant` / `Revoke` ops: no code to test.
    Permission,
}

pub fn shape(c: &Change) -> Shape {
    let ops = &c.body.ops;
    if ops.is_empty() || ops.iter().any(|o| matches!(o, Op::Create | Op::Set { .. })) {
        Shape::Code
    } else if ops.iter().any(|o| matches!(o, Op::Attest { .. })) {
        Shape::Attestation
    } else {
        Shape::Permission
    }
}

impl Policy for Attested {
    fn admit(&self, c: &Change, all: &Repo) -> bool {
        match shape(c) {
            Shape::Attestation => return self.attesters.contains(&c.body.author),
            // Grants and revocations carry no code, so there is nothing to test.
            Shape::Permission => return true,
            Shape::Code => {}
        }
        let mut pass = false;
        for a in all.attestations(&c.id) {
            if a.kind == self.kind && self.attesters.contains(&a.author) {
                if !a.pass {
                    return false;
                }
                pass = true;
            }
        }
        pass
    }
    fn describe(&self) -> String {
        format!("attested({}, by {} keys)", self.kind, self.attesters.len())
    }
}

/// Accept exactly the changes authorized by a grant chain from one of `roots`
///. Expiry is not evaluated here (it is an ingress rule).
pub struct Delegated {
    pub roots: HashSet<[u8; 32]>,
}

impl Policy for Delegated {
    fn admit(&self, c: &Change, all: &Repo) -> bool {
        caps::authorize(all, c, &self.roots).is_ok()
    }
    fn describe(&self) -> String {
        format!("delegated({} roots)", self.roots.len())
    }
}

/// Like [`Attested`], but the attesters are whoever holds `ATTEST` under
/// `roots` for the paths the change touches, judged per attestation change
/// (so revoking a CI key's grant keeps the passes it signed before the
/// revocation and drops what it signed after; its failures stop counting).
/// See [`caps::attestation_counts`].
pub struct AttestedDelegated {
    pub kind: Arc<str>,
    pub roots: HashSet<[u8; 32]>,
    ok: Mutex<HashMap<ChangeId, bool>>,
    counts: Mutex<HashMap<(ChangeId, ChangeId, bool), bool>>,
}

impl AttestedDelegated {
    pub fn new(kind: &str, roots: HashSet<[u8; 32]>) -> AttestedDelegated {
        AttestedDelegated {
            kind: kind.into(),
            roots,
            ok: Mutex::new(HashMap::new()),
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn counts(&self, att: &ChangeId, subject: &Change, pass: bool, all: &Repo) -> bool {
        let key = (*att, subject.id, pass);
        if let Some(v) = self.counts.lock().unwrap().get(&key) {
            return *v;
        }
        let v = all
            .get(att)
            .is_some_and(|a| caps::attestation_counts(all, a, subject, pass, &self.roots));
        self.counts.lock().unwrap().insert(key, v);
        v
    }

    fn authorized(&self, id: &ChangeId, all: &Repo) -> bool {
        if let Some(v) = self.ok.lock().unwrap().get(id) {
            return *v;
        }
        let v = all
            .get(id)
            .is_some_and(|c| caps::authorize(all, c, &self.roots).is_ok());
        self.ok.lock().unwrap().insert(*id, v);
        v
    }
}

impl Policy for AttestedDelegated {
    fn admit(&self, c: &Change, all: &Repo) -> bool {
        match shape(c) {
            Shape::Attestation => return self.authorized(&c.id, all),
            Shape::Permission => return true,
            Shape::Code => {}
        }
        let mut pass = false;
        for a in all.attestations(&c.id) {
            if a.kind == self.kind
                && self.authorized(&a.change, all)
                && self.counts(&a.change, c, a.pass, all)
            {
                if !a.pass {
                    return false;
                }
                pass = true;
            }
        }
        pass
    }
    fn describe(&self) -> String {
        format!(
            "attested({}, by ATTEST holders under {} roots)",
            self.kind,
            self.roots.len()
        )
    }
}

pub struct AllOf(pub Vec<Box<dyn Policy>>);

impl Policy for AllOf {
    fn admit(&self, c: &Change, all: &Repo) -> bool {
        self.0.iter().all(|p| p.admit(c, all))
    }
    fn describe(&self) -> String {
        format!(
            "all_of[{}]",
            self.0
                .iter()
                .map(|p| p.describe())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

pub struct AnyOf(pub Vec<Box<dyn Policy>>);

impl Policy for AnyOf {
    fn admit(&self, c: &Change, all: &Repo) -> bool {
        self.0.iter().any(|p| p.admit(c, all))
    }
    fn describe(&self) -> String {
        format!(
            "any_of[{}]",
            self.0
                .iter()
                .map(|p| p.describe())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Materialize the view of `repo` under `policy`.
pub fn view(repo: &Repo, policy: &dyn Policy) -> Repo {
    let mut v = Repo::new();
    v.trusted_input = true; // already verified by `repo`
    for c in repo.changes() {
        if policy.admit(c, repo) {
            v.insert(c.clone());
        }
    }
    v
}
