//! The replica: a grow-only set of changes plus an incrementally maintained
//! materialized state.
//!
//! Semantics (pure function of the set):
//! * a change is *applied* iff it is valid and everything it references
//!   (deps, superseded writes, target lineages) is applied;
//! * the frontier of a slot `(lineage, field)` is the set of applied writes to
//!   it that no other applied write lists in its `base`;
//! * one distinct value on the frontier => resolved, several => conflict.
//!
//! Insertion order never matters: references must be present before a change
//! applies, so a write can never be superseded by something applied earlier,
//! and frontier maintenance is O(|base|) per write with no graph traversal.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use smallvec::SmallVec;

use crate::change::*;
use crate::enc::Writer;
use crate::hash::Hash;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Insert {
    Applied,
    Duplicate,
    Pending,
    Rejected(&'static str),
}

#[derive(Clone, Debug)]
pub struct Write {
    pub at: OpRef,
    pub value: Value,
}

#[derive(Clone, Debug)]
pub enum Slot {
    Resolved(Write),
    /// Distinct competing values, one representative write each, sorted by write id.
    Conflict(Vec<Write>),
}

impl Slot {
    pub fn value(&self) -> Option<&Value> {
        match self {
            Slot::Resolved(w) => Some(&w.value),
            Slot::Conflict(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Attestation {
    /// The change carrying the attestation.
    pub change: ChangeId,
    pub author: [u8; 32],
    pub kind: Arc<str>,
    pub pass: bool,
}

type Frontier = SmallVec<[Write; 1]>;

#[derive(Default, Clone)]
pub struct Repo {
    changes: HashMap<ChangeId, Arc<Change>>,
    ids: BTreeSet<ChangeId>,
    heads: BTreeSet<ChangeId>,
    /// Changes waiting on a missing reference, keyed by that reference.
    waiting: HashMap<ChangeId, Vec<Arc<Change>>>,
    pending: HashSet<ChangeId>,
    rejected: HashSet<ChangeId>,
    lineages: BTreeSet<Lineage>,
    slots: HashMap<(Lineage, Field), Frontier>,
    attests: HashMap<ChangeId, Vec<Attestation>>,
    /// Grants, revocations and touched paths (see [`crate::caps`]).
    pub(crate) caps: crate::caps::Index,
    /// Skip signature checks (input already verified in bulk, or a derived view).
    pub trusted_input: bool,
    /// The repository this replica holds. When set, format-2 changes signed
    /// for any other repository are rejected (finding H3); legacy format-1
    /// changes carry no repository and are judged by the caller.
    pub repo_id: Option<crate::change::RepoId>,
    /// [`layout_shared`] of the current state; cleared whenever a change applies.
    layout_memo: std::sync::OnceLock<Arc<Layout>>,
}

/// Live definitions by module, ordered by (order key, lineage).
pub type Layout = BTreeMap<Arc<str>, Vec<(Arc<str>, Lineage)>>;

impl Repo {
    pub fn new() -> Repo {
        Repo::default()
    }

    pub fn len(&self) -> usize {
        self.changes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
    pub fn rejected_len(&self) -> usize {
        self.rejected.len()
    }
    pub fn ids(&self) -> &BTreeSet<ChangeId> {
        &self.ids
    }
    pub fn heads(&self) -> Vec<ChangeId> {
        self.heads.iter().copied().collect()
    }
    pub fn get(&self, id: &ChangeId) -> Option<&Arc<Change>> {
        self.changes.get(id)
    }
    pub fn changes(&self) -> impl Iterator<Item = &Arc<Change>> {
        self.ids.iter().map(|id| &self.changes[id])
    }
    /// Was this change rejected (bad signature, invalid, or referencing a rejected change)?
    pub fn is_rejected(&self, id: &ChangeId) -> bool {
        self.rejected.contains(id)
    }
    /// Record `id` as rejected without its bytes (a hosted hub replaying a
    /// tombstone: the change was refused and its bytes were removed).
    pub fn mark_rejected(&mut self, id: ChangeId) {
        if !self.knows(&id) {
            self.rejected.insert(id);
        }
    }
    pub fn knows(&self, id: &ChangeId) -> bool {
        self.changes.contains_key(id) || self.pending.contains(id) || self.rejected.contains(id)
    }
    pub fn attestations(&self, id: &ChangeId) -> &[Attestation] {
        self.attests.get(id).map(|v| &v[..]).unwrap_or(&[])
    }

    /// Insert one change (any order). Releases anything that was waiting on it.
    pub fn insert(&mut self, c: Arc<Change>) -> Insert {
        if self.knows(&c.id) {
            return Insert::Duplicate;
        }
        if let (Some(want), Some(got)) = (self.repo_id, c.repo) {
            if want != got {
                self.rejected.insert(c.id);
                return Insert::Rejected("signed for another repository");
            }
        }
        if !self.trusted_input && !c.verify() {
            self.rejected.insert(c.id);
            return Insert::Rejected("bad signature");
        }
        self.try_apply(c)
    }

    /// Bulk insert: verifies signatures in parallel first, then applies.
    pub fn insert_all(&mut self, cs: &[Arc<Change>]) -> usize {
        let ok = if self.trusted_input {
            vec![true; cs.len()]
        } else {
            verify_all(cs)
        };
        let was = std::mem::replace(&mut self.trusted_input, true);
        let before = self.len();
        for (c, ok) in cs.iter().zip(ok) {
            if !ok {
                if !self.knows(&c.id) {
                    self.rejected.insert(c.id);
                }
                continue;
            }
            self.insert(c.clone());
        }
        self.trusted_input = was;
        self.len() - before
    }

    /// Try to apply; on success, apply everything transitively released.
    fn try_apply(&mut self, c: Arc<Change>) -> Insert {
        let mut stack = vec![c];
        let mut result = None;
        while let Some(c) = stack.pop() {
            let r = self.apply_if_ready(&c);
            if result.is_none() {
                result = Some(r.clone());
            }
            if r == Insert::Applied {
                if let Some(ws) = self.waiting.remove(&c.id) {
                    for w in ws {
                        self.pending.remove(&w.id);
                        stack.push(w);
                    }
                }
            } else if let Insert::Rejected(_) = r {
                // Rejection propagates to everything waiting on it.
                if let Some(ws) = self.waiting.remove(&c.id) {
                    for w in ws {
                        self.pending.remove(&w.id);
                        stack.push(w);
                    }
                }
            }
        }
        result.unwrap()
    }

    fn references(c: &Change) -> SmallVec<[ChangeId; 4]> {
        references(c)
    }

    fn apply_if_ready(&mut self, c: &Arc<Change>) -> Insert {
        let refs = Self::references(c);
        if refs.iter().any(|r| *r == c.id) {
            self.rejected.insert(c.id);
            return Insert::Rejected("self reference");
        }
        if refs.iter().any(|r| self.rejected.contains(r)) {
            self.rejected.insert(c.id);
            return Insert::Rejected("references a rejected change");
        }
        if let Some(missing) = refs.iter().find(|r| !self.changes.contains_key(r)) {
            self.pending.insert(c.id);
            self.waiting.entry(*missing).or_default().push(c.clone());
            return Insert::Pending;
        }
        if let Err(e) = self.validate(c) {
            self.rejected.insert(c.id);
            return Insert::Rejected(e);
        }
        self.apply(c);
        Insert::Applied
    }

    fn target_of(change: &Change, op: u16) -> Option<(Lineage, Field)> {
        match change.body.ops.get(op as usize)? {
            Op::Set { target, field, .. } => Some((resolve_target(change.id, *target), *field)),
            _ => None,
        }
    }

    fn is_lineage(&self, l: &Lineage) -> bool {
        self.lineages.contains(l)
    }

    fn validate(&self, c: &Change) -> Result<(), &'static str> {
        let ops = &c.body.ops;
        let mut seen: SmallVec<[(Lineage, Field); 4]> = SmallVec::new();
        for op in ops {
            if let Op::Grant { proof: Some(r), .. } | Op::Revoke { grant: r } = op {
                if !matches!(
                    self.changes[&r.change].body.ops.get(r.op as usize),
                    Some(Op::Grant { .. })
                ) {
                    return Err("grant reference is not a grant");
                }
            }
            if let Op::Set {
                target,
                field,
                base,
                ..
            } = op
            {
                let l = match *target {
                    Target::Local(i) => {
                        if !matches!(ops.get(i as usize), Some(Op::Create)) {
                            return Err("local target is not a create");
                        }
                        resolve_target(c.id, *target)
                    }
                    Target::Def(l) => {
                        if !self.is_lineage(&l) {
                            return Err("target is not a lineage");
                        }
                        l
                    }
                };
                if seen.contains(&(l, *field)) {
                    return Err("two writes to one slot in one change");
                }
                seen.push((l, *field));
                for b in base {
                    let owner = &self.changes[&b.change];
                    if Self::target_of(owner, b.op) != Some((l, *field)) {
                        return Err("base is not a write to this slot");
                    }
                }
            }
        }
        Ok(())
    }

    fn apply(&mut self, c: &Arc<Change>) {
        let id = c.id;
        let refs = references(c);
        let level = 1 + refs
            .iter()
            .filter_map(|r| self.caps.levels.get(r))
            .copied()
            .max()
            .unwrap_or(0);
        let touched = crate::caps::compute_touched(self, c);
        // After the last read of the old state, before the first write.
        self.layout_memo = Default::default();
        self.caps.levels.insert(id, level);
        self.caps.touched.insert(id, touched.into());
        for d in &c.body.deps {
            self.heads.remove(d);
        }
        self.heads.insert(id);
        for (i, op) in c.body.ops.iter().enumerate() {
            let at = OpRef {
                change: id,
                op: i as u16,
            };
            match op {
                Op::Create => {
                    self.lineages.insert(at);
                }
                Op::Set {
                    target,
                    field,
                    value,
                    base,
                } => {
                    let l = resolve_target(id, *target);
                    if let (Field::Loc, Value::Loc { module, .. }) = (field, value) {
                        self.caps
                            .loc_writes
                            .entry(l)
                            .or_default()
                            .push((at, module.clone()));
                    }
                    let value = resolve_value(value, id, l);
                    let f = self.slots.entry((l, *field)).or_default();
                    if !base.is_empty() {
                        f.retain(|w| base.binary_search(&w.at).is_err());
                    }
                    let pos = f.partition_point(|w| w.at < at);
                    f.insert(pos, Write { at, value });
                }
                Op::Attest {
                    subject,
                    kind,
                    pass,
                } => {
                    self.attests.entry(*subject).or_default().push(Attestation {
                        change: id,
                        author: c.body.author,
                        kind: kind.clone(),
                        pass: *pass,
                    });
                }
                Op::Grant {
                    aud,
                    label,
                    scope,
                    actions,
                    not_after,
                    proof,
                } => {
                    self.caps.add_grant(crate::caps::Grant {
                        id: at,
                        issuer: c.body.author,
                        aud: *aud,
                        label: label.as_str().into(),
                        scope: scope.clone().into(),
                        actions: *actions,
                        not_after: *not_after,
                        proof: *proof,
                    });
                }
                Op::Revoke { grant } => self.caps.add_revoke(*grant, id, c.body.author),
            }
        }
        self.ids.insert(id);
        self.changes.insert(id, c.clone());
    }

    // ------------------------------------------------------------ queries

    pub fn frontier(&self, l: &Lineage, f: Field) -> Vec<OpRef> {
        self.slots
            .get(&(*l, f))
            .map(|fr| fr.iter().map(|w| w.at).collect())
            .unwrap_or_default()
    }

    pub fn slot(&self, l: &Lineage, f: Field) -> Option<Slot> {
        let fr = self.slots.get(&(*l, f))?;
        Some(collapse(fr))
    }

    pub fn lineages(&self) -> impl Iterator<Item = &Lineage> {
        self.lineages.iter()
    }

    /// Lineages whose body is not a resolved tombstone.
    pub fn live(&self) -> Vec<Lineage> {
        self.lineages
            .iter()
            .filter(|l| match self.slot(l, Field::Body) {
                Some(Slot::Resolved(w)) => w.value != Value::Tombstone,
                Some(Slot::Conflict(_)) => true,
                None => false,
            })
            .copied()
            .collect()
    }

    pub fn name(&self, l: &Lineage) -> Option<Arc<str>> {
        match self.slot(l, Field::Name)? {
            Slot::Resolved(Write {
                value: Value::Name(n),
                ..
            }) => Some(n),
            Slot::Conflict(ws) => ws.iter().find_map(|w| match &w.value {
                Value::Name(n) => Some(n.clone()),
                _ => None,
            }),
            _ => None,
        }
    }

    pub fn conflicts(&self) -> Vec<((Lineage, Field), Vec<Write>)> {
        let mut out: Vec<_> = self
            .slots
            .iter()
            .filter_map(|(k, fr)| match collapse(fr) {
                Slot::Conflict(ws) => Some((*k, ws)),
                _ => None,
            })
            .collect();
        out.sort_by_key(|(k, _)| *k);
        out
    }

    /// Hash of the set of applied change ids (equal sets <=> equal digest).
    pub fn set_digest(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key("weft set digest");
        for id in &self.ids {
            h.update(&id.to_multihash());
        }
        Hash {
            digest: *h.finalize().as_bytes(),
            alg: crate::hash::BLAKE3,
        }
    }

    /// Hash of the materialized state: every slot's frontier, in canonical order.
    pub fn state_root(&self) -> Hash {
        let mut keys: Vec<_> = self.slots.keys().copied().collect();
        keys.sort_unstable();
        let mut w = Writer::with_capacity(keys.len() * 80);
        for k in keys {
            w.hash(&k.0.change);
            w.var(k.0.op as u64);
            w.u8(k.1 as u8);
            for wr in &self.slots[&k] {
                w.hash(&wr.at.change);
                w.var(wr.at.op as u64);
            }
            w.u8(0xff);
        }
        Hash::keyed("weft state root", &w.buf)
    }

    /// Changes this replica has that `other_ids` lacks (in insertion-safe order).
    pub fn missing_from(&self, other: &BTreeSet<ChangeId>) -> Vec<Arc<Change>> {
        self.ids
            .difference(other)
            .map(|id| self.changes[id].clone())
            .collect()
    }
}

fn collapse(fr: &Frontier) -> Slot {
    if fr.len() == 1 {
        return Slot::Resolved(fr[0].clone());
    }
    let mut distinct: Vec<(Hash, &Write)> = Vec::with_capacity(fr.len());
    for w in fr {
        let k = w.value.merge_key();
        if !distinct.iter().any(|(dk, _)| *dk == k) {
            distinct.push((k, w)); // fr is sorted, so the first is the smallest id
        }
    }
    if distinct.len() == 1 {
        Slot::Resolved(distinct[0].1.clone())
    } else {
        Slot::Conflict(distinct.into_iter().map(|(_, w)| w.clone()).collect())
    }
}

/// Every change `c` refers to: deps, target lineages, superseded writes, grant
/// proofs and revoked grants. A change applies only once all of these have.
pub fn references(c: &Change) -> SmallVec<[ChangeId; 4]> {
    let mut out: SmallVec<[ChangeId; 4]> = c.body.deps.iter().copied().collect();
    for op in &c.body.ops {
        match op {
            Op::Set { target, base, .. } => {
                if let Target::Def(l) = target {
                    out.push(l.change);
                }
                out.extend(base.iter().map(|b| b.change));
            }
            Op::Grant { proof: Some(p), .. } => out.push(p.change),
            Op::Revoke { grant } => out.push(grant.change),
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

pub fn resolve_target(change: ChangeId, t: Target) -> Lineage {
    match t {
        Target::Local(i) => OpRef { change, op: i },
        Target::Def(l) => l,
    }
}

fn resolve_value(v: &Value, change: ChangeId, me: Lineage) -> Value {
    match v {
        Value::Body(b)
            if b.refs
                .iter()
                .any(|r| !matches!(r.target, RefTarget::Def(_))) =>
        {
            let mut nb = (**b).clone();
            for r in &mut nb.refs {
                r.target = match r.target {
                    RefTarget::SelfDef => RefTarget::Def(me),
                    RefTarget::Local(i) => RefTarget::Def(OpRef { change, op: i }),
                    t => t,
                };
            }
            Value::Body(Arc::new(nb))
        }
        _ => v.clone(),
    }
}

/// Group live definitions by module, ordered by (order key, lineage).
pub fn layout(repo: &Repo) -> Layout {
    (*layout_shared(repo)).clone()
}

/// [`layout`] without the copy. Computed once per state of the repository:
/// callers that ask per file would otherwise make every command quadratic.
pub fn layout_shared(repo: &Repo) -> Arc<Layout> {
    repo.layout_memo
        .get_or_init(|| Arc::new(compute_layout(repo)))
        .clone()
}

fn compute_layout(repo: &Repo) -> Layout {
    let mut out: Layout = BTreeMap::new();
    for l in repo.live() {
        let (module, order) = match repo.slot(&l, Field::Loc) {
            Some(Slot::Resolved(Write {
                value: Value::Loc { module, order },
                ..
            })) => (module, order),
            // A location conflict keeps the def in its smallest-id candidate location.
            Some(Slot::Conflict(ws)) => match &ws[0].value {
                Value::Loc { module, order } => (module.clone(), order.clone()),
                _ => continue,
            },
            _ => continue,
        };
        out.entry(module).or_default().push((order, l));
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}
