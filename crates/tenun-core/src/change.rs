//! Changes: signed, content-addressed bundles of operations.
//!
//! A change names its causal parents (`deps`) and carries ops. Every `Set` op
//! names the writes it supersedes (`base`). That one field is what makes merge
//! O(1) per op: the frontier of a slot is simply "writes no other write
//! supersedes", a pure function of the set of changes.

use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rayon::prelude::*;

use crate::enc::{DResult, DecodeError, Reader, Writer};
use crate::hash::Hash;

pub type ChangeId = Hash;
/// The repository a format-2 change is signed for (finding H3): 32 random
/// bytes chosen when the repository is created.
pub type RepoId = [u8; 32];

/// Format 1 (legacy, not bound to a repository). These two strings stay
/// "weft" forever: every stored format-1 change id and signature uses them.
const ID_CONTEXT: &str = "weft 2026 change v1";
const SIG_DOMAIN: &[u8] = b"weft/sig/v1\0";
/// Format 2: the body starts with the repository id, and the signed message
/// is `SIG_DOMAIN_V2 || repo id || change id`, so a change, grant or
/// attestation signed for one repository is not valid in any other.
const ID_CONTEXT_V2: &str = "tenun 2026 change v2";
const SIG_DOMAIN_V2: &[u8] = b"tenun/sig/v2\0";
const MAX_OPS: usize = 1 << 16;
const MAX_DEPS: usize = 1 << 10;
/// Longest body text: 16 MiB (a 12 MiB binary file is 16 MiB of base64).
pub const MAX_TEXT: usize = 1 << 24;
/// Most path prefixes one grant may carry.
pub const MAX_SCOPE: usize = 64;
/// Longest grant label, in bytes.
pub const MAX_LABEL: usize = 128;
/// Longest single scope prefix, in bytes.
pub const MAX_PREFIX: usize = 1024;
/// Highest valid `actions` bit set (WRITE | ATTEST | DELEGATE).
pub const MAX_ACTIONS: u8 = 7;

/// Reference to one op inside one change. A lineage (a definition's permanent
/// identity) is the `OpRef` of its `Create` op; a write is the `OpRef` of a `Set`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct OpRef {
    pub change: ChangeId,
    pub op: u16,
}

pub type Lineage = OpRef;

/// Which definition a `Set` writes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// A `Create` op in this same change (its id is not known until hashing).
    Local(u16),
    /// An existing lineage.
    Def(Lineage),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum Field {
    Body = 0,
    Name = 1,
    Loc = 2,
}

impl Field {
    fn from_u8(v: u8) -> DResult<Field> {
        Ok(match v {
            0 => Field::Body,
            1 => Field::Name,
            2 => Field::Loc,
            _ => return Err(DecodeError("bad field")),
        })
    }
}

/// What a code reference inside a body points at.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum RefTarget {
    /// The definition's own name (so renames rewrite `def old(` too).
    SelfDef,
    /// A definition created in this same change.
    Local(u16),
    Def(Lineage),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct CodeRef {
    pub target: RefTarget,
    pub start: u32,
    pub end: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum DefKind {
    Function = 0,
    Class = 1,
    Assign = 2,
    Import = 3,
    Other = 4,
    /// A Markdown section (a heading block, or the text before the first heading).
    Section = 5,
    /// A whole text file.
    Text = 6,
    /// A whole text file with the executable bit set.
    TextExec = 7,
    /// A whole binary file; `Body.text` is its canonical base64.
    Binary = 8,
    /// A whole binary file with the executable bit set.
    BinaryExec = 9,
    /// The exact whitespace between two code definitions (or at the start or
    /// end of a code file) when it differs from the language's default.
    Layout = 10,
}

impl DefKind {
    pub fn from_u8(v: u8) -> Option<DefKind> {
        Some(match v {
            0 => DefKind::Function,
            1 => DefKind::Class,
            2 => DefKind::Assign,
            3 => DefKind::Import,
            4 => DefKind::Other,
            5 => DefKind::Section,
            6 => DefKind::Text,
            7 => DefKind::TextExec,
            8 => DefKind::Binary,
            9 => DefKind::BinaryExec,
            10 => DefKind::Layout,
            _ => return None,
        })
    }
    /// Not code: a Markdown section or a whole text or binary file. Its body
    /// holds exact bytes, has no references, and its `content` is [`doc_content`].
    pub fn is_doc(self) -> bool {
        (DefKind::Section as u8..=DefKind::BinaryExec as u8).contains(&(self as u8))
    }
    /// Holds exact bytes (a doc kind, or code layout): no references, and its
    /// `content` is [`doc_content`].
    pub fn is_exact(self) -> bool {
        self.is_doc() || self == DefKind::Layout
    }
    pub fn is_binary(self) -> bool {
        matches!(self, DefKind::Binary | DefKind::BinaryExec)
    }
    pub fn is_exec(self) -> bool {
        matches!(self, DefKind::TextExec | DefKind::BinaryExec)
    }
}

/// Content hash of a non-code body: its exact bytes, domain-separated by kind.
/// Unlike code (where formatting is ignored), every byte counts.
pub fn doc_content(kind: DefKind, bytes: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("weft doc v1");
    h.update(&[kind as u8]);
    h.update(bytes);
    Hash {
        digest: *h.finalize().as_bytes(),
        alg: crate::hash::BLAKE3,
    }
}

/// A definition's source. `content` is the structural hash (formatting and
/// comments excluded, references by identity rather than name); two bodies
/// with equal `content` are the same definition for merge purposes.
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct Body {
    pub kind: DefKind,
    pub text: String,
    pub refs: Vec<CodeRef>,
    pub content: Hash,
}

impl Body {
    /// A non-code body holding `bytes` exactly (`kind` must be a doc kind;
    /// binary kinds store base64, text kinds need valid UTF-8).
    pub fn doc(kind: DefKind, bytes: &[u8]) -> Body {
        debug_assert!(kind.is_exact());
        let text = if kind.is_binary() {
            crate::enc::base64_encode(bytes)
        } else {
            String::from_utf8(bytes.to_vec()).expect("text kinds hold UTF-8")
        };
        Body {
            kind,
            text,
            refs: vec![],
            content: doc_content(kind, bytes),
        }
    }

    /// The exact bytes of a binary body (`None` for any other kind).
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if self.kind.is_binary() {
            crate::enc::base64_decode(&self.text)
        } else {
            None
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub enum Value {
    Tombstone,
    Body(Arc<Body>),
    Name(Arc<str>),
    Loc { module: Arc<str>, order: Arc<str> },
}

impl Value {
    /// Key used to decide whether two concurrent writes actually disagree.
    pub fn merge_key(&self) -> Hash {
        match self {
            Value::Tombstone => Hash::ZERO,
            Value::Body(b) => b.content,
            Value::Name(n) => Hash::keyed("weft name", n.as_bytes()),
            Value::Loc { module, order } => {
                let mut w = Writer::default();
                w.str(module);
                w.str(order);
                Hash::keyed("weft loc", &w.buf)
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Op {
    Create,
    Set {
        target: Target,
        field: Field,
        value: Value,
        base: Vec<OpRef>,
    },
    /// Signed evidence about another change (e.g. tests passed).
    Attest {
        subject: ChangeId,
        kind: Arc<str>,
        pass: bool,
    },
    /// A capability: the change's author (the issuer) lets `aud` act on paths
    /// under `scope` with `actions` (see [`crate::caps`]). `proof` is the grant
    /// that lets the issuer delegate; `None` when the issuer is a root.
    Grant {
        aud: [u8; 32],
        label: String,
        /// Path prefixes, strictly sorted. `""` means everything.
        scope: Vec<String>,
        /// Bit flags: [`crate::caps::WRITE`], [`crate::caps::ATTEST`], [`crate::caps::DELEGATE`].
        actions: u8,
        /// Milliseconds since the epoch; checked at hub ingress only.
        not_after: Option<u64>,
        proof: Option<OpRef>,
    },
    /// Withdraw a grant (by causal frontier, see [`crate::caps`]).
    Revoke {
        grant: OpRef,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChangeBody {
    pub author: [u8; 32],
    pub deps: Vec<ChangeId>,
    pub ops: Vec<Op>,
    pub msg: String,
}

#[derive(Debug)]
pub struct Change {
    pub id: ChangeId,
    pub body: ChangeBody,
    /// The repository this change is signed for: `Some` for format 2, `None`
    /// for legacy format-1 changes.
    pub repo: Option<RepoId>,
    pub sig: [u8; 64],
    /// Exact wire bytes: `body || sig`.
    pub raw: Vec<u8>,
}

/// Decode errors for changes that are well formed but break a validity rule
/// added later (paths, scopes). Stores written before the rule skip such
/// changes instead of failing to open.
pub fn is_policy_error(e: &DecodeError) -> bool {
    matches!(
        e.0,
        "bad module path"
            | "bad scope prefix"
            | "bad order key"
            | "definition name too long"
            | "control character in a definition name"
            | "bidi control character in a definition name"
    )
}

thread_local! {
    /// Decoding under the rules from before the name rule (review 2, C1):
    /// [`Change::decode_before_name_rule`].
    static NAMES_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Decoding under the rules from before exact-file scope entries (replay
    /// rules 1 and 2): a `file:` entry is a bad scope prefix there.
    static EXACT_SCOPES_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// ---------------------------------------------------------------- encoding

fn put_opref(w: &mut Writer, r: &OpRef) {
    w.hash(&r.change);
    w.var(r.op as u64);
}

fn get_opref(r: &mut Reader) -> DResult<OpRef> {
    let change = r.hash()?;
    let op = r.var()?;
    if op > u16::MAX as u64 {
        return Err(DecodeError("op index"));
    }
    Ok(OpRef {
        change,
        op: op as u16,
    })
}

fn get_u16(r: &mut Reader) -> DResult<u16> {
    let v = r.var()?;
    u16::try_from(v).map_err(|_| DecodeError("u16"))
}

fn put_value(w: &mut Writer, v: &Value) {
    match v {
        Value::Tombstone => w.u8(0),
        Value::Body(b) => {
            w.u8(1);
            w.u8(b.kind as u8);
            w.str(&b.text);
            w.var(b.refs.len() as u64);
            for r in &b.refs {
                match r.target {
                    RefTarget::SelfDef => w.u8(0),
                    RefTarget::Local(i) => {
                        w.u8(1);
                        w.var(i as u64)
                    }
                    RefTarget::Def(l) => {
                        w.u8(2);
                        put_opref(w, &l)
                    }
                }
                w.var(r.start as u64);
                w.var(r.end as u64);
            }
            w.hash(&b.content);
        }
        Value::Name(n) => {
            w.u8(2);
            w.str(n);
        }
        Value::Loc { module, order } => {
            w.u8(3);
            w.str(module);
            w.str(order);
        }
    }
}

fn get_value(r: &mut Reader) -> DResult<Value> {
    Ok(match r.u8()? {
        0 => Value::Tombstone,
        1 => {
            let kind = DefKind::from_u8(r.u8()?).ok_or(DecodeError("bad kind"))?;
            let text = r.str()?;
            if text.len() > MAX_TEXT {
                return Err(DecodeError("text too large"));
            }
            let n = r.len(text.len() + 1)?;
            // Each ref is at least 3 bytes (target tag, start, end).
            let mut refs = Vec::with_capacity(r.capacity(n, 3));
            let mut prev_end = 0u32;
            for _ in 0..n {
                let target = match r.u8()? {
                    0 => RefTarget::SelfDef,
                    1 => RefTarget::Local(get_u16(r)?),
                    2 => RefTarget::Def(get_opref(r)?),
                    _ => return Err(DecodeError("bad ref target")),
                };
                let start = r.var()? as u32;
                let end = r.var()? as u32;
                // Refs must be sorted, non-overlapping, in bounds, on char boundaries.
                if start < prev_end
                    || end <= start
                    || end as usize > text.len()
                    || !text.is_char_boundary(start as usize)
                    || !text.is_char_boundary(end as usize)
                {
                    return Err(DecodeError("bad ref span"));
                }
                prev_end = end;
                refs.push(CodeRef { target, start, end });
            }
            let content = r.hash()?;
            if kind.is_exact() {
                // Non-code bodies are exact bytes: no references, and a content
                // hash anyone can recompute (so a peer can't lie about it).
                let bytes = if kind.is_binary() {
                    std::borrow::Cow::Owned(
                        crate::enc::base64_decode(text).ok_or(DecodeError("bad base64"))?,
                    )
                } else {
                    std::borrow::Cow::Borrowed(text.as_bytes())
                };
                if !refs.is_empty() || content != doc_content(kind, &bytes) {
                    return Err(DecodeError("bad file body"));
                }
            }
            Value::Body(Arc::new(Body {
                kind,
                text: text.to_owned(),
                refs,
                content,
            }))
        }
        2 => {
            let n = r.str()?;
            // Consensus rule (review 2, C1): a name can never hold a line break.
            if !NAMES_UNCHECKED.with(|u| u.get()) {
                crate::ident::valid_name(n).map_err(DecodeError)?;
            }
            Value::Name(n.into())
        }
        3 => {
            let module = r.str()?;
            // Consensus rule (finding C1): a location names a canonical relative path.
            if crate::path::validate(module).is_err() {
                return Err(DecodeError("bad module path"));
            }
            let order = r.str()?;
            if order.len() > MAX_PREFIX || order.chars().any(char::is_control) {
                return Err(DecodeError("bad order key"));
            }
            Value::Loc {
                module: module.into(),
                order: order.into(),
            }
        }
        _ => return Err(DecodeError("bad value tag")),
    })
}

impl ChangeBody {
    /// Legacy format-1 encoding (not bound to a repository). New changes use
    /// [`ChangeBody::encode_for`].
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(None)
    }

    /// Format-2 encoding, bound to `repo`.
    pub fn encode_for(&self, repo: &RepoId) -> Vec<u8> {
        self.encode_with(Some(repo))
    }

    fn encode_with(&self, repo: Option<&RepoId>) -> Vec<u8> {
        let mut w = Writer::with_capacity(128);
        match repo {
            None => w.u8(1), // format version
            Some(r) => {
                w.u8(2);
                w.raw(r);
            }
        }
        w.raw(&self.author);
        w.var(self.deps.len() as u64);
        for d in &self.deps {
            w.hash(d);
        }
        w.var(self.ops.len() as u64);
        for op in &self.ops {
            match op {
                Op::Create => w.u8(0),
                Op::Set {
                    target,
                    field,
                    value,
                    base,
                } => {
                    w.u8(1);
                    match target {
                        Target::Local(i) => {
                            w.u8(0);
                            w.var(*i as u64)
                        }
                        Target::Def(l) => {
                            w.u8(1);
                            put_opref(&mut w, l)
                        }
                    }
                    w.u8(*field as u8);
                    put_value(&mut w, value);
                    w.var(base.len() as u64);
                    for b in base {
                        put_opref(&mut w, b);
                    }
                }
                Op::Attest {
                    subject,
                    kind,
                    pass,
                } => {
                    w.u8(2);
                    w.hash(subject);
                    w.str(kind);
                    w.u8(*pass as u8);
                }
                Op::Grant {
                    aud,
                    label,
                    scope,
                    actions,
                    not_after,
                    proof,
                } => {
                    w.u8(3);
                    w.raw(aud);
                    w.str(label);
                    w.var(scope.len() as u64);
                    for p in scope {
                        w.str(p);
                    }
                    w.u8(*actions);
                    match not_after {
                        None => w.u8(0),
                        Some(t) => {
                            w.u8(1);
                            w.var(*t)
                        }
                    }
                    match proof {
                        None => w.u8(0),
                        Some(r) => {
                            w.u8(1);
                            put_opref(&mut w, r)
                        }
                    }
                }
                Op::Revoke { grant } => {
                    w.u8(4);
                    put_opref(&mut w, grant);
                }
            }
        }
        w.str(&self.msg);
        w.buf
    }

    fn decode(r: &mut Reader) -> DResult<(Option<RepoId>, ChangeBody)> {
        let repo = match r.u8()? {
            1 => None,
            2 => {
                let mut id = [0u8; 32];
                id.copy_from_slice(r.take(32)?);
                Some(id)
            }
            _ => return Err(DecodeError("version")),
        };
        let mut author = [0u8; 32];
        author.copy_from_slice(r.take(32)?);
        let nd = r.len(MAX_DEPS)?;
        let mut deps = Vec::with_capacity(r.capacity(nd, 33));
        for _ in 0..nd {
            let d = r.hash()?;
            if deps.last().is_some_and(|p| *p >= d) {
                return Err(DecodeError("deps not strictly sorted"));
            }
            deps.push(d);
        }
        let no = r.len(MAX_OPS)?;
        let mut ops = Vec::with_capacity(r.capacity(no, 1));
        for _ in 0..no {
            ops.push(match r.u8()? {
                0 => Op::Create,
                1 => {
                    let target = match r.u8()? {
                        0 => Target::Local(get_u16(r)?),
                        1 => Target::Def(get_opref(r)?),
                        _ => return Err(DecodeError("bad target")),
                    };
                    let field = Field::from_u8(r.u8()?)?;
                    let value = get_value(r)?;
                    let nb = r.len(MAX_DEPS)?;
                    let mut base = Vec::with_capacity(r.capacity(nb, 34));
                    for _ in 0..nb {
                        let b = get_opref(r)?;
                        if base.last().is_some_and(|p| *p >= b) {
                            return Err(DecodeError("base not strictly sorted"));
                        }
                        base.push(b);
                    }
                    Op::Set {
                        target,
                        field,
                        value,
                        base,
                    }
                }
                2 => {
                    let subject = r.hash()?;
                    let kind = r.str()?.into();
                    let pass = match r.u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(DecodeError("bool")),
                    };
                    Op::Attest {
                        subject,
                        kind,
                        pass,
                    }
                }
                3 => {
                    let mut aud = [0u8; 32];
                    aud.copy_from_slice(r.take(32)?);
                    let label = r.str()?;
                    if label.len() > MAX_LABEL {
                        return Err(DecodeError("grant label too long"));
                    }
                    let n = r.len(MAX_SCOPE)?;
                    let mut scope: Vec<String> = Vec::with_capacity(r.capacity(n, 1));
                    for _ in 0..n {
                        let p = r.str()?;
                        if p.len() > MAX_PREFIX {
                            return Err(DecodeError("scope prefix too long"));
                        }
                        let ok = if EXACT_SCOPES_OFF.with(|u| u.get()) {
                            crate::path::validate_prefix(p)
                        } else {
                            crate::path::validate_scope_entry(p)
                        };
                        if ok.is_err() {
                            return Err(DecodeError("bad scope prefix"));
                        }
                        if scope.last().is_some_and(|q| q.as_str() >= p) {
                            return Err(DecodeError("scope not strictly sorted"));
                        }
                        scope.push(p.to_owned());
                    }
                    let actions = r.u8()?;
                    if actions > MAX_ACTIONS {
                        return Err(DecodeError("bad grant actions"));
                    }
                    let not_after = match r.u8()? {
                        0 => None,
                        1 => Some(r.var()?),
                        _ => return Err(DecodeError("bad option tag")),
                    };
                    let proof = match r.u8()? {
                        0 => None,
                        1 => Some(get_opref(r)?),
                        _ => return Err(DecodeError("bad option tag")),
                    };
                    Op::Grant {
                        aud,
                        label: label.to_owned(),
                        scope,
                        actions,
                        not_after,
                        proof,
                    }
                }
                4 => Op::Revoke {
                    grant: get_opref(r)?,
                },
                _ => return Err(DecodeError("bad op tag")),
            });
        }
        let msg = r.str()?.to_owned();
        Ok((
            repo,
            ChangeBody {
                author,
                deps,
                ops,
                msg,
            },
        ))
    }
}

impl Change {
    /// Decode and hash wire bytes. Does NOT verify the signature (see [`verify_all`]).
    pub fn decode(raw: Vec<u8>) -> DResult<Change> {
        if raw.len() < 64 {
            return Err(DecodeError("short"));
        }
        let split = raw.len() - 64;
        let mut r = Reader::new(&raw[..split]);
        let (repo, body) = ChangeBody::decode(&mut r)?;
        r.done()?;
        let id = Self::hash_id(repo.as_ref(), &raw[..split]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw[split..]);
        Ok(Change {
            id,
            body,
            repo,
            sig,
            raw,
        })
    }

    /// [`Change::decode`] without the definition-name rule (every other
    /// current rule applies): for stored or served history, which the name
    /// rule was checked on when it was signed or pushed, so nothing already
    /// accepted is dropped. Replaying a hosted hub's log entries uses
    /// [`Change::decode_under_rules`] with each entry's rules instead.
    pub fn decode_before_name_rule(raw: Vec<u8>) -> DResult<Change> {
        NAMES_UNCHECKED.with(|u| u.set(true));
        let r = Change::decode(raw);
        NAMES_UNCHECKED.with(|u| u.set(false));
        r
    }

    /// [`Change::decode`] under hosted-hub replay rules `rules` (review 2,
    /// M6): 1 (or 0) before the definition-name rule, 2 before exact-file
    /// scope entries, 3 and later: the current decoder.
    pub fn decode_under_rules(raw: Vec<u8>, rules: u32) -> DResult<Change> {
        NAMES_UNCHECKED.with(|u| u.set(rules < 2));
        EXACT_SCOPES_OFF.with(|u| u.set(rules < 3));
        let r = Change::decode(raw);
        NAMES_UNCHECKED.with(|u| u.set(false));
        EXACT_SCOPES_OFF.with(|u| u.set(false));
        r
    }

    fn hash_id(repo: Option<&RepoId>, body: &[u8]) -> ChangeId {
        match repo {
            None => Hash::keyed(ID_CONTEXT, body),
            Some(_) => Hash::keyed(ID_CONTEXT_V2, body),
        }
    }

    pub fn wire_size(&self) -> usize {
        self.raw.len()
    }

    fn sig_msg(repo: Option<&RepoId>, id: &ChangeId) -> Vec<u8> {
        let mut m = Vec::with_capacity(13 + 32 + 34);
        match repo {
            None => m.extend_from_slice(SIG_DOMAIN),
            Some(r) => {
                m.extend_from_slice(SIG_DOMAIN_V2);
                m.extend_from_slice(r);
            }
        }
        m.extend_from_slice(&id.to_multihash());
        m
    }

    /// Strict Ed25519 verification: rejects weak (small-order) public keys,
    /// small-order R and non-canonical encodings (finding M2).
    pub fn verify(&self) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(&self.body.author) else {
            return false;
        };
        if vk.is_weak() {
            return false;
        }
        vk.verify_strict(
            &Self::sig_msg(self.repo.as_ref(), &self.id),
            &Signature::from_bytes(&self.sig),
        )
        .is_ok()
    }
}

/// Verify many signatures in parallel, each one strictly ([`Change::verify`]).
///
/// This used to batch-verify chunks of 256, which accepts forgeries by weak
/// (small-order) keys that strict verification rejects, so whether such a
/// change was accepted depended on what else was in its chunk (finding M2).
/// Individual strict checks give every replica the same answer.
/// [`Change::decode_before_name_rule`] for a whole stored log, in order, on
/// every core once there is enough to be worth it. Each change is checked
/// exactly as it would be alone.
pub fn decode_stored(raws: Vec<Vec<u8>>) -> Vec<DResult<Change>> {
    if raws.iter().map(Vec::len).sum::<usize>() < (1 << 20) {
        return raws
            .into_iter()
            .map(Change::decode_before_name_rule)
            .collect();
    }
    raws.into_par_iter()
        .map(Change::decode_before_name_rule)
        .collect()
}

pub fn verify_all(changes: &[Arc<Change>]) -> Vec<bool> {
    changes.par_iter().map(|c| c.verify()).collect()
}

// ---------------------------------------------------------------- keys

#[derive(Clone)]
pub struct Keypair {
    sk: SigningKey,
}

impl Keypair {
    pub fn from_seed(seed: [u8; 32]) -> Keypair {
        Keypair {
            sk: SigningKey::from_bytes(&seed),
        }
    }

    /// Deterministic key for simulations and tests.
    pub fn derive(label: &str, index: u64) -> Keypair {
        let mut w = Writer::default();
        w.str(label);
        w.var(index);
        Keypair::from_seed(Hash::keyed("weft sim key", &w.buf).digest)
    }

    pub fn public(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    pub fn seed(&self) -> [u8; 32] {
        self.sk.to_bytes()
    }

    /// Encode, hash and sign a change body.
    /// [`Keypair::sign`], refusing a change that every replica's decoder would
    /// reject (too many ops or deps, oversized text). Writing such a change
    /// would make the log unreadable, so callers must use this for new work.
    pub fn try_sign(&self, body: ChangeBody) -> Result<Change, String> {
        self.try_sign_with(None, body)
    }

    /// [`Keypair::try_sign`] in format 2, bound to `repo`. Product code uses this.
    pub fn try_sign_in(&self, repo: &RepoId, body: ChangeBody) -> Result<Change, String> {
        self.try_sign_with(Some(repo), body)
    }

    fn try_sign_with(&self, repo: Option<&RepoId>, body: ChangeBody) -> Result<Change, String> {
        let (ops, deps) = (body.ops.len(), body.deps.len());
        let c = self.sign_with(repo, body);
        Change::decode(c.raw.clone()).map_err(|e| {
            if is_policy_error(&e) {
                // A rule, not a size: name the cause (review 2 round 2, R2-M3).
                format!("invalid change: {}", e.0)
            } else {
                format!("change too large to record ({ops} ops, {deps} deps; limits {MAX_OPS} ops, {MAX_DEPS} deps, {} MiB per text): {}", MAX_TEXT >> 20, e.0)
            }
        })?;
        Ok(c)
    }

    /// Sign in the legacy format 1 (not bound to a repository): simulations,
    /// tests and old tools. Hubs refuse new format-1 changes; use [`Keypair::sign_in`].
    pub fn sign(&self, body: ChangeBody) -> Change {
        self.sign_with(None, body)
    }

    /// Sign in format 2, bound to repository `repo` (finding H3).
    pub fn sign_in(&self, repo: &RepoId, body: ChangeBody) -> Change {
        self.sign_with(Some(repo), body)
    }

    fn sign_with(&self, repo: Option<&RepoId>, mut body: ChangeBody) -> Change {
        body.author = self.public();
        body.deps.sort_unstable();
        body.deps.dedup();
        for op in &mut body.ops {
            match op {
                Op::Set { base, .. } => {
                    base.sort_unstable();
                    base.dedup();
                }
                Op::Grant { scope, .. } => {
                    scope.sort_unstable();
                    scope.dedup();
                }
                _ => {}
            }
        }
        let mut raw = body.encode_with(repo);
        let id = Change::hash_id(repo, &raw);
        let sig = self.sk.sign(&Change::sig_msg(repo, &id)).to_bytes();
        raw.extend_from_slice(&sig);
        Change {
            id,
            body,
            repo: repo.copied(),
            sig,
            raw,
        }
    }
}
