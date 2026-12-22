//! Enforced permissions: grants, delegation chains and
//! signed revocation by causal frontier.
//!
//! Everything here except expiry is a pure function of (change set, roots):
//! * the grant index is fed by [`Repo`] as changes apply (any order gives the
//!   same index, because it is keyed by op ids);
//! * the paths a change touches are computed against the change's own causal
//!   past (which is fixed once its references are present), so they do not
//!   depend on what arrived later or in which order;
//! * a revocation excludes work authorized through the revoked grant unless
//!   that work is in the causal past of the revoke change.
//!
//! Expiry (`not_after`) depends on a clock, so views ignore it; the hub checks
//! it at ingress with [`authorize_at`].

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::change::{Change, ChangeId, Field, Lineage, Op, OpRef, Target, Value};
use crate::hash::hex;
use crate::repo::{references, Repo};

/// Code changes (`Create` / `Set`).
pub const WRITE: u8 = 1;
/// Attestations (e.g. CI test results).
pub const ATTEST: u8 = 2;
/// Issuing sub-grants.
pub const DELEGATE: u8 = 4;
pub const ALL_ACTIONS: u8 = WRITE | ATTEST | DELEGATE;
/// Longest chain, root grant included.
pub const MAX_CHAIN: usize = 8;

pub type Key = [u8; 32];

/// One `Grant` op as indexed (issuer = author of its change).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: OpRef,
    pub issuer: Key,
    pub aud: Key,
    pub label: Arc<str>,
    pub scope: Arc<[String]>,
    pub actions: u8,
    pub not_after: Option<u64>,
    pub proof: Option<OpRef>,
}

/// Who (ultimately) authorized a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedBy {
    /// The grant that covers the change (`None` when the author is a root).
    pub grant: Option<OpRef>,
    /// The root at the top of the chain (the author itself for roots).
    pub root: Key,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantStatus {
    Valid,
    /// Valid chain, but some link's `not_after` has passed (ingress only).
    Expired,
    /// Some link has a valid signed revocation (new work is excluded).
    Revoked,
    /// The chain does not lead to a root, escalates, or is too deep.
    Invalid(String),
}

impl GrantStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            GrantStatus::Valid => "valid",
            GrantStatus::Expired => "expired",
            GrantStatus::Revoked => "revoked",
            GrantStatus::Invalid(_) => "invalid",
        }
    }
}

/// Grant/revoke index and per-change permission facts, maintained by [`Repo`].
#[derive(Clone, Default)]
pub struct Index {
    pub(crate) grants: HashMap<OpRef, Grant>,
    /// Grants per audience, sorted by id.
    pub(crate) by_aud: HashMap<Key, Vec<OpRef>>,
    /// Revoke ops per target grant: (revoke change, its author), sorted.
    pub(crate) revokes: HashMap<OpRef, Vec<(ChangeId, Key)>>,
    /// Paths touched by each applied change.
    pub(crate) touched: HashMap<ChangeId, Arc<[Arc<str>]>>,
    /// `Loc` writes per lineage: (write, module).
    pub(crate) loc_writes: HashMap<Lineage, Vec<(OpRef, Arc<str>)>>,
    /// Causal level: 1 + max level of a change's references.
    pub(crate) levels: HashMap<ChangeId, u32>,
    /// Causal past of revoke changes, computed once on first use.
    past_cache: Arc<Mutex<HashMap<ChangeId, Arc<HashSet<ChangeId>>>>>,
}

impl Index {
    pub(crate) fn add_grant(&mut self, g: Grant) {
        let v = self.by_aud.entry(g.aud).or_default();
        let pos = v.partition_point(|x| *x < g.id);
        v.insert(pos, g.id);
        self.grants.insert(g.id, g);
    }

    pub(crate) fn add_revoke(&mut self, grant: OpRef, change: ChangeId, author: Key) {
        let v = self.revokes.entry(grant).or_default();
        let e = (change, author);
        let pos = v.partition_point(|x| *x < e);
        v.insert(pos, e);
    }
}

pub fn short(k: &Key) -> String {
    format!("{}…", hex(&k[..2]))
}

pub fn grant_id_str(g: &OpRef) -> String {
    format!("{}:{}", g.change.to_hex(), g.op)
}

pub fn actions_list(a: u8) -> Vec<&'static str> {
    let mut v = Vec::new();
    if a & WRITE != 0 {
        v.push("write");
    }
    if a & ATTEST != 0 {
        v.push("attest");
    }
    if a & DELEGATE != 0 {
        v.push("delegate");
    }
    v
}

fn needs_str(a: u8) -> String {
    actions_list(a)
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("+")
}

/// Parse `write,attest,delegate` (also `all`).
pub fn parse_actions(s: &str) -> Result<u8, String> {
    let mut a = 0;
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        a |= match p.to_ascii_lowercase().as_str() {
            "write" | "w" => WRITE,
            "attest" | "a" => ATTEST,
            "delegate" | "d" => DELEGATE,
            "all" => ALL_ACTIONS,
            _ => {
                return Err(format!(
                    "unknown action `{p}` (use write, attest, delegate)"
                ))
            }
        };
    }
    if a == 0 {
        return Err("no actions given".into());
    }
    Ok(a)
}

/// Normalize a CLI scope: `billing/**` and `billing/*` become `billing/`; `**`, `*` and `/` become `""`.
/// A bare directory name (`billing`, no glob, no `.` in its last segment) becomes `billing/`,
/// so it does not also cover `billing_old/`. A file path (`api/routes.py`, a `.` in its last
/// segment) becomes the exact-file entry `file:api/routes.py`, which covers that file only
/// (replay rules 3; dogfood on Engine, Oct 31: `README.md` used to cover `README.mdx/...`).
/// Explicit prefix globs (`billing/core_*` → `billing/core_`) are kept as prefixes.
pub fn normalize_scope(s: &str) -> String {
    let s = s.trim().trim_start_matches("./");
    if let Some(f) = s.strip_prefix(crate::path::EXACT_FILE) {
        return format!("{}{}", crate::path::EXACT_FILE, f.trim_start_matches('/'));
    }
    let glob = s.ends_with('*');
    let s = s.trim_end_matches("**").trim_end_matches('*');
    if s == "/" {
        return String::new();
    }
    let s = s.trim_start_matches('/');
    let last = s.rsplit('/').next().unwrap_or("");
    if !glob && !s.is_empty() && !s.ends_with('/') {
        if last.contains('.') {
            format!("{}{s}", crate::path::EXACT_FILE)
        } else {
            format!("{s}/")
        }
    } else {
        s.to_string()
    }
}

/// How a scope entry reads to people: `everything`, `billing/` (a folder and
/// everything below it), `README.md` (exactly that file), `billing/core_*`
/// (a name prefix, including entries from before exact files, which are prefixes).
pub fn scope_display(p: &str) -> String {
    if p.is_empty() {
        return "everything".into();
    }
    if let Some(f) = p.strip_prefix(crate::path::EXACT_FILE) {
        return f.to_string();
    }
    if p.ends_with('/') {
        p.to_string()
    } else {
        format!("{p}*")
    }
}

/// [`scope_display`] of every entry, comma-separated (`(nothing)` when empty).
pub fn scope_list_display(scope: &[String]) -> String {
    if scope.is_empty() {
        return "(nothing)".into();
    }
    scope
        .iter()
        .map(|p| scope_display(p))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `scope` covers `path` if one of its entries does
/// ([`crate::path::scope_entry_covers`]): an exact-file entry covers that
/// path only, a prefix covers it segment by segment. A path that is not a
/// valid module path is covered by nothing, not even `""`.
pub fn scope_covers(scope: &[String], path: &str) -> bool {
    scope
        .iter()
        .any(|p| crate::path::scope_entry_covers(p, path))
}

/// `inner ⊆ outer`: every entry of `inner` is covered by some entry of
/// `outer`. A prefix is covered by a prefix it starts with (prefixes are not
/// paths: `billing/` ends with `/`, so this compares strings); an exact file
/// by the same exact file or by a prefix that covers its path. A prefix is
/// never inside an exact file. Every entry involved must be well formed.
pub fn scope_subset(inner: &[String], outer: &[String]) -> bool {
    let ok = |s: &[String]| {
        s.iter()
            .all(|p| crate::path::validate_scope_entry(p).is_ok())
    };
    let exact = |p: &str| p.strip_prefix(crate::path::EXACT_FILE).map(str::to_owned);
    ok(inner)
        && ok(outer)
        && inner.iter().all(|p| match exact(p) {
            Some(f) => outer.iter().any(|o| match exact(o) {
                Some(g) => g == f,
                None => crate::path::prefix_covers(o, &f),
            }),
            None => outer
                .iter()
                .any(|o| exact(o).is_none() && p.starts_with(o.as_str())),
        })
}

fn not_after_le(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(x), Some(y)) => x <= y,
    }
}

// ------------------------------------------------------------------ causal past

/// Is any of `targets` in the causal past of a change whose references are
/// `start`? Returns the subset found. Pruned by causal level: an ancestor of a
/// node at level `l` has level `< l`, so nodes at or below the lowest target
/// level need not be expanded.
fn in_past(repo: &Repo, start: &[ChangeId], targets: &HashSet<ChangeId>) -> HashSet<ChangeId> {
    let mut found = HashSet::new();
    if targets.is_empty() {
        return found;
    }
    let lvl = |id: &ChangeId| repo.caps.levels.get(id).copied().unwrap_or(0);
    let min = targets.iter().map(lvl).min().unwrap_or(0);
    let mut seen: HashSet<ChangeId> = HashSet::new();
    let mut stack: Vec<ChangeId> = start.to_vec();
    while let Some(x) = stack.pop() {
        if !seen.insert(x) {
            continue;
        }
        if targets.contains(&x) {
            found.insert(x);
            if found.len() == targets.len() {
                break;
            }
        }
        if lvl(&x) <= min {
            continue;
        }
        if let Some(c) = repo.get(&x) {
            stack.extend(references(c).into_iter().filter(|r| !seen.contains(r)));
        }
    }
    found
}

/// Full causal past of an applied change (excluding itself), cached.
pub fn causal_past(repo: &Repo, id: &ChangeId) -> Arc<HashSet<ChangeId>> {
    if let Some(p) = repo.caps.past_cache.lock().unwrap().get(id) {
        return p.clone();
    }
    let mut seen: HashSet<ChangeId> = HashSet::new();
    let mut stack: Vec<ChangeId> = repo
        .get(id)
        .map(|c| references(c).into_vec())
        .unwrap_or_default();
    while let Some(x) = stack.pop() {
        if !seen.insert(x) {
            continue;
        }
        if let Some(c) = repo.get(&x) {
            stack.extend(references(c).into_iter().filter(|r| !seen.contains(r)));
        }
    }
    let p = Arc::new(seen);
    repo.caps.past_cache.lock().unwrap().insert(*id, p.clone());
    p
}

// ------------------------------------------------------------------ touched paths

/// The `Loc` frontier of lineage `l` as seen by a change whose references are `start`.
fn loc_candidates(repo: &Repo, l: &Lineage, start: &[ChangeId]) -> Vec<Arc<str>> {
    let Some(ws) = repo.caps.loc_writes.get(l) else {
        return vec![];
    };
    // Fast path: one module only, and the lineage's own creating change (always in
    // the causal past, since the change targets it) wrote it.
    let first = &ws[0].1;
    if ws.iter().all(|(_, m)| m == first) && ws.iter().any(|(w, _)| w.change == l.change) {
        return vec![first.clone()];
    }
    let mut known: HashSet<ChangeId> = HashSet::new();
    known.insert(l.change);
    known.extend(start.iter().copied());
    let targets: HashSet<ChangeId> = ws
        .iter()
        .map(|(w, _)| w.change)
        .filter(|c| !known.contains(c))
        .collect();
    let found = in_past(repo, start, &targets);
    let visible: Vec<&(OpRef, Arc<str>)> = ws
        .iter()
        .filter(|(w, _)| known.contains(&w.change) || found.contains(&w.change))
        .collect();
    let mut superseded: HashSet<OpRef> = HashSet::new();
    for (w, _) in &visible {
        if let Some(Op::Set { base, .. }) = repo
            .get(&w.change)
            .and_then(|c| c.body.ops.get(w.op as usize))
        {
            superseded.extend(base.iter().copied());
        }
    }
    let mut out: Vec<Arc<str>> = visible
        .iter()
        .filter(|(w, _)| !superseded.contains(w))
        .map(|(_, m)| m.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Module paths a change touches: for each
/// `Set`, the module of its `Loc` value if it writes one, and every `Loc`
/// candidate of its target lineage in the change's causal past; a `Create`
/// with a `Loc` in the same change uses that `Loc`. Every reference of `c`
/// must be applied in `repo`.
pub fn touched_paths(repo: &Repo, c: &Change) -> Vec<Arc<str>> {
    if let Some(t) = repo.caps.touched.get(&c.id) {
        return t.to_vec();
    }
    compute_touched(repo, c)
}

pub(crate) fn compute_touched(repo: &Repo, c: &Change) -> Vec<Arc<str>> {
    let ops = &c.body.ops;
    let mut out: BTreeSet<Arc<str>> = BTreeSet::new();
    let mut local_loc: HashMap<u16, Arc<str>> = HashMap::new();
    for op in ops {
        if let Op::Set {
            target: Target::Local(i),
            field: Field::Loc,
            value: Value::Loc { module, .. },
            ..
        } = op
        {
            local_loc.insert(*i, module.clone());
        }
    }
    let start: Vec<ChangeId> = references(c).into_vec();
    let mut seen_targets: HashSet<Lineage> = HashSet::new();
    for (i, op) in ops.iter().enumerate() {
        match op {
            Op::Create => {
                if let Some(m) = local_loc.get(&(i as u16)) {
                    out.insert(m.clone());
                }
            }
            Op::Set {
                target,
                field,
                value,
                ..
            } => {
                if *field == Field::Loc {
                    if let Value::Loc { module, .. } = value {
                        out.insert(module.clone());
                    }
                }
                match target {
                    Target::Local(j) => {
                        if let Some(m) = local_loc.get(j) {
                            out.insert(m.clone());
                        }
                    }
                    Target::Def(l) => {
                        if seen_targets.insert(*l) {
                            out.extend(loc_candidates(repo, l, &start));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

/// Where the definitions `c` edits live *now* in `repo` (every module in
/// their current `Loc` frontier). Used at ingress on top of
/// [`touched_paths`], which looks at the change's own causal past: an edit
/// built on history from before a move must also be allowed at the
/// definition's current location (finding M1).
pub fn current_paths(repo: &Repo, c: &Change) -> Vec<Arc<str>> {
    let mut out: BTreeSet<Arc<str>> = BTreeSet::new();
    for op in &c.body.ops {
        if let Op::Set {
            target: Target::Def(l),
            ..
        } = op
        {
            for w in repo.frontier(l, Field::Loc) {
                if let Some(Op::Set {
                    value: Value::Loc { module, .. },
                    ..
                }) = repo
                    .get(&w.change)
                    .and_then(|x| x.body.ops.get(w.op as usize))
                {
                    out.insert(module.clone());
                }
            }
        }
    }
    out.into_iter().collect()
}

/// [`authorize_at`] plus the ingress-only rule of [`current_paths`]: the grant
/// that authorizes `c` must also cover where its targets live now.
pub fn authorize_ingress(
    repo: &Repo,
    c: &Change,
    roots: &HashSet<Key>,
    now_ms: u64,
) -> Result<AuthorizedBy, String> {
    authorize_ingress_with(repo, c, roots, now_ms, true)
}

/// [`authorize_ingress`], with or without the rename rule
/// ([`rename_errors`]): hosted hubs replay log entries recorded before that
/// rule without it (versioned replay rules).
pub fn authorize_ingress_with(
    repo: &Repo,
    c: &Change,
    roots: &HashSet<Key>,
    now_ms: u64,
    rename_rule: bool,
) -> Result<AuthorizedBy, String> {
    let by = authorize_at(repo, c, roots, now_ms)?;
    let grant = by.grant.and_then(|g| repo.caps.grants.get(&g));
    if let Some(g) = grant {
        if let Some(p) = current_paths(repo, c)
            .into_iter()
            .find(|p| !scope_covers(&g.scope, p))
        {
            return Err(format!(
                "author {} not authorized for {p} (the definition lives there now)",
                short(&c.body.author)
            ));
        }
    }
    if rename_rule {
        rename_errors(repo, c, grant.map(|g| &g.scope[..]))?;
        stale_reference_errors(repo, c, roots, now_ms)?;
    }
    Ok(by)
}

/// First words of a [`stale_reference_errors`] refusal (clients recognize it).
pub const STALE_RENAME: &str = "out-of-scope rename";

/// Ingress rule for references written on a stale base (review 2 round 2,
/// R2-M1). `c` writes a body in module `m` that references a definition by
/// a name that is no longer its current name: a rename `c`'s author did not
/// see. Rendering will write the new name into `m`, so every such rename
/// (a current `Name` write not in `c`'s causal past) must have been made by
/// a key whose grant covers `m` (or a root). Otherwise `c` is refused: its
/// author pulls (the reference then resolves by the new name, or not at all)
/// and commits again.
pub fn stale_reference_errors(
    repo: &Repo,
    c: &Change,
    roots: &HashSet<Key>,
    now_ms: u64,
) -> Result<(), String> {
    use crate::change::RefTarget;
    let mut local_loc: HashMap<u16, Arc<str>> = HashMap::new();
    for op in &c.body.ops {
        if let Op::Set {
            target: Target::Local(i),
            field: Field::Loc,
            value: Value::Loc { module, .. },
            ..
        } = op
        {
            local_loc.insert(*i, module.clone());
        }
    }
    let module_of = |t: &Target| -> Vec<Arc<str>> {
        match t {
            Target::Local(i) => local_loc.get(i).cloned().into_iter().collect(),
            Target::Def(l) => repo
                .frontier(l, Field::Loc)
                .into_iter()
                .filter_map(
                    |w| match repo.get(&w.change)?.body.ops.get(w.op as usize)? {
                        Op::Set {
                            value: Value::Loc { module, .. },
                            ..
                        } => Some(module.clone()),
                        _ => None,
                    },
                )
                .collect(),
        }
    };
    // (target lineage, module, name text written at the reference)
    let mut stale: Vec<(Lineage, Arc<str>, String, Arc<str>)> = Vec::new();
    for op in &c.body.ops {
        let Op::Set {
            target,
            field: Field::Body,
            value: Value::Body(b),
            ..
        } = op
        else {
            continue;
        };
        let mods = module_of(target);
        for r in &b.refs {
            let RefTarget::Def(t) = r.target else {
                continue;
            };
            let Some(text) = b.text.get(r.start as usize..r.end as usize) else {
                continue;
            };
            let Some(cur) = repo.name(&t) else { continue };
            if *cur == *text {
                continue;
            }
            for m in &mods {
                stale.push((t, m.clone(), text.to_string(), cur.clone()));
            }
        }
    }
    if stale.is_empty() {
        return Ok(());
    }
    let start: Vec<ChangeId> = references(c).into_vec();
    for (t, m, text, cur) in stale {
        let ws: Vec<OpRef> = repo.frontier(&t, Field::Name);
        let targets: HashSet<ChangeId> =
            ws.iter().map(|w| w.change).filter(|x| *x != c.id).collect();
        let seen = in_past(repo, &start, &targets);
        for w in ws
            .iter()
            .filter(|w| !seen.contains(&w.change) && w.change != c.id)
        {
            let Some(rc) = repo.get(&w.change) else {
                continue;
            };
            let ok = match authorize_at(repo, rc, roots, now_ms) {
                Ok(AuthorizedBy { grant: None, .. }) => true,
                Ok(AuthorizedBy { grant: Some(g), .. }) => repo
                    .caps
                    .grants
                    .get(&g)
                    .is_some_and(|g| scope_covers(&g.scope, &m)),
                Err(_) => false,
            };
            if !ok {
                return Err(format!(
                    "{STALE_RENAME}: key {} (no scope over {m}) renamed `{}` to `{}` in a change you had not seen. \
                     Do not adopt the new name unless that rename is intended: ask an owner of {m}",
                    short(&rc.body.author),
                    text.escape_debug(),
                    cur.escape_debug()
                ));
            }
        }
    }
    Ok(())
}

/// The definitions `c` renames (`Set` of `Name` on an existing lineage), with
/// the new name.
fn renames(c: &Change) -> Vec<(Lineage, &str)> {
    c.body
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Set {
                target: Target::Def(l),
                field: Field::Name,
                value: Value::Name(n),
                ..
            } => Some((*l, &**n)),
            _ => None,
        })
        .collect()
}

/// For each of `targets`, the modules whose current bodies reference it
/// (every candidate of a body conflict counts). A definition's own body
/// references itself when it is named code.
pub fn referencing_modules(
    repo: &Repo,
    targets: &HashSet<Lineage>,
) -> HashMap<Lineage, BTreeSet<Arc<str>>> {
    let mut out: HashMap<Lineage, BTreeSet<Arc<str>>> = HashMap::new();
    if targets.is_empty() {
        return out;
    }
    for (module, defs) in crate::repo::layout(repo) {
        for (_, l) in defs {
            let Some(slot) = repo.slot(&l, Field::Body) else {
                continue;
            };
            let writes: Vec<crate::repo::Write> = match slot {
                crate::repo::Slot::Resolved(w) => vec![w],
                crate::repo::Slot::Conflict(ws) => ws,
            };
            for w in writes {
                if let Value::Body(b) = &w.value {
                    for r in &b.refs {
                        if let crate::change::RefTarget::Def(t) = r.target {
                            if targets.contains(&t) {
                                out.entry(t).or_default().insert(module.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Ingress rule for renames (review 2, finding C1). A rename rewrites the
/// text at every reference to the definition, in every module, so:
/// * a referenced definition may only be renamed to an identifier
///   ([`crate::ident::is_identifier`]): never to text that would become code;
/// * the grant that authorizes the change (`scope`; `None` for a root) must
///   cover every module whose bodies reference a renamed definition.
pub fn rename_errors(repo: &Repo, c: &Change, scope: Option<&[String]>) -> Result<(), String> {
    let rs = renames(c);
    if rs.is_empty() {
        return Ok(());
    }
    let targets: HashSet<Lineage> = rs.iter().map(|(l, _)| *l).collect();
    let refs = referencing_modules(repo, &targets);
    for (l, new) in &rs {
        let Some(mods) = refs.get(l) else { continue };
        let old = repo.name(l).unwrap_or_else(|| "?".into());
        if !crate::ident::is_identifier(new) {
            return Err(format!(
                "rename of `{}` refused: the new name is not an identifier, and it would be written at every reference to it",
                old.escape_debug()
            ));
        }
        if let Some(scope) = scope {
            if let Some(p) = mods.iter().find(|p| !scope_covers(scope, p)) {
                return Err(format!(
                    "author {} not authorized for {p} (renaming `{}` rewrites its references there)",
                    short(&c.body.author),
                    old.escape_debug()
                ));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ chains

/// The chain of `g` (leaf first, root grant last), checked structurally:
/// proof links, attenuation, depth and cycles. Revocation and expiry are not
/// checked here.
pub fn chain<'a>(
    repo: &'a Repo,
    g: &OpRef,
    roots: &HashSet<Key>,
) -> Result<Vec<&'a Grant>, String> {
    let Some(mut cur) = repo.caps.grants.get(g) else {
        return Err(format!("unknown grant {}", grant_id_str(g)));
    };
    let mut out: Vec<&Grant> = Vec::new();
    loop {
        if out.len() >= MAX_CHAIN {
            return Err(format!("grant chain is longer than {MAX_CHAIN}"));
        }
        if out.iter().any(|x| x.id == cur.id) {
            return Err("grant chain has a cycle".into());
        }
        out.push(cur);
        match &cur.proof {
            None => {
                return if roots.contains(&cur.issuer) {
                    Ok(out)
                } else {
                    Err(format!(
                        "issuer {} of grant {} is not a root and gave no proof",
                        short(&cur.issuer),
                        cur.id.change.short()
                    ))
                };
            }
            Some(p) => {
                let Some(parent) = repo.caps.grants.get(p) else {
                    return Err("proof is not a known grant".into());
                };
                link_ok(cur.issuer, &cur.scope, cur.actions, cur.not_after, parent)?;
                cur = parent;
            }
        }
    }
}

/// May `issuer` issue (scope, actions, not_after) under `parent`?
fn link_ok(
    issuer: Key,
    scope: &[String],
    actions: u8,
    not_after: Option<u64>,
    parent: &Grant,
) -> Result<(), String> {
    let pid = parent.id.change.short();
    if parent.aud != issuer {
        return Err(format!(
            "proof grant {pid} was not given to issuer {}",
            short(&issuer)
        ));
    }
    if parent.actions & DELEGATE == 0 {
        return Err(format!("proof grant {pid} does not allow DELEGATE"));
    }
    if !scope_subset(scope, &parent.scope) {
        return Err(format!(
            "scope {scope:?} is wider than proof grant {pid}'s {:?}",
            parent.scope
        ));
    }
    if actions & !parent.actions != 0 {
        return Err(format!(
            "actions {} exceed proof grant {pid}'s {}",
            needs_str(actions),
            needs_str(parent.actions)
        ));
    }
    if !not_after_le(not_after, parent.not_after) {
        return Err(format!("expiry outlives proof grant {pid}"));
    }
    Ok(())
}

/// Issuers along `g`'s proof links (structural, no validity check), leaf first.
fn chain_issuers(repo: &Repo, g: &OpRef) -> Vec<Key> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = repo.caps.grants.get(g);
    while let Some(x) = cur {
        if !seen.insert(x.id) || out.len() > MAX_CHAIN {
            break;
        }
        out.push(x.issuer);
        cur = x.proof.as_ref().and_then(|p| repo.caps.grants.get(p));
    }
    out
}

/// A revoke of `grant` by `author` is valid if the author is a root or issued
/// the grant or any grant further up its chain.
pub fn revoke_valid(repo: &Repo, author: &Key, grant: &OpRef, roots: &HashSet<Key>) -> bool {
    roots.contains(author) || chain_issuers(repo, grant).contains(author)
}

/// Valid revoke changes of grant `g`.
pub fn valid_revokes(repo: &Repo, g: &OpRef, roots: &HashSet<Key>) -> Vec<ChangeId> {
    repo.caps
        .revokes
        .get(g)
        .map(|v| {
            v.iter()
                .filter(|(_, a)| revoke_valid(repo, a, g, roots))
                .map(|(c, _)| *c)
                .collect()
        })
        .unwrap_or_default()
}

/// Can change `c` (by id) still use this chain? Every link must not be revoked
/// with `c` outside the revoke's causal past and, at ingress, not be expired.
fn usable(
    repo: &Repo,
    ch: &[&Grant],
    c: &ChangeId,
    roots: &HashSet<Key>,
    now: Option<u64>,
) -> Result<(), String> {
    for g in ch {
        if let (Some(now), Some(t)) = (now, g.not_after) {
            if now > t {
                return Err(format!("grant {} expired at {t}", g.id.change.short()));
            }
        }
        for r in valid_revokes(repo, &g.id, roots) {
            if !causal_past(repo, &r).contains(c) {
                return Err(format!(
                    "grant {} was revoked in change {}",
                    g.id.change.short(),
                    r.short()
                ));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ authorization

/// Is change `c` authorized under `roots`? Pure function of the change set (no expiry).
pub fn authorize(repo: &Repo, c: &Change, roots: &HashSet<Key>) -> Result<AuthorizedBy, String> {
    authorize_inner(repo, c, roots, None)
}

/// [`authorize`] plus expiry at `now_ms` (hub ingress).
pub fn authorize_at(
    repo: &Repo,
    c: &Change,
    roots: &HashSet<Key>,
    now_ms: u64,
) -> Result<AuthorizedBy, String> {
    authorize_inner(repo, c, roots, Some(now_ms))
}

/// The action bits a change needs for its code and attestation ops (Grant ops
/// need DELEGATE via their proof, Revoke ops follow the revocation rule).
pub fn needed_actions(c: &Change) -> u8 {
    let mut need = 0;
    let mut meta = false;
    for op in &c.body.ops {
        match op {
            Op::Create | Op::Set { .. } => need |= WRITE,
            Op::Attest { .. } => need |= ATTEST,
            Op::Grant { .. } | Op::Revoke { .. } => meta = true,
        }
    }
    if need == 0 && !meta {
        WRITE // an empty change is treated as a (trivial) code change
    } else {
        need
    }
}

/// Problems with the Grant and Revoke ops of `c` (checked for every author,
/// roots included; the hub rejects such changes at ingress).
pub fn meta_op_errors(
    repo: &Repo,
    c: &Change,
    roots: &HashSet<Key>,
    now: Option<u64>,
) -> Vec<String> {
    let a = c.body.author;
    let mut errs = Vec::new();
    for (i, op) in c.body.ops.iter().enumerate() {
        match op {
            Op::Grant {
                aud: _,
                scope,
                actions,
                not_after,
                proof,
                ..
            } => match proof {
                None if roots.contains(&a) => {}
                None => errs.push(format!(
                    "op {i}: author {} is not a root, so the grant needs a proof",
                    short(&a)
                )),
                Some(p) => {
                    let Some(parent) = repo.caps.grants.get(p) else {
                        errs.push(format!("op {i}: proof is not a known grant"));
                        continue;
                    };
                    if let Err(e) = link_ok(a, scope, *actions, *not_after, parent) {
                        errs.push(format!("op {i}: {e}"));
                        continue;
                    }
                    match chain(repo, p, roots) {
                        Err(e) => errs.push(format!("op {i}: proof chain invalid: {e}")),
                        Ok(ch) => {
                            if ch.len() + 1 > MAX_CHAIN {
                                errs.push(format!(
                                    "op {i}: grant chain would be longer than {MAX_CHAIN}"
                                ));
                            } else if let Err(e) = usable(repo, &ch, &c.id, roots, now) {
                                errs.push(format!("op {i}: {e}"));
                            }
                        }
                    }
                }
            },
            Op::Revoke { grant } if !revoke_valid(repo, &a, grant, roots) => {
                errs.push(format!(
                    "op {i}: author {} may not revoke grant {}",
                    short(&a),
                    grant.change.short()
                ));
            }
            _ => {}
        }
    }
    errs
}

fn authorize_inner(
    repo: &Repo,
    c: &Change,
    roots: &HashSet<Key>,
    now: Option<u64>,
) -> Result<AuthorizedBy, String> {
    let a = c.body.author;
    if roots.contains(&a) {
        return Ok(AuthorizedBy {
            grant: None,
            root: a,
        });
    }
    if let Some(e) = meta_op_errors(repo, c, roots, now).into_iter().next() {
        return Err(e);
    }
    let mut by: Option<AuthorizedBy> = None;
    for op in &c.body.ops {
        match op {
            Op::Grant { proof: Some(p), .. } => {
                if by.is_none() {
                    if let Ok(ch) = chain(repo, p, roots) {
                        by = Some(AuthorizedBy {
                            grant: Some(*p),
                            root: ch.last().unwrap().issuer,
                        });
                    }
                }
            }
            Op::Revoke { grant } if by.is_none() => {
                let root = chain_issuers(repo, grant).last().copied().unwrap_or(a);
                by = Some(AuthorizedBy { grant: None, root });
            }
            _ => {}
        }
    }
    let need = needed_actions(c);
    if need == 0 {
        return by.ok_or_else(|| "nothing to authorize".into());
    }
    let paths = touched_paths(repo, c);
    let mut usable_grants: Vec<&Grant> = Vec::new();
    let mut first_err: Option<String> = None;
    for gid in repo.caps.by_aud.get(&a).map(|v| &v[..]).unwrap_or(&[]) {
        let ch = match chain(repo, gid, roots) {
            Ok(ch) => ch,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        if let Err(e) = usable(repo, &ch, &c.id, roots, now) {
            first_err.get_or_insert(e);
            continue;
        }
        let leaf = ch[0];
        if leaf.actions & need == need && paths.iter().all(|p| scope_covers(&leaf.scope, p)) {
            return Ok(AuthorizedBy {
                grant: Some(leaf.id),
                root: ch.last().unwrap().issuer,
            });
        }
        usable_grants.push(leaf);
    }
    let who = format!("author {}", short(&a));
    if usable_grants.is_empty() {
        return Err(match first_err {
            Some(e) => format!("{who} has no usable grant (needs {}): {e}", needs_str(need)),
            None => format!("{who} has no grant (needs {})", needs_str(need)),
        });
    }
    let with_action: Vec<&&Grant> = usable_grants
        .iter()
        .filter(|g| g.actions & need == need)
        .collect();
    if with_action.is_empty() {
        return Err(format!("{who} not authorized (needs {})", needs_str(need)));
    }
    let bad = paths
        .iter()
        .find(|p| !with_action.iter().any(|g| scope_covers(&g.scope, p)))
        .cloned();
    Err(match bad {
        Some(p) => format!("{who} not authorized for {p} (needs {})", needs_str(need)),
        None => format!(
            "{who} needs one grant covering all of {} (needs {})",
            paths.join(", "),
            needs_str(need)
        ),
    })
}

/// Does attestation change `att` (by its author) count as evidence about
/// `subject` (finding H4)? Its author must be a root, or hold a grant with
/// ATTEST that was usable for `att` and whose scope covers every path
/// `subject` touches. A failing verdict (`pass == false`) also needs that
/// grant chain to be unrevoked now, so a revoked attester cannot veto
/// forever. `subject` must be applied in `repo`.
pub fn attestation_counts(
    repo: &Repo,
    att: &Change,
    subject: &Change,
    pass: bool,
    roots: &HashSet<Key>,
) -> bool {
    let a = att.body.author;
    if roots.contains(&a) {
        return true;
    }
    if repo.get(&subject.id).is_none() {
        return false;
    }
    let paths = touched_paths(repo, subject);
    for gid in repo.caps.by_aud.get(&a).map(|v| &v[..]).unwrap_or(&[]) {
        let Ok(ch) = chain(repo, gid, roots) else {
            continue;
        };
        if usable(repo, &ch, &att.id, roots, None).is_err() {
            continue;
        }
        if !pass
            && ch
                .iter()
                .any(|x| !valid_revokes(repo, &x.id, roots).is_empty())
        {
            continue;
        }
        let leaf = ch[0];
        if leaf.actions & ATTEST != 0 && paths.iter().all(|p| scope_covers(&leaf.scope, p)) {
            return true;
        }
    }
    false
}

/// Status of grant `g` now: chain, revocation (for future work) and expiry.
pub fn grant_status(
    repo: &Repo,
    g: &OpRef,
    roots: &HashSet<Key>,
    now_ms: Option<u64>,
) -> GrantStatus {
    let ch = match chain(repo, g, roots) {
        Ok(ch) => ch,
        Err(e) => return GrantStatus::Invalid(e),
    };
    if ch
        .iter()
        .any(|x| !valid_revokes(repo, &x.id, roots).is_empty())
    {
        return GrantStatus::Revoked;
    }
    if let Some(now) = now_ms {
        if ch.iter().any(|x| x.not_after.is_some_and(|t| now > t)) {
            return GrantStatus::Expired;
        }
    }
    GrantStatus::Valid
}

/// Authority of `key` now: `root`, `valid`, `expired`, `revoked` or `none`.
pub fn key_status(
    repo: &Repo,
    key: &Key,
    roots: &HashSet<Key>,
    now_ms: Option<u64>,
) -> &'static str {
    if roots.contains(key) {
        return "root";
    }
    let sts: Vec<GrantStatus> = repo
        .grants_to(key)
        .iter()
        .map(|g| grant_status(repo, &g.id, roots, now_ms))
        .collect();
    for s in ["valid", "expired", "revoked"] {
        if sts.iter().any(|x| x.as_str() == s) {
            return s;
        }
    }
    "none"
}

/// Roots implied by the grants themselves (issuers of proof-less grants). Used
/// for local warnings when no roots are configured; never for enforcement.
pub fn implied_roots(repo: &Repo) -> HashSet<Key> {
    repo.caps
        .grants
        .values()
        .filter(|g| g.proof.is_none())
        .map(|g| g.issuer)
        .collect()
}

impl Repo {
    pub fn grant(&self, id: &OpRef) -> Option<&Grant> {
        self.caps.grants.get(id)
    }

    /// Every grant, sorted by id.
    pub fn grants(&self) -> Vec<&Grant> {
        let mut v: Vec<&Grant> = self.caps.grants.values().collect();
        v.sort_by_key(|g| g.id);
        v
    }

    /// Grants whose audience is `aud`, sorted by id.
    pub fn grants_to(&self, aud: &Key) -> Vec<&Grant> {
        self.caps
            .by_aud
            .get(aud)
            .map(|v| v.iter().filter_map(|g| self.caps.grants.get(g)).collect())
            .unwrap_or_default()
    }

    /// Revoke ops targeting `g`: (revoke change, author).
    pub fn revokes_of(&self, g: &OpRef) -> &[(ChangeId, Key)] {
        self.caps.revokes.get(g).map(|v| &v[..]).unwrap_or(&[])
    }

    pub fn has_permission_ops(&self) -> bool {
        !self.caps.grants.is_empty() || !self.caps.revokes.is_empty()
    }
}
