//! High-level operations shared by the `tenun` CLI and the MCP server. Each
//! returns concise, line-oriented text that works for humans and agents.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use tenun_core::hash::{hex, unhex};
use tenun_core::policy::{view as policy_view, Authors};
use tenun_core::{
    Change, ChangeBody, ChangeId, Field, Lineage, Op, OpRef, RefTarget, Repo, Slot, Target, Value,
};

use crate::config::Config;
use crate::safefs;
use crate::store::{causal_order, short_key, Store};
use crate::{bail, Result};
use tenun_lang::docs::Rendered;

pub fn parse_keys(list: &str) -> Result<HashSet<[u8; 32]>> {
    let mut out = HashSet::new();
    for k in list.split(',').map(str::trim).filter(|k| !k.is_empty()) {
        match unhex(k).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
            Some(key) => {
                out.insert(key);
            }
            None => bail!("bad key {k} (want 64 hex characters, as printed by `tenun whoami`)"),
        }
    }
    if out.is_empty() {
        bail!("no keys given");
    }
    Ok(out)
}

/// Find a change by full id (66 hex), or a unique prefix (>= 6 hex) of its
/// digest as shown by `tenun log` / the web UI.
pub fn find_change(repo: &Repo, s: &str) -> Result<ChangeId> {
    let s = s.trim().to_ascii_lowercase();
    if let Some(h) = ChangeId::from_hex(&s) {
        if repo.get(&h).is_some() {
            return Ok(h);
        }
        bail!("unknown change {s}");
    }
    if s.len() < 6 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("bad change id `{s}` (give at least 6 hex characters)");
    }
    let hits: Vec<ChangeId> = repo
        .ids()
        .iter()
        .filter(|id| hex(&id.digest).starts_with(&s))
        .copied()
        .collect();
    match hits.len() {
        1 => Ok(hits[0]),
        0 => bail!("unknown change {s}"),
        n => bail!("change id {s} is ambiguous ({n} matches); give more characters"),
    }
}

pub fn lineage_str(l: &Lineage) -> String {
    format!("{}:{}", l.change.to_hex(), l.op)
}

pub fn parse_lineage(s: &str) -> Option<Lineage> {
    let (c, op) = s.split_once(':')?;
    Some(OpRef {
        change: ChangeId::from_hex(c)?,
        op: op.parse().ok()?,
    })
}

pub fn field_str(f: Field) -> &'static str {
    match f {
        Field::Body => "body",
        Field::Name => "name",
        Field::Loc => "loc",
    }
}

pub fn parse_field(s: &str) -> Result<Field> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "body" => Field::Body,
        "name" => Field::Name,
        "loc" | "location" | "module" => Field::Loc,
        _ => bail!("field must be body, name or loc"),
    })
}

pub fn name_of(repo: &Repo, l: &Lineage) -> String {
    repo.name(l)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "?".into())
}

pub fn module_of(repo: &Repo, l: &Lineage) -> String {
    let w = match repo.slot(l, Field::Loc) {
        Some(Slot::Resolved(w)) => w,
        Some(Slot::Conflict(ws)) => ws[0].clone(),
        None => return String::new(),
    };
    match w.value {
        Value::Loc { module, .. } => module.to_string(),
        _ => String::new(),
    }
}

/// How a definition is named in messages: `name` for code, "section 'X' in
/// README.md" or the path for other files.
pub fn label_of(repo: &Repo, l: &Lineage) -> String {
    match tenun_lang::current_body(repo, l).filter(|b| b.kind.is_doc()) {
        Some(b) => {
            tenun_lang::docs::def_label(Some(b.kind), &name_of(repo, l), &module_of(repo, l))
        }
        None => name_of(repo, l),
    }
}

fn skipped_text(o: &mut String, skipped: &[(String, String)]) {
    if !skipped.is_empty() {
        writeln!(o, "not versioned: {} file(s)", skipped.len()).ok();
        for (p, why) in skipped.iter().take(20) {
            writeln!(o, "  {p}: {why}").ok();
        }
        if skipped.len() > 20 {
            writeln!(o, "  ... and {} more", skipped.len() - 20).ok();
        }
    }
}

// ------------------------------------------------------------------ status

pub fn status(s: &Store) -> Result<String> {
    let labels = crate::labels::Labels::load(s);
    let mut o = String::new();
    writeln!(
        o,
        "changes: {}   heads: {}   definitions: {}",
        s.repo.len(),
        s.repo.heads().len(),
        s.repo.live().len()
    )
    .ok();
    writeln!(o, "state root: {}", s.repo.state_root().to_hex()).ok();
    if s.repo.pending_len() > 0 {
        writeln!(o, "waiting for dependencies: {}", s.repo.pending_len()).ok();
    }
    let cs = conflicts(&s.repo);
    if cs.is_empty() {
        writeln!(o, "conflicts: none").ok();
    } else {
        writeln!(o, "conflicts: {}", cs.len()).ok();
        for c in &cs {
            let what = match c.field {
                Field::Body => "body".to_string(),
                Field::Name => "name".to_string(),
                Field::Loc => "position (loc)".to_string(),
            };
            let binary = c.field == Field::Body
                && tenun_lang::current_body(&s.repo, &c.lineage)
                    .is_some_and(|b| b.kind.is_binary());
            let who = if tenun_lang::docs::is_doc_def(&s.repo, &c.lineage) {
                label_of(&s.repo, &c.lineage)
            } else {
                format!("{}::{}", c.module, c.name)
            };
            let kept = (c.field == Field::Body)
                .then(|| tenun_lang::docs::kept_version(&s.repo, &c.module, Some(&s.key.public())))
                .flatten();
            let keeps = match &kept {
                Some(k) => format!(
                    "; the working tree keeps {}'s version ({}) so the file stays valid: write the merged file and commit, or keep one with `tenun resolve {} --pick <change>`",
                    s.repo
                        .get(&k.kept.change)
                        .map(|ch| labels
                            .name(&s.repo, &ch.body.author)
                            .unwrap_or_else(|| format!("key {}", short_key(&ch.body.author))))
                        .unwrap_or_default(),
                    k.kept.change.short(),
                    c.module
                ),
                None => String::new(),
            };
            writeln!(
                o,
                "  {who}: {what} has {} competing versions (from {}){keeps}{}",
                c.candidates.len(),
                c.candidates
                    .iter()
                    .map(|w| format!(
                        "{} by {}",
                        w.change.short(),
                        labels
                            .name(&s.repo, &w.author)
                            .unwrap_or_else(|| format!("key {}", short_key(&w.author)))
                    ))
                    .collect::<Vec<_>>()
                    .join(", "),
                if binary {
                    "; binary file: the working tree shows one version, keep one with `tenun resolve <file> --pick <change>`"
                } else {
                    ""
                }
            )
            .ok();
        }
        writeln!(o, "  see `tenun conflicts`; settle one with `tenun resolve <name> [--field body|name|loc] --pick <change>` (or --text)").ok();
    }
    let p = s.pending()?;
    let behind = s.behind();
    if p.is_clean() {
        if behind > 0 {
            writeln!(o, "working tree: clean, {behind} change(s) behind the repository; run `tenun checkout` to update it").ok();
        } else {
            writeln!(o, "working tree: clean").ok();
        }
    } else {
        writeln!(
            o,
            "working tree: uncommitted edits in {} module(s)",
            p.modules.len()
        )
        .ok();
        for (m, ops) in &p.modules {
            writeln!(o, "  {m}: {} ops", ops.len()).ok();
        }
        if behind > 0 {
            writeln!(
                o,
                "  the tree is {behind} change(s) behind; `tenun commit` records only your edits (others' work is kept), then `tenun checkout` updates the tree"
            )
            .ok();
        }
    }
    for m in &p.conflicted {
        writeln!(
            o,
            "  {m} still has conflict markers; edit it to the version you want, then commit"
        )
        .ok();
    }
    for (m, e) in &p.unparsable {
        writeln!(o, "  {m} does not parse ({e}); fix it to record its edits").ok();
    }
    skipped_text(&mut o, &p.skipped);
    Ok(o.trim_end().to_string())
}

// ------------------------------------------------------------------ commit / checkout / log

/// After a commit that renamed definitions: rewrite the files (not edited in
/// this commit) whose callers follow the rename, but only where the file on
/// disk is exactly what the tree had checked out, so no edit is overwritten.
fn follow_renames(
    s: &Store,
    before: &std::collections::BTreeMap<String, Rendered>,
    edited: &HashSet<String>,
    o: &mut String,
) {
    let after = tenun_lang::docs::render_files(&s.base_repo());
    for (m, r) in &after {
        let Some(old) = before.get(m) else { continue };
        if edited.contains(m) || old.bytes == r.bytes {
            continue;
        }
        let on_disk = safefs::read_file_in(&s.root, m).map(|(b, _)| b);
        if on_disk.as_deref() != Some(&old.bytes[..]) {
            continue;
        }
        match safefs::write_file_in(&s.root, m, &r.bytes, r.exec) {
            Ok(()) => writeln!(o, "  updated {m} (its references follow the rename)").ok(),
            Err(e) => writeln!(o, "  skipped {}: {e}", m.escape_debug()).ok(),
        };
    }
}

/// Stop a commit that adds a key or token: once pushed, a hub keeps it for good.
fn refuse_secrets<'a>(s: &Store, edited: impl Iterator<Item = &'a str>) -> Result<()> {
    use crate::{ignore, secrets};
    let ig = ignore::Ignore::for_tree(&s.root);
    let mut found: Vec<(&str, Vec<secrets::Finding>)> = Vec::new();
    for m in edited.filter(|m| !ig.secrets_allowed(m)) {
        if let Some((bytes, _)) = safefs::read_file_in(&s.root, m) {
            let f = secrets::scan(&bytes);
            if !f.is_empty() {
                found.push((m, f));
            }
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    let had: Vec<secrets::Finding> = tenun_lang::docs::render_files(&s.base_repo())
        .values()
        .flat_map(|f| secrets::scan(&f.bytes))
        .collect();
    for (m, f) in found {
        if let Some(f) = secrets::not_in(&f, &had).first() {
            bail!(
                "nothing committed: {m}:{} looks like it holds a secret ({}). Take it out and read it from the environment. \
                 If the key is real, replace it too. If it isn't a secret, add `!/{m}` to {}",
                f.line,
                f.kind,
                ignore::LOCAL_IGNORE_FILE
            );
        }
    }
    Ok(())
}

pub fn commit(s: &mut Store, message: &str) -> Result<(Vec<Arc<Change>>, String)> {
    let clean_key = s.clean_key();
    let p = s.pending()?;
    let mut o = String::new();
    for m in &p.conflicted {
        writeln!(
            o,
            "note: {m} still has conflict markers; edit it to the version you want, then commit"
        )
        .ok();
    }
    for (m, e) in &p.unparsable {
        writeln!(
            o,
            "note: {m} does not parse ({e}); its edits are not recorded until it does"
        )
        .ok();
    }
    for (m, why) in &p.skipped {
        if why.contains("tracked file(s) in it are versioned") {
            writeln!(o, "note: {m} {why}").ok();
        } else {
            writeln!(o, "note: {m} not versioned: {why}").ok();
        }
    }
    if p.is_clean() {
        o.push_str("nothing to commit");
        let behind = s.behind();
        if behind > 0 {
            write!(o, " (the working tree is {behind} change(s) behind; run `tenun checkout` to update it)").ok();
        }
        return Ok((vec![], o));
    }
    refuse_secrets(s, p.modules.iter().map(|(m, _)| m.as_str()))?;
    let summary: Vec<String> = p
        .modules
        .iter()
        .map(|(m, ops)| format!("{m}: {} ops", ops.len()))
        .collect();
    // A rename carries callers in other files (cross-module references): those
    // files render differently after the commit. Remember them as they were.
    let renames = p.modules.iter().any(|(_, ops)| {
        ops.iter().any(|op| {
            matches!(
                op,
                tenun_core::Op::Set {
                    target: tenun_core::Target::Def(_),
                    field: Field::Name,
                    ..
                }
            )
        })
    });
    let edited: HashSet<String> = p.modules.iter().map(|(m, _)| m.clone()).collect();
    let before = renames.then(|| tenun_lang::docs::render_files(&s.base_repo()));
    let mut made = s.commit_tree(p.modules, message)?;
    // Link what this commit wrote to other files' definitions it imports.
    let files: std::collections::BTreeMap<String, tenun_lang::docs::FileData> = edited
        .iter()
        .filter(|m| tenun_lang::docs::code_lang(m).is_some())
        .filter_map(|m| {
            let (bytes, exec) = safefs::read_file_in(&s.root, m)?;
            Some((m.clone(), tenun_lang::docs::FileData { bytes, exec }))
        })
        .collect();
    if !made.is_empty() {
        let linked = s.link_references(&made, &files)?;
        if !linked.is_empty() {
            s.set_base(linked.iter().map(|c| c.id).collect())?;
            made.extend(linked);
        }
    }
    if let Some(before) = before {
        follow_renames(s, &before, &edited, &mut o);
    } else {
        s.carry_clean(&clean_key);
    }
    for (c, line) in made.iter().zip(summary) {
        writeln!(o, "  {}  {line}", c.id.short()).ok();
    }
    write!(o, "committed {} change(s)", made.len()).ok();
    let behind = s.behind();
    if behind > 0 {
        write!(o, "\nthe working tree is {behind} change(s) behind (others' work you pulled); run `tenun checkout` or sync to update it").ok();
    }
    let cfg = Config::load(&s.root).unwrap_or_default();
    for w in crate::perms::commit_warnings(&s.repo, &cfg, &made) {
        write!(o, "\n{w}").ok();
    }
    Ok((made, o))
}

/// Write the materialized state to the working tree and make it the tree's base:
/// every versioned file byte for byte, with its executable bit (regular files
/// only, through the contained writer). Refuses to overwrite uncommitted edits
/// unless `force`.
pub fn checkout(s: &mut Store, force: bool) -> Result<String> {
    checkout_with(s, force, false)
}

/// [`checkout`]. A file the repository would write over a local file this
/// tree never checked out (untracked or ignored, e.g. a local `.env` or a
/// generated file) is refused unless `overwrite_untracked` (review 2, H3):
/// checkout lists them and writes nothing. Environment files (`.env`,
/// `.env.*`) are never written unless `.tenun/ignore` allows them.
pub fn checkout_with(s: &mut Store, force: bool, overwrite_untracked: bool) -> Result<String> {
    let p = s.pending()?;
    if !force && !p.is_clean() {
        bail!(
            "uncommitted edits in {}; commit them first (safe even when the tree is behind: only your edits are recorded), \
             or discard them with `tenun checkout --force`",
            p.modules.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
    let mut o = String::new();
    let on_disk: HashSet<String> = s.scan().files.into_keys().collect();
    let checked_out: HashSet<String> = tenun_core::repo::layout(&s.base_repo())
        .keys()
        .map(|m| m.to_string())
        .collect();
    let me = s.key.public();
    let (rendered, kept) = tenun_lang::docs::render_files_for(&s.repo, Some(&me));
    let files = without_case_collisions(rendered, &checked_out, &mut o);
    let kept_keys: HashSet<String> = files
        .keys()
        .map(|m| tenun_core::path::fold_key(m))
        .collect();
    let ig = crate::ignore::Ignore::for_tree(&s.root);
    let mut untracked: Vec<&String> = files
        .iter()
        .filter(|(m, r)| {
            !checked_out.contains(*m)
                && !ig.secret_blocked(m)
                && safefs::read_file_in(&s.root, m).is_some_and(|(b, _)| b != r.bytes)
        })
        .map(|(m, _)| m)
        .collect();
    untracked.sort();
    if !untracked.is_empty() && !overwrite_untracked {
        bail!(
            "checkout would overwrite {} local file(s) this tree does not track: {}. Move them away,              or overwrite them with `tenun checkout --overwrite-untracked`",
            untracked.len(),
            untracked.iter().map(|m| m.escape_debug().to_string()).collect::<Vec<_>>().join(", ")
        );
    }
    // Edits a commit cannot record yet (conflict markers left in, code that
    // does not parse) are never overwritten or removed by a plain checkout
    // (dogfood 3: an edited file that still had markers was lost).
    let held = if force {
        std::collections::BTreeMap::new()
    } else {
        held_edits(s, &p, &me)
    };
    let changed: Vec<&String> = held
        .iter()
        .filter(|&(m, before)| files.get(m).map(|r| &r.bytes) != Some(before))
        .map(|(m, _)| m)
        .collect();
    if !changed.is_empty() {
        let them = if changed.len() == 1 { "it" } else { "them" };
        bail!(
            "checkout would overwrite your uncommitted edits in {}: a commit does not record {them} yet, and the repository \
             changed {them} since this tree checked {them} out. Finish {them} (remove every conflict marker, or make {them} parse) \
             and commit: only your edits are recorded. Or discard them with `tenun checkout --force`",
            changed
                .iter()
                .map(|m| format!("{} ({})", m.escape_debug(), held_reason(&p, m)))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    for m in held.keys() {
        writeln!(
            o,
            "  kept {}: your uncommitted edits are in it and {}; finish it and commit",
            m.escape_debug(),
            held_reason(&p, m)
        )
        .ok();
    }
    let held: HashSet<&String> = held.keys().collect();
    let (mut written, mut removed) = (0usize, 0usize);
    for (m, r) in &files {
        if held.contains(m) {
            continue;
        }
        if ig.secret_blocked(m) {
            writeln!(
                o,
                "  skipped {}: environment file (may hold secrets); allow it in {} with `!{}`",
                m.escape_debug(),
                crate::ignore::LOCAL_IGNORE_FILE,
                m.rsplit('/').next().unwrap_or(m).escape_debug()
            )
            .ok();
            continue;
        }
        let now = safefs::read_file_in(&s.root, m);
        let same_bytes = now.as_ref().is_some_and(|(b, _)| *b == r.bytes);
        let same_mode = match (&now, r.exec) {
            (Some((_, x)), Some(want)) => *x == want,
            _ => true,
        };
        if !same_bytes || !same_mode {
            // Contained write: a bad path or a symbolic link on the way skips this file only.
            match safefs::write_file_in(&s.root, m, &r.bytes, r.exec) {
                Ok(()) => {
                    written += 1;
                    writeln!(o, "  updated {m}").ok()
                }
                Err(e) => writeln!(o, "  skipped {}: {e}", m.escape_debug()).ok(),
            };
        }
    }
    // Remove files whose every definition was deleted or moved elsewhere:
    // paths this tree had checked out, or that the repository ever knew,
    // that render to nothing now. A path that is the same file as a kept one
    // on a case-insensitive disk is never removed.
    let known = tenun_lang::docs::known_paths(&s.repo);
    let mut gone: Vec<&String> = on_disk
        .iter()
        .filter(|m| {
            // Only files this tree checked out: a local file the repository
            // once knew but this tree never had is untracked (R2-L2).
            (checked_out.contains(*m) || (overwrite_untracked && known.contains(*m)))
                && !held.contains(*m)
                && !ig.secret_blocked(m)
                && !files.contains_key(*m)
                && !kept_keys.contains(&tenun_core::path::fold_key(m))
        })
        .collect();
    gone.sort();
    for m in gone {
        match safefs::remove_in(&s.root, m) {
            Ok(()) => {
                removed += 1;
                writeln!(o, "  removed {m}").ok()
            }
            Err(e) => writeln!(o, "  kept {}: {e}", m.escape_debug()).ok(),
        };
    }
    s.base_to_heads()?;
    record_kept_versions(s, &kept)?;
    let cs = tenun_lang::docs::open_conflicts(&s.repo);
    let kept_lineages: usize = cs
        .iter()
        .filter(|((l, f), _)| {
            *f == Field::Body && kept.iter().any(|k| k.module == module_of(&s.repo, l))
        })
        .count();
    let marked = cs.iter().filter(|((_, f), _)| *f == Field::Body).count() - kept_lineages;
    let other = cs.len() - marked - kept_lineages;
    // Only what changed (dogfood on Engine, Oct 31: "checked out 250 file(s)" on every pull).
    match (written, removed) {
        (0, 0) => write!(o, "working tree up to date ({} file(s))", files.len()).ok(),
        (w, 0) => write!(o, "updated {w} of {} file(s)", files.len()).ok(),
        (w, r) => write!(o, "updated {w}, removed {r}; {} file(s)", files.len()).ok(),
    };
    if !kept.is_empty() {
        write!(
            o,
            ", {} conflicted structured file(s) keep one version so they stay valid ({}; see `tenun conflicts`)",
            kept.len(),
            kept.iter().map(|k| k.module.as_str()).collect::<Vec<_>>().join(", ")
        )
        .ok();
    }
    if marked > 0 {
        write!(
            o,
            ", {marked} conflict(s) marked in files (a binary file shows one version; see `tenun status`)"
        )
        .ok();
    }
    if other > 0 {
        write!(
            o,
            ", {other} name/position conflict(s) (see `tenun conflicts`)"
        )
        .ok();
    }
    Ok(o)
}

/// Files of the working tree with edits [`Store::pending`] leaves out (they
/// still have conflict markers, or are code that does not parse), with the
/// bytes this tree checked out for them. A file exactly as checked out (the
/// markers as Tenun wrote them) is not an edit and is not listed.
fn held_edits(
    s: &Store,
    p: &crate::store::Pending,
    me: &[u8; 32],
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let names: BTreeSet<&String> = p
        .conflicted
        .iter()
        .chain(p.unparsable.iter().map(|(m, _)| m))
        .collect();
    if names.is_empty() {
        return Default::default();
    }
    let before = tenun_lang::docs::render_files_for(&s.base_repo(), Some(me)).0;
    names
        .into_iter()
        .filter_map(|m| {
            let was = before.get(m)?;
            let now = safefs::read_file_in(&s.root, m)?.0;
            (now != was.bytes).then(|| (m.clone(), was.bytes.clone()))
        })
        .collect()
}

fn held_reason(p: &crate::store::Pending, m: &str) -> &'static str {
    if p.conflicted.iter().any(|c| c == m) {
        "it still has conflict markers"
    } else {
        "it does not parse"
    }
}

/// `.tenun/conflicts.json`: the conflicted structured files the working tree
/// shows one version of, and which (removed when there are none).
fn record_kept_versions(s: &Store, kept: &[tenun_lang::docs::KeptVersion]) -> Result<()> {
    let path = crate::store::meta(&s.root).join("conflicts.json");
    if kept.is_empty() {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    let author = |at: &OpRef| {
        s.repo
            .get(&at.change)
            .map(|c| hex(&c.body.author))
            .unwrap_or_default()
    };
    let j: Vec<serde_json::Value> = kept
        .iter()
        .map(|k| {
            serde_json::json!({
                "path": k.module,
                "kept": { "change": k.kept.change.to_hex(), "author": author(&k.kept) },
                "candidates": k.candidates.iter().map(|w| serde_json::json!({
                    "change": w.change.to_hex(), "author": author(w)
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    std::fs::write(&path, serde_json::to_vec_pretty(&j).expect("serializes"))
        .map_err(|e| format!(".tenun/conflicts.json: {e}"))?;
    Ok(())
}

pub fn log(s: &Store, limit: usize) -> String {
    let labels = crate::labels::Labels::load(s);
    let order = causal_order(&s.repo);
    let mut o = String::new();
    for c in order.iter().rev().take(limit) {
        writeln!(
            o,
            "{}  {}  {} ops  {}",
            c.id.short(),
            labels.who(&s.repo, &c.body.author),
            c.body.ops.len(),
            c.body.msg
        )
        .ok();
        let what = tenun_lang::docs::describe(&s.repo, c);
        if !what.is_empty() {
            let more = if what.len() > 3 {
                format!("; +{} more", what.len() - 3)
            } else {
                String::new()
            };
            writeln!(
                o,
                "    {}{more}",
                what.iter().take(3).cloned().collect::<Vec<_>>().join("; ")
            )
            .ok();
        }
    }
    if o.is_empty() {
        o.push_str("no changes yet");
    } else if order.len() > limit {
        // Dogfood on Engine, Oct 31: people did not know how to see more.
        writeln!(
            o,
            "… {} older change(s); `tenun log -n {}` shows them all",
            order.len() - limit,
            order.len()
        )
        .ok();
    }
    o.trim_end().to_string()
}

// ------------------------------------------------------------------ conflicts

pub struct Candidate {
    pub change: ChangeId,
    pub author: [u8; 32],
    /// Rendered body, name, module path, or `None` for a deletion.
    pub value: Option<String>,
}

pub struct ConflictInfo {
    pub lineage: Lineage,
    pub field: Field,
    pub name: String,
    pub module: String,
    pub candidates: Vec<Candidate>,
}

pub fn conflicts(repo: &Repo) -> Vec<ConflictInfo> {
    tenun_lang::docs::open_conflicts(repo)
        .into_iter()
        .map(|((l, f), ws)| ConflictInfo {
            lineage: l,
            field: f,
            name: name_of(repo, &l),
            module: module_of(repo, &l),
            candidates: ws
                .iter()
                .map(|w| Candidate {
                    change: w.at.change,
                    author: repo
                        .get(&w.at.change)
                        .map(|c| c.body.author)
                        .unwrap_or([0; 32]),
                    value: match &w.value {
                        Value::Body(b) => Some(tenun_lang::docs::preview(repo, b)),
                        Value::Name(n) => Some(n.to_string()),
                        Value::Loc { module, order } => Some(format!("{module} (order {order})")),
                        Value::Tombstone => None,
                    },
                })
                .collect(),
        })
        .collect()
}

/// `max_value`: truncate each candidate value to this many chars (0 = omit values).
/// A Markdown section or text file shows what each version changed, as a
/// compact diff from their common version (or from the first version when
/// there is none), not every version in full (dogfood on Engine, Oct 31).
pub fn conflicts_text(s: &Store, max_value: usize) -> String {
    let repo = &s.repo;
    let labels = crate::labels::Labels::load(s);
    let me = s.key.public();
    let cs = conflicts(repo);
    if cs.is_empty() {
        return "no conflicts".into();
    }
    let clip = |v: &str| -> String {
        let mut t: String = v.chars().take(max_value).collect();
        if t.len() < v.len() {
            t.push_str("\n…(truncated)");
        }
        t
    };
    let mut o = format!("{} conflict(s)\n", cs.len());
    for c in cs {
        writeln!(
            o,
            "\n{}::{}  field={}  lineage={}",
            c.module,
            c.name,
            field_str(c.field),
            lineage_str(&c.lineage)
        )
        .ok();
        let ws = match repo.slot(&c.lineage, c.field) {
            Some(Slot::Conflict(ws)) => ws,
            _ => vec![],
        };
        let text_doc = c.field == Field::Body
            && ws.iter().all(|w| match &w.value {
                Value::Body(b) => b.kind.is_doc() && !b.kind.is_binary(),
                _ => true,
            })
            && ws.iter().any(|w| matches!(&w.value, Value::Body(_)));
        let base = text_doc
            .then(|| tenun_lang::docs::conflict_base(repo, &ws))
            .flatten()
            .and_then(|v| match v {
                Value::Body(b) if b.kind.is_doc() => Some(b.text.clone()),
                Value::Tombstone => Some(String::new()),
                _ => None,
            });
        let kept = (c.field == Field::Body)
            .then(|| tenun_lang::docs::kept_version(repo, &c.module, Some(&me)))
            .flatten();
        if text_doc && max_value > 0 {
            writeln!(
                o,
                "  {}",
                if base.is_some() {
                    "each version, as a diff from the version they all started from:"
                } else {
                    "the first version in full, then the others as diffs from it:"
                }
            )
            .ok();
        }
        let first = c.candidates.iter().find_map(|x| x.value.clone());
        for (i, cand) in c.candidates.iter().enumerate() {
            let what = match &cand.value {
                None => " (deletes the definition)".to_string(),
                Some(v) if max_value == 0 => format!(" ({} chars)", v.len()),
                Some(v) if text_doc => {
                    let from = match (&base, &first) {
                        (Some(b), _) => Some(b.as_str()),
                        (None, Some(f)) if i > 0 || f != v => Some(f.as_str()),
                        _ => None,
                    };
                    match from.and_then(|f| tenun_lang::docs::compact_diff(f, v, 2)) {
                        Some(d) if d.trim().is_empty() => " (no changes)".to_string(),
                        Some(d) => format!("\n{}", indent(&clip(&d), "      ")),
                        None => format!("\n{}", indent(&clip(v), "      ")),
                    }
                }
                Some(v) => {
                    let t = clip(v);
                    if t.contains('\n') {
                        format!("\n{}", indent(&t, "      "))
                    } else {
                        format!(" {t}")
                    }
                }
            };
            let in_tree = if kept.as_ref().is_some_and(|k| k.kept.change == cand.change) {
                " [in your working tree]"
            } else {
                ""
            };
            writeln!(
                o,
                "  - change {} by {}{in_tree}:{what}",
                cand.change.short(),
                labels.who(repo, &cand.author)
            )
            .ok();
        }
    }
    o.trim_end().to_string()
}

fn indent(s: &str, pad: &str) -> String {
    s.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Pick the conflicted slot named by `target`: a lineage (`<changeId>:<op>`),
/// `module::name`, a bare definition name, or a module path (what `status`
/// prints for a whole-file conflict; it must match exactly one conflict).
fn find_conflict(repo: &Repo, target: &str, field: Option<Field>) -> Result<ConflictInfo> {
    let target = target.trim();
    let by_lineage = parse_lineage(target);
    let (module, name) = match target.rsplit_once("::") {
        Some((m, n)) => (Some(m), n),
        None => (None, target),
    };
    let hits: Vec<ConflictInfo> = conflicts(repo)
        .into_iter()
        .filter(|c| match by_lineage {
            Some(l) => c.lineage == l,
            None => {
                (c.name == name && module.is_none_or(|m| m == c.module))
                    || (module.is_none() && c.module == target)
            }
        })
        .filter(|c| field.is_none_or(|f| f == c.field))
        .collect();
    let n = hits.len();
    match n {
        1 => Ok(hits.into_iter().next().unwrap()),
        0 => bail!(
            "no conflict matches `{target}`{} (see `tenun conflicts`)",
            field
                .map(|f| format!(" in field {}", field_str(f)))
                .unwrap_or_default()
        ),
        _ => bail!(
            "`{target}` matches {n} conflicts: {}; pass a field or module::name",
            hits.iter()
                .map(|c| format!("{}::{} ({})", c.module, c.name, field_str(c.field)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Resolve a conflict by writing the chosen value with `base` = the full
/// frontier (exactly what the hub's resolve endpoint does), signed locally.
pub fn resolve(
    s: &mut Store,
    target: &str,
    field: Option<Field>,
    pick: Option<&str>,
    text: Option<&str>,
) -> Result<Arc<Change>> {
    let c = find_conflict(&s.repo, target, field)?;
    let ws = match s.repo.slot(&c.lineage, c.field) {
        Some(Slot::Conflict(ws)) => ws,
        _ => bail!("slot is not in conflict"),
    };
    let (value, how) = match (pick, text) {
        (Some(p), _) => {
            let p = p.trim().to_ascii_lowercase();
            let hits: Vec<_> = ws
                .iter()
                .filter(|w| w.at.change.to_hex() == p || hex(&w.at.change.digest).starts_with(&p))
                .collect();
            if p.len() < 6 || hits.len() != 1 {
                bail!(
                    "`{p}` is not one candidate of this conflict; candidates: {}",
                    ws.iter()
                        .map(|w| w.at.change.short())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            (
                hits[0].value.clone(),
                format!("keep {}'s version", hits[0].at.change.short()),
            )
        }
        (None, Some(t)) => (
            value_from_text(&s.repo, &c.lineage, c.field, t, &ws)?,
            "edited by hand".to_string(),
        ),
        (None, None) => {
            bail!("give `--pick <change>` (a candidate) or `--text` (the merged version)")
        }
    };
    let doc = tenun_lang::docs::is_doc_def(&s.repo, &c.lineage);
    let what = match c.field {
        Field::Body if doc => label_of(&s.repo, &c.lineage),
        Field::Body => format!("{}()", c.name),
        Field::Name => format!("the name of {}", c.name),
        Field::Loc => format!("the location of {}", c.name),
    };
    let body = ChangeBody {
        author: [0; 32],
        deps: s.repo.heads(),
        ops: vec![Op::Set {
            target: Target::Def(c.lineage),
            field: c.field,
            value,
            base: s.repo.frontier(&c.lineage, c.field),
        }],
        msg: format!("resolve conflict in {what}: {how}"),
    };
    s.sign_and_append(body)
}

fn value_from_text(
    repo: &Repo,
    l: &Lineage,
    f: Field,
    t: &str,
    ws: &[tenun_core::Write],
) -> Result<Value> {
    match f {
        Field::Body if tenun_lang::docs::is_doc_def(repo, l) => {
            let b = tenun_lang::docs::resolve_text(repo, l, t)
                .expect("doc def")
                .map_err(|e| e.0)?;
            Ok(Value::Body(Arc::new(b)))
        }
        Field::Name if tenun_lang::docs::is_doc_def(repo, l) => {
            let n = t.trim();
            if n.contains('\n') {
                bail!("a name is one line");
            }
            Ok(Value::Name(n.into()))
        }
        Field::Body => {
            let module = module_of(repo, l);
            let lang = tenun_lang::lang_for(&module)
                .ok_or_else(|| format!("unsupported file type: {module}"))?;
            let st = tenun_lang::parse_def(lang, t.trim_end())
                .map_err(|e| format!("not a single {} definition: {}", lang.name, e.0))?;
            let defs = tenun_lang::module_defs(repo, &module);
            let me = *l;
            let resolve = |n: &str| {
                defs.iter().find(|(_, dn, _)| &**dn == n).map(|(x, _, _)| {
                    if *x == me {
                        RefTarget::SelfDef
                    } else {
                        RefTarget::Def(*x)
                    }
                })
            };
            Ok(Value::Body(Arc::new(tenun_lang::to_body(&st, &resolve))))
        }
        Field::Name => {
            let n = t.trim();
            if n.is_empty()
                || !n
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
                || n.chars().next().unwrap().is_ascii_digit()
            {
                bail!("not a valid identifier");
            }
            Ok(Value::Name(n.into()))
        }
        Field::Loc => {
            let m = t.trim();
            if let Err(e) = tenun_core::path::validate(m) {
                bail!("bad module path {m:?}: {e}");
            }
            let doc = tenun_lang::docs::is_doc_def(repo, l);
            if !doc && !tenun_lang::supported(m) {
                bail!("unsupported file type: {m}");
            }
            let order = ws
                .iter()
                .find_map(|w| match &w.value {
                    Value::Loc { order, .. } => Some(order.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| tenun_lang::order_key(0));
            Ok(Value::Loc {
                module: m.into(),
                order,
            })
        }
    }
}

// ------------------------------------------------------------------ attest

fn attest_only(c: &Change) -> bool {
    !c.body.ops.is_empty() && c.body.ops.iter().all(|o| matches!(o, Op::Attest { .. }))
}

/// Every non-attestation change that `key` has not yet attested for `kind`:
/// the heads and all their ancestors (a test run on the head state covers the
/// changes that compose it, and policy views require each one to be attested).
pub fn unattested(repo: &Repo, key: &[u8; 32], kind: &str) -> Vec<ChangeId> {
    repo.changes()
        .filter(|c| !attest_only(c))
        .filter(|c| {
            !repo
                .attestations(&c.id)
                .iter()
                .any(|a| a.author == *key && &*a.kind == kind)
        })
        .map(|c| c.id)
        .collect()
}

/// Sign one change carrying an `Attest` op per subject.
pub fn attest(
    s: &mut Store,
    kind: &str,
    pass: bool,
    subjects: &[ChangeId],
) -> Result<Option<Arc<Change>>> {
    if kind.trim().is_empty() {
        bail!("attestation kind must not be empty");
    }
    let subjects: BTreeSet<ChangeId> = subjects.iter().copied().collect();
    if subjects.is_empty() {
        return Ok(None);
    }
    let ops = subjects
        .iter()
        .map(|id| Op::Attest {
            subject: *id,
            kind: kind.into(),
            pass,
        })
        .collect();
    let msg = format!(
        "attest {kind}: {} ({} change(s))",
        if pass { "pass" } else { "fail" },
        subjects.len()
    );
    Ok(Some(s.sign_and_append(ChangeBody {
        author: [0; 32],
        deps: s.repo.heads(),
        ops,
        msg,
    })?))
}

// ------------------------------------------------------------------ view

pub fn view(
    s: &Store,
    policy: &dyn tenun_core::policy::Policy,
    out: Option<&Path>,
) -> Result<String> {
    let v = policy_view(&s.repo, policy);
    let mut o = String::new();
    let files =
        without_case_collisions(tenun_lang::docs::render_files(&v), &HashSet::new(), &mut o);
    if let Some(out) = out {
        write_tree(out, &files, &mut o)?;
    }
    write!(
        o,
        "view: {} of {} changes accepted ({} waiting on excluded dependencies)",
        v.len(),
        s.repo.len(),
        v.pending_len()
    )
    .ok();
    if out.is_none() {
        write!(
            o,
            "\nstate root: {}\nconflicts in view: {}",
            v.state_root().to_hex(),
            tenun_lang::docs::open_conflicts(&v).len()
        )
        .ok();
        for (m, r) in &files {
            match std::str::from_utf8(&r.bytes) {
                Ok(t) => write!(o, "\n  {m} ({} lines)", t.lines().count()).ok(),
                Err(_) => write!(o, "\n  {m} ({} bytes)", r.bytes.len()).ok(),
            };
        }
    }
    Ok(o)
}

/// Drop modules that differ from another one only by case (they would be the
/// same file on APFS and NTFS, so one would silently overwrite the other).
/// The one in `prefer` (what the tree already has) wins, else the first in order.
pub fn without_case_collisions<T>(
    files: std::collections::BTreeMap<String, T>,
    prefer: &HashSet<String>,
    o: &mut String,
) -> std::collections::BTreeMap<String, T> {
    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut out = std::collections::BTreeMap::new();
    let (first, rest): (Vec<_>, Vec<_>) = files.into_iter().partition(|(m, _)| prefer.contains(m));
    for (m, text) in first.into_iter().chain(rest) {
        let k = tenun_core::path::fold_key(&m);
        if let Some(first) = seen.get(&k) {
            writeln!(o, "  skipped {m}: differs from {first} only by letter case").ok();
            continue;
        }
        seen.insert(k, m.clone());
        out.insert(m, text);
    }
    out
}

/// Write rendered files under `out` (created if missing), each write contained
/// in it, with their executable bit ([`safefs::write_file_in`]).
pub fn write_tree(
    out: &Path,
    files: &std::collections::BTreeMap<String, Rendered>,
    o: &mut String,
) -> Result<()> {
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (m, r) in files {
        if let Err(e) = safefs::write_file_in(out, m, &r.bytes, r.exec) {
            writeln!(o, "  skipped {}: {e}", m.escape_debug()).ok();
        }
    }
    Ok(())
}

/// Remotes and identity as text.
pub fn remotes_text(cfg: &Config) -> String {
    if cfg.remotes.is_empty() {
        return "no remotes".into();
    }
    let mut o = String::new();
    for (n, r) in &cfg.remotes {
        let def = if cfg.default_remote.as_deref() == Some(n) {
            " (default)"
        } else {
            ""
        };
        writeln!(
            o,
            "{n}\t{}\t{}{}{def}",
            r.url,
            r.repo,
            if r.token.is_some() { "\ttoken" } else { "" }
        )
        .ok();
    }
    o.trim_end().to_string()
}

/// The policy for `--trust` / `--attested-by`: signed by a trusted key (attesters
/// count as trusted for their attestations) AND, if attesters are given,
/// attested `kind`:pass by one of them, like the hub's `main`.
pub fn policy(
    trust: Option<&str>,
    attested_by: Option<&str>,
    kind: &str,
) -> Result<Box<dyn tenun_core::policy::Policy>> {
    policy_with(trust, attested_by, kind, None, false)
}

/// [`policy`] plus `Delegated(roots)` when roots are given, and with `tested`
/// (and no explicit attesters) tests attested by an ATTEST holder, like the hub's `main`.
pub fn policy_with(
    trust: Option<&str>,
    attested_by: Option<&str>,
    kind: &str,
    roots: Option<HashSet<[u8; 32]>>,
    tested: bool,
) -> Result<Box<dyn tenun_core::policy::Policy>> {
    use tenun_core::policy::{All, AllOf, Attested, AttestedDelegated, Delegated};
    let attesters = attested_by.map(parse_keys).transpose()?;
    let mut parts: Vec<Box<dyn tenun_core::policy::Policy>> = Vec::new();
    if let Some(r) = roots {
        if tested && attesters.is_none() {
            parts.push(Box::new(AttestedDelegated::new(kind, r.clone())));
        }
        parts.push(Box::new(Delegated { roots: r }));
    }
    if let Some(t) = trust {
        let mut keys = parse_keys(t)?;
        keys.extend(attesters.iter().flatten().copied());
        parts.push(Box::new(Authors(keys)));
    }
    if let Some(a) = attesters {
        parts.push(Box::new(Attested {
            kind: kind.into(),
            attesters: a,
        }));
    }
    Ok(if parts.is_empty() {
        Box::new(All)
    } else {
        Box::new(AllOf(parts))
    })
}

// ------------------------------------------------------------------ rejected changes / show

/// After a push: set aside this replica's own changes that the hub rejected
/// (and their local dependents), so they stop blocking later work (DOGFOOD.md B4).
/// Returns a message for the user, empty if nothing was rejected.
pub fn set_aside_rejected(s: &mut Store, pushed: &crate::remote::PushReport) -> Result<String> {
    let me = s.key.public();
    let ids: std::collections::BTreeSet<ChangeId> = pushed
        .rejected_reasons
        .iter()
        .filter_map(|r| r.change.as_deref().and_then(ChangeId::from_hex))
        .filter(|id| s.repo.get(id).is_some_and(|c| c.body.author == me))
        .collect();
    if ids.is_empty() {
        return Ok(String::new());
    }
    let stale: std::collections::BTreeSet<ChangeId> = pushed
        .rejected_reasons
        .iter()
        .filter(|r| r.reason.starts_with(tenun_core::caps::STALE_RENAME))
        .filter_map(|r| r.change.as_deref().and_then(ChangeId::from_hex))
        .filter(|id| ids.contains(id))
        .collect();
    // set_aside puts back the text each change was written with, not its
    // rendering under today's names: recommitting a change refused for an
    // out-of-scope rename must not adopt that rename (review 2 round 3, R3-M1).
    let gone = s.set_aside(&ids, "rejected")?;
    let restored: Vec<String> = gone
        .iter()
        .filter(|c| stale.contains(&c.id))
        .map(|c| c.id.short())
        .collect();
    let mut o = format!("set aside {} rejected change(s) of yours (saved in .tenun/rejected), so they no longer block your other work:", gone.len());
    for c in &gone {
        write!(o, "\n  {}  {}", c.id.short(), c.body.msg).ok();
    }
    for id in &restored {
        write!(o, "\n  {id}: its files are restored as you wrote them (a key without scope there renamed a definition they call; ask an owner before adopting the new name)").ok();
    }
    let p = s.pending()?;
    if p.is_clean() {
        o.push_str("\nyour working tree no longer contains their edits");
    } else {
        write!(
            o,
            "\ntheir edits are uncommitted in your working tree again ({}): undo or move the out-of-scope ones \
             (see `tenun whoami` for your scope), or discard them all with `tenun checkout --force`; then commit",
            p.modules.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>().join(", ")
        )
        .ok();
    }
    Ok(o)
}

/// In the working tree, put back the authored text of `changes`' code
/// bodies where the file holds their rendering under today's names. Returns
/// the modules changed.
pub(crate) fn restore_authored_text<'a>(
    s: &Store,
    changes: impl Iterator<Item = &'a Arc<tenun_core::Change>>,
) -> Vec<String> {
    let mut out = Vec::new();
    for c in changes {
        let mut loc: std::collections::HashMap<u16, String> = Default::default();
        for op in &c.body.ops {
            if let Op::Set {
                target: tenun_core::Target::Local(i),
                field: Field::Loc,
                value: Value::Loc { module, .. },
                ..
            } = op
            {
                loc.insert(*i, module.to_string());
            }
        }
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
            let module = match target {
                tenun_core::Target::Local(i) => loc.get(i).cloned(),
                tenun_core::Target::Def(l) => tenun_core::repo::layout(&s.repo)
                    .into_iter()
                    .find(|(_, ds)| ds.iter().any(|(_, x)| x == l))
                    .map(|(m, _)| m.to_string()),
            };
            let Some(m) = module else { continue };
            let rendered = tenun_lang::render_body(&s.repo, b);
            if rendered == b.text {
                continue;
            }
            let Some((now, exec)) = safefs::read_file_in(&s.root, &m) else {
                continue;
            };
            let Ok(text) = String::from_utf8(now) else {
                continue;
            };
            if !text.contains(&rendered) {
                continue;
            }
            let back = text.replacen(&rendered, &b.text, 1);
            if safefs::write_file_in(&s.root, &m, back.as_bytes(), Some(exec)).is_ok()
                && !out.contains(&m)
            {
                out.push(m);
            }
        }
    }
    out
}

/// Errors of `caps::stale_reference_errors` for this replica's own changes
/// against its current state (review 2 round 3, R3-M1): a pull that brought
/// an out-of-scope rename of something they call. With no roots known,
/// there are no scopes and nothing to check.
pub fn stale_own_changes(s: &Store, roots: &std::collections::HashSet<[u8; 32]>) -> Vec<String> {
    if roots.is_empty() {
        return vec![];
    }
    let me = s.key.public();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut out = Vec::new();
    for c in s.repo.changes().filter(|c| c.body.author == me) {
        if let Err(e) = tenun_core::caps::stale_reference_errors(&s.repo, c, roots, now) {
            out.push(format!("{}: {e}", c.id.short()));
        }
    }
    out
}

/// The roots that decide scopes: this replica's own (`tenun roots add`),
/// else the hub's (`GET .../roots`), else none.
pub fn known_roots(s: &Store, hub: Option<&crate::remote::Client>) -> HashSet<[u8; 32]> {
    let parse = |v: &[String]| -> HashSet<[u8; 32]> {
        v.iter()
            .filter_map(|h| unhex(h).and_then(|b| b.try_into().ok()))
            .collect()
    };
    if let Ok(c) = Config::load(&s.root) {
        if !c.roots.is_empty() {
            return parse(&c.roots);
        }
    }
    hub.and_then(|h| h.roots().ok())
        .and_then(|j| {
            j["roots"].as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
        })
        .map(|v| parse(&v))
        .unwrap_or_default()
}

/// Check out after a pull, unless one of this replica's own changes calls a
/// definition that a key without scope there renamed (review 2 round 3,
/// R3-M1): then the working tree keeps what the agent wrote, and the reason
/// is returned as an error.
pub fn checkout_unless_stale(s: &mut Store, roots: &HashSet<[u8; 32]>) -> Result<String> {
    let errs = stale_own_changes(s, roots);
    if !errs.is_empty() {
        bail!(
            "working tree not updated: the pull brought a rename by a key without scope over code you wrote, \
             so checking out would put the new name into your files.\n  {}\nAsk an owner of that code; \
             `tenun checkout` updates the tree anyway once you have decided",
            errs.join("\n  ")
        );
    }
    checkout(s, false)
}

/// One change: id, author, deps, message and its ops.
pub fn show(repo: &Repo, id: &str) -> Result<String> {
    let id = find_change(repo, id)?;
    let c = repo.get(&id).ok_or("unknown change")?;
    let mut o = String::new();
    writeln!(o, "change {}", c.id.to_hex()).ok();
    writeln!(
        o,
        "author {}",
        crate::perms::label_of(repo, &c.body.author, None)
    )
    .ok();
    writeln!(
        o,
        "deps   {}",
        if c.body.deps.is_empty() {
            "none".into()
        } else {
            c.body
                .deps
                .iter()
                .map(|d| d.short())
                .collect::<Vec<_>>()
                .join(" ")
        }
    )
    .ok();
    writeln!(
        o,
        "\n    {}\n",
        if c.body.msg.is_empty() {
            "(no message)"
        } else {
            &c.body.msg
        }
    )
    .ok();
    for (i, op) in c.body.ops.iter().enumerate() {
        let line = match op {
            Op::Create => "create".to_string(),
            Op::Set {
                target,
                field,
                value,
                base,
            } => {
                let l = tenun_core::repo::resolve_target(c.id, *target);
                let who = match (repo.name(&l), module_of(repo, &l)) {
                    (Some(n), m) if !m.is_empty() => format!("{m}::{n}"),
                    (Some(n), _) => n.to_string(),
                    _ => lineage_str(&l),
                };
                let v = match value {
                    Value::Tombstone => "delete".to_string(),
                    Value::Body(b) => format!("body ({} lines)", b.text.lines().count()),
                    Value::Name(n) => format!("name = {n}"),
                    Value::Loc { module, order } => format!("loc = {module} @ {order}"),
                };
                let sup = if base.len() > 1 {
                    format!(" (supersedes {} versions)", base.len())
                } else {
                    String::new()
                };
                format!("set {} of {who}: {v}{sup}", field_str(*field))
            }
            Op::Attest {
                subject,
                kind,
                pass,
            } => format!(
                "attest {kind}={} for {}",
                if *pass { "pass" } else { "fail" },
                subject.short()
            ),
            Op::Grant {
                aud, label, scope, ..
            } => format!(
                "grant {} `{label}` scope {}",
                short_key(aud),
                scope.join(",")
            ),
            Op::Revoke { grant } => format!("revoke grant {}", lineage_str(grant)),
        };
        writeln!(o, "  {i:>3}  {line}").ok();
    }
    Ok(o.trim_end().to_string())
}
