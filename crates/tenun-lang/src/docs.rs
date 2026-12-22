//! Every file that isn't code in a supported language.
//!
//! * **Markdown** (`.md`, `.markdown`, `.mdx`) is split into sections: a
//!   preamble (everything before the first heading, front matter included,
//!   possibly empty) and then one definition per ATX heading (`#` to `######`),
//!   holding the heading line and everything up to the next heading of *any*
//!   level. Sections are flat, not nested: a nested "section" would overlap its
//!   subsections, and one slot can't hold text that another slot also holds.
//!   Flat blocks are also the finest grain, so the most concurrent edits merge.
//!   Lines inside fenced code blocks and front matter are never headings.
//! * **Other text** (valid UTF-8 without NUL bytes) is one definition per file.
//! * **Binary** files are one definition per file holding the exact bytes
//!   (canonical base64 in `Body.text`, kind [`DefKind::Binary`]).
//!
//! Rendering is byte-exact: the sections of a Markdown file concatenate back to
//! the original text, and whole-file definitions hold the file verbatim. The
//! executable bit of text and binary files is kept (`TextExec`, `BinaryExec`).
//!
//! Identity: a section is matched to its previous version by heading text (in
//! order, for duplicate headings), then by identical content (a moved or
//! renamed-only section), then by position between matched neighbours (a
//! heading edited together with its text). Order keys are kept where they are
//! still increasing and new keys are made *between* neighbours, so reordering or
//! inserting one section writes only that section's location. A whole file that
//! disappears from one path and appears unchanged at another is a move: its
//! definitions keep their identity and only their location changes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

use tenun_core::repo::{layout, resolve_target, Repo};
use tenun_core::{Body, Change, DefKind, Field, Hash, Lineage, Op, OpRef, Slot, Target, Value};

use crate::{
    current_body, lang_for, order_key, Lang, ParseError, CONFLICT_MARKER, LEGACY_CONFLICT_MARKER,
};

/// Name of a Markdown file's preamble (the text before its first heading).
pub const PREAMBLE: &str = "(top)";

/// A file as read from a working tree or a Git tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileData {
    pub bytes: Vec<u8>,
    /// Executable bit (kept for every file except Markdown).
    pub exec: bool,
}

impl FileData {
    pub fn new(bytes: impl Into<Vec<u8>>) -> FileData {
        FileData {
            bytes: bytes.into(),
            exec: false,
        }
    }
}

/// A rendered file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub bytes: Vec<u8>,
    /// Executable bit. `None` only for code rendered without mode information.
    pub exec: Option<bool>,
}

/// How a file is modelled.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Code(&'static Lang),
    Markdown,
    Text,
    Binary,
}

pub fn is_markdown(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|x| x.1).unwrap_or("");
    ["md", "markdown", "mdx"]
        .iter()
        .any(|e| e.eq_ignore_ascii_case(ext))
}

/// Structured text: a format conflict markers would make invalid for the
/// tools that read it (JSON, YAML, TOML, XML and property lists, Xcode
/// projects, lockfiles, CSV, INI...). A conflict in such a file keeps one
/// version in the tree, and `status` and `conflicts` report it (dogfood on
/// Engine, Oct 31: a `config/portfolio.json` conflict left invalid JSON in
/// every tree).
pub fn is_structured(path: &str) -> bool {
    const EXTS: &[&str] = &[
        "json",
        "jsonc",
        "json5",
        "jsonl",
        "ndjson",
        "geojson",
        "webmanifest",
        "ipynb",
        "xcstrings",
        "resolved",
        "yaml",
        "yml",
        "toml",
        "lock",
        "xml",
        "plist",
        "svg",
        "storyboard",
        "xib",
        "entitlements",
        "xcscheme",
        "xcworkspacedata",
        "pbxproj",
        "csv",
        "tsv",
        "ini",
        "cfg",
        "properties",
        "babelrc",
        "eslintrc",
        "prettierrc",
    ];
    let name = basename(path);
    let ext = name.rsplit_once('.').map(|x| x.1).unwrap_or("");
    EXTS.iter().any(|e| e.eq_ignore_ascii_case(ext))
        || matches!(
            name,
            "go.sum" | "Gemfile.lock" | "Podfile.lock" | "yarn.lock"
        )
}

/// A structured format Tenun can check after a line merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Syntax {
    Json,
    /// One JSON value per non-blank line (`.jsonl`, `.ndjson`).
    JsonLines,
    Toml,
    Xml,
}

fn syntax_of(path: &str) -> Option<Syntax> {
    let name = basename(path);
    let ext = name.rsplit_once('.').map(|x| x.1).unwrap_or("");
    let is = |e: &str| ext.eq_ignore_ascii_case(e);
    if [
        "json",
        "geojson",
        "webmanifest",
        "ipynb",
        "xcstrings",
        "resolved",
    ]
    .iter()
    .any(|e| is(e))
        || matches!(name, "composer.lock" | "Pipfile.lock" | "flake.lock")
    {
        Some(Syntax::Json)
    } else if is("jsonl") || is("ndjson") {
        Some(Syntax::JsonLines)
    } else if is("toml") || matches!(name, "Cargo.lock" | "poetry.lock" | "uv.lock" | "pdm.lock") {
        Some(Syntax::Toml)
    } else if [
        "xml",
        "plist",
        "svg",
        "storyboard",
        "xib",
        "entitlements",
        "xcscheme",
        "xcworkspacedata",
    ]
    .iter()
    .any(|e| is(e))
    {
        Some(Syntax::Xml)
    } else {
        None
    }
}

/// Is `text` well formed for the format of `path`? `None` when Tenun has no
/// parser for that format (YAML, CSV, an Xcode project...). JSON is strict
/// JSON, TOML is TOML 1.1, XML is checked for well-formed tags (balanced and
/// matching, one root element), not against a schema. Every parser is bounded:
/// nesting depth is limited (JSON, TOML) or tracked on the heap (XML).
pub fn structured_valid(path: &str, text: &str) -> Option<bool> {
    Some(match syntax_of(path)? {
        Syntax::Json => serde_json::from_str::<serde_json::Value>(text).is_ok(),
        Syntax::JsonLines => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok()),
        Syntax::Toml => toml_edit::Document::parse(text).is_ok(),
        Syntax::Xml => xml_well_formed(text),
    })
}

fn xml_well_formed(text: &str) -> bool {
    use xmlparser::{ElementEnd, Token};
    let mut open: Vec<(&str, &str)> = Vec::new();
    let mut roots = 0usize;
    for t in xmlparser::Tokenizer::from(text) {
        match t {
            Err(_) => return false,
            Ok(Token::ElementStart { prefix, local, .. }) => {
                if open.is_empty() {
                    roots += 1;
                    if roots > 1 {
                        return false;
                    }
                }
                open.push((prefix.as_str(), local.as_str()));
            }
            Ok(Token::ElementEnd { end, .. }) => match end {
                ElementEnd::Open => {}
                ElementEnd::Empty => {
                    open.pop();
                }
                ElementEnd::Close(p, l) => {
                    if open.pop() != Some((p.as_str(), l.as_str())) {
                        return false;
                    }
                }
            },
            Ok(_) => {}
        }
    }
    open.is_empty() && roots == 1
}

/// May a clean line merge of `l` stand? Not when `l` is a structured file
/// ([`structured_valid`]) that every competing version keeps valid and the
/// merge does not: that is a conflict, settled like any other structured
/// conflict (each tree keeps one version, see [`render_files_for`]). A
/// format Tenun cannot check, or versions that were already invalid, keep
/// the merge. A pure function of the repository state.
fn merge_stays_valid(repo: &Repo, l: &Lineage, ws: &[tenun_core::Write], merged: &Body) -> bool {
    let module = module_now(repo, l);
    if is_markdown(&module) || !is_structured(&module) {
        return true;
    }
    if structured_valid(&module, &merged.text) != Some(false) {
        return true;
    }
    !ws.iter().all(
        |w| matches!(&w.value, Value::Body(b) if structured_valid(&module, &b.text) == Some(true)),
    )
}

/// Text means valid UTF-8 with no NUL byte (Git's heuristic for binary is a NUL).
pub fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

pub fn classify(path: &str, bytes: &[u8]) -> Kind {
    if !is_text(bytes) {
        return Kind::Binary;
    }
    if is_markdown(path) {
        return Kind::Markdown;
    }
    match code_lang(path) {
        Some(l) => Kind::Code(l),
        None => Kind::Text,
    }
}

/// The grammar a path is parsed with, if any. Markdown and the plain-text
/// formats of [`crate::TEXT`] (JSON, YAML, plist...) are not parsed: they are
/// versioned here, by section or as whole files.
pub fn code_lang(path: &str) -> Option<&'static Lang> {
    lang_for(path).filter(|l| l.id != crate::TEXT.id && !is_markdown(path))
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

// ------------------------------------------------------------------ markdown

/// Split Markdown into `(name, text)` sections whose texts concatenate to `src`.
/// The first is always the preamble (named [`PREAMBLE`], possibly empty).
pub fn split_markdown(src: &str) -> Vec<(String, &str)> {
    let mut cuts: Vec<(usize, String)> = vec![(0, PREAMBLE.to_string())];
    let mut pos = 0;
    let mut fence: Option<(u8, usize)> = None;
    let mut front: Option<&str> = None;
    for (i, line) in src.split_inclusive('\n').enumerate() {
        let start = pos;
        pos += line.len();
        let l = line.trim_end_matches(['\n', '\r']);
        if i == 0 {
            match l.trim_end() {
                "---" => {
                    front = Some("---");
                    continue;
                }
                "+++" => {
                    front = Some("+++");
                    continue;
                }
                _ => {}
            }
        }
        if let Some(close) = front {
            let t = l.trim_end();
            if t == close || (close == "---" && t == "...") {
                front = None;
            }
            continue;
        }
        if let Some((c, n)) = fence {
            if closes_fence(l, c, n) {
                fence = None;
            }
            continue;
        }
        if let Some(f) = opens_fence(l) {
            fence = Some(f);
            continue;
        }
        if let Some(name) = atx_heading(l) {
            cuts.push((start, name));
        }
    }
    let mut out = Vec::with_capacity(cuts.len());
    for (k, (s, name)) in cuts.iter().enumerate() {
        let e = cuts.get(k + 1).map_or(src.len(), |c| c.0);
        // A heading can hold any character; a name cannot (review 2 round 2, R2-M3).
        out.push((tenun_core::ident::safe_name(name), &src[*s..e]));
    }
    out
}

/// The line without up to three leading spaces (four or more is indented code).
fn indent3(l: &str) -> Option<&str> {
    let n = l.bytes().take_while(|b| *b == b' ').count();
    (n <= 3).then(|| &l[n..])
}

fn opens_fence(l: &str) -> Option<(u8, usize)> {
    let r = indent3(l)?;
    let c = *r.as_bytes().first()?;
    if c != b'`' && c != b'~' {
        return None;
    }
    let n = r.bytes().take_while(|b| *b == c).count();
    if n < 3 || (c == b'`' && r[n..].contains('`')) {
        return None;
    }
    Some((c, n))
}

fn closes_fence(l: &str, c: u8, n: usize) -> bool {
    let Some(r) = indent3(l) else { return false };
    let m = r.bytes().take_while(|b| *b == c).count();
    m >= n && r[m..].trim().is_empty()
}

/// The heading text of an ATX heading line (`## Install ##` -> `Install`).
fn atx_heading(l: &str) -> Option<String> {
    let r = indent3(l)?;
    let n = r.bytes().take_while(|b| *b == b'#').count();
    if !(1..=6).contains(&n) {
        return None;
    }
    let rest = &r[n..];
    if !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        return None;
    }
    let t = rest.trim();
    let stripped = t.trim_end_matches('#');
    let t = if stripped.is_empty() {
        ""
    } else if stripped.ends_with([' ', '\t']) {
        stripped.trim_end()
    } else {
        t
    };
    Some(t.to_string())
}

// ------------------------------------------------------------------ bodies

/// The definitions a non-code file becomes: `(name, body)` in file order.
fn new_defs(path: &str, kind: Kind, data: &FileData) -> Vec<(String, Body)> {
    match kind {
        Kind::Markdown => {
            let src = std::str::from_utf8(&data.bytes).expect("markdown is text");
            split_markdown(src)
                .into_iter()
                .map(|(n, t)| (n, Body::doc(DefKind::Section, t.as_bytes())))
                .collect()
        }
        Kind::Text => {
            let k = if data.exec {
                DefKind::TextExec
            } else {
                DefKind::Text
            };
            vec![(basename(path).to_string(), Body::doc(k, &data.bytes))]
        }
        Kind::Binary => {
            let k = if data.exec {
                DefKind::BinaryExec
            } else {
                DefKind::Binary
            };
            vec![(basename(path).to_string(), Body::doc(k, &data.bytes))]
        }
        Kind::Code(_) => unreachable!("code files are imported by import_module"),
    }
}

fn body_of(repo: &Repo, l: &Lineage) -> Vec<Value> {
    match repo.slot(l, Field::Body) {
        Some(Slot::Resolved(w)) => vec![w.value],
        Some(Slot::Conflict(ws)) => ws.into_iter().map(|w| w.value).collect(),
        None => vec![],
    }
}

/// Does any current value of this definition's body hold a non-code kind?
pub fn is_doc_def(repo: &Repo, l: &Lineage) -> bool {
    body_of(repo, l)
        .iter()
        .any(|v| matches!(v, Value::Body(b) if b.kind.is_doc()))
}

/// Is this module a non-code file (no language, or holding non-code definitions)?
pub fn is_doc_module(repo: &Repo, module: &str, defs: &[(Arc<str>, Lineage)]) -> bool {
    lang_for(module).is_none() || defs.iter().any(|(_, l)| is_doc_def(repo, l))
}

// ------------------------------------------------------------------ import

/// Ops that bring the non-code module `module` to `data` (edits, additions,
/// deletions, reorders). Code files go through [`crate::import_module`].
pub fn import_doc(repo: &Repo, module: &str, data: &FileData) -> Vec<Op> {
    let existing = crate::module_defs(repo, module);
    import_doc_with(repo, module, data, &existing)
}

fn import_doc_with(
    repo: &Repo,
    module: &str,
    data: &FileData,
    existing: &[(Lineage, Arc<str>, Arc<str>)],
) -> Vec<Op> {
    let kind = classify(module, &data.bytes);
    // A structured file added concurrently in several places (several whole-
    // file definitions) shows one of them: unchanged, it is not an edit.
    if existing.len() > 1 && is_structured(module) && matches!(kind, Kind::Text) {
        let same = existing.iter().any(|(l, _, _)| {
            body_of(repo, l).iter().any(|v| {
                matches!(v, Value::Body(b) if b.kind.is_doc() && !b.kind.is_binary() && b.text.as_bytes() == data.bytes.as_slice())
            })
        });
        if same {
            return vec![];
        }
    }
    let news = new_defs(module, kind, data);
    let olds: Vec<Option<Arc<Body>>> = existing
        .iter()
        .map(|(l, _, _)| current_body(repo, l))
        .collect();
    let mut matched: Vec<Option<usize>> = vec![None; news.len()];
    let mut used = vec![false; existing.len()];

    // 1. By name, in file order.
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, (_, n, _)) in existing.iter().enumerate() {
        by_name.entry(n).or_default().push(j);
    }
    for (i, (n, _)) in news.iter().enumerate() {
        if let Some(j) = by_name
            .get(n.as_str())
            .and_then(|v| v.iter().copied().find(|j| !used[*j]))
        {
            used[j] = true;
            matched[i] = Some(j);
        }
    }
    // 2. By identical content (moved, or only the heading changed... with the same text).
    let mut by_content: HashMap<Hash, Vec<usize>> = HashMap::new();
    for (j, b) in olds.iter().enumerate() {
        if let (false, Some(b)) = (used[j], b) {
            by_content.entry(b.content).or_default().push(j);
        }
    }
    for (i, (_, b)) in news.iter().enumerate() {
        if matched[i].is_none() {
            if let Some(j) = by_content
                .get(&b.content)
                .and_then(|v| v.iter().copied().find(|j| !used[*j]))
            {
                used[j] = true;
                matched[i] = Some(j);
            }
        }
    }
    // 3. By position between matched neighbours (heading and text both edited).
    let mut pairs: Vec<(isize, isize)> = vec![(-1, -1)];
    pairs.extend(
        matched
            .iter()
            .enumerate()
            .filter_map(|(i, m)| m.map(|j| (i as isize, j as isize))),
    );
    pairs.push((news.len() as isize, existing.len() as isize));
    for w in pairs.windows(2) {
        let ((ai, aj), (bi, bj)) = (w[0], w[1]);
        if bj <= aj {
            continue;
        }
        let olds_in_gap: Vec<usize> = ((aj + 1)..bj)
            .map(|j| j as usize)
            .filter(|j| !used[*j])
            .collect();
        let mut olds_in_gap = olds_in_gap.into_iter();
        for i in (ai + 1)..bi {
            let i = i as usize;
            let Some(j) = olds_in_gap.next() else { break };
            // A whole file versioned before files were kept byte-exact (the plain
            // TEXT language, kind `Other`) keeps its identity as the new whole file.
            let legacy_whole = news.len() == 1
                && existing.len() == 1
                && olds[j].as_ref().is_some_and(|b| b.kind == DefKind::Other)
                && !matches!(kind, Kind::Markdown);
            let same_kind =
                legacy_whole || olds[j].as_ref().is_some_and(|b| b.kind == news[i].1.kind);
            if same_kind {
                used[j] = true;
                matched[i] = Some(j);
            }
        }
    }

    // Order keys: keep the longest increasing run of old keys, make new keys between.
    let old_keys: Vec<Option<Arc<str>>> = matched
        .iter()
        .map(|m| m.map(|j| existing[j].2.clone()))
        .collect();
    let keys = assign_keys(&old_keys);

    let mut ops: Vec<Op> = Vec::new();
    let mut local: Vec<Option<u16>> = vec![None; news.len()];
    for (i, m) in matched.iter().enumerate() {
        if m.is_none() {
            local[i] = Some(ops.len() as u16);
            ops.push(Op::Create);
        }
    }
    for (i, (name, body)) in news.into_iter().enumerate() {
        let loc = Value::Loc {
            module: module.into(),
            order: keys[i].clone(),
        };
        match matched[i] {
            None => {
                let t = Target::Local(local[i].unwrap());
                ops.push(Op::Set {
                    target: t,
                    field: Field::Body,
                    value: Value::Body(Arc::new(body)),
                    base: vec![],
                });
                ops.push(Op::Set {
                    target: t,
                    field: Field::Name,
                    value: Value::Name(name.into()),
                    base: vec![],
                });
                ops.push(Op::Set {
                    target: t,
                    field: Field::Loc,
                    value: loc,
                    base: vec![],
                });
            }
            Some(j) => {
                let (l, old_name, old_order) = &existing[j];
                let t = Target::Def(*l);
                let slot = repo.slot(l, Field::Body);
                let changed = match &slot {
                    Some(Slot::Resolved(w)) => {
                        !matches!(&w.value, Value::Body(b) if b.content == body.content)
                    }
                    // A binary in conflict shows its first candidate: keeping it unchanged is not a resolution.
                    Some(Slot::Conflict(_)) if body.kind.is_binary() => olds[j]
                        .as_ref()
                        .is_none_or(|b| b.content != body.content || !b.kind.is_binary()),
                    // A structured file shows one competing version: keeping
                    // any of them unchanged is not a resolution.
                    Some(Slot::Conflict(ws))
                        if is_structured(module) && !matches!(kind, Kind::Markdown) =>
                    {
                        auto_merge(repo, l).is_none_or(|m| m.content != body.content)
                            && !ws.iter().any(
                                |w| matches!(&w.value, Value::Body(b) if b.content == body.content),
                            )
                    }
                    // Line-merged text: the file as checked out is not an edit.
                    Some(Slot::Conflict(_)) => {
                        auto_merge(repo, l).is_none_or(|m| m.content != body.content)
                    }
                    None => true,
                };
                if changed {
                    ops.push(Op::Set {
                        target: t,
                        field: Field::Body,
                        value: Value::Body(Arc::new(body)),
                        base: repo.frontier(l, Field::Body),
                    });
                }
                if **old_name != *name {
                    ops.push(Op::Set {
                        target: t,
                        field: Field::Name,
                        value: Value::Name(name.into()),
                        base: repo.frontier(l, Field::Name),
                    });
                }
                if *old_order != keys[i] {
                    ops.push(Op::Set {
                        target: t,
                        field: Field::Loc,
                        value: loc,
                        base: repo.frontier(l, Field::Loc),
                    });
                }
            }
        }
    }
    for (j, (l, _, _)) in existing.iter().enumerate() {
        if !used[j] {
            ops.push(Op::Set {
                target: Target::Def(*l),
                field: Field::Body,
                value: Value::Tombstone,
                base: repo.frontier(l, Field::Body),
            });
        }
    }
    ops
}

/// New order keys: old keys on a longest strictly increasing subsequence are
/// kept; every other position gets a key between its neighbours.
fn assign_keys(old: &[Option<Arc<str>>]) -> Vec<Arc<str>> {
    let keep = lis(old);
    let mut out: Vec<Option<Arc<str>>> = old
        .iter()
        .zip(&keep)
        .map(|(k, keep)| if *keep { k.clone() } else { None })
        .collect();
    let mut i = 0;
    while i < out.len() {
        if out[i].is_some() {
            i += 1;
            continue;
        }
        let run_end = (i..out.len())
            .find(|x| out[*x].is_some())
            .unwrap_or(out.len());
        let lo = if i == 0 { None } else { out[i - 1].clone() };
        let hi = out.get(run_end).cloned().flatten();
        for (k, key) in spaced(lo.as_deref(), hi.as_deref(), run_end - i)
            .into_iter()
            .enumerate()
        {
            out[i + k] = Some(key.into());
        }
        i = run_end;
    }
    out.into_iter().map(|k| k.unwrap()).collect()
}

/// Which entries form a longest strictly increasing subsequence (ignoring `None`).
fn lis(v: &[Option<Arc<str>>]) -> Vec<bool> {
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; v.len()];
    for (i, k) in v.iter().enumerate() {
        let Some(k) = k else { continue };
        let pos = tails.partition_point(|&t| v[t].as_ref().unwrap() < k);
        if pos > 0 {
            prev[i] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(i);
        } else {
            tails[pos] = i;
        }
    }
    let mut keep = vec![false; v.len()];
    let mut cur = tails.last().copied();
    while let Some(i) = cur {
        keep[i] = true;
        cur = prev[i];
    }
    keep
}

/// `k` digit-string keys strictly between `lo` and `hi` (in string order),
/// evenly spaced so later insertions fit too.
fn spaced(lo: Option<&str>, hi: Option<&str>, k: usize) -> Vec<String> {
    if lo.is_none() && hi.is_none() {
        return (0..k).map(|i| order_key(i).to_string()).collect();
    }
    let lo = lo.unwrap_or("");
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if digits(lo) && hi.is_none_or(digits) {
        let base = lo.len().max(hi.map_or(0, str::len));
        let mut d = 1u32;
        while 10u128.pow(d) < (k as u128 + 2) * 4 {
            d += 1;
        }
        let l = base + d as usize;
        if l <= 36 {
            let pad = |s: &str| {
                s.bytes()
                    .chain(std::iter::repeat(b'0'))
                    .take(l)
                    .fold(0u128, |v, b| v * 10 + (b - b'0') as u128)
            };
            let a = pad(lo);
            let b = hi.map_or(10u128.pow(l as u32), pad);
            if b > a && b - a > k as u128 {
                let step = (b - a) / (k as u128 + 1);
                return (1..=k as u128)
                    .map(|j| format!("{:0l$}", a + step * j))
                    .collect();
            }
        }
    }
    // Not reachable with Weft's own keys; still ordered after `lo`.
    (0..k)
        .map(|j| format!("{lo}{:08}", (j + 1) * 1024))
        .collect()
}

/// Does this file still contain an unresolved Weft conflict? A line that
/// starts (after indentation and an optional comment token) with the marker.
pub fn has_conflict_markers(src: &str) -> bool {
    crate::has_conflict(src)
        && src.lines().any(|l| {
            let t = l.trim_start();
            let t = t
                .trim_start_matches(['#', '/', ';', '-', '%', '*', '!'])
                .trim_start();
            t.starts_with(CONFLICT_MARKER) || t.starts_with(LEGACY_CONFLICT_MARKER)
        })
}

/// What [`import_files`] found.
#[derive(Default, Debug)]
pub struct Imported {
    /// Ops per module (each becomes one change).
    pub modules: Vec<(String, Vec<Op>)>,
    /// Files skipped because they still contain conflict markers.
    pub conflicted: Vec<String>,
}

/// Diff a whole tree of files (code and everything else) against the repo.
/// Modules the repo knows that are absent from `files` are deleted, except
/// paths in `keep` (present but not readable as a file: too large, say).
pub fn import_files(
    repo: &Repo,
    files: &BTreeMap<String, FileData>,
    keep: &BTreeSet<String>,
) -> Result<Imported, (String, ParseError)> {
    import_files_with(repo, files, keep, &|_, _, _| {})
}

/// [`import_files`], with `settle` applied to each code module's ops before its
/// layout ops are added (the CLI uses it to make minimal position writes).
pub fn import_files_with(
    repo: &Repo,
    files: &BTreeMap<String, FileData>,
    keep: &BTreeSet<String>,
    settle: &dyn Fn(&Repo, &str, &mut Vec<Op>),
) -> Result<Imported, (String, ParseError)> {
    let first = import_files_ctx(repo, files, keep, settle, &crate::Cross::default())?;
    // Definitions renamed in this commit: callers in other files keep pointing
    // at them (under the old or the new name), so diff again knowing that.
    let mut ctx = crate::Cross::default();
    for (_, ops) in &first.modules {
        for op in ops {
            if let Op::Set {
                target: Target::Def(l),
                field: Field::Name,
                value: Value::Name(n),
                ..
            } = op
            {
                if code_lang(&module_now(repo, l)).is_some() {
                    ctx.renames.insert(*l, n.clone());
                }
            }
        }
    }
    if ctx.renames.is_empty() {
        return Ok(first);
    }
    import_files_ctx(repo, files, keep, settle, &ctx)
}

fn import_files_ctx(
    repo: &Repo,
    files: &BTreeMap<String, FileData>,
    keep: &BTreeSet<String>,
    settle: &dyn Fn(&Repo, &str, &mut Vec<Op>),
    ctx: &crate::Cross,
) -> Result<Imported, (String, ParseError)> {
    // Paths every replica would refuse (finding C1) are never imported.
    let valid: BTreeMap<&String, &FileData> = files
        .iter()
        .filter(|(m, _)| tenun_core::path::is_valid(m))
        .collect();
    let lay = layout(repo);
    let mut out = Imported::default();

    // Whole non-code files that moved: same bytes, new path.
    let gone: Vec<&str> = lay
        .keys()
        .map(|m| &**m)
        .filter(|m| !files.contains_key(*m) && !keep.contains(*m))
        .collect();
    let mut gone_by_bytes: HashMap<(Hash, bool), Vec<&str>> = HashMap::new();
    for m in &gone {
        let defs = &lay[*m];
        if !is_doc_module(repo, m, defs) {
            continue;
        }
        if let Some(r) = render_doc_module(repo, m, defs).filter(|r| !r.1) {
            gone_by_bytes
                .entry((Hash::of(&r.0.bytes), r.0.exec == Some(true)))
                .or_default()
                .push(m);
        }
    }
    let mut moved: BTreeMap<&str, &str> = BTreeMap::new();
    if !gone_by_bytes.is_empty() {
        for (m, data) in &valid {
            if lay.contains_key(m.as_str()) {
                continue;
            }
            let k = classify(m, &data.bytes);
            if matches!(k, Kind::Code(_)) {
                continue;
            }
            let exec = data.exec && !matches!(k, Kind::Markdown);
            if let Some(v) = gone_by_bytes.get_mut(&(Hash::of(&data.bytes), exec)) {
                if let Some(old) = v.pop() {
                    moved.insert(m.as_str(), old);
                }
            }
        }
    }

    for (m, data) in valid {
        if let Some(old) = moved.get(m.as_str()) {
            out.modules
                .push((m.clone(), move_ops(repo, old, m, &lay[*old])));
            continue;
        }
        // A source file that isn't text (a stray Latin-1 byte, say) can't be
        // parsed: report it rather than replace its definitions with a blob.
        if code_lang(m).is_some() && !is_text(&data.bytes) {
            return Err((
                m.clone(),
                ParseError("not valid UTF-8 text; left as it is".into()),
            ));
        }
        let ops = match classify(m, &data.bytes) {
            Kind::Code(_) => {
                let src = std::str::from_utf8(&data.bytes).expect("checked");
                if has_conflict_markers(src) {
                    out.conflicted.push(m.clone());
                    continue;
                }
                let mut ops =
                    crate::import_module_with(repo, m, src, ctx).map_err(|e| (m.clone(), e))?;
                settle(repo, m, &mut ops);
                code_extras(repo, m, src, data.exec, &mut ops).map_err(|e| (m.clone(), e))?;
                ops
            }
            Kind::Binary => import_doc(repo, m, data),
            Kind::Markdown | Kind::Text => {
                if has_conflict_markers(std::str::from_utf8(&data.bytes).expect("checked")) {
                    out.conflicted.push(m.clone());
                    continue;
                }
                import_doc(repo, m, data)
            }
        };
        if !ops.is_empty() {
            out.modules.push((m.clone(), ops));
        }
    }
    let moved_from: BTreeSet<&str> = moved.values().copied().collect();
    for m in gone.into_iter().filter(|m| !moved_from.contains(m)) {
        let ops: Vec<Op> = lay[m]
            .iter()
            .map(|(_, l)| Op::Set {
                target: Target::Def(*l),
                field: Field::Body,
                value: Value::Tombstone,
                base: repo.frontier(l, Field::Body),
            })
            .collect();
        if !ops.is_empty() {
            out.modules.push((m.to_string(), ops));
        }
    }
    Ok(out)
}

/// Lineages whose body `changes` wrote (Local targets resolved).
pub fn written_bodies(changes: &[Arc<Change>]) -> std::collections::HashSet<Lineage> {
    let mut out = std::collections::HashSet::new();
    for c in changes {
        for op in &c.body.ops {
            if let Op::Set {
                target,
                field: Field::Body,
                value: Value::Body(_),
                ..
            } = op
            {
                out.insert(tenun_core::repo::resolve_target(c.id, *target));
            }
        }
    }
    out
}

/// After a commit of `files`: per module, the ops that link the definitions
/// it just wrote (`only`) to definitions of other modules they import
/// ([`crate::link_ops`]). Empty when there is nothing to link.
pub fn link_files(
    repo: &Repo,
    files: &BTreeMap<String, FileData>,
    only: &std::collections::HashSet<Lineage>,
) -> Vec<(String, Vec<Op>)> {
    if only.is_empty() {
        return vec![];
    }
    let mut out = Vec::new();
    for (m, data) in files {
        if code_lang(m).is_none() || !tenun_core::path::is_valid(m) {
            continue;
        }
        let Ok(src) = std::str::from_utf8(&data.bytes) else {
            continue;
        };
        if let Ok(ops) = crate::link_ops(repo, m, src, only) {
            if !ops.is_empty() {
                out.push((m.clone(), ops));
            }
        }
    }
    out
}

/// Move every definition of `from` to `to`, keeping their order keys.
fn move_ops(repo: &Repo, from: &str, to: &str, defs: &[(Arc<str>, Lineage)]) -> Vec<Op> {
    let _ = from;
    let mut ops = Vec::new();
    for (order, l) in defs {
        let t = Target::Def(*l);
        ops.push(Op::Set {
            target: t,
            field: Field::Loc,
            value: Value::Loc {
                module: to.into(),
                order: order.clone(),
            },
            base: repo.frontier(l, Field::Loc),
        });
        let whole = current_body(repo, l).is_some_and(|b| {
            matches!(
                b.kind,
                DefKind::Text | DefKind::TextExec | DefKind::Binary | DefKind::BinaryExec
            )
        });
        if whole && repo.name(l).as_deref() != Some(basename(to)) {
            ops.push(Op::Set {
                target: t,
                field: Field::Name,
                value: Value::Name(basename(to).into()),
                base: repo.frontier(l, Field::Name),
            });
        }
    }
    ops
}

// ------------------------------------------------------------------ line merge
//
// A Markdown section or a whole text file (JSON, YAML, plist, project.pbxproj,
// shell scripts...) is one definition, so two agents editing it concurrently
// write competing values to one slot. When every competing version descends
// from one common version and they change different lines of it, the versions
// are merged line by line, like `git merge` / diff3: the merged text is what
// checkout writes, the conflict is not listed ([`open_conflicts`]), and a tree
// holding the merged text is clean. The next edit of that file supersedes
// every competing version, which records the merge. Edits to the same or adjacent lines,
// a deletion against an edit, and binary files stay conflicts.
//
// The merge is a pure function of the change set (the common version is found
// through each write's `base`), so every replica shows the same merged text.

/// Ancestors examined in total when looking for the common version of one
/// conflict (bounded work: review 2, H2).
const MAX_ANCESTORS: usize = 4096;
/// Line merge cost caps (review 2, H2). Every replica must reach the same
/// result, so the caps count work, not time: a version over
/// [`MAX_MERGE_BYTES`] or [`MAX_MERGE_LINES`], or two versions further apart
/// than [`MERGE_WORK`] allows, stay a conflict instead of being merged.
pub const MAX_MERGE_BYTES: usize = 1 << 20;
pub const MAX_MERGE_LINES: usize = 20_000;
/// Budget of one diff, in (lines of both sides) x (edit distance). Myers'
/// diff costs about that much, so one merge is a few milliseconds at most.
pub const MERGE_WORK: usize = 4_000_000;

fn is_text_doc(k: DefKind) -> bool {
    matches!(k, DefKind::Section | DefKind::Text | DefKind::TextExec)
}

/// The `Set` op at `at`: its value and the writes it superseded.
fn set_op(repo: &Repo, at: &OpRef) -> Option<(Value, Vec<OpRef>)> {
    match repo.get(&at.change)?.body.ops.get(at.op as usize)? {
        Op::Set { value, base, .. } => Some((value.clone(), base.clone())),
        _ => None,
    }
}

/// Every earlier write `at` builds on (through `base`), with `at` itself.
/// `None` when `budget` (shared by every walk of one merge) runs out.
fn ancestry(repo: &Repo, at: OpRef, budget: &mut usize) -> Option<BTreeSet<OpRef>> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![at];
    while let Some(w) = todo.pop() {
        if !seen.insert(w) {
            continue;
        }
        *budget = budget.checked_sub(1)?;
        todo.extend(set_op(repo, &w)?.1);
    }
    Some(seen)
}

/// The one latest version every write in `ws` builds on, if there is one.
fn common_version(repo: &Repo, ws: &[OpRef]) -> Option<Value> {
    let mut budget = MAX_ANCESTORS;
    let mut common = ancestry(repo, *ws.first()?, &mut budget)?;
    for w in &ws[1..] {
        let s = ancestry(repo, *w, &mut budget)?;
        common.retain(|x| s.contains(x));
    }
    // Latest: not an ancestor of another common write.
    let mut below = BTreeSet::new();
    for w in &common {
        if below.contains(w) {
            continue; // its ancestors are already below
        }
        for a in ancestry(repo, *w, &mut budget)? {
            if a != *w {
                below.insert(a);
            }
        }
    }
    let latest: Vec<&OpRef> = common.iter().filter(|w| !below.contains(*w)).collect();
    match latest.as_slice() {
        [one] => Some(set_op(repo, one)?.0),
        _ => None,
    }
}

/// Is the line edit distance between `a` and `b` at most `max_d`? Myers'
/// greedy algorithm, stopped at `max_d`: O((|a| + |b|) * max_d).
fn diff_within(a: &[u64], b: &[u64], max_d: usize) -> bool {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max_d = max_d.min((n + m) as usize) as isize;
    let off = max_d + 1;
    let mut v = vec![0isize; 2 * max_d as usize + 3];
    for d in 0..=max_d {
        let mut k = -d;
        while k <= d {
            let i = (k + off) as usize;
            let mut x = if k == -d || (k != d && v[i - 1] < v[i + 1]) {
                v[i + 1]
            } else {
                v[i - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[i] = x;
            if x >= n && y >= m {
                return true;
            }
            k += 2;
        }
    }
    false
}

/// The lines of each text as small ids, equal exactly when the bytes are
/// equal (interned; review 2 round 2, R2-L5: no hash collisions, the same
/// on every build).
fn line_ids<'a>(texts: [&'a str; 3]) -> [Vec<u64>; 3] {
    let mut ids: HashMap<&'a str, u64> = HashMap::new();
    let mut out: [Vec<u64>; 3] = Default::default();
    for (i, t) in texts.into_iter().enumerate() {
        for l in t.split_inclusive('\n') {
            let n = ids.len() as u64;
            out[i].push(*ids.entry(l).or_insert(n));
        }
    }
    out
}

/// May `base`, `a` and `b` be merged line by line within the caps?
fn merge_affordable(base: &str, a: &str, b: &str) -> bool {
    if [base, a, b].iter().any(|t| t.len() > MAX_MERGE_BYTES) {
        return false;
    }
    let [hb, ha, hc] = line_ids([base, a, b]);
    if [&hb, &ha, &hc].iter().any(|h| h.len() > MAX_MERGE_LINES) {
        return false;
    }
    let budget = |x: &[u64]| MERGE_WORK / (hb.len() + x.len()).max(1);
    diff_within(&hb, &ha, budget(&ha)) && diff_within(&hb, &hc, budget(&hc))
}

/// Line merges already computed, by the competing writes (content-addressed,
/// so the same writes always merge the same way, in any repository). Least
/// recently used entries go first (review 2 round 2, R2-M2).
struct Lru<K, V> {
    map: HashMap<K, (u64, V)>,
    tick: u64,
    cap: usize,
}

impl<K: std::hash::Hash + Eq + Clone, V: Clone> Lru<K, V> {
    fn get(&mut self, k: &K) -> Option<V> {
        self.tick += 1;
        let t = self.tick;
        self.map.get_mut(k).map(|e| {
            e.0 = t;
            e.1.clone()
        })
    }
    fn put(&mut self, k: K, v: V) {
        self.tick += 1;
        if self.map.len() >= self.cap && !self.map.contains_key(&k) {
            if let Some(old) = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.0)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&old);
            }
        }
        self.map.insert(k, (self.tick, v));
    }
}

type MergeMemo = Lru<Vec<OpRef>, Option<Arc<Body>>>;
static MERGES: std::sync::Mutex<Option<MergeMemo>> = std::sync::Mutex::new(None);
const MERGE_MEMO: usize = 4096;

/// Line merges per repository state (by its heads): which conflicted
/// definitions merge, decided in lineage order within a total budget.
type StateMemo = Lru<Vec<tenun_core::ChangeId>, Arc<HashMap<Lineage, Body>>>;
static STATES: std::sync::Mutex<Option<StateMemo>> = std::sync::Mutex::new(None);

/// Total line-merge budget of one repository state (review 2 round 2,
/// R2-M2): at most [`MAX_MERGES`] merges and [`MERGE_TOTAL_BYTES`] bytes of
/// competing versions, taken in lineage order. Conflicts past it stay
/// conflicts. It depends only on the state, so every replica, every command
/// and every hub copy merges exactly the same ones, and the cost of one
/// status, checkout, export or push is bounded.
pub const MAX_MERGES: usize = 256;
pub const MERGE_TOTAL_BYTES: usize = 32 << 20;

fn one_merge(repo: &Repo, ws: &[tenun_core::Write]) -> Option<Body> {
    let mut key: Vec<OpRef> = ws.iter().map(|w| w.at).collect();
    key.sort_unstable();
    {
        let mut g = MERGES.lock().unwrap_or_else(|e| e.into_inner());
        let m = g.get_or_insert_with(|| Lru {
            map: HashMap::new(),
            tick: 0,
            cap: MERGE_MEMO,
        });
        if let Some(hit) = m.get(&key) {
            return hit.map(|b| (*b).clone());
        }
    }
    let out = merge_writes(repo, ws);
    let mut g = MERGES.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(|| Lru {
        map: HashMap::new(),
        tick: 0,
        cap: MERGE_MEMO,
    });
    m.put(key, out.clone().map(Arc::new));
    out
}

/// Every line merge of `repo`'s current state, within the total budget.
fn state_merges(repo: &Repo) -> Arc<HashMap<Lineage, Body>> {
    let mut heads = repo.heads();
    heads.sort_unstable();
    {
        let mut g = STATES.lock().unwrap_or_else(|e| e.into_inner());
        let m = g.get_or_insert_with(|| Lru {
            map: HashMap::new(),
            tick: 0,
            cap: 8,
        });
        if let Some(hit) = m.get(&heads) {
            return hit;
        }
    }
    let mut out = HashMap::new();
    let (mut n, mut bytes) = (0usize, 0usize);
    for ((l, f), ws) in repo.conflicts() {
        if f != Field::Body {
            continue;
        }
        let text: Option<usize> = ws
            .iter()
            .map(|w| match &w.value {
                Value::Body(b) if is_text_doc(b.kind) => Some(b.text.len()),
                _ => None,
            })
            .sum();
        let Some(size) = text else { continue };
        if n >= MAX_MERGES || bytes + size > MERGE_TOTAL_BYTES {
            break;
        }
        n += 1;
        bytes += size;
        if let Some(b) = one_merge(repo, &ws).filter(|b| merge_stays_valid(repo, &l, &ws, b)) {
            out.insert(l, b);
        }
    }
    let out = Arc::new(out);
    let mut g = STATES.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(|| Lru {
        map: HashMap::new(),
        tick: 0,
        cap: 8,
    });
    m.put(heads, out.clone());
    out
}

/// Three-way choice of the file kind (the executable bit).
fn merge_kind(base: DefKind, a: DefKind, b: DefKind) -> Option<DefKind> {
    if a == b || b == base {
        Some(a)
    } else if a == base {
        Some(b)
    } else {
        None
    }
}

/// The line-level merge of a conflicted Markdown section or text file:
/// `Some(body)` when its competing versions change different lines of their
/// common version, `None` when they really overlap (or it isn't text).
pub fn auto_merge(repo: &Repo, l: &Lineage) -> Option<Body> {
    if !matches!(repo.slot(l, Field::Body), Some(Slot::Conflict(_))) {
        return None;
    }
    state_merges(repo).get(l).cloned()
}

fn merge_writes(repo: &Repo, ws: &[tenun_core::Write]) -> Option<Body> {
    let bodies: Vec<Arc<Body>> = ws
        .iter()
        .map(|w| match &w.value {
            Value::Body(b) if is_text_doc(b.kind) => Some(b.clone()),
            _ => None,
        })
        .collect::<Option<_>>()?;
    let Value::Body(base) = common_version(repo, &ws.iter().map(|w| w.at).collect::<Vec<_>>())?
    else {
        return None;
    };
    if !is_text_doc(base.kind) {
        return None;
    }
    let family = |k: DefKind| k == DefKind::Section;
    if bodies.iter().any(|b| family(b.kind) != family(base.kind)) {
        return None;
    }
    let mut text = bodies[0].text.clone();
    let mut kind = bodies[0].kind;
    for b in &bodies[1..] {
        if !merge_affordable(&base.text, &text, &b.text) {
            return None;
        }
        text = diffy::merge(&base.text, &text, &b.text).ok()?;
        kind = merge_kind(base.kind, kind, b.kind)?;
    }
    Some(Body::doc(kind, text.as_bytes()))
}

/// The conflicts a person or agent has to settle: [`Repo::conflicts`] minus the
/// text bodies that [`auto_merge`] merges line by line.
pub fn open_conflicts(repo: &Repo) -> Vec<((Lineage, Field), Vec<tenun_core::Write>)> {
    repo.conflicts()
        .into_iter()
        .filter(|((l, f), _)| *f != Field::Body || auto_merge(repo, l).is_none())
        .collect()
}

// ------------------------------------------------------------------ render

/// Bytes of one body: decoded for binaries, the text otherwise.
pub fn body_bytes(b: &Body) -> Vec<u8> {
    b.bytes().unwrap_or_else(|| b.text.as_bytes().to_vec())
}

/// Short human description of a body's value, for listings (binaries aren't shown).
pub fn preview(repo: &Repo, b: &Body) -> String {
    if b.kind.is_binary() {
        format!(
            "(binary file, {} bytes, blake3 {})",
            body_bytes(b).len(),
            b.content.short()
        )
    } else {
        crate::render_body(repo, b)
    }
}

fn push_candidate(out: &mut String, t: &str) {
    out.push_str(t);
    if !t.is_empty() && !t.ends_with('\n') {
        out.push('\n');
    }
}

fn conflict_block(out: &mut String, what: &str, cands: &[(OpRef, Option<String>)]) {
    let _ = writeln!(
        out,
        "{CONFLICT_MARKER}: conflicting versions of {what} ({})",
        cands.len()
    );
    for (i, (at, t)) in cands.iter().enumerate() {
        if i > 0 {
            out.push_str("=======\n");
        }
        match t {
            Some(t) => push_candidate(out, t),
            None => {
                let _ = writeln!(out, "(deleted by change {})", at.change.short());
            }
        }
    }
    out.push_str(">>>>>>> tenun\n");
}

/// A conflicted structured file ([`is_structured`]) rendered as one of its
/// competing versions, so it stays valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptVersion {
    pub module: String,
    /// The write whose version the file shows.
    pub kept: OpRef,
    /// Every competing write (`kept` included), in slot order.
    pub candidates: Vec<OpRef>,
}

/// The write a conflicted structured file shows: the newest one by `prefer`
/// (this replica's key: "keep the local side") that holds a body, else the
/// first one that does. Deterministic for a given repository and key.
fn pick_version<'a>(
    repo: &Repo,
    cands: &'a [(OpRef, Value)],
    prefer: Option<&[u8; 32]>,
) -> Option<&'a (OpRef, Value)> {
    let bodies = || cands.iter().filter(|(_, v)| matches!(v, Value::Body(_)));
    prefer
        .and_then(|k| {
            bodies().rfind(|(at, _)| repo.get(&at.change).is_some_and(|c| c.body.author == *k))
        })
        .or_else(|| bodies().next())
}

/// Render a non-code module. The flag is true when the text has conflict markers.
fn render_doc_module(
    repo: &Repo,
    module: &str,
    defs: &[(Arc<str>, Lineage)],
) -> Option<(Rendered, bool)> {
    render_doc_module_for(repo, module, defs, None).map(|(r, m, _)| (r, m))
}

/// [`render_doc_module`]; a conflicted structured file shows one version
/// (see [`pick_version`]), returned as a [`KeptVersion`].
fn render_doc_module_for(
    repo: &Repo,
    module: &str,
    defs: &[(Arc<str>, Lineage)],
    prefer: Option<&[u8; 32]>,
) -> Option<(Rendered, bool, Option<KeptVersion>)> {
    let values: Vec<(Lineage, Vec<(OpRef, Value)>)> = defs
        .iter()
        .map(|(_, l)| {
            let vs = match repo.slot(l, Field::Body) {
                Some(Slot::Resolved(w)) => vec![(w.at, w.value)],
                Some(Slot::Conflict(ws)) => ws.into_iter().map(|w| (w.at, w.value)).collect(),
                None => vec![],
            };
            (*l, vs)
        })
        .collect();
    let bodies = || {
        values
            .iter()
            .flat_map(|(_, vs)| vs.iter())
            .filter_map(|(_, v)| {
                if let Value::Body(b) = v {
                    Some(b)
                } else {
                    None
                }
            })
    };
    // Text bodies whose competing versions merge line by line.
    let merged: HashMap<Lineage, Body> = values
        .iter()
        .filter(|(_, vs)| vs.len() > 1)
        .filter_map(|(l, _)| Some((*l, auto_merge(repo, l)?)))
        .collect();
    let exec = values.iter().any(|(l, vs)| match merged.get(l) {
        Some(b) => b.kind.is_exec(),
        None => vs
            .iter()
            .any(|(_, v)| matches!(v, Value::Body(b) if b.kind.is_exec())),
    });
    // A binary file: the first binary candidate (a conflict is reported by status, not in the bytes).
    if let Some(b) = bodies().find(|b| b.kind.is_binary()) {
        return Some((
            Rendered {
                bytes: body_bytes(b),
                exec: Some(exec),
            },
            false,
            None,
        ));
    }
    if values.is_empty() {
        return None;
    }
    let text_of = |b: &Body| {
        if b.kind.is_doc() {
            b.text.clone()
        } else {
            crate::render_body(repo, b)
        }
    };
    let markdown = is_markdown(module);
    // A structured file in conflict keeps one version (it stays valid).
    if !markdown && is_structured(module) {
        let all: Vec<(OpRef, Value)> = values
            .iter()
            .flat_map(|(_, vs)| vs.iter().cloned())
            .collect();
        let open = values.len() > 1
            || values
                .iter()
                .any(|(l, vs)| vs.len() > 1 && !merged.contains_key(l));
        if open {
            if let Some((at, Value::Body(b))) = pick_version(repo, &all, prefer) {
                let kept = KeptVersion {
                    module: module.to_string(),
                    kept: *at,
                    candidates: all.iter().map(|(w, _)| *w).collect(),
                };
                return Some((
                    Rendered {
                        bytes: text_of(b).into_bytes(),
                        exec: Some(b.kind.is_exec()),
                    },
                    false,
                    Some(kept),
                ));
            }
        }
    }
    let mut out = String::new();
    let mut marked = false;
    if !markdown && values.len() > 1 {
        // Several definitions of one whole file: it was added concurrently in several places.
        let cands: Vec<(OpRef, Option<String>)> = values
            .iter()
            .flat_map(|(_, vs)| vs.iter())
            .map(|(at, v)| {
                (
                    *at,
                    if let Value::Body(b) = v {
                        Some(text_of(b))
                    } else {
                        None
                    },
                )
            })
            .collect();
        conflict_block(
            &mut out,
            &format!("`{module}` (added concurrently)"),
            &cands,
        );
        marked = true;
    } else {
        for (l, vs) in &values {
            match vs.as_slice() {
                [(_, Value::Body(b))] => out.push_str(&text_of(b)),
                [_] => {}
                _ if merged.contains_key(l) => out.push_str(&merged[l].text),
                cands => {
                    let name = repo.name(l).unwrap_or_else(|| "?".into());
                    let what = if markdown {
                        format!("section `{}`", name.escape_debug())
                    } else {
                        format!("`{module}`")
                    };
                    let cs: Vec<(OpRef, Option<String>)> = cands
                        .iter()
                        .map(|(at, v)| {
                            (
                                *at,
                                if let Value::Body(b) = v {
                                    Some(text_of(b))
                                } else {
                                    None
                                },
                            )
                        })
                        .collect();
                    conflict_block(&mut out, &what, &cs);
                    marked = true;
                }
            }
        }
    }
    Some((
        Rendered {
            bytes: out.into_bytes(),
            exec: Some(exec && !markdown),
        },
        marked,
        None,
    ))
}

/// Render every module, code and non-code, as exact file bytes. A conflicted
/// structured file shows its first competing version (the same on every
/// replica, as Git exports and hub views need).
pub fn render_files(repo: &Repo) -> BTreeMap<String, Rendered> {
    render_files_for(repo, None).0
}

/// [`render_files`] for a working tree: a conflicted structured file shows
/// the version `prefer` (this replica's key) wrote, if any ("keep the local
/// side"), and is listed in the second result.
pub fn render_files_for(
    repo: &Repo,
    prefer: Option<&[u8; 32]>,
) -> (BTreeMap<String, Rendered>, Vec<KeptVersion>) {
    let lay = layout(repo);
    let mut out = BTreeMap::new();
    let mut kept = Vec::new();
    for (module, defs) in &lay {
        // Defence in depth (finding C1): decoders already refuse bad paths.
        if !tenun_core::path::is_valid(module) {
            continue;
        }
        if is_doc_module(repo, module, defs) {
            if let Some((r, _, k)) = render_doc_module_for(repo, module, defs, prefer) {
                out.insert(module.to_string(), r);
                kept.extend(k);
            }
        } else if let Some(lang) = lang_for(module) {
            out.insert(module.to_string(), render_code(repo, lang, defs));
        }
    }
    (out, kept)
}

/// The version a conflicted structured file shows in a working tree of
/// `prefer` (see [`render_files_for`]); `None` if `module` is not one.
pub fn kept_version(repo: &Repo, module: &str, prefer: Option<&[u8; 32]>) -> Option<KeptVersion> {
    if !is_structured(module) || is_markdown(module) {
        return None;
    }
    let lay = layout(repo);
    let defs = lay.get(module)?;
    render_doc_module_for(repo, module, defs, prefer).and_then(|(_, _, k)| k)
}

/// The common version of a conflict's competing writes, when there is one
/// (what each of them changed, for `tenun conflicts`).
pub fn conflict_base(repo: &Repo, ws: &[tenun_core::Write]) -> Option<Value> {
    common_version(repo, &ws.iter().map(|w| w.at).collect::<Vec<_>>())
}

/// A compact unified diff from `old` to `new`: hunks only (no file header),
/// `context` lines around each change. `None` when either text is too large
/// to diff cheaply (over [`MAX_MERGE_BYTES`] or [`MAX_MERGE_LINES`]).
pub fn compact_diff(old: &str, new: &str, context: usize) -> Option<String> {
    if [old, new]
        .iter()
        .any(|t| t.len() > MAX_MERGE_BYTES || t.lines().count() > MAX_MERGE_LINES)
    {
        return None;
    }
    let p = diffy::DiffOptions::new()
        .set_context_len(context)
        .create_patch(old, new)
        .to_string();
    Some(
        p.lines()
            .skip_while(|l| l.starts_with("--- ") || l.starts_with("+++ "))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Every path any definition was ever located at (so checkout can remove a
/// file after its definitions moved away or were deleted).
pub fn known_paths(repo: &Repo) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for c in repo.changes() {
        for op in &c.body.ops {
            if let Op::Set {
                field: Field::Loc,
                value: Value::Loc { module, .. },
                ..
            } = op
            {
                if !out.contains(&**module) {
                    out.insert(module.to_string());
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------------ resolve

/// For a non-code definition, the body a hand-merged `text` resolves to.
/// `None` when the definition is code (use the language's parser instead).
pub fn resolve_text(repo: &Repo, l: &Lineage, text: &str) -> Option<Result<Body, ParseError>> {
    let cands: Vec<Arc<Body>> = body_of(repo, l)
        .into_iter()
        .filter_map(|v| {
            if let Value::Body(b) = v {
                Some(b)
            } else {
                None
            }
        })
        .collect();
    let kind = cands.iter().find(|b| b.kind.is_doc())?.kind;
    if kind.is_binary() {
        return Some(Err(ParseError(
            "a binary file can't be merged as text; keep one version by picking a candidate".into(),
        )));
    }
    let mut t = text.to_string();
    // Sections and files that ended with a newline keep it (agents often drop it).
    if !t.is_empty()
        && !t.ends_with('\n')
        && cands
            .iter()
            .all(|b| b.text.is_empty() || b.text.ends_with('\n'))
    {
        t.push_str(if cands.iter().any(|b| b.text.ends_with("\r\n")) {
            "\r\n"
        } else {
            "\n"
        });
    }
    Some(Ok(Body::doc(kind, t.as_bytes())))
}

/// Is `p` a plausible repo-relative file path?
/// The same rule every decoder applies to module paths ([`tenun_core::path`]):
/// canonical, relative, no `..`, no `.git` / `.tenun` / `.weft` segment.
pub fn valid_path(p: &str) -> bool {
    tenun_core::path::is_valid(p)
}

// ------------------------------------------------------------------ labels

/// What one definition is, for messages: "section `Install` in README.md",
/// "config/app.json", or "`charge` in billing/core.py".
pub fn def_label(kind: Option<DefKind>, name: &str, module: &str) -> String {
    match kind {
        Some(DefKind::Section) if name == PREAMBLE => format!("the top of {module}"),
        Some(DefKind::Section) => format!("section '{name}' in {module}"),
        Some(k) if k.is_doc() => module.to_string(),
        _ => format!("`{name}` in {module}"),
    }
}

fn write_value(repo: &Repo, at: &OpRef) -> Option<Value> {
    match repo.get(&at.change)?.body.ops.get(at.op as usize)? {
        Op::Set { value, .. } => Some(value.clone()),
        _ => None,
    }
}

fn module_now(repo: &Repo, l: &Lineage) -> String {
    let v = match repo.slot(l, Field::Loc) {
        Some(Slot::Resolved(w)) => w.value,
        Some(Slot::Conflict(ws)) => ws[0].value.clone(),
        None => return String::new(),
    };
    if let Value::Loc { module, .. } = v {
        module.to_string()
    } else {
        String::new()
    }
}

/// One-line semantic descriptions of a change's ops, e.g. "edited section
/// 'Install' in README.md", "updated config/app.json", "replaced icon.png".
pub fn describe(repo: &Repo, c: &Change) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    // Facts written in this change, per target lineage.
    struct Facts {
        body: Option<Value>,
        name: Option<Arc<str>>,
        loc: Option<Arc<str>>,
        resolve: bool,
        /// Kind of the body this change replaced (for deletions).
        was: Option<DefKind>,
    }
    let mut facts: BTreeMap<Lineage, Facts> = BTreeMap::new();
    let mut created: BTreeSet<Lineage> = BTreeSet::new();
    for (i, op) in c.body.ops.iter().enumerate() {
        match op {
            Op::Create => {
                created.insert(OpRef {
                    change: c.id,
                    op: i as u16,
                });
            }
            Op::Set {
                target,
                field,
                value,
                base,
            } => {
                let l = resolve_target(c.id, *target);
                let f = facts.entry(l).or_insert(Facts {
                    body: None,
                    name: None,
                    loc: None,
                    resolve: false,
                    was: None,
                });
                f.resolve |= base.len() > 1;
                match (field, value) {
                    (Field::Body, v) => {
                        f.body = Some(v.clone());
                        f.was = base.iter().find_map(|w| match write_value(repo, w) {
                            Some(Value::Body(b)) => Some(b.kind),
                            _ => None,
                        });
                    }
                    (Field::Name, Value::Name(n)) => f.name = Some(n.clone()),
                    (Field::Loc, Value::Loc { module, .. }) => f.loc = Some(module.clone()),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    let kind_of = |l: &Lineage, f: &Facts| match &f.body {
        Some(Value::Body(b)) => Some(b.kind),
        _ => f.was.or_else(|| current_body(repo, l).map(|b| b.kind)),
    };
    // Whole files added or deleted are one line each, not one per section.
    let mut whole_added: BTreeSet<String> = BTreeSet::new();
    let mut whole_deleted: BTreeSet<String> = BTreeSet::new();
    for (l, f) in &facts {
        let k = kind_of(l, f);
        let name = f
            .name
            .clone()
            .or_else(|| repo.name(l))
            .map(|n| n.to_string())
            .unwrap_or_default();
        let whole = k.is_some_and(|k| k.is_doc() && (k != DefKind::Section || name == PREAMBLE));
        let module = f
            .loc
            .as_ref()
            .map(|m| m.to_string())
            .unwrap_or_else(|| module_now(repo, l));
        if whole && created.contains(l) {
            whole_added.insert(module.clone());
        }
        if whole && f.body == Some(Value::Tombstone) {
            whole_deleted.insert(module);
        }
    }
    for (l, f) in &facts {
        let k = kind_of(l, f);
        let name = f
            .name
            .clone()
            .or_else(|| repo.name(l))
            .map(|n| n.to_string())
            .unwrap_or_default();
        let module = f
            .loc
            .as_ref()
            .map(|m| m.to_string())
            .unwrap_or_else(|| module_now(repo, l));
        let label = def_label(k, &name, &module);
        let doc = k.is_some_and(|k| k.is_doc());
        if k == Some(DefKind::Layout) {
            push(if name == EXEC {
                format!("changed the executable bit of {module}")
            } else {
                format!("adjusted spacing in {module}")
            });
            continue;
        }
        if created.contains(l) {
            if whole_added.contains(&module) {
                push(format!("added {module}"));
            } else if k == Some(DefKind::Section) {
                push(format!("added section '{name}' to {module}"));
            } else {
                push(format!("added {label}"));
            }
            continue;
        }
        if f.resolve {
            push(format!("resolved a conflict in {label}"));
            continue;
        }
        match &f.body {
            Some(Value::Tombstone) if whole_deleted.contains(&module) => {
                push(format!("deleted {module}"))
            }
            Some(Value::Tombstone) if k == Some(DefKind::Section) => {
                push(format!("deleted section '{name}' from {module}"))
            }
            Some(Value::Tombstone) => push(format!("deleted {label}")),
            Some(Value::Body(b)) if b.kind.is_binary() => push(format!("replaced {module}")),
            Some(Value::Body(b)) if b.kind.is_doc() && b.kind != DefKind::Section => {
                push(format!("updated {module}"))
            }
            Some(_) => push(format!("edited {label}")),
            None => {}
        }
        if let Some(to) = &f.loc {
            let from = c.body.ops.iter().find_map(|op| match op {
                Op::Set {
                    target,
                    field: Field::Loc,
                    base,
                    ..
                } if resolve_target(c.id, *target) == *l => {
                    base.first().and_then(|w| write_value(repo, w))
                }
                _ => None,
            });
            match from {
                Some(Value::Loc { module: from, .. }) if *from != **to => {
                    push(format!("moved {from} → {to}"))
                }
                _ if doc => push(format!("reordered sections in {to}")),
                _ => push(format!("moved {label}")),
            }
        }
        if let (Some(n), None) = (&f.name, &f.loc) {
            let from = c.body.ops.iter().find_map(|op| match op {
                Op::Set {
                    target,
                    field: Field::Name,
                    base,
                    ..
                } if resolve_target(c.id, *target) == *l => {
                    base.first().and_then(|w| write_value(repo, w))
                }
                _ => None,
            });
            let from = match from {
                Some(Value::Name(x)) => x.to_string(),
                _ => "?".into(),
            };
            if k == Some(DefKind::Section) {
                push(format!("renamed section '{from}' → '{n}' in {module}"));
            } else if !doc {
                push(format!("renamed `{from}` → `{n}` in {module}"));
            }
        }
    }
    out
}

// ------------------------------------------------------------------ exact code layout
//
// Lenient languages (every language but Python) partition a file into
// definitions that carry their own whitespace, so they render byte for byte.
// Python ("strict") keeps each definition's text exactly but not the
// whitespace between definitions: export joins them with the language's
// separator. To make Python files byte-exact too, when the default join would
// not reproduce the file, every run of whitespace that differs from the
// default is stored as a small `Layout` definition placed right after the
// definition it follows (order key `<key>!`, which sorts after `<key>` and
// before every key greater than it, or `0` before the first definition).
// Files with default spacing get no extra definitions, and two agents changing
// the spacing in different places touch different layout definitions.
//
// The executable bit of any code file is an empty `Layout` definition named
// [`EXEC`] with order key `~` (after everything else).

/// Name of layout definitions.
pub const LAYOUT: &str = "(layout)";
/// Order key of the layout before a file's first definition.
const LEAD: &str = "0";
/// Suffix of a gap layout's order key (after the key of the definition it follows).
const GAP_SUFFIX: &str = "!";
/// Name of the (empty) layout definition that marks a code file executable.
pub const EXEC: &str = "(executable)";
/// Its order key: after everything else.
const EXEC_KEY: &str = "~";

/// Is this a layout definition (exact spacing, or the executable marker)?
pub fn is_layout(repo: &Repo, l: &Lineage) -> bool {
    current_body(repo, l).is_some_and(|b| b.kind == DefKind::Layout)
}

/// The text around each parsed definition: `n + 1` runs (before the first,
/// between each pair, after the last). `None` if the texts can't be located.
fn gaps<'a>(src: &'a str, stmts: &[crate::Stmt]) -> Option<Vec<&'a str>> {
    let mut cur = 0;
    let mut out = Vec::with_capacity(stmts.len() + 1);
    for s in stmts {
        let at = cur + src[cur..].find(&s.text)?;
        out.push(&src[cur..at]);
        cur = at + s.text.len();
    }
    out.push(&src[cur..]);
    Some(out)
}

/// What the default strict join ([`crate::render_code_module`]) makes of `stmts`.
fn strict_join(lang: &Lang, stmts: &[crate::Stmt]) -> String {
    let crlf = stmts.first().is_some_and(|s| s.text.contains("\r\n"));
    let eol = if crlf { "\r\n" } else { "\n" };
    let mut text = String::new();
    for (i, st) in stmts.iter().enumerate() {
        if i > 0 {
            let sep = if crate::tight(&stmts[i - 1].name, &st.name) {
                "\n"
            } else {
                lang.sep
            };
            text.push_str(&if crlf {
                sep.replace('\n', "\r\n")
            } else {
                sep.to_string()
            });
        }
        text.push_str(st.text.strip_suffix('\r').unwrap_or(&st.text));
    }
    text.push_str(if text.ends_with('\r') { "\n" } else { eol });
    text
}

/// Order keys, in file order, of the module's code definitions once `ops` apply
/// (`None` if that isn't exactly `n` definitions of this module).
fn final_keys(repo: &Repo, module: &str, ops: &[Op], n: usize) -> Option<Vec<String>> {
    let mut gone: std::collections::HashSet<Lineage> = std::collections::HashSet::new();
    let mut key_of: HashMap<Lineage, Option<String>> = HashMap::new();
    let mut new_keys: Vec<String> = Vec::new();
    for op in ops {
        if let Op::Set {
            target,
            field,
            value,
            ..
        } = op
        {
            match (field, value) {
                (Field::Body, Value::Tombstone) => {
                    if let Target::Def(l) = target {
                        gone.insert(*l);
                    }
                }
                (Field::Loc, Value::Loc { module: m, order }) => {
                    let here = (&**m == module).then(|| order.to_string());
                    match target {
                        Target::Def(l) => {
                            key_of.insert(*l, here);
                        }
                        Target::Local(_) => new_keys.extend(here),
                    }
                }
                _ => {}
            }
        }
    }
    let mut keys: Vec<String> = Vec::new();
    for (l, _, o) in crate::module_defs(repo, module) {
        if is_layout(repo, &l) || gone.contains(&l) {
            continue;
        }
        match key_of.remove(&l) {
            Some(Some(k)) => keys.push(k),
            Some(None) => {} // moved to another module
            None => keys.push(o.to_string()),
        }
    }
    // Created here, or moved here from another module.
    keys.extend(new_keys);
    keys.extend(key_of.into_values().flatten());
    keys.sort();
    (keys.len() == n).then_some(keys)
}

/// [`crate::import_module`] plus the layout definitions that make the file
/// render byte for byte (and keep its executable bit).
pub fn import_code(
    repo: &Repo,
    module: &str,
    src: &str,
    exec: bool,
) -> Result<Vec<Op>, ParseError> {
    let mut ops = crate::import_module(repo, module, src)?;
    code_extras(repo, module, src, exec, &mut ops)?;
    Ok(ops)
}

/// Append to `ops` (a code module's diff, possibly with its order keys
/// rewritten) the layout ops: exact spacing for strict languages, and the
/// executable marker.
pub fn code_extras(
    repo: &Repo,
    module: &str,
    src: &str,
    exec: bool,
    ops: &mut Vec<Op>,
) -> Result<(), ParseError> {
    let lang =
        lang_for(module).ok_or_else(|| ParseError(format!("unsupported file type: {module}")))?;
    let layouts: Vec<(Lineage, Arc<str>)> = crate::module_defs(repo, module)
        .into_iter()
        .filter(|(l, _, _)| is_layout(repo, l))
        .map(|(l, _, o)| (l, o))
        .collect();
    let mut want: BTreeMap<String, &str> = BTreeMap::new();
    if exec {
        want.insert(EXEC_KEY.to_string(), "");
    }
    if !lang.strict && src.trim().is_empty() {
        // An empty (or blank) file has no definitions: one layout keeps it.
        want.insert(LEAD.to_string(), src);
    } else if lang.strict {
        let stmts = crate::parse_module(lang, src)?;
        let n = stmts.len();
        if n == 0 {
            want.insert(LEAD.to_string(), src);
        } else if strict_join(lang, &stmts) != src {
            if let (Some(g), Some(keys)) = (gaps(src, &stmts), final_keys(repo, module, ops, n)) {
                for (k, gap) in g.iter().enumerate() {
                    let default = match k {
                        0 => "",
                        k if k == n => "\n",
                        k if crate::tight(&stmts[k - 1].name, &stmts[k].name) => "\n",
                        _ => lang.sep,
                    };
                    if default != *gap {
                        let key = if k == 0 {
                            LEAD.to_string()
                        } else {
                            format!("{}{GAP_SUFFIX}", keys[k - 1])
                        };
                        want.insert(key, gap);
                    }
                }
            }
        }
    }
    for (l, key) in &layouts {
        match want.remove(&**key) {
            Some(t) => {
                let same = matches!(repo.slot(l, Field::Body), Some(Slot::Resolved(w)) if matches!(&w.value, Value::Body(b) if b.text == t));
                if !same {
                    let body = Body::doc(DefKind::Layout, t.as_bytes());
                    ops.push(Op::Set {
                        target: Target::Def(*l),
                        field: Field::Body,
                        value: Value::Body(Arc::new(body)),
                        base: repo.frontier(l, Field::Body),
                    });
                }
            }
            None => ops.push(Op::Set {
                target: Target::Def(*l),
                field: Field::Body,
                value: Value::Tombstone,
                base: repo.frontier(l, Field::Body),
            }),
        }
    }
    for (key, t) in want {
        let name = if key == EXEC_KEY { EXEC } else { LAYOUT };
        let at = ops.len() as u16;
        ops.push(Op::Create);
        let t_ = Target::Local(at);
        ops.push(Op::Set {
            target: t_,
            field: Field::Body,
            value: Value::Body(Arc::new(Body::doc(DefKind::Layout, t.as_bytes()))),
            base: vec![],
        });
        ops.push(Op::Set {
            target: t_,
            field: Field::Name,
            value: Value::Name(name.into()),
            base: vec![],
        });
        ops.push(Op::Set {
            target: t_,
            field: Field::Loc,
            value: Value::Loc {
                module: module.into(),
                order: key.into(),
            },
            base: vec![],
        });
    }
    Ok(())
}

/// Render a code module, using layout definitions where present (else the
/// language's separators, exactly like [`crate::render_all`]).
fn render_code(repo: &Repo, lang: &Lang, defs: &[(Arc<str>, Lineage)]) -> Rendered {
    let marker = |l: &Lineage| is_layout(repo, l) && repo.name(l).as_deref() == Some(EXEC);
    let has_gaps = defs.iter().any(|(_, l)| is_layout(repo, l) && !marker(l));
    let only_layout = defs.iter().all(|(_, l)| is_layout(repo, l));
    if !only_layout && (!lang.strict || !has_gaps) {
        return Rendered {
            bytes: crate::render_code_module(repo, lang, defs).into_bytes(),
            exec: Some(defs.iter().any(|(_, l)| marker(l))),
        };
    }
    let cm = lang.comment;
    let mut exec = false;
    let mut text = String::new();
    let mut prev: Option<Arc<str>> = None;
    let mut gap: Option<String> = None;
    for (_, l) in defs {
        let slot = repo.slot(l, Field::Body);
        let layout_text = match &slot {
            Some(Slot::Resolved(w)) => match &w.value {
                Value::Body(b) if b.kind == DefKind::Layout => Some(b.text.clone()),
                _ => None,
            },
            Some(Slot::Conflict(ws)) => ws.iter().find_map(|w| match &w.value {
                Value::Body(b) if b.kind == DefKind::Layout => Some(b.text.clone()),
                _ => None,
            }),
            None => None,
        };
        if let Some(t) = layout_text {
            if repo.name(l).as_deref() == Some(EXEC) {
                exec = true;
            } else {
                gap.get_or_insert_with(String::new).push_str(&t);
            }
            continue;
        }
        let part = match slot {
            Some(Slot::Resolved(w)) => match &w.value {
                Value::Body(b) => crate::render_body_in(repo, b, lang),
                _ => continue,
            },
            Some(Slot::Conflict(ws)) => {
                let name = repo.name(l).unwrap_or_else(|| "?".into());
                let mut s = format!(
                    "{cm} {CONFLICT_MARKER}: conflicting versions of `{}` ({})\n",
                    name.escape_debug(),
                    ws.len()
                );
                for (i, w) in ws.iter().enumerate() {
                    if i > 0 {
                        s.push_str(&format!("\n{cm} =======\n"));
                    }
                    match &w.value {
                        Value::Body(b) => s.push_str(&crate::render_body_in(repo, b, lang)),
                        _ => {
                            s.push_str(&format!("{cm} (deleted by change {})", w.at.change.short()))
                        }
                    }
                }
                s.push_str(&format!("\n{cm} >>>>>>> tenun"));
                s
            }
            None => continue,
        };
        let name = repo.name(l).unwrap_or_else(|| "".into());
        match (&prev, gap.take()) {
            (_, Some(g)) => text.push_str(&g),
            (Some(p), None) => text.push_str(if crate::tight(p, &name) {
                "\n"
            } else {
                lang.sep
            }),
            (None, None) => {}
        }
        text.push_str(&part);
        prev = Some(name);
    }
    match gap {
        Some(g) => text.push_str(&g),
        None => text.push('\n'),
    }
    Rendered {
        bytes: text.into_bytes(),
        exec: Some(exec),
    }
}
