//! Source code <-> Tenun structural model, for every supported language.
//!
//! A file is split into definitions: each top-level statement becomes one,
//! and containers (classes, `impl` blocks, namespaces) are split further into
//! a header, one definition per member, and a footer, so concurrent edits to
//! different methods of one class merge cleanly. A definition's structural
//! hash ignores whitespace and comments, writes its own name as `SELF`, and
//! writes references to other definitions by permanent identity, so renames,
//! moves and reformatting never change what a definition *is*.
//!
//! Each language is a [`Lang`] spec (see `langs/`): its tree-sitter grammar
//! and a classifier that says which nodes are definitions and what they're
//! called. The language of a module is chosen by its file extension.
//!
//! Known limits: no scope analysis (a local that shadows a top-level name is
//! treated as a reference), references across modules are not tracked, and a
//! member's identity is its key (`Class.method`), so renaming a container
//! re-keys its members (they are matched back by structure when unchanged).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use tenun_core::enc::Writer;
use tenun_core::repo::{layout, Repo};
use tenun_core::{
    Body, CodeRef, DefKind, Field, Hash, Lineage, Op, RefTarget, Slot, Target, Value,
};
use tree_sitter::{Node, Parser};

pub mod docs;
mod langs;

pub use langs::*;

/// A language spec. Everything language-specific lives here.
pub struct Lang {
    /// Stable identifier (`python`, `typescript`, ...).
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// File extensions, without the dot.
    pub exts: &'static [&'static str],
    pub grammar: fn() -> tree_sitter::Language,
    /// Domain separator of the structural hash. Never change it for a shipped language.
    pub domain: &'static str,
    /// Line-comment prefix, used to render conflicts so files stay valid.
    pub comment: &'static str,
    /// Text between top-level definitions on export.
    pub sep: &'static str,
    /// Strict languages (Python, the v1 model) refuse files with syntax errors
    /// and join definitions with `sep`. Lenient ones keep unparseable
    /// statements as opaque definitions and keep the blank lines between
    /// definitions, so export is byte-exact.
    pub strict: bool,
    /// Classify a top-level statement or container member.
    pub item: for<'t> fn(Node<'t>, &str) -> Item<'t>,
    /// Leaf kinds whose text can name a definition (`identifier`, `type_identifier`, ...).
    pub ident: fn(&str) -> bool,
    /// Is this identifier node in a position that refers to a definition?
    /// (`x.name` and `f(name=...)` don't refer to a top-level `name`.)
    pub is_ref: fn(Node) -> bool,
    /// Kinds hashed as one token even though they have children.
    pub leaf: fn(&str) -> bool,
}

impl std::fmt::Debug for Lang {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id)
    }
}

/// How a statement or member is modelled.
pub struct Item<'t> {
    pub kind: DefKind,
    /// The node whose text is the definition's bindable name.
    pub name: Option<Node<'t>>,
    /// A stable key for definitions without a bindable name (`impl Foo`, `(T).String`).
    pub key: Option<String>,
    /// Split into header, members and footer: the members are this node's named children.
    pub members: Option<Node<'t>>,
}

impl<'t> Item<'t> {
    pub fn other() -> Item<'t> {
        Item {
            kind: DefKind::Other,
            name: None,
            key: None,
            members: None,
        }
    }
    pub fn of(kind: DefKind) -> Item<'t> {
        Item {
            kind,
            ..Item::other()
        }
    }
    pub fn named(kind: DefKind, name: Option<Node<'t>>) -> Item<'t> {
        Item {
            kind,
            name,
            ..Item::other()
        }
    }
    pub fn keyed(kind: DefKind, key: impl Into<String>) -> Item<'t> {
        Item {
            kind,
            key: Some(key.into()),
            ..Item::other()
        }
    }
    pub fn split(mut self, members: Option<Node<'t>>) -> Item<'t> {
        self.members = members;
        self
    }
}

/// Every supported language.
pub fn languages() -> &'static [&'static Lang] {
    langs::ALL
}

/// The language of a module path, by extension.
pub fn lang_for(path: &str) -> Option<&'static Lang> {
    let ext = path.rsplit_once('.')?.1;
    langs::ALL
        .iter()
        .copied()
        .find(|l| l.exts.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

/// Is this a path Tenun models structurally?
pub fn supported(path: &str) -> bool {
    lang_for(path).is_some()
}

thread_local! {
    static PARSERS: RefCell<HashMap<&'static str, Parser>> = RefCell::new(HashMap::new());
}

fn parse_tree(lang: &'static Lang, src: &str) -> Option<tree_sitter::Tree> {
    PARSERS.with(|ps| {
        let mut ps = ps.borrow_mut();
        let p = ps.entry(lang.id).or_insert_with(|| {
            let mut p = Parser::new();
            p.set_language(&(lang.grammar)()).expect("grammar");
            p
        });
        p.parse(src, None)
    })
}

/// One leaf of the normalized token stream: node kind plus its source span.
#[derive(Clone, Debug)]
struct Tok {
    kind: u16,
    span: (u32, u32),
}

/// A parsed definition, positions relative to `text`.
#[derive(Clone, Debug)]
pub struct Stmt {
    pub lang: &'static Lang,
    pub kind: DefKind,
    /// Binding name (functions, classes, simple assignments) or a stable key.
    pub name: String,
    pub has_name: bool,
    pub text: String,
    self_span: Option<(u32, u32)>,
    idents: Vec<(u32, u32)>,
    toks: Vec<Tok>,
}

#[derive(Debug)]
pub struct ParseError(pub String);

/// Key suffix of a container's footer: `Class.#end`.
const END: &str = "#end";

fn is_comment(kind: &str) -> bool {
    kind.contains("comment")
}

/// Split a module into definitions. Comments directly above a statement travel with it.
pub fn parse_module(lang: &'static Lang, src: &str) -> Result<Vec<Stmt>, ParseError> {
    if std::ptr::eq(lang, &TEXT) {
        return Ok(text_file(src));
    }
    let tree = parse_tree(lang, src).ok_or_else(|| ParseError("parse failed".into()))?;
    let root = tree.root_node();
    if lang.strict && root.has_error() {
        let mut c = root.walk();
        let bad = root
            .children(&mut c)
            .find(|n| n.has_error())
            .map(|n| n.start_position().row + 1);
        return Err(ParseError(format!(
            "syntax error near line {}",
            bad.unwrap_or(0)
        )));
    }
    let mut out = Vec::new();
    let covered = statements(lang, src, root, 0, "", &mut out);
    let tail = first_text(src, covered, src.len());
    if tail == src.len() && !lang.strict {
        // Whitespace after the last definition (`} ` then EOF) stays with it; export adds the final line break.
        let rest = src[covered..]
            .strip_suffix('\n')
            .map(|r| r.strip_suffix('\r').unwrap_or(r))
            .unwrap_or(&src[covered..]);
        if let Some(last) = out.last_mut().filter(|_| !rest.is_empty()) {
            last.text.push_str(rest);
        }
    } else if tail < src.len() {
        let text = src[gap_start(lang, src, covered, tail)..]
            .trim_end()
            .to_string();
        out.push(Stmt {
            lang,
            kind: DefKind::Other,
            name: "_trailing_comments".into(),
            has_name: false,
            text,
            self_span: None,
            idents: vec![],
            toks: vec![],
        });
    }
    // Keys built from source text (statement keys) must be valid names.
    for s in &mut out {
        if tenun_core::ident::valid_name(&s.name).is_err() {
            s.name = tenun_core::ident::safe_name(&s.name);
        }
    }
    dedup_keys(&mut out);
    Ok(out)
}

/// A plain-text file is one definition, hashed exactly (whitespace matters in YAML and Markdown).
fn text_file(src: &str) -> Vec<Stmt> {
    let text = src.trim_end_matches('\n');
    if text.trim().is_empty() {
        return vec![];
    }
    vec![Stmt {
        lang: &TEXT,
        kind: DefKind::Other,
        name: "_file".into(),
        has_name: false,
        text: text.to_string(),
        self_span: None,
        idents: vec![],
        toks: vec![],
    }]
}

/// Emit the named children of `parent` as definitions (members get `prefix`).
/// Every non-blank byte from `from` on belongs to some definition: comments
/// and stray tokens (`;`) above a statement travel with it, and a comment on
/// the same line as a statement's end stays with that statement. Returns
/// where the last definition ends.
fn statements(
    lang: &'static Lang,
    src: &str,
    parent: Node,
    from: usize,
    prefix: &str,
    out: &mut Vec<Stmt>,
) -> usize {
    let mut cursor = parent.walk();
    let mut covered = from;
    let mut plan: Vec<(Vec<Node>, usize, usize)> = Vec::new();
    for n in parent.named_children(&mut cursor) {
        if n.start_byte() < covered {
            continue;
        }
        let same_line = plan
            .last()
            .is_some_and(|l| l.2 == covered && !src[covered..n.start_byte()].contains('\n'));
        if is_comment(n.kind()) {
            if same_line {
                let last = plan.last_mut().unwrap();
                last.2 = trim_end_at(src, n.start_byte(), n.end_byte());
                covered = last.2;
            }
            continue;
        }
        // Some nodes (preprocessor lines) include their line break; it belongs to the gap.
        let end = trim_end_at(src, n.start_byte(), separators_after(src, n));
        // Lenient grammars split some lines (`;(function() {...})()`, error
        // recovery): a node starting on the line where the previous one ended joins it.
        if same_line && !lang.strict {
            let last = plan.last_mut().unwrap();
            last.0.push(n);
            last.2 = end;
        } else {
            plan.push((vec![n], gap_start(lang, src, covered, n.start_byte()), end));
        }
        covered = end;
    }
    for (ns, start, end) in plan {
        emit(lang, src, &ns, start, end, prefix, out);
    }
    covered
}

/// Where a definition that follows `src[covered..at]` starts. Lenient
/// languages partition the file: a definition starts where the previous one
/// ended, so it carries the line break and blank lines above it and export
/// is a plain concatenation. Strict ones start at their own line.
fn gap_start(lang: &Lang, src: &str, covered: usize, at: usize) -> usize {
    if lang.strict {
        line_start(src, first_text(src, covered, at))
    } else {
        covered
    }
}

/// `b` moved back over trailing whitespace, keeping a `\r` that ends the line (CRLF files).
fn trim_end_at(src: &str, a: usize, b: usize) -> usize {
    let t = a + src[a..b].trim_end().len();
    if src[t..].starts_with("\r\n") {
        t + 1
    } else {
        t
    }
}

/// The first non-whitespace byte in `src[a..b]`, else `b`.
fn first_text(src: &str, a: usize, b: usize) -> usize {
    src[a..b]
        .find(|c: char| !c.is_whitespace())
        .map_or(b, |i| a + i)
}

/// The end of `n` plus the unnamed tokens after it on the same line (`;`,
/// `,`), stopping before a closing bracket (the parent's last token).
fn separators_after(src: &str, n: Node) -> usize {
    let mut end = n.end_byte();
    let mut sib = n.next_sibling();
    while let Some(x) = sib {
        if x.is_named()
            || x.is_extra()
            || src[end..x.start_byte()].contains('\n')
            || (x.next_sibling().is_none() && n.parent().is_some_and(|p| p.parent().is_some()))
        {
            break;
        }
        end = x.end_byte();
        sib = x.next_sibling();
    }
    end
}

/// The end of a container body's opening tokens (`{`), before its first named child.
fn opening_end(body: Node) -> usize {
    let mut c = body.walk();
    let end = body
        .children(&mut c)
        .take_while(|x| !x.is_named())
        .last()
        .map_or(body.start_byte(), |x| x.end_byte());
    end
}

/// The start of `at`'s line if only spaces or tabs precede it there (keeps
/// member indentation). Scans back over the indentation only, so minified
/// one-line files stay linear.
fn line_start(src: &str, at: usize) -> usize {
    let b = src.as_bytes();
    let mut i = at;
    while i > 0 && matches!(b[i - 1], b' ' | b'\t') {
        i -= 1;
    }
    if i == 0 || b[i - 1] == b'\n' {
        i
    } else {
        at
    }
}

/// Emit one definition made of the nodes `ns` (usually one), spanning `src[start..end]`.
fn emit(
    lang: &'static Lang,
    src: &str,
    ns: &[Node],
    start: usize,
    end: usize,
    prefix: &str,
    out: &mut Vec<Stmt>,
) {
    let end = trim_end_at(src, start, end).max(start);
    let real: Vec<Node> = ns
        .iter()
        .copied()
        .filter(|x| x.kind() != "empty_statement")
        .collect();
    let n = real.first().copied().unwrap_or(ns[0]);
    // A line holding several statements (`a(); b();`) is keyed by content.
    let it = if ns.iter().any(|x| x.is_error()) || real.len() > 1 {
        Item::other()
    } else {
        (lang.item)(n, src)
    };
    // An error inside a container makes only the member holding it opaque;
    // an error anywhere else makes the whole definition opaque.
    let it = if !lang.strict && n.has_error() && it.members.is_none() {
        Item::other()
    } else {
        it
    };
    let label = it
        .name
        .map(|nn| src[nn.byte_range()].to_string())
        .or(it.key.clone());
    // Containers with at least one member are split; others are atomic.
    if let (Some(body), Some(label)) = (it.members, label.as_ref()) {
        let mut c = body.walk();
        let has_member = body.named_children(&mut c).any(|m| !is_comment(m.kind()));
        if has_member {
            let open = opening_end(body).max(start);
            let head_end = trim_end_at(src, start, line_start(src, first_text(src, open, end)));
            let mut head = piece(lang, src, ns, start, head_end, it.kind);
            head.name = format!("{prefix}{label}");
            if let Some(nn) = it.name.filter(|_| prefix.is_empty()) {
                head.has_name = true;
                head.self_span = Some((
                    (nn.start_byte() - start) as u32,
                    (nn.end_byte() - start) as u32,
                ));
            }
            out.push(head);
            let inner = format!("{prefix}{label}.");
            let covered = statements(lang, src, body, head_end, &inner, out);
            // Indentation-delimited containers (Scala 3, Ruby without `end`) have no footer.
            if first_text(src, covered, end) < end {
                let foot_from = gap_start(lang, src, covered, first_text(src, covered, end));
                let mut foot = piece(lang, src, ns, foot_from, end, DefKind::Other);
                foot.name = format!("{inner}{END}");
                out.push(foot);
            }
            return;
        }
    }
    let mut s = piece(lang, src, ns, start, end, it.kind);
    match (it.name, label) {
        (Some(nn), Some(label)) if prefix.is_empty() => {
            s.name = label;
            s.has_name = true;
            s.self_span = Some((
                (nn.start_byte() - start) as u32,
                (nn.end_byte() - start) as u32,
            ));
        }
        (_, Some(label)) => s.name = format!("{prefix}{label}"),
        (_, None) => {
            // Unnamed statements are keyed by their normalized content.
            let key = Hash::of(normalized_text(&s.text).as_bytes());
            let p = if it.kind == DefKind::Import {
                "_import_"
            } else {
                "_stmt_"
            };
            s.name = format!("{prefix}{p}{}", key.short());
        }
    }
    out.push(s);
}

/// The definition for `src[a..b]`, hashing the tokens of `ns` inside that range.
fn piece(lang: &'static Lang, src: &str, ns: &[Node], a: usize, b: usize, kind: DefKind) -> Stmt {
    let text = src[a..b].to_string();
    let rel = |x: usize, y: usize| ((x - a) as u32, (y - a) as u32);
    let mut toks = Vec::new();
    let mut idents = Vec::new();
    for n in ns {
        collect(lang, *n, (a, b), &mut toks, &mut idents, &rel);
    }
    Stmt {
        lang,
        kind,
        name: String::new(),
        has_name: false,
        text,
        self_span: None,
        idents,
        toks,
    }
}

/// Duplicate keys (overloads, several `impl Foo` blocks) get `#2`, `#3`... in file order.
fn dedup_keys(v: &mut [Stmt]) {
    let mut seen: HashMap<String, u32> = HashMap::new();
    for s in v.iter_mut() {
        let n = seen.entry(s.name.clone()).or_insert(0);
        *n += 1;
        if *n > 1 && !s.has_name {
            s.name = format!("{}#{n}", s.name);
        }
    }
}

fn normalized_text(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collect(
    lang: &Lang,
    n: Node,
    range: (usize, usize),
    toks: &mut Vec<Tok>,
    idents: &mut Vec<(u32, u32)>,
    rel: &dyn Fn(usize, usize) -> (u32, u32),
) {
    if is_comment(n.kind()) || n.end_byte() <= range.0 || n.start_byte() >= range.1 {
        return;
    }
    if n.child_count() == 0 || (lang.leaf)(n.kind()) {
        if n.start_byte() < range.0 || n.end_byte() > range.1 {
            return;
        }
        let span = rel(n.start_byte(), n.end_byte());
        toks.push(Tok {
            kind: n.kind_id(),
            span,
        });
        if (lang.ident)(n.kind()) && (lang.is_ref)(n) {
            idents.push(span);
        }
        return;
    }
    let mut c = n.walk();
    for ch in n.children(&mut c) {
        collect(lang, ch, range, toks, idents, rel);
    }
}

/// Build the Tenun body: references resolved through `resolve`, structural hash computed.
pub fn to_body(s: &Stmt, resolve: &dyn Fn(&str) -> Option<RefTarget>) -> Body {
    let mut refs = Vec::new();
    let mut ref_at: HashMap<u32, RefTarget> = HashMap::new();
    if let Some((a, b)) = s.self_span {
        refs.push(CodeRef {
            target: RefTarget::SelfDef,
            start: a,
            end: b,
        });
        ref_at.insert(a, RefTarget::SelfDef);
    }
    for &(a, b) in &s.idents {
        if Some((a, b)) == s.self_span {
            continue;
        }
        let name = &s.text[a as usize..b as usize];
        if s.has_name && name == s.name {
            refs.push(CodeRef {
                target: RefTarget::SelfDef,
                start: a,
                end: b,
            }); // recursion
            ref_at.insert(a, RefTarget::SelfDef);
        } else if let Some(t) = resolve(name) {
            refs.push(CodeRef {
                target: t,
                start: a,
                end: b,
            });
            ref_at.insert(a, t);
        }
    }
    refs.sort_by_key(|r| r.start);
    // A compound name (`namespace A.B`) contains identifiers; keep only the outer reference.
    let mut end = 0;
    refs.retain(|r| {
        let keep = r.start >= end;
        if keep {
            end = r.end;
        } else {
            ref_at.remove(&r.start);
        }
        keep
    });
    let mut w = Writer::with_capacity(s.toks.len() * 6);
    w.u8(s.kind as u8);
    for t in &s.toks {
        w.var(t.kind as u64);
        match ref_at.get(&t.span.0) {
            Some(RefTarget::SelfDef) => w.u8(b'S'),
            Some(RefTarget::Local(i)) => {
                w.u8(b'L');
                w.var(*i as u64)
            }
            Some(RefTarget::Def(l)) => {
                w.u8(b'D');
                w.hash(&l.change);
                w.var(l.op as u64);
            }
            None => {
                w.u8(b'T');
                w.str(&s.text[t.span.0 as usize..t.span.1 as usize]);
            }
        }
    }
    if std::ptr::eq(s.lang, &TEXT) {
        w.str(&s.text);
    } else if s.toks.is_empty() {
        w.str(&normalized_text(&s.text)); // comment-only blocks
    }
    let content = Hash::keyed(s.lang.domain, &w.buf);
    Body {
        kind: s.kind,
        text: s.text.clone(),
        refs,
        content,
    }
}

/// Parse a single definition's source (used by agents writing a new body).
/// In lenient languages, text that isn't one top-level statement (a class
/// member on its own, say) is kept as one opaque definition.
pub fn parse_def(lang: &'static Lang, text: &str) -> Result<Stmt, ParseError> {
    let mut v = parse_module(lang, text)?;
    if v.len() == 1 && !v[0].text.is_empty() {
        return Ok(v.pop().unwrap());
    }
    if lang.strict {
        return Err(ParseError(format!(
            "expected one top-level statement, got {}",
            v.len()
        )));
    }
    let key = Hash::of(normalized_text(text).as_bytes());
    Ok(Stmt {
        lang,
        kind: DefKind::Other,
        name: format!("_stmt_{}", key.short()),
        has_name: false,
        text: text.to_string(),
        self_span: None,
        idents: vec![],
        toks: vec![],
    })
}

// ------------------------------------------------------------------ import

pub fn order_key(i: usize) -> Arc<str> {
    format!("{:08}", (i + 1) * 1024).into()
}

/// Current definitions of `module` with their names, in file order.
pub fn module_defs(repo: &Repo, module: &str) -> Vec<(Lineage, Arc<str>, Arc<str>)> {
    let lay = tenun_core::repo::layout_shared(repo);
    lay.get(module)
        .map(|v| {
            v.iter()
                .filter_map(|(order, l)| Some((*l, repo.name(l)?, order.clone())))
                .collect()
        })
        .unwrap_or_default()
}

pub fn current_body(repo: &Repo, l: &Lineage) -> Option<Arc<Body>> {
    match repo.slot(l, Field::Body)? {
        Slot::Resolved(w) => match w.value {
            Value::Body(b) => Some(b),
            _ => None,
        },
        Slot::Conflict(ws) => ws.into_iter().find_map(|w| match w.value {
            Value::Body(b) => Some(b),
            _ => None,
        }),
    }
}

/// What one import of several modules knows about the others: definitions
/// renamed in the same commit (lineage -> new name), so a caller in another
/// file resolves to the renamed definition under its old or its new name.
#[derive(Default, Clone, Debug)]
pub struct Cross {
    pub renames: HashMap<Lineage, Arc<str>>,
    /// Store new cross-module references even when the text is unchanged
    /// (see [`link_ops`]). Off by default, so bodies stored before
    /// cross-module references existed are not rewritten by every commit.
    pub strict: bool,
}

/// Body writes that add cross-module references to the definitions in `only`
/// (ones a commit just wrote), when the text is the same. A commit creates
/// every module's change against the same state, so a caller added in the
/// same commit as the module it imports from is linked by this follow-up.
pub fn link_ops(
    repo: &Repo,
    module: &str,
    src: &str,
    only: &std::collections::HashSet<Lineage>,
) -> Result<Vec<Op>, ParseError> {
    if docs::code_lang(module).is_none() {
        return Ok(vec![]);
    }
    let ctx = Cross {
        strict: true,
        ..Cross::default()
    };
    let ops = import_module_with(repo, module, src, &ctx)?;
    let linked: Vec<Op> = ops
        .into_iter()
        .filter(|op| {
            matches!(op, Op::Set { target: Target::Def(l), field: Field::Body, value: Value::Body(b), .. }
                if only.contains(l) && b.refs.iter().any(|r| matches!(r.target, RefTarget::Def(_))))
        })
        .collect();
    // Only text-identical rewrites (reference targets only).
    Ok(linked
        .into_iter()
        .filter(|op| match op {
            Op::Set {
                target: Target::Def(l),
                value: Value::Body(b),
                ..
            } => current_body(repo, l).is_some_and(|c| render_body(repo, &c) == b.text),
            _ => false,
        })
        .collect())
}

/// File stem and parent folder name of a module path (`src/money.ts` ->
/// `money`, `src`), the words an import statement names it by.
fn path_words(m: &str) -> (&str, &str) {
    let mut parts = m.rsplit('/');
    let file = parts.next().unwrap_or(m);
    let stem = file.split('.').next().unwrap_or(file);
    (stem, parts.next().unwrap_or(""))
}

fn is_word_in(text: &str, w: &str) -> bool {
    !w.is_empty()
        && text.match_indices(w).any(|(i, _)| {
            let before = text[..i].chars().next_back();
            let after = text[i + w.len()..].chars().next();
            let edge = |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            edge(before) && edge(after)
        })
}

/// Cross-module references: identifiers named in this module's import
/// statements that are top-level definitions of exactly one other module the
/// statement names (by file stem, or folder for `index`/`mod`/`__init__`).
/// Uses of those names anywhere in the module then reference that definition,
/// so renaming it carries the callers in this file too.
fn cross_refs(repo: &Repo, module: &str, stmts: &[Stmt], ctx: &Cross) -> HashMap<String, Lineage> {
    let local: std::collections::HashSet<&str> = stmts
        .iter()
        .filter(|s| s.has_name)
        .map(|s| s.name.as_str())
        .collect();
    let mut wanted: HashMap<&str, Vec<&Stmt>> = HashMap::new();
    for s in stmts.iter().filter(|s| s.kind == DefKind::Import) {
        for &(a, b) in &s.idents {
            let n = &s.text[a as usize..b as usize];
            if !local.contains(n) {
                wanted.entry(n).or_default().push(s);
            }
        }
    }
    if wanted.is_empty() {
        return HashMap::new();
    }
    let mut by_name: HashMap<&str, Vec<(Arc<str>, Lineage)>> = HashMap::new();
    for (m2, defs) in tenun_core::repo::layout_shared(repo).iter() {
        if &**m2 == module || docs::code_lang(m2).is_none() {
            continue;
        }
        for (_, l) in defs {
            if current_body(repo, l).is_none_or(|b| b.kind.is_exact()) {
                continue; // layout or non-code
            }
            let names = [repo.name(l), ctx.renames.get(l).cloned()];
            for n in names.into_iter().flatten() {
                if let Some((k, _)) = wanted.get_key_value(&*n) {
                    by_name.entry(k).or_default().push((m2.clone(), *l));
                }
            }
        }
    }
    let mut out = HashMap::new();
    for (n, sts) in wanted {
        let Some(cands) = by_name.get(n) else {
            continue;
        };
        let mut hits: Vec<Lineage> = cands
            .iter()
            .filter(|(m2, _)| {
                let (stem, dir) = path_words(m2);
                let word = if matches!(stem, "index" | "mod" | "__init__" | "lib") {
                    dir
                } else {
                    stem
                };
                sts.iter().any(|s| is_word_in(&s.text, word))
            })
            .map(|(_, l)| *l)
            .collect();
        hits.sort();
        hits.dedup();
        if let [one] = hits.as_slice() {
            out.insert(n.to_string(), *one);
        }
    }
    out
}

/// Diff a module's new source against the repo and produce the ops that
/// bring the repo to it: edits, renames (detected structurally), moves,
/// additions and deletions.
pub fn import_module(repo: &Repo, module: &str, src: &str) -> Result<Vec<Op>, ParseError> {
    import_module_with(repo, module, src, &Cross::default())
}

/// [`import_module`], knowing the other modules' renames in the same commit.
pub fn import_module_with(
    repo: &Repo,
    module: &str,
    src: &str,
    ctx: &Cross,
) -> Result<Vec<Op>, ParseError> {
    // Markdown is versioned by section, files without a grammar whole (`docs`).
    let Some(lang) = docs::code_lang(module) else {
        return Ok(docs::import_doc(repo, module, &docs::FileData::new(src)));
    };
    let stmts = parse_module(lang, src)?;
    // Layout definitions (exact spacing, the executable marker) are kept by `docs::import_code`.
    let existing: Vec<_> = module_defs(repo, module)
        .into_iter()
        .filter(|(l, _, _)| !docs::is_layout(repo, l))
        .collect();
    let cross = cross_refs(repo, module, &stmts, ctx);
    let cross_of = |n: &str| cross.get(n).map(|l| RefTarget::Def(*l));
    // A name bound more than once (`def f` then `f = wrap(f)`) is matched in file order.
    let mut by_name: HashMap<&str, Vec<Lineage>> = HashMap::new();
    for (l, n, _) in &existing {
        by_name.entry(&**n).or_default().push(*l);
    }

    // 1. Match by name.
    #[derive(Clone, Copy)]
    enum M {
        Old(Lineage),
        New,
    }
    let mut matched: Vec<M> = Vec::with_capacity(stmts.len());
    let mut used: HashMap<Lineage, ()> = HashMap::new();
    for s in &stmts {
        match by_name
            .get(s.name.as_str())
            .and_then(|ls| ls.iter().find(|l| !used.contains_key(*l)))
        {
            Some(l) => {
                used.insert(*l, ());
                matched.push(M::Old(*l));
            }
            None => matched.push(M::New),
        }
    }
    // 2. Unmatched statements whose structure equals an unmatched old def are
    //    renames (including members re-keyed by a container rename).
    let local_old = |n: &str| {
        by_name
            .get(n)
            .and_then(|ls| ls.first())
            .map(|l| RefTarget::Def(*l))
    };
    let old_resolve = |n: &str| local_old(n).or_else(|| cross_of(n));
    // Keyed by the stored structural hash, and by the hash of the stored text
    // re-read the way the new statements are (references created in the same
    // change as the definition were stored as local, now they are absolute).
    let mut unmatched_old: HashMap<Hash, Lineage> = HashMap::new();
    for (l, _, _) in existing.iter().filter(|(l, _, _)| !used.contains_key(l)) {
        let Some(b) = current_body(repo, l) else {
            continue;
        };
        if let Ok(st) = parse_def(lang, &render_body(repo, &b)) {
            unmatched_old
                .entry(to_body(&st, &old_resolve).content)
                .or_insert(*l);
        }
        unmatched_old.entry(b.content).or_insert(*l);
    }
    for (i, s) in stmts.iter().enumerate() {
        if matches!(matched[i], M::New) {
            // With cross-module references, or as stored before they existed.
            let hit = unmatched_old
                .get(&to_body(s, &old_resolve).content)
                .or_else(|| unmatched_old.get(&to_body(s, &local_old).content));
            if let Some(l) = hit {
                if !used.contains_key(l) {
                    used.insert(*l, ());
                    matched[i] = M::Old(*l);
                }
            }
        }
    }

    // 3. Assign op slots for creates so new defs can reference each other.
    let mut ops: Vec<Op> = Vec::new();
    let mut local_of: Vec<Option<u16>> = vec![None; stmts.len()];
    for (i, m) in matched.iter().enumerate() {
        if matches!(m, M::New) {
            local_of[i] = Some(ops.len() as u16);
            ops.push(Op::Create);
        }
    }
    let mut targets: HashMap<&str, RefTarget> = HashMap::new();
    for (i, s) in stmts.iter().enumerate() {
        if !s.has_name {
            continue;
        }
        let t = match matched[i] {
            M::Old(l) => RefTarget::Def(l),
            M::New => RefTarget::Local(local_of[i].unwrap()),
        };
        targets.entry(&s.name).or_insert(t);
    }
    let resolve = |n: &str| targets.get(n).copied().or_else(|| cross_of(n));

    // Names as they will be after this import (so a rename doesn't look like
    // an edit to every caller).
    let renamed: HashMap<Lineage, Arc<str>> = stmts
        .iter()
        .zip(&matched)
        .filter_map(|(s, m)| match m {
            M::Old(l) if s.has_name => Some((*l, Arc::from(s.name.as_str()))),
            _ => None,
        })
        .collect();
    let new_name = |l: &Lineage| renamed.get(l).cloned();
    let renamed_anywhere = |l: &Lineage| renamed.get(l).or_else(|| ctx.renames.get(l)).cloned();
    let old_order: HashMap<Lineage, Arc<str>> =
        existing.iter().map(|(l, _, o)| (*l, o.clone())).collect();
    let old_name: HashMap<Lineage, Arc<str>> =
        existing.iter().map(|(l, n, _)| (*l, n.clone())).collect();
    for (i, s) in stmts.iter().enumerate() {
        let body = to_body(s, &resolve);
        let loc = Value::Loc {
            module: module.into(),
            order: order_key(i),
        };
        let name = Value::Name(s.name.as_str().into());
        match matched[i] {
            M::New => {
                let t = Target::Local(local_of[i].unwrap());
                ops.push(Op::Set {
                    target: t,
                    field: Field::Body,
                    value: Value::Body(Arc::new(body)),
                    base: vec![],
                });
                ops.push(Op::Set {
                    target: t,
                    field: Field::Name,
                    value: name,
                    base: vec![],
                });
                ops.push(Op::Set {
                    target: t,
                    field: Field::Loc,
                    value: loc,
                    base: vec![],
                });
            }
            M::Old(l) => {
                let t = Target::Def(l);
                let cur = current_body(repo, &l);
                let conflicted = matches!(repo.slot(&l, Field::Body), Some(Slot::Conflict(_)));
                // Unchanged if it reads the same under the names before this
                // commit, or after the renames it makes in other files.
                if conflicted
                    || cur.as_ref().is_none_or(|b| {
                        !same_body(repo, b, &body, l, &new_name, ctx.strict)
                            && !same_body(repo, b, &body, l, &renamed_anywhere, ctx.strict)
                    })
                {
                    ops.push(Op::Set {
                        target: t,
                        field: Field::Body,
                        value: Value::Body(Arc::new(body)),
                        base: repo.frontier(&l, Field::Body),
                    });
                }
                // Unnamed statements are keyed by their text; a key that changed
                // only because a referenced name was renamed is not a rename.
                let keyed = |n: &str| n.contains("_stmt_") || n.contains("_import_");
                let only_key =
                    !s.has_name && keyed(&s.name) && old_name.get(&l).is_some_and(|n| keyed(n));
                if !only_key && old_name.get(&l).map(|n| &**n) != Some(s.name.as_str()) {
                    ops.push(Op::Set {
                        target: t,
                        field: Field::Name,
                        value: name,
                        base: repo.frontier(&l, Field::Name),
                    });
                }
                if old_order.get(&l).map(|o| &**o) != Some(&*order_key(i)) {
                    ops.push(Op::Set {
                        target: t,
                        field: Field::Loc,
                        value: loc,
                        base: repo.frontier(&l, Field::Loc),
                    });
                }
            }
        }
    }
    // 4. Old defs that disappeared are deleted.
    for (l, _, _) in &existing {
        if !used.contains_key(l) {
            ops.push(Op::Set {
                target: Target::Def(*l),
                field: Field::Body,
                value: Value::Tombstone,
                base: repo.frontier(l, Field::Body),
            });
        }
    }
    Ok(ops)
}

/// Exact equality between a stored body and freshly parsed source: same
/// rendered text and same reference targets.
fn same_body(
    repo: &Repo,
    cur: &Body,
    new: &Body,
    me: Lineage,
    names: &dyn Fn(&Lineage) -> Option<Arc<str>>,
    strict: bool,
) -> bool {
    let norm = |t: RefTarget| match t {
        RefTarget::SelfDef => Some(me),
        RefTarget::Def(l) => Some(l),
        RefTarget::Local(_) => None,
    };
    if render_body_with(cur, &|l| names(l).or_else(|| repo.name(l))) != new.text {
        return false;
    }
    if cur.refs.len() == new.refs.len()
        && cur
            .refs
            .iter()
            .zip(&new.refs)
            .all(|(a, b)| norm(a.target).is_some() && norm(a.target) == norm(b.target))
    {
        return true;
    }
    if strict {
        return false;
    }
    // A body stored before cross-module references existed: the same, as
    // long as the only new references point to other modules' definitions.
    let mine: HashMap<u32, Option<Lineage>> =
        cur.refs.iter().map(|r| (r.start, norm(r.target))).collect();
    cur.refs.iter().all(|a| {
        norm(a.target).is_some()
            && new
                .refs
                .iter()
                .any(|b| b.start == a.start && norm(b.target) == norm(a.target))
    }) && new.refs.iter().all(|b| match mine.get(&b.start) {
        Some(t) => *t == norm(b.target),
        None => matches!(b.target, RefTarget::Def(_)),
    })
}

/// Marker (after the language's comment prefix) written into files that contain an unresolved conflict.
pub const CONFLICT_MARKER: &str = "<<<<<<< tenun";

/// The marker written before the rename from Weft. Still recognised, so a file
/// checked out with an old conflict is not committed with the markers in it.
pub const LEGACY_CONFLICT_MARKER: &str = "<<<<<<< weft";

/// Does this file still contain an unresolved Tenun conflict?
pub fn has_conflict(src: &str) -> bool {
    src.contains(CONFLICT_MARKER) || src.contains(LEGACY_CONFLICT_MARKER)
}

/// Ops per module from [`import_tree`], plus the modules skipped for conflict markers.
pub type TreeImport = (Vec<(String, Vec<Op>)>, Vec<String>);

/// Diff a whole tree of source files against the repo. Modules the repo knows
/// that are absent from `files` are deleted. Files still containing conflict
/// markers are skipped and reported in the second return value.
pub fn import_tree(
    repo: &Repo,
    files: &BTreeMap<String, String>,
) -> Result<TreeImport, (String, ParseError)> {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for (m, src) in files {
        if !supported(m) || !tenun_core::path::is_valid(m) {
            continue;
        }
        if has_conflict(src) {
            skipped.push(m.clone());
            continue;
        }
        let ops = import_module(repo, m, src).map_err(|e| (m.clone(), e))?;
        if !ops.is_empty() {
            out.push((m.clone(), ops));
        }
    }
    for m in layout(repo)
        .keys()
        .filter(|m| supported(m) && !files.contains_key(&***m))
    {
        let ops = import_module(repo, m, "").expect("empty module parses");
        if !ops.is_empty() {
            out.push((m.to_string(), ops));
        }
    }
    Ok((out, skipped))
}

// ------------------------------------------------------------------ export

/// Render a body's text with references rewritten to their targets' current names.
pub fn render_body(repo: &Repo, b: &Body) -> String {
    render_body_with(b, &|l| repo.name(l))
}

/// [`render_body`] for a body of a module in `lang`: a reference is rewritten
/// only to a name that is an identifier in that language ([`valid_ident`]).
pub fn render_body_in(repo: &Repo, b: &Body, lang: &Lang) -> String {
    render_body_checked(b, &|l| repo.name(l), &|n| valid_ident(lang, n))
}

/// Can `name` be written at a reference in `lang`? One identifier token
/// ([`tenun_core::ident::is_identifier`]), narrowed per language: `$` only
/// in JavaScript, TypeScript and Java; a trailing `?` / `!` only in Ruby.
pub fn valid_ident(lang: &Lang, name: &str) -> bool {
    if !tenun_core::ident::is_identifier(name) {
        return false;
    }
    let dollar = matches!(lang.id, "javascript" | "typescript" | "tsx" | "java");
    let bang = lang.id == "ruby";
    (dollar || !name.contains('$'))
        && (bang || !name.ends_with(['?', '!']))
        && !keywords(lang.id).contains(&name)
}

/// Reserved words (and a few dangerous built-ins) a definition may not be
/// renamed to (review 2 round 3, R3-L4): a reference rewritten to one
/// would change what the code means.
fn keywords(lang: &str) -> &'static [&'static str] {
    match lang {
        "python" => &[
            "False",
            "None",
            "True",
            "and",
            "as",
            "assert",
            "async",
            "await",
            "break",
            "class",
            "continue",
            "def",
            "del",
            "elif",
            "else",
            "except",
            "finally",
            "for",
            "from",
            "global",
            "if",
            "import",
            "in",
            "is",
            "lambda",
            "nonlocal",
            "not",
            "or",
            "pass",
            "raise",
            "return",
            "try",
            "while",
            "with",
            "yield",
            "eval",
            "exec",
            "__import__",
            "print",
            "open",
            "getattr",
            "setattr",
            "compile",
        ],
        "javascript" | "typescript" | "tsx" => &[
            "break",
            "case",
            "catch",
            "class",
            "const",
            "continue",
            "debugger",
            "default",
            "delete",
            "do",
            "else",
            "enum",
            "export",
            "extends",
            "false",
            "finally",
            "for",
            "function",
            "if",
            "import",
            "in",
            "instanceof",
            "new",
            "null",
            "return",
            "super",
            "switch",
            "this",
            "throw",
            "true",
            "try",
            "typeof",
            "var",
            "void",
            "while",
            "with",
            "yield",
            "let",
            "static",
            "implements",
            "interface",
            "package",
            "private",
            "protected",
            "public",
            "await",
            "async",
            "eval",
            "arguments",
            "undefined",
            "require",
            "Function",
        ],
        "java" => &[
            "abstract",
            "assert",
            "boolean",
            "break",
            "byte",
            "case",
            "catch",
            "char",
            "class",
            "const",
            "continue",
            "default",
            "do",
            "double",
            "else",
            "enum",
            "extends",
            "final",
            "finally",
            "float",
            "for",
            "goto",
            "if",
            "implements",
            "import",
            "instanceof",
            "int",
            "interface",
            "long",
            "native",
            "new",
            "package",
            "private",
            "protected",
            "public",
            "return",
            "short",
            "static",
            "strictfp",
            "super",
            "switch",
            "synchronized",
            "this",
            "throw",
            "throws",
            "transient",
            "try",
            "void",
            "volatile",
            "while",
            "true",
            "false",
            "null",
            "var",
            "record",
            "yield",
        ],
        "go" => &[
            "break",
            "case",
            "chan",
            "const",
            "continue",
            "default",
            "defer",
            "else",
            "fallthrough",
            "for",
            "func",
            "go",
            "goto",
            "if",
            "import",
            "interface",
            "map",
            "package",
            "range",
            "return",
            "select",
            "struct",
            "switch",
            "type",
            "var",
            "nil",
            "true",
            "false",
            "iota",
            "panic",
            "recover",
            "make",
            "new",
            "len",
            "cap",
            "append",
        ],
        "rust" => &[
            "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
            "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
            "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super",
            "trait", "true", "type", "unsafe", "use", "where", "while", "abstract", "become",
            "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
            "yield", "try", "union",
        ],
        "c" | "cpp" => &[
            "auto",
            "break",
            "case",
            "char",
            "const",
            "continue",
            "default",
            "do",
            "double",
            "else",
            "enum",
            "extern",
            "float",
            "for",
            "goto",
            "if",
            "inline",
            "int",
            "long",
            "register",
            "restrict",
            "return",
            "short",
            "signed",
            "sizeof",
            "static",
            "struct",
            "switch",
            "typedef",
            "union",
            "unsigned",
            "void",
            "volatile",
            "while",
            "class",
            "namespace",
            "new",
            "delete",
            "template",
            "this",
            "throw",
            "try",
            "catch",
            "public",
            "private",
            "protected",
            "virtual",
            "operator",
            "friend",
            "using",
            "true",
            "false",
            "nullptr",
            "bool",
            "system",
            "exec",
        ],
        "csharp" => &[
            "abstract",
            "as",
            "base",
            "bool",
            "break",
            "byte",
            "case",
            "catch",
            "char",
            "checked",
            "class",
            "const",
            "continue",
            "decimal",
            "default",
            "delegate",
            "do",
            "double",
            "else",
            "enum",
            "event",
            "explicit",
            "extern",
            "false",
            "finally",
            "fixed",
            "float",
            "for",
            "foreach",
            "goto",
            "if",
            "implicit",
            "in",
            "int",
            "interface",
            "internal",
            "is",
            "lock",
            "long",
            "namespace",
            "new",
            "null",
            "object",
            "operator",
            "out",
            "override",
            "params",
            "private",
            "protected",
            "public",
            "readonly",
            "ref",
            "return",
            "sbyte",
            "sealed",
            "short",
            "sizeof",
            "stackalloc",
            "static",
            "string",
            "struct",
            "switch",
            "this",
            "throw",
            "true",
            "try",
            "typeof",
            "uint",
            "ulong",
            "unchecked",
            "unsafe",
            "ushort",
            "using",
            "virtual",
            "void",
            "volatile",
            "while",
        ],
        "kotlin" => &[
            "as",
            "break",
            "class",
            "continue",
            "do",
            "else",
            "false",
            "for",
            "fun",
            "if",
            "in",
            "interface",
            "is",
            "null",
            "object",
            "package",
            "return",
            "super",
            "this",
            "throw",
            "true",
            "try",
            "typealias",
            "typeof",
            "val",
            "var",
            "when",
            "while",
        ],
        "swift" => &[
            "associatedtype",
            "class",
            "deinit",
            "enum",
            "extension",
            "fileprivate",
            "func",
            "import",
            "init",
            "inout",
            "internal",
            "let",
            "open",
            "operator",
            "private",
            "protocol",
            "public",
            "rethrows",
            "static",
            "struct",
            "subscript",
            "typealias",
            "var",
            "break",
            "case",
            "continue",
            "default",
            "defer",
            "do",
            "else",
            "fallthrough",
            "for",
            "guard",
            "if",
            "in",
            "repeat",
            "return",
            "switch",
            "where",
            "while",
            "as",
            "catch",
            "false",
            "is",
            "nil",
            "self",
            "Self",
            "super",
            "throw",
            "throws",
            "true",
            "try",
        ],
        "scala" => &[
            "abstract",
            "case",
            "catch",
            "class",
            "def",
            "do",
            "else",
            "extends",
            "false",
            "final",
            "finally",
            "for",
            "forSome",
            "if",
            "implicit",
            "import",
            "lazy",
            "match",
            "new",
            "null",
            "object",
            "override",
            "package",
            "private",
            "protected",
            "return",
            "sealed",
            "super",
            "this",
            "throw",
            "trait",
            "try",
            "true",
            "type",
            "val",
            "var",
            "while",
            "with",
            "yield",
            "given",
            "using",
            "enum",
            "then",
            "export",
        ],
        "php" => &[
            "abstract",
            "and",
            "array",
            "as",
            "break",
            "callable",
            "case",
            "catch",
            "class",
            "clone",
            "const",
            "continue",
            "declare",
            "default",
            "do",
            "echo",
            "else",
            "elseif",
            "empty",
            "enddeclare",
            "endfor",
            "endforeach",
            "endif",
            "endswitch",
            "endwhile",
            "eval",
            "exit",
            "extends",
            "final",
            "finally",
            "fn",
            "for",
            "foreach",
            "function",
            "global",
            "goto",
            "if",
            "implements",
            "include",
            "include_once",
            "instanceof",
            "insteadof",
            "interface",
            "isset",
            "list",
            "match",
            "namespace",
            "new",
            "or",
            "print",
            "private",
            "protected",
            "public",
            "readonly",
            "require",
            "require_once",
            "return",
            "static",
            "switch",
            "throw",
            "trait",
            "try",
            "unset",
            "use",
            "var",
            "while",
            "xor",
            "yield",
            "system",
            "exec",
            "shell_exec",
            "passthru",
        ],
        "ruby" => &[
            "BEGIN",
            "END",
            "alias",
            "and",
            "begin",
            "break",
            "case",
            "class",
            "def",
            "defined?",
            "do",
            "else",
            "elsif",
            "end",
            "ensure",
            "false",
            "for",
            "if",
            "in",
            "module",
            "next",
            "nil",
            "not",
            "or",
            "redo",
            "rescue",
            "retry",
            "return",
            "self",
            "super",
            "then",
            "true",
            "undef",
            "unless",
            "until",
            "when",
            "while",
            "yield",
            "eval",
            "system",
            "exec",
            "send",
            "instance_eval",
            "class_eval",
        ],
        _ => &[],
    }
}

/// Render with `name_of`. A name that is not an identifier
/// ([`tenun_core::ident::is_identifier`]) is never written: the reference
/// keeps its stored text (review 2, finding C1: a rename must not inject code
/// into the modules that reference the definition).
pub fn render_body_with(b: &Body, name_of: &dyn Fn(&Lineage) -> Option<Arc<str>>) -> String {
    render_body_checked(b, name_of, &tenun_core::ident::is_identifier)
}

fn render_body_checked(
    b: &Body,
    name_of: &dyn Fn(&Lineage) -> Option<Arc<str>>,
    ok: &dyn Fn(&str) -> bool,
) -> String {
    let mut out = String::with_capacity(b.text.len() + 16);
    let mut pos = 0usize;
    for r in &b.refs {
        let (a, e) = (r.start as usize, r.end as usize);
        out.push_str(&b.text[pos..a]);
        let cur = match r.target {
            RefTarget::Def(l) => name_of(&l),
            _ => None,
        };
        match cur {
            Some(n) if ok(&n) => out.push_str(&n),
            _ => out.push_str(&b.text[a..e]),
        }
        pos = e;
    }
    out.push_str(&b.text[pos..]);
    out
}

/// Render every text module (code, Markdown, other text) exactly as checkout
/// writes it. Conflicts in code are rendered as commented alternatives so files
/// stay valid source. Binary files are left out (see [`docs::render_files`]).
pub fn render_all(repo: &Repo) -> BTreeMap<String, String> {
    docs::render_files(repo)
        .into_iter()
        .filter_map(|(m, r)| Some((m, String::from_utf8(r.bytes).ok()?)))
        .collect()
}

/// Render one code module with the language's separators. Layout definitions
/// (`docs::LAYOUT`, `docs::EXEC`) are skipped.
pub(crate) fn render_code_module(repo: &Repo, lang: &Lang, defs: &[(Arc<str>, Lineage)]) -> String {
    let cm = lang.comment;
    let is_layout = |l: &Lineage| docs::is_layout(repo, l);
    let crlf = defs
        .iter()
        .find(|(_, l)| !is_layout(l))
        .and_then(|(_, l)| current_body(repo, l))
        .is_some_and(|b| b.text.contains("\r\n"));
    let eol = if crlf { "\r\n" } else { "\n" };
    let mut text = String::new();
    let mut prev: Option<Arc<str>> = None;
    for (_, l) in defs {
        if is_layout(l) {
            continue;
        }
        let part = match repo.slot(l, Field::Body) {
            Some(Slot::Resolved(w)) => match &w.value {
                Value::Body(b) => render_body_in(repo, b, lang),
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
                        Value::Body(b) => s.push_str(&render_body_in(repo, b, lang)),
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
        if lang.strict {
            if let Some(p) = &prev {
                let sep = if tight(p, &name) { "\n" } else { lang.sep };
                text.push_str(&if crlf {
                    sep.replace('\n', "\r\n")
                } else {
                    sep.to_string()
                });
            }
            text.push_str(part.strip_suffix('\r').unwrap_or(&part));
        } else {
            // Lenient definitions carry their own leading line breaks. A
            // member that follows its header, or a footer that follows its
            // members, on the same line (a one-line class) stays on that line.
            if prev.as_ref().is_some_and(|p| !tight(p, &name))
                && !part
                    .trim_start_matches([' ', '\t'])
                    .starts_with(['\r', '\n'])
            {
                text.push_str(eol); // reordered: keep definitions on their own lines
            }
            text.push_str(&part);
        }
        prev = Some(name);
    }
    text.push_str(if text.ends_with('\r') { "\n" } else { eol });
    text
}

/// One newline (not a blank-line separator) after a container header and
/// before its footer: `A` then `A.m`, or `A.m` then `A.#end`.
pub(crate) fn tight(prev: &str, next: &str) -> bool {
    next.strip_prefix(prev).is_some_and(|r| r.starts_with('.'))
        || next
            .strip_suffix(END)
            .is_some_and(|p| p.ends_with('.') && prev.starts_with(p))
}
