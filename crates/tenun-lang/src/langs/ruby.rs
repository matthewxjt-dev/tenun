//! Ruby. Classes, modules, `class << self` and RSpec/Rake/Concern blocks
//! (`describe`, `context`, `namespace`, `included`, ...) are split into
//! members. Calls are keyed by callee and first argument (`has_many(:lines)`,
//! `it("adds")`), `def self.x` is `self.x`, and `private def x` is `x`.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::{field, GENERIC};
use crate::{Item, Lang};

pub static RUBY: Lang = Lang {
    id: "ruby",
    name: "Ruby",
    exts: &["rb", "rake", "gemspec"],
    grammar: || tree_sitter_ruby::LANGUAGE.into(),
    domain: "weft ruby body v1",
    comment: "#",
    item,
    ident: |k| matches!(k, "identifier" | "constant"),
    is_ref,
    leaf: |k| matches!(k, "string_content" | "heredoc_content"),
    ..GENERIC
};

/// Calls whose `do` block holds named members.
const BLOCKS: &[&str] = &[
    "describe",
    "context",
    "feature",
    "shared_examples",
    "shared_examples_for",
    "shared_context",
    "namespace",
    "included",
    "class_methods",
];

/// Longest call key, in characters.
const KEY_MAX: usize = 60;

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let text = |x: Node| squash(&src[x.byte_range()]);
    match n.kind() {
        "class" | "module" => {
            let it = match field(n, "name") {
                Some(name) if name.kind() == "constant" => Item::named(DefKind::Class, Some(name)),
                Some(name) => Item::keyed(DefKind::Class, text(name)),
                None => Item::of(DefKind::Class),
            };
            it.split(own_lines(n, field(n, "body"), src))
        }
        "singleton_class" => Item::keyed(
            DefKind::Class,
            format!("<<{}", field(n, "value").map_or(String::new(), text)),
        )
        .split(own_lines(n, field(n, "body"), src)),
        "method" => Item::named(DefKind::Function, field(n, "name")),
        "singleton_method" => match (field(n, "object"), field(n, "name")) {
            (Some(o), Some(m)) => {
                Item::keyed(DefKind::Function, format!("{}.{}", text(o), text(m)))
            }
            _ => Item::of(DefKind::Function),
        },
        "assignment" | "operator_assignment" => match field(n, "left") {
            Some(l) if l.kind() == "constant" => Item::named(DefKind::Assign, Some(l)),
            Some(l) if l.kind() == "scope_resolution" => Item::keyed(DefKind::Assign, text(l)),
            _ => Item::other(),
        },
        "identifier" => Item::keyed(DefKind::Other, text(n)),
        "alias" => Item::keyed(
            DefKind::Other,
            format!("alias({})", field(n, "name").map_or(String::new(), text)),
        ),
        "call" => call(n, src),
        _ => Item::other(),
    }
}

fn call<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let method = field(n, "method").map_or("", |m| &src[m.byte_range()]);
    let recv = field(n, "receiver");
    let args = field(n, "arguments");
    let first = args.and_then(|a| a.named_child(0));
    if recv.is_none() && matches!(method, "require" | "require_relative" | "load" | "autoload") {
        return Item::of(DefKind::Import);
    }
    // `private def x`, `memoize def self.y`: the method is the definition.
    if let Some(f) = first.filter(|f| {
        matches!(f.kind(), "method" | "singleton_method")
            && args.is_some_and(|a| a.named_child_count() == 1)
    }) {
        let it = item(f, src);
        return match it.name {
            Some(name) => Item::keyed(it.kind, &src[name.byte_range()]),
            None => it,
        };
    }
    let callee = match recv {
        Some(r) => format!("{}.{method}", squash(&src[r.byte_range()])),
        None => method.to_string(),
    };
    let mut key = match first {
        Some(f) => format!("{callee}({})", squash(&src[f.byte_range()])),
        None => callee,
    };
    if key.chars().count() > KEY_MAX {
        key = key.chars().take(KEY_MAX).collect::<String>() + "…";
    }
    let container = matches!(recv.map(|r| &src[r.byte_range()]), None | Some("RSpec"))
        && BLOCKS.contains(&method);
    let body = field(n, "block")
        .filter(|b| container && b.kind() == "do_block")
        .and_then(|b| field(b, "body"));
    Item::keyed(DefKind::Other, key).split(own_lines(n, body, src))
}

/// Split `n` only when its first member and closing token start their own
/// lines, so the header and footer export as the lines they were.
fn own_lines<'t>(n: Node<'t>, body: Option<Node<'t>>, src: &str) -> Option<Node<'t>> {
    let body = body?;
    let starts_line = |at: usize| {
        src[..at]
            .rsplit('\n')
            .next()
            .is_some_and(|l| l.trim().is_empty())
    };
    let mut close = n;
    while let Some(c) = close.child(close.child_count().saturating_sub(1)) {
        close = c;
    }
    let mut c = body.walk();
    let last = body.named_children(&mut c).last()?;
    let first = body.named_child(0)?;
    (starts_line(first.start_byte())
        && close.start_byte() >= last.end_byte()
        && starts_line(close.start_byte()))
    .then_some(body)
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `obj.foo`, `A::B`, `def foo` and `name:` parameters don't refer to a top-level `foo`/`B`.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "call" => field(p, "method") != Some(n) || field(p, "receiver").is_none(),
        "scope_resolution" => field(p, "name") != Some(n) || field(p, "scope").is_none(),
        "alias" | "undef" => false,
        _ => field(p, "name") != Some(n),
    }
}
