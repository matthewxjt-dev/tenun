//! PHP. Block namespaces, classes, interfaces, traits and enums are split
//! into members: methods (`Cart.add`), properties (`Cart.$items`), constants
//! and enum cases (`Cart.TAX`) and trait uses (`Cart.use(Loggable)`).
//! Statement namespaces are keyed by name; inline HTML stays with the PHP
//! statement it shares a line with.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::{child_of_kind, field, GENERIC};
use crate::{Item, Lang};

pub static PHP: Lang = Lang {
    id: "php",
    name: "PHP",
    exts: &["php"],
    grammar: || tree_sitter_php::LANGUAGE_PHP.into(),
    domain: "weft php body v1",
    comment: "//",
    item,
    ident: |k| k == "name",
    is_ref,
    leaf: |k| matches!(k, "string" | "encapsed_string" | "heredoc" | "nowdoc"),
    ..GENERIC
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let text = |x: Node| {
        src[x.byte_range()]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    match n.kind() {
        "class_declaration"
        | "interface_declaration"
        | "trait_declaration"
        | "enum_declaration" => {
            Item::named(DefKind::Class, field(n, "name")).split(own_lines(n, field(n, "body"), src))
        }
        "namespace_definition" => {
            let key = field(n, "name").map_or_else(|| "namespace".to_string(), text);
            Item::keyed(DefKind::Other, key).split(own_lines(n, field(n, "body"), src))
        }
        "function_definition" | "method_declaration" => {
            Item::named(DefKind::Function, field(n, "name"))
        }
        "const_declaration" => {
            match child_of_kind(n, "const_element").and_then(|e| e.named_child(0)) {
                Some(name) if sole(n, "const_element") => Item::named(DefKind::Assign, Some(name)),
                Some(name) => Item::keyed(DefKind::Assign, text(name)),
                None => Item::other(),
            }
        }
        "property_declaration" => {
            match child_of_kind(n, "property_element").and_then(|e| field(e, "name")) {
                Some(name) => Item::keyed(DefKind::Assign, text(name)),
                None => Item::other(),
            }
        }
        "enum_case" => Item::named(DefKind::Assign, field(n, "name")),
        "use_declaration" => {
            let mut c = n.walk();
            let names: Vec<String> = n
                .named_children(&mut c)
                .filter(|x| x.kind() != "use_list")
                .map(text)
                .collect();
            Item::keyed(DefKind::Other, format!("use({})", names.join(",")))
        }
        "namespace_use_declaration" => Item::of(DefKind::Import),
        "expression_statement" => expression(n, src),
        _ => Item::other(),
    }
}

fn expression<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let Some(e) = n.named_child(0) else {
        return Item::other();
    };
    match e.kind() {
        "require_expression"
        | "require_once_expression"
        | "include_expression"
        | "include_once_expression" => Item::of(DefKind::Import),
        // `$config = ...` at top level.
        "assignment_expression" => match field(e, "left").filter(|l| l.kind() == "variable_name") {
            Some(l) => Item::keyed(DefKind::Assign, &src[l.byte_range()]),
            None => Item::other(),
        },
        // `define('X', 1)`.
        "function_call_expression"
            if field(e, "function").is_some_and(|f| &src[f.byte_range()] == "define") =>
        {
            let arg = field(e, "arguments")
                .and_then(|a| a.named_child(0))
                .and_then(|a| a.named_child(0));
            match arg
                .filter(|a| a.kind() == "string")
                .and_then(|s| child_of_kind(s, "string_content"))
            {
                Some(name) => Item::keyed(DefKind::Assign, &src[name.byte_range()]),
                None => Item::other(),
            }
        }
        _ => Item::other(),
    }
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

/// Does `n` have exactly one named child of this kind?
fn sole(n: Node, kind: &str) -> bool {
    let mut c = n.walk();
    let count = n
        .named_children(&mut c)
        .filter(|x| x.kind() == kind)
        .count();
    count == 1
}

/// `$obj->foo`, `Foo::bar()`, `Foo::BAR`, `$foo`, `App\Foo`, `use Foo` and
/// declared names don't refer to a top-level `foo`.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "variable_name"
        | "namespace_name"
        | "qualified_name"
        | "namespace_use_clause"
        | "namespace_aliasing_clause"
        | "named_label_statement"
        | "goto_statement" => false,
        "class_constant_access_expression" => p.named_child(0) == Some(n),
        "const_element" => p.named_child(0) != Some(n),
        _ => field(p, "name") != Some(n),
    }
}
