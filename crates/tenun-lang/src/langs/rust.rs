//! Rust. `impl` blocks (`impl Foo`, `impl fmt::Display for Foo`), traits,
//! inline modules, `extern` blocks, structs and enums are split into members
//! (`impl Foo.new`, `Shape.Circle`). Attributes are keyed by the item they
//! annotate (`Foo#attr`), so they stay put when items around them change.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::field;
use super::go::one_per_line;
use crate::{Item, Lang};

pub static RUST: Lang = Lang {
    id: "rust",
    name: "Rust",
    exts: &["rs"],
    grammar: || tree_sitter_rust::LANGUAGE.into(),
    domain: "weft rust body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| matches!(k, "identifier" | "type_identifier"),
    is_ref,
    leaf: |k| matches!(k, "string_literal" | "raw_string_literal" | "char_literal"),
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let named = |kind| Item::named(kind, field(n, "name"));
    let body = || field(n, "body").filter(|b| one_per_line(*b));
    match n.kind() {
        "function_item" | "function_signature_item" | "macro_definition" => {
            named(DefKind::Function)
        }
        "struct_item" | "union_item" => {
            named(DefKind::Class).split(body().filter(|b| b.kind() == "field_declaration_list"))
        }
        "enum_item" | "trait_item" => named(DefKind::Class).split(body()),
        "mod_item" => named(DefKind::Class).split(body()),
        "type_item" | "associated_type" => named(DefKind::Class),
        "const_item" | "static_item" => named(DefKind::Assign),
        "use_declaration" | "extern_crate_declaration" => Item::of(DefKind::Import),
        "impl_item" => Item::keyed(DefKind::Class, impl_key(n, src)).split(body()),
        "foreign_mod_item" => {
            let abi = n
                .named_child(0)
                .filter(|m| m.kind() == "extern_modifier")
                .map_or("extern".into(), |m| text(m, src));
            Item::keyed(DefKind::Class, abi).split(body())
        }
        "field_declaration" | "enum_variant" => named(DefKind::Assign),
        "macro_invocation" => macro_key(n, src),
        "expression_statement" => n
            .named_child(0)
            .filter(|m| m.kind() == "macro_invocation")
            .map_or_else(Item::other, |m| macro_key(m, src)),
        "attribute_item" => {
            let mut next = n.next_named_sibling();
            while let Some(x) =
                next.filter(|x| x.kind() == "attribute_item" || x.kind().contains("comment"))
            {
                next = x.next_named_sibling();
            }
            let it = next.map(|x| item(x, src));
            match it.and_then(|it| {
                it.name
                    .map(|nn| src[nn.byte_range()].to_string())
                    .or(it.key)
            }) {
                Some(l) => Item::keyed(DefKind::Other, format!("{l}#attr")),
                None => Item::other(),
            }
        }
        _ => Item::other(),
    }
}

/// `impl Foo`, `impl<T> fmt::Display for Wrapper<T>` -> `impl fmt::Display for Wrapper<T>`.
fn impl_key(n: Node, src: &str) -> String {
    let ty = field(n, "type").map_or_else(String::new, |t| text(t, src));
    let neg = if n.children(&mut n.walk()).any(|c| c.kind() == "!") {
        "!"
    } else {
        ""
    };
    match field(n, "trait") {
        Some(t) => format!("impl {neg}{} for {ty}", text(t, src)),
        None => format!("impl {ty}"),
    }
}

/// Top-level macro calls are keyed by the macro: `lazy_static!`.
fn macro_key<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    match field(n, "macro") {
        Some(m) => Item::keyed(DefKind::Other, format!("{}!", text(m, src))),
        None => Item::other(),
    }
}

fn text(n: Node, src: &str) -> String {
    src[n.byte_range()]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Not references: paths' last segments (`Foo::new`, `m::T`, except
/// `self::f`), names after `.` or `::` inside macro calls, lifetimes,
/// labels and declared names. Fields are `field_identifier`s.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "scoped_identifier" | "scoped_type_identifier" => {
            field(p, "name") != Some(n) || field(p, "path").is_none_or(|x| x.kind() == "self")
        }
        "token_tree" => !n
            .prev_sibling()
            .is_some_and(|s| matches!(s.kind(), "." | "::")),
        "lifetime" | "label" => false,
        "function_item"
        | "function_signature_item"
        | "macro_definition"
        | "struct_item"
        | "union_item"
        | "enum_item"
        | "trait_item"
        | "mod_item"
        | "type_item"
        | "associated_type"
        | "const_item"
        | "static_item"
        | "enum_variant"
        | "type_parameter"
        | "const_parameter" => field(p, "name") != Some(n),
        _ => true,
    }
}
