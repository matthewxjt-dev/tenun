//! Scala 2 and 3. Classes, traits, objects, enums, extensions and package
//! blocks are split into members, braced or indented. A companion object is
//! keyed `Name$` (as on the JVM) so its members don't collide with the class's.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::field;
use super::java::tidy;
use crate::{Item, Lang};

pub static SCALA: Lang = Lang {
    id: "scala",
    name: "Scala",
    exts: &["scala", "sc"],
    grammar: || tree_sitter_scala::LANGUAGE.into(),
    domain: "weft scala body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| matches!(k, "identifier" | "type_identifier"),
    is_ref,
    leaf: |k| matches!(k, "string" | "character_literal" | "interpolated_string"),
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let name = field(n, "name");
    let body = || field(n, "body").filter(|b| b.kind().ends_with("body") && tidy(*b, src));
    match n.kind() {
        "import_declaration" | "export_declaration" => Item::of(DefKind::Import),
        "package_clause" => match body() {
            Some(b) => {
                Item::keyed(DefKind::Other, format!("package {}", text(name, src))).split(Some(b))
            }
            None => Item::of(DefKind::Import),
        },
        "package_object" => Item::keyed(
            DefKind::Class,
            format!("package object {}", text(name, src)),
        )
        .split(body()),
        "object_definition" if companion(n, src) => {
            Item::keyed(DefKind::Class, format!("{}$", text(name, src))).split(body())
        }
        "class_definition" | "trait_definition" | "object_definition" | "enum_definition" => {
            Item::named(DefKind::Class, name).split(body())
        }
        "function_definition" | "function_declaration" | "macro_definition" => {
            Item::named(DefKind::Function, name)
        }
        "val_definition" | "var_definition" | "val_declaration" | "var_declaration" => Item::named(
            DefKind::Assign,
            field(n, "pattern")
                .or(name)
                .filter(|p| p.kind() == "identifier"),
        ),
        "type_definition" => Item::named(DefKind::Class, name),
        "given_definition" => match name {
            Some(_) => Item::named(DefKind::Assign, name),
            None => Item::keyed(
                DefKind::Assign,
                format!("given {}", text(field(n, "return_type"), src)),
            ),
        },
        "extension_definition" => Item::keyed(
            DefKind::Other,
            format!("extension {}", text(field(n, "parameters"), src)),
        )
        .split(body()),
        "enum_case_definitions" => {
            let first = n.named_child(0).and_then(|c| field(c, "name"));
            Item::keyed(DefKind::Assign, format!("case {}", text(first, src)))
        }
        _ => Item::other(),
    }
}

fn text(n: Option<Node>, src: &str) -> String {
    n.map_or_else(String::new, |n| {
        src[n.byte_range()]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    })
}

/// An object with a class, trait or enum of the same name beside it.
fn companion(n: Node, src: &str) -> bool {
    let (Some(p), Some(name)) = (n.parent(), field(n, "name")) else {
        return false;
    };
    let mut c = p.walk();
    let found = p.named_children(&mut c).any(|s| {
        matches!(
            s.kind(),
            "class_definition" | "trait_definition" | "enum_definition"
        ) && field(s, "name").is_some_and(|x| src[x.byte_range()] == src[name.byte_range()])
    });
    found
}

/// Selectors (`x.foo`, `a.b.C`) and named arguments (`f(foo = 1)`) are not references.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "field_expression" => field(p, "field") != Some(n),
        "stable_identifier" | "stable_type_identifier" | "projected_type" => {
            p.named_child(0) == Some(n)
        }
        "assignment_expression" => {
            !(field(p, "left") == Some(n) && p.parent().is_some_and(|a| a.kind() == "arguments"))
        }
        _ => true,
    }
}
