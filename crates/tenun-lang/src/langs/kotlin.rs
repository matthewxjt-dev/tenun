//! Kotlin. Classes, interfaces, enums and objects (companions too) are split
//! into members; top-level functions, properties and type aliases are named
//! definitions; `package` and `import` are imports.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::java::tidy;
use super::{child_of_kind, field};
use crate::{Item, Lang};

pub static KOTLIN: Lang = Lang {
    id: "kotlin",
    name: "Kotlin",
    exts: &["kt", "kts"],
    grammar: || tree_sitter_kotlin_ng::LANGUAGE.into(),
    domain: "weft kotlin body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| k == "identifier",
    is_ref,
    // Strings stay structured so references inside `${...}` are tracked.
    leaf: |k| k == "character_literal",
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    match n.kind() {
        "package_header" | "import" | "import_list" => Item::of(DefKind::Import),
        "class_declaration" | "object_declaration" => {
            Item::named(DefKind::Class, field(n, "name")).split(body(n, src))
        }
        "companion_object" => {
            let key = field(n, "name")
                .or_else(|| child_of_kind(n, "identifier"))
                .map_or("Companion", |x| &src[x.byte_range()]);
            Item::keyed(DefKind::Class, key).split(body(n, src))
        }
        "function_declaration" => Item::named(DefKind::Function, field(n, "name")),
        "property_declaration" => {
            let name = child_of_kind(n, "variable_declaration")
                .and_then(|v| child_of_kind(v, "identifier"));
            Item::named(DefKind::Assign, name)
        }
        "type_alias" => Item::named(DefKind::Class, field(n, "type")),
        "enum_entry" => Item::named(DefKind::Assign, child_of_kind(n, "identifier")),
        "secondary_constructor" => Item::keyed(DefKind::Function, "constructor"),
        "anonymous_initializer" => Item::keyed(DefKind::Other, "init"),
        _ => Item::other(),
    }
}

fn body<'t>(n: Node<'t>, src: &str) -> Option<Node<'t>> {
    child_of_kind(n, "class_body")
        .or_else(|| child_of_kind(n, "enum_class_body"))
        .filter(|b| tidy(*b, src))
}

/// Selectors (`x.foo`, `a.b.C`) and named arguments (`f(foo = 1)`) are not references.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "navigation_expression" | "qualified_identifier" | "user_type" | "callable_reference" => {
            p.named_child(0) == Some(n)
        }
        "value_argument" => n.next_sibling().is_none_or(|s| s.kind() != "="),
        _ => true,
    }
}
