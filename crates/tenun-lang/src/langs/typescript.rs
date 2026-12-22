//! TypeScript, TSX and JavaScript (one classifier; the grammars share node kinds).
//! Classes and namespaces are split into members; interfaces, enums and type
//! aliases are atomic.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::{field, sole_declarator};
use crate::{Item, Lang};

pub static TYPESCRIPT: Lang = Lang {
    id: "typescript",
    name: "TypeScript",
    exts: &["ts", "mts", "cts"],
    grammar: || tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    domain: "weft typescript body v1",
    ..BASE
};

pub static TSX: Lang = Lang {
    id: "tsx",
    name: "TSX",
    exts: &["tsx"],
    grammar: || tree_sitter_typescript::LANGUAGE_TSX.into(),
    domain: "weft tsx body v1",
    ..BASE
};

pub static JAVASCRIPT: Lang = Lang {
    id: "javascript",
    name: "JavaScript",
    exts: &["js", "mjs", "cjs", "jsx"],
    grammar: || tree_sitter_javascript::LANGUAGE.into(),
    domain: "weft javascript body v1",
    ..BASE
};

const BASE: Lang = Lang {
    id: "",
    name: "",
    exts: &[],
    grammar: || tree_sitter_javascript::LANGUAGE.into(),
    domain: "",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| {
        matches!(
            k,
            "identifier" | "type_identifier" | "shorthand_property_identifier"
        )
    },
    is_ref: |_| true,
    leaf: |k| k == "string",
};

fn item<'t>(n: Node<'t>, _src: &str) -> Item<'t> {
    classify(n)
}

fn classify(n: Node) -> Item {
    match n.kind() {
        "export_statement" => match field(n, "declaration") {
            Some(d) => classify(d),
            None => Item::other(),
        },
        "ambient_declaration" => n.named_child(0).map_or_else(Item::other, classify),
        "function_declaration" | "generator_function_declaration" | "function_signature" => {
            Item::named(DefKind::Function, field(n, "name"))
        }
        "class_declaration" | "abstract_class_declaration" | "class" => {
            Item::named(DefKind::Class, field(n, "name")).split(field(n, "body"))
        }
        "internal_module" | "module" => {
            Item::named(DefKind::Class, field(n, "name")).split(field(n, "body"))
        }
        "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
            Item::named(DefKind::Class, field(n, "name"))
        }
        "lexical_declaration" | "variable_declaration" => {
            match sole_declarator(n, "variable_declarator", "name", "identifier") {
                Some((d, name)) => {
                    let f = field(d, "value").is_some_and(|v| {
                        matches!(
                            v.kind(),
                            "arrow_function" | "function_expression" | "function"
                        )
                    });
                    Item::named(
                        if f {
                            DefKind::Function
                        } else {
                            DefKind::Assign
                        },
                        Some(name),
                    )
                }
                None => Item::other(),
            }
        }
        "import_statement" => Item::of(DefKind::Import),
        // Class members.
        "method_definition" | "method_signature" | "abstract_method_signature" => {
            Item::named(DefKind::Function, field(n, "name"))
        }
        "public_field_definition" => Item::named(DefKind::Assign, field(n, "name")),
        "field_definition" => Item::named(DefKind::Assign, field(n, "property")),
        _ => Item::other(),
    }
}
