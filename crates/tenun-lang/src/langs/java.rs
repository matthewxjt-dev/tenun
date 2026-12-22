//! Java. Classes, interfaces, enums, records and annotation types are split
//! into members (nested ones too); `package` and `import` are imports. An
//! enum with a member section keeps its constants in the header.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::{child_of_kind, field};
use crate::{Item, Lang};

pub static JAVA: Lang = Lang {
    id: "java",
    name: "Java",
    exts: &["java"],
    grammar: || tree_sitter_java::LANGUAGE.into(),
    domain: "weft java body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| matches!(k, "identifier" | "type_identifier"),
    is_ref,
    leaf: |k| matches!(k, "string_literal" | "character_literal"),
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let name = field(n, "name");
    match n.kind() {
        "package_declaration" | "import_declaration" => Item::of(DefKind::Import),
        "class_declaration"
        | "interface_declaration"
        | "record_declaration"
        | "annotation_type_declaration" => {
            Item::named(DefKind::Class, name).split(field(n, "body").filter(|b| tidy(*b, src)))
        }
        "enum_declaration" => {
            let body = field(n, "body");
            // The members after the `;`, or the constants when there are none.
            let members = body
                .and_then(|b| child_of_kind(b, "enum_body_declarations"))
                .or(body);
            Item::named(DefKind::Class, name).split(members.filter(|b| tidy(*b, src)))
        }
        "method_declaration"
        | "constructor_declaration"
        | "compact_constructor_declaration"
        | "annotation_type_element_declaration" => Item::named(DefKind::Function, name),
        "field_declaration" | "constant_declaration" => {
            Item::keyed(DefKind::Assign, declarators(n, src))
        }
        "enum_constant" => Item::named(DefKind::Assign, name),
        "static_initializer" => Item::keyed(DefKind::Other, "static"),
        "block" => Item::keyed(DefKind::Other, "init"),
        "module_declaration" => Item::named(DefKind::Other, name),
        _ => Item::other(),
    }
}

/// `int a, b;` is keyed `a,b`.
fn declarators(n: Node, src: &str) -> String {
    let mut c = n.walk();
    let names: Vec<&str> = n
        .children_by_field_name("declarator", &mut c)
        .filter_map(|d| field(d, "name"))
        .map(|x| &src[x.byte_range()])
        .collect();
    names.join(",")
}

/// Can `body` be split so that exporting it reproduces the source? Every
/// member (or the comment above it) must start its own line, and only
/// separators may follow the last one on its line.
pub(super) fn tidy(body: Node, src: &str) -> bool {
    let own_line = |at: usize| {
        src[..at]
            .rsplit('\n')
            .next()
            .is_some_and(|l| l.trim().is_empty())
    };
    let mut c = body.walk();
    let mut prev: Option<usize> = None;
    for k in body.named_children(&mut c) {
        let trailing = k.kind().contains("comment")
            && prev.is_some_and(|e| !src[e..k.start_byte()].contains('\n'));
        if !trailing && !own_line(k.start_byte()) {
            return false;
        }
        prev = Some(k.end_byte());
    }
    let Some(e) = prev else { return false };
    let rest = src[e..].trim_start_matches([',', ';', ' ', '\t', '\r']);
    rest.is_empty() || rest.starts_with('\n')
}

/// Selectors (`x.foo`, `x.foo()`, `a.b.C`, `X::foo`) and method names are not references.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "field_access" => field(p, "field") != Some(n),
        "method_invocation" => field(p, "name") != Some(n),
        "scoped_identifier" | "scoped_type_identifier" | "method_reference" => {
            p.named_child(0) == Some(n)
        }
        _ => true,
    }
}
