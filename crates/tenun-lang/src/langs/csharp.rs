//! C#. Block-scoped namespaces, classes, structs, interfaces, records and
//! enums are split into members; a file-scoped `namespace X;` is one
//! definition (`namespace X`) and the file's types stay top-level.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::{child_of_kind, field};
use crate::{Item, Lang};

pub static CSHARP: Lang = Lang {
    id: "csharp",
    name: "C#",
    exts: &["cs"],
    grammar: || tree_sitter_c_sharp::LANGUAGE.into(),
    domain: "weft csharp body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| k == "identifier",
    is_ref,
    leaf: |k| {
        matches!(
            k,
            "string_literal"
                | "verbatim_string_literal"
                | "raw_string_literal"
                | "character_literal"
        )
    },
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let name = field(n, "name");
    match n.kind() {
        "using_directive" => Item::of(DefKind::Import),
        "namespace_declaration" => match name {
            Some(nm) => Item::keyed(DefKind::Other, &src[nm.byte_range()])
                .split(lines(field(n, "body"), src)),
            None => Item::other(),
        },
        "file_scoped_namespace_declaration" => match name {
            Some(nm) => Item::keyed(
                DefKind::Other,
                format!("namespace {}", &src[nm.byte_range()]),
            ),
            None => Item::other(),
        },
        "class_declaration"
        | "struct_declaration"
        | "interface_declaration"
        | "record_declaration"
        | "record_struct_declaration"
        | "enum_declaration" => {
            Item::named(DefKind::Class, name).split(lines(field(n, "body"), src))
        }
        "delegate_declaration" => Item::named(DefKind::Class, name),
        "method_declaration" | "local_function_statement" | "constructor_declaration" => {
            Item::named(DefKind::Function, name)
        }
        "destructor_declaration" => match name {
            Some(nm) => Item::keyed(DefKind::Function, format!("~{}", &src[nm.byte_range()])),
            None => Item::other(),
        },
        "operator_declaration" => match field(n, "operator") {
            Some(op) => Item::keyed(
                DefKind::Function,
                format!("operator {}", &src[op.byte_range()]),
            ),
            None => Item::other(),
        },
        "conversion_operator_declaration" => match field(n, "type") {
            Some(t) => {
                let mut c = n.walk();
                let dir = if n.children(&mut c).any(|x| x.kind() == "explicit") {
                    "explicit"
                } else {
                    "implicit"
                };
                Item::keyed(
                    DefKind::Function,
                    format!("{dir} operator {}", &src[t.byte_range()]),
                )
            }
            None => Item::other(),
        },
        "indexer_declaration" => Item::keyed(DefKind::Function, "this[]"),
        "property_declaration" | "event_declaration" | "enum_member_declaration" => {
            Item::named(DefKind::Assign, name)
        }
        "field_declaration" | "event_field_declaration" => variables(n, src),
        "global_statement" => match n.named_child(0) {
            Some(s) if s.kind() == "local_function_statement" => {
                Item::named(DefKind::Function, field(s, "name"))
            }
            Some(s) if s.kind() == "local_declaration_statement" => variables(s, src),
            _ => Item::other(),
        },
        _ => Item::other(),
    }
}

/// `int a = 1;` is named `a`; `int a, b;` is keyed `a, b`.
fn variables<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let Some(v) = child_of_kind(n, "variable_declaration") else {
        return Item::other();
    };
    let mut c = v.walk();
    let names: Vec<Node> = v
        .named_children(&mut c)
        .filter(|d| d.kind() == "variable_declarator")
        .filter_map(|d| field(d, "name"))
        .collect();
    match names.as_slice() {
        [] => Item::other(),
        [one] => Item::named(DefKind::Assign, Some(*one)),
        many => Item::keyed(
            DefKind::Assign,
            many.iter()
                .map(|x| &src[x.byte_range()])
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// `body` if every member starts on its own line, so splitting keeps the layout
/// (`class A { int x; }` stays one definition).
fn lines<'t>(body: Option<Node<'t>>, src: &str) -> Option<Node<'t>> {
    let b = body?;
    let open = b
        .child(0)
        .filter(|x| !x.is_named())
        .map_or(b.start_byte(), |x| x.end_byte());
    let close = b
        .child(b.child_count().saturating_sub(1))
        .filter(|x| !x.is_named())
        .map_or(b.end_byte(), |x| x.start_byte());
    let mut c = b.walk();
    let kids: Vec<Node> = b.named_children(&mut c).collect();
    let (first, last) = (kids.first()?, kids.last()?);
    let nl = |a: usize, z: usize| a <= z && src[a..z].contains('\n');
    let apart = kids.windows(2).all(|w| {
        w[0].kind().contains("comment")
            || w[1].kind().contains("comment")
            || nl(w[0].end_byte(), w[1].start_byte())
    });
    // A comment trailing the last member on its line would be duplicated into the footer.
    let trailing = kids.len() > 1
        && last.kind().contains("comment")
        && !nl(kids[kids.len() - 2].end_byte(), last.start_byte());
    (nl(open, first.start_byte()) && nl(last.end_byte(), close) && apart && !trailing).then_some(b)
}

/// `x.Foo`, `x?.Foo`, `A.Foo`, `f(Foo: v)` and `new T { Foo = v }` are not
/// references to a top-level `Foo`.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "member_access_expression" | "member_binding_expression" | "qualified_name" => {
            field(p, "name") != Some(n)
        }
        "name_colon" => false,
        "assignment_expression" => {
            !(field(p, "left") == Some(n)
                && p.parent()
                    .is_some_and(|g| g.kind() == "initializer_expression"))
        }
        _ => true,
    }
}
