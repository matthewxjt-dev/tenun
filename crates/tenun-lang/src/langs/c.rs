//! C, and the classifier C++ shares (C's node kinds are a subset of C++'s).
//! Functions, prototypes, records, enums, typedefs, globals and macros are
//! named; struct and union bodies are split into fields. A prototype is keyed
//! `decl f`, apart from its definition `f`. Preprocessor conditionals are
//! atomic, keyed by their condition (`#ifndef FOO_H`).

use tenun_core::DefKind;
use tree_sitter::Node;

use super::field;
use crate::{Item, Lang};

pub static C: Lang = Lang {
    id: "c",
    name: "C",
    exts: &["c"],
    grammar: || tree_sitter_c::LANGUAGE.into(),
    domain: "weft c body v1",
    ..BASE
};

pub(super) const BASE: Lang = Lang {
    id: "",
    name: "",
    exts: &[],
    grammar: || tree_sitter_c::LANGUAGE.into(),
    domain: "",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| matches!(k, "identifier" | "type_identifier"),
    is_ref,
    leaf: |k| {
        matches!(
            k,
            "string_literal" | "char_literal" | "raw_string_literal" | "system_lib_string"
        )
    },
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    classify(n, src)
}

fn classify<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    match n.kind() {
        "function_definition" => match field(n, "declarator").and_then(declared) {
            Some((name, _)) => label(DefKind::Function, name, src),
            None => Item::other(),
        },
        "declaration" | "field_declaration" => declaration(n, src),
        "type_definition" => {
            let names: Option<Vec<Node>> = declarators(n)
                .into_iter()
                .map(|d| declared(d).map(|x| x.0))
                .collect();
            let it = match names.as_deref() {
                Some([name]) => label(DefKind::Class, *name, src),
                Some(ns @ [_, _, ..]) => Item::keyed(DefKind::Class, join(ns, src)),
                _ => Item::other(),
            };
            split(it, record_body(field(n, "type"), src), src)
        }
        "struct_specifier" | "union_specifier" | "class_specifier" | "enum_specifier" => {
            match (field(n, "name"), field(n, "body")) {
                (Some(name), Some(_)) => {
                    label(DefKind::Class, name, src).split(record_body(Some(n), src))
                }
                (Some(name), None) => {
                    Item::keyed(DefKind::Class, format!("decl {}", text(name, src)))
                }
                _ => Item::of(DefKind::Class),
            }
        }
        "preproc_def" => Item::named(DefKind::Assign, field(n, "name")),
        "preproc_function_def" => Item::named(DefKind::Function, field(n, "name")),
        "preproc_include" | "using_declaration" => Item::of(DefKind::Import),
        "preproc_ifdef" => match (n.child(0), field(n, "name")) {
            (Some(d), Some(name)) => Item::keyed(
                DefKind::Other,
                format!("{} {}", text(d, src), text(name, src)),
            ),
            _ => Item::other(),
        },
        "preproc_if" => match field(n, "condition") {
            Some(c) => Item::keyed(DefKind::Other, format!("#if {}", text(c, src))),
            None => Item::other(),
        },
        // C++.
        "template_declaration" => {
            let mut c = n.walk();
            let inner = n
                .named_children(&mut c)
                .filter(|x| !x.kind().contains("comment"))
                .last();
            inner
                .filter(|x| x.kind() != "template_parameter_list")
                .map_or_else(Item::other, |x| classify(x, src))
        }
        "namespace_definition" => match field(n, "name") {
            Some(name) => label(DefKind::Class, name, src),
            None => Item::keyed(DefKind::Class, "namespace"),
        }
        .split(own_lines(field(n, "body"), src)),
        "linkage_specification" => match field(n, "body") {
            Some(b) if b.kind() == "declaration_list" => Item::keyed(
                DefKind::Other,
                format!(
                    "extern {}",
                    field(n, "value").map_or("".into(), |v| text(v, src))
                ),
            )
            .split(own_lines(Some(b), src)),
            Some(b) => classify(b, src),
            None => Item::other(),
        },
        "alias_declaration" | "concept_definition" => Item::named(DefKind::Class, field(n, "name")),
        "access_specifier" => Item::keyed(DefKind::Other, format!("{}:", text(n, src))),
        _ => Item::other(),
    }
}

/// Variables, prototypes, and records declared with a variable (`struct s {...} x;`).
fn declaration<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let ds = declarators(n);
    if ds.is_empty() {
        return field(n, "type").map_or_else(Item::other, |t| classify(t, src));
    }
    let Some(names) = ds.into_iter().map(declared).collect::<Option<Vec<_>>>() else {
        return Item::other();
    };
    let member = n
        .parent()
        .is_some_and(|p| p.kind() == "field_declaration_list");
    let it = match names.as_slice() {
        [(name, true)] if member => label(DefKind::Function, *name, src),
        [(name, true)] => Item::keyed(DefKind::Function, format!("decl {}", text(*name, src))),
        [(name, false)] => label(DefKind::Assign, *name, src),
        _ => Item::keyed(
            DefKind::Assign,
            join(&names.iter().map(|x| x.0).collect::<Vec<_>>(), src),
        ),
    };
    split(it, record_body(field(n, "type"), src), src)
}

/// Split `it` at `body`. The name of `typedef struct {...} T;` follows the
/// body, outside the header, so it becomes a key.
fn split<'t>(mut it: Item<'t>, body: Option<Node<'t>>, src: &str) -> Item<'t> {
    if let (Some(b), Some(name)) = (body, it.name) {
        if name.start_byte() > b.start_byte() {
            it.name = None;
            it.key = Some(text(name, src).into_owned());
        }
    }
    it.split(body)
}

/// The name a declarator declares, and whether it declares a function
/// (`*f(int)` does, `(*f)(int)` is a pointer to one).
fn declared(mut d: Node) -> Option<(Node, bool)> {
    let mut func = false;
    loop {
        match d.kind() {
            "function_declarator" => func = true,
            "pointer_declarator"
            | "array_declarator"
            | "init_declarator"
            | "reference_declarator" => func = false,
            "parenthesized_declarator" | "attributed_declarator" => {}
            "operator_cast" => return Some((d, true)),
            "identifier"
            | "field_identifier"
            | "type_identifier"
            | "qualified_identifier"
            | "destructor_name"
            | "operator_name"
            | "template_function" => return Some((d, func)),
            _ => return None,
        }
        d = match field(d, "declarator") {
            Some(x) => x,
            None => {
                let mut c = d.walk();
                let x = d.named_children(&mut c).find(|x| {
                    !x.kind().contains("comment")
                        && !x.kind().starts_with("attribute")
                        && !x.kind().ends_with("qualifier")
                })?;
                x
            }
        };
    }
}

fn declarators(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    let v = n.children_by_field_name("declarator", &mut c).collect();
    v
}

/// The member list of a struct, union or class type with a body.
fn record_body<'t>(t: Option<Node<'t>>, src: &str) -> Option<Node<'t>> {
    own_lines(
        t.filter(|t| {
            matches!(
                t.kind(),
                "struct_specifier" | "union_specifier" | "class_specifier"
            )
        })
        .and_then(|t| field(t, "body")),
        src,
    )
}

/// A braced body whose members and closing brace each start a line: split
/// definitions are exported one per line, so others stay atomic. A comment
/// may trail a member on its line.
fn own_lines<'t>(body: Option<Node<'t>>, src: &str) -> Option<Node<'t>> {
    let b = body?;
    let starts_line = |at: usize| {
        src[..at]
            .rsplit('\n')
            .next()
            .is_some_and(|l| l.trim().is_empty())
    };
    let mut c = b.walk();
    let kids: Vec<Node> = b.children(&mut c).collect();
    let (open, close) = (kids.first()?, kids.last()?);
    if open.is_named() || close.is_named() || !starts_line(close.start_byte()) {
        return None;
    }
    let trailing = |i: usize| {
        kids[..i]
            .iter()
            .rev()
            .find(|k| !k.kind().contains("comment"))
            .is_some_and(|k| k.id() != open.id())
    };
    let ok = (1..kids.len() - 1).all(|i| {
        !kids[i].is_named()
            || starts_line(kids[i].start_byte())
            || (kids[i].kind().contains("comment") && trailing(i))
    });
    ok.then_some(b)
}

/// A leaf name binds; a compound one (`Foo::bar`, `~Foo`, `max<int>`) is a key.
fn label<'t>(kind: DefKind, name: Node<'t>, src: &str) -> Item<'t> {
    if name.child_count() == 0 {
        Item::named(kind, Some(name))
    } else {
        Item::keyed(kind, text(name, src))
    }
}

/// Source text with whitespace runs collapsed.
fn text<'a>(n: Node, src: &'a str) -> std::borrow::Cow<'a, str> {
    let t = &src[n.byte_range()];
    if t.contains(char::is_whitespace) {
        t.split_whitespace().collect::<Vec<_>>().join(" ").into()
    } else {
        t.into()
    }
}

fn join(ns: &[Node], src: &str) -> String {
    ns.iter()
        .map(|n| text(*n, src))
        .collect::<Vec<_>>()
        .join(",")
}

/// Field selectors (`x.y`, `p->y`) and qualified members (`ns::y`) are not
/// references to a top-level `y`.
fn is_ref(mut n: Node) -> bool {
    while let Some(p) = n.parent() {
        match p.kind() {
            "template_type" | "template_function" if field(p, "name") == Some(n) => n = p,
            "qualified_identifier" => {
                return field(p, "scope").is_none() || field(p, "name") != Some(n)
            }
            "field_expression" => return field(p, "field") != Some(n),
            _ => return true,
        }
    }
    true
}
