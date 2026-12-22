//! Swift. Classes, structs, enums, protocols, actors and extensions are split
//! into members. Extensions are keyed by their header (`extension Foo: Codable`);
//! members by name, functions by selector (`add(_:to:)`, `init(name:)`).

use tenun_core::DefKind;
use tree_sitter::Node;

use super::field;
use crate::{Item, Lang};

pub static SWIFT: Lang = Lang {
    id: "swift",
    name: "Swift",
    exts: &["swift"],
    grammar: || tree_sitter_swift::LANGUAGE.into(),
    domain: "weft swift body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| matches!(k, "simple_identifier" | "type_identifier"),
    is_ref,
    leaf: |_| false,
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let top = n.parent().is_none_or(|p| p.kind() == "source_file");
    let name = field(n, "name");
    match n.kind() {
        "import_declaration" => Item::of(DefKind::Import),
        "class_declaration" | "protocol_declaration" => {
            let body = field(n, "body");
            if field(n, "declaration_kind").is_some_and(|k| k.kind() == "extension") {
                let (Some(kw), Some(b)) = (field(n, "declaration_kind"), body) else {
                    return Item::other();
                };
                Item::keyed(
                    DefKind::Class,
                    squash(&src[kw.start_byte()..b.start_byte()]),
                )
                .split(lines(body, src))
            } else {
                Item::named(DefKind::Class, name).split(lines(body, src))
            }
        }
        "function_declaration" | "protocol_function_declaration" if top => {
            Item::named(DefKind::Function, name)
        }
        "function_declaration" | "protocol_function_declaration" => match name {
            Some(nm) => Item::keyed(DefKind::Function, selector(n, &src[nm.byte_range()], src)),
            None => Item::other(),
        },
        "init_declaration" => {
            let kw = field(n, "name").map_or(n.start_byte(), |k| k.start_byte());
            let q = src[kw..]
                .trim_start_matches("init")
                .chars()
                .next()
                .filter(|c| matches!(c, '?' | '!'));
            Item::keyed(
                DefKind::Function,
                selector(
                    n,
                    &format!("init{}", q.map(String::from).unwrap_or_default()),
                    src,
                ),
            )
        }
        "deinit_declaration" => Item::keyed(DefKind::Function, "deinit"),
        "subscript_declaration" => Item::keyed(DefKind::Function, selector(n, "subscript", src)),
        "property_declaration" | "protocol_property_declaration" => match bound(n) {
            Some(b) => Item::named(DefKind::Assign, Some(b)),
            None => Item::other(),
        },
        "typealias_declaration" | "associatedtype_declaration" => Item::named(DefKind::Class, name),
        "enum_entry" => {
            let mut c = n.walk();
            let names: Vec<&str> = n
                .children_by_field_name("name", &mut c)
                .map(|x| &src[x.byte_range()])
                .collect();
            match names.as_slice() {
                [] => Item::other(),
                _ => Item::keyed(DefKind::Assign, format!("case {}", names.join(", "))),
            }
        }
        _ => Item::other(),
    }
}

/// `f(_:to:)`: the name plus each parameter's argument label.
fn selector(n: Node, name: &str, src: &str) -> String {
    let mut c = n.walk();
    let labels: String = n
        .named_children(&mut c)
        .filter(|p| p.kind() == "parameter")
        .map(|p| {
            field(p, "external_name")
                .or(field(p, "name"))
                .map_or("_", |l| &src[l.byte_range()])
                .to_string()
                + ":"
        })
        .collect();
    format!("{name}({labels})")
}

/// The single identifier a `let`/`var` binds (`let x = 1`, not `let (a, b) = t`).
fn bound(n: Node) -> Option<Node> {
    let mut c = n.walk();
    let pats: Vec<Node> = n.children_by_field_name("name", &mut c).collect();
    let [p] = pats.as_slice() else { return None };
    let mut c = p.walk();
    let ids: Vec<Node> = p
        .children_by_field_name("bound_identifier", &mut c)
        .collect();
    match ids.as_slice() {
        [id] => Some(*id),
        _ => None,
    }
}

fn squash(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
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

/// `x.foo`, `.foo`, and `f(foo: v)` are not references to a top-level `foo`.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "navigation_suffix" | "value_argument_label" => false,
        "prefix_expression" => !p.child(0).is_some_and(|op| op.kind() == "."),
        _ => true,
    }
}
