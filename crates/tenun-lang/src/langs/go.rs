//! Go. Methods are top level, keyed by receiver: `(T).String`, `(*T).Set`.
//! Grouped `import (...)`, `const (...)`, `var (...)` and `type (...)` blocks
//! are split into one definition per spec (`import."os"`, `const A.B`), and
//! so are struct fields and interface methods (`T.Field`).

use tenun_core::DefKind;
use tree_sitter::Node;

use super::{child_of_kind, field};
use crate::{Item, Lang};

pub static GO: Lang = Lang {
    id: "go",
    name: "Go",
    exts: &["go"],
    grammar: || tree_sitter_go::LANGUAGE.into(),
    domain: "weft go body v1",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item,
    ident: |k| matches!(k, "identifier" | "type_identifier"),
    is_ref,
    leaf: |k| {
        matches!(
            k,
            "interpreted_string_literal" | "raw_string_literal" | "rune_literal"
        )
    },
};

fn item<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    match n.kind() {
        "package_clause" => Item::keyed(DefKind::Other, "package"),
        "function_declaration" => Item::named(DefKind::Function, field(n, "name")),
        "method_declaration" => match (receiver(n, src), field(n, "name")) {
            (Some(r), Some(m)) => {
                Item::keyed(DefKind::Function, format!("({r}).{}", &src[m.byte_range()]))
            }
            _ => Item::of(DefKind::Function),
        },
        "import_declaration" => match child_of_kind(n, "import_spec_list") {
            Some(list) => Item::keyed(DefKind::Import, "import").split(split_if(list)),
            None => Item::of(DefKind::Import),
        },
        "import_spec" => Item::keyed(DefKind::Import, text(n, src)),
        "const_declaration" | "var_declaration" | "type_declaration" => {
            let kind = if n.kind() == "type_declaration" {
                DefKind::Class
            } else {
                DefKind::Assign
            };
            let list = if n.kind() == "var_declaration" {
                child_of_kind(n, "var_spec_list")
            } else {
                grouped(n).then_some(n)
            };
            match list {
                Some(list) => {
                    let mut c = list.walk();
                    let first = list
                        .named_children(&mut c)
                        .find(|x| !x.kind().contains("comment"));
                    match first.and_then(|f| names(f, src)) {
                        Some(l) => Item::keyed(
                            kind,
                            format!("{} {l}", &src[n.child(0).unwrap().byte_range()]),
                        )
                        .split(split_if(list)),
                        None => Item::of(kind),
                    }
                }
                None => n
                    .named_child(0)
                    .map_or_else(|| Item::of(kind), |s| spec(s, src)),
            }
        }
        "const_spec" | "var_spec" | "type_spec" | "type_alias" => spec(n, src),
        "field_declaration" => match names(n, src) {
            Some(k) => Item::keyed(DefKind::Assign, k),
            None => field(n, "type")
                .map_or_else(Item::other, |t| Item::keyed(DefKind::Assign, text(t, src))),
        },
        "method_elem" => field(n, "name").map_or_else(Item::other, |m| {
            Item::keyed(DefKind::Function, &src[m.byte_range()])
        }),
        "type_elem" => Item::keyed(DefKind::Class, text(n, src)),
        _ => Item::other(),
    }
}

/// One `const`/`var`/`type` spec: a single name binds, several are a key.
/// A struct or interface type is split into its fields or methods.
fn spec<'t>(n: Node<'t>, src: &str) -> Item<'t> {
    let kind = if matches!(n.kind(), "type_spec" | "type_alias") {
        DefKind::Class
    } else {
        DefKind::Assign
    };
    let mut c = n.walk();
    let ns: Vec<Node> = n.children_by_field_name("name", &mut c).collect();
    match ns.as_slice() {
        [one] => {
            let it = Item::named(kind, Some(*one));
            match field(n, "type").filter(|_| n.kind() == "type_spec") {
                Some(t) if t.kind() == "struct_type" => {
                    it.split(child_of_kind(t, "field_declaration_list").and_then(split_if))
                }
                Some(t) if t.kind() == "interface_type" => it.split(split_if(t)),
                _ => it,
            }
        }
        [] => Item::of(kind),
        _ => Item::keyed(kind, names(n, src).unwrap()),
    }
}

/// The receiver's type name, `*T` for pointer receivers (`(t *T[K])`).
fn receiver(n: Node, src: &str) -> Option<String> {
    let r = field(n, "receiver")?;
    let p = child_of_kind(r, "parameter_declaration")?;
    let mut t = field(p, "type")?;
    let mut star = "";
    loop {
        match t.kind() {
            "pointer_type" => {
                star = "*";
                t = t.named_child(0)?;
            }
            "parenthesized_type" => t = t.named_child(0)?,
            "generic_type" => t = field(t, "type")?,
            _ => return Some(format!("{star}{}", text(t, src))),
        }
    }
}

/// The `name` children of `n`, joined: `a, b`.
fn names(n: Node, src: &str) -> Option<String> {
    let mut c = n.walk();
    let ns: Vec<&str> = n
        .children_by_field_name("name", &mut c)
        .map(|x| &src[x.byte_range()])
        .collect();
    (!ns.is_empty()).then(|| ns.join(", "))
}

fn text(n: Node, src: &str) -> String {
    src[n.byte_range()]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn grouped(n: Node) -> bool {
    let mut c = n.walk();
    let g = n.children(&mut c).any(|x| x.kind() == "(");
    g
}

fn split_if(body: Node) -> Option<Node> {
    one_per_line(body).then_some(body)
}

/// Can `body` be split without moving code across lines: nothing follows
/// its opening bracket on that line, each member starts on a line of its own
/// (a trailing comment aside), and the closing bracket is on a later line.
pub(super) fn one_per_line(body: Node) -> bool {
    let mut c = body.walk();
    let kids: Vec<Node> = body.children(&mut c).collect();
    let Some(open) = kids.iter().position(|k| matches!(k.kind(), "{" | "(")) else {
        return false;
    };
    let Some(close) = kids.last().filter(|k| matches!(k.kind(), "}" | ")")) else {
        return false;
    };
    if kids[..open].iter().any(|k| k.is_named()) {
        return false; // `const /* c */ (`: the comment would join the first member.
    }
    let mut row = kids[open].end_position().row;
    let mut after_member = false;
    for k in &kids[open + 1..kids.len() - 1] {
        if k.is_named() {
            let comment = k.kind().contains("comment");
            if k.start_position().row <= row && !(comment && after_member) {
                return false;
            }
            after_member = !comment;
        }
        row = row.max(k.end_position().row);
    }
    close.start_position().row > row
}

/// Selectors (`x.Foo` is a `field_identifier`), package-qualified types,
/// struct literal keys and declared names are not references.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "qualified_type" => field(p, "name") != Some(n),
        "literal_element" => !p
            .parent()
            .is_some_and(|kv| kv.kind() == "keyed_element" && field(kv, "key") == Some(p)),
        "function_declaration" | "type_spec" | "type_alias" | "const_spec" | "var_spec" => {
            let mut c = p.walk();
            let named = p.children_by_field_name("name", &mut c).any(|x| x == n);
            !named
        }
        _ => true,
    }
}
