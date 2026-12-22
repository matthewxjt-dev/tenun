//! Python. This spec reproduces the original `weft-py` model exactly (same
//! structural hashes); classes are atomic.

use tenun_core::DefKind;
use tree_sitter::Node;

use super::field;
use crate::{Item, Lang};

pub static PYTHON: Lang = Lang {
    id: "python",
    name: "Python",
    exts: &["py", "pyi"],
    grammar: || tree_sitter_python::LANGUAGE.into(),
    domain: "weft py body v1",
    comment: "#",
    sep: "\n\n\n",
    strict: true,
    item,
    ident: |k| k == "identifier",
    is_ref,
    leaf: |k| k == "string_content",
};

fn item<'t>(n: Node<'t>, _src: &str) -> Item<'t> {
    let def = if n.kind() == "decorated_definition" {
        field(n, "definition").unwrap_or(n)
    } else {
        n
    };
    match def.kind() {
        "function_definition" => Item::named(DefKind::Function, field(def, "name")),
        "class_definition" => Item::named(DefKind::Class, field(def, "name")),
        "expression_statement" => {
            let a = def.named_child(0).filter(|c| c.kind() == "assignment");
            match a
                .and_then(|a| field(a, "left"))
                .filter(|l| l.kind() == "identifier")
            {
                Some(left) => Item::named(DefKind::Assign, Some(left)),
                None => Item::other(),
            }
        }
        "import_statement" | "import_from_statement" | "future_import_statement" => {
            Item::of(DefKind::Import)
        }
        _ => Item::other(),
    }
}

/// `x.name` and `f(name=...)` are not references to a top-level `name`.
fn is_ref(n: Node) -> bool {
    let Some(p) = n.parent() else { return true };
    match p.kind() {
        "attribute" => field(p, "attribute") != Some(n),
        "keyword_argument" => field(p, "name") != Some(n),
        _ => true,
    }
}
