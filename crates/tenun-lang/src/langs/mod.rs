//! Language specs. One file per language family; [`ALL`] registers them.

use tenun_core::DefKind;
use tree_sitter::Node;

use crate::{Item, Lang};

mod c;
mod cpp;
mod csharp;
mod go;
mod java;
mod kotlin;
mod php;
mod python;
mod ruby;
mod rust;
mod scala;
mod swift;
mod typescript;

pub use c::C;
pub use cpp::CPP;
pub use csharp::CSHARP;
pub use go::GO;
pub use java::JAVA;
pub use kotlin::KOTLIN;
pub use php::PHP;
pub use python::PYTHON;
pub use ruby::RUBY;
pub use rust::RUST;
pub use scala::SCALA;
pub use swift::SWIFT;
pub use typescript::{JAVASCRIPT, TSX, TYPESCRIPT};

pub(crate) static ALL: &[&Lang] = &[
    &PYTHON,
    &TYPESCRIPT,
    &TSX,
    &JAVASCRIPT,
    &GO,
    &RUST,
    &JAVA,
    &CSHARP,
    &KOTLIN,
    &SWIFT,
    &C,
    &CPP,
    &RUBY,
    &PHP,
    &SCALA,
    &TEXT,
];

/// Text files Tenun versions without a grammar: each file is one definition,
/// so concurrent edits to one file conflict as a whole (never silently merge).
/// Lock files and secrets (`.env`) are deliberately absent.
pub static TEXT: Lang = Lang {
    id: "text",
    name: "Text",
    exts: &[
        "md",
        "markdown",
        "mdx",
        "txt",
        "rst",
        "adoc",
        "json",
        "jsonc",
        "json5",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "xml",
        "plist",
        "html",
        "htm",
        "css",
        "scss",
        "sass",
        "less",
        "svg",
        "sql",
        "graphql",
        "gql",
        "proto",
        "sh",
        "bash",
        "zsh",
        "fish",
        "ps1",
        "vue",
        "svelte",
        "astro",
        "csv",
        "tsv",
        "tf",
        "hcl",
        "dockerfile",
        "gradle",
        "properties",
        "xcconfig",
        "strings",
        "storyboard",
        "xib",
    ],
    grammar: || tree_sitter_javascript::LANGUAGE.into(),
    domain: "weft text body v1",
    comment: "#",
    ..GENERIC
};

/// `n`'s child in field `name`.
pub fn field<'t>(n: Node<'t>, name: &str) -> Option<Node<'t>> {
    n.child_by_field_name(name)
}

/// The first named child of `n` with this kind.
pub fn child_of_kind<'t>(n: Node<'t>, kind: &str) -> Option<Node<'t>> {
    let mut c = n.walk();
    let found = n.named_children(&mut c).find(|x| x.kind() == kind);
    found
}

/// A declaration with exactly one `decl_kind` child whose `name_field` is a
/// plain `name_kind`: returns that declarator and its name (`const x = 1`).
pub fn sole_declarator<'t>(
    n: Node<'t>,
    decl_kind: &str,
    name_field: &str,
    name_kind: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let mut c = n.walk();
    let ds: Vec<Node> = n
        .named_children(&mut c)
        .filter(|x| x.kind() == decl_kind)
        .collect();
    match ds.as_slice() {
        [d] => field(*d, name_field)
            .filter(|x| x.kind() == name_kind)
            .map(|x| (*d, x)),
        _ => None,
    }
}

/// A starting point for brace languages: `//` comments, any node with a
/// `name` field is a named definition, nothing is split.
pub(crate) const GENERIC: Lang = Lang {
    id: "",
    name: "",
    exts: &[],
    grammar: || tree_sitter_javascript::LANGUAGE.into(),
    domain: "",
    comment: "//",
    sep: "\n\n",
    strict: false,
    item: generic_item,
    ident: |k| matches!(k, "identifier" | "type_identifier"),
    is_ref: |_| true,
    leaf: |_| false,
};

pub(crate) fn generic_item<'t>(n: Node<'t>, _src: &str) -> Item<'t> {
    match field(n, "name") {
        Some(name) => Item::named(DefKind::Other, Some(name)),
        None => Item::other(),
    }
}
