//! C++, with C's classifier. Namespaces, classes, structs, unions and
//! `extern "C" {}` blocks are split into members; templates are named by what
//! they declare. Out-of-class definitions are keyed `Foo::bar`, apart from
//! the in-class declaration `Foo.bar`. `.h` is C++: its grammar parses
//! nearly all C headers too, while C's breaks on every class.

use super::c::BASE;
use crate::Lang;

pub static CPP: Lang = Lang {
    id: "cpp",
    name: "C++",
    exts: &["cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++"],
    grammar: || tree_sitter_cpp::LANGUAGE.into(),
    domain: "weft cpp body v1",
    ident: |k| matches!(k, "identifier" | "type_identifier" | "namespace_identifier"),
    ..BASE
};
