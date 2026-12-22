mod common;
use common::*;

const SRC: &str = r#"use std::fmt;

/// A shopping cart.
#[derive(Debug, Default)]
pub struct Cart {
    items: Vec<u32>,
    owner: String,
}

pub enum Event {
    Added(u32),
    Cleared,
}

impl Cart {
    pub fn add(&mut self, price: u32) {
        self.items.push(price);
    }

    pub fn total(&self) -> u32 {
        self.items.iter().sum::<u32>() * (100 + TAX) / 100
    }
}

impl fmt::Display for Cart {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: {}", self.owner, self.total())
    }
}

pub trait Priced {
    fn price(&self) -> u32;

    fn free(&self) -> bool {
        self.price() == 0
    }
}

pub const TAX: u32 = 20;

mod tests {
    use super::*;

    #[test]
    fn empty() {
        assert_eq!(Cart::default().total(), 0);
    }
}
"#;

#[test]
fn splits_impls_traits_and_modules() {
    let k = keys("cart.rs", SRC);
    assert!(k[0].starts_with("_import_"));
    assert_eq!(
        k[1..],
        [
            "Cart#attr",
            "Cart",
            "Cart.items",
            "Cart.owner",
            "Cart.#end",
            "Event",
            "Event.Added",
            "Event.Cleared",
            "Event.#end",
            "impl Cart",
            "impl Cart.add",
            "impl Cart.total",
            "impl Cart.#end",
            "impl fmt::Display for Cart",
            "impl fmt::Display for Cart.fmt",
            "impl fmt::Display for Cart.#end",
            "Priced",
            "Priced.price",
            "Priced.free",
            "Priced.#end",
            "TAX",
            "tests",
            &k[23],
            "tests.empty#attr",
            "tests.empty",
            "tests.#end",
        ]
    );
    assert!(k[23].starts_with("tests._import_"));
}

#[test]
fn other_items() {
    let src = "extern crate alloc;\n\nimpl<T: Clone> Priced for Vec<T> {\n    fn price(&self) -> u32 { 0 }\n}\n\nimpl !Send for Cart {}\n\nextern \"C\" {\n    fn abs(x: i32) -> i32;\n}\n\nmacro_rules! m {\n    () => {};\n}\n\nm!();\n\nstatic S: &str = \"s\";\n\ntype Id = u64;\n\nmod io;\n";
    let k = keys("x.rs", src);
    assert!(k[0].starts_with("_import_"));
    assert_eq!(
        k[1..],
        [
            "impl Priced for Vec<T>",
            "impl Priced for Vec<T>.price",
            "impl Priced for Vec<T>.#end",
            "impl !Send for Cart",
            "extern \"C\"",
            "extern \"C\".abs",
            "extern \"C\".#end",
            "m",
            "m!",
            "S",
            "Id",
            "io"
        ]
    );
    assert_roundtrip("x.rs", src);
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.rs", SRC);
    assert_roundtrip("x.rs", "struct P { x: i32, y: i32 }\n\nimpl P { fn new() -> Self { P { x: 0, y: 0 } } }\n\nenum E { A, B }\n\n#[test]\nfn t() {}\n");
}

#[test]
fn paths_fields_and_macro_selectors_are_not_references() {
    let src = "fn total() -> u32 { 0 }\n\nfn f(c: Cart) -> u32 {\n    println!(\"{}\", c.total);\n    Cart::total(&c) + c.total() + total()\n}\n";
    let renamed = src
        .replace("fn total()", "fn sum()")
        .replace("+ total()", "+ sum()");
    let (out, conflict) = merge3("x.rs", src, &renamed, src);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("c.total);") && out.contains("Cart::total(&c) + c.total() + sum()"),
        "{out}"
    );
}

#[test]
fn different_methods_of_one_impl_merge() {
    let a = SRC.replace(
        "self.items.push(price);",
        "self.items.push(price);\n        self.items.sort();",
    );
    let b = SRC.replace("(100 + TAX) / 100", "(100 + TAX) / 50");
    let (out, conflict) = merge3("cart.rs", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("self.items.sort();") && out.contains("/ 50"),
        "{out}"
    );
}

#[test]
fn concurrent_fields_and_variants_merge() {
    let a = SRC.replace(
        "    owner: String,\n",
        "    owner: String,\n    paid: bool,\n",
    );
    let b = SRC.replace("    Cleared,\n", "    Cleared,\n    Paid,\n");
    let (out, conflict) = merge3("cart.rs", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("paid: bool,") && out.contains("Paid,"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("/ 100", "/ 1");
    let b = SRC.replace("/ 100", "/ 2");
    let (out, conflict) = merge3("cart.rs", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "fn ok() -> i32 { 1 }\n\nfn broken( {\n";
    let k = keys("x.rs", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip("x.rs", "fn ok() -> i32 { 1 }\n");
}
