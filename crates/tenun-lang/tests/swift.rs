mod common;
use common::*;

const SRC: &str = r#"import Foundation

let taxRate = 0.2

// A shopping cart.
final class Cart {
    private var items: [Item] = []

    init(items: [Item]) {
        self.items = items
    }

    func add(_ item: Item) {
        items.append(item)
    }

    func add(_ item: Item, times: Int) {
        for _ in 0..<times { add(item) }
    }

    var total: Double {
        items.reduce(0) { $0 + $1.price } * (1 + taxRate)
    }
}

struct Item {
    let price: Double
}

enum Size {
    case small, medium
    case large
}

protocol Checkout {
    func pay(_ cart: Cart) -> Double
}

extension Cart: Equatable {
    static func == (l: Cart, r: Cart) -> Bool {
        l.total == r.total
    }
}

func checkout(_ cart: Cart) -> Double {
    cart.total
}
"#;

#[test]
fn splits_types_and_extensions_into_members() {
    let k = keys("cart.swift", SRC);
    assert!(k[0].starts_with("_import_"));
    assert_eq!(
        k[1..],
        [
            "taxRate",
            "Cart",
            "Cart.items",
            "Cart.init(items:)",
            "Cart.add(_:)",
            "Cart.add(_:times:)",
            "Cart.total",
            "Cart.#end",
            "Item",
            "Item.price",
            "Item.#end",
            "Size",
            "Size.case small, medium",
            "Size.case large",
            "Size.#end",
            "Checkout",
            "Checkout.pay(_:)",
            "Checkout.#end",
            "extension Cart: Equatable",
            "extension Cart: Equatable.==(l:r:)",
            "extension Cart: Equatable.#end",
            "checkout",
        ]
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.swift", SRC);
    assert_roundtrip("main.swift", "import UIKit\n\nstruct P { var x = 0 }\n\nprint(\"hi \\(P().x)\")\n\nactor A {\n    func run() async {}\n}\n");
}

#[test]
fn different_methods_of_one_type_merge() {
    let a = SRC.replace(
        "items.append(item)",
        "items.append(item)\n        print(item)",
    );
    let b = SRC.replace("(1 + taxRate)", "(2 + taxRate)");
    let (out, conflict) = merge3("cart.swift", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("print(item)") && out.contains("(2 + taxRate)"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("(1 + taxRate)", "(2 + taxRate)");
    let b = SRC.replace("(1 + taxRate)", "(3 + taxRate)");
    let (out, conflict) = merge3("cart.swift", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn renaming_a_top_level_name_rewrites_references_but_not_members() {
    let lang = tenun_lang::lang_for("cart.swift").unwrap();
    let defs = tenun_lang::parse_module(
        lang,
        "let total = 1\n\nfunc f(c: Cart) -> Int {\n    c.total + total + g(total: 2)\n}\n",
    )
    .unwrap();
    let f = defs.iter().find(|s| s.name == "f").unwrap();
    let resolve = |n: &str| (n == "total").then_some(tenun_core::RefTarget::SelfDef);
    let refs = tenun_lang::to_body(f, &resolve).refs;
    assert_eq!(
        refs.iter()
            .filter(|r| &f.text[r.start as usize..r.end as usize] == "total")
            .count(),
        1
    );
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "func ok() -> Int { 1 }\n\nfunc broken( { \n";
    let k = keys("x.swift", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip("x.swift", "func ok() -> Int { 1 }\n");
}
