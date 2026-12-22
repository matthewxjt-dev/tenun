mod common;
use common::*;

const SRC: &str = r#"using System;
using System.Collections.Generic;

namespace Shop
{
    // A shopping cart.
    public class Cart
    {
        private readonly List<Item> items = new();

        public Cart(int capacity)
        {
            items.Capacity = capacity;
        }

        public int Count => items.Count;

        [Obsolete("Use AddRange")]
        public void Add(Item item)
        {
            items.Add(item);
        }

        public void Add(Item item, int n)
        {
            for (var i = 0; i < n; i++) Add(item);
        }

        public decimal Total()
        {
            return items.Sum(i => i.Price) * (1 + Tax.Rate);
        }
    }

    public record Item(decimal Price);

    public enum Size
    {
        Small,
        Large = 2,
    }

    public interface ICheckout
    {
        decimal Pay(Cart cart);
    }
}
"#;

#[test]
fn splits_namespaces_and_types_into_members() {
    let k = keys("cart.cs", SRC);
    assert!(k[0].starts_with("_import_") && k[1].starts_with("_import_"));
    assert_eq!(
        k[2..],
        [
            "Shop",
            "Shop.Cart",
            "Shop.Cart.items",
            "Shop.Cart.Cart",
            "Shop.Cart.Count",
            "Shop.Cart.Add",
            "Shop.Cart.Add#2",
            "Shop.Cart.Total",
            "Shop.Cart.#end",
            "Shop.Item",
            "Shop.Size",
            "Shop.Size.Small",
            "Shop.Size.Large",
            "Shop.Size.#end",
            "Shop.ICheckout",
            "Shop.ICheckout.Pay",
            "Shop.ICheckout.#end",
            "Shop.#end",
        ]
    );
}

#[test]
fn attributes_travel_with_their_member() {
    let lang = tenun_lang::lang_for("cart.cs").unwrap();
    let defs = tenun_lang::parse_module(lang, SRC).unwrap();
    let add = defs.iter().find(|s| s.name == "Shop.Cart.Add").unwrap();
    assert!(
        add.text
            .trim_start()
            .starts_with("[Obsolete(\"Use AddRange\")]"),
        "{}",
        add.text
    );
}

#[test]
fn file_scoped_namespace_keeps_types_top_level() {
    let src = "namespace Shop;\n\nusing System;\n\npublic static class Tax\n{\n    public const decimal Rate = 0.2m;\n\n    public static decimal Of(decimal x) => x * Rate;\n}\n";
    let k = keys("tax.cs", src);
    assert_eq!(k[0], "namespace Shop");
    assert!(k[1].starts_with("_import_"));
    assert_eq!(k[2..], ["Tax", "Tax.Rate", "Tax.Of", "Tax.#end"]);
    assert_roundtrip("tax.cs", src);
}

#[test]
fn operators_indexers_and_destructors_get_stable_keys() {
    let src = "struct Money\n{\n    public static Money operator +(Money a, Money b) => a;\n\n    public static explicit operator decimal(Money m) => 0;\n\n    public int this[int i] => i;\n\n    ~Money() { }\n}\n";
    assert_eq!(
        keys("money.cs", src),
        [
            "Money",
            "Money.operator +",
            "Money.explicit operator decimal",
            "Money.this[]",
            "Money.~Money",
            "Money.#end"
        ]
    );
    assert_roundtrip("money.cs", src);
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.cs", SRC);
    assert_roundtrip("main.cs", "using System;\n\nConsole.WriteLine(Greet(\"x\"));\n\nstatic string Greet(string n) => $\"hi {n}\";\n\nclass A { int x; }\n");
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace(
        "items.Capacity = capacity;",
        "items.Capacity = capacity;\n            Console.WriteLine(capacity);",
    );
    let b = SRC.replace("(1 + Tax.Rate)", "(2 + Tax.Rate)");
    let (out, conflict) = merge3("cart.cs", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("Console.WriteLine(capacity);") && out.contains("(2 + Tax.Rate)"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("(1 + Tax.Rate)", "(2 + Tax.Rate)");
    let b = SRC.replace("(1 + Tax.Rate)", "(3 + Tax.Rate)");
    let (out, conflict) = merge3("cart.cs", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "class Ok { int F() { return 1; } }\n\nclass Broken { void M( { }\n";
    let k = keys("x.cs", src);
    assert_eq!(k[0], "Ok");
    assert_roundtrip("x.cs", "class Ok { int F() { return 1; } }\n");
}
