mod common;
use common::*;

const SRC: &str = r#"package shop

import kotlin.math.max

// A shopping cart.
class Cart(val owner: String) {
    private val items = mutableListOf<Item>()

    constructor() : this("guest")

    fun add(item: Item) {
        items.add(item)
    }

    fun add(item: Item, n: Int) {
        repeat(n) { add(item) }
    }

    fun total(): Double = items.sumOf { it.price } * (1 + TAX)

    companion object {
        const val LIMIT = 100

        fun empty() = Cart()
    }

    inner class Line {
        val qty = 1
    }
}

enum class Size(val ml: Int) {
    SMALL(250),
    LARGE(500) {
        override fun label() = "big"
    };

    open fun label() = name.lowercase()
}

object Registry {
    val carts = mutableListOf<Cart>()
}

data class Item(val name: String, val price: Double)

typealias Carts = List<Cart>

const val TAX = 0.2

fun checkout(cart: Cart): Double = max(cart.total(), 0.0)
"#;

#[test]
fn splits_classes_objects_and_enums_into_members() {
    let k = keys("cart.kt", SRC);
    assert!(k[0].starts_with("_import_") && k[1].starts_with("_import_"));
    assert_eq!(
        k[2..],
        [
            "Cart",
            "Cart.items",
            "Cart.constructor",
            "Cart.add",
            "Cart.add#2",
            "Cart.total",
            "Cart.Companion",
            "Cart.Companion.LIMIT",
            "Cart.Companion.empty",
            "Cart.Companion.#end",
            "Cart.Line",
            "Cart.Line.qty",
            "Cart.Line.#end",
            "Cart.#end",
            "Size",
            "Size.SMALL",
            "Size.LARGE",
            "Size.label",
            "Size.#end",
            "Registry",
            "Registry.carts",
            "Registry.#end",
            "Item",
            "Carts",
            "TAX",
            "checkout",
        ]
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.kt", SRC);
    assert_roundtrip(
        "build.gradle.kts",
        "plugins {\n    kotlin(\"jvm\")\n}\n\ndependencies {\n    implementation(\"a:b:1\")\n}\n",
    );
    assert_roundtrip(
        "e.kt",
        "enum class E { A, B }\n\nclass One { val a = 1; val b = 2 }\n\nval s = \"x ${TAX} y\"\n",
    );
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace(
        "items.add(item)\n",
        "items.add(item)\n        println(item)\n",
    );
    let b = SRC.replace("fun empty() = Cart()", "fun empty() = Cart(\"nobody\")");
    let (out, conflict) = merge3("cart.kt", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("println(item)") && out.contains("Cart(\"nobody\")"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("(1 + TAX)", "(1 + TAX + 0.1)");
    let b = SRC.replace("(1 + TAX)", "(2 + TAX)");
    let (out, conflict) = merge3("cart.kt", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn overloads_stay_distinct() {
    let a = SRC.replace("items.add(item)\n", "items.add(0, item)\n");
    let b = SRC.replace("repeat(n) { add(item) }", "repeat(n) { add(item); }");
    let (out, conflict) = merge3("cart.kt", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("items.add(0, item)") && out.contains("add(item); }"),
        "{out}"
    );
}

#[test]
fn top_level_references_resolve_but_selectors_do_not() {
    let lang = tenun_lang::lang_for("cart.kt").unwrap();
    let stmts = tenun_lang::parse_module(lang, SRC).unwrap();
    let total = stmts.iter().find(|s| s.name == "Cart.total").unwrap();
    let body = tenun_lang::to_body(total, &|n| {
        ["TAX", "items", "sumOf", "price"]
            .contains(&n)
            .then_some(tenun_core::RefTarget::SelfDef)
    });
    let names: Vec<&str> = body
        .refs
        .iter()
        .map(|r| &total.text[r.start as usize..r.end as usize])
        .collect();
    assert_eq!(names, ["items", "TAX"]);
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "fun ok() = 1\n\nclass Broken {\n    fun f( {\n}\n";
    let k = keys("x.kt", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip("x.kt", src);
    assert_roundtrip("y.kt", "fun ok() = 1\n\nfun broken( {\n");
}
