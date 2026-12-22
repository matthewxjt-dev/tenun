mod common;
use common::*;

const SRC: &str = r#"package shop

import scala.collection.mutable

// A shopping cart.
class Cart(val owner: String) {
  private val items = mutable.ListBuffer.empty[Item]

  def this() = this("guest")

  def add(item: Item): Unit = {
    items += item
  }

  def add(item: Item, n: Int): Unit = {
    (1 to n).foreach(_ => add(item))
  }

  def total: Double = items.map(_.price).sum * (1 + Tax)
}

object Cart {
  def empty: Cart = new Cart()
}

trait Priced {
  def price: Double
}

case class Item(name: String, price: Double) extends Priced

enum Size:
  case Small, Medium
  case Large(ml: Int)

  def label: String = toString.toLowerCase

object Registry:
  val carts = mutable.ListBuffer.empty[Cart]

  def register(c: Cart): Unit = carts += c

val Tax = 0.2

def checkout(cart: Cart): Double = math.max(cart.total, 0.0)
"#;

#[test]
fn splits_classes_objects_traits_and_enums_into_members() {
    let k = keys("Cart.scala", SRC);
    assert!(k[0].starts_with("_import_") && k[1].starts_with("_import_"));
    assert_eq!(
        k[2..],
        [
            "Cart",
            "Cart.items",
            "Cart.this",
            "Cart.add",
            "Cart.add#2",
            "Cart.total",
            "Cart.#end",
            "Cart$",
            "Cart$.empty",
            "Cart$.#end",
            "Priced",
            "Priced.price",
            "Priced.#end",
            "Item",
            "Size",
            "Size.case Small",
            "Size.case Large",
            "Size.label",
            "Registry",
            "Registry.carts",
            "Registry.register",
            "Tax",
            "checkout",
        ]
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("Cart.scala", SRC);
    assert_roundtrip("p.scala", "package a {\n  object B {\n    val x = s\"v ${Tax}\"\n  }\n}\n\nobject One { val a = 1; val b = 2 }\n");
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace("items += item\n", "items += item\n    println(item)\n");
    let b = SRC.replace(
        "def empty: Cart = new Cart()",
        "def empty: Cart = new Cart(\"nobody\")",
    );
    let (out, conflict) = merge3("Cart.scala", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("println(item)") && out.contains("new Cart(\"nobody\")"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("(1 + Tax)", "(1 + Tax + 0.1)");
    let b = SRC.replace("(1 + Tax)", "(2 + Tax)");
    let (out, conflict) = merge3("Cart.scala", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn overloads_stay_distinct() {
    let a = SRC.replace("items += item\n", "items.prepend(item)\n");
    let b = SRC.replace("(1 to n)", "(0 until n)");
    let (out, conflict) = merge3("Cart.scala", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("items.prepend(item)") && out.contains("(0 until n)"),
        "{out}"
    );
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "def ok = 1\n\ndef broken( = {\n";
    let k = keys("x.scala", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip("x.scala", src);
}
