mod common;
use common::*;

const SRC: &str = r#"#include <vector>

using namespace std;

namespace shop {

// A shopping cart.
class Cart : public Base {
 public:
  Cart();
  void add(const Item& item);
  long total() const { return sum_; }

  template <typename T>
  T as() const {
    return T(sum_);
  }

 private:
  vector<Item> items_;
  long sum_ = 0;
};

Cart::Cart() : sum_(0) {}

void Cart::add(const Item& item) {
  items_.push_back(item);
  sum_ += item.price;
}

template <typename T>
T clamp(T v, T lo, T hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

}  // namespace shop

extern "C" {
int cart_count(void);
}

using Prices = std::vector<long>;
"#;

#[test]
fn splits_namespaces_and_classes_into_members() {
    let k = keys("cart.cpp", SRC);
    assert!(k[0].starts_with("_import_") && k[1].starts_with("_import_"));
    assert_eq!(
        k[2..],
        [
            "shop",
            "shop.Cart",
            "shop.Cart.public:",
            "shop.Cart.Cart",
            "shop.Cart.add",
            "shop.Cart.total",
            "shop.Cart.as",
            "shop.Cart.private:",
            "shop.Cart.items_",
            "shop.Cart.sum_",
            "shop.Cart.#end",
            "shop.Cart::Cart",
            "shop.Cart::add",
            "shop.clamp",
            "shop.#end",
            "extern \"C\"",
            "extern \"C\".decl cart_count",
            "extern \"C\".#end",
            "Prices"
        ]
    );
}

#[test]
fn out_of_class_definitions_and_templates() {
    let src = "template <typename T>\nint Box<T>::size() const { return 1; }\n\nFoo::~Foo() {}\n\nbool operator==(const A& a, const A& b) { return true; }\n\ntemplate <> int max<int>(int a, int b) { return a; }\n\nclass Fwd;\n";
    assert_eq!(
        keys("x.cc", src),
        [
            "Box<T>::size",
            "Foo::~Foo",
            "operator==",
            "max<int>",
            "decl Fwd"
        ]
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.cpp", SRC);
    assert_roundtrip("cart.hpp", "#pragma once\n\nnamespace a::b {\nstruct P { int x; };\nnamespace {\nint hidden = 1;\n}  // namespace\n}  // namespace a::b\n");
}

#[test]
fn qualified_names_are_not_references() {
    let src = "int add;\n\nvoid f(Cart& c) {\n  c.add(1);\n  shop::add(2);\n}\n";
    let a = src.replace("int add;", "int plus;");
    let (out, conflict) = merge3("x.cpp", src, &a, src);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("c.add(1);") && out.contains("shop::add(2);"),
        "{out}"
    );
}

#[test]
fn different_methods_merge() {
    let a = SRC.replace("sum_ += item.price;", "sum_ += item.price * item.qty;");
    let b = SRC.replace("return sum_; }", "return sum_ + 1; }");
    let (out, conflict) = merge3("cart.cpp", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("item.price * item.qty") && out.contains("return sum_ + 1;"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace(
        "items_.push_back(item);",
        "items_.push_back(item);\n  log(1);",
    );
    let b = SRC.replace(
        "items_.push_back(item);",
        "items_.push_back(item);\n  log(2);",
    );
    let (out, conflict) = merge3("cart.cpp", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "int ok() { return 1; }\n\nclass Broken { void f( };\n";
    let k = keys("x.cpp", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip(
        "x.cpp",
        "int ok() { return 1; }\n\nTEST_F(Suite, Name) {\n  EXPECT_EQ(1, ok());\n}\n",
    );
}
