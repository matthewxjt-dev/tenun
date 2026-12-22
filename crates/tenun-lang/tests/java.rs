mod common;
use common::*;

const SRC: &str = r#"package shop;

import java.util.ArrayList;
import java.util.List;

// A shopping cart.
public class Cart {
    private final List<Item> items = new ArrayList<>();

    public Cart() {
        super();
    }

    public void add(Item item) {
        items.add(item);
    }

    public void add(Item item, int n) {
        for (int i = 0; i < n; i++) add(item);
    }

    public double total() {
        return items.stream().mapToDouble(i -> i.price).sum() * Tax.RATE;
    }

    static class Line {
        int qty;

        int qty() {
            return qty;
        }
    }
}

enum Tax {
    STANDARD(0.2),
    REDUCED(0.05) {
        @Override
        double rate() {
            return 0.0;
        }
    },
    ZERO(0.0);

    static final double RATE = 0.2;

    private final double v;

    Tax(double v) {
        this.v = v;
    }

    double rate() {
        return v;
    }
}

enum Size {
    SMALL,
    LARGE,
}

record Item(String name, double price) {
    Item {
        if (price < 0) throw new IllegalArgumentException();
    }
}
"#;

#[test]
fn splits_classes_enums_and_records_into_members() {
    let k = keys("Cart.java", SRC);
    assert!(
        k[0].starts_with("_import_")
            && k[1].starts_with("_import_")
            && k[2].starts_with("_import_")
    );
    assert_eq!(
        k[3..],
        [
            "Cart",
            "Cart.items",
            "Cart.Cart",
            "Cart.add",
            "Cart.add#2",
            "Cart.total",
            "Cart.Line",
            "Cart.Line.qty",
            "Cart.Line.qty#2",
            "Cart.Line.#end",
            "Cart.#end",
            "Tax",
            "Tax.RATE",
            "Tax.v",
            "Tax.Tax",
            "Tax.rate",
            "Tax.#end",
            "Size",
            "Size.SMALL",
            "Size.LARGE",
            "Size.#end",
            "Item",
            "Item.Item",
            "Item.#end",
        ]
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("Cart.java", SRC);
    assert_roundtrip("E.java", "enum E { A, B }\n\nenum F {\n    A, B;\n\n    void f() {}\n}\n\nenum G {\n    A,\n    B;\n}\n");
    assert_roundtrip("I.java", "interface I {\n    int X = 1;\n\n    void f();\n}\n\n@interface Ann {\n    String value() default \"\";\n}\n\nclass One { int a; int b; }\n");
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace("items.add(item);", "items.add(item);\n        log(item);");
    let b = SRC.replace("return v;", "return v * 2;");
    let (out, conflict) = merge3("Cart.java", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("log(item);") && out.contains("return v * 2;"),
        "{out}"
    );
}

#[test]
fn enum_constants_and_methods_merge() {
    let a = SRC.replace("ZERO(0.0);", "ZERO(0.0),\n    DOUBLE(0.4);");
    let b = SRC.replace("this.v = v;", "this.v = Math.abs(v);");
    let (out, conflict) = merge3("Cart.java", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("    ZERO(0.0),\n    DOUBLE(0.4);\n") && out.contains("Math.abs(v)"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("return v;", "return v + 1;");
    let b = SRC.replace("return v;", "return v + 2;");
    let (out, conflict) = merge3("Cart.java", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn overloads_stay_distinct() {
    let a = SRC.replace("items.add(item);\n", "items.add(0, item);\n");
    let b = SRC.replace("i < n; i++", "i < n; i += 1");
    let (out, conflict) = merge3("Cart.java", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("items.add(0, item);") && out.contains("i += 1"),
        "{out}"
    );
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "class Ok {\n    int f() {\n        return 1;\n    }\n\n    void g( {\n    }\n\n    int h() {\n        return 2;\n    }\n}\n\nclass Broken { void f( { }\n";
    let k = keys("X.java", src);
    assert_eq!(k[..2], ["Ok", "Ok.f"]);
    assert!(k.contains(&"Ok.h".to_string()), "{k:?}");
    assert_roundtrip("X.java", src);
}
