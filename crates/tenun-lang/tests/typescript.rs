mod common;
use common::*;

const SRC: &str = r#"import { db } from "./db";

// A shopping cart.
export class Cart {
  private items: Item[] = [];

  add(item: Item): void {
    this.items.push(item);
  }

  total(): number {
    return this.items.reduce((s, i) => s + i.price, 0);
  }
}

export interface Item {
  price: number;
}

export const TAX = 0.2;

export function checkout(cart: Cart): number {
  return cart.total() * (1 + TAX);
}
"#;

#[test]
fn splits_classes_into_members() {
    let k = keys("cart.ts", SRC);
    assert!(k[0].starts_with("_import_"));
    assert_eq!(
        k[1..],
        [
            "Cart",
            "Cart.items",
            "Cart.add",
            "Cart.total",
            "Cart.#end",
            "Item",
            "TAX",
            "checkout"
        ]
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.ts", SRC);
    assert_roundtrip("cart.tsx", SRC);
    assert_roundtrip("cart.js", "import x from 'y';\n\nclass A {\n  a = 1;\n  f() {\n    return x;\n  }\n}\n\nconst g = () => 1;\n");
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace(
        "this.items.push(item);",
        "this.items.push(item);\n    db.save(item);",
    );
    let b = SRC.replace("s + i.price, 0", "s + i.price, 10");
    let (out, conflict) = merge3("cart.ts", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("db.save(item);") && out.contains("s + i.price, 10"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("s + i.price, 0", "s + i.price, 1");
    let b = SRC.replace("s + i.price, 0", "s + i.price, 2");
    let (out, conflict) = merge3("cart.ts", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "function ok() { return 1; }\n\nfunction broken( { \n";
    let k = keys("x.ts", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip("x.ts", "function ok() { return 1; }\n");
}

#[test]
fn export_is_byte_exact() {
    // Consecutive imports, irregular blank lines, and a trailing comment block.
    let src =
        "import a from \"a\";\nimport b from \"b\";\n\n\n\nconst x = a;\nconst y = b;\n\n// done\n";
    let k = tenun_core::Keypair::derive("exact", 0);
    let mut repo = tenun_core::Repo::new();
    commit(&mut repo, &k, "x.ts", src);
    assert_eq!(tenun_lang::render_all(&repo)["x.ts"], src);
}

#[test]
fn crlf_files_keep_their_line_endings() {
    let src =
        "export function a() {\r\n  return 1;\r\n}\r\n\r\nexport class B {\r\n  f() {}\r\n}\r\n";
    let k = tenun_core::Keypair::derive("crlf", 0);
    let mut repo = tenun_core::Repo::new();
    commit(&mut repo, &k, "x.ts", src);
    assert_eq!(tenun_lang::render_all(&repo)["x.ts"], src);
}

#[test]
fn adding_one_function_changes_nothing_else() {
    // Dogfood B5: an export used to add blank lines across the whole file.
    let a = SRC.replace(
        "export const TAX = 0.2;\n",
        "export const TAX = 0.2;\nexport const FEE = 1;\n",
    );
    let (out, conflict) = merge3("cart.ts", SRC, &a, SRC);
    assert!(!conflict);
    assert_eq!(out, a);
}

/// Dogfood on Engine (Oct 31): a one-line class with a member
/// (`class E extends Error { constructor(m) { super(m); } }`) came back from
/// checkout split over three lines, so every fresh tree showed phantom edits.
#[test]
fn one_line_class_roundtrips_byte_exact() {
    let src = "class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }\n\nexport class BadRequest extends Error { constructor(m) { super(m); this.status = 400; } }\nexport class NotButtons extends BadRequest { constructor(m) { super(m); this.rewrite = true; } }\n\nexport const x = 1;\n";
    assert_roundtrip("app.mjs", src);
    assert_roundtrip("app.ts", src);
    assert_roundtrip(
        "app.js",
        "class A { a = 1; f() { return 2; } }\nclass B {\n  g() {}\n}\n",
    );
}
