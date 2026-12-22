mod common;
use common::*;

const SRC: &str = r#"package shop

import (
	"fmt"
	"strings"
)

// Cart holds items.
type Cart struct {
	Items []Item
	Owner string
}

type Item struct{ Price int }

const (
	Tax  = 20
	Base = 100
)

var registry = map[string]*Cart{}

func (c Cart) String() string {
	return fmt.Sprintf("%s: %d", strings.ToUpper(c.Owner), c.Total())
}

func (c *Cart) Total() int {
	t := Base
	for _, i := range c.Items {
		t += i.Price
	}
	return t * (100 + Tax) / 100
}

func (i Item) String() string {
	return fmt.Sprint(i.Price)
}

func New(owner string) *Cart {
	c := &Cart{Owner: owner}
	registry[owner] = c
	return c
}
"#;

#[test]
fn keys_methods_by_receiver_and_splits_groups() {
    assert_eq!(
        keys("shop.go", SRC),
        [
            "package",
            "import",
            "import.\"fmt\"",
            "import.\"strings\"",
            "import.#end",
            "Cart",
            "Cart.Items",
            "Cart.Owner",
            "Cart.#end",
            "Item",
            "const Tax",
            "const Tax.Tax",
            "const Tax.Base",
            "const Tax.#end",
            "registry",
            "(Cart).String",
            "(*Cart).Total",
            "(Item).String",
            "New",
        ]
    );
}

#[test]
fn other_declarations() {
    let src = "package p\n\nimport \"os\"\n\ntype (\n\tA int\n\tB = string\n)\n\nvar (\n\tx, y = 1, 2\n)\n\nvar a, b int\n\ntype G[K comparable] map[K]int\n\nfunc (g *G[K]) Len() int { return len(*g) }\n\ntype R interface {\n\tRead(p []byte) (int, error)\n\tfmt.Stringer\n}\n";
    let k = keys("p.go", src);
    assert!(k[1].starts_with("_import_"));
    assert_eq!(
        k[2..],
        [
            "type A",
            "type A.A",
            "type A.B",
            "type A.#end",
            "var x, y",
            "var x, y.x, y",
            "var x, y.#end",
            "a, b",
            "G",
            "(*G).Len",
            "R",
            "R.Read",
            "R.fmt.Stringer",
            "R.#end"
        ]
    );
    assert_roundtrip("p.go", src);
}

#[test]
fn roundtrip() {
    assert_roundtrip("shop.go", SRC);
    assert_roundtrip("x.go", "package x\n\nimport ( \"a\"; \"b\" )\n\ntype T struct { A, B int; C string }\n\nconst ( X = iota // first\n\tY\n)\n");
}

#[test]
fn selectors_and_literal_keys_are_not_references() {
    // Renaming `Owner` the constant must leave `c.Owner` and `Cart{Owner: ...}` alone.
    let src = "package p\n\nconst Owner = \"me\"\n\nfunc f(c Cart) string {\n\treturn c.Owner + Owner\n}\n\nfunc g() Cart {\n\treturn Cart{Owner: Owner}\n}\n";
    let renamed = src
        .replace("const Owner", "const Me")
        .replace("+ Owner", "+ Me")
        .replace(": Owner}", ": Me}");
    let (out, conflict) = merge3("p.go", src, &renamed, src);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("c.Owner + Me") && out.contains("Cart{Owner: Me}"),
        "{out}"
    );
}

#[test]
fn different_methods_merge() {
    let a = SRC.replace("t := Base", "t := Base + 1");
    let b = SRC.replace("fmt.Sprint(i.Price)", "fmt.Sprintf(\"$%d\", i.Price)");
    let (out, conflict) = merge3("shop.go", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("t := Base + 1") && out.contains("\"$%d\""),
        "{out}"
    );
}

#[test]
fn concurrent_imports_and_fields_merge() {
    let a = SRC
        .replace("\t\"fmt\"\n", "\t\"errors\"\n\t\"fmt\"\n")
        .replace("\tOwner string\n", "\tOwner string\n\tPaid  bool\n");
    let b = SRC
        .replace("\t\"strings\"\n", "\t\"strings\"\n\t\"time\"\n")
        .replace("\tBase = 100\n", "\tBase = 100\n\tMax  = 9\n");
    let (out, conflict) = merge3("shop.go", SRC, &a, &b);
    assert!(!conflict, "{out}");
    for s in ["\"errors\"", "\"time\"", "Paid  bool", "Max  = 9"] {
        assert!(out.contains(s), "{s}: {out}");
    }
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("t := Base", "t := 1");
    let b = SRC.replace("t := Base", "t := 2");
    let (out, conflict) = merge3("shop.go", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "package p\n\nfunc ok() int { return 1 }\n\nfunc broken( {\n";
    let k = keys("x.go", src);
    assert_eq!(k[..2], ["package", "ok"]);
    assert_roundtrip("x.go", "package p\n\nfunc ok() int { return 1 }\n");
}
