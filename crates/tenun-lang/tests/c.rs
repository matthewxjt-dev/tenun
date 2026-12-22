mod common;
use common::*;

const SRC: &str = r#"#include <stdio.h>
#include "cart.h"

#define TAX 20
#define PCT(x) ((x) * TAX / 100)

#ifndef NDEBUG
static int checks;
#endif

// A shopping cart.
struct cart {
    int n;
    long items[16];
};

typedef struct {
    long price;
    const char *name;
} item_t;

typedef long (*pricer_t)(const struct cart *);

union num { int i; double d; };

enum mode { CASH, CARD };

static const char *greeting = "hello, world";

long total(const struct cart *c);

long total(const struct cart *c) {
    long s = 0;
    for (int i = 0; i < c->n; i++)
        s += c->items[i];
    return s;
}

static char *label(int n) {
    return n ? "cart" : "empty";
}

long checkout(struct cart *c) {
    return total(c) + PCT(total(c));
}
"#;

#[test]
fn names_top_level_definitions() {
    let k = keys("cart.c", SRC);
    assert!(k[0].starts_with("_import_") && k[1].starts_with("_import_"));
    assert_eq!(
        k[2..],
        [
            "TAX",
            "PCT",
            "#ifndef NDEBUG",
            "cart",
            "cart.n",
            "cart.items",
            "cart.#end",
            "item_t",
            "item_t.price",
            "item_t.name",
            "item_t.#end",
            "pricer_t",
            "num",
            "mode",
            "greeting",
            "decl total",
            "total",
            "label",
            "checkout"
        ]
    );
}

#[test]
fn declarators_and_kinds() {
    let lang = tenun_lang::lang_for("x.c").unwrap();
    let src = "int (*handler)(int);\nint (*factory(int a))(int) { return 0; }\nint a, b = 2;\nstruct fwd;\n";
    let v = tenun_lang::parse_module(lang, src).unwrap();
    let got: Vec<_> = v.iter().map(|s| (s.name.as_str(), s.kind)).collect();
    use tenun_core::DefKind::*;
    assert_eq!(
        got,
        [
            ("handler", Assign),
            ("factory", Function),
            ("a,b", Assign),
            ("decl fwd", Class)
        ]
    );
    assert_eq!(
        tenun_lang::parse_module(lang, "#include <x.h>\n").unwrap()[0].kind,
        Import
    );
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.c", SRC);
    assert_roundtrip("cart.h", "#ifndef CART_H\n#define CART_H\n\n#if defined(A) && \\\n    B > 1\nint f(void);\n#elif C\nint g(void);\n#else\nint h(void);\n#endif\n\n#endif /* CART_H */\n");
    assert_roundtrip(
        "x.c",
        "struct one { int a; };\nstruct s {\n  int a; // trailing\n  int b;\n} v;\n",
    );
}

#[test]
fn field_selectors_are_not_references() {
    let src = "int n;\n\nint f(struct cart *c) {\n    return c->n + c.n;\n}\n";
    let a = src.replace("int n;", "int count;");
    let (out, conflict) = merge3("x.c", src, &a, src);
    assert!(!conflict, "{out}");
    assert!(out.contains("c->n + c.n"), "{out}");
}

#[test]
fn different_functions_merge() {
    let a = SRC.replace("return s;", "return s > 0 ? s : 0;");
    let b = SRC.replace("\"empty\"", "\"none\"");
    let (out, conflict) = merge3("cart.c", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("s > 0 ? s : 0") && out.contains("\"none\""),
        "{out}"
    );
}

#[test]
fn different_fields_of_one_struct_merge() {
    let a = SRC.replace("    int n;\n", "    unsigned n;\n");
    let b = SRC.replace("long items[16];", "long items[32];");
    let (out, conflict) = merge3("cart.c", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("unsigned n;") && out.contains("items[32]"),
        "{out}"
    );
}

#[test]
fn same_function_conflicts_with_comment_markers() {
    let a = SRC.replace("long s = 0;", "long s = 1;");
    let b = SRC.replace("long s = 0;", "long s = 2;");
    let (out, conflict) = merge3("cart.c", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "int ok(void) { return 1; }\n\nint broken( { \n";
    let k = keys("x.c", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip(
        "x.c",
        "int ok(void) { return 1; }\n\nMACRO(int, x) junk {\n",
    );
}
