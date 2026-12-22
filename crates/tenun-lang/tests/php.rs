mod common;
use common::*;

const SRC: &str = r#"<?php

namespace App\Shop;

use App\Db;
require_once __DIR__ . '/helpers.php';

// A shopping cart.
final class Cart extends Model implements Countable
{
    use Loggable;

    public const TAX = 0.2;

    private array $items = [];

    public function add(Item $item): void
    {
        $this->items[] = $item;
    }

    public function total(): float
    {
        return array_sum($this->items) * (1 + self::TAX);
    }
}

interface Item
{
    public function price(): float;
}

enum Suit: string
{
    case Hearts = 'H';
    case Spades = 'S';
}

function checkout(Cart $cart): float
{
    return $cart->total();
}

const VERSION = '1.0';
$config = ['debug' => false];
"#;

#[test]
fn splits_classes_into_members() {
    let k = keys("cart.php", SRC);
    assert!(k[0].starts_with("_stmt_")); // `<?php`
    assert_eq!(k[1], "App\\Shop");
    assert!(k[2].starts_with("_import_") && k[3].starts_with("_import_"));
    assert_eq!(
        k[4..],
        [
            "Cart",
            "Cart.use(Loggable)",
            "Cart.TAX",
            "Cart.$items",
            "Cart.add",
            "Cart.total",
            "Cart.#end",
            "Item",
            "Item.price",
            "Item.#end",
            "Suit",
            "Suit.Hearts",
            "Suit.Spades",
            "Suit.#end",
            "checkout",
            "VERSION",
            "$config",
        ]
    );
}

#[test]
fn splits_block_namespaces() {
    let src = "<?php\nnamespace App {\n    class A\n    {\n        function f() {}\n    }\n\n    function g() {}\n}\n";
    assert_eq!(
        keys("a.php", src)[1..],
        ["App", "App.A", "App.A.f", "App.A.#end", "App.g", "App.#end"]
    );
    assert_roundtrip("a.php", src);
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.php", SRC);
    assert_roundtrip("one.php", "<?php\ninterface I { public function f(); }\nclass A { const X = 1; function f() { return X; } }\n");
}

#[test]
fn inline_html_roundtrips() {
    let src = "<?php\n$title = 'Hi';\n?>\n<h1>\n  <?php if ($title): ?>\n    <b><?= $title ?></b>\n  <?php endif; ?>\n</h1>\n<?php\nfunction f() {\n    ?><p>x</p><?php\n}\n";
    assert_roundtrip("page.php", src);
}

#[test]
fn inline_html_on_one_line_roundtrips() {
    assert_roundtrip(
        "page.php",
        "<!doctype html>\n<?php $title = 'Hi'; ?>\n<h1><?= $title ?></h1>\n",
    );
    assert_roundtrip("asset.php", "<?php return array('a' => 1);\n");
}

#[test]
fn member_access_is_not_a_reference() {
    let lang = tenun_lang::lang_for("x.php").unwrap();
    let src = "<?php\nfunction total() { return 1; }\nfunction a($cart) { return $cart->total() + total(); }\n";
    let defs = tenun_lang::parse_module(lang, src).unwrap();
    let b = tenun_lang::to_body(&defs[2], &|n| {
        (n == "total").then_some(tenun_core::RefTarget::SelfDef)
    });
    assert_eq!(b.refs.len(), 2, "{:?}", b.refs); // `a` itself and the bare `total()`
    assert!(b.refs[1].start as usize > defs[2].text.find('+').unwrap());
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace(
        "$this->items[] = $item;",
        "$this->items[] = $item;\n        $this->save();",
    );
    let b = SRC.replace("(1 + self::TAX)", "(2 + self::TAX)");
    let (out, conflict) = merge3("cart.php", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("$this->save();") && out.contains("(2 + self::TAX)"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("(1 + self::TAX)", "(3 + self::TAX)");
    let b = SRC.replace("(1 + self::TAX)", "(4 + self::TAX)");
    let (out, conflict) = merge3("cart.php", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("// <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "<?php\nfunction ok() { return 1; }\n\nfunction broken( { \n";
    let k = keys("x.php", src);
    assert_eq!(k[1], "ok");
    assert_roundtrip("x.php", "<?php\nfunction ok() { return 1; }\n");
}
