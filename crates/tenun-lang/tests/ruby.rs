mod common;
use common::*;

const SRC: &str = r#"require "json"

# A shopping cart.
class Cart < ApplicationRecord
  include Comparable
  attr_accessor :items, :owner
  has_many :lines, dependent: :destroy
  has_many :coupons
  validates :owner, presence: true
  TAX = 0.2

  def self.build(owner)
    new(owner: owner)
  end

  def add(item)
    items << item
  end

  private

  def total
    items.sum(&:price) * (1 + TAX)
  end
end

module Shop
  class Order
    def place; end
  end
end

def checkout(cart)
  cart.total * (1 + TAX)
end
"#;

#[test]
fn splits_classes_and_modules_into_members() {
    let k = keys("cart.rb", SRC);
    assert!(k[0].starts_with("_import_"));
    assert_eq!(
        k[1..],
        [
            "Cart",
            "Cart.include(Comparable)",
            "Cart.attr_accessor(:items)",
            "Cart.has_many(:lines)",
            "Cart.has_many(:coupons)",
            "Cart.validates(:owner)",
            "Cart.TAX",
            "Cart.self.build",
            "Cart.add",
            "Cart.private",
            "Cart.total",
            "Cart.#end",
            "Shop",
            "Shop.Order",
            "Shop.Order.place",
            "Shop.Order.#end",
            "Shop.#end",
            "checkout",
        ]
    );
}

#[test]
fn splits_spec_blocks_and_singleton_classes() {
    let src = "RSpec.describe Cart do\n  let(:cart) { Cart.new }\n\n  it \"adds\" do\n    cart.add(1)\n  end\n\n  context \"empty\" do\n    it \"totals zero\" do\n      expect(cart.total).to eq 0\n    end\n  end\nend\n\nclass A\n  class << self\n    def x; end\n  end\n\n  private def y; end\nend\n";
    assert_eq!(
        keys("cart_spec.rb", src),
        [
            "RSpec.describe(Cart)",
            "RSpec.describe(Cart).let(:cart)",
            "RSpec.describe(Cart).it(\"adds\")",
            "RSpec.describe(Cart).context(\"empty\")",
            "RSpec.describe(Cart).context(\"empty\").it(\"totals zero\")",
            "RSpec.describe(Cart).context(\"empty\").#end",
            "RSpec.describe(Cart).#end",
            "A",
            "A.<<self",
            "A.<<self.x",
            "A.<<self.#end",
            "A.y",
            "A.#end",
        ]
    );
    assert_roundtrip("cart_spec.rb", src);
}

#[test]
fn roundtrip() {
    assert_roundtrip("cart.rb", SRC);
    assert_roundtrip(
        "x.rb",
        "class A; def f; end; end\n\nmodule B\n  def g = 1 # one line\nend\n",
    );
}

#[test]
fn heredocs_stay_with_their_statement() {
    let src =
        "X = <<~TXT\n  hi\nTXT\n\nclass Q\n  SQL = <<~S\n    select 1\n  S\n\n  def f; end\nend\n";
    let k = keys("q.rb", src);
    assert_eq!(k.len(), 5, "{k:?}");
    assert!(
        k[0].starts_with("_stmt_") && k[2].starts_with("Q._stmt_"),
        "{k:?}"
    );
    assert_eq!([&k[1], &k[3], &k[4]], ["Q", "Q.f", "Q.#end"]);
    assert_roundtrip("q.rb", src);
}

#[test]
fn member_access_is_not_a_reference() {
    let lang = tenun_lang::lang_for("x.rb").unwrap();
    let src = "def total\n  1\nend\n\ndef a(cart)\n  cart.total + total\nend\n";
    let defs = tenun_lang::parse_module(lang, src).unwrap();
    let b = tenun_lang::to_body(&defs[1], &|n| {
        (n == "total").then_some(tenun_core::RefTarget::SelfDef)
    });
    assert_eq!(b.refs.len(), 2, "{:?}", b.refs); // `a` itself and the bare `total`
    assert_eq!(
        &defs[1].text[b.refs[1].start as usize..b.refs[1].end as usize],
        "total"
    );
    assert!(b.refs[1].start as usize > defs[1].text.find("+").unwrap());
}

#[test]
fn different_methods_of_one_class_merge() {
    let a = SRC.replace("items << item", "items << item\n    save!");
    let b = SRC.replace("(1 + TAX)\n  end\nend", "(2 + TAX)\n  end\nend");
    let (out, conflict) = merge3("cart.rb", SRC, &a, &b);
    assert!(!conflict, "{out}");
    assert!(
        out.contains("save!") && out.contains("items.sum(&:price) * (2 + TAX)"),
        "{out}"
    );
}

#[test]
fn same_method_conflicts_with_comment_markers() {
    let a = SRC.replace("items << item", "items.push(item)");
    let b = SRC.replace("items << item", "items.unshift(item)");
    let (out, conflict) = merge3("cart.rb", SRC, &a, &b);
    assert!(conflict, "{out}");
    assert!(out.contains("# <<<<<<< tenun"), "{out}");
}

#[test]
fn unparseable_code_degrades_instead_of_failing() {
    let src = "def ok\n  1\nend\n\ndef broken(\n";
    let k = keys("x.rb", src);
    assert_eq!(k[0], "ok");
    assert_roundtrip("x.rb", "def ok\n  1\nend\n");
}
