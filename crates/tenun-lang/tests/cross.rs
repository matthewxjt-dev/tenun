//! Cross-module references: renaming a definition carries its callers in
//! other files that import it by name.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tenun_core::{ChangeBody, Keypair, Repo};
use tenun_lang::docs::{self, FileData};

fn commit(repo: &mut Repo, k: &Keypair, fs: &[(&str, &str)]) {
    let files: BTreeMap<String, FileData> = fs
        .iter()
        .map(|(p, t)| (p.to_string(), FileData::new(t.as_bytes().to_vec())))
        .collect();
    let imp = docs::import_files(repo, &files, &BTreeSet::new()).unwrap();
    let mut made = Vec::new();
    for (_, ops) in imp.modules {
        let c = Arc::new(k.sign(ChangeBody {
            author: [0; 32],
            deps: repo.heads(),
            ops,
            msg: String::new(),
        }));
        repo.insert(c.clone());
        made.push(c);
    }
    // The follow-up a CLI commit makes: link what was just written.
    let only = docs::written_bodies(&made);
    for (_, ops) in docs::link_files(repo, &files, &only) {
        let c = k.sign(ChangeBody {
            author: [0; 32],
            deps: repo.heads(),
            ops,
            msg: String::new(),
        });
        repo.insert(Arc::new(c));
    }
}

fn render(repo: &Repo, m: &str) -> String {
    tenun_lang::render_all(repo).remove(m).unwrap()
}

const MONEY: &str = "export type Cents = number;\n\nexport function toCents(d: number): Cents {\n  return Math.round(d * 100);\n}\n";
const CART: &str = "import { toCents, type Cents } from \"./money.ts\";\n\nexport function sub(p: number): Cents {\n  return toCents(p) * 2;\n}\n";
const OTHER: &str = "export function toCents(x: number): number {\n  return x;\n}\n";

#[test]
fn rename_carries_importing_callers() {
    let k = Keypair::derive("x", 0);
    let mut r = Repo::new();
    let tree = [
        ("src/money.ts", MONEY),
        ("src/cart.ts", CART),
        ("lib/other.ts", OTHER),
    ];
    commit(&mut r, &k, &tree);
    // Rename in money.ts only; cart.ts on disk still says toCents.
    let renamed = MONEY.replace("toCents", "dollarsToCents");
    commit(
        &mut r,
        &k,
        &[
            ("src/money.ts", &renamed),
            ("src/cart.ts", CART),
            ("lib/other.ts", OTHER),
        ],
    );
    let cart = render(&r, "src/cart.ts");
    assert_eq!(cart, CART.replace("toCents", "dollarsToCents"), "{cart}");
    // The same-named function in a module cart.ts doesn't import is untouched.
    assert_eq!(render(&r, "lib/other.ts"), OTHER);
    // The rewritten tree is clean.
    let files: BTreeMap<String, FileData> = [
        ("src/money.ts", renamed.clone()),
        ("src/cart.ts", cart.clone()),
        ("lib/other.ts", OTHER.to_string()),
    ]
    .into_iter()
    .map(|(p, t)| (p.to_string(), FileData::new(t.into_bytes())))
    .collect();
    let imp = docs::import_files(&r, &files, &BTreeSet::new()).unwrap();
    assert!(imp.modules.is_empty(), "{:?}", imp.modules);
}

#[test]
fn rename_and_callers_in_one_commit_stay_linked() {
    let k = Keypair::derive("y", 0);
    let mut r = Repo::new();
    commit(
        &mut r,
        &k,
        &[("src/money.ts", MONEY), ("src/cart.ts", CART)],
    );
    let m2 = MONEY.replace("toCents", "dollarsToCents");
    let c2 = CART.replace("toCents", "dollarsToCents");
    commit(&mut r, &k, &[("src/money.ts", &m2), ("src/cart.ts", &c2)]);
    assert_eq!(render(&r, "src/cart.ts"), c2);
    // A later rename still carries the caller: the link was kept.
    let m3 = MONEY.replace("toCents", "centsOf");
    commit(&mut r, &k, &[("src/money.ts", &m3), ("src/cart.ts", &c2)]);
    assert_eq!(
        render(&r, "src/cart.ts"),
        CART.replace("toCents", "centsOf")
    );
}

#[test]
fn concurrent_rename_and_new_caller_merge() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(
        &mut base,
        &ka,
        &[("src/money.ts", MONEY), ("src/cart.ts", CART)],
    );
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(
        &mut a,
        &ka,
        &[
            ("src/money.ts", &MONEY.replace("toCents", "dollarsToCents")),
            ("src/cart.ts", CART),
        ],
    );
    let cart_b = format!("{CART}\nexport function two(): Cents {{\n  return toCents(2);\n}}\n");
    commit(
        &mut b,
        &kb,
        &[("src/money.ts", MONEY), ("src/cart.ts", &cart_b)],
    );
    for c in b.changes() {
        a.insert(c.clone());
    }
    assert!(a.conflicts().is_empty());
    let cart = render(&a, "src/cart.ts");
    assert!(
        !cart.contains("toCents") && cart.matches("dollarsToCents").count() == 3,
        "{cart}"
    );
}

/// The module layout is computed once per state and reused (asking per file
/// made every command quadratic in the number of files). It must still follow
/// every change, and a copy of the repository must keep its own.
#[test]
fn the_remembered_layout_follows_every_change() {
    use tenun_core::repo::{layout, layout_shared};
    let k = Keypair::from_seed([7; 32]);
    let mut repo = Repo::new();
    let names = |r: &Repo| -> Vec<String> { layout(r).keys().map(|m| m.to_string()).collect() };
    commit(&mut repo, &k, &[("a.py", "def a():\n    return 1\n")]);
    assert_eq!(names(&repo), ["a.py"]);
    let before = layout_shared(&repo);
    assert!(Arc::ptr_eq(&before, &layout_shared(&repo)), "reused");
    let old = repo.clone();
    commit(
        &mut repo,
        &k,
        &[
            ("a.py", "def a():\n    return 1\n"),
            ("b.py", "def b():\n    return 2\n"),
        ],
    );
    assert_eq!(names(&repo), ["a.py", "b.py"]);
    assert_eq!(names(&old), ["a.py"]);
    assert_eq!(before.len(), 1, "a layout handed out earlier never changes");
    commit(&mut repo, &k, &[("b.py", "def b():\n    return 2\n")]);
    assert_eq!(names(&repo), ["b.py"]);
    assert_eq!(tenun_lang::module_defs(&repo, "b.py").len(), 1);
    assert!(tenun_lang::module_defs(&repo, "a.py").is_empty());
}
