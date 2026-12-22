use std::sync::Arc;

use tenun_core::{ChangeBody, Keypair, Repo};
use tenun_lang::{import_module, render_all};

const SRC: &str = "import os\n\n\ndef helper(x):\n    return x + 1\n\n\n# entry point\ndef main():\n    return helper(2)\n";

fn commit(repo: &mut Repo, k: &Keypair, module: &str, src: &str) -> usize {
    let ops = import_module(repo, module, src).unwrap();
    let n = ops.len();
    if n > 0 {
        let c = k.sign(ChangeBody {
            author: [0; 32],
            deps: repo.heads(),
            ops,
            msg: String::new(),
        });
        repo.insert(Arc::new(c));
    }
    n
}

#[test]
fn roundtrip_is_stable() {
    let k = Keypair::derive("py", 0);
    let mut r = Repo::new();
    commit(&mut r, &k, "app.py", SRC);
    let out = render_all(&r);
    assert_eq!(out["app.py"], SRC);
    // Re-importing the exported text is a no-op.
    assert_eq!(commit(&mut r, &k, "app.py", &out["app.py"]), 0);
}

#[test]
fn reformatting_is_not_a_structural_change() {
    let k = Keypair::derive("py", 0);
    let mut r = Repo::new();
    commit(&mut r, &k, "app.py", SRC);
    let reformatted = SRC.replace("return x + 1", "return x   +   1");
    let ops = import_module(&r, "app.py", &reformatted).unwrap();
    assert_eq!(ops.len(), 1, "text changed, so one body write ...");
    if let tenun_core::Op::Set {
        value: tenun_core::Value::Body(b),
        ..
    } = &ops[0]
    {
        let before = tenun_lang::current_body(&r, &r.live()[1]).unwrap();
        let _ = before;
        let s =
            tenun_lang::parse_def(&tenun_lang::PYTHON, "def helper(x):\n    return x + 1").unwrap();
        let orig = tenun_lang::to_body(&s, &|_| None);
        assert_eq!(
            b.content, orig.content,
            "... but the structural hash is unchanged"
        );
    } else {
        panic!("expected body write");
    }
}

#[test]
fn concurrent_rename_and_new_caller_merge_correctly() {
    let (ka, kb) = (Keypair::derive("py", 0), Keypair::derive("py", 1));
    let mut a = Repo::new();
    commit(&mut a, &ka, "app.py", SRC);
    let mut b = a.clone();

    // Agent A renames helper -> increment (and its existing caller).
    commit(&mut a, &ka, "app.py", &SRC.replace("helper", "increment"));
    // Agent B, concurrently, adds a NEW caller of the old name.
    let with_caller = format!("{SRC}\n\ndef extra():\n    return helper(40)\n");
    commit(&mut b, &kb, "app.py", &with_caller);

    // Sync both ways.
    for c in b.missing_from(a.ids()) {
        a.insert(c);
    }
    for c in a.missing_from(b.ids()) {
        b.insert(c);
    }
    assert_eq!(a.state_root(), b.state_root());
    assert!(
        a.conflicts().is_empty(),
        "rename vs new caller is not a conflict"
    );
    let out = render_all(&a)["app.py"].clone();
    assert!(out.contains("def increment(x)"), "{out}");
    assert!(
        out.contains("return increment(40)"),
        "new caller follows the rename:\n{out}"
    );
    assert!(!out.contains("helper"), "{out}");
    assert_eq!(out, render_all(&b)["app.py"]);
}

#[test]
fn edits_to_different_functions_in_one_file_never_conflict() {
    let (ka, kb) = (Keypair::derive("py", 0), Keypair::derive("py", 1));
    let mut a = Repo::new();
    commit(&mut a, &ka, "app.py", SRC);
    let mut b = a.clone();
    commit(&mut a, &ka, "app.py", &SRC.replace("x + 1", "x + 100"));
    commit(
        &mut b,
        &kb,
        "app.py",
        &SRC.replace("helper(2)", "helper(3)"),
    );
    for c in b.missing_from(a.ids()) {
        a.insert(c);
    }
    assert!(a.conflicts().is_empty());
    let out = &render_all(&a)["app.py"];
    assert!(
        out.contains("x + 100") && out.contains("helper(3)"),
        "{out}"
    );
}

#[test]
fn renaming_in_the_file_is_one_op() {
    let k = Keypair::derive("py", 0);
    let mut r = Repo::new();
    commit(&mut r, &k, "app.py", SRC);
    // A textual rename touches the definition AND its caller, but is one structural op.
    assert_eq!(
        commit(&mut r, &k, "app.py", &SRC.replace("helper", "increment")),
        1
    );
}
