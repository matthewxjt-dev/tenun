//! Shared helpers for the per-language model tests.
#![allow(dead_code)]

use std::sync::Arc;

use tenun_core::{ChangeBody, Keypair, Repo};
use tenun_lang::{import_module, render_all};

/// Import `src` as `module`, commit it, and return the number of ops.
pub fn commit(repo: &mut Repo, k: &Keypair, module: &str, src: &str) -> usize {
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

/// Definition keys of `src`, in file order.
pub fn keys(module: &str, src: &str) -> Vec<String> {
    let lang = tenun_lang::lang_for(module).unwrap();
    tenun_lang::parse_module(lang, src)
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect()
}

/// Import, export, re-import: the export must equal the source modulo blank
/// lines between definitions, and re-importing it must be a no-op.
pub fn assert_roundtrip(module: &str, src: &str) {
    if let Err(e) = roundtrip(module, src) {
        panic!("{e}");
    }
}

/// [`assert_roundtrip`] as a result: the first problem, briefly.
pub fn roundtrip(module: &str, src: &str) -> Result<(), String> {
    let k = Keypair::derive("roundtrip", 0);
    let mut repo = Repo::new();
    let ops = import_module(&repo, module, src).map_err(|e| format!("import failed: {}", e.0))?;
    let c = k.sign(ChangeBody {
        author: [0; 32],
        deps: vec![],
        ops,
        msg: String::new(),
    });
    repo.insert(Arc::new(c));
    let out = render_all(&repo).remove(module).unwrap_or_default();
    // Python (strict) normalizes blank lines between definitions; every other language exports byte-exact.
    let strict = tenun_lang::lang_for(module).is_some_and(|l| l.strict);
    let squash = |s: &str| -> Vec<String> {
        if strict {
            s.lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::trim_end)
                .map(String::from)
                .collect()
        } else {
            s.trim_end().split('\n').map(String::from).collect()
        }
    };
    let (a, b) = (squash(src), squash(&out));
    if let Some(i) = (0..a.len().max(b.len())).find(|&i| a.get(i) != b.get(i)) {
        return Err(format!(
            "export differs at line {}: source {:?}, export {:?}",
            i + 1,
            a.get(i),
            b.get(i)
        ));
    }
    let again =
        import_module(&repo, module, &out).map_err(|e| format!("re-import failed: {}", e.0))?;
    if !again.is_empty() {
        return Err(format!(
            "re-import of the export is not a no-op ({} ops)",
            again.len()
        ));
    }
    Ok(())
}

/// Two agents edit `base` concurrently into `a` and `b`; returns the merged
/// file and whether any definition conflicted.
pub fn merge3(module: &str, base: &str, a: &str, b: &str) -> (String, bool) {
    let ka = Keypair::derive("agent", 1);
    let kb = Keypair::derive("agent", 2);
    let mut root = Repo::new();
    commit(&mut root, &ka, module, base);
    let mut ra = root.clone();
    let mut rb = root.clone();
    commit(&mut ra, &ka, module, a);
    commit(&mut rb, &kb, module, b);
    for c in rb.changes() {
        ra.insert(c.clone());
    }
    let out = render_all(&ra).remove(module).unwrap();
    (out.clone(), tenun_lang::has_conflict(&out))
}
