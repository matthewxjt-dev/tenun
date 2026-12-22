//! Round-trip real code: `TENUN_CORPUS=<dir> cargo test -p tenun-lang --test corpus -- --ignored --nocapture`.
//! Every supported file under the directory must import, export to the same
//! code (modulo blank lines between definitions) and re-import as a no-op.
//! Set `TENUN_CORPUS_LANG=go` to check one language.

mod common;

use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "node_modules" || name == "target" {
            continue;
        }
        if p.is_dir() {
            walk(&p, out);
        } else if tenun_lang::supported(&name) {
            out.push(p);
        }
    }
}

#[test]
#[ignore]
fn corpus_roundtrips() {
    let dir =
        std::env::var("TENUN_CORPUS").expect("set TENUN_CORPUS to a directory of source files");
    let only = std::env::var("TENUN_CORPUS_LANG").ok();
    let mut files = Vec::new();
    walk(Path::new(&dir), &mut files);
    files.sort();
    let (mut ok, mut failed, mut defs) = (0, Vec::new(), 0usize);
    for f in &files {
        let name = f.to_string_lossy().to_string();
        let lang = tenun_lang::lang_for(&name).unwrap();
        if only.as_deref().is_some_and(|l| l != lang.id) {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(f) else {
            continue;
        };
        let module = format!("m.{}", name.rsplit('.').next().unwrap());
        match common::roundtrip(&module, &src) {
            Ok(()) => {
                ok += 1;
                defs += tenun_lang::parse_module(lang, &src)
                    .map(|v| v.len())
                    .unwrap_or(0);
            }
            Err(e) => failed.push(format!("{name}: {e}")),
        }
    }
    println!(
        "corpus: {ok} files ok ({defs} definitions), {} failed",
        failed.len()
    );
    for f in &failed {
        println!("  FAILED {f}");
    }
    assert!(failed.is_empty());
}
