//! Which definitions (and tests) a set of changes affects.
//!
//! 1. *Changed*: every definition a change writes (body, name or location).
//! 2. *Callers*, transitively:
//!    - within a module, through Tenun's structural references (exact: a body
//!      references definitions by identity, not by name);
//!    - across modules, through a heuristic over import statements: a definition
//!      that uses a name imported from a module whose definition is affected
//!      (`from billing.core import charge` ... `charge(`), or an attribute of an
//!      imported module (`import billing.core as bc` ... `bc.charge(`).
//! 3. *Tests*: for Python, affected definitions named `test*` / `Test*` in test
//!    modules (under `tests/` or `test/`, or named `test_*.py` / `*_test.py`),
//!    printed as pytest node ids; a test file that star-imports an affected
//!    module is printed as a whole file. For every other language, test files
//!    (see [`is_test_module`]) are printed whole when they hold an affected
//!    definition, or plausibly test an affected module: they import it by path
//!    (`./money`, `lib/fx`), share its stem (`FooTest.java` for `Foo.java`,
//!    `money.test.ts` for `money.ts`), or sit in its directory (Go packages).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use tenun_core::repo::{layout, resolve_target};
use tenun_core::{ChangeId, DefKind, Field, Lineage, Op, RefTarget, Repo, Slot, Value};

use crate::ops::{find_change, module_of, name_of};
use crate::Result;

/// Which changes to start from.
pub enum Since {
    /// Every change not in the causal history of this change.
    Change(ChangeId),
    /// Every change without a passing attestation of this kind (by anyone).
    LastAttestation(String),
}

fn attest_only(ops: &[Op]) -> bool {
    !ops.is_empty() && ops.iter().all(|o| matches!(o, Op::Attest { .. }))
}

pub fn changes_since(repo: &Repo, since: &Since) -> Vec<ChangeId> {
    let keep: Box<dyn Fn(&ChangeId) -> bool> = match since {
        Since::Change(base) => {
            let mut seen = HashSet::new();
            let mut q = vec![*base];
            while let Some(id) = q.pop() {
                if seen.insert(id) {
                    if let Some(c) = repo.get(&id) {
                        q.extend(c.body.deps.iter().copied());
                    }
                }
            }
            Box::new(move |id| !seen.contains(id))
        }
        Since::LastAttestation(kind) => {
            let kind = kind.clone();
            Box::new(move |id| {
                !repo
                    .attestations(id)
                    .iter()
                    .any(|a| a.pass && *a.kind == *kind)
            })
        }
    };
    repo.changes()
        .filter(|c| !attest_only(&c.body.ops) && keep(&c.id))
        .map(|c| c.id)
        .collect()
}

pub struct Affected {
    /// Lineage -> why it is affected.
    pub defs: BTreeMap<Lineage, String>,
    /// Test files that star-import an affected module.
    pub test_files: BTreeSet<String>,
    /// Non-Python test files to run, with why.
    pub other_tests: BTreeMap<String, String>,
}

/// Python module path (`billing/core.py` -> `billing.core`).
pub fn dotted(path: &str) -> String {
    let p = path.strip_suffix(".py").unwrap_or(path);
    let p = p.strip_suffix("/__init__").unwrap_or(p);
    p.replace('/', ".")
}

fn split_ext(file: &str) -> (&str, &str) {
    file.rsplit_once('.').unwrap_or((file, ""))
}

fn is_python(path: &str) -> bool {
    path.ends_with(".py") || path.ends_with(".pyi")
}

/// Test files, by the usual convention of each supported language.
pub fn is_test_module(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    let dirs: Vec<&str> = path.split('/').collect();
    let in_dir = |names: &[&str]| dirs[..dirs.len() - 1].iter().any(|d| names.contains(d));
    let (stem, ext) = split_ext(file);
    let ext = ext.to_ascii_lowercase();
    if in_dir(&["tests", "test", "__tests__", "spec", "Tests", "androidTest"]) {
        return true;
    }
    match ext.as_str() {
        "py" | "pyi" => file.starts_with("test_") || stem.ends_with("_test"),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => {
            [".test", ".spec", "_test", "-test"]
                .iter()
                .any(|s| stem.ends_with(s))
        }
        "go" => stem.ends_with("_test"),
        "rs" => false,
        "java" | "kt" | "kts" | "scala" | "cs" | "swift" | "php" => {
            ["Test", "Tests", "Spec", "IT", "Suite"]
                .iter()
                .any(|s| stem.ends_with(s) && stem.len() > s.len())
        }
        "rb" => stem.ends_with("_spec") || stem.ends_with("_test") || stem.starts_with("test_"),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => {
            stem.starts_with("test_")
                || stem.ends_with("_test")
                || stem.ends_with("_unittest")
                || stem.ends_with("Test")
        }
        _ => false,
    }
}

/// The stem a test file is named after: `money.test.ts` -> `money`, `FooTest.java` -> `Foo`.
fn tested_stem(file: &str) -> String {
    let (stem, _) = split_ext(file);
    for suf in [
        ".test",
        ".spec",
        "_test",
        "-test",
        "_spec",
        "_unittest",
        "Tests",
        "Test",
        "Spec",
        "IT",
        "Suite",
    ] {
        if let Some(s) = stem.strip_suffix(suf) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    stem.strip_prefix("test_").unwrap_or(stem).to_string()
}

/// Does non-Python test module `test` plausibly test `module`?
fn tests_module(test: &str, test_text: &str, module: &str) -> bool {
    if test == module || is_test_module(module) {
        return false;
    }
    let (tdir, tfile) = test.rsplit_once('/').unwrap_or(("", test));
    let (mdir, mfile) = module.rsplit_once('/').unwrap_or(("", module));
    let (mstem, mext) = split_ext(mfile);
    if mext == "go" && tfile.ends_with("_test.go") && tdir == mdir {
        return true;
    }
    if tested_stem(tfile) == mstem && !mstem.is_empty() {
        return true;
    }
    // Imported by path: `./money`, `../lib/fx.mjs`, `"pkg/money"`.
    let quoted = |c: char| c == '"' || c == '\'' || c == '`' || c == '<';
    test_text.split(quoted).any(|seg| {
        let seg = seg.trim();
        let last = seg.rsplit('/').next().unwrap_or(seg);
        seg.contains('/')
            && !seg.contains(char::is_whitespace)
            && (last == mstem || split_ext(last).0 == mstem)
    })
}

fn is_test_def(name: &str) -> bool {
    name.starts_with("test") || name.starts_with("Test")
}

/// Dotted identifier runs in source text (`a.b.c`).
fn tokens(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for ch in text.chars().chain(std::iter::once(' ')) {
        if ch.is_alphanumeric() || ch == '_' || (ch == '.' && !cur.is_empty()) {
            cur.push(ch);
        } else if !cur.is_empty() {
            let t = cur.trim_end_matches('.').to_string();
            if !t.starts_with(|c: char| c.is_ascii_digit()) {
                for w in t.split('.') {
                    out.insert(w.to_string());
                }
                out.insert(t);
            }
            cur.clear();
        }
    }
    out
}

#[derive(Default, Debug)]
struct Imports {
    /// local name -> (module, imported name)
    names: Vec<(String, String, String)>,
    /// local alias -> module
    modules: Vec<(String, String)>,
    star: Vec<String>,
}

fn resolve_relative(current: &str, spec: &str) -> String {
    let dots = spec.chars().take_while(|c| *c == '.').count();
    if dots == 0 {
        return spec.to_string();
    }
    let mut pkg: Vec<&str> = current.split('.').collect();
    pkg.pop(); // the module itself
    for _ in 1..dots {
        pkg.pop();
    }
    let rest = &spec[dots..];
    if !rest.is_empty() {
        pkg.push(rest);
    }
    pkg.join(".")
}

fn parse_imports(current: &str, text: &str, into: &mut Imports) {
    let flat = text.replace(['(', ')'], " ").replace("\\\n", " ");
    let flat = flat
        .split('\n')
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    let words: Vec<&str> = flat.split_whitespace().collect();
    if words.first() == Some(&"import") {
        for part in words[1..].join(" ").split(',') {
            let p: Vec<&str> = part.split_whitespace().collect();
            match p.as_slice() {
                [m] => into.modules.push((m.to_string(), m.to_string())),
                [m, "as", a] => into.modules.push((a.to_string(), m.to_string())),
                _ => {}
            }
        }
    } else if words.first() == Some(&"from") && words.len() >= 4 && words[2] == "import" {
        let module = resolve_relative(current, words[1]);
        for part in words[3..].join(" ").split(',') {
            let p: Vec<&str> = part.split_whitespace().collect();
            let (name, local) = match p.as_slice() {
                ["*"] => {
                    into.star.push(module.clone());
                    continue;
                }
                [n] => (n.to_string(), n.to_string()),
                [n, "as", a] => (n.to_string(), a.to_string()),
                _ => continue,
            };
            // `from pkg import mod` imports a submodule as well as (maybe) a name.
            into.modules
                .push((local.clone(), format!("{module}.{name}")));
            into.names.push((local, module.clone(), name));
        }
    }
}

struct Def {
    lineage: Lineage,
    module: String,
    name: String,
    toks: HashSet<String>,
}

pub fn affected(repo: &Repo, changes: &[ChangeId]) -> Affected {
    let mut defs: BTreeMap<Lineage, String> = BTreeMap::new();
    let mut q = VecDeque::new();
    for id in changes {
        let Some(c) = repo.get(id) else { continue };
        for op in &c.body.ops {
            if let Op::Set {
                target,
                field,
                value,
                ..
            } = op
            {
                let l = resolve_target(c.id, *target);
                let why = match (field, value) {
                    (Field::Body, Value::Tombstone) => "deleted",
                    (Field::Body, _) => "changed",
                    (Field::Name, _) => "renamed",
                    (Field::Loc, _) => "moved",
                };
                if let std::collections::btree_map::Entry::Vacant(e) = defs.entry(l) {
                    e.insert(why.to_string());
                    q.push_back(l);
                }
            }
        }
    }

    // Structural reverse references and per-module facts.
    let mut rev: HashMap<Lineage, Vec<Lineage>> = HashMap::new();
    let mut by_module: BTreeMap<String, Vec<Def>> = BTreeMap::new();
    let mut imports: HashMap<String, Imports> = HashMap::new();
    for (module, ls) in layout(repo) {
        let module = module.to_string();
        let dm = dotted(&module);
        let imp = imports.entry(module.clone()).or_default();
        for (_, l) in ls {
            let bodies: Vec<_> = match repo.slot(&l, Field::Body) {
                Some(Slot::Resolved(w)) => vec![w.value],
                Some(Slot::Conflict(ws)) => ws.into_iter().map(|w| w.value).collect(),
                None => vec![],
            };
            let mut toks = HashSet::new();
            for v in bodies {
                if let Value::Body(b) = v {
                    if b.kind.is_doc() {
                        continue; // Markdown, text and binary files: no references to follow.
                    }
                    for r in &b.refs {
                        if let RefTarget::Def(t) = r.target {
                            if t != l {
                                rev.entry(t).or_default().push(l);
                            }
                        }
                    }
                    let text = tenun_lang::render_body(repo, &b);
                    if b.kind == DefKind::Import {
                        parse_imports(&dm, &text, imp);
                    } else {
                        toks.extend(tokens(&text));
                    }
                }
            }
            by_module.entry(module.clone()).or_default().push(Def {
                lineage: l,
                module: module.clone(),
                name: name_of(repo, &l),
                toks,
            });
        }
    }

    let mut test_files = BTreeSet::new();
    loop {
        // Within modules: exact structural references.
        while let Some(l) = q.pop_front() {
            let callee = name_of(repo, &l);
            for caller in rev.get(&l).into_iter().flatten() {
                if !defs.contains_key(caller) {
                    defs.insert(*caller, format!("references {callee}"));
                    q.push_back(*caller);
                }
            }
        }
        // Across modules: import heuristic.
        let mut names: HashMap<String, HashSet<String>> = HashMap::new();
        for l in defs.keys() {
            names
                .entry(dotted(&module_of(repo, l)))
                .or_default()
                .insert(name_of(repo, l));
        }
        for (module, ds) in &by_module {
            let imp = &imports[module];
            let mut syms: Vec<(String, String)> = Vec::new(); // (token to look for, description)
            for (local, m, n) in &imp.names {
                if names.get(m).is_some_and(|s| s.contains(n)) {
                    syms.push((local.clone(), format!("{m}.{n}")));
                }
            }
            for (alias, m) in &imp.modules {
                for n in names.get(m).into_iter().flatten() {
                    syms.push((format!("{alias}.{n}"), format!("{m}.{n}")));
                }
            }
            if is_test_module(module) && imp.star.iter().any(|m| names.contains_key(m)) {
                test_files.insert(module.clone());
            }
            if syms.is_empty() {
                continue;
            }
            for d in ds {
                if defs.contains_key(&d.lineage) {
                    continue;
                }
                if let Some((_, what)) = syms.iter().find(|(t, _)| d.toks.contains(t)) {
                    defs.insert(d.lineage, format!("uses {what}"));
                    q.push_back(d.lineage);
                }
            }
        }
        if q.is_empty() {
            break;
        }
    }
    // A test file with a matched test needs no whole-file entry.
    let matched: HashSet<String> = by_module
        .values()
        .flatten()
        .filter(|d| defs.contains_key(&d.lineage) && is_test_def(&d.name))
        .map(|d| d.module.clone())
        .collect();
    test_files.retain(|f| !matched.contains(f));

    // Other languages: whole test files.
    let mut other_tests: BTreeMap<String, String> = BTreeMap::new();
    let affected_modules: BTreeSet<String> = defs
        .keys()
        .map(|l| module_of(repo, l))
        .filter(|m| !m.is_empty())
        .collect();
    for (module, ds) in &by_module {
        if is_python(module) || !is_test_module(module) {
            continue;
        }
        if let Some(d) = ds.iter().find(|d| defs.contains_key(&d.lineage)) {
            other_tests.insert(
                module.clone(),
                format!(
                    "contains affected {}",
                    if d.name.starts_with("_stmt_") {
                        "code"
                    } else {
                        &d.name
                    }
                ),
            );
            continue;
        }
        let text: String = ds
            .iter()
            .filter_map(|d| match repo.slot(&d.lineage, Field::Body) {
                Some(Slot::Resolved(w)) => match w.value {
                    Value::Body(b) => Some(tenun_lang::render_body(repo, &b)),
                    _ => None,
                },
                _ => None,
            })
            .take(64)
            .collect::<Vec<_>>()
            .join("\n");
        if let Some(m) = affected_modules
            .iter()
            .find(|m| tests_module(module, &text, m))
        {
            other_tests.insert(module.clone(), format!("tests affected {m}"));
        }
    }
    Affected {
        defs,
        test_files,
        other_tests,
    }
}

/// Text report: one `module::name` per line (pytest node ids with `tests`).
pub fn report(repo: &Repo, since: Option<&str>, tests: bool, explain: bool) -> Result<String> {
    let since = match since {
        Some(s) => Since::Change(find_change(repo, s)?),
        None => Since::LastAttestation("tests".into()),
    };
    let changes = changes_since(repo, &since);
    let a = affected(repo, &changes);
    let live: HashSet<Lineage> = repo.live().into_iter().collect();
    let mut lines: Vec<(String, String)> = Vec::new();
    for (l, why) in &a.defs {
        let module = module_of(repo, l);
        let name = name_of(repo, l);
        // With --tests: only live test definitions (affected helpers and
        // fixtures already pulled in the tests that use them).
        if tests
            && !(live.contains(l)
                && is_python(&module)
                && is_test_module(&module)
                && is_test_def(&name))
        {
            continue;
        }
        lines.push((format!("{module}::{name}"), why.clone()));
    }
    if tests {
        for f in &a.test_files {
            lines.push((f.clone(), "star-imports an affected module".into()));
        }
        for (f, why) in &a.other_tests {
            lines.push((f.clone(), why.clone()));
        }
    }
    lines.sort();
    lines.dedup();
    let mut o = String::new();
    for (l, why) in lines {
        if explain {
            writeln!(o, "{l}\t{why}").ok();
        } else {
            writeln!(o, "{l}").ok();
        }
    }
    Ok(o.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_and_tokens() {
        let mut imp = Imports::default();
        parse_imports(
            "tests.test_core",
            "from billing.core import charge, refund as rf",
            &mut imp,
        );
        parse_imports("tests.test_core", "import billing.core as bc", &mut imp);
        parse_imports("pkg.sub.mod", "from ..util import x", &mut imp);
        assert!(imp
            .names
            .contains(&("rf".into(), "billing.core".into(), "refund".into())));
        assert!(imp.modules.contains(&("bc".into(), "billing.core".into())));
        assert!(imp
            .names
            .contains(&("x".into(), "pkg.util".into(), "x".into())));
        let t = tokens("def test_x():\n    assert bc.charge(1) == rf(2)\n");
        assert!(t.contains("bc.charge") && t.contains("rf") && t.contains("test_x"));
        assert_eq!(dotted("billing/__init__.py"), "billing");
        assert!(
            is_test_module("tests/test_core.py")
                && is_test_module("pkg/core_test.py")
                && !is_test_module("billing/core.py")
        );
    }

    #[test]
    fn test_files_per_language() {
        for t in [
            "src/money.test.ts",
            "lib/fx.spec.mjs",
            "web/__tests__/a.tsx",
            "pkg/x_test.go",
            "src/test/java/FooTest.java",
            "app/FooTests.cs",
            "Tests/AppTests.swift",
            "spec/user_spec.rb",
            "tests/PayTest.php",
            "test_parse.c",
            "core/BarSpec.scala",
            "crates/x/tests/it.rs",
        ] {
            assert!(is_test_module(t), "{t}");
        }
        for t in [
            "src/money.ts",
            "pkg/x.go",
            "src/Test.java",
            "lib/latest.rb",
            "src/lib.rs",
        ] {
            assert!(!is_test_module(t), "{t}");
        }
        assert!(tests_module("test/money.test.ts", "", "src/money.ts"));
        assert!(tests_module(
            "test/x.test.ts",
            "import { toCents } from \"../src/money.ts\";",
            "src/money.ts"
        ));
        assert!(tests_module("pkg/a_test.go", "", "pkg/b.go"));
        assert!(!tests_module("pkg/a_test.go", "", "other/b.go"));
        assert!(!tests_module(
            "test/x.test.ts",
            "import { y } from \"../src/tax.ts\";",
            "src/money.ts"
        ));
    }
}
