//! Non-code files: Markdown sections, whole text files and binary files.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use proptest::prelude::*;
use tenun_core::{Change, ChangeBody, DefKind, Field, Keypair, Op, Repo, Slot, Target, Value};
use tenun_lang::docs::{self, FileData};

fn files(list: &[(&str, &[u8])]) -> BTreeMap<String, FileData> {
    list.iter()
        .map(|(p, b)| (p.to_string(), FileData::new(b.to_vec())))
        .collect()
}

/// Commit the tree `fs` (one change per module), returning the number of ops.
fn commit(repo: &mut Repo, k: &Keypair, fs: &BTreeMap<String, FileData>) -> usize {
    let imp = docs::import_files(repo, fs, &BTreeSet::new()).unwrap();
    let mut n = 0;
    for (_, ops) in imp.modules {
        n += ops.len();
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

fn merge(a: &mut Repo, b: &Repo) {
    for c in b.changes() {
        a.insert(c.clone());
    }
}

fn rendered(repo: &Repo) -> BTreeMap<String, Vec<u8>> {
    docs::render_files(repo)
        .into_iter()
        .map(|(k, v)| (k, v.bytes))
        .collect()
}

fn text(repo: &Repo, path: &str) -> String {
    String::from_utf8(rendered(repo).remove(path).unwrap()).unwrap()
}

const README: &str = "---\ntitle: Demo\n# not a heading\n---\nIntro line.\n\n# Demo\n\nSome text.\n\n## Install\n\n```sh\n# not a heading either\nmake install\n```\n\n## Usage\n\nRun it.\n\n### Flags\n\n-v verbose\n\n## License\n\nMIT\n";

#[test]
fn markdown_sections() {
    let s = docs::split_markdown(README);
    let names: Vec<&str> = s.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["(top)", "Demo", "Install", "Usage", "Flags", "License"]
    );
    assert_eq!(s.iter().map(|(_, t)| *t).collect::<String>(), README);
    assert!(s[2].1.contains("# not a heading either"));
    // Closing hashes, empty headings, indentation, and things that are not headings.
    let s = docs::split_markdown(
        "# A ##\n#B\n    # code\n   ### C\n#\n####### seven\n~~~\n# x\n~~~~\n# D\n",
    );
    let names: Vec<&str> = s.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["(top)", "A", "C", "", "D"]);
    assert_eq!(docs::split_markdown(""), vec![("(top)".to_string(), "")]);
}

#[test]
fn byte_exact_round_trip_of_every_kind() {
    let k = Keypair::derive("docs", 0);
    let png: Vec<u8> = (0..5000u32).map(|i| (i * 7919 % 251) as u8).collect();
    let mut tree = files(&[
        ("README.md", README.as_bytes()),
        ("crlf.md", b"# A\r\n\r\ntext\r\n## B\r\nmore"),
        ("config/app.json", b"{\n  \"a\": 1\n}"),
        ("Info.plist", b"<?xml version=\"1.0\"?>\n<plist/>\n"),
        ("Makefile", b"all:\n\ttrue\n"),
        (".gitignore", b"build/\n"),
        ("empty.txt", b""),
        ("icon.png", &png),
        ("nul.bin", b"a\0b"),
        ("app.py", b"def f():\n    return 1\n"),
    ]);
    tree.get_mut("Makefile").unwrap().exec = true;
    tree.insert(
        "tool.py".into(),
        FileData {
            bytes: b"#!/usr/bin/env python3\nprint(1)\n".to_vec(),
            exec: true,
        },
    );
    let mut r = Repo::new();
    commit(&mut r, &k, &tree);
    let out = docs::render_files(&r);
    for (p, f) in &tree {
        assert_eq!(out[p].bytes, f.bytes, "{p}");
    }
    assert_eq!(out["Makefile"].exec, Some(true));
    assert_eq!(out["tool.py"].exec, Some(true));
    assert_eq!(out["config/app.json"].exec, Some(false));
    assert_eq!(out["app.py"].exec, Some(false));
    // Re-importing the export is a no-op.
    assert_eq!(commit(&mut r, &k, &tree), 0);
    // Kinds.
    let kinds: BTreeSet<DefKind> = r
        .live()
        .iter()
        .filter_map(|l| tenun_lang::current_body(&r, l))
        .map(|b| b.kind)
        .collect();
    for want in [
        DefKind::Section,
        DefKind::Text,
        DefKind::TextExec,
        DefKind::Binary,
        DefKind::Function,
    ] {
        assert!(kinds.contains(&want), "{want:?}");
    }
}

#[test]
fn concurrent_edits_to_different_sections_merge() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(&mut base, &ka, &files(&[("README.md", README.as_bytes())]));
    let (mut a, mut b) = (base.clone(), base.clone());
    let ta = README
        .replace("Run it.", "Run it with `demo run`.")
        .replace("## License\n", "## Support\n\nAsk.\n\n## License\n");
    let tb = README
        .replace("make install", "make install PREFIX=~")
        .replace("Intro line.", "Intro line, edited.");
    commit(&mut a, &ka, &files(&[("README.md", ta.as_bytes())]));
    commit(&mut b, &kb, &files(&[("README.md", tb.as_bytes())]));
    merge(&mut a, &b);
    merge(&mut b, &a);
    assert!(a.conflicts().is_empty());
    assert_eq!(a.state_root(), b.state_root());
    let want = README
        .replace("Run it.", "Run it with `demo run`.")
        .replace("## License\n", "## Support\n\nAsk.\n\n## License\n")
        .replace("make install", "make install PREFIX=~")
        .replace("Intro line.", "Intro line, edited.");
    assert_eq!(text(&a, "README.md"), want);
    assert_eq!(text(&b, "README.md"), want);
}

#[test]
fn reorder_and_rename_keep_identity() {
    let k = Keypair::derive("a", 0);
    let mut r = Repo::new();
    commit(
        &mut r,
        &k,
        &files(&[("doc.md", b"# A\na\n# B\nb\n# C\nc\n# D\nd\n")]),
    );
    let before: BTreeSet<_> = r.live().into_iter().collect();
    // Move D to the top: one location write.
    let ops = docs::import_doc(
        &r,
        "doc.md",
        &FileData::new(&b"# D\nd\n# A\na\n# B\nb\n# C\nc\n"[..]),
    );
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(matches!(
        ops[0],
        Op::Set {
            field: Field::Loc,
            ..
        }
    ));
    // Rename a heading and edit its text: same section, new name and body.
    commit(
        &mut r,
        &k,
        &files(&[("doc.md", b"# A\na\n# Bee\nbee\n# C\nc\n# D\nd\n")]),
    );
    let after: BTreeSet<_> = r.live().into_iter().collect();
    assert_eq!(before, after);
}

#[test]
fn concurrent_insertions_in_different_places_merge() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(
        &mut base,
        &ka,
        &files(&[("doc.md", b"# A\na\n# B\nb\n# C\nc\n")]),
    );
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(
        &mut a,
        &ka,
        &files(&[("doc.md", b"# A\na\n# A2\nx\n# B\nb\n# C\nc\n")]),
    );
    commit(
        &mut b,
        &kb,
        &files(&[("doc.md", b"# A\na\n# B\nb\n# C\nc\n# D\nd\n")]),
    );
    merge(&mut a, &b);
    assert!(a.conflicts().is_empty());
    assert_eq!(
        text(&a, "doc.md"),
        "# A\na\n# A2\nx\n# B\nb\n# C\nc\n# D\nd\n"
    );
}

#[test]
fn same_section_conflict_is_marked_and_resolved_by_editing() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(&mut base, &ka, &files(&[("doc.md", b"# A\na\n# B\nb\n")]));
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(&mut a, &ka, &files(&[("doc.md", b"# A\na\n# B\nfrom a\n")]));
    commit(&mut b, &kb, &files(&[("doc.md", b"# A\na\n# B\nfrom b\n")]));
    merge(&mut a, &b);
    assert_eq!(a.conflicts().len(), 1);
    let t = text(&a, "doc.md");
    assert!(
        t.starts_with("# A\na\n<<<<<<< tenun: conflicting versions of section `B` (2)\n"),
        "{t}"
    );
    assert!(
        t.contains("from a\n")
            && t.contains("=======\n")
            && t.contains("from b\n")
            && t.ends_with(">>>>>>> tenun\n"),
        "{t}"
    );
    assert!(docs::has_conflict_markers(&t));
    // A file that still has markers is not imported.
    let imp =
        docs::import_files(&a, &files(&[("doc.md", t.as_bytes())]), &BTreeSet::new()).unwrap();
    assert_eq!(imp.conflicted, ["doc.md"]);
    assert!(imp.modules.is_empty());
    // Editing it to the merged version resolves the conflict.
    commit(
        &mut a,
        &ka,
        &files(&[("doc.md", b"# A\na\n# B\nfrom a and b\n")]),
    );
    assert!(a.conflicts().is_empty());
    assert_eq!(text(&a, "doc.md"), "# A\na\n# B\nfrom a and b\n");
}

#[test]
fn text_file_conflict_markers_and_resolve_text() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(&mut base, &ka, &files(&[("a.txt", b"{\"v\": 0}\n")]));
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(&mut a, &ka, &files(&[("a.txt", b"{\"v\": 1}\n")]));
    commit(&mut b, &kb, &files(&[("a.txt", b"{\"v\": 2}\n")]));
    merge(&mut a, &b);
    let t = text(&a, "a.txt");
    assert_eq!(
        t.lines().next().unwrap(),
        "<<<<<<< tenun: conflicting versions of `a.txt` (2)"
    );
    let ((l, f), _) = a.conflicts().remove(0);
    assert_eq!(f, Field::Body);
    let body = docs::resolve_text(&a, &l, "{\"v\": 3}").unwrap().unwrap();
    assert_eq!(body.text, "{\"v\": 3}\n");
    let c = ka.sign(ChangeBody {
        author: [0; 32],
        deps: a.heads(),
        ops: vec![Op::Set {
            target: Target::Def(l),
            field: Field::Body,
            value: Value::Body(Arc::new(body)),
            base: a.frontier(&l, Field::Body),
        }],
        msg: String::new(),
    });
    a.insert(Arc::new(c));
    assert!(a.conflicts().is_empty());
    assert_eq!(text(&a, "a.txt"), "{\"v\": 3}\n");
}

/// A structured file (JSON, YAML, plist...) in conflict stays valid: the
/// tree shows one competing version, this replica's own when it wrote one,
/// and keeping that version unchanged is not an edit (dogfood on Engine,
/// Oct 31: conflict markers left invalid JSON in every tree).
#[test]
fn structured_file_conflicts_keep_one_valid_version() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(
        &mut base,
        &ka,
        &files(&[("config/app.json", b"{\"v\": 0}\n")]),
    );
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(&mut a, &ka, &files(&[("config/app.json", b"{\"v\": 1}\n")]));
    commit(&mut b, &kb, &files(&[("config/app.json", b"{\"v\": 2}\n")]));
    merge(&mut a, &b);
    assert_eq!(docs::open_conflicts(&a).len(), 1);
    // Every replica: the first version; a's tree: a's; b's tree: b's.
    let shared =
        String::from_utf8(docs::render_files(&a)["config/app.json"].bytes.clone()).unwrap();
    assert!(!docs::has_conflict_markers(&shared), "{shared}");
    for (k, want) in [(&ka, "{\"v\": 1}\n"), (&kb, "{\"v\": 2}\n")] {
        let (files_out, kept) = docs::render_files_for(&a, Some(&k.public()));
        assert_eq!(
            String::from_utf8(files_out["config/app.json"].bytes.clone()).unwrap(),
            want
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].module, "config/app.json");
        assert_eq!(kept[0].candidates.len(), 2);
        assert_eq!(
            docs::kept_version(&a, "config/app.json", Some(&k.public())).unwrap(),
            kept[0]
        );
        // The file as checked out is not an edit, on either side.
        let imp = docs::import_files(
            &a,
            &files(&[("config/app.json", want.as_bytes())]),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(imp.modules.is_empty(), "{:?}", imp.modules);
    }
    // A hand-merged file is a resolution.
    commit(&mut a, &ka, &files(&[("config/app.json", b"{\"v\": 3}\n")]));
    assert!(a.conflicts().is_empty());
    assert_eq!(text(&a, "config/app.json"), "{\"v\": 3}\n");
    // The same file added concurrently in two places shows one version too.
    let (mut c, mut d) = (Repo::new(), Repo::new());
    commit(&mut c, &ka, &files(&[("new.yaml", b"a: 1\n")]));
    commit(&mut d, &kb, &files(&[("new.yaml", b"a: 2\n")]));
    merge(&mut c, &d);
    let (out, kept) = docs::render_files_for(&c, Some(&kb.public()));
    assert_eq!(out["new.yaml"].bytes, b"a: 2\n");
    assert_eq!(kept.len(), 1);
    let imp = docs::import_files(&c, &files(&[("new.yaml", b"a: 2\n")]), &BTreeSet::new()).unwrap();
    assert!(imp.modules.is_empty());
    // Plain text keeps its markers; Markdown too.
    assert!(!docs::is_structured("notes.txt") && !docs::is_structured("README.md"));
    for p in [
        "a.json",
        "b.YML",
        "Cargo.lock",
        "x/project.pbxproj",
        "Info.plist",
        "go.sum",
        "a.toml",
    ] {
        assert!(docs::is_structured(p), "{p}");
    }
}

#[test]
fn compact_diff_shows_hunks_only() {
    let old = (1..=20).map(|i| format!("line {i}\n")).collect::<String>();
    let new = old.replace("line 10\n", "line ten\n");
    let d = docs::compact_diff(&old, &new, 1).unwrap();
    assert!(d.starts_with("@@"), "{d}");
    assert!(d.contains("-line 10") && d.contains("+line ten"), "{d}");
    assert!(!d.contains("line 3\n") && d.lines().count() <= 5, "{d}");
}

#[test]
fn binary_conflict_shows_one_candidate_and_pick_resolves() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(
        &mut base,
        &ka,
        &files(&[("icon.png", &[0x89, b'P', b'N', b'G', 0, 1])]),
    );
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(
        &mut a,
        &ka,
        &files(&[("icon.png", &[0x89, b'P', b'N', b'G', 0, 2])]),
    );
    commit(
        &mut b,
        &kb,
        &files(&[("icon.png", &[0x89, b'P', b'N', b'G', 0, 3])]),
    );
    merge(&mut a, &b);
    let ((l, _), ws) = a.conflicts().remove(0);
    assert_eq!(ws.len(), 2);
    let shown = rendered(&a).remove("icon.png").unwrap();
    assert!(shown == [0x89, b'P', b'N', b'G', 0, 2] || shown == [0x89, b'P', b'N', b'G', 0, 3]);
    // Committing the file as shown does not silently resolve the conflict.
    assert_eq!(commit(&mut a, &ka, &files(&[("icon.png", &shown)])), 0);
    assert_eq!(a.conflicts().len(), 1);
    // Text resolution is refused for binaries.
    assert!(docs::resolve_text(&a, &l, "x").unwrap().is_err());
    // Picking the other candidate resolves it.
    let other = ws
        .iter()
        .find(|w| matches!(&w.value, Value::Body(b) if docs::body_bytes(b) != shown))
        .unwrap()
        .clone();
    let c = kb.sign(ChangeBody {
        author: [0; 32],
        deps: a.heads(),
        ops: vec![Op::Set {
            target: Target::Def(l),
            field: Field::Body,
            value: other.value.clone(),
            base: a.frontier(&l, Field::Body),
        }],
        msg: String::new(),
    });
    a.insert(Arc::new(c));
    assert!(a.conflicts().is_empty());
    let Value::Body(ob) = &other.value else {
        unreachable!()
    };
    assert_eq!(rendered(&a)["icon.png"], docs::body_bytes(ob));
}

#[test]
fn move_rename_and_delete_whole_files() {
    let k = Keypair::derive("a", 0);
    let mut r = Repo::new();
    let png = vec![0u8, 1, 2, 3, 255];
    commit(
        &mut r,
        &k,
        &files(&[
            ("a.json", b"{}\n"),
            ("img/icon.png", &png),
            ("notes.md", b"# N\nx\n"),
        ]),
    );
    let lineages: BTreeSet<_> = r.live().into_iter().collect();
    // Move two files: only location (and file name) writes, identities kept.
    let tree = files(&[
        ("config/b.json", b"{}\n"),
        ("assets/icon.png", &png),
        ("notes.md", b"# N\nx\n"),
    ]);
    let imp = docs::import_files(&r, &tree, &BTreeSet::new()).unwrap();
    for (_, ops) in &imp.modules {
        assert!(
            ops.iter().all(|o| matches!(
                o,
                Op::Set {
                    field: Field::Loc | Field::Name,
                    ..
                }
            )),
            "{ops:?}"
        );
    }
    commit(&mut r, &k, &tree);
    assert_eq!(lineages, r.live().into_iter().collect());
    assert_eq!(
        rendered(&r).keys().cloned().collect::<Vec<_>>(),
        ["assets/icon.png", "config/b.json", "notes.md"]
    );
    // Delete one: its definitions are tombstoned and it is no longer rendered.
    commit(
        &mut r,
        &k,
        &files(&[("config/b.json", b"{}\n"), ("assets/icon.png", &png)]),
    );
    assert_eq!(
        rendered(&r).keys().cloned().collect::<Vec<_>>(),
        ["assets/icon.png", "config/b.json"]
    );
    let known = docs::known_paths(&r);
    assert!(
        known.contains("a.json") && known.contains("notes.md") && known.contains("img/icon.png")
    );
    // A tracked path that is present but unreadable (too large, say) is kept, not deleted.
    let imp = docs::import_files(
        &r,
        &files(&[("config/b.json", b"{}\n")]),
        &["assets/icon.png".to_string()].into(),
    )
    .unwrap();
    assert!(imp.modules.is_empty());
}

#[test]
fn text_becomes_binary_and_back() {
    let k = Keypair::derive("a", 0);
    let mut r = Repo::new();
    commit(&mut r, &k, &files(&[("data", b"hello\n")]));
    commit(&mut r, &k, &files(&[("data", b"\xff\xfe")]));
    assert_eq!(rendered(&r)["data"], b"\xff\xfe");
    commit(&mut r, &k, &files(&[("data", b"hi\n")]));
    assert_eq!(rendered(&r)["data"], b"hi\n");
    assert_eq!(r.live().len(), 1);
}

#[test]
fn concurrent_adds_of_one_file_are_marked() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let (mut a, mut b) = (Repo::new(), Repo::new());
    commit(&mut a, &ka, &files(&[("x.txt", b"one\n")]));
    commit(&mut b, &kb, &files(&[("x.txt", b"two\n")]));
    merge(&mut a, &b);
    let t = text(&a, "x.txt");
    assert!(
        docs::has_conflict_markers(&t) && t.contains("one\n") && t.contains("two\n"),
        "{t}"
    );
    // Editing the file to one version leaves one definition.
    commit(&mut a, &ka, &files(&[("x.txt", b"one and two\n")]));
    assert_eq!(text(&a, "x.txt"), "one and two\n");
    assert_eq!(a.live().len(), 1);
}

#[test]
fn doc_bodies_are_validated_on_decode() {
    let k = Keypair::derive("a", 0);
    let good = tenun_core::Body::doc(DefKind::Binary, b"\x00\x01");
    let mk = |b: tenun_core::Body| {
        let c = k.sign(ChangeBody {
            author: [0; 32],
            deps: vec![],
            ops: vec![
                Op::Create,
                Op::Set {
                    target: Target::Local(0),
                    field: Field::Body,
                    value: Value::Body(Arc::new(b)),
                    base: vec![],
                },
            ],
            msg: String::new(),
        });
        Change::decode(c.raw.clone())
    };
    assert!(mk(good.clone()).is_ok());
    let mut lie = good.clone();
    lie.content = tenun_core::doc_content(DefKind::Binary, b"other");
    assert!(mk(lie).is_err(), "content hash must match the bytes");
    let mut bad = good.clone();
    bad.text = "AAE".into();
    assert!(mk(bad).is_err(), "non-canonical base64");
    let mut text = tenun_core::Body::doc(DefKind::Text, b"hi");
    text.content = tenun_core::Hash::of(b"hi");
    assert!(mk(text).is_err());
}

#[test]
fn conflict_marker_detection_is_line_based() {
    assert!(docs::has_conflict_markers(
        "x\n<<<<<<< tenun: conflicting\n"
    ));
    assert!(docs::has_conflict_markers(
        "x\n# <<<<<<< tenun: conflicting\n"
    ));
    assert!(docs::has_conflict_markers(
        "  // <<<<<<< tenun: conflicting\n"
    ));
    assert!(!docs::has_conflict_markers(
        "pub const CONFLICT_MARKER: &str = \"<<<<<<< weft\";\n"
    ));
}

#[test]
fn resolution_slot_kinds() {
    // A deletion against an edit of one file is a conflict shown with markers.
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let mut base = Repo::new();
    commit(
        &mut base,
        &ka,
        &files(&[("a.txt", b"x\n"), ("b.txt", b"y\n")]),
    );
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(
        &mut a,
        &ka,
        &files(&[("a.txt", b"x2\n"), ("b.txt", b"y\n")]),
    );
    commit(&mut b, &kb, &files(&[("b.txt", b"y\n")]));
    merge(&mut a, &b);
    let t = text(&a, "a.txt");
    assert!(
        t.contains("x2\n") && t.contains("(deleted by change"),
        "{t}"
    );
    assert!(matches!(
        a.slot(&a.conflicts()[0].0 .0, Field::Body),
        Some(Slot::Conflict(_))
    ));
}

// ------------------------------------------------------------------ properties

fn md_line() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z ]{0,12}".prop_map(|s| s),
        "[a-z]{1,8}".prop_map(|s| format!("# {s}")),
        "[a-z]{1,8}".prop_map(|s| format!("## {s} ##")),
        "[a-z]{1,8}".prop_map(|s| format!("   ### {s}")),
        Just("```".to_string()),
        Just("~~~~".to_string()),
        Just("# inside maybe".to_string()),
        Just("    # indented".to_string()),
        Just("---".to_string()),
        Just("#hashtag".to_string()),
        Just(String::new()),
    ]
}

fn md_doc() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(md_line(), 0..40),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(lines, crlf, front, last_nl)| {
            let nl = if crlf { "\r\n" } else { "\n" };
            let mut s = String::new();
            if front {
                s.push_str(&format!("---{nl}title: x{nl}# not heading{nl}---{nl}"));
            }
            s.push_str(&lines.join(nl));
            if last_nl && !lines.is_empty() {
                s.push_str(nl);
            }
            s
        })
}

/// Reference heading count: lines starting with `#`+space outside fences and front matter.
fn reference_headings(src: &str) -> usize {
    let mut n = 0;
    let mut fence: Option<char> = None;
    let mut lines = src.split('\n').map(|l| l.trim_end_matches('\r')).peekable();
    if lines.peek() == Some(&"---") {
        lines.next();
        for l in lines.by_ref() {
            if l == "---" || l == "..." {
                break;
            }
        }
    }
    for l in lines {
        let t = l.trim_start_matches(' ');
        let indent = l.len() - t.len();
        if indent <= 3 && (t.starts_with("```") || t.starts_with("~~~")) {
            let c = t.chars().next().unwrap();
            match fence {
                None => fence = Some(c),
                Some(f) if f == c && t.trim_end().chars().all(|x| x == c) => fence = None,
                _ => {}
            }
            continue;
        }
        if fence.is_none() && indent <= 3 {
            let h = t.chars().take_while(|c| *c == '#').count();
            if (1..=6).contains(&h) && (t.len() == h || t[h..].starts_with(' ')) {
                n += 1;
            }
        }
    }
    n
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn markdown_split_is_exact(src in md_doc()) {
        let s = docs::split_markdown(&src);
        prop_assert_eq!(s.iter().map(|(_, t)| *t).collect::<String>(), src.clone());
        prop_assert_eq!(s[0].0.as_str(), "(top)");
        prop_assert_eq!(s.len() - 1, reference_headings(&src));
    }

    #[test]
    fn markdown_repo_round_trip_is_exact(a in md_doc(), b in md_doc()) {
        let k = Keypair::derive("p", 0);
        let mut r = Repo::new();
        commit(&mut r, &k, &files(&[("x.md", a.as_bytes())]));
        prop_assert_eq!(text(&r, "x.md"), a.clone());
        commit(&mut r, &k, &files(&[("x.md", b.as_bytes())]));
        prop_assert_eq!(text(&r, "x.md"), b.clone());
        prop_assert_eq!(commit(&mut r, &k, &files(&[("x.md", b.as_bytes())])), 0);
    }

    #[test]
    fn binary_round_trip_is_exact(bytes in prop::collection::vec(any::<u8>(), 0..3000)) {
        let k = Keypair::derive("p", 0);
        let mut r = Repo::new();
        commit(&mut r, &k, &files(&[("blob", &bytes)]));
        prop_assert_eq!(rendered(&r).remove("blob").unwrap(), bytes);
    }
}

#[test]
fn code_files_are_byte_exact_too() {
    let k = Keypair::derive("code", 0);
    let cases: &[(&str, &str)] = &[
        ("a.py", "import os\nimport sys\ndef f():\n    return 1\n\n\n\n\ndef g():\n    return 2"),
        ("b.py", "\n\n# header\n\nX = 1\n\nclass A:\n    def m(self):\n        pass\n\n    def n(self):\n        pass\n\n\n"),
        ("c.ts", "import { a } from './a';\nimport { b } from './b';\n\nexport function f() {\n  return a + b;\n}\nexport const x = 1;\n"),
        ("d.mjs", "const a = 1;\r\nconst b = 2;\r\n\r\nfunction f() {\r\n  return a;\r\n}\r\n"),
        ("empty.py", ""),
        ("blank.py", "\n"),
        ("e.swift", "import Foundation\n\nstruct S {\n    let a: Int\n\n    func f() -> Int { a }\n}\n\n\nextension S {}\n"),
    ];
    let mut r = Repo::new();
    let tree = files(
        cases
            .iter()
            .map(|(p, s)| (*p, s.as_bytes()))
            .collect::<Vec<_>>()
            .as_slice(),
    );
    commit(&mut r, &k, &tree);
    for (p, s) in cases {
        assert_eq!(text(&r, p), *s, "{p}");
    }
    assert_eq!(commit(&mut r, &k, &tree), 0, "re-import is a no-op");
    // Default spacing needs no layout definitions.
    let mut plain = Repo::new();
    commit(
        &mut plain,
        &k,
        &files(&[(
            "p.py",
            b"def f():\n    return 1\n\n\ndef g():\n    return 2\n",
        )]),
    );
    assert!(plain
        .live()
        .iter()
        .all(|l| tenun_lang::current_body(&plain, l).unwrap().kind != DefKind::Layout));
    // Edits keep exactness, including spacing-only edits.
    let edited = "import os\n\nimport sys\ndef f():\n    return 10\n\ndef g():\n    return 2\n";
    commit(&mut r, &k, &files(&[("a.py", edited.as_bytes())]));
    assert_eq!(text(&r, "a.py"), edited);
}

#[test]
fn concurrent_code_edits_still_merge_with_layout() {
    let (ka, kb) = (Keypair::derive("a", 0), Keypair::derive("b", 0));
    let base_src = "def f():\n    return 1\n\ndef g():\n    return 2\n\ndef h():\n    return 3\n";
    let mut base = Repo::new();
    commit(&mut base, &ka, &files(&[("m.py", base_src.as_bytes())]));
    let (mut a, mut b) = (base.clone(), base.clone());
    commit(
        &mut a,
        &ka,
        &files(&[("m.py", base_src.replace("return 1", "return 10").as_bytes())]),
    );
    commit(
        &mut b,
        &kb,
        &files(&[("m.py", base_src.replace("return 3", "return 30").as_bytes())]),
    );
    merge(&mut a, &b);
    assert!(a.conflicts().is_empty());
    assert_eq!(
        text(&a, "m.py"),
        base_src
            .replace("return 1", "return 10")
            .replace("return 3", "return 30")
    );
}

// ------------------------------------------------------------- line merge

/// Base, then `a` and `b` committed concurrently on copies, then merged.
fn concurrent(path: &str, base: &[u8], edits: &[&[u8]]) -> (Repo, Vec<Keypair>) {
    let keys: Vec<Keypair> = (0..edits.len() as u64)
        .map(|i| Keypair::derive("agent", i))
        .collect();
    let mut root = Repo::new();
    commit(&mut root, &keys[0], &files(&[(path, base)]));
    let mut all = root.clone();
    for (k, e) in keys.iter().zip(edits) {
        let mut r = root.clone();
        commit(&mut r, k, &files(&[(path, e)]));
        merge(&mut all, &r);
    }
    (all, keys)
}

const PBXPROJ: &str = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objects = {

/* Begin PBXBuildFile section */
		A1000001 /* AppDelegate.swift in Sources */ = {isa = PBXBuildFile; fileRef = A2000001 /* AppDelegate.swift */; };
		A1000002 /* ContentView.swift in Sources */ = {isa = PBXBuildFile; fileRef = A2000002 /* ContentView.swift */; };
/* End PBXBuildFile section */

/* Begin PBXFileReference section */
		A2000001 /* AppDelegate.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppDelegate.swift; sourceTree = "<group>"; };
		A2000002 /* ContentView.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ContentView.swift; sourceTree = "<group>"; };
/* End PBXFileReference section */

/* Begin PBXGroup section */
		A3000001 /* App */ = {
			isa = PBXGroup;
			children = (
				A2000001 /* AppDelegate.swift */,
				A2000002 /* ContentView.swift */,
			);
			path = App;
			sourceTree = "<group>";
		};
/* End PBXGroup section */

/* Begin XCBuildConfiguration section */
		A4000001 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CURRENT_PROJECT_VERSION = 7;
				MARKETING_VERSION = 1.2;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.app;
				SWIFT_VERSION = 5.0;
			};
			name = Release;
		};
/* End XCBuildConfiguration section */
	};
	rootObject = A5000001 /* Project object */;
}
"#;

/// The motivating case: one agent adds a file to an Xcode project (lines in
/// three sections), another bumps the version (two build settings). Different
/// lines of project.pbxproj merge like `git merge`; the tree is then clean.
#[test]
fn pbxproj_edits_to_different_lines_merge() {
    let add = PBXPROJ
        .replace(
            "/* End PBXBuildFile section */",
            "\t\tA1000003 /* Settings.swift in Sources */ = {isa = PBXBuildFile; fileRef = A2000003 /* Settings.swift */; };\n/* End PBXBuildFile section */",
        )
        .replace(
            "/* End PBXFileReference section */",
            "\t\tA2000003 /* Settings.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Settings.swift; sourceTree = \"<group>\"; };\n/* End PBXFileReference section */",
        )
        .replace(
            "\t\t\t\tA2000002 /* ContentView.swift */,\n",
            "\t\t\t\tA2000002 /* ContentView.swift */,\n\t\t\t\tA2000003 /* Settings.swift */,\n",
        );
    let bump = PBXPROJ
        .replace(
            "CURRENT_PROJECT_VERSION = 7;",
            "CURRENT_PROJECT_VERSION = 8;",
        )
        .replace("MARKETING_VERSION = 1.2;", "MARKETING_VERSION = 1.3;");
    let path = "App.xcodeproj/project.pbxproj";
    let (r, keys) = concurrent(path, PBXPROJ.as_bytes(), &[add.as_bytes(), bump.as_bytes()]);
    assert_eq!(r.conflicts().len(), 1, "one slot holds two versions");
    assert!(docs::open_conflicts(&r).is_empty(), "nothing to settle");
    let want = add
        .replace(
            "CURRENT_PROJECT_VERSION = 7;",
            "CURRENT_PROJECT_VERSION = 8;",
        )
        .replace("MARKETING_VERSION = 1.2;", "MARKETING_VERSION = 1.3;");
    let got = text(&r, path);
    assert_eq!(got, want);
    assert!(!docs::has_conflict_markers(&got));
    // The checked-out merge is a clean tree: re-importing it records nothing.
    let imp = docs::import_files(&r, &files(&[(path, got.as_bytes())]), &BTreeSet::new()).unwrap();
    assert!(imp.modules.is_empty(), "{:?}", imp.modules);
    // An edit on top records the merge: one version again.
    let mut r = r;
    commit(
        &mut r,
        &keys[0],
        &files(&[(
            path,
            want.replace("SWIFT_VERSION = 5.0;", "SWIFT_VERSION = 6.0;")
                .as_bytes(),
        )]),
    );
    assert!(r.conflicts().is_empty());
    assert!(
        text(&r, path).contains("SWIFT_VERSION = 6.0;")
            && text(&r, path).contains("Settings.swift")
    );
}

/// Two agents changing the same line (or adding at the same spot) is a real
/// overlap: a conflict with markers, as before.
#[test]
fn overlapping_line_edits_still_conflict() {
    let a = PBXPROJ.replace("MARKETING_VERSION = 1.2;", "MARKETING_VERSION = 1.3;");
    let b = PBXPROJ.replace("MARKETING_VERSION = 1.2;", "MARKETING_VERSION = 2.0;");
    let path = "App.xcodeproj/project.pbxproj";
    let (r, _) = concurrent(path, PBXPROJ.as_bytes(), &[a.as_bytes(), b.as_bytes()]);
    assert_eq!(docs::open_conflicts(&r).len(), 1);
    // A project file is structured: it shows one version, so Xcode can open it.
    let t = text(&r, path);
    assert!(!docs::has_conflict_markers(&t), "{t}");
    assert!(t.contains("MARKETING_VERSION = 1.3;") ^ t.contains("MARKETING_VERSION = 2.0;"));
    // Same-spot inserts overlap too.
    let base = "[\n  1,\n  2\n]\n";
    let (r, _) = concurrent(
        "list.json",
        base.as_bytes(),
        &[b"[\n  1,\n  2,\n  3\n]\n", b"[\n  1,\n  2,\n  4\n]\n"],
    );
    assert_eq!(docs::open_conflicts(&r).len(), 1);
}

/// JSON, YAML and plist: different lines merge; three agents at once too.
#[test]
fn json_yaml_plist_merge_by_line() {
    // (As in Git, edits to adjacent lines overlap, so these are a line apart.)
    let json = "{\n  \"name\": \"app\",\n  \"license\": \"MIT\",\n  \"version\": \"1.0.0\",\n  \"main\": \"index.js\",\n  \"private\": true\n}\n";
    let (r, _) = concurrent(
        "package.json",
        json.as_bytes(),
        &[
            json.replace("\"app\"", "\"slate\"").as_bytes(),
            json.replace("1.0.0", "1.1.0").as_bytes(),
            json.replace("true", "false").as_bytes(),
        ],
    );
    assert!(docs::open_conflicts(&r).is_empty());
    assert_eq!(
        text(&r, "package.json"),
        "{\n  \"name\": \"slate\",\n  \"license\": \"MIT\",\n  \"version\": \"1.1.0\",\n  \"main\": \"index.js\",\n  \"private\": false\n}\n"
    );
    let plist = "<dict>\n\t<key>CFBundleVersion</key>\n\t<string>7</string>\n\t<key>CFBundleShortVersionString</key>\n\t<string>1.2</string>\n</dict>\n";
    let (r, _) = concurrent(
        "App/Info.plist",
        plist.as_bytes(),
        &[
            plist
                .replace("<string>7</string>", "<string>8</string>")
                .as_bytes(),
            plist
                .replace("<string>1.2</string>", "<string>1.3</string>")
                .as_bytes(),
        ],
    );
    assert!(docs::open_conflicts(&r).is_empty());
    let t = text(&r, "App/Info.plist");
    assert!(
        t.contains("<string>8</string>") && t.contains("<string>1.3</string>"),
        "{t}"
    );
}

/// A Markdown section edited on different lines by two agents merges too.
#[test]
fn markdown_section_lines_merge() {
    let md = "# Install\n\nStep one.\n\nStep two.\n\nStep three.\n";
    let (r, _) = concurrent(
        "README.md",
        md.as_bytes(),
        &[
            md.replace("Step one.", "Step 1.").as_bytes(),
            md.replace("Step three.", "Step 3.").as_bytes(),
        ],
    );
    assert!(docs::open_conflicts(&r).is_empty());
    assert_eq!(
        text(&r, "README.md"),
        "# Install\n\nStep 1.\n\nStep two.\n\nStep 3.\n"
    );
}

/// The executable bit merges three-way with the text; a deletion against an
/// edit and binary files stay conflicts.
#[test]
fn exec_bit_merges_and_deletes_or_binaries_conflict() {
    let sh = "#!/bin/sh\necho one\necho two\necho three\n";
    let ka = Keypair::derive("a", 0);
    let kb = Keypair::derive("b", 0);
    let mut root = Repo::new();
    commit(&mut root, &ka, &files(&[("run.sh", sh.as_bytes())]));
    let (mut a, mut b) = (root.clone(), root.clone());
    let mut fa = files(&[("run.sh", sh.as_bytes())]);
    fa.get_mut("run.sh").unwrap().exec = true;
    commit(&mut a, &ka, &fa);
    commit(
        &mut b,
        &kb,
        &files(&[("run.sh", sh.replace("echo two", "echo 2").as_bytes())]),
    );
    merge(&mut a, &b);
    assert!(docs::open_conflicts(&a).is_empty());
    let r = docs::render_files(&a).remove("run.sh").unwrap();
    assert_eq!(r.exec, Some(true));
    assert_eq!(r.bytes, sh.replace("echo two", "echo 2").into_bytes());

    // Deleted on one side, edited on the other.
    let (mut a, mut b) = (root.clone(), root.clone());
    commit(&mut a, &ka, &files(&[]));
    commit(
        &mut b,
        &kb,
        &files(&[("run.sh", sh.replace("one", "1").as_bytes())]),
    );
    merge(&mut a, &b);
    assert_eq!(docs::open_conflicts(&a).len(), 1);

    // Binary: never merged.
    let bin = b"\0\x01\x02\x03";
    let (r, _) = concurrent("x.bin", bin, &[b"\0\x01\x02\x04", b"\0\x09\x02\x03"]);
    assert_eq!(docs::open_conflicts(&r).len(), 1);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    /// Every replica computes the same merge whatever order changes arrive in.
    #[test]
    fn line_merge_is_order_independent(
        lines in proptest::collection::vec("[a-c]{1,3}", 3..12),
        ia in 0usize..12,
        ib in 0usize..12,
    ) {
        let base: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let n = lines.len();
        let (ia, ib) = (ia % n, ib % n);
        let edit = |i: usize, tag: &str| -> String {
            lines.iter().enumerate().map(|(j, l)| if j == i { format!("{l}{tag}\n") } else { format!("{l}\n") }).collect()
        };
        let (ka, kb) = (Keypair::derive("pa", 0), Keypair::derive("pb", 0));
        let mut root = Repo::new();
        commit(&mut root, &ka, &files(&[("f.txt", base.as_bytes())]));
        let (mut a, mut b) = (root.clone(), root.clone());
        commit(&mut a, &ka, &files(&[("f.txt", edit(ia, "A").as_bytes())]));
        commit(&mut b, &kb, &files(&[("f.txt", edit(ib, "B").as_bytes())]));
        let (mut ab, mut ba) = (a.clone(), b.clone());
        merge(&mut ab, &b);
        merge(&mut ba, &a);
        prop_assert_eq!(rendered(&ab), rendered(&ba));
        prop_assert_eq!(docs::open_conflicts(&ab).len(), docs::open_conflicts(&ba).len());
    }
}

/// Dogfood 3: a line merge of a structured file that lands cleanly but
/// leaves it invalid (each version valid on its own) is a conflict, like any
/// other structured conflict: each tree keeps one valid version, and the
/// version as checked out is not an edit.
#[test]
fn invalid_clean_merges_of_structured_files_are_conflicts() {
    // Agent 0 lifts `o`'s keys to the top level; agent 1 splits `o` in two.
    // Different lines, each version valid JSON; merged, the top-level object
    // closes early.
    let base = "{\n  \"o\": {\n    \"x\": 1,\n    \"pad\": 0,\n    \"pad2\": 0,\n    \"y\": 2\n  },\n  \"z\": 3\n}\n";
    let lift =
        "{\n    \"x\": 1,\n    \"pad\": 0,\n    \"pad2\": 0,\n    \"y\": 2,\n  \"z\": 3\n}\n";
    let split = "{\n  \"o\": {\n    \"x\": 1,\n    \"pad\": 0\n  },\n  \"p\": {\n    \"pad2\": 0,\n    \"y\": 2\n  },\n  \"z\": 3\n}\n";
    for t in [base, lift, split] {
        assert_eq!(
            docs::structured_valid("config/app.json", t),
            Some(true),
            "{t}"
        );
    }
    // The same edits in a text file merge as before (nothing to check).
    let (r, _) = concurrent(
        "notes.txt",
        base.as_bytes(),
        &[lift.as_bytes(), split.as_bytes()],
    );
    assert!(docs::open_conflicts(&r).is_empty(), "the lines merge");
    let merged = text(&r, "notes.txt");
    assert_eq!(
        docs::structured_valid("x.json", &merged),
        Some(false),
        "{merged}"
    );
    // In a JSON file the merge is refused: a conflict, one valid version shown.
    let path = "config/app.json";
    let (r, keys) = concurrent(path, base.as_bytes(), &[lift.as_bytes(), split.as_bytes()]);
    assert_eq!(docs::open_conflicts(&r).len(), 1);
    for (k, want) in keys.iter().zip([lift, split]) {
        let (out, kept) = docs::render_files_for(&r, Some(&k.public()));
        assert_eq!(String::from_utf8(out[path].bytes.clone()).unwrap(), want);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].candidates.len(), 2);
        let imp =
            docs::import_files(&r, &files(&[(path, want.as_bytes())]), &BTreeSet::new()).unwrap();
        assert!(imp.modules.is_empty(), "{:?}", imp.modules);
    }
    let shared = text(&r, path);
    assert_eq!(docs::structured_valid(path, &shared), Some(true));
    // Whatever order the changes arrive in, every replica decides the same.
    let mut rev = Repo::new();
    let mut cs: Vec<_> = r.changes().cloned().collect();
    cs.reverse();
    for c in cs {
        rev.insert(c);
    }
    assert_eq!(rev.heads().len(), r.heads().len());
    assert_eq!(docs::open_conflicts(&rev).len(), 1);
    assert_eq!(rendered(&rev), rendered(&r));
    // A hand-merged file resolves it.
    let mut r = r;
    commit(&mut r, &keys[1], &files(&[(path, split.as_bytes())]));
    let mut r2 = r.clone();
    commit(&mut r2, &keys[0], &files(&[(path, b"{\"z\": 3}\n")]));
    assert!(r2.conflicts().is_empty());

    // TOML: two agents add the same table in different places.
    let base = "[a]\nx = 1\n\n[b]\ny = 2\n";
    let one = "[a]\nx = 1\n[c]\nz = 1\n\n[b]\ny = 2\n";
    let two = "[a]\nx = 1\n\n[b]\ny = 2\n[c]\nw = 2\n";
    let (r, _) = concurrent(
        "Cargo.toml",
        base.as_bytes(),
        &[one.as_bytes(), two.as_bytes()],
    );
    assert_eq!(
        docs::open_conflicts(&r).len(),
        1,
        "a duplicate table is a conflict"
    );
    // XML: one agent renames an element, the other splits it.
    let base = "<root>\n  <a>\n    <x/>\n    <pad/>\n    <y/>\n  </a>\n</root>\n";
    let rename = "<root>\n  <b>\n    <x/>\n    <pad/>\n    <y/>\n  </b>\n</root>\n";
    let split = "<root>\n  <a>\n    <x/>\n  </a><a>\n    <y/>\n  </a>\n</root>\n";
    let (r, _) = concurrent(
        "App/Info.plist",
        base.as_bytes(),
        &[rename.as_bytes(), split.as_bytes()],
    );
    assert_eq!(
        docs::open_conflicts(&r).len(),
        1,
        "mismatched tags are a conflict"
    );
    // Versions that were not valid to begin with (comments in a .json, say)
    // keep merging by line: the merge made nothing worse.
    let base = "{\n  // comment\n  \"a\": 1,\n  \"b\": 2,\n  \"c\": 3\n}\n";
    let (r, _) = concurrent(
        "tsconfig.json",
        base.as_bytes(),
        &[
            base.replace("1", "10").as_bytes(),
            base.replace("3", "30").as_bytes(),
        ],
    );
    assert!(docs::open_conflicts(&r).is_empty());
    // A format with no parser here (YAML) keeps merging by line.
    let base = "a: 1\nb: 2\nc: 3\nd: 4\n";
    let (r, _) = concurrent(
        "x.yaml",
        base.as_bytes(),
        &[
            b"a: 1\n  bad: [\nc: 3\nd: 4\n",
            b"a: 1\nb: 2\nc: 3\nd: 40\n",
        ],
    );
    assert!(docs::open_conflicts(&r).is_empty());
}

#[test]
fn structured_validity_checks() {
    let ok = [
        ("a.json", "{\"a\": [1, 2, {\"b\": null}]}"),
        ("a.ndjson", "{\"a\": 1}\n\n[2]\n"),
        ("Package.resolved", "{\"pins\": []}"),
        ("Cargo.toml", "[package]\nname = \"x\"\n[dependencies]\nserde = \"1\"\n"),
        ("Cargo.lock", "version = 4\n[[package]]\nname = \"a\"\n"),
        ("Info.plist", "<?xml version=\"1.0\"?>\n<!DOCTYPE plist>\n<plist version=\"1.0\"><dict><key>a</key><string>b</string></dict></plist>\n"),
        ("icon.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><g><path d=\"M0 0\"/></g></svg>"),
    ];
    for (p, t) in ok {
        assert_eq!(docs::structured_valid(p, t), Some(true), "{p}");
    }
    let bad = [
        ("a.json", "{\"a\": 1,}"),
        ("a.json", "{\"a\": 1}\n}"),
        ("a.jsonl", "{\"a\": 1}\n{\n"),
        ("a.toml", "[a]\nx = 1\n[a]\ny = 2\n"),
        ("a.toml", "x = \n"),
        ("Info.plist", "<plist><dict></plist></dict>"),
        ("a.xml", "<a/><b/>"),
        ("a.xml", "<a>"),
    ];
    for (p, t) in bad {
        assert_eq!(docs::structured_valid(p, t), Some(false), "{p}: {t}");
    }
    // Deep nesting is refused, never a stack overflow.
    let deep = "[".repeat(100_000) + &"]".repeat(100_000);
    assert_eq!(docs::structured_valid("a.json", &deep), Some(false));
    let deep = "a = ".to_string() + &"[".repeat(100_000) + &"]".repeat(100_000);
    assert_eq!(docs::structured_valid("a.toml", &deep), Some(false));
    let deep = "<a>".repeat(100_000) + &"</a>".repeat(100_000);
    assert_eq!(docs::structured_valid("a.xml", &deep), Some(true));
    for p in [
        "a.yaml",
        "a.csv",
        "x/project.pbxproj",
        "notes.txt",
        "README.md",
    ] {
        assert_eq!(docs::structured_valid(p, "{"), None, "{p}");
    }
}
