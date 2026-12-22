mod common;
use common::*;

#[test]
fn text_files_are_versioned_whole_and_exact() {
    assert!(
        tenun_lang::supported("README.md")
            && tenun_lang::supported("config/app.yaml")
            && tenun_lang::supported("hq/index.html")
    );
    assert!(
        !tenun_lang::supported(".env")
            && !tenun_lang::supported("Cargo.lock")
            && !tenun_lang::supported("logo.png")
    );
    let yaml = "a:\n  b: 1\n\n  c:   2\n";
    assert_roundtrip("app.yaml", yaml);
    assert_eq!(keys("app.yaml", yaml), ["_file"]);
}

#[test]
fn whitespace_matters_in_text_files() {
    let a = "a:\n  b: 1\n";
    let b = "a:\n    b: 1\n";
    let k = tenun_core::Keypair::derive("text", 0);
    let mut repo = tenun_core::Repo::new();
    commit(&mut repo, &k, "x.yaml", a);
    assert_eq!(
        commit(&mut repo, &k, "x.yaml", b),
        1,
        "an indentation change is an edit"
    );
}

#[test]
fn concurrent_edits_to_one_text_file_merge_by_line() {
    // Different lines (here also different Markdown sections) merge.
    let base = "# Title\n\nIntro.\n";
    let (out, conflict) = merge3(
        "README.md",
        base,
        &base.replace("Intro", "Hello"),
        &base.replace("Title", "Name"),
    );
    assert!(!conflict, "{out}");
    assert_eq!(out, "# Name\n\nHello.\n");
    let yaml = "a: 1\nb: 2\nc: 3\n";
    let (out, conflict) = merge3(
        "x.yaml",
        yaml,
        &yaml.replace("a: 1", "a: 10"),
        &yaml.replace("c: 3", "c: 30"),
    );
    assert!(!conflict, "{out}");
    assert_eq!(out, "a: 10\nb: 2\nc: 30\n");
    // The same line is a real overlap: still a conflict, shown with markers
    // in plain text; a structured file (YAML) shows one version instead.
    let (out, conflict) = merge3(
        "x.txt",
        yaml,
        &yaml.replace("b: 2", "b: 20"),
        &yaml.replace("b: 2", "b: 21"),
    );
    assert!(conflict, "{out}");
    let (out, conflict) = merge3(
        "x.yaml",
        yaml,
        &yaml.replace("b: 2", "b: 20"),
        &yaml.replace("b: 2", "b: 21"),
    );
    assert!(
        !conflict && (out.contains("b: 20\n") ^ out.contains("b: 21\n")),
        "{out}"
    );
}
