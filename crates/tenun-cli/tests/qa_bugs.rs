//! Reproductions of confirmed bugs found in QA (docs/qa/REPORT.md). Each test
//! asserts the *expected* behaviour and is `#[ignore = "bug: ..."]` until the
//! product is fixed; run them with `cargo test -p tenun-cli --test qa_bugs -- --ignored`.

use std::path::{Path, PathBuf};
use std::process::Command;

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tmp() -> tempfile::TempDir {
    match std::env::var_os("TENUN_QA_TMP") {
        Some(d) => {
            std::fs::create_dir_all(&d).unwrap();
            tempfile::tempdir_in(d).unwrap()
        }
        None => tempfile::tempdir().unwrap(),
    }
}

fn run(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(TENUN)
        .args(args)
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("TENUN_TOKEN")
        .env_remove("WEFT_TOKEN")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn tenun(dir: &Path, args: &[&str]) -> String {
    let (ok, o, e) = run(dir, args);
    assert!(ok, "tenun {args:?} failed:\n{o}{e}");
    o
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.email", "qa@example.com"]);
    git(dir, &["config", "user.name", "QA"]);
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn repo(t: &tempfile::TempDir, name: &str) -> PathBuf {
    let d = t.path().join(name);
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    d
}

/// Import `g` into a fresh replica and check it out.
fn imported(t: &tempfile::TempDir, g: &Path) -> PathBuf {
    let w = repo(t, "w");
    tenun(&w, &["git", "import", g.to_str().unwrap()]);
    tenun(&w, &["checkout"]);
    w
}

fn tree(g: &Path) -> Vec<String> {
    git(g, &["ls-tree", "-r", "--name-only", "main"])
        .lines()
        .map(str::to_string)
        .collect()
}

/// CRITICAL. A module with more than 65,536 ops (about 16k definitions, a 600 KB
/// generated file) is signed and appended without checking the decoder's limits
/// (change.rs MAX_OPS; also MAX_DEPS = 1024 heads and MAX_TEXT = 4 MiB per body).
/// The next command fails with `corrupt change: DecodeError("length limit")` and the
/// replica is unusable.
#[test]
fn bug_huge_module_commit_bricks_replica() {
    let t = tmp();
    let d = repo(&t, "d");
    let src: String = (0..17_000)
        .map(|i| format!("def f{i}(x):\n    return x + {i}\n\n\n"))
        .collect();
    write(&d.join("gen.py"), &src);
    let (ok, o, e) = run(&d, &["commit", "-m", "generated"]);
    // Refusing the commit with a clear message would be fine; corrupting the log is not.
    let (ok2, o2, e2) = run(&d, &["status"]);
    assert!(
        ok2,
        "replica unusable after commit (commit ok={ok}: {o}{e}):\n{o2}{e2}"
    );
}

/// CRITICAL. A tracked source file that gains one non-UTF-8 byte (a Latin-1
/// comment) is silently skipped by the working-tree walker (store.rs `walk`:
/// `read_to_string` fails), so `commit` records the deletion of every definition in
/// it. Other replicas then delete the file on checkout.
#[test]
fn bug_non_utf8_byte_deletes_module() {
    let t = tmp();
    let d = repo(&t, "d");
    write(
        &d.join("m.py"),
        "def a():\n    return 1\n\n\ndef b():\n    return 2\n",
    );
    tenun(&d, &["commit", "-m", "i"]);
    std::fs::write(
        d.join("m.py"),
        b"# caf\xe9\ndef a():\n    return 1\n\n\ndef b():\n    return 2\n",
    )
    .unwrap();
    let (_, o, e) = run(&d, &["commit", "-m", "latin-1 comment"]);
    let status = tenun(&d, &["status"]);
    let defs: usize = status
        .split("definitions: ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        defs, 2,
        "commit deleted the definitions of a file it could not read:\n{o}{e}\n{status}"
    );
}

/// CRITICAL. Same root cause through the Git bridge: an imported commit whose file
/// is not UTF-8 records the module as deleted, and the next export deletes the file from Git.
#[test]
fn bug_git_non_utf8_file_deleted_by_export() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("m.py"), "def a():\n    return 1\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "one"]);
    let w = imported(&t, &g);
    std::fs::write(g.join("m.py"), b"# caf\xe9\ndef a():\n    return 1\n").unwrap();
    git(&g, &["commit", "-qam", "latin-1"]);
    tenun(&w, &["git", "import", g.to_str().unwrap()]);
    tenun(&w, &["checkout"]);
    write(&w.join("z.py"), "def z():\n    return 9\n");
    tenun(&w, &["commit", "-m", "unrelated"]);
    tenun(&w, &["git", "export", g.to_str().unwrap()]);
    assert!(
        tree(&g).contains(&"m.py".to_string()),
        "export deleted m.py from Git: {:?}",
        tree(&g)
    );
}

/// CRITICAL. Files under `vendor/`, `build/`, `dist/`, `target/`, `node_modules/` or a
/// dot-directory are imported from Git (git.rs source_paths has no filter) but the
/// working-tree walker skips those directories (store.rs walk). After checkout they
/// look deleted, so the next ordinary commit + export deletes them from Git.
#[test]
fn bug_git_export_deletes_vendor_build_and_dotdir_sources() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("src/app.py"), "def price(x):\n    return x * 2\n");
    write(&g.join("vendor/lib.py"), "def vend():\n    return 1\n");
    write(&g.join("build/gen.py"), "def built():\n    return 1\n");
    write(
        &g.join(".github/scripts/check.py"),
        "def check():\n    return 1\n",
    );
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let w = imported(&t, &g);
    let st = tenun(&w, &["status"]);
    assert!(
        st.contains("working tree: clean"),
        "a fresh import + checkout should be clean:\n{st}"
    );
    write(&w.join("src/app.py"), "def price(x):\n    return x * 3\n");
    tenun(&w, &["commit", "-m", "edit price"]);
    tenun(&w, &["git", "export", g.to_str().unwrap()]);
    let files = tree(&g);
    for f in ["vendor/lib.py", "build/gen.py", ".github/scripts/check.py"] {
        assert!(
            files.contains(&f.to_string()),
            "export deleted {f} from Git: {files:?}"
        );
    }
}

/// HIGH. Empty source files (`__init__.py` above all) have no definitions, so they
/// are not part of the state; export then deletes them from Git (git.rs export `D`
/// for every old source path missing from render_all) and checkout never creates them.
#[test]
fn bug_git_export_deletes_empty_init_py() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("pkg/__init__.py"), "");
    write(&g.join("pkg/m.py"), "def a():\n    return 1\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let w = imported(&t, &g);
    write(&w.join("pkg/m.py"), "def a():\n    return 2\n");
    tenun(&w, &["commit", "-m", "e"]);
    tenun(&w, &["git", "export", g.to_str().unwrap()]);
    assert!(
        tree(&g).contains(&"pkg/__init__.py".to_string()),
        "export deleted pkg/__init__.py: {:?}",
        tree(&g)
    );
}

/// HIGH. `git import` skips a whole commit when one Python file has a syntax error,
/// and still advances its marker. The next export writes Tenun's older state over
/// that commit, silently reverting the human's other edits in it.
#[test]
fn bug_git_export_reverts_skipped_commit() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("a.py"), "def a():\n    return 1\n");
    write(&g.join("b.py"), "def b():\n    return 1\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let w = imported(&t, &g);
    write(&g.join("a.py"), "def a():\n    return 42  # human fix\n");
    write(&g.join("b.py"), "def b(:\n    return 1\n");
    git(&g, &["commit", "-qam", "fix a, WIP b"]);
    let (_, _, e) = run(&w, &["git", "import", g.to_str().unwrap()]);
    assert!(e.contains("skipping commit"), "{e}");
    tenun(&w, &["checkout"]);
    write(&w.join("c.py"), "def c():\n    return 3\n");
    tenun(&w, &["commit", "-m", "c"]);
    tenun(&w, &["git", "export", g.to_str().unwrap()]);
    let a = git(&g, &["show", "main:a.py"]);
    assert!(
        a.contains("42"),
        "export reverted the human's fix in a.py:\n{a}"
    );
}

/// HIGH. `tenun checkout` overwrites uncommitted edits without a warning, although
/// `tenun pull` tells users to run it and MCP `tenun_checkout` refuses without `force`.
#[test]
fn bug_checkout_discards_uncommitted_edits() {
    let t = tmp();
    let d = repo(&t, "d");
    write(&d.join("m.py"), "def a():\n    return 1\n");
    tenun(&d, &["commit", "-m", "i"]);
    write(
        &d.join("m.py"),
        "def a():\n    return 999  # unsaved work\n",
    );
    let _ = run(&d, &["checkout"]);
    let now = std::fs::read_to_string(d.join("m.py")).unwrap();
    assert!(
        now.contains("999"),
        "uncommitted work was overwritten:\n{now}"
    );
}

/// MEDIUM. CRLF files come back with mixed line endings: separators and each
/// definition's final newline are LF while inner lines keep CR.
#[test]
fn bug_crlf_file_gets_mixed_line_endings() {
    let t = tmp();
    let d = repo(&t, "d");
    let src = "def a():\r\n    return 1\r\n\r\n\r\ndef b():\r\n    return 2\r\n";
    write(&d.join("m.py"), src);
    tenun(&d, &["commit", "-m", "crlf"]);
    tenun(&d, &["checkout"]);
    let out = std::fs::read(d.join("m.py")).unwrap();
    let lf = out.windows(1).filter(|w| w[0] == b'\n').count();
    let crlf = out.windows(2).filter(|w| w == b"\r\n").count();
    assert_eq!(
        lf,
        crlf,
        "mixed line endings: {:?}",
        String::from_utf8_lossy(&out)
    );
}

/// MEDIUM. The first export after importing an untouched Git repo rewrites the
/// formatting of every file (blank lines between definitions), so the first Tenun PR
/// is a whole-repo whitespace diff.
#[test]
fn bug_first_export_reformats_untouched_files() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(
        &g.join("tight.py"),
        "def a():\n    return 1\n\ndef b():\n    return 2\n",
    );
    write(
        &g.join("t.ts"),
        "export const a = 1;\nexport const b = 2;\n",
    );
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let tip = git(&g, &["rev-parse", "main"]);
    let w = imported(&t, &g);
    let out = tenun(&w, &["git", "export", g.to_str().unwrap()]);
    assert_eq!(
        git(&g, &["rev-parse", "main"]),
        tip,
        "export of unchanged content made a commit ({out}):\n{}",
        git(&g, &["diff", &tip, "main"])
    );
}

/// LOW. A name conflict (two concurrent renames) is not marked in the file: the
/// file shows one candidate as if it won, while checkout says "1 conflict(s) marked in files".
#[test]
fn bug_name_conflict_not_marked_in_file() {
    let t = tmp();
    let a = repo(&t, "a");
    let b = repo(&t, "b");
    write(&a.join("m.py"), "def a():\n    return 1\n");
    tenun(&a, &["commit", "-m", "i"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    write(&b.join("m.py"), "def bee():\n    return 1\n");
    tenun(&b, &["commit", "-m", "r1"]);
    write(&a.join("m.py"), "def cee():\n    return 1\n");
    tenun(&a, &["commit", "-m", "r2"]);
    tenun(&a, &["sync", b.to_str().unwrap()]);
    let out = tenun(&a, &["checkout"]);
    let f = std::fs::read_to_string(a.join("m.py")).unwrap();
    assert!(
        !out.contains("marked in files") || f.contains("tenun"),
        "checkout says the conflict is marked, but the file shows no marker:\n{out}\n{f}"
    );
}

/// HIGH. After the hub rejects one out-of-scope change, every later change by that
/// agent depends on it and is rejected too ("depends on rejected change"), and the
/// CLI has no command to drop the rejected change from the local replica.
#[test]
fn bug_rejected_change_strands_later_work() {
    let t = tmp();
    let hub = tenun_hub::Hub::open(None).unwrap();
    hub.create_repo("acme/web", "qa").unwrap();
    let app = tenun_hub::router(hub, None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        rt.block_on(async move { axum::serve(listener, app).await.unwrap() })
    });
    let root = repo(&t, "root");
    let ag = repo(&t, "ag");
    for d in [&root, &ag] {
        tenun(d, &["remote", "add", "hub", &url, "acme/web"]);
    }
    let rk = tenun(&root, &["whoami"]).trim().to_string();
    let k = tenun(&ag, &["whoami"]).trim().to_string();
    tenun(&root, &["roots", "add", &rk, "--remote"]);
    tenun(&root, &["grant", &k, "--scope", "lib"]);
    tenun(&root, &["push"]);
    tenun(&ag, &["pull", "--checkout"]);
    write(&ag.join("app/pay.py"), "def pay():\n    return 1\n");
    tenun(&ag, &["commit", "-m", "oops, out of scope"]);
    let (ok, _, _) = run(&ag, &["push"]);
    assert!(!ok, "a push the hub rejects exits non-zero");
    // The agent deletes the out-of-scope file and does in-scope work.
    std::fs::remove_file(ag.join("app/pay.py")).unwrap();
    write(&ag.join("lib/u.py"), "def u():\n    return 1\n");
    tenun(&ag, &["commit", "-m", "in scope"]);
    let p = tenun(&ag, &["push"]);
    assert!(
        !p.contains("depends on rejected change"),
        "in-scope work is stranded behind the rejected change:\n{p}"
    );
}

/// MEDIUM. `tenun git import` does not update the working tree or say so (unlike
/// `tenun pull`), so a following `tenun commit` records every imported file as deleted.
#[test]
fn bug_commit_after_git_import_without_checkout_deletes_files() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("a.py"), "def a():\n    return 1\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let w = repo(&t, "w");
    let out = tenun(&w, &["git", "import", g.to_str().unwrap()]);
    write(&w.join("c.py"), "def c():\n    return 3\n");
    tenun(&w, &["commit", "-m", "c"]);
    let st = tenun(&w, &["status"]);
    let defs: usize = st
        .split("definitions: ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        defs == 2 || out.contains("checkout"),
        "import gave no hint, and the next commit deleted a.py:\n{out}\n{st}"
    );
}
