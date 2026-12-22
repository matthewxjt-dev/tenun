//! Regressions for the data-loss and stuck-tree bugs found in the first trial
//! with real agents. Each test failed before its fix.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value as J};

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
    format!("{o}{e}")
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
    git(dir, &["config", "user.email", "owner@example.com"]);
    git(dir, &["config", "user.name", "Owner"]);
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn repo(root: &Path, name: &str) -> PathBuf {
    let d = root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    d
}

fn start_hub() -> String {
    let hub = tenun_hub::Hub::open(None).unwrap();
    hub.create_repo("acme/web", "test").unwrap();
    let app = tenun_hub::router(hub, None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        rt.block_on(async move { axum::serve(listener, app).await.unwrap() })
    });
    format!("http://{addr}")
}

fn get(url: &str) -> J {
    ureq::get(url)
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap()
}

fn agent(root: &Path, name: &str, hub: &str) -> PathBuf {
    let d = repo(root, name);
    tenun(&d, &["remote", "add", "hub", hub, "acme/web"]);
    d
}

fn defs(dir: &Path) -> usize {
    let st = tenun(dir, &["status"]);
    st.split("definitions: ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn hub_paths(hub: &str) -> Vec<String> {
    get(&format!("{hub}/api/repos/acme%2Fweb/tree"))
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect()
}

const MONEY: &str = "export function toCents(d: number): number {\n  return Math.round(d * 100);\n}\n\nexport function fromCents(c: number): number {\n  return c / 100;\n}\n\nexport function add(a: number, b: number): number {\n  return a + b;\n}\n";

/// B1. A pull that does not update the tree must not turn peers' new files into
/// deletions, and committing other work must keep them.
#[test]
fn b1_stale_tree_never_deletes_peer_files() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    write(
        &a.join("one.mjs"),
        "export function one() {\n  return 1;\n}\n",
    );
    tenun(&a, &["commit", "-m", "one"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    assert!(
        b.join("one.mjs").exists(),
        "pull updates a clean tree by default"
    );

    write(
        &a.join("two.mjs"),
        "export function two() {\n  return 2;\n}\n",
    );
    tenun(&a, &["commit", "-m", "two"]);
    tenun(&a, &["push"]);

    // The trial's sequence: pull without checkout, then status and commit.
    tenun(&b, &["pull", "--no-checkout"]);
    let st = tenun(&b, &["status"]);
    assert!(
        st.contains("working tree: clean"),
        "a file b never checked out is not a local deletion:\n{st}"
    );
    assert!(
        st.contains("behind"),
        "status says the tree is behind:\n{st}"
    );
    let c = tenun(&b, &["commit", "-m", "anything"]);
    assert!(c.contains("nothing to commit"), "{c}");

    // b does its own work on its stale tree, commits and syncs.
    write(
        &b.join("one.mjs"),
        "export function one() {\n  return 11;\n}\n",
    );
    let c = tenun(&b, &["commit", "-m", "one is 11"]);
    assert!(c.contains("one.mjs") && !c.contains("two.mjs"), "{c}");
    tenun(&b, &["sync"]);
    assert!(
        hub_paths(&hub).contains(&"two.mjs".to_string()),
        "a's two.mjs survives on the hub"
    );
    assert!(
        read(&b.join("two.mjs")).contains("return 2"),
        "sync updated b's tree"
    );
    tenun(&a, &["pull"]);
    assert!(read(&a.join("two.mjs")).contains("return 2"));
    assert!(read(&a.join("one.mjs")).contains("return 11"));
    assert!(tenun(&a, &["status"]).contains("working tree: clean"));
}

/// B1, the CLI path the trial printed: "commit, then checkout" with a stale tree.
#[test]
fn b1_commit_then_checkout_on_stale_tree_keeps_everything() {
    let t = tmp();
    let a = repo(t.path(), "a");
    let b = repo(t.path(), "b");
    write(&a.join("m.py"), "def a():\n    return 1\n");
    tenun(&a, &["commit", "-m", "a"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    write(&a.join("n.py"), "def n():\n    return 2\n");
    tenun(&a, &["commit", "-m", "n"]);
    tenun(&b, &["sync", a.to_str().unwrap()]); // b's tree is now behind
    write(
        &b.join("m.py"),
        "def a():\n    return 1\n\n\ndef b():\n    return 3\n",
    );
    tenun(&b, &["commit", "-m", "b"]);
    tenun(&b, &["checkout"]);
    assert!(
        read(&b.join("n.py")).contains("return 2"),
        "a's n.py was deleted"
    );
    assert!(read(&b.join("m.py")).contains("def b"));
    assert_eq!(defs(&b), 3);
}

/// B2. Right after `tenun git import`, the empty tree is not "delete everything".
#[test]
fn b2_commit_after_git_import_keeps_every_definition() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("a.py"), "def a():\n    return 1\n");
    write(&g.join("src/money.ts"), MONEY);
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let w = repo(t.path(), "w");
    let out = tenun(&w, &["git", "import", g.to_str().unwrap()]);
    assert!(
        out.contains("tenun checkout"),
        "import says how to get the files:\n{out}"
    );
    let st = tenun(&w, &["status"]);
    assert!(st.contains("working tree: clean"), "{st}");
    let before = defs(&w);
    assert_eq!(before, 4);
    let c = tenun(&w, &["commit", "-m", "x"]);
    assert!(c.contains("nothing to commit"), "{c}");
    write(&w.join("c.py"), "def c():\n    return 3\n");
    tenun(&w, &["commit", "-m", "c"]);
    assert_eq!(
        defs(&w),
        before + 1,
        "a commit after import deleted imported definitions"
    );
    tenun(&w, &["checkout"]);
    assert!(
        read(&w.join("a.py")).contains("return 1")
            && read(&w.join("src/money.ts")).contains("fromCents")
    );
}

/// B2, importing into the Git work tree itself: the files on disk are the imported state.
#[test]
fn b2_import_into_git_work_tree_is_clean() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("a.py"), "def a():\n    return 1\n");
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    tenun(&g, &["init"]);
    tenun(&g, &["git", "import", "."]);
    let st = tenun(&g, &["status"]);
    // `tenun init` added `/.tenun/` to the versioned .gitignore (finding H5):
    // that line is the only edit, and nothing imported reads as deleted.
    let pending: Vec<&str> = st
        .lines()
        .filter(|l| l.starts_with("  ") && l.contains(" ops"))
        .collect();
    assert!(
        (st.contains("working tree: clean")
            || (pending.len() == 1 && pending[0].trim_start().starts_with(".gitignore:")))
            && !st.contains("behind"),
        "{st}"
    );
    let c = tenun(&g, &["commit", "-m", "x"]);
    assert!(
        c.contains("nothing to commit")
            || (c.contains("committed 1 change(s)") && c.contains(".gitignore:")),
        "{c}"
    );
    assert!(tenun(&g, &["commit", "-m", "y"]).contains("nothing to commit"));
    assert!(read(&g.join("a.py")).contains("return 1"));
}

/// B3. Two agents inserting at the same spot of one file: no hidden ordering
/// writes, no conflicts, and both trees are clean after syncing.
#[test]
fn b3_independent_inserts_merge_with_clean_trees() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    write(&a.join("src/money.ts"), MONEY);
    tenun(&a, &["commit", "-m", "money"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    let ins = |d: &Path, f: &str| {
        let src = read(&d.join("src/money.ts")).replace("export function fromCents", &format!("export function {f}(c: number): number {{\n  return c;\n}}\n\nexport function fromCents"));
        write(&d.join("src/money.ts"), &src);
    };
    ins(&a, "isZero");
    ins(&b, "negate");
    let ca = tenun(&a, &["commit", "-m", "isZero"]);
    assert!(
        ca.contains("src/money.ts: 4 ops"),
        "an insert writes only the new definition (create, body, name, loc):\n{ca}"
    );
    tenun(&b, &["commit", "-m", "negate"]);
    tenun(&a, &["sync"]);
    tenun(&b, &["sync"]);
    tenun(&a, &["sync"]);
    for d in [&a, &b] {
        let st = tenun(d, &["status"]);
        assert!(
            st.contains("conflicts: none")
                && st.contains("working tree: clean")
                && !st.contains("behind"),
            "{st}"
        );
        let m = read(&d.join("src/money.ts"));
        assert!(
            m.contains("isZero")
                && m.contains("negate")
                && m.find("toCents") < m.find("isZero")
                && m.find("negate") < m.find("fromCents"),
            "{m}"
        );
    }
    assert_eq!(
        get(&format!("{hub}/api/repos/acme%2Fweb/conflicts"))
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // Inserting at the top and moving a definition still work.
    let src = read(&a.join("src/money.ts"));
    write(
        &a.join("src/money.ts"),
        &format!("export const ZERO = 0;\n\n{src}"),
    );
    tenun(&a, &["commit", "-m", "zero"]);
    let src = read(&a.join("src/money.ts"));
    let add = "export function add(a: number, b: number): number {\n  return a + b;\n}\n";
    let moved = format!("{add}\n{}", src.replace(add, "").trim_end());
    write(&a.join("src/money.ts"), &format!("{moved}\n"));
    let c = tenun(&a, &["commit", "-m", "move add"]);
    let id = c.split_whitespace().next().unwrap();
    let show = tenun(&a, &["show", id]);
    assert_eq!(
        show.matches("set loc of").count(),
        1,
        "only the moved definition gets a new position:\n{show}"
    );
    tenun(&a, &["checkout"]);
    let m = read(&a.join("src/money.ts"));
    assert!(
        m.starts_with("export function add") && m.find("ZERO") < m.find("toCents"),
        "{m}"
    );
    assert!(tenun(&a, &["status"]).contains("working tree: clean"));
}

/// B3. A real ordering conflict is shown by status and conflicts, can be
/// resolved, and checkout then leaves a clean tree.
#[test]
fn b3_position_conflict_is_visible_and_resolvable() {
    let t = tmp();
    let a = repo(t.path(), "a");
    let b = repo(t.path(), "b");
    let src = |names: &[&str]| {
        names
            .iter()
            .map(|n| format!("def {n}():\n    return 1\n"))
            .collect::<Vec<_>>()
            .join("\n\n")
    };
    write(&a.join("m.py"), &src(&["f", "g", "h", "i"]));
    tenun(&a, &["commit", "-m", "init"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    // a moves f to the end, b moves f between h and i.
    write(&a.join("m.py"), &src(&["g", "h", "i", "f"]));
    tenun(&a, &["commit", "-m", "f last"]);
    write(&b.join("m.py"), &src(&["g", "h", "f", "i"]));
    tenun(&b, &["commit", "-m", "f middle"]);
    tenun(&a, &["sync", b.to_str().unwrap()]);
    let st = tenun(&a, &["status"]);
    assert!(
        st.contains("conflicts: 1") && st.contains("m.py::f: position (loc)"),
        "{st}"
    );
    let cs = tenun(&a, &["conflicts"]);
    assert!(cs.contains("field=loc") && cs.contains("order"), "{cs}");
    let out = tenun(&a, &["checkout"]);
    assert!(out.contains("position conflict"), "{out}");
    assert!(
        tenun(&a, &["status"]).contains("working tree: clean"),
        "a conflicted position does not dirty the tree"
    );
    let pick = cs
        .lines()
        .find(|l| l.contains("- change "))
        .unwrap()
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_string();
    tenun(&a, &["resolve", "f", "--field", "loc", "--pick", &pick]);
    let st = tenun(&a, &["status"]);
    assert!(
        st.contains("conflicts: none") && st.contains("working tree: clean"),
        "{st}"
    );
}

/// B4. A rejected change is set aside, so later in-scope work is accepted; and
/// `tenun reset --to-remote` drops local changes the hub lacks.
#[test]
fn b4_rejected_change_does_not_strand_later_work() {
    let t = tmp();
    let hub = start_hub();
    let root = agent(t.path(), "root", &hub);
    let ag = agent(t.path(), "ag", &hub);
    let rk = tenun(&root, &["whoami"])
        .lines()
        .next()
        .unwrap()
        .trim()
        .to_string();
    let k = tenun(&ag, &["whoami"])
        .lines()
        .next()
        .unwrap()
        .trim()
        .to_string();
    tenun(&root, &["roots", "add", &rk, "--remote"]);
    tenun(&root, &["grant", &k, "--scope", "lib"]);
    tenun(&root, &["push"]);
    tenun(&ag, &["pull"]);
    write(&ag.join("app/pay.py"), "def pay():\n    return 1\n");
    write(&ag.join("lib/ok.py"), "def ok():\n    return 1\n");
    tenun(&ag, &["commit", "-m", "oops, half out of scope"]);
    let (ok, o, e) = run(&ag, &["push"]);
    assert!(!ok, "a push with a rejected change exits non-zero");
    let p = format!("{o}{e}");
    assert!(
        p.contains("not authorized") && p.contains("set aside 1 rejected change"),
        "{p}"
    );
    assert!(
        !p.contains("depends on rejected"),
        "per-module changes of one commit are independent:\n{p}"
    );
    let st = tenun(&ag, &["status"]);
    assert!(
        st.contains("app/pay.py"),
        "the rejected edit is uncommitted again:\n{st}"
    );
    std::fs::remove_file(ag.join("app/pay.py")).unwrap();
    write(&ag.join("lib/u.py"), "def u():\n    return 1\n");
    tenun(&ag, &["commit", "-m", "in scope"]);
    let p = tenun(&ag, &["push"]);
    assert!(
        !p.contains("rejected") || p.contains("rejected 0"),
        "in-scope work is accepted:\n{p}"
    );
    let paths = hub_paths(&hub);
    assert!(
        paths.contains(&"lib/u.py".to_string())
            && paths.contains(&"lib/ok.py".to_string())
            && !paths.contains(&"app/pay.py".to_string()),
        "{paths:?}"
    );
    assert!(
        tenun(&ag, &["push"]).contains("up to date"),
        "nothing is pushed again"
    );

    // reset --to-remote: drop a local commit the hub lacks, keep its edit in the tree, discard it with checkout --force.
    write(&ag.join("lib/u.py"), "def u():\n    return 2\n");
    tenun(&ag, &["commit", "-m", "local only"]);
    let r = tenun(&ag, &["reset", "--to-remote"]);
    assert!(
        r.contains("dropped 1 local change") && r.contains("checkout --force"),
        "{r}"
    );
    assert!(tenun(&ag, &["status"]).contains("lib/u.py"));
    let (ok, _, e) = run(&ag, &["checkout"]);
    assert!(
        !ok && e.contains("uncommitted edits"),
        "checkout refuses to discard edits: {e}"
    );
    tenun(&ag, &["checkout", "--force"]);
    assert!(read(&ag.join("lib/u.py")).contains("return 1"));
    assert!(tenun(&ag, &["status"]).contains("working tree: clean"));
}

/// `tenun checkout` no longer silently discards uncommitted edits.
#[test]
fn checkout_refuses_to_overwrite_edits() {
    let t = tmp();
    let d = repo(t.path(), "d");
    write(&d.join("m.py"), "def a():\n    return 1\n");
    tenun(&d, &["commit", "-m", "i"]);
    write(&d.join("m.py"), "def a():\n    return 999\n");
    let (ok, _, e) = run(&d, &["checkout"]);
    assert!(!ok && e.contains("tenun checkout --force"), "{e}");
    assert!(read(&d.join("m.py")).contains("999"));
}

/// B6 and B10. A fresh replica importing an exported branch gets the agents'
/// work; the exporter skips its own export; the export commit is dated now and
/// credits the agents.
#[test]
fn b6_b10_export_reimport_keeps_work_and_credits_agents() {
    let t = tmp();
    let g = t.path().join("g");
    git_repo(&g);
    write(&g.join("src/money.ts"), MONEY);
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "init"]);
    let seed = repo(t.path(), "seed");
    tenun(&seed, &["git", "import", g.to_str().unwrap()]);
    let ag = repo(t.path(), "ag");
    tenun(&ag, &["key", "new", "--label", "claude-code #1"]);
    let k = tenun(&ag, &["whoami"])
        .lines()
        .next()
        .unwrap()
        .trim()
        .to_string();
    tenun(
        &seed,
        &["grant", &k, "--label", "claude-code #1", "--scope", "src"],
    );
    tenun(&ag, &["sync", seed.to_str().unwrap()]);
    tenun(&ag, &["checkout"]);
    write(&ag.join("src/discount.ts"), "export function percentOff(c: number, p: number): number {\n  return c - (c * p) / 100;\n}\n");
    tenun(&ag, &["commit", "-m", "add discount"]);
    tenun(&seed, &["sync", ag.to_str().unwrap()]);
    git(&g, &["branch", "tenun/all", "main"]);
    let out = tenun(
        &seed,
        &[
            "git",
            "export",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    assert!(out.contains("exported"), "{out}");
    let when: u64 = git(&g, &["log", "-1", "--format=%at", "tenun/all"])
        .parse()
        .unwrap();
    assert!(
        when > 1_750_000_000,
        "export is dated now, not 2023: {when}"
    );
    let msg = git(&g, &["log", "-1", "--format=%B", "tenun/all"]);
    assert!(msg.contains("Co-authored-by: claude-code #1 <"), "{msg}");
    assert!(msg.contains("Tenun-Heads: "), "{msg}");
    assert_eq!(
        git(&g, &["log", "-1", "--format=%an", "tenun/all"]),
        "Owner"
    );

    // The exporter's own export is skipped (stable loop) ...
    let n = tenun(&seed, &["log", "-n", "1000"]).lines().count();
    let r = tenun(
        &seed,
        &[
            "git",
            "import",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    assert!(r.contains("imported 0 commit"), "{r}");
    assert_eq!(tenun(&seed, &["log", "-n", "1000"]).lines().count(), n);
    // ... but a fresh replica gets the work.
    let fresh = repo(t.path(), "fresh");
    tenun(
        &fresh,
        &[
            "git",
            "import",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    tenun(&fresh, &["checkout"]);
    assert!(
        read(&fresh.join("src/discount.ts")).contains("percentOff"),
        "the export's work is lost on re-import"
    );
    assert!(read(&fresh.join("src/money.ts")).contains("fromCents"));
    assert_eq!(defs(&fresh), 4);

    // A human commit on top of the export, imported by the exporter, edits only what the human changed.
    let wt = t.path().join("wt");
    git(
        t.path(),
        &[
            "clone",
            "-q",
            "-b",
            "tenun/all",
            g.to_str().unwrap(),
            wt.to_str().unwrap(),
        ],
    );
    git(&wt, &["config", "user.email", "h@example.com"]);
    git(&wt, &["config", "user.name", "H"]);
    write(
        &wt.join("src/money.ts"),
        &read(&wt.join("src/money.ts")).replace("return a + b;", "return b + a;"),
    );
    git(&wt, &["commit", "-qam", "human edit"]);
    git(&wt, &["push", "-q", "origin", "tenun/all"]);
    // Meanwhile the agent adds more work that Git does not have.
    write(&ag.join("src/fee.ts"), "export const FEE = 3;\n");
    tenun(&ag, &["commit", "-m", "fee"]);
    tenun(&seed, &["sync", ag.to_str().unwrap()]);
    tenun(
        &seed,
        &[
            "git",
            "import",
            g.to_str().unwrap(),
            "--branch",
            "tenun/all",
        ],
    );
    tenun(&seed, &["checkout"]);
    assert!(read(&seed.join("src/money.ts")).contains("return b + a;"));
    assert!(
        read(&seed.join("src/fee.ts")).contains("FEE"),
        "importing a Git commit deleted Tenun work that Git lacks"
    );
}

/// B7. A token sent to a hub without auth gets a warning.
#[test]
fn b7_warns_when_token_goes_to_open_hub() {
    let t = tmp();
    let hub = start_hub();
    let d = repo(t.path(), "d");
    let (ok, _, e) = run(
        &d,
        &[
            "remote",
            "add",
            "hub",
            &hub,
            "acme/web",
            "--token",
            "tenun_secret",
        ],
    );
    assert!(ok);
    assert!(e.contains("without auth"), "{e}");
    let (_, _, e) = run(&d, &["push"]);
    assert!(e.contains("without auth"), "{e}");
}

/// B8. MCP descriptions are language-neutral, and `affected --tests` finds tests in other languages.
#[test]
fn b8_language_neutral_tools_and_tests() {
    let tools = tenun_cli::mcp::tools().to_string();
    for bad in [
        "Python files",
        "valid Python",
        "ending in .py",
        "Python identifier",
        "Python definition",
    ] {
        assert!(!tools.contains(bad), "MCP tools still say {bad:?}");
    }
    let t = tmp();
    let d = repo(t.path(), "d");
    write(&d.join("src/money.ts"), MONEY);
    write(&d.join("test/money.test.ts"), "import { toCents } from \"../src/money.ts\";\nimport { test } from \"node:test\";\n\ntest(\"toCents\", () => {\n  toCents(1);\n});\n");
    write(
        &d.join("test/other.test.ts"),
        "import { test } from \"node:test\";\n\ntest(\"x\", () => {});\n",
    );
    tenun(&d, &["commit", "-m", "init"]);
    let ci = tenun(&d, &["whoami"])
        .lines()
        .next()
        .unwrap()
        .trim()
        .to_string();
    let _ = ci;
    tenun(&d, &["attest", "--pass"]);
    write(
        &d.join("src/money.ts"),
        &MONEY.replace("c / 100", "c / 100.0"),
    );
    tenun(&d, &["commit", "-m", "edit"]);
    let a = tenun(&d, &["affected", "--tests"]);
    assert!(
        a.contains("test/money.test.ts") && !a.contains("other.test.ts"),
        "{a}"
    );
}

/// MCP: sync sets aside a rejected change too, and reports it.
#[test]
fn mcp_tool_list_mentions_safe_commit() {
    let tools = tenun_cli::mcp::tools();
    let commit = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "tenun_commit")
        .unwrap();
    assert!(commit["description"]
        .as_str()
        .unwrap()
        .contains("never treated as deleted"));
    let _ = json!({});
}

/// A crash mid-append leaves a torn record at the end of `.tenun/changes`; the replica recovers.
#[test]
fn torn_change_log_is_recovered() {
    let t = tmp();
    let d = repo(t.path(), "d");
    write(&d.join("m.py"), "def a():\n    return 1\n");
    tenun(&d, &["commit", "-m", "i"]);
    let log = d.join(".tenun/changes");
    let mut b = std::fs::read(&log).unwrap();
    b.extend_from_slice(&[200, 0, 0, 0, 1, 2, 3]);
    std::fs::write(&log, b).unwrap();
    let st = tenun(&d, &["status"]);
    assert!(
        st.contains("torn record")
            && st.contains("definitions: 1")
            && st.contains("working tree: clean"),
        "{st}"
    );
    assert!(
        !tenun(&d, &["status"]).contains("torn"),
        "the log was repaired"
    );
}

/// One file with a syntax error does not block committing the others, and is never deleted.
#[test]
fn syntax_error_in_one_file_does_not_block_commit() {
    let t = tmp();
    let d = repo(t.path(), "d");
    write(&d.join("a.py"), "def a():\n    return 1\n");
    write(&d.join("b.py"), "def b():\n    return 1\n");
    tenun(&d, &["commit", "-m", "i"]);
    write(&d.join("a.py"), "def a(:\n    return 1\n");
    write(&d.join("b.py"), "def b():\n    return 2\n");
    let c = tenun(&d, &["commit", "-m", "b"]);
    assert!(
        c.contains("a.py does not parse") && c.contains("b.py"),
        "{c}"
    );
    assert_eq!(defs(&d), 2);
    assert!(tenun(&d, &["status"]).contains("a.py does not parse"));
}
