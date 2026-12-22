//! Findings of the third dogfood run (Oct 31 2026): each test drives the
//! real `tenun` binary against an in-process hub.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
        .env("USER", "tester")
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

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

fn start_hub() -> String {
    let hub = tenun_hub::Hub::open(None).unwrap();
    hub.create_repo("acme/web", "dogfood").unwrap();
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

fn agent(root: &Path, name: &str, hub: &str) -> PathBuf {
    let d = root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    tenun(&d, &["key", "new", "--label", name]);
    tenun(&d, &["remote", "add", "hub", hub, "acme/web"]);
    d
}

/// Run MCP tool calls in one session; (text, isError) per call.
fn mcp(dir: &Path, calls: &[(&str, J)]) -> Vec<(String, bool)> {
    let mut child = Command::new(TENUN)
        .arg("mcp")
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("TENUN_TOKEN")
        .env_remove("WEFT_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut send = |v: J| {
        stdin.write_all(format!("{v}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
    };
    let mut recv = || {
        let mut l = String::new();
        out.read_line(&mut l).unwrap();
        serde_json::from_str::<J>(&l).unwrap()
    };
    send(
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
    );
    recv();
    let mut res = Vec::new();
    for (i, (name, args)) in calls.iter().enumerate() {
        send(
            json!({"jsonrpc":"2.0","id":i + 1,"method":"tools/call","params":{"name":name,"arguments":args}}),
        );
        let r = recv();
        let text = r["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        res.push((text, r["result"]["isError"].as_bool().unwrap_or(false)));
    }
    drop(stdin);
    child.wait().unwrap();
    res
}

const BASE: &str = "one\ntwo\nthree\nfour\nfive\n";

/// Two agents change the same line of notes.txt; `b`'s tree gets markers.
fn marked_conflict(t: &Path, hub: &str) -> (PathBuf, PathBuf) {
    let a = agent(t, "a", hub);
    let b = agent(t, "b", hub);
    write(&a.join("notes.txt"), BASE);
    write(&a.join("other.txt"), "x\n");
    tenun(&a, &["commit", "-m", "base"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    write(&a.join("notes.txt"), &BASE.replace("two", "TWO from a"));
    write(&b.join("notes.txt"), &BASE.replace("two", "TWO from b"));
    tenun(&a, &["commit", "-m", "a"]);
    tenun(&b, &["commit", "-m", "b"]);
    tenun(&a, &["push"]);
    tenun(&b, &["sync"]);
    let got = read(&b.join("notes.txt"));
    assert!(got.contains("<<<<<<< tenun"), "{got}");
    (a, b)
}

/// Dogfood 3, bug 1: an edit to a text file that still has conflict markers
/// is kept: checkout never overwrites it, and refuses (so nothing is lost)
/// when the repository changed that file meanwhile. The file exactly as
/// checked out is not an edit and is updated as before.
#[test]
fn edits_to_a_file_with_conflict_markers_are_kept() {
    let t = tmp();
    let hub = start_hub();
    let (a, b) = marked_conflict(t.path(), &hub);
    // Half-resolved: b fixes the lines below the conflict and leaves the markers.
    let edited = read(&b.join("notes.txt")).replace("five", "five, edited by b");
    write(&b.join("notes.txt"), &edited);
    let st = tenun(&b, &["status"]);
    assert!(st.contains("notes.txt still has conflict markers"), "{st}");
    assert!(tenun(&b, &["commit", "-m", "wip"]).contains("nothing to commit"));
    // A plain checkout keeps it and says so.
    let out = tenun(&b, &["checkout"]);
    assert!(
        out.contains("kept notes.txt") && out.contains("conflict markers"),
        "{out}"
    );
    assert_eq!(read(&b.join("notes.txt")), edited);
    // Others' work in other files still arrives.
    write(&a.join("other.txt"), "y\n");
    tenun(&a, &["commit", "-m", "other"]);
    tenun(&a, &["push"]);
    tenun(&b, &["sync"]);
    assert_eq!(read(&b.join("other.txt")), "y\n");
    assert_eq!(read(&b.join("notes.txt")), edited, "kept across sync");
    let m = mcp(&b, &[("tenun_checkout", json!({}))]);
    assert!(!m[0].1 && m[0].0.contains("kept notes.txt"), "{}", m[0].0);
    assert_eq!(read(&b.join("notes.txt")), edited, "kept by tenun_checkout");
    // The repository changes notes.txt itself (a resolves it): checkout
    // would have to choose, so it refuses and the edit stays.
    tenun(&a, &["sync"]);
    assert!(read(&a.join("notes.txt")).contains("<<<<<<< tenun"));
    write(&a.join("notes.txt"), &BASE.replace("two", "TWO from a"));
    tenun(&a, &["commit", "-m", "resolve: a's"]);
    tenun(&a, &["push"]);
    let (_, so, se) = run(&b, &["sync"]);
    assert!(
        se.contains("would overwrite your uncommitted edits in notes.txt"),
        "{so}{se}"
    );
    assert_eq!(read(&b.join("notes.txt")), edited);
    let (ok, so, se) = run(&b, &["checkout"]);
    assert!(
        !ok && se.contains("would overwrite your uncommitted edits in notes.txt"),
        "{so}{se}"
    );
    assert!(se.contains("tenun checkout --force"), "{se}");
    assert_eq!(read(&b.join("notes.txt")), edited);
    let m = mcp(&b, &[("tenun_checkout", json!({}))]);
    assert!(
        m[0].1 && m[0].0.contains("tenun_checkout with force=true"),
        "{}",
        m[0].0
    );
    assert_eq!(read(&b.join("notes.txt")), edited, "kept by tenun_checkout");
    // b finishes the merge and commits: recorded against what b had checked out.
    let mine = BASE
        .replace("two", "TWO from a and b")
        .replace("five", "five, edited by b");
    write(&b.join("notes.txt"), &mine);
    tenun(&b, &["commit", "-m", "resolve: both"]);
    tenun(&b, &["checkout"]);
    tenun(&b, &["sync"]);
    tenun(&a, &["sync"]);
    // a resolved too, concurrently: both resolutions are kept for a person to settle.
    for d in [&a, &b] {
        let got = read(&d.join("notes.txt"));
        assert!(
            got.contains("TWO from a and b") && got.contains("five, edited by b"),
            "{got}"
        );
    }
}

/// `--force` still discards such an edit, and a file left exactly as
/// checked out (markers and all) is updated when the conflict is resolved.
#[test]
fn force_discards_and_untouched_marked_files_update() {
    let t = tmp();
    let hub = start_hub();
    let (a, b) = marked_conflict(t.path(), &hub);
    tenun(&a, &["sync"]);
    write(&a.join("notes.txt"), &BASE.replace("two", "TWO from a"));
    tenun(&a, &["commit", "-m", "resolve"]);
    tenun(&a, &["push"]);
    tenun(&b, &["sync"]);
    assert_eq!(
        read(&b.join("notes.txt")),
        BASE.replace("two", "TWO from a")
    );
    // Conflict again; this time b edits and then discards.
    write(&a.join("notes.txt"), &BASE.replace("three", "3a"));
    write(
        &b.join("notes.txt"),
        &BASE.replace("two", "TWO from a").replace("three", "3b"),
    );
    tenun(&a, &["commit", "-m", "a2"]);
    tenun(&b, &["commit", "-m", "b2"]);
    tenun(&a, &["push"]);
    tenun(&b, &["sync"]);
    tenun(&a, &["sync"]);
    let marked = read(&b.join("notes.txt"));
    assert!(marked.contains("<<<<<<< tenun"), "{marked}");
    write(&b.join("notes.txt"), &format!("{marked}scratch\n"));
    let out = tenun(&b, &["checkout", "--force"]);
    assert!(!out.contains("kept notes.txt"), "{out}");
    assert_eq!(read(&b.join("notes.txt")), marked);
}

/// The same protection for code that does not parse (its edits are not
/// recorded until it does): a pull no longer overwrites it.
#[test]
fn unparsable_code_edits_are_kept() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    write(&a.join("app.py"), "def price(x):\n    return x * 2\n");
    write(&a.join("other.txt"), "x\n");
    tenun(&a, &["commit", "-m", "base"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    let broken = "def price(x:\n    return x * 3\n";
    write(&b.join("app.py"), broken);
    write(&a.join("other.txt"), "y\n");
    tenun(&a, &["commit", "-m", "other"]);
    tenun(&a, &["push"]);
    tenun(&b, &["sync"]);
    assert_eq!(read(&b.join("other.txt")), "y\n");
    assert_eq!(read(&b.join("app.py")), broken);
    write(&a.join("app.py"), "def price(x):\n    return x * 4\n");
    tenun(&a, &["commit", "-m", "x4"]);
    tenun(&a, &["push"]);
    let (_, so, se) = run(&b, &["sync"]);
    assert!(
        se.contains("would overwrite your uncommitted edits in app.py (it does not parse)"),
        "{so}{se}"
    );
    assert_eq!(read(&b.join("app.py")), broken);
}

/// Dogfood 3, bug 2: a JSON line merge that lands cleanly but leaves invalid
/// JSON is a structured-file conflict: each tree keeps its own valid version,
/// `.tenun/conflicts.json` records it and status shows it.
#[test]
fn invalid_clean_json_merge_is_a_conflict() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    let base = "{\n  \"o\": {\n    \"x\": 1,\n    \"pad\": 0,\n    \"pad2\": 0,\n    \"y\": 2\n  },\n  \"z\": 3\n}\n";
    let lift =
        "{\n    \"x\": 1,\n    \"pad\": 0,\n    \"pad2\": 0,\n    \"y\": 2,\n  \"z\": 3\n}\n";
    let split = "{\n  \"o\": {\n    \"x\": 1,\n    \"pad\": 0\n  },\n  \"p\": {\n    \"pad2\": 0,\n    \"y\": 2\n  },\n  \"z\": 3\n}\n";
    write(&a.join("config/app.json"), base);
    tenun(&a, &["commit", "-m", "base"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull"]);
    write(&a.join("config/app.json"), lift);
    write(&b.join("config/app.json"), split);
    tenun(&a, &["commit", "-m", "lift"]);
    tenun(&b, &["commit", "-m", "split"]);
    tenun(&a, &["push"]);
    let out = tenun(&b, &["sync"]);
    assert!(out.contains("keep one version"), "{out}");
    tenun(&a, &["sync"]);
    for (d, want) in [(&a, lift), (&b, split)] {
        let got = read(&d.join("config/app.json"));
        assert_eq!(got, want, "each tree keeps its own version");
        serde_json::from_str::<J>(&got).expect("valid JSON in the tree");
        let rec: J = serde_json::from_str(&read(&d.join(".tenun/conflicts.json"))).unwrap();
        assert_eq!(rec[0]["path"], "config/app.json");
        let st = tenun(d, &["status"]);
        assert!(
            st.contains("conflicts: 1") && st.contains("the working tree keeps"),
            "{st}"
        );
        assert!(tenun(d, &["commit", "-m", "noop"]).contains("nothing to commit"));
    }
    // Git export shows a valid version too.
    let merged = "{\n  \"x\": 1,\n  \"pad\": 0,\n  \"p\": {\n    \"pad2\": 0,\n    \"y\": 2\n  },\n  \"z\": 3\n}\n";
    write(&b.join("config/app.json"), merged);
    tenun(&b, &["commit", "-m", "resolve"]);
    tenun(&b, &["sync"]);
    tenun(&a, &["sync"]);
    assert_eq!(read(&a.join("config/app.json")), merged);
    assert!(!a.join(".tenun/conflicts.json").exists());
}
