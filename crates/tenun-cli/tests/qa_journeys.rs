//! QA end-to-end journeys (docs/qa/REPORT.md), driven through the real `tenun`
//! binary against an in-process hub and real Git repositories: two agents on
//! Python + TypeScript, conflicts, permissions, the Git bridge with unsupported
//! files, MCP over stdio, and CI attest/affected.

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

/// A push or sync the hub rejects a change of: exits non-zero, reports on stdout.
fn refused(dir: &Path, args: &[&str]) -> String {
    let (ok, o, e) = run(dir, args);
    assert!(
        !ok && e.contains("the hub rejected"),
        "tenun {args:?}:\n{o}{e}"
    );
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

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

fn start_hub() -> String {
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

fn post(url: &str, body: J) -> J {
    ureq::post(url)
        .send_json(body)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap()
}

fn agent(root: &Path, name: &str, hub: &str) -> PathBuf {
    let d = root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    tenun(&d, &["init"]);
    tenun(&d, &["key", "new", "--label", name]);
    tenun(&d, &["remote", "add", "hub", hub, "acme/web"]);
    d
}

fn state_root(dir: &Path) -> String {
    tenun(dir, &["status"])
        .lines()
        .find_map(|l| l.strip_prefix("state root: ").map(str::to_string))
        .unwrap()
}

const CORE: &str = "def price(x):\n    return x * 2\n\n\ndef total(xs):\n    return sum(price(x) for x in xs)\n\n\ndef tax(x):\n    return x * 0.1\n";
const UI: &str = "export function f(a: number): number {\n  return a + 1;\n}\n\nexport function g(): number {\n  return f(2);\n}\n";

/// Two agents edit Python and TypeScript concurrently and sync through a hub:
/// a rename merges with a concurrent new caller, different-definition edits
/// merge, a same-definition edit conflicts, and a CLI resolve converges everyone.
#[test]
fn qa_two_agents_python_and_typescript_through_hub() {
    let t = tmp();
    let hub = start_hub();
    let a1 = agent(t.path(), "a1", &hub);
    let a2 = agent(t.path(), "a2", &hub);
    write(&a1.join("app/core.py"), CORE);
    write(&a1.join("app/ui.ts"), UI);
    std::fs::write(a1.join("blob.bin"), b"\x00\x01 a binary file").unwrap();
    tenun(&a1, &["commit", "-m", "init"]);
    assert!(tenun(&a1, &["push"]).contains("hub applied 3"));
    tenun(&a2, &["pull", "--checkout"]);
    assert_eq!(read(&a2.join("app/core.py")), CORE);
    assert_eq!(read(&a2.join("app/ui.ts")), UI);
    assert_eq!(
        std::fs::read(a2.join("blob.bin")).unwrap(),
        b"\x00\x01 a binary file",
        "binary files are replicated byte for byte"
    );

    // a1: rename price -> cost, edit tax, edit TS f.  a2: new caller of price, different tax, edit TS g.
    write(
        &a1.join("app/core.py"),
        &CORE.replace("price", "cost").replace("0.1", "0.2"),
    );
    write(&a1.join("app/ui.ts"), &UI.replace("a + 1", "a + 10"));
    tenun(&a1, &["commit", "-m", "a1"]);
    write(
        &a2.join("app/core.py"),
        &format!(
            "{}\n\ndef double(x):\n    return price(x) * 2\n",
            CORE.replace("0.1", "0.3")
        ),
    );
    write(&a2.join("app/ui.ts"), &UI.replace("f(2)", "f(3)"));
    tenun(&a2, &["commit", "-m", "a2"]);
    tenun(&a1, &["sync", "--checkout"]);
    tenun(&a2, &["sync", "--checkout"]);
    tenun(&a1, &["sync", "--checkout"]);

    let core = read(&a1.join("app/core.py"));
    assert!(
        core.contains("return cost(x) * 2"),
        "the new caller follows the rename:\n{core}"
    );
    assert!(!core.contains("price"), "{core}");
    assert!(
        core.contains("<<<<<<< tenun") && core.contains("0.2") && core.contains("0.3"),
        "{core}"
    );
    let ui = read(&a1.join("app/ui.ts"));
    assert!(
        ui.contains("a + 10") && ui.contains("f(3)"),
        "edits to different TS functions merge:\n{ui}"
    );
    assert_eq!(read(&a2.join("app/core.py")), core);
    assert_eq!(state_root(&a1), state_root(&a2));

    let list = tenun(&a2, &["conflicts"]);
    assert!(
        list.starts_with("1 conflict(s)") && list.contains("app/core.py::tax"),
        "{list}"
    );
    let pick = list
        .lines()
        .find(|l| l.contains("- change ") && list.contains("0.2"))
        .unwrap()
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_string();
    tenun(&a2, &["resolve", "tax", "--pick", &pick]);
    tenun(&a2, &["sync"]);
    tenun(&a1, &["sync", "--checkout"]);
    assert!(tenun(&a1, &["conflicts"]).contains("no conflicts"));
    assert!(!read(&a1.join("app/core.py")).contains("<<<<<<<"));
    assert_eq!(state_root(&a1), state_root(&a2));
    let sum = get(&format!("{hub}/api/repos/acme%2Fweb"));
    assert_eq!(sum["state_root"].as_str().unwrap(), state_root(&a1));
    assert_eq!(sum["conflicts"], 0);
}

/// Conflicts are resolved three ways (edit the file and commit, --text, hub API),
/// the competing resolutions conflict again, and the hub's resolve settles it.
#[test]
fn qa_conflict_resolution_paths() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let b = agent(t.path(), "b", &hub);
    write(&a.join("m.py"), "def tax(x):\n    return x * 0.1\n");
    tenun(&a, &["commit", "-m", "i"]);
    tenun(&a, &["push"]);
    tenun(&b, &["pull", "--checkout"]);
    write(&a.join("m.py"), "def tax(x):\n    return x * 0.2\n");
    tenun(&a, &["commit", "-m", "a"]);
    write(&b.join("m.py"), "def tax(x):\n    return x * 0.3\n");
    tenun(&b, &["commit", "-m", "b"]);
    tenun(&a, &["sync", "--checkout"]);
    tenun(&b, &["sync", "--checkout"]);
    assert!(tenun(&a, &["sync", "--checkout"]).contains("conflict"));

    // a: edit the file to the merged version and commit.
    let f = read(&a.join("m.py"));
    assert!(
        f.contains("<<<<<<< tenun") && f.contains(">>>>>>> tenun"),
        "{f}"
    );
    let status = tenun(&a, &["status"]);
    assert!(status.contains("still has conflict markers"), "{status}");
    write(&a.join("m.py"), "def tax(x):\n    return x * 0.25\n");
    tenun(&a, &["commit", "-m", "merge"]);
    assert!(tenun(&a, &["status"]).contains("conflicts: none"));
    // b: --text.
    let (ok, _, e) = run(&b, &["resolve", "tax", "--text", "def tax(x) return 1"]);
    assert!(!ok && e.contains("not a single Python definition"), "{e}");
    tenun(
        &b,
        &[
            "resolve",
            "m.py::tax",
            "--text",
            "def tax(x):\n    return x * 0.5",
        ],
    );
    assert!(read(&b.join("m.py")).contains("0.5"));
    // Competing resolutions are themselves a conflict.
    tenun(&a, &["sync"]);
    tenun(&b, &["sync", "--checkout"]);
    let cs = get(&format!("{hub}/api/repos/acme%2Fweb/conflicts"));
    assert_eq!(cs.as_array().unwrap().len(), 1, "{cs}");
    let cands = cs[0]["candidates"].as_array().unwrap();
    assert_eq!(cands.len(), 2);
    let pick = cands
        .iter()
        .find(|c| c["value"].as_str().unwrap().contains("0.25"))
        .unwrap()["change"]
        .as_str()
        .unwrap();
    let r = post(
        &format!("{hub}/api/repos/acme%2Fweb/conflicts/resolve"),
        json!({"lineage": cs[0]["lineage"], "field": "body", "pick": pick}),
    );
    assert!(r["change"].is_string(), "{r}");
    tenun(&b, &["sync", "--checkout"]);
    assert_eq!(read(&b.join("m.py")), "def tax(x):\n    return x * 0.25\n");
    assert!(tenun(&b, &["log", "-n", "1"]).contains("resolve conflict in tax()"));
}

/// A deletion competing with an edit is a conflict; keeping the deletion removes the definition.
#[test]
fn qa_delete_vs_edit_conflict() {
    let t = tmp();
    let a = t.path().join("a");
    let b = t.path().join("b");
    for d in [&a, &b] {
        std::fs::create_dir_all(d).unwrap();
        tenun(d, &["init"]);
    }
    write(
        &a.join("m.py"),
        "def keep():\n    return 1\n\n\ndef gone():\n    return 2\n",
    );
    tenun(&a, &["commit", "-m", "i"]);
    tenun(&b, &["sync", a.to_str().unwrap()]);
    tenun(&b, &["checkout"]);
    write(&b.join("m.py"), "def keep():\n    return 1\n");
    tenun(&b, &["commit", "-m", "delete gone"]);
    write(
        &a.join("m.py"),
        "def keep():\n    return 1\n\n\ndef gone():\n    return 3\n",
    );
    tenun(&a, &["commit", "-m", "edit gone"]);
    tenun(&a, &["sync", b.to_str().unwrap()]);
    let list = tenun(&a, &["conflicts"]);
    assert!(list.contains("(deletes the definition)"), "{list}");
    let del = list
        .lines()
        .find(|l| l.contains("deletes the definition"))
        .unwrap()
        .split_whitespace()
        .nth(2)
        .unwrap()
        .trim_end_matches(':')
        .to_string();
    tenun(&a, &["resolve", "gone", "--pick", &del]);
    tenun(&a, &["checkout"]);
    assert_eq!(read(&a.join("m.py")), "def keep():\n    return 1\n");
}

/// Git bridge on a mixed repo: unsupported files (README, JSON, binary) survive
/// import, edit and export; the loop is stable and export is deterministic.
#[test]
fn qa_git_bridge_round_trip_mixed_repo() {
    let t = tmp();
    let g = t.path().join("git");
    git_repo(&g);
    write(
        &g.join("src/pkg/core.py"),
        "import os\n\n\ndef price(x):\n    return x * 2\n",
    );
    write(
        &g.join("web/app.ts"),
        "export function f(a: number): number {\n  return a + 1;\n}\n",
    );
    write(&g.join("README.md"), "# Title\n");
    write(&g.join("package.json"), "{\"name\":\"x\"}\n");
    std::fs::write(g.join("logo.png"), b"\x89PNG\r\n\x00\x01\xff binary").unwrap();
    git(&g, &["add", "-A"]);
    git(&g, &["commit", "-qm", "initial"]);
    let w = t.path().join("w");
    std::fs::create_dir_all(&w).unwrap();
    tenun(&w, &["init"]);
    assert!(tenun(&w, &["git", "import", g.to_str().unwrap()]).contains("imported 1 commit"));
    tenun(&w, &["checkout"]);
    assert_eq!(
        read(&w.join("src/pkg/core.py")),
        read(&g.join("src/pkg/core.py"))
    );
    // Import then export of the same content makes no commit.
    assert!(tenun(&w, &["git", "export", g.to_str().unwrap()]).contains("up to date"));

    write(
        &w.join("src/pkg/core.py"),
        "import os\n\n\ndef price(x):\n    return x * 3\n",
    );
    tenun(&w, &["commit", "-m", "triple"]);
    let out = tenun(&w, &["git", "export", g.to_str().unwrap()]);
    assert!(out.contains("exported"), "{out}");
    let files = git(&g, &["ls-tree", "-r", "--name-only", "main"]);
    for f in [
        "README.md",
        "package.json",
        "logo.png",
        "src/pkg/core.py",
        "web/app.ts",
    ] {
        assert!(
            files.lines().any(|l| l == f),
            "{f} missing after export:\n{files}"
        );
    }
    assert_eq!(git(&g, &["show", "main:README.md"]), "# Title");
    let png = Command::new("git")
        .arg("-C")
        .arg(&g)
        .args(["show", "main:logo.png"])
        .output()
        .unwrap()
        .stdout;
    assert_eq!(png, b"\x89PNG\r\n\x00\x01\xff binary");
    assert!(git(&g, &["show", "main:src/pkg/core.py"]).contains("x * 3"));
    assert!(git(&g, &["log", "-1", "--format=%B", "main"]).contains("Tenun-State: "));
    let tip = git(&g, &["rev-parse", "main"]);
    // The loop is stable: importing our own export is skipped, exporting again is a no-op.
    assert!(tenun(&w, &["git", "import", g.to_str().unwrap()]).contains("1 Tenun exports skipped"));
    assert!(tenun(&w, &["git", "export", g.to_str().unwrap()]).contains("up to date"));
    assert!(tenun(&w, &["git", "sync", g.to_str().unwrap()]).contains("git already up to date"));
    assert_eq!(git(&g, &["rev-parse", "main"]), tip);
    // A human edit in Git comes back into Tenun and the next export is a no-op.
    git(&g, &["reset", "-q", "--hard"]);
    write(
        &g.join("web/app.ts"),
        "export function f(a: number): number {\n  return a + 100;\n}\n",
    );
    git(&g, &["commit", "-qam", "human edit"]);
    assert!(tenun(&w, &["git", "import", g.to_str().unwrap()]).contains("imported 1 commit"));
    tenun(&w, &["checkout"]);
    assert!(read(&w.join("web/app.ts")).contains("a + 100"));
    let tip = git(&g, &["rev-parse", "main"]);
    assert!(tenun(&w, &["git", "export", g.to_str().unwrap()]).contains("up to date"));
    assert_eq!(git(&g, &["rev-parse", "main"]), tip);
    // Deterministic: the same state on the same parent gives the same commit
    // (the date pinned, so the two exports can't straddle a second).
    std::env::set_var("SOURCE_DATE_EPOCH", "1793000000");
    tenun(
        &w,
        &["git", "export", g.to_str().unwrap(), "--branch", "e1"],
    );
    tenun(
        &w,
        &["git", "export", g.to_str().unwrap(), "--branch", "e2"],
    );
    assert_eq!(git(&g, &["rev-parse", "e1"]), git(&g, &["rev-parse", "e2"]));
}

/// Roots, grants, scope enforcement, expiry, signed revocation, through the CLI and a hub.
#[test]
fn qa_permissions_journey() {
    let t = tmp();
    let hub = start_hub();
    let root = agent(t.path(), "root", &hub);
    let ag1 = agent(t.path(), "ag1", &hub);
    let ag2 = agent(t.path(), "ag2", &hub);
    let ag3 = agent(t.path(), "ag3", &hub);
    let rk = tenun(&root, &["whoami"]).trim().to_string();
    let k1 = tenun(&ag1, &["whoami"]).trim().to_string();
    let k2 = tenun(&ag2, &["whoami"]).trim().to_string();
    let k3 = tenun(&ag3, &["whoami"]).trim().to_string();
    assert!(tenun(&root, &["roots", "add", &rk, "--remote"]).contains("enforce: true"));
    tenun(
        &root,
        &[
            "grant",
            &k1,
            "--label",
            "claude #1",
            "--scope",
            "app/**",
            "--expires-in",
            "8h",
        ],
    );
    tenun(
        &root,
        &["grant", &k2, "--label", "codex #2", "--scope", "lib"],
    );
    tenun(
        &root,
        &[
            "grant",
            &k3,
            "--label",
            "cursor #3",
            "--scope",
            "app/",
            "--expires-in",
            "1s",
        ],
    );
    assert!(tenun(&root, &["push"]).contains("hub applied 3"));
    std::thread::sleep(std::time::Duration::from_millis(1500));
    for d in [&ag1, &ag2, &ag3] {
        tenun(d, &["roots", "add", &rk]);
        tenun(d, &["pull", "--checkout"]);
    }
    let grants = tenun(&root, &["grants"]);
    assert!(grants.contains("3 grant(s)"), "{grants}");

    write(&ag1.join("app/pay.py"), "def charge(x):\n    return x\n");
    tenun(&ag1, &["commit", "-m", "ok"]);
    assert!(tenun(&ag1, &["push"]).contains("sent 1 (hub applied 1)"));

    tenun(&ag2, &["pull", "--checkout"]);
    write(
        &ag2.join("app/pay.py"),
        "def charge(x):\n    return x * 100\n",
    );
    let c = tenun(&ag2, &["commit", "-m", "oos"]);
    assert!(
        c.contains("outside your grants"),
        "commit warns before push:\n{c}"
    );
    let p = refused(&ag2, &["push"]);
    assert!(
        p.contains("rejected 1") && p.contains("not authorized for app/pay.py (needs WRITE)"),
        "{p}"
    );

    write(&ag3.join("app/late.py"), "def late():\n    return 0\n");
    tenun(&ag3, &["commit", "-m", "late"]);
    let p = refused(&ag3, &["push"]);
    assert!(p.contains("rejected 1") && p.contains("expired at"), "{p}");

    tenun(&root, &["pull"]);
    assert!(tenun(&root, &["revoke", &k1]).contains("revoked 1 grant(s)"));
    tenun(&root, &["push"]);
    write(
        &ag1.join("app/pay.py"),
        "def charge(x):\n    return x + 2\n",
    );
    tenun(&ag1, &["commit", "-m", "after revoke"]);
    let p = refused(&ag1, &["push"]);
    assert!(
        p.contains("rejected 1") && p.contains("was revoked in change"),
        "{p}"
    );

    let rej = get(&format!("{hub}/api/repos/acme%2Fweb/rejections"));
    assert_eq!(rej.as_array().unwrap().len(), 3, "{rej}");
    let pay = get(&format!("{hub}/api/repos/acme%2Fweb/file?path=app/pay.py"));
    assert!(
        pay["text"].as_str().unwrap().contains("return x\n"),
        "rejected writes never reach the hub: {pay}"
    );
}

/// One MCP session over stdio, driven by hand with JSON-RPC.
#[test]
fn qa_mcp_stdio_session() {
    let t = tmp();
    let hub = start_hub();
    let d = agent(t.path(), "m", &hub);
    write(&d.join("app/x.py"), "def x():\n    return 1\n");
    write(&d.join("app/y.ts"), "export const y = 1;\n");
    let mut child = Command::new(TENUN)
        .arg("mcp")
        .current_dir(&d)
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
    let mut rpc = |line: String| -> J {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        if line.contains("\"notifications/") {
            return J::Null;
        }
        let mut l = String::new();
        out.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap()
    };
    let init = rpc(json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"qa","version":"0"}}}).to_string());
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"]["serverInfo"]["name"].is_string(), "{init}");
    assert_eq!(
        rpc(json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string()),
        J::Null
    );
    let tools = rpc(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string());
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    for n in [
        "tenun_status",
        "tenun_commit",
        "tenun_sync",
        "tenun_log",
        "tenun_conflicts",
        "tenun_resolve",
        "tenun_checkout",
        "tenun_affected",
        "tenun_view",
        "tenun_whoami",
    ] {
        assert!(names.contains(&n), "{n} missing from {names:?}");
    }
    let call = |rpc: &mut dyn FnMut(String) -> J, id: u64, name: &str, args: J| -> J {
        rpc(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string())
    };
    let r = call(&mut rpc, 2, "tenun_sync", json!({}));
    assert_eq!(
        r["result"]["isError"], true,
        "sync refuses with uncommitted edits: {r}"
    );
    let r = call(&mut rpc, 3, "tenun_commit", json!({"message":"via mcp"}));
    assert!(
        r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("committed 2 change(s)"),
        "{r}"
    );
    let r = call(&mut rpc, 4, "tenun_sync", json!({}));
    assert_eq!(r["result"]["isError"], false, "{r}");
    let r = call(&mut rpc, 5, "tenun_log", json!({"limit": 5}));
    assert!(r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("via mcp"));
    let r = call(&mut rpc, 6, "tenun_commit", json!({}));
    assert!(
        r["error"]["code"].is_i64() || r["result"]["isError"] == true,
        "missing message is an error: {r}"
    );
    let r = call(&mut rpc, 7, "no_such_tool", json!({}));
    assert!(
        r["error"]["code"].is_i64() || r["result"]["isError"] == true,
        "{r}"
    );
    let r = rpc("{not json".into());
    assert_eq!(r["error"]["code"], -32700);
    let r = rpc(json!({"jsonrpc":"2.0","id":8,"method":"nope/nope"}).to_string());
    assert_eq!(r["error"]["code"], -32601);
    let r = rpc(json!({"jsonrpc":"2.0","id":"s","method":"ping"}).to_string());
    assert_eq!(r["id"], "s");
    drop(rpc);
    child.kill().ok();
    child.wait().ok();
    let sum = get(&format!("{hub}/api/repos/acme%2Fweb"));
    assert_eq!(sum["changes"], 2);
}

/// CI journey: affected tests before and after an edit, attestations, and the hub's `main` view.
#[test]
fn qa_attest_and_affected() {
    let t = tmp();
    let hub = start_hub();
    let dev = agent(t.path(), "dev", &hub);
    write(&dev.join("app/core.py"), "def price(x):\n    return x * 2\n\n\ndef total(xs):\n    return sum(price(x) for x in xs)\n\n\ndef other():\n    return 0\n");
    write(&dev.join("tests/test_core.py"), "from app.core import total\n\n\ndef test_total():\n    assert total([1]) == 2\n\n\ndef test_unrelated():\n    assert True\n");
    tenun(&dev, &["commit", "-m", "init"]);
    tenun(&dev, &["push"]);
    let ci = t.path().join("ci");
    std::fs::create_dir_all(&ci).unwrap();
    tenun(&ci, &["init"]);
    tenun(&ci, &["key", "new", "--label", "ci (qa)", "--kind", "ci"]);
    tenun(&ci, &["remote", "add", "hub", &hub, "acme/web"]);
    tenun(&ci, &["register"]);
    tenun(&ci, &["pull", "--checkout"]);
    let all = tenun(&ci, &["affected", "--tests"]);
    assert!(
        all.contains("tests/test_core.py::test_total")
            && all.contains("tests/test_core.py::test_unrelated"),
        "{all}"
    );
    // Two files, plus the follow-up that links tests/test_core.py's import of
    // `total` to app/core.py (cross-module references, made in the same commit).
    assert!(tenun(&ci, &["attest", "--kind", "tests", "--pass"]).contains("attested 3 change(s)"));
    tenun(&ci, &["push"]);
    assert_eq!(
        tenun(&ci, &["affected"]).trim(),
        "",
        "nothing affected right after a passing attestation"
    );
    write(
        &dev.join("app/core.py"),
        &read(&dev.join("app/core.py")).replace("x * 2", "x * 5"),
    );
    tenun(&dev, &["commit", "-m", "bump"]);
    tenun(&dev, &["push"]);
    tenun(&ci, &["pull", "--checkout"]);
    let ex = tenun(&ci, &["affected", "--explain"]);
    assert!(
        ex.contains("app/core.py::price\tchanged")
            && ex.contains("app/core.py::total\treferences price"),
        "{ex}"
    );
    assert!(!ex.contains("other"), "{ex}");
    assert_eq!(
        tenun(&ci, &["affected", "--tests"]).trim(),
        "tests/test_core.py::test_total"
    );
    let views = get(&format!("{hub}/api/repos/acme%2Fweb/views"));
    let main = views
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "main")
        .unwrap()
        .clone();
    assert_eq!(
        main["accepted"], 4,
        "3 attested changes (2 files + the reference link) + the attestation: {main}"
    );
    tenun(&ci, &["attest", "--pass"]);
    tenun(&ci, &["push"]);
    let views = get(&format!("{hub}/api/repos/acme%2Fweb/views"));
    let main = views
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "main")
        .unwrap()
        .clone();
    assert_eq!(main["accepted"], 6, "{main}");
    assert!(tenun(&ci, &["attest", "--pass"]).contains("nothing to attest"));
    let (ok, _, e) = run(&ci, &["attest", "--subject", "zz", "--pass"]);
    assert!(!ok && e.contains("bad change id"), "{e}");
}

/// Hub-side errors reach the CLI as readable messages.
#[test]
fn qa_cli_error_messages() {
    let t = tmp();
    let d = t.path().join("d");
    std::fs::create_dir_all(&d).unwrap();
    let (ok, _, e) = run(&d, &["status"]);
    assert!(!ok && e.contains("not a tenun repository"), "{e}");
    tenun(&d, &["init"]);
    let (ok, _, e) = run(&d, &["init"]);
    assert!(!ok && e.contains("already a tenun repository"), "{e}");
    let (ok, _, e) = run(&d, &["push"]);
    assert!(
        !ok && !e.is_empty(),
        "push without a remote explains itself: {e}"
    );
    tenun(
        &d,
        &["remote", "add", "hub", "http://127.0.0.1:9", "acme/web"],
    );
    let (ok, _, e) = run(&d, &["push"]);
    assert!(!ok && e.contains("cannot reach hub"), "{e}");
    let (ok, _, e) = run(&d, &["remote", "add", "x", "ftp://h", "acme/web"]);
    assert!(!ok && e.contains("http://"), "{e}");
    let (ok, _, e) = run(&d, &["sync", "nonexistent-remote"]);
    assert!(!ok && e.contains("neither a path nor a remote"), "{e}");
    let (ok, _, e) = run(&d, &["resolve", "nothing", "--pick", "abcdef"]);
    assert!(!ok && e.contains("no conflict matches"), "{e}");
}

/// `tenun git export` tells the hub which Git commit holds the exported state:
/// the hub's view with that state root shows `git_commit`. `remote add` pins
/// the hub id from /api/health.
#[test]
fn qa_git_export_is_reported_to_the_hub() {
    let t = tmp();
    let hub = start_hub();
    let a = agent(t.path(), "a", &hub);
    let cfg = std::fs::read_to_string(a.join(".tenun/config")).unwrap();
    let id = get(&format!("{hub}/api/health"))["hub_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(cfg.contains(&id), "{cfg}");
    write(&a.join("app.py"), "def f():\n    return 1\n");
    tenun(&a, &["commit", "-m", "f"]);
    tenun(&a, &["push"]);
    let g = t.path().join("g");
    git_repo(&g);
    let out = tenun(
        &a,
        &["git", "export", g.to_str().unwrap(), "--branch", "mirror"],
    );
    assert!(out.contains("exported"), "{out}");
    let tip = git(&g, &["rev-parse", "mirror"]);
    let views = get(&format!("{hub}/api/repos/acme%2Fweb/views"));
    let all = views
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "all")
        .unwrap();
    assert_eq!(all["git_commit"], serde_json::json!(tip), "{views}");
    assert_eq!(all["git_branch"], serde_json::json!("mirror"));
}
