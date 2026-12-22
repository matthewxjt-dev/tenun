//! CLI and MCP permissions against an in-process hub:
//! roots, grant, grants, whoami, commit warnings, push rejection reasons,
//! revoke, `view --roots`, and the `tenun_whoami` MCP tool.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{json, Value as J};

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tenun_full(dir: &Path, args: &[&str]) -> (bool, String, String) {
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
    let (ok, o, e) = tenun_full(dir, args);
    assert!(ok, "tenun {args:?}: {o}{e}");
    o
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
        let t = r["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{r}"))
            .to_string();
        res.push((t, r["result"]["isError"].as_bool().unwrap()));
    }
    drop(send);
    child.kill().ok();
    child.wait().ok();
    res
}

#[test]
fn grants_scope_revoke_and_mcp_whoami() {
    let hub = start_hub();
    let tmp = tempfile::tempdir().unwrap();
    let (h, a) = (tmp.path().join("human"), tmp.path().join("agent"));
    for (d, label, kind) in [
        (&h, "dana@acme.dev", "human"),
        (&a, "claude-code #1", "agent"),
    ] {
        std::fs::create_dir_all(d).unwrap();
        tenun(d, &["init"]);
        tenun(d, &["key", "new", "--label", label, "--kind", kind]);
        tenun(d, &["remote", "add", "hub", &hub, "acme/web"]);
    }
    let hk = tenun(&h, &["whoami"]).trim().to_string();
    let ak = tenun(&a, &["whoami"]).trim().to_string();
    assert_eq!(hk.len(), 64, "whoami stdout is still just the key");

    // Roots: locally and on the hub (open hub: no token needed).
    let r = tenun(&h, &["roots", "add", &hk, "--remote"]);
    assert!(r.contains("hub: roots now 1 (enforce: true)"), "{r}");
    assert!(tenun(&h, &["roots", "list"]).contains(&hk));
    assert!(tenun(&a, &["roots", "list", "--remote"]).contains(&hk));

    // Seed, grant billing/ for 8h, push.
    std::fs::create_dir_all(h.join("billing")).unwrap();
    std::fs::create_dir_all(h.join("api")).unwrap();
    std::fs::write(h.join("billing/core.py"), "def charge(x):\n    return x\n").unwrap();
    std::fs::write(h.join("api/routes.py"), "def route():\n    return 1\n").unwrap();
    tenun(&h, &["commit", "-m", "seed"]);
    let g = tenun(
        &h,
        &[
            "grant",
            &ak,
            "--label",
            "claude-code #1",
            "--scope",
            "billing/**",
            "--actions",
            "write",
            "--expires-in",
            "8h",
        ],
    );
    assert!(
        g.contains("scope billing/ ") && g.contains("expiring in "),
        "{g}"
    );
    let (ok, _, e) = tenun_full(&h, &["grant", &ak, "--scope", "x/**", "--actions", "fly"]);
    assert!(!ok && e.contains("unknown action"), "{e}");
    assert!(
        tenun(&h, &["push"]).contains("hub applied 3"),
        "seed (2 modules) + grant"
    );
    let gl = tenun(&h, &["grants"]);
    assert!(
        gl.contains("1 grant(s); 1 root(s) configured")
            && gl.contains("[valid]")
            && gl.contains("chain: root you"),
        "{gl}"
    );

    // The agent sees its scope (CLI stderr, and MCP).
    tenun(&a, &["pull", "--checkout"]);
    let (_, out, err) = tenun_full(&a, &["whoami"]);
    assert_eq!(out.trim(), ak);
    assert!(
        err.contains("authority: valid") && err.contains("you may write: billing/"),
        "{err}"
    );
    let m = mcp(&a, &[("tenun_whoami", json!({}))]);
    assert!(!m[0].1, "{}", m[0].0);
    assert!(
        m[0].0.contains("roots from hub remote `hub`")
            && m[0].0.contains("you may write: billing/"),
        "{}",
        m[0].0
    );

    // In-scope commit: no warning; out of scope: a clear warning, then the hub's reason on push.
    std::fs::write(
        a.join("billing/core.py"),
        "def charge(x):\n    return x + 1\n",
    )
    .unwrap();
    let c = tenun(&a, &["commit", "-m", "billing"]);
    assert!(!c.contains("warning"), "{c}");
    assert!(tenun(&a, &["push"]).contains("hub applied 1"));
    std::fs::write(a.join("api/routes.py"), "def route():\n    return 2\n").unwrap();
    let m = mcp(&a, &[("tenun_commit", json!({"message": "api"}))]);
    assert!(
        m[0].0.contains("warning: change") && m[0].0.contains("api/routes.py"),
        "{}",
        m[0].0
    );
    // A push the hub rejects exits non-zero (dogfood on Engine, Oct 31).
    let (ok, p, e) = tenun_full(&a, &["push"]);
    assert!(!ok && e.contains("the hub rejected 1 change(s)"), "{p}{e}");
    assert!(
        p.contains("rejected 1") && p.contains("not authorized for api/routes.py (needs WRITE)"),
        "{p}"
    );

    // The human pulls, views main-under-roots, revokes; the agent's next change is rejected.
    tenun(&h, &["pull", "--checkout"]);
    let v = tenun(
        &h,
        &[
            "view",
            "--roots",
            &hk,
            "--out",
            tmp.path().join("v").to_str().unwrap(),
        ],
    );
    assert!(v.contains("view: 4 of 4"), "{v}");
    assert!(
        std::fs::read_to_string(tmp.path().join("v/billing/core.py"))
            .unwrap()
            .contains("x + 1")
    );
    let rv = tenun(&h, &["revoke", &ak]);
    assert!(rv.contains("revoked 1 grant(s)"), "{rv}");
    assert!(tenun(&h, &["revoke", &ak]).contains("no unrevoked grant"));
    tenun(&h, &["push"]);
    tenun(&a, &["pull"]);
    let (_, _, err) = tenun_full(&a, &["whoami"]);
    assert!(
        err.contains("authority: revoked") && err.contains("revoked by"),
        "{err}"
    );
    // The agent's replica still holds its rejected api change; check a fresh billing change on its own.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    tenun(&fresh, &["init"]);
    std::fs::copy(a.join(".tenun/key"), fresh.join(".tenun/key")).unwrap();
    tenun(&fresh, &["remote", "add", "hub", &hub, "acme/web"]);
    tenun(&fresh, &["pull", "--checkout"]);
    std::fs::write(
        fresh.join("billing/core.py"),
        "def charge(x):\n    return x + 2\n",
    )
    .unwrap();
    tenun(&fresh, &["commit", "-m", "after revoke"]);
    let (ok, p, _) = tenun_full(&fresh, &["push"]);
    assert!(
        !ok && p.contains("rejected 1") && p.contains("was revoked in change"),
        "{p}"
    );
    // So does a sync, and the MCP sync result is an error.
    std::fs::write(
        fresh.join("billing/core.py"),
        "def charge(x):\n    return x + 3\n",
    )
    .unwrap();
    tenun(&fresh, &["commit", "-m", "after revoke, again"]);
    let (ok, p, e) = tenun_full(&fresh, &["sync"]);
    assert!(
        !ok && p.contains("rejected 1") && e.contains("the hub rejected 1"),
        "{p}{e}"
    );
    std::fs::write(
        fresh.join("billing/core.py"),
        "def charge(x):\n    return x + 4\n",
    )
    .unwrap();
    let m = mcp(
        &fresh,
        &[
            ("tenun_commit", json!({"message": "after revoke, mcp"})),
            ("tenun_sync", json!({})),
        ],
    );
    assert!(
        m[1].1,
        "sync with a rejection is an error result: {}",
        m[1].0
    );
    assert!(
        m[1].0.contains("the hub rejected 1 change(s)"),
        "{}",
        m[1].0
    );
}
