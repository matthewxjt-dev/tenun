//! End to end against an in-process hub: two agents push and pull through the
//! hub, one resolves a conflict over MCP, CI attests, and `main` accepts it all.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{json, Value as J};

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tenun_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut c = Command::new(TENUN);
    c.args(args)
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .env_remove("TENUN_TOKEN")
        .env_remove("WEFT_TOKEN");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "tenun {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn tenun(dir: &Path, args: &[&str]) -> String {
    tenun_env(dir, args, &[])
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

/// One-shot MCP session: initialize, then the given tool calls; returns their texts.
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
    assert_eq!(recv()["result"]["protocolVersion"], "2025-06-18");
    send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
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
fn agents_hub_ci_main() {
    let hub = start_hub();
    let api = format!("{hub}/api/repos/acme%2Fweb");
    let tmp = tempfile::tempdir().unwrap();
    let (a1, a2, ci) = (
        tmp.path().join("a1"),
        tmp.path().join("a2"),
        tmp.path().join("ci"),
    );
    for (d, label) in [(&a1, "claude-code #1"), (&a2, "codex #2")] {
        std::fs::create_dir_all(d).unwrap();
        tenun(d, &["init"]);
        tenun(d, &["key", "new", "--label", label, "--kind", "agent"]);
        tenun(d, &["remote", "add", "hub", &hub, "acme/web"]);
        let r = tenun(
            d,
            &[
                "register",
                "--owner",
                "dana@acme.dev",
                "--scope",
                "app/**",
                "--expires-in",
                "4h",
            ],
        );
        assert!(r.contains(&format!("as {label}")), "{r}");
    }

    // Agent 1 writes code and pushes; agent 2 pulls it.
    std::fs::create_dir_all(a1.join("app")).unwrap();
    std::fs::write(a1.join("app/core.py"), "def price(x):\n    return x * 2\n\n\ndef total(xs):\n    return sum(price(x) for x in xs)\n").unwrap();
    tenun(&a1, &["commit", "-m", "pricing"]);
    let p = tenun(&a1, &["push"]);
    assert!(p.contains("sent 1 (hub applied 1"), "{p}");
    let p = tenun(&a2, &["pull", "--checkout"]);
    assert!(p.contains("received 1"), "{p}");
    assert!(std::fs::read_to_string(a2.join("app/core.py"))
        .unwrap()
        .contains("x * 2"));
    assert!(tenun(&a2, &["push"]).contains("up to date"));

    // Concurrent edits of the same function conflict, without blocking anyone.
    std::fs::write(a1.join("app/core.py"), "def price(x):\n    return x * 3\n\n\ndef total(xs):\n    return sum(price(x) for x in xs)\n").unwrap();
    std::fs::write(a2.join("app/core.py"), "def price(x):\n    return x * 4\n\n\ndef total(xs):\n    return sum(price(x) for x in xs)\n").unwrap();
    tenun(&a1, &["commit", "-m", "x3"]);
    tenun(&a2, &["commit", "-m", "x4"]);
    tenun(&a1, &["sync"]);
    let s = tenun(&a2, &["sync", "--checkout"]);
    assert!(s.contains("1 conflict(s)"), "{s}");
    assert_eq!(get(&api)["conflicts"], 1);

    // Agent 2 resolves over MCP (keeping agent 1's version) and syncs.
    let x3 = tenun(&a1, &["log", "-n", "1"])
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    let r = mcp(
        &a2,
        &[
            ("tenun_conflicts", json!({})),
            (
                "tenun_resolve",
                json!({ "name": "price", "pick_change": x3 }),
            ),
            ("tenun_sync", json!({})),
            ("tenun_status", json!({})),
        ],
    );
    assert!(
        r[0].0.contains("app/core.py::price")
            && r[0].0.contains("x * 3")
            && r[0].0.contains("x * 4"),
        "{}",
        r[0].0
    );
    assert!(
        !r[1].1 && r[1].0.contains("resolved in change"),
        "{}",
        r[1].0
    );
    assert!(!r[2].1 && r[2].0.contains("sent 1"), "{}", r[2].0);
    assert!(
        r[3].0.contains("conflicts: none") && r[3].0.contains("working tree: clean"),
        "{}",
        r[3].0
    );
    assert!(std::fs::read_to_string(a2.join("app/core.py"))
        .unwrap()
        .contains("x * 3"));
    assert_eq!(get(&api)["conflicts"], 0);

    // CI: key from TENUN_KEY, registered as kind ci; tests the merged state and attests it.
    std::fs::create_dir_all(&ci).unwrap();
    let seed = "11".repeat(32);
    let env = [("TENUN_KEY", seed.as_str())];
    tenun_env(&ci, &["init"], &env);
    tenun_env(&ci, &["remote", "add", "hub", &hub, "acme/web"], &env);
    tenun_env(
        &ci,
        &["register", "--label", "ci (test)", "--kind", "ci"],
        &env,
    );
    tenun_env(&ci, &["pull", "--checkout"], &env);
    let before = get(&format!("{api}/views"));
    assert_eq!(before[0]["name"], "main");
    assert_eq!(
        before[0]["accepted"], 0,
        "nothing is attested yet: {before}"
    );
    let a = tenun_env(
        &ci,
        &["attest", "--kind", "tests", "--pass", "--heads"],
        &env,
    );
    assert!(a.contains("attested 4 change(s) tests=pass"), "{a}");
    tenun_env(&ci, &["push"], &env);
    assert!(tenun_env(&ci, &["attest", "--pass"], &env).contains("nothing to attest"));

    let summary = get(&api);
    let views = get(&format!("{api}/views"));
    let main = &views[0];
    assert_eq!(main["accepted"], summary["changes"], "{views}");
    assert_eq!(main["pending"], 0);
    assert_eq!(main["state_root"], views[1]["state_root"]);
    let agents = get(&format!("{api}/agents"));
    let ci_agent = agents
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["label"] == "ci (test)")
        .unwrap();
    assert_eq!(ci_agent["kind"], "ci");
    let changes = get(&format!("{api}/changes?limit=50"));
    let attested = changes
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["attestations"].as_array().is_some_and(|a| !a.is_empty()))
        .count();
    assert_eq!(attested, 4);

    // Everyone converges on the same state root.
    tenun(&a1, &["pull", "--checkout"]);
    tenun(&a2, &["pull"]);
    let root = |d: &Path| {
        tenun(d, &["status"])
            .lines()
            .find(|l| l.starts_with("state root:"))
            .unwrap()
            .to_string()
    };
    assert_eq!(root(&a1), root(&a2));
    assert_eq!(root(&a1), root(&ci));
    assert_eq!(
        root(&a1).trim_start_matches("state root: "),
        summary["state_root"].as_str().unwrap()
    );
}
