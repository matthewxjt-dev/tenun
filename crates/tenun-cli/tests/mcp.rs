//! Drives `tenun mcp` over stdio, as an MCP client (Claude Code, Codex, Cursor) would.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value as J};

const TENUN: &str = env!("CARGO_BIN_EXE_tenun");

fn tenun(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(TENUN)
        .args(args)
        .current_dir(dir)
        .env_remove("TENUN_KEY")
        .env_remove("WEFT_KEY")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tenun {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: i64,
}

impl Session {
    fn start(dir: &Path) -> Session {
        let mut child = Command::new(TENUN)
            .arg("mcp")
            .current_dir(dir)
            .env_remove("TENUN_KEY")
            .env_remove("WEFT_KEY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Session {
            child,
            stdin,
            stdout,
            next: 1,
        }
    }

    fn send_raw(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn read(&mut self) -> J {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("bad JSON from server ({e}): {line:?}"))
    }

    fn request(&mut self, method: &str, params: J) -> J {
        let id = self.next;
        self.next += 1;
        self.send_raw(
            &json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string(),
        );
        let r = self.read();
        assert_eq!(r["jsonrpc"], "2.0");
        assert_eq!(r["id"], id, "response id: {r}");
        r
    }

    fn notify(&mut self, method: &str) {
        self.send_raw(&json!({ "jsonrpc": "2.0", "method": method }).to_string());
    }

    /// Call a tool and return (text, isError).
    fn tool(&mut self, name: &str, args: J) -> (String, bool) {
        let r = self.request("tools/call", json!({ "name": name, "arguments": args }));
        let res = &r["result"];
        assert!(res.is_object(), "tools/call {name}: {r}");
        assert_eq!(res["content"][0]["type"], "text");
        (
            res["content"][0]["text"].as_str().unwrap().to_string(),
            res["isError"].as_bool().unwrap(),
        )
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

#[test]
fn mcp_stdio_session() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    tenun(dir, &["init"]);
    std::fs::write(
        dir.join("app.py"),
        "def greet(name):\n    return 'hi ' + name\n",
    )
    .unwrap();

    let mut s = Session::start(dir);

    // Lifecycle.
    let init = s.request(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "tenun");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    s.notify("notifications/initialized"); // must not be answered
    assert_eq!(s.request("ping", json!({}))["result"], json!({}));

    // Tools and their schemas.
    let list = s.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for want in [
        "tenun_status",
        "tenun_commit",
        "tenun_sync",
        "tenun_log",
        "tenun_conflicts",
        "tenun_resolve",
        "tenun_checkout",
        "tenun_affected",
        "tenun_view",
    ] {
        assert!(names.contains(&want), "missing tool {want}: {names:?}");
    }
    for t in tools {
        assert_eq!(t["inputSchema"]["type"], "object", "{t}");
        assert!(t["description"].as_str().unwrap().len() > 40, "{t}");
    }
    let commit = tools.iter().find(|t| t["name"] == "tenun_commit").unwrap();
    assert_eq!(commit["inputSchema"]["required"], json!(["message"]));

    // Status shows the uncommitted edit; commit records it; status is clean after.
    let (st, err) = s.tool("tenun_status", json!({}));
    assert!(!err, "{st}");
    assert!(
        st.contains("uncommitted edits in 1 module(s)") && st.contains("app.py"),
        "{st}"
    );
    let (c, err) = s.tool("tenun_commit", json!({ "message": "add greet" }));
    assert!(!err && c.contains("committed 1 change(s)"), "{c}");
    let (st, _) = s.tool("tenun_status", json!({}));
    assert!(
        st.contains("changes: 1") && st.contains("working tree: clean"),
        "{st}"
    );
    let (log, _) = s.tool("tenun_log", json!({ "limit": 5 }));
    assert!(log.contains("add greet"), "{log}");
    let (nothing, err) = s.tool("tenun_commit", json!({ "message": "again" }));
    assert!(!err && nothing.contains("nothing to commit"), "{nothing}");

    // The CLI sees what the MCP server did, and vice versa.
    assert!(tenun(dir, &["log"]).contains("add greet"));
    std::fs::write(
        dir.join("app.py"),
        "def greet(name):\n    return 'hello ' + name\n",
    )
    .unwrap();
    tenun(dir, &["commit", "-m", "from cli"]);
    let (log, _) = s.tool("tenun_log", json!({}));
    assert!(log.contains("from cli"), "{log}");
    let (aff, err) = s.tool("tenun_affected", json!({}));
    assert!(!err && aff.contains("app.py::greet"), "{aff}");
    let (cs, _) = s.tool("tenun_conflicts", json!({}));
    assert_eq!(cs, "no conflicts");
    let key = tenun(dir, &["whoami"]).trim().to_string();
    let (v, err) = s.tool("tenun_view", json!({ "trust_keys": [key] }));
    assert!(!err && v.contains("2 of 2 changes accepted"), "{v}");

    // Tool failures are results with isError, so the model can read and recover.
    let (e, err) = s.tool("tenun_sync", json!({}));
    assert!(err && e.contains("no remotes configured"), "{e}");
    let (e, err) = s.tool(
        "tenun_resolve",
        json!({ "name": "greet", "pick_change": "abcdef" }),
    );
    assert!(err && e.contains("no conflict"), "{e}");

    // Protocol errors are JSON-RPC errors.
    let r = s.request("tools/call", json!({ "name": "nope", "arguments": {} }));
    assert_eq!(r["error"]["code"], -32602, "{r}");
    let r = s.request(
        "tools/call",
        json!({ "name": "tenun_commit", "arguments": {} }),
    );
    assert_eq!(r["error"]["code"], -32602, "{r}");
    let r = s.request("no/such/method", json!({}));
    assert_eq!(r["error"]["code"], -32601, "{r}");
    s.send_raw("{not json");
    let r = s.read();
    assert_eq!(r["error"]["code"], -32700, "{r}");
    assert_eq!(r["id"], J::Null);
    s.send_raw(r#"{"jsonrpc":"1.0","id":99,"method":"ping"}"#);
    assert_eq!(s.read()["error"]["code"], -32600);
    // Still alive after errors.
    assert_eq!(s.request("ping", json!({}))["result"], json!({}));
}
