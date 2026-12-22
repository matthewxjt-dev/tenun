//! Runs every shell block of docs/QUICKSTART.md, in order, in one
//! shell, so the quickstart stays true. Blocks marked
//! `<!-- skip-test -->` need the network; blocks marked
//! `<!-- expect: refused -->` must fail with a "refused" line.

mod trust_common;

use std::path::Path;
use std::process::Command;

use trust_common::*;

fn blocks(md: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut marker = String::new();
    let mut cur: Option<String> = None;
    for line in md.lines() {
        if let Some(b) = cur.as_mut() {
            if line.trim_start().starts_with("```") {
                out.push((std::mem::take(&mut marker), cur.take().unwrap()));
            } else {
                b.push_str(line);
                b.push('\n');
            }
            continue;
        }
        let t = line.trim();
        if t.starts_with("<!--") {
            marker = t.to_string();
        } else if t == "```sh" {
            cur = Some(String::new());
        } else if !t.is_empty() {
            marker.clear();
        }
    }
    out
}

#[test]
fn quickstart_runs_and_ends_with_a_refused_edit() {
    let md = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/QUICKSTART.md"),
    )
    .unwrap();
    let bs = blocks(&md);
    assert!(bs.len() >= 8, "{bs:?}");
    let e = Env::new();
    let work = e.path("work");
    std::fs::create_dir_all(&work).unwrap();
    let out = e.path("block.out");
    let mut script = String::from("set -e\n");
    let mut refusals = 0;
    for (marker, body) in &bs {
        if marker.contains("skip-test") {
            continue;
        }
        if marker.contains("expect: refused") {
            refusals += 1;
            script.push_str(&format!(
                "if ( {body} ) > '{o}' 2>&1; then echo 'EXPECTED A REFUSAL:'; cat '{o}'; exit 1; fi\ncat '{o}'\ngrep -q refused '{o}' || {{ echo 'NO REFUSED LINE'; exit 1; }}\n",
                o = out.display()
            ));
        } else {
            script.push_str(body);
        }
    }
    assert_eq!(refusals, 2);
    let bin_dir = Path::new(TENUN).parent().unwrap();
    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut c = Command::new("bash");
    c.arg("-c").arg(&script).current_dir(&work);
    clean(&mut c, &e.home);
    let o = c.env("PATH", path).output().unwrap();
    let so = String::from_utf8_lossy(&o.stdout);
    let se = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success(),
        "quickstart failed:\n{so}\n{se}\n--- script ---\n{script}"
    );
    let all = format!("{so}{se}");
    assert!(all.contains("Good \"git\" signature"), "{all}");
    assert!(
        all.contains("tenun: refused: claude #1 may not change billing/charge.py"),
        "{all}"
    );
    assert!(
        all.contains("refused        claude #1 may not change billing/charge.py"),
        "{all}"
    );
    let ev = std::fs::read_to_string(work.join("claude-1/evidence.md")).unwrap();
    assert!(
        ev.contains("claude #1") && ev.contains("billing/charge.py"),
        "{ev}"
    );
    assert!(all.contains("revoked grant"), "{all}");
}
