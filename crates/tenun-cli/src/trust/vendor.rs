//! Recognize agent commits that carry no Tenun key.
//!
//! Tenun doesn't build its own line attribution. It reads the records the
//! agents and other tools already leave behind, and labels the commit with
//! the vendor:
//!
//! * **Bot accounts:** the author or committer is a vendor's bot or agent
//!   identity (Copilot coding agent, `claude[bot]`, Cursor's background
//!   agent, the Codex connector, Devin, Jules, Gemini Code Assist, Amp,
//!   aider).
//! * **Trailers:** `Co-authored-by:` naming an agent, `Agent-Logs-Url:`
//!   (a link to the agent session), and Claude Code's "Generated with"
//!   line.
//! * **GitHub signatures:** a commit GitHub signed for a bot (committer
//!   `GitHub <noreply@github.com>` with a PGP signature) is labelled as
//!   such. Tenun doesn't check GitHub's PGP signature itself.
//! * **git-ai notes** (`refs/notes/ai`) and **Agent Trace records**
//!   (`refs/notes/agent-trace` notes, or `.agent-trace/` files the commit
//!   adds), when present.
//!
//! All of this is weaker evidence than a Tenun key. Anyone can write a
//! trailer or a note, and the author field is set by whoever commits. So a
//! recognized vendor only labels the commit and selects `refuse` or
//! `require-approval`; an `allow` rule for a vendor is never honoured. The report says which
//! kind of evidence each commit has. An agent that leaves no trace at all
//! looks like a person and gets the `unsigned` policy, which by default
//! needs a human approval.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use super::gitx::{CommitObj, Git};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub vendor: String,
    pub evidence: Vec<String>,
}

/// (vendor, name or e-mail fragments, matched case-insensitively against an identity).
const IDENTITIES: &[(&str, &[&str])] = &[
    (
        "copilot",
        &[
            "+copilot@users.noreply.github.com",
            "copilot-swe-agent[bot]",
            "github-copilot[bot]",
            "copilot@github.com",
        ],
    ),
    (
        "claude",
        &[
            "claude[bot]",
            "noreply@anthropic.com",
            "claude@anthropic.com",
        ],
    ),
    (
        "cursor",
        &["cursoragent@cursor.com", "cursor agent <", "cursor[bot]"],
    ),
    (
        "codex",
        &[
            "chatgpt-codex-connector[bot]",
            "codex[bot]",
            "codex@openai.com",
            "openai codex <",
        ],
    ),
    (
        "devin",
        &[
            "devin-ai-integration[bot]",
            "devin@cognition.ai",
            "devin ai <",
        ],
    ),
    ("jules", &["google-labs-jules[bot]", "jules@google.com"]),
    ("gemini", &["gemini-code-assist[bot]", "gemini-cli[bot]"]),
    ("amp", &["amp@ampcode.com", "amp[bot]"]),
    ("aider", &[" (aider) <", "aider@aider.chat"]),
];

/// Vendor names as they appear in free text (notes, trace records).
const NAMES: &[(&str, &[&str])] = &[
    ("copilot", &["copilot"]),
    ("claude", &["claude"]),
    ("cursor", &["cursor"]),
    ("codex", &["codex"]),
    ("devin", &["devin"]),
    ("jules", &["jules"]),
    ("gemini", &["gemini"]),
    ("amp", &["ampcode", "amp code", "\"amp\""]),
    ("aider", &["aider"]),
    ("windsurf", &["windsurf", "codeium"]),
];

fn vendor_of_identity(ident: &str) -> Option<&'static str> {
    let l = ident.to_lowercase();
    IDENTITIES
        .iter()
        .find(|(_, pats)| pats.iter().any(|p| l.contains(p)))
        .map(|(v, _)| *v)
}

fn vendor_in_text(text: &str) -> Option<&'static str> {
    let l = text.to_lowercase();
    NAMES
        .iter()
        .find(|(_, pats)| pats.iter().any(|p| l.contains(p)))
        .map(|(v, _)| *v)
}

/// Trailers of the message's last paragraph: (key lowercased, value).
pub fn trailers(msg: &str) -> Vec<(String, String)> {
    let last = msg.trim_end().rsplit("\n\n").next().unwrap_or("");
    last.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            let k = k.trim();
            if k.is_empty()
                || k.contains(' ')
                || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return None;
            }
            Some((k.to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

/// Recognize the vendor from the commit object alone (identities, trailers,
/// message, GitHub signing). No Git calls.
pub fn detect_in_commit(c: &CommitObj) -> Option<Detection> {
    let mut found: Option<&'static str> = None;
    let mut ev = Vec::new();
    for (who, ident) in [
        ("author", c.author_ident()),
        ("committer", c.committer_ident()),
    ] {
        if let Some(v) = vendor_of_identity(ident) {
            found.get_or_insert(v);
            ev.push(format!("{who} is {v}'s agent account ({ident})"));
        }
    }
    for (k, v) in trailers(&c.message) {
        match k.as_str() {
            "co-authored-by" => {
                if let Some(x) = vendor_of_identity(&v).or_else(|| vendor_in_text(&v)) {
                    found.get_or_insert(x);
                    ev.push(format!("Co-authored-by: {v}"));
                }
            }
            "agent-logs-url" => {
                let x = if v.contains("github.com") {
                    "copilot"
                } else {
                    vendor_in_text(&v).unwrap_or("agent")
                };
                found.get_or_insert(x);
                ev.push(format!("Agent-Logs-Url: {v}"));
            }
            _ => {}
        }
    }
    if c.message.contains("Generated with [Claude Code]")
        || c.message.contains("Generated with Claude Code")
    {
        found.get_or_insert("claude");
        ev.push("message says Generated with Claude Code".into());
    }
    let github_signed = c
        .committer_ident()
        .eq_ignore_ascii_case("GitHub <noreply@github.com>")
        && c.signature
            .as_deref()
            .is_some_and(|s| s.contains("BEGIN PGP SIGNATURE"));
    if github_signed && found.is_some() {
        ev.push("signed by GitHub for the account (PGP; not checked by Tenun)".into());
    }
    found.map(|v| Detection {
        vendor: v.to_string(),
        evidence: ev,
    })
}

/// Notes on one ref: commit sha → note text.
type Notes = HashMap<String, String>;

fn notes_cache() -> &'static Mutex<HashMap<(PathBuf, &'static str), Notes>> {
    static C: OnceLock<Mutex<HashMap<(PathBuf, &'static str), Notes>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// The note on commit `sha` in `refs/notes/<r>`, loading the whole notes ref once.
fn note(git: &Git, r: &'static str, sha: &str) -> Option<String> {
    let key = (git.dir.clone(), r);
    let mut cache = notes_cache().lock().unwrap();
    if !cache.contains_key(&key) {
        let mut out = Notes::new();
        if git.ref_sha(&format!("refs/notes/{r}")).is_some() {
            if let Ok(list) = git.run(&["notes", &format!("--ref={r}"), "list"]) {
                for line in list.lines() {
                    if let Some((blob, obj)) = line.split_once(' ') {
                        if let Ok(b) = git.read_blob(blob) {
                            out.insert(obj.to_string(), String::from_utf8_lossy(&b).into_owned());
                        }
                    }
                }
            }
        }
        cache.insert(key.clone(), out);
    }
    cache.get(&key).and_then(|n| n.get(sha).cloned())
}

/// A vendor named by an Agent Trace record: `tool.name`, `agent.name`,
/// `vendor` or `tool` fields of a JSON object or JSON Lines.
fn trace_vendor(text: &str) -> Option<&'static str> {
    let docs: Vec<serde_json::Value> = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(v) => vec![v],
        Err(_) => text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect(),
    };
    for d in docs {
        for path in [
            &["tool", "name"][..],
            &["agent", "name"],
            &["vendor"],
            &["tool"],
            &["agent"],
        ] {
            let mut cur = &d;
            let mut ok = true;
            for p in path {
                match cur.get(p) {
                    Some(x) => cur = x,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                if let Some(v) = cur.as_str().and_then(vendor_in_text) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Recognize the vendor of a commit with no Tenun key: the commit itself,
/// then git-ai notes, then Agent Trace records.
pub fn detect(git: &Git, c: &CommitObj) -> Option<Detection> {
    let mut d = detect_in_commit(c);
    let mut add = |vendor: &'static str, why: String| match &mut d {
        Some(x) => x.evidence.push(why),
        None => {
            d = Some(Detection {
                vendor: vendor.to_string(),
                evidence: vec![why],
            })
        }
    };
    if let Some(n) = note(git, "ai", &c.sha) {
        add(
            vendor_in_text(&n).unwrap_or("agent"),
            "git-ai note (refs/notes/ai)".into(),
        );
    }
    if let Some(n) = note(git, "agent-trace", &c.sha) {
        add(
            trace_vendor(&n).unwrap_or("agent"),
            "Agent Trace note (refs/notes/agent-trace)".into(),
        );
    }
    if let Ok(paths) = git.changed_paths(c) {
        for p in paths.iter().filter(|p| p.starts_with(".agent-trace/")) {
            if let Some(b) = git.show_file(&c.sha, p) {
                if let Some(v) = trace_vendor(&String::from_utf8_lossy(&b)) {
                    add(v, format!("Agent Trace record {p}"));
                    break;
                }
            }
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::gitx::parse_commit;

    fn commit(author: &str, committer: &str, sig: bool, msg: &str) -> CommitObj {
        let mut raw = format!("tree t\nauthor {author} 1 +0000\ncommitter {committer} 1 +0000\n");
        if sig {
            raw.push_str(
                "gpgsig -----BEGIN PGP SIGNATURE-----\n x\n -----END PGP SIGNATURE-----\n",
            );
        }
        raw.push('\n');
        raw.push_str(msg);
        parse_commit("abc", raw.as_bytes()).unwrap()
    }

    #[test]
    fn copilot_bot_account_with_github_signature_and_logs() {
        let c = commit(
            "Copilot <198982749+Copilot@users.noreply.github.com>",
            "GitHub <noreply@github.com>",
            true,
            "Fix the parser\n\nCo-authored-by: dana <dana@acme.dev>\nAgent-Logs-Url: https://github.com/acme/web/sessions/1\n",
        );
        let d = detect_in_commit(&c).unwrap();
        assert_eq!(d.vendor, "copilot");
        assert!(d.evidence.iter().any(|e| e.contains("agent account")));
        assert!(d.evidence.iter().any(|e| e.starts_with("Agent-Logs-Url")));
        assert!(d.evidence.iter().any(|e| e.contains("signed by GitHub")));
    }

    #[test]
    fn trailers_and_messages_name_vendors() {
        let h = "Dana <dana@acme.dev>";
        let cases = [
            (
                "x\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\n",
                "claude",
            ),
            (
                "x\n\nCo-authored-by: Cursor Agent <cursoragent@cursor.com>\n",
                "cursor",
            ),
            (
                "x\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n",
                "claude",
            ),
        ];
        for (msg, v) in cases {
            assert_eq!(
                detect_in_commit(&commit(h, h, false, msg)).unwrap().vendor,
                v,
                "{msg}"
            );
        }
        for (a, v) in [
            ("chatgpt-codex-connector[bot] <199175422+chatgpt-codex-connector[bot]@users.noreply.github.com>", "codex"),
            ("devin-ai-integration[bot] <158243242+devin-ai-integration[bot]@users.noreply.github.com>", "devin"),
            ("google-labs-jules[bot] <161369871+google-labs-jules[bot]@users.noreply.github.com>", "jules"),
            ("Dana (aider) <dana@acme.dev>", "aider"),
        ] {
            assert_eq!(detect_in_commit(&commit(a, h, false, "x\n")).unwrap().vendor, v, "{a}");
        }
        // A person's ordinary commit, and a trailer outside the last paragraph.
        assert!(detect_in_commit(&commit(
            h,
            h,
            false,
            "fix\n\nCo-authored-by: Lee <lee@acme.dev>\n"
        ))
        .is_none());
        assert!(detect_in_commit(&commit(
            h,
            h,
            false,
            "Co-authored-by: Claude <noreply@anthropic.com>\n\nbody\n"
        ))
        .is_none());
        // A GitHub web-flow signature alone (e.g. a person's web edit) is not an agent.
        assert!(detect_in_commit(&commit(h, "GitHub <noreply@github.com>", true, "x\n")).is_none());
    }

    #[test]
    fn agent_trace_records() {
        assert_eq!(
            trace_vendor(r#"{"version":"0.1","tool":{"name":"cursor","version":"2.0"}}"#),
            Some("cursor")
        );
        assert_eq!(
            trace_vendor("{\"x\":1}\n{\"agent\":{\"name\":\"Claude Code\"}}\n"),
            Some("claude")
        );
        assert_eq!(trace_vendor("not json"), None);
    }
}
