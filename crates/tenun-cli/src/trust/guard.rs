//! Local guard hooks. They refuse an out-of-scope edit early, on the
//! agent's machine: Git `pre-commit` and `pre-push`, and a Claude Code
//! `PreToolUse` hook that stops the agent before it writes the file.
//!
//! They are a convenience, not the gate: `git commit --no-verify` skips
//! them, and anyone who controls the machine can remove them. The gate is
//! `tenun verify` running as a required check on the server.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde_json::Value as J;

use super::gitx::{self, Git, ZERO_SHA};
use super::store::{self, At, Trust};
use super::verify;
use crate::Result;

pub const MARK: &str = "tenun-guard";

/// Paths under this worktree's agent key: Ok(None) = allowed, Ok(Some(msg)) = refused.
/// Worktrees without a Tenun agent key, or repositories without
/// `.tenun-trust.json`, are not guarded.
pub fn check_paths(git: &Git, paths: &[String], now: i64, source: &str) -> Result<Option<String>> {
    let Some((t, key)) = guarded_agent(git)? else {
        return Ok(None);
    };
    let at = At {
        ms: now,
        commit: None,
    };
    match t.authorize(&key, paths, at) {
        Ok(_) => Ok(None),
        Err(e) => {
            let _ = super::audit::record_refusal(git, &t, &key, paths, &e, source);
            Ok(Some(e))
        }
    }
}

/// The trust records and the key of this worktree, when Tenun guards it.
fn guarded_agent(git: &Git) -> Result<Option<(Trust, super::sshkey::Key)>> {
    let Some((key, _)) = store::signing_key_of(git) else {
        return Ok(None);
    };
    // The working tree's trust file decides; if it doesn't parse (an edit in
    // progress, or tampering), the committed one at HEAD decides instead, so
    // a broken file can't turn the guard into a fail-open "error" (perf-1).
    let t = match store::read_config(git, None) {
        Ok(None) => return Ok(None),
        Ok(Some(_)) => Trust::load(git, None)?,
        Err(e) => Trust::load(git, Some("HEAD")).map_err(|_| e)?,
    };
    if !t.roots.contains(&key) && t.repo.grants_to(&key).is_empty() {
        // A key Tenun does not know (e.g. a person's own signing key): the
        // server policy for unsigned work decides, not this hook.
        return Ok(None);
    }
    Ok(Some((t, key)))
}

/// A key or token the staged changes would add in an agent's worktree.
fn staged_secret(git: &Git) -> Result<Option<String>> {
    use crate::secrets;
    let Some((t, key)) = guarded_agent(git)? else {
        return Ok(None);
    };
    if t.roots.contains(&key) {
        return Ok(None);
    }
    let id = |ms: &Option<String>| {
        let (mode, id) = ms.as_deref()?.split_once(':')?;
        (mode != "160000").then(|| id.to_string())
    };
    let staged = git.staged_blobs()?;
    let old: std::collections::BTreeSet<String> =
        staged.iter().filter_map(|(_, o, _)| id(o)).collect();
    let mut ids = old.clone();
    ids.extend(staged.iter().filter_map(|(_, _, n)| id(n)));
    let ids: Vec<String> = ids.into_iter().collect();
    let mut found = std::collections::HashMap::new();
    git.each_blob(&ids, secrets::MAX_SCAN, |id, data| {
        found.insert(id.to_string(), secrets::scan(data));
    })?;
    let had: Vec<secrets::Finding> = old
        .iter()
        .filter_map(|i| found.get(i))
        .flatten()
        .cloned()
        .collect();
    for (p, _, n) in &staged {
        let Some(new) = id(n).and_then(|i| found.get(&i)) else {
            continue;
        };
        if let Some(f) = secrets::not_in(new, &had).first() {
            let why = format!(
                "{p}:{} looks like it holds a secret ({}). Take it out and read it from the environment. If the key is real, replace it too",
                f.line, f.kind
            );
            let _ = super::audit::record_refusal(
                git,
                &t,
                &key,
                std::slice::from_ref(p),
                &why,
                "pre-commit",
            );
            return Ok(Some(why));
        }
    }
    Ok(None)
}

pub fn pre_commit(git: &Git, now: i64) -> Result<Option<String>> {
    let paths = git.staged_paths()?;
    if paths.is_empty() {
        return Ok(None);
    }
    if let Some(e) = check_paths(git, &paths, now, "pre-commit")? {
        return Ok(Some(e));
    }
    staged_secret(git)
}

/// `pre-push` stdin: `<local ref> <local sha> <remote ref> <remote sha>` per line.
/// Verifies each pushed range with the push time = now. Only refusals block;
/// approvals happen at the pull request.
pub fn pre_push(git: &Git, remote: &str, input: &str, now: i64) -> Result<Option<String>> {
    if store::read_config(git, None)?.is_none() {
        return Ok(None);
    }
    for line in input.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[1] == ZERO_SHA || f[2].starts_with("refs/tenun/") {
            continue;
        }
        let range = if f[3] != ZERO_SHA && git.resolve(f[3]).is_some() {
            format!("{}..{}", f[3], f[1])
        } else {
            // New branch: everything not already on the remote.
            format!("{} --not --remotes={remote}", f[1])
        };
        let rep = verify::verify(
            git,
            &verify::Opts {
                range: &range,
                pushed_at_ms: now,
                approved: false,
                // A local convenience: this checkout's trust file is enough.
                config_from: Some("HEAD"),
                ..Default::default()
            },
        )?;
        if rep.refused > 0 {
            let _ = super::audit::record_verify(git, &rep);
            return Ok(Some(rep.summary));
        }
    }
    Ok(None)
}

/// The file a Claude Code tool call is about to write, from the hook's JSON.
pub fn claude_target(input: &J) -> Option<PathBuf> {
    let ti = input.get("tool_input")?;
    let p = ti
        .get("file_path")
        .or_else(|| ti.get("notebook_path"))
        .or_else(|| ti.get("path"))?
        .as_str()?;
    let p = PathBuf::from(p);
    if p.is_absolute() {
        Some(p)
    } else {
        let cwd = input.get("cwd").and_then(J::as_str).map(PathBuf::from)?;
        Some(cwd.join(p))
    }
}

/// Resolve `p` (which may not exist yet) to (worktree, path relative to its top).
pub fn locate(p: &Path) -> Option<(Git, String)> {
    let mut existing = p.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        rest.push(existing.file_name()?.to_os_string());
        existing = existing.parent()?.to_path_buf();
    }
    let canon = existing.canonicalize().ok()?;
    let dir = if canon.is_dir() {
        canon.clone()
    } else {
        canon.parent()?.to_path_buf()
    };
    let git = gitx::find_git(&dir)?;
    let top = git.dir.canonicalize().ok()?;
    let mut full = canon;
    for r in rest.iter().rev() {
        full.push(r);
    }
    let rel = full.strip_prefix(&top).ok()?;
    let s = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if s.is_empty() || s == ".git" || s.starts_with(".git/") {
        return None;
    }
    Some((git, s))
}

/// The Claude Code `PreToolUse` hook. Returns Some(reason) to block (the
/// caller exits 2 with the reason on stderr, which Claude Code shows the agent).
pub fn claude_code(input_json: &str, now: i64) -> Result<Option<String>> {
    let input: J = match serde_json::from_str(input_json) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let Some(p) = claude_target(&input) else {
        return Ok(None);
    };
    // An agent session may only write inside its own worktree: an absolute
    // path into another checkout (yours, with no agent key) would otherwise
    // pass here and reach Git under someone else's identity (finding L2).
    let session = input
        .get("cwd")
        .and_then(J::as_str)
        .and_then(|c| gitx::find_git(Path::new(c)));
    if let Some(sg) = &session {
        if is_agent_worktree(sg) {
            let top = sg.dir.canonicalize().unwrap_or_else(|_| sg.dir.clone());
            let inside = locate(&p)
                .and_then(|(g, _)| g.dir.canonicalize().ok())
                .is_some_and(|t| t == top);
            if !inside {
                return Ok(Some(format!(
                    "{} is outside this agent's worktree {}. Tenun refused this edit before it was made.",
                    p.display(),
                    top.display()
                )));
            }
        }
    }
    let Some((git, rel)) = locate(&p) else {
        return Ok(None);
    };
    Ok(check_paths(&git, &[rel], now, "claude-code")?.map(|e| {
        format!("{e}. Tenun refused this edit before it was made; ask a person to widen the grant (tenun grant) or work inside your scope.")
    }))
}

/// Does this worktree sign with a key that holds grants here?
fn is_agent_worktree(git: &Git) -> bool {
    let Some((key, _)) = store::signing_key_of(git) else {
        return false;
    };
    match Trust::load(git, None) {
        Ok(t) => !t.roots.contains(&key) && !t.repo.grants_to(&key).is_empty(),
        Err(_) => false,
    }
}

pub fn read_stdin() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().read_to_string(&mut s);
    s
}

// ---------------------------------------------------------------- install

fn hook_script(kind: &str, exe: &str) -> String {
    // Fail-safe (owner rule, Nov 3 2026: "if tenun doesn't work we should be
    // fine too"): only a refusal (exit 1) blocks. A missing binary, a crash,
    // a guard error (exit 3) or a run longer than TENUN_HOOK_TIMEOUT seconds
    // (default 20) lets the commit or push go ahead, with a warning and a line
    // in <git common dir>/tenun/hook-incidents.log. `git config
    // tenun.hookFailClosed true` blocks on those instead.
    let (pre, run) = if kind == "pre-push" {
        (
            "input=$(cat)\n[ -x \"$0.pre-tenun\" ] && { printf '%s\\n' \"$input\" | \"$0.pre-tenun\" \"$@\" || exit $?; }\n",
            "printf '%s\\n' \"$input\" | tenun_run guard pre-push \"$@\"\n".to_string(),
        )
    } else {
        (
            "[ -x \"$0.pre-tenun\" ] && { \"$0.pre-tenun\" \"$@\" || exit $?; }\n",
            format!("tenun_run guard {kind}\n"),
        )
    };
    format!(
        r#"#!/bin/sh
# {MARK}: refuses out-of-scope commits early on this machine.
# A convenience only: `git commit --no-verify` skips it. The required
# server check (`tenun verify`) is the gate. Fail-safe: only a refusal
# blocks; if Tenun is missing, crashes or hangs, Git goes ahead.
# Remove: delete this file (restore pre-commit.pre-tenun if present), or
# run scripts/tenun-off.sh from the Tenun repo.
TENUN='{exe}'
[ -x "$TENUN" ] || TENUN=$(command -v tenun 2>/dev/null)
tenun_skip() {{
  if [ "$(git config --bool tenun.hookFailClosed 2>/dev/null)" = true ]; then
    echo "tenun: $1; blocking because tenun.hookFailClosed is set" >&2; exit 1
  fi
  echo "tenun: warning: $1; going ahead without the Tenun check (logged)" >&2
  d=$(git rev-parse --git-common-dir 2>/dev/null) && mkdir -p "$d/tenun" 2>/dev/null &&
    printf '%s	%s	%s
' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "{kind}" "$1" >> "$d/tenun/hook-incidents.log" 2>/dev/null
  exit 0
}}
tenun_run() {{
  [ -n "$TENUN" ] && [ -x "$TENUN" ] || tenun_skip "tenun not found"
  if command -v perl >/dev/null 2>&1; then
    # Own process group, killed whole on timeout, so no child keeps Git waiting.
    perl -e '$t = shift; $p = fork; die unless defined $p;
      if (!$p) {{ setpgrp(0, 0); exec @ARGV or exit 127 }}
      $SIG{{ALRM}} = sub {{ kill "KILL", -$p; exit 142 }};
      $SIG{{INT}} = $SIG{{TERM}} = sub {{ kill "KILL", -$p; exit 130 }};
      alarm $t; waitpid($p, 0); exit(($? & 127) ? 128 + ($? & 127) : $? >> 8)' \
      "${{TENUN_HOOK_TIMEOUT:-20}}" "$TENUN" "$@"
  else
    "$TENUN" "$@"
  fi
  rc=$?
  case $rc in
    0) exit 0 ;;
    1|130) exit 1 ;;
    142) tenun_skip "tenun timed out after ${{TENUN_HOOK_TIMEOUT:-20}} s" ;;
    *) tenun_skip "tenun exited $rc" ;;
  esac
}}
{pre}{run}"#,
        exe = exe.replace('\'', "'\\''")
    )
}

/// Install `pre-commit` and `pre-push` in the hooks directory Git uses
/// (honours `core.hooksPath`). An existing foreign hook is kept as
/// `<name>.pre-tenun` and runs first.
pub fn install_git_hooks(git: &Git, exe: &str) -> Result<Vec<PathBuf>> {
    let dir = PathBuf::from(git.run(&["rev-parse", "--git-path", "hooks"])?);
    let dir = if dir.is_absolute() {
        dir
    } else {
        git.dir.join(dir)
    };
    std::fs::create_dir_all(&dir)?;
    let mut out = Vec::new();
    for kind in ["pre-commit", "pre-push"] {
        let p = dir.join(kind);
        if let Ok(old) = std::fs::read_to_string(&p) {
            if !old.contains(MARK) {
                let keep = dir.join(format!("{kind}.pre-tenun"));
                if !keep.exists() {
                    std::fs::rename(&p, &keep)?;
                }
            }
        }
        std::fs::write(&p, hook_script(kind, exe))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
        }
        out.push(p);
    }
    Ok(out)
}

/// Add the Claude Code `PreToolUse` hook to `<worktree>/.claude/settings.local.json`
/// (merged into existing settings; idempotent) and keep that file out of Git.
pub fn install_claude_hook(wt: &Git, exe: &str) -> Result<PathBuf> {
    let p = wt.dir.join(".claude").join("settings.local.json");
    let mut v: J = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if !v.is_object() {
        crate::bail!("{} is not a JSON object", p.display());
    }
    let cmd = format!("'{}' guard claude-code", exe.replace('\'', "'\\''"));
    let hooks = v
        .as_object_mut()
        .unwrap()
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}));
    let pre = hooks
        .as_object_mut()
        .ok_or_else(|| crate::Error("settings hooks is not an object".into()))?
        .entry("PreToolUse")
        .or_insert_with(|| serde_json::json!([]));
    let arr = pre
        .as_array_mut()
        .ok_or_else(|| crate::Error("settings hooks.PreToolUse is not a list".into()))?;
    let present = arr
        .iter()
        .any(|m| m.to_string().contains("guard claude-code"));
    if !present {
        arr.push(serde_json::json!({
            "matcher": "Edit|Write|MultiEdit|NotebookEdit",
            "hooks": [ { "type": "command", "command": cmd } ]
        }));
    }
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(
        &p,
        format!("{}\n", serde_json::to_string_pretty(&v).unwrap()),
    )?;
    exclude(wt, ".claude/settings.local.json")?;
    Ok(p)
}

/// Add a pattern to `info/exclude` (shared by all worktrees).
pub fn exclude(git: &Git, pattern: &str) -> Result<()> {
    let p = git.common_dir()?.join("info").join("exclude");
    let cur = std::fs::read_to_string(&p).unwrap_or_default();
    if cur.lines().any(|l| l.trim() == pattern) {
        return Ok(());
    }
    std::fs::create_dir_all(p.parent().unwrap())?;
    let sep = if cur.is_empty() || cur.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    std::fs::write(&p, format!("{cur}{sep}{pattern}\n"))?;
    Ok(())
}
