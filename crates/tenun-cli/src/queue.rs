//! `tenun queue -- <command>`: heavy commands on one machine take turns.
//!
//! A slot is a file in `$TENUN_HOME/queue` that a running `tenun queue` holds
//! an OS lock on, so a crash or a kill always frees it. Waiters hold a lock on
//! a ticket file of their own; the oldest live ticket goes next. Nothing runs
//! in the background, and only programs started through `tenun queue` wait.

use std::fs::{File, TryLockError};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as J};

use crate::{bail, Result};

/// Set for commands that already hold a slot, so a nested `tenun queue`
/// doesn't wait for its own parent.
const HELD: &str = "TENUN_QUEUE_HELD";
const SLOTS: &str = "TENUN_QUEUE_SLOTS";

fn dir() -> Result<PathBuf> {
    let d = crate::trust::store::tenun_home()?.join("queue");
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

fn memory_gb() -> Option<u64> {
    if cfg!(target_os = "macos") {
        let o = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        let b: u64 = String::from_utf8_lossy(&o.stdout).trim().parse().ok()?;
        return Some(b >> 30);
    }
    let t = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = t
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kb >> 20)
}

/// One heavy job per 8 GB of memory and per 4 cores, whichever is fewer.
fn default_slots(memory_gb: Option<u64>, cores: usize) -> usize {
    let by_mem = memory_gb.map_or(1, |g| ((g + 1) / 8) as usize);
    by_mem.min(cores / 4).clamp(1, 16)
}

/// `$TENUN_QUEUE_SLOTS`, or a number that suits this machine.
pub fn slots() -> usize {
    std::env::var(SLOTS)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|n| (1..=64).contains(n))
        .unwrap_or_else(|| {
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
            default_slots(memory_gb(), cores)
        })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn try_lock(f: &File) -> Result<bool> {
    match f.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(e)) => bail!("cannot lock the queue: {e}"),
    }
}

fn open(p: &Path) -> Result<File> {
    Ok(File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(p)?)
}

/// This process's place in the line. The file goes away with it.
struct Ticket {
    path: PathBuf,
    name: String,
    _file: File,
}

impl Ticket {
    fn new(dir: &Path) -> Result<Ticket> {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("wait-{nanos:024}-{pid}");
        // Lock first, then show it: a ticket others can see is always held.
        let tmp = dir.join(format!("new-{nanos:024}-{pid}"));
        let f = open(&tmp)?;
        if !try_lock(&f)? {
            bail!("cannot lock a new queue ticket");
        }
        let path = dir.join(&name);
        std::fs::rename(&tmp, &path)?;
        Ok(Ticket {
            path,
            name,
            _file: f,
        })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Tickets whose owner is still there, oldest first. Dead ones are removed.
fn waiting(dir: &Path, mine: Option<&str>) -> Result<Vec<String>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if !n.starts_with("wait-") {
            continue;
        }
        if Some(n.as_str()) != mine {
            let Ok(f) = File::open(e.path()) else {
                continue; // gone since the listing
            };
            if try_lock(&f)? {
                let _ = std::fs::remove_file(e.path());
                continue;
            }
        }
        v.push(n);
    }
    v.sort();
    Ok(v)
}

fn slot_path(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("slot-{i}"))
}

fn take_slot(dir: &Path, n: usize, about: &J) -> Result<Option<File>> {
    for i in 0..n {
        let mut f = open(&slot_path(dir, i))?;
        if try_lock(&f)? {
            f.set_len(0)?;
            f.rewind()?;
            f.write_all(about.to_string().as_bytes())?;
            return Ok(Some(f));
        }
    }
    Ok(None)
}

/// What holds each busy slot. Only the program's name and folder are kept,
/// never its arguments, which can hold secrets.
fn running(dir: &Path) -> Result<Vec<J>> {
    let mut v = Vec::new();
    for i in 0..64 {
        let p = slot_path(dir, i);
        let Ok(mut f) = File::open(&p) else { continue };
        if try_lock(&f)? {
            continue; // free
        }
        let mut t = String::new();
        // Windows doesn't let others read a locked file.
        let _ = f.read_to_string(&mut t);
        v.push(serde_json::from_str(&t).unwrap_or_else(|_| json!({})));
    }
    Ok(v)
}

fn describe(j: &J) -> String {
    let s = |k: &str| crate::trust::clean_text(j[k].as_str().unwrap_or("?"));
    let mins = now_ms().saturating_sub(j["since"].as_u64().unwrap_or_else(now_ms)) / 60_000;
    format!("{} in {} for {mins} min", s("program"), s("folder"))
}

pub fn status() -> Result<String> {
    let d = dir()?;
    let run = running(&d)?;
    let mut o = format!("{} of {} heavy jobs running", run.len(), slots());
    for r in &run {
        o.push_str(&format!("\n  {}", describe(r)));
    }
    o.push_str(&format!("\n{} waiting", waiting(&d, None)?.len()));
    Ok(o)
}

/// Wait for a slot, run `cmd`, and return its exit code.
pub fn run(cmd: &[String], max_wait: Option<Duration>) -> Result<i32> {
    let Some((program, args)) = cmd.split_first() else {
        bail!("say what to run: tenun queue -- <command>");
    };
    let mut c = std::process::Command::new(program);
    c.args(args);
    let _slot = if std::env::var_os(HELD).is_some() {
        None
    } else {
        let slot = wait_for_slot(program, max_wait)?;
        c.env(HELD, "1");
        Some(slot)
    };
    let st = c
        .status()
        .map_err(|e| crate::Error(format!("cannot run {program}: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = st.signal() {
            return Ok(128 + sig);
        }
    }
    Ok(st.code().unwrap_or(1))
}

fn wait_for_slot(program: &str, max_wait: Option<Duration>) -> Result<File> {
    let d = dir()?;
    let n = slots();
    let name = |p: &Path| p.file_name().map(|s| s.to_string_lossy().into_owned());
    let about = json!({
        "program": name(Path::new(program)),
        "folder": std::env::current_dir().ok().as_deref().and_then(name),
        "since": now_ms(),
        "pid": std::process::id(),
    });
    let ticket = Ticket::new(&d)?;
    let start = Instant::now();
    let mut told = None;
    loop {
        let line = waiting(&d, Some(&ticket.name))?;
        let ahead = line.iter().take_while(|t| **t < ticket.name).count();
        if ahead == 0 {
            if let Some(f) = take_slot(&d, n, &about)? {
                return Ok(f);
            }
        }
        if max_wait.is_some_and(|m| start.elapsed() >= m) {
            bail!(
                "no free slot after {} s; nothing was run",
                start.elapsed().as_secs()
            );
        }
        if told != Some(ahead) {
            let run: Vec<String> = running(&d)?.iter().map(describe).collect();
            eprintln!(
                "tenun: waiting for a turn, {ahead} ahead; running: {}",
                run.join("; ")
            );
            told = Some(ahead);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

// ------------------------------------------------------------ the agent hook

/// Commands that load the whole machine: (program, first arguments that do;
/// empty = always).
const HEAVY: &[(&str, &[&str])] = &[
    ("xcodebuild", &[]),
    ("swift", &["build", "test"]),
    (
        "cargo",
        &[
            "build", "test", "clippy", "check", "install", "bench", "nextest",
        ],
    ),
    ("gradle", &[]),
    ("gradlew", &[]),
    ("mvn", &[]),
    ("bazel", &["build", "test"]),
    ("go", &["build", "test"]),
    ("flutter", &["build", "test"]),
    ("docker", &["build", "buildx"]),
    ("npm", &["test", "run build", "run test"]),
    ("pnpm", &["test", "build", "run build", "run test"]),
    ("yarn", &["test", "build", "run build", "run test"]),
    ("next", &["build"]),
    ("vite", &["build"]),
    ("pytest", &[]),
];

/// `xcodebuild` questions that build nothing.
const LIGHT: &[&str] = &[
    "-list",
    "-version",
    "-showsdks",
    "-showBuildSettings",
    "-showdestinations",
    "--version",
    "--help",
];

/// The first heavy program a shell command starts, if it isn't queued.
pub fn heavy(command: &str) -> Option<String> {
    // Quoted text and here-documents are data, not commands.
    let command = command.split("<<").next().unwrap_or_default();
    let mut quote = None;
    let command: String = command
        .chars()
        .map(|c| match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
                '_'
            }
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                '_'
            }
            None => c,
        })
        .collect();
    for part in command.split([';', '\n', '|', '&', '(', ')', '{', '}']) {
        let mut w = part.split_whitespace().peekable();
        while let Some(x) = w.peek() {
            let assigns = x.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
            if assigns
                || matches!(
                    *x,
                    "nice" | "time" | "env" | "command" | "exec" | "then" | "do" | "!"
                )
            {
                w.next();
            } else {
                break;
            }
        }
        let Some(prog) = w.next() else { continue };
        let prog = prog.rsplit('/').next().unwrap_or(prog);
        let Some((name, subs)) = HEAVY.iter().find(|(p, _)| *p == prog) else {
            continue;
        };
        let args: Vec<&str> = w.collect();
        if args.iter().any(|a| LIGHT.contains(a)) {
            continue;
        }
        let words: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| !a.starts_with(['-', '+']))
            .take(2)
            .collect();
        let two = words.join(" ");
        if subs.is_empty() || subs.iter().any(|s| words.first() == Some(s) || two == *s) {
            return Some((*name).to_string());
        }
    }
    None
}

/// The Claude Code `PreToolUse` hook for Bash: Some(reason) sends the command
/// back to the agent. Anything it can't read passes.
pub fn claude_code(input: &str) -> Option<String> {
    let j: J = serde_json::from_str(input).ok()?;
    let p = heavy(j["tool_input"]["command"].as_str()?)?;
    Some(format!(
        "`{p}` is heavy, and other agents may be using this computer. Run it as `tenun queue -- <command>` so heavy jobs take turns \
         (for a pipeline: `tenun queue -- bash -c '<commands>'`). It waits for a free slot, so allow a long timeout or run it in the \
         background. `tenun queue --status` shows who is running."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_follow_the_machine() {
        assert_eq!(default_slots(Some(16), 10), 2);
        assert_eq!(default_slots(Some(8), 8), 1);
        assert_eq!(default_slots(Some(64), 10), 2);
        assert_eq!(default_slots(Some(128), 32), 8);
        assert_eq!(default_slots(None, 2), 1);
    }

    #[test]
    fn heavy_commands_are_spotted_where_they_start() {
        for c in [
            "xcodebuild -scheme App build",
            "cd app && cargo test --locked",
            "cargo +nightly build",
            "RUST_LOG=1 nice cargo build | tail -5",
            "./gradlew assembleDebug",
            "npm run build",
            "if true; then swift build; fi",
        ] {
            assert!(heavy(c).is_some(), "{c}");
        }
        for c in [
            "tenun queue -- cargo test",
            "tenun queue -- bash -c 'cd x; make'",
            "grep -rn cargo .",
            "cargo fmt --all",
            "cargo metadata",
            "xcodebuild -list",
            "npm install",
            "git commit -m 'cargo test passes'",
            "echo cargo test",
            "git commit -m 'fix it; cargo test passes'",
            "cat > README <<E\ncargo test\nE",
        ] {
            assert!(heavy(c).is_none(), "{c}");
        }
    }
}
