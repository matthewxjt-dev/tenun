//! Passphrase prompts and confirmations for root signing. They read from
//! the controlling terminal (`/dev/tty`), never from stdin, so a pipe from
//! another process cannot answer them. A small shell helper turns echo off
//! and restores it on Ctrl-C or kill (finding R2-L1).
//!
//! `TENUN_ROOT_PASSPHRASE` supplies the passphrase for scripts and tests
//! (and `TENUN_ROOT_CONFIRM` the confirmation word). Never set them where an
//! agent can read them. No other variable name is read.

use zeroize::Zeroizing;

use crate::{bail, Result};

pub const PASS_ENV: &str = "TENUN_ROOT_PASSPHRASE";
/// Shortest passphrase accepted for a new root key.
pub const MIN_LEN: usize = 12;

fn ask(prompt: &str, echo: bool) -> Result<Zeroizing<String>> {
    if std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_err()
    {
        bail!("root signing needs a person at a terminal (no /dev/tty here). Scripts may set {PASS_ENV}; never where an agent can read it");
    }
    let script = if echo {
        r#"printf '%s' "$1" >/dev/tty; IFS= read -r x </dev/tty; s=$?; printf '%s' "$x"; exit $s"#
    } else {
        r#"trap 'stty echo </dev/tty 2>/dev/null; printf "\n" >/dev/tty; exit 130' INT TERM HUP
printf '%s' "$1" >/dev/tty; stty -echo </dev/tty; IFS= read -r x </dev/tty; s=$?; stty echo </dev/tty; printf '\n' >/dev/tty; printf '%s' "$x"; exit $s"#
    };
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", script, "tenun-ask", prompt])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output()?;
    let text = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
    let mut raw = out.stdout;
    zeroize::Zeroize::zeroize(&mut raw);
    if !out.status.success() {
        bail!("cancelled; nothing was signed");
    }
    Ok(text)
}

fn env_pass() -> Option<Zeroizing<String>> {
    std::env::var(PASS_ENV)
        .ok()
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
}

/// The passphrase for an existing root key.
pub fn passphrase(what: &str) -> Result<Zeroizing<String>> {
    if let Some(p) = env_pass() {
        return Ok(p);
    }
    ask(&format!("Passphrase for {what}: "), false)
}

/// A new passphrase, asked twice.
pub fn new_passphrase(what: &str) -> Result<Zeroizing<String>> {
    if let Some(p) = env_pass() {
        if p.chars().count() < MIN_LEN {
            bail!("{PASS_ENV} must be at least {MIN_LEN} characters");
        }
        return Ok(p);
    }
    loop {
        let a = ask(
            &format!("New passphrase for {what} (at least {MIN_LEN} characters): "),
            false,
        )?;
        if a.chars().count() < MIN_LEN {
            eprintln!("too short");
            continue;
        }
        let b = ask("Same passphrase again: ", false)?;
        if *a == *b {
            return Ok(a);
        }
        eprintln!("they did not match; try again");
    }
}

/// Ask the person at the terminal to type `word`. Scripts that already
/// supply the passphrase must set `TENUN_ROOT_CONFIRM=<word>`.
pub fn confirm(prompt: &str, word: &str) -> Result<()> {
    if env_pass().is_some() {
        if std::env::var("TENUN_ROOT_CONFIRM").as_deref() == Ok(word) {
            return Ok(());
        }
        bail!(
            "not confirmed (scripts that set {PASS_ENV} must also set TENUN_ROOT_CONFIRM={word})"
        );
    }
    let got = ask(prompt, true)?;
    if got.trim() != word {
        bail!("not confirmed; nothing was signed");
    }
    Ok(())
}
