//! Finds keys and tokens pasted into file contents.
//!
//! Only formats with a recognizable shape (a vendor prefix or a PEM private
//! key block) are matched, so ordinary code rarely trips it. A plain password
//! has no such shape and is not found. Findings never carry the secret itself:
//! only its kind, line and a digest used to tell new secrets from old ones.

use std::collections::HashSet;

/// Only this many bytes of a file are scanned; Git blobs larger than this are
/// not scanned at all.
pub const MAX_SCAN: usize = 8 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    /// 1-based.
    pub line: usize,
    digest: [u8; 32],
}

struct Token {
    kind: &'static str,
    prefix: &'static str,
    /// Characters after the prefix.
    min: usize,
    max: usize,
    set: fn(u8) -> bool,
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn word(b: u8) -> bool {
    alnum(b) || b == b'_' || b == b'-'
}
fn dotted(b: u8) -> bool {
    word(b) || b == b'.'
}
fn upper32(b: u8) -> bool {
    b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)
}

const fn t(
    kind: &'static str,
    prefix: &'static str,
    min: usize,
    max: usize,
    set: fn(u8) -> bool,
) -> Token {
    Token {
        kind,
        prefix,
        min,
        max,
        set,
    }
}

/// Longer prefixes before the shorter ones they contain.
const TOKENS: &[Token] = &[
    t("AWS access key", "AKIA", 16, 16, upper32),
    t("AWS access key", "ASIA", 16, 16, upper32),
    t("GitHub token", "github_pat_", 60, 255, word),
    t("GitHub token", "ghp_", 36, 255, alnum),
    t("GitHub token", "gho_", 36, 255, alnum),
    t("GitHub token", "ghu_", 36, 255, alnum),
    t("GitHub token", "ghs_", 36, 255, alnum),
    t("GitHub token", "ghr_", 36, 255, alnum),
    t("GitLab token", "glpat-", 20, 255, dotted),
    t("Anthropic API key", "sk-ant-", 40, 255, word),
    t("OpenAI API key", "sk-proj-", 40, 255, word),
    t("OpenAI API key", "sk-svcacct-", 40, 255, word),
    t("Stripe live key", "sk_live_", 20, 255, alnum),
    t("Stripe live key", "rk_live_", 20, 255, alnum),
    t("Slack token", "xoxb-", 30, 255, word),
    t("Slack token", "xoxp-", 30, 255, word),
    t("Google API key", "AIza", 35, 35, word),
    t("Google OAuth secret", "GOCSPX-", 28, 28, word),
    t("npm token", "npm_", 36, 36, alnum),
    t("PyPI token", "pypi-AgE", 60, 1000, word),
    t("Hugging Face token", "hf_", 34, 34, alnum),
    t("SendGrid key", "SG.", 60, 70, dotted),
];

/// `xxxxxxxx`, `EXAMPLE` and the like are documentation, not keys.
fn placeholder(body: &[u8]) -> bool {
    let distinct: HashSet<u8> = body.iter().copied().collect();
    distinct.len() < 8 || body.ends_with(b"EXAMPLE")
}

fn digest(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

const PEM_END: &[u8] = b"PRIVATE KEY-----";

/// The base64 that follows a PEM private key header (real or `\n`-escaped
/// line breaks), if there is enough of it to be a key.
fn pem_body(rest: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    loop {
        match rest.get(i) {
            Some(b'\r' | b'\n' | b' ' | b'\t' | b'"' | b'\'' | b'+' | b',') => i += 1,
            Some(b'\\') if matches!(rest.get(i + 1), Some(b'n' | b'r')) => i += 2,
            _ => break,
        }
    }
    let n = rest[i..]
        .iter()
        .take_while(|b| alnum(**b) || matches!(b, b'+' | b'/' | b'='))
        .count();
    let body = &rest[i..i + n];
    (n >= 40 && !placeholder(body)).then_some(body)
}

/// Every key or token in `data`, in order.
pub fn scan(data: &[u8]) -> Vec<Finding> {
    let data = &data[..data.len().min(MAX_SCAN)];
    let mut out = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b == b'-' && data[i..].starts_with(b"-----BEGIN ") {
            let head = &data[i..data.len().min(i + 60)];
            if let Some(p) = head.windows(PEM_END.len()).position(|w| w == PEM_END) {
                if let Some(body) = pem_body(&data[i + p + PEM_END.len()..]) {
                    out.push(Finding {
                        kind: "private key",
                        line,
                        digest: digest(body),
                    });
                }
                i += p + PEM_END.len();
                continue;
            }
        }
        // A token starts where a word starts.
        if matches!(
            b,
            b'A' | b'G' | b'S' | b'g' | b's' | b'r' | b'x' | b'n' | b'p' | b'h'
        ) && (i == 0 || !alnum(data[i - 1]) || escaped(data, i))
        {
            let hit = TOKENS.iter().find_map(|k| {
                let rest = data[i..].strip_prefix(k.prefix.as_bytes())?;
                let n = rest
                    .iter()
                    .take(k.max + 1)
                    .take_while(|b| (k.set)(**b))
                    .count();
                let next = rest.get(n).copied();
                let ends = n <= k.max && !next.is_some_and(alnum);
                (n >= k.min && ends && !placeholder(&rest[..n])).then_some((k, n))
            });
            if let Some((k, n)) = hit {
                let end = i + k.prefix.len() + n;
                out.push(Finding {
                    kind: k.kind,
                    line,
                    digest: digest(&data[i..end]),
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Is `data[i]` right after an escape such as `\n` or `\t`?
fn escaped(data: &[u8], i: usize) -> bool {
    i >= 2 && data[i - 2] == b'\\' && matches!(data[i - 1], b'n' | b'r' | b't')
}

/// Secrets in `new` that none of `old` already held (moving a line, or
/// editing a file that had one before, is not a new leak).
pub fn added(new: &[u8], old: &[&[u8]]) -> Vec<Finding> {
    let f = scan(new);
    if f.is_empty() {
        return f;
    }
    let had: Vec<Finding> = old.iter().flat_map(|o| scan(o)).collect();
    not_in(&f, &had)
}

/// The findings of `new` whose secret is not among `old`.
pub fn not_in(new: &[Finding], old: &[Finding]) -> Vec<Finding> {
    let had: HashSet<[u8; 32]> = old.iter().map(|x| x.digest).collect();
    new.iter()
        .filter(|x| !had.contains(&x.digest))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Built at run time, so this file holds nothing that looks like a key.
    fn fake(prefix: &str, n: usize) -> String {
        let abc = b"Q7RZ2KXM5TWB3NHV6JCD4PLS";
        let s: String = (0..n).map(|i| abc[i % abc.len()] as char).collect();
        format!("{prefix}{s}")
    }

    #[test]
    fn finds_each_kind_with_its_line_and_never_the_value() {
        for k in TOKENS {
            let tok = fake(k.prefix, k.min);
            let f = scan(format!("a = 1\nkey = \"{tok}\"\n").as_bytes());
            assert_eq!(f.len(), 1, "{}", k.prefix);
            assert_eq!((f[0].kind, f[0].line), (k.kind, 2), "{}", k.prefix);
            assert!(!format!("{f:?}").contains(&tok));
        }
        let pem = |sep: &str| {
            format!(
                "-----BEGIN {} KEY-----{sep}{}{sep}",
                "RSA PRIVATE",
                fake("", 64)
            )
        };
        assert_eq!(scan(pem("\n").as_bytes())[0].kind, "private key");
        assert_eq!(scan(pem("\r\n").as_bytes()).len(), 1);
        assert_eq!(scan(pem("\\n").as_bytes()).len(), 1);
    }

    #[test]
    fn ordinary_code_and_placeholders_pass() {
        for s in [
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "sk-ant-...",
            "const PRIV_BEGIN: &str = \"-----BEGIN OPENSSH PRIVATE KEY-----\";",
            "-----BEGIN PUBLIC KEY-----\nQ7RZ2KXM5TWB3NHV6JCD4PLSQ7RZ2KXM5TWB3NHV6JCD4PLS\n",
            "npm_config_registry_and_other_long_names_here",
        ] {
            assert!(scan(s.as_bytes()).is_empty(), "{s}");
        }
        // Inside a longer word, or one character too long.
        assert!(scan(format!("x{}", fake("AKIA", 16)).as_bytes()).is_empty());
        assert!(scan(fake("AKIA", 17).as_bytes()).is_empty());
    }

    #[test]
    fn only_new_secrets_count() {
        let a = fake("AKIA", 16);
        let b = fake("ghp_", 36);
        let old = format!("k = {a}\n");
        let moved = format!("# moved\n\nk = {a}\n");
        assert!(added(moved.as_bytes(), &[old.as_bytes()]).is_empty());
        let more = format!("{old}t = {b}\n");
        let f = added(more.as_bytes(), &[old.as_bytes()]);
        assert_eq!((f.len(), f[0].kind), (1, "GitHub token"));
    }
}
