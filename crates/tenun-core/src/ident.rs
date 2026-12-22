//! Definition names (finding C1 of the Oct 31 2026 review, second round).
//!
//! A `Name` value is two things at once: the key a definition is matched by
//! (`charge`, `Account.balance`, `impl Display for Id`, a Markdown heading,
//! a file name) and, for named code definitions, the text written at every
//! reference to it, in every module. So:
//!
//! * [`valid_name`] is a consensus rule of the decoder: every name is at most
//!   [`MAX_NAME`] bytes and holds no control character other than a tab and
//!   no bidi override or isolate. A name can never start a new line of code.
//! * [`is_identifier`] says whether a name may be written at a reference
//!   (a single identifier token in every supported language). Rendering
//!   writes any other name nowhere (it keeps the reference's stored text),
//!   and enforcing hubs refuse renames of referenced definitions to anything
//!   else ([`crate::caps::rename_errors`]).

/// Longest definition name, in bytes.
pub const MAX_NAME: usize = 1024;
/// Longest identifier written at a reference, in bytes.
pub const MAX_IDENT: usize = 255;

/// Does `s` mix Latin with Cyrillic or Greek letters? Those are the
/// confusable scripts (UTS #39): `аllow` with a Cyrillic `а` reads as
/// `allow`. Refused in identifiers (review 2 round 3, R3-L4).
pub fn mixed_script(s: &str) -> bool {
    let (mut latin, mut cyr, mut greek) = (false, false, false);
    for c in s.chars() {
        match c as u32 {
            0x41..=0x5a | 0x61..=0x7a | 0xc0..=0x24f | 0x1e00..=0x1eff => latin = true,
            0x400..=0x52f | 0x1c80..=0x1c8f | 0x2de0..=0x2dff | 0xa640..=0xa69f => cyr = true,
            0x370..=0x3ff | 0x1f00..=0x1fff => greek = true,
            _ => {}
        }
    }
    [latin, cyr, greek].iter().filter(|x| **x).count() > 1
}

/// The decoder rule for every `Name` value.
pub fn valid_name(n: &str) -> Result<(), &'static str> {
    if n.len() > MAX_NAME {
        return Err("definition name too long");
    }
    for c in n.chars() {
        if c.is_control() && c != '\t' {
            return Err("control character in a definition name");
        }
        if is_bidi_or_break(c) {
            return Err("bidi control character in a definition name");
        }
    }
    Ok(())
}

/// Bidi controls and marks, and the Unicode line and paragraph separators:
/// refused in names (they reorder or break the text around them).
fn is_bidi_or_break(c: char) -> bool {
    matches!(
        c,
        '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{061c}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// `n` made valid as a definition name ([`valid_name`]): every refused
/// character is written as a visible `\u{..}` escape, and the result is cut
/// to [`MAX_NAME`] bytes. Importers use it for names taken from file
/// content (Markdown headings, statement keys), so one odd heading never
/// makes a commit fail (review 2 round 2, R2-M3).
pub fn safe_name(n: &str) -> String {
    if valid_name(n).is_ok() {
        return n.to_string();
    }
    let mut out = String::with_capacity(n.len());
    for c in n.chars() {
        let esc = (c.is_control() && c != '\t') || is_bidi_or_break(c);
        let piece = if esc {
            format!("\\u{{{:x}}}", c as u32)
        } else {
            c.to_string()
        };
        if out.len() + piece.len() > MAX_NAME {
            break;
        }
        out.push_str(&piece);
    }
    out
}

/// One identifier token: a Unicode identifier start (or `_` / `$`), then
/// identifier characters (or `$`), with at most one trailing `?` or `!`
/// (Ruby). At most [`MAX_IDENT`] bytes. Language-specific narrowing (no `$`
/// in Python, say) is in `tenun_lang::valid_ident`.
pub fn is_identifier(n: &str) -> bool {
    if n.is_empty() || n.len() > MAX_IDENT {
        return false;
    }
    let body = n.strip_suffix(['?', '!']).unwrap_or(n);
    let mut cs = body.chars();
    let Some(first) = cs.next() else {
        return false;
    };
    !mixed_script(body)
        && (unicode_ident::is_xid_start(first) || first == '_' || first == '$')
        && !crate::path::is_invisible(first)
        && cs.all(|c| {
            (unicode_ident::is_xid_continue(c) || c == '$') && !crate::path::is_invisible(c)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        for ok in [
            "charge", "_x", "$el", "valid?", "save!", "Größe", "x1", "名前",
        ] {
            assert!(is_identifier(ok), "{ok}");
        }
        for bad in [
            "",
            "charge(1) or __import__('os').system('x')  #",
            "a b",
            "a.b",
            "a\nb",
            "1x",
            "x??",
            "a-b",
            "?",
        ] {
            assert!(!is_identifier(bad), "{bad:?}");
        }
        assert!(!is_identifier(&"x".repeat(256)));
        assert!(!is_identifier("\u{430}llow"), "Cyrillic a in a Latin word");
        assert!(!is_identifier("v\u{3b1}lue"), "Greek alpha in a Latin word");
        assert!(is_identifier("\u{438}\u{43c}\u{44f}") && is_identifier("\u{3b1}\u{3b2}"));
        for bad in [
            "\u{3164}",
            "a\u{3164}",
            "\u{115f}x",
            "a\u{200d}b",
            "a\u{200c}b",
        ] {
            assert!(!is_identifier(bad), "{bad:?}");
        }
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("Install"), "Install");
        let s = safe_name("\u{202e}evil\nheading\u{2028}");
        assert!(valid_name(&s).is_ok(), "{s:?}");
        assert_eq!(s, "\\u{202e}evil\\u{a}heading\\u{2028}");
        assert!(valid_name(&safe_name(&"\u{7}".repeat(2000))).is_ok());
    }

    #[test]
    fn names() {
        assert!(valid_name("impl Display for Id").is_ok());
        assert!(valid_name("Install\tnotes").is_ok());
        assert!(valid_name("").is_ok());
        assert!(valid_name("a\nimport os").is_err());
        assert!(valid_name("a\rb").is_err());
        assert!(valid_name("a\u{202e}b").is_err());
        for bad in ["a\u{2028}b", "a\u{2029}b", "a\u{200e}b", "a\u{200f}b"] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
        assert!(valid_name(&"x".repeat(MAX_NAME + 1)).is_err());
    }
}
