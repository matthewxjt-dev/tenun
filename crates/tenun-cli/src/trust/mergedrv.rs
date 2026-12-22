//! A Git merge driver for the files agents collide on most: JSON, property
//! lists and Xcode `project.pbxproj` (perf-1, dogfood finding: same-spot
//! inserts in these files always conflicted).
//!
//! It runs Git's own line merge first. Where Git reports a conflict and both
//! sides only *inserted* lines at the same spot (the shared base lines stay
//! as they were, apart from a trailing comma), it keeps both insertions, ours
//! first. The result is kept only if the whole file still parses (JSON with
//! serde_json; plists and pbxproj with `plutil -lint` where it exists). In
//! every other case, and on any error, the file gets Git's normal conflict
//! markers and the merge stops as usual: it never resolves a real edit-edit
//! conflict, and it never leaves a file worse than plain Git would.
//!
//! Set up (one repository):
//!   git config merge.tenun.name "Tenun insert-union merge"
//!   git config merge.tenun.driver 'tenun merge-driver %O %A %B %P; rc=$?; [ $rc -le 1 ] || git merge-file %A %O %B'
//!   printf '*.json merge=tenun\n*.plist merge=tenun\n*.pbxproj merge=tenun\n' >> .gitattributes
//! The `[ $rc -le 1 ] || git merge-file` tail is the fail-safe: if tenun is
//! missing or crashes, Git's plain merge runs instead.

use std::path::Path;
use std::process::Command;

/// Outcome of a merge: the text to write to %A and whether it is clean.
pub struct Merged {
    pub text: Vec<u8>,
    pub clean: bool,
    /// Conflict hunks resolved by keeping both insertions.
    pub unioned: usize,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Json,
    Plist,
}

fn kind_of(path: &str) -> Option<Kind> {
    let l = path.to_ascii_lowercase();
    if l.ends_with(".json") || l.ends_with(".geojson") {
        Some(Kind::Json)
    } else if l.ends_with(".plist") || l.ends_with(".pbxproj") || l.ends_with(".strings") {
        Some(Kind::Plist)
    } else {
        None
    }
}

fn merge_file(
    ours: &Path,
    base: &Path,
    theirs: &Path,
    labels: [&str; 3],
    diff3: bool,
) -> std::io::Result<(Vec<u8>, i32)> {
    let mut c = Command::new("git");
    c.arg("merge-file").arg("-p");
    if diff3 {
        c.arg("--diff3");
    }
    c.args(["-L", labels[0], "-L", labels[1], "-L", labels[2]])
        .arg(ours)
        .arg(base)
        .arg(theirs);
    let o = c.output()?;
    let code = o.status.code().unwrap_or(-1);
    if code < 0 {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ));
    }
    Ok((o.stdout, code))
}

fn strip_comma(l: &str) -> &str {
    l.trim_end().strip_suffix(',').unwrap_or(l.trim_end())
}

/// Resolve one conflict hunk if both sides only inserted lines after (and
/// before) the same base lines. Returns the merged lines.
fn union_hunk(o: &[&str], b: &[&str], t: &[&str], kind: Kind) -> Option<Vec<String>> {
    let p = o.iter().zip(t).take_while(|(x, y)| x == y).count();
    let max_s = (o.len() - p).min(t.len() - p);
    let s = (0..max_s)
        .take_while(|i| o[o.len() - 1 - i] == t[t.len() - 1 - i])
        .count();
    let (oi, ti) = (&o[p..o.len() - s], &t[p..t.len() - s]);
    if oi.is_empty() || ti.is_empty() {
        return None; // not an insert on both sides: let Git's conflict stand
    }
    // The base must be exactly the shared context (a trailing comma may have
    // been added to its last line by both sides, as JSON needs).
    let ctx: Vec<&str> = o[..p].iter().chain(&o[o.len() - s..]).copied().collect();
    if ctx.len() != b.len()
        || !ctx
            .iter()
            .zip(b)
            .all(|(x, y)| x == y || strip_comma(x) == strip_comma(y))
    {
        return None;
    }
    // Both sides adding the same key (JSON or plist/pbxproj `key = ...;`) is a
    // real conflict even if the union would parse (JSON keeps the last value).
    let keys = |v: &[&str]| -> std::collections::HashSet<String> {
        v.iter()
            .filter_map(|l| {
                let l = l.trim_start();
                if let Some(r) = l.strip_prefix("<key>") {
                    return r.split("</key>").next().map(str::to_string);
                }
                let (k, rest) = if let Some(r) = l.strip_prefix('"') {
                    let e = r.find('"')?;
                    (r[..e].to_string(), r[e + 1..].trim_start())
                } else {
                    let e = l.find(|c: char| c.is_whitespace() || c == '=')?;
                    (l[..e].to_string(), l[e..].trim_start())
                };
                (rest.starts_with(':') || rest.starts_with('=')).then_some(k)
            })
            .collect()
    };
    if !keys(oi).is_disjoint(&keys(ti)) {
        return None;
    }
    let mut out: Vec<String> = o[..p].iter().map(|x| x.to_string()).collect();
    let mut mine: Vec<String> = oi.iter().map(|x| x.to_string()).collect();
    if kind == Kind::Json {
        // Separate the two insertions with a comma when ours ends without one.
        if let Some(last) = mine.iter_mut().rev().find(|l| !l.trim().is_empty()) {
            let t0 = ti
                .iter()
                .find(|l| !l.trim().is_empty())
                .map(|l| l.trim_start());
            let closes = t0.is_some_and(|l| l.starts_with('}') || l.starts_with(']'));
            if !last.trim_end().ends_with(',')
                && !last.trim_end().ends_with('{')
                && !last.trim_end().ends_with('[')
                && !closes
            {
                let w = last.trim_end().len();
                last.insert(w, ',');
            }
        }
    }
    out.extend(mine);
    out.extend(ti.iter().map(|x| x.to_string()));
    out.extend(o[o.len() - s..].iter().map(|x| x.to_string()));
    Some(out)
}

fn valid(kind: Kind, text: &[u8]) -> bool {
    match kind {
        Kind::Json => serde_json::from_slice::<serde_json::Value>(text).is_ok(),
        Kind::Plist => {
            let dir = std::env::temp_dir().join(format!("tenun-merge-{}", std::process::id()));
            if std::fs::create_dir_all(&dir).is_err() {
                return false;
            }
            let f = dir.join("check.plist");
            let ok = std::fs::write(&f, text).is_ok()
                && Command::new("plutil")
                    .arg("-lint")
                    .arg("-s")
                    .arg(&f)
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false); // no plutil: never claim it is valid
            let _ = std::fs::remove_dir_all(&dir);
            ok
        }
    }
}

/// Merge `ours` with `theirs` from `base` for a file at `path`.
pub fn merge(base: &Path, ours: &Path, theirs: &Path, path: &str) -> std::io::Result<Merged> {
    let plain = || merge_file(ours, base, theirs, ["ours", "base", "theirs"], false);
    let Some(kind) = kind_of(path) else {
        let (text, code) = plain()?;
        return Ok(Merged {
            text,
            clean: code == 0,
            unioned: 0,
        });
    };
    let nonce = format!(
        "tenun-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let (lo, lb, lt) = (
        format!("{nonce}-o"),
        format!("{nonce}-b"),
        format!("{nonce}-t"),
    );
    let (out, code) = merge_file(ours, base, theirs, [&lo, &lb, &lt], true)?;
    if code == 0 {
        return Ok(Merged {
            text: out,
            clean: true,
            unioned: 0,
        });
    }
    let fallback = || -> std::io::Result<Merged> {
        let (text, _) = plain()?;
        Ok(Merged {
            text,
            clean: false,
            unioned: 0,
        })
    };
    let Ok(src) = String::from_utf8(out) else {
        return fallback();
    };
    let (mo, mb, ms, mt) = (
        format!("<<<<<<< {lo}"),
        format!("||||||| {lb}"),
        "=======".to_string(),
        format!(">>>>>>> {lt}"),
    );
    let mut res: Vec<String> = Vec::new();
    let mut unioned = 0;
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim_end_matches(['\n', '\r']);
        if l != mo {
            res.push(lines[i].to_string());
            i += 1;
            continue;
        }
        let find = |from: usize, m: &str| {
            (from..lines.len()).find(|&k| lines[k].trim_end_matches(['\n', '\r']) == m)
        };
        let (Some(ib), Some(is_), Some(it)) =
            (find(i + 1, &mb), find(i + 1, &ms), find(i + 1, &mt))
        else {
            return fallback();
        };
        if !(ib < is_ && is_ < it) {
            return fallback();
        }
        let o: Vec<&str> = lines[i + 1..ib].to_vec();
        let b: Vec<&str> = lines[ib + 1..is_].to_vec();
        let t: Vec<&str> = lines[is_ + 1..it].to_vec();
        // Compare without line endings; keep each line's own ending when writing.
        fn strip<'a>(v: &[&'a str]) -> Vec<&'a str> {
            v.iter().map(|x| x.trim_end_matches(['\n', '\r'])).collect()
        }
        let (so, sb, st) = (strip(&o), strip(&b), strip(&t));
        let Some(m) = union_hunk(&so, &sb, &st, kind) else {
            return fallback();
        };
        let eol = if o.first().is_some_and(|x| x.ends_with("\r\n")) {
            "\r\n"
        } else {
            "\n"
        };
        for x in m {
            res.push(format!("{x}{eol}"));
        }
        unioned += 1;
        i = it + 1;
    }
    let text = res.concat().into_bytes();
    if !valid(kind, &text) {
        return fallback();
    }
    Ok(Merged {
        text,
        clean: true,
        unioned,
    })
}

/// `tenun merge-driver %O %A %B %P`: writes the result to %A. Exit 0 clean,
/// 1 conflict (markers written), 2 error (the driver line then runs plain
/// `git merge-file`).
pub fn run(base: &Path, ours: &Path, theirs: &Path, path: &str) -> i32 {
    match merge(base, ours, theirs, path) {
        Ok(m) => {
            if std::fs::write(ours, &m.text).is_err() {
                return 2;
            }
            if m.unioned > 0 {
                eprintln!(
                    "tenun: {}: kept both sides' insertions in {} place(s); checked that it still parses",
                    super::clean_text(path),
                    m.unioned
                );
            }
            if m.clean {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!(
                "tenun: merge driver error on {}: {e}",
                super::clean_text(path)
            );
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run3(path: &str, base: &str, ours: &str, theirs: &str) -> Merged {
        let d = std::env::temp_dir().join(format!(
            "tenun-mdrv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let (b, o, t) = (d.join("b"), d.join("o"), d.join("t"));
        std::fs::write(&b, base).unwrap();
        std::fs::write(&o, ours).unwrap();
        std::fs::write(&t, theirs).unwrap();
        let m = merge(&b, &o, &t, path).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        m
    }

    #[test]
    fn json_same_spot_appends_keep_both() {
        let base = "{\n  \"a\": 1,\n  \"b\": 2\n}\n";
        let ours = "{\n  \"a\": 1,\n  \"b\": 2,\n  \"x\": 1\n}\n";
        let theirs = "{\n  \"a\": 1,\n  \"b\": 2,\n  \"y\": 2\n}\n";
        let m = run3("config/portfolio.json", base, ours, theirs);
        assert!(m.clean);
        let t = String::from_utf8(m.text).unwrap();
        assert_eq!(
            t,
            "{\n  \"a\": 1,\n  \"b\": 2,\n  \"x\": 1,\n  \"y\": 2\n}\n"
        );
        let v: serde_json::Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["x"], 1);
        assert_eq!(v["y"], 2);
    }

    #[test]
    fn json_array_appends_keep_both() {
        let base = "[\n  \"a\"\n]\n";
        let ours = "[\n  \"a\",\n  \"b\"\n]\n";
        let theirs = "[\n  \"a\",\n  \"c\"\n]\n";
        let m = run3("list.json", base, ours, theirs);
        assert!(m.clean);
        let v: serde_json::Value = serde_json::from_slice(&m.text).unwrap();
        assert_eq!(v, serde_json::json!(["a", "b", "c"]));
    }

    #[test]
    fn real_edit_edit_conflicts_stay_conflicts() {
        let base = "{\n  \"price\": 1\n}\n";
        let ours = "{\n  \"price\": 2\n}\n";
        let theirs = "{\n  \"price\": 3\n}\n";
        let m = run3("a.json", base, ours, theirs);
        assert!(!m.clean);
        let t = String::from_utf8(m.text).unwrap();
        assert!(
            t.contains("<<<<<<< ours") && t.contains(">>>>>>> theirs"),
            "{t}"
        );
    }

    #[test]
    fn both_adding_the_same_key_is_a_conflict() {
        let base = "{\n  \"a\": 1\n}\n";
        let ours = "{\n  \"a\": 1,\n  \"x\": 1\n}\n";
        let theirs = "{\n  \"a\": 1,\n  \"x\": 2\n}\n";
        let m = run3("a.json", base, ours, theirs);
        assert!(!m.clean, "{}", String::from_utf8_lossy(&m.text));
    }

    #[test]
    fn a_union_that_breaks_json_is_refused() {
        let base = "{\n  \"a\": [\n    1\n  ]\n}\n";
        let ours = "{\n  \"a\": [\n    1\n  ],\n  \"b\": {\n}\n}\n";
        let theirs = "{\n  \"a\": [\n    1\n  ],\n  \"c\": ]\n}\n";
        let m = run3("a.json", base, ours, theirs);
        assert!(!m.clean);
    }

    #[test]
    fn clean_merges_pass_through_and_other_files_are_plain_git() {
        let base = "{\n  \"a\": 1,\n  \"m\": 0,\n  \"z\": 1\n}\n";
        let ours = "{\n  \"a\": 2,\n  \"m\": 0,\n  \"z\": 1\n}\n";
        let theirs = "{\n  \"a\": 1,\n  \"m\": 0,\n  \"z\": 2\n}\n";
        let m = run3("a.json", base, ours, theirs);
        assert!(m.clean);
        assert_eq!(
            String::from_utf8(m.text).unwrap(),
            "{\n  \"a\": 2,\n  \"m\": 0,\n  \"z\": 2\n}\n"
        );
        let m = run3("a.txt", "x\n", "y\n", "z\n");
        assert!(!m.clean);
    }

    #[test]
    fn pbxproj_section_inserts_keep_both_when_plutil_exists() {
        let base = "// !$*UTF8*$!\n{\n\tobjects = {\n\t\tAAA = {isa = PBXBuildFile; };\n\t};\n}\n";
        let ours = "// !$*UTF8*$!\n{\n\tobjects = {\n\t\tAAA = {isa = PBXBuildFile; };\n\t\tBBB = {isa = PBXBuildFile; };\n\t};\n}\n";
        let theirs = "// !$*UTF8*$!\n{\n\tobjects = {\n\t\tAAA = {isa = PBXBuildFile; };\n\t\tCCC = {isa = PBXBuildFile; };\n\t};\n}\n";
        let m = run3("App.xcodeproj/project.pbxproj", base, ours, theirs);
        let has_plutil = Command::new("plutil").arg("-help").output().is_ok();
        if has_plutil {
            assert!(m.clean);
            let t = String::from_utf8(m.text).unwrap();
            assert!(t.contains("BBB") && t.contains("CCC"), "{t}");
        } else {
            assert!(
                !m.clean,
                "without plutil a pbxproj union is never claimed valid"
            );
        }
    }
}
