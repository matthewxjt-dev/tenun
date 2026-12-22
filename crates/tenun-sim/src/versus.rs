//! Head-to-head: the same pair of concurrent edits merged by Tenun and by a
//! Git-style line-based three-way merge (diff3 via `diffy`), on identical text.
//!
//! For each trial two agents start from the same base and each make one
//! random structural edit. We record whether each system reports a conflict,
//! and whether a *clean* result is semantically broken (a call to a function
//! name that no longer exists, e.g. a rename merged next to a new caller).

use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use tenun_core::{Keypair, Repo};

use crate::world::{seed_repo, Agent, EditCfg, EditKind};

#[derive(Default, Debug)]
struct Tally {
    trials: usize,
    both_clean: usize,
    both_conflict: usize,
    git_only_conflict: usize,
    tenun_only_conflict: usize,
    git_clean_but_broken: usize,
    tenun_clean_but_broken: usize,
}

/// Names defined at top level, and names referenced anywhere, in a module.
fn names(src: &str) -> Option<(HashSet<String>, HashSet<String>)> {
    let stmts = tenun_lang::parse_module(&tenun_lang::PYTHON, src).ok()?;
    let defined: HashSet<String> = stmts
        .iter()
        .filter(|s| s.has_name)
        .map(|s| s.name.clone())
        .collect();
    let mut used = HashSet::new();
    for s in &stmts {
        for tok in s.text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            if tok.starts_with('f') || tok.starts_with('g') {
                used.insert(tok.to_string());
            }
        }
    }
    Some((defined, used))
}

/// A clean merge is broken if it references a function name that the base or
/// either side defined but the merged module no longer defines.
fn broken(merged: &str, known: &HashSet<String>) -> bool {
    let Some((defined, used)) = names(merged) else {
        return true;
    };
    used.iter()
        .any(|u| known.contains(u) && !defined.contains(u))
}

fn render(repo: &Repo) -> BTreeMap<String, String> {
    tenun_lang::render_all(repo)
}

pub fn run(trials: usize, modules: usize, defs: usize, skew: f64, seed: u64) {
    let t0 = Instant::now();
    let (base, _) = seed_repo(&Keypair::derive("sim seed", 0), modules, defs);
    let base_files = render(&base);
    let cfg = EditCfg { skew };
    let mut t = Tally::default();
    let mut by_kind: BTreeMap<String, [usize; 3]> = BTreeMap::new(); // [trials, git conflicts, tenun conflicts]
    for trial in 0..trials {
        let mut a = Agent::new(0, seed.wrapping_add(trial as u64 * 2), &base);
        let mut b = Agent::new(1, seed.wrapping_add(trial as u64 * 2 + 1), &base);
        let Some((_, ka)) = a.edit(modules, &cfg, None) else {
            continue;
        };
        let Some((cb, kb)) = b.edit(modules, &cfg, None) else {
            continue;
        };
        t.trials += 1;

        // Tenun: union of both changes.
        let mut merged = a.repo.clone();
        merged.insert(cb.clone());
        let tenun_conflict = !merged.conflicts().is_empty();
        let tenun_files = render(&merged);

        // Git: line-based three-way merge of the same rendered text, per file.
        let (fa, fb) = (render(&a.repo), render(&b.repo));
        let mut git_conflict = false;
        let mut git_files = BTreeMap::new();
        let all: HashSet<&String> = base_files
            .keys()
            .chain(fa.keys())
            .chain(fb.keys())
            .collect();
        for f in all {
            let empty = String::new();
            let (o, x, y) = (
                base_files.get(f).unwrap_or(&empty),
                fa.get(f).unwrap_or(&empty),
                fb.get(f).unwrap_or(&empty),
            );
            match diffy::merge(o, x, y) {
                Ok(m) => {
                    git_files.insert(f.clone(), m);
                }
                Err(_) => git_conflict = true,
            }
        }

        let mut known = HashSet::new();
        for files in [&base_files, &fa, &fb] {
            for s in files.values() {
                if let Some((d, _)) = names(s) {
                    known.extend(d);
                }
            }
        }
        // Only count breakage the merge introduced: each side alone was fine.
        let side_broken = fa.values().chain(fb.values()).any(|m| broken(m, &known));
        let git_broken =
            !side_broken && !git_conflict && git_files.values().any(|m| broken(m, &known));
        let tenun_broken =
            !side_broken && !tenun_conflict && tenun_files.values().any(|m| broken(m, &known));

        match (git_conflict, tenun_conflict) {
            (false, false) => t.both_clean += 1,
            (true, true) => t.both_conflict += 1,
            (true, false) => t.git_only_conflict += 1,
            (false, true) => t.tenun_only_conflict += 1,
        }
        t.git_clean_but_broken += git_broken as usize;
        t.tenun_clean_but_broken += tenun_broken as usize;
        let key = pair_name(ka, kb);
        let e = by_kind.entry(key).or_default();
        e[0] += 1;
        e[1] += git_conflict as usize;
        e[2] += tenun_conflict as usize;
    }
    let pct = |x: usize| 100.0 * x as f64 / t.trials.max(1) as f64;
    let git_conf = t.both_conflict + t.git_only_conflict;
    let tenun_conf = t.both_conflict + t.tenun_only_conflict;
    println!(
        "tenun vs git-style 3-way line merge: {} trials of two concurrent edits",
        t.trials
    );
    println!("  codebase: {modules} modules x {defs} defs, hot-spot skew {skew}");
    println!();
    println!("  {:<38} {:>8} {:>8}", "", "git", "tenun");
    println!(
        "  {:<38} {:>7.1}% {:>7.1}%",
        "merge reported a conflict",
        pct(git_conf),
        pct(tenun_conf)
    );
    println!(
        "  {:<38} {:>7.1}% {:>7.1}%",
        "clean merge that broke the code",
        pct(t.git_clean_but_broken),
        pct(t.tenun_clean_but_broken)
    );
    println!();
    println!(
        "  only git conflicted (false conflicts):  {:>5} ({:.1}%)",
        t.git_only_conflict,
        pct(t.git_only_conflict)
    );
    println!(
        "  only tenun conflicted (coarser grain):   {:>5} ({:.1}%)",
        t.tenun_only_conflict,
        pct(t.tenun_only_conflict)
    );
    println!(
        "  both clean: {}   both conflicted: {}",
        t.both_clean, t.both_conflict
    );
    println!();
    println!("  by edit pair (trials / git conflicts / tenun conflicts):");
    for (k, v) in &by_kind {
        if v[1] > 0 || v[2] > 0 {
            println!("    {:<22} {:>5} {:>6} {:>6}", k, v[0], v[1], v[2]);
        }
    }
    println!("\n  time: {:.2}s", t0.elapsed().as_secs_f64());
}

fn pair_name(a: EditKind, b: EditKind) -> String {
    let (x, y) = (format!("{a:?}"), format!("{b:?}"));
    if x <= y {
        format!("{x}+{y}")
    } else {
        format!("{y}+{x}")
    }
}
