//! Minimal ordering ops for a module diff.
//!
//! `tenun_lang::import_module` gives the i-th statement of a file the order key
//! `order_key(i)`, so inserting one definition rewrites `Loc` for every later
//! sibling. Two agents inserting into the same file then write those siblings'
//! `Loc` concurrently: hidden ordering conflicts, trees that never look clean
//! after a merge, and commits that silently "resolve" them (DOGFOOD.md B3).
//!
//! [`settle`] rewrites a module's ops so that only definitions that really
//! moved, and new ones, get a `Loc` write. Definitions whose relative order is
//! unchanged keep their key; new and moved ones get a fresh key strictly between
//! their neighbours (fractional indexing on digit strings, which sort the same
//! way as `layout` sorts order keys). Two independent inserts then touch
//! disjoint slots and never conflict.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tenun_core::{Field, Lineage, Op, Repo, Target, Value};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Entry {
    Old(Lineage),
    New(u16),
}

/// The 8-digit numeric prefix of an order key, if it has one.
fn num_prefix(s: &str) -> Option<u64> {
    let p = s.get(..8)?;
    p.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| p.parse().ok())
        .flatten()
}

fn index_of(order: &str) -> Option<usize> {
    if order.len() != 8 {
        return None;
    }
    let n: usize = order.parse().ok()?;
    (n.is_multiple_of(1024) && n >= 1024).then(|| n / 1024 - 1)
}

/// A digit string strictly between `lo` and `hi` (`hi == None`: no upper bound)
/// that does not end in `0`, so there is always room after it.
fn mid(lo: &[u8], hi: Option<&[u8]>) -> Option<Vec<u8>> {
    if lo
        .iter()
        .chain(hi.into_iter().flatten())
        .any(|b| !b.is_ascii_digit())
    {
        return None;
    }
    if let Some(h) = hi {
        if lo >= h {
            return None;
        }
        let n = lo.iter().zip(h).take_while(|(a, b)| a == b).count();
        if n > 0 {
            let mut out = lo[..n].to_vec();
            out.extend(mid(&lo[n..], Some(&h[n..]))?);
            return Some(out);
        }
        if h.is_empty() {
            return None;
        }
    }
    let dl = lo.first().map(|c| c - b'0').unwrap_or(0);
    let dh = hi.map(|h| h[0] - b'0').unwrap_or(10);
    if dh >= dl + 2 && !(lo.is_empty() && dh < 2) {
        return Some(vec![b'0' + (dl + dh).div_ceil(2).max(1)]);
    }
    if lo.is_empty() {
        // hi starts with 0 or 1.
        let h = hi?;
        if h[0] == b'1' {
            return Some(b"05".to_vec());
        }
        let mut out = vec![b'0'];
        out.extend(mid(b"", Some(&h[1..]))?);
        return Some(out);
    }
    let mut out = vec![lo[0]];
    out.extend(mid(&lo[1..], None)?);
    Some(out)
}

/// `m` strictly increasing keys strictly between `lo` and `hi`.
pub fn keys_between(lo: Option<&str>, hi: Option<&str>, m: usize) -> Option<Vec<String>> {
    if m == 0 {
        return Some(vec![]);
    }
    let nl = match lo {
        None => Some(0),
        Some(s) => num_prefix(s),
    };
    // Prefer evenly spread 8-digit keys, like `order_key`.
    if let Some(nl) = nl {
        match hi {
            None => {
                let top = nl + 1024 * m as u64;
                if top < 100_000_000 {
                    return Some(
                        (1..=m as u64)
                            .map(|j| format!("{:08}", nl + 1024 * j))
                            .collect(),
                    );
                }
            }
            Some(h) => {
                if let Some(nh) = num_prefix(h) {
                    if nh > nl && nh - nl > m as u64 {
                        let gap = nh - nl;
                        let ks: Vec<u64> = (1..=m as u64)
                            .map(|j| nl + gap * j / (m as u64 + 1))
                            .collect();
                        if ks.windows(2).all(|w| w[0] < w[1])
                            && ks[0] > nl
                            && *ks.last().unwrap() < nh
                        {
                            return Some(ks.into_iter().map(|k| format!("{k:08}")).collect());
                        }
                    }
                }
            }
        }
    }
    let mut out = Vec::with_capacity(m);
    let mut prev = lo.unwrap_or("").as_bytes().to_vec();
    for _ in 0..m {
        let k = mid(&prev, hi.map(str::as_bytes))?;
        out.push(String::from_utf8(k.clone()).ok()?);
        prev = k;
    }
    Some(out)
}

/// Bytes of a block tag taken from a name (enough to tell blocks apart).
const TAG_BYTES: usize = 16;

/// `m` increasing keys for a block of definitions inserted between `lo` and
/// `hi`, whose first new definition is named `name`: one base key between the
/// neighbours, then a tag from `name` (each byte as three digits, 100 + byte,
/// so a tag never starts with `0`), a `0`, and evenly spread 8-digit indexes.
///
/// Same-spot inserts (dogfood on Engine, Oct 31): two agents inserting after
/// the same definition compute the same base key. Their keys then differ in
/// the tag, so each agent's block stays together and blocks come in name
/// order (a name that is a prefix of another comes first), the same on every
/// replica whatever order the changes arrive in. Ties (the same first name)
/// fall back to the definitions' ids, as before. `None` when the keys would
/// not fit between the neighbours (the caller then uses [`keys_between`]).
pub fn block_keys(lo: Option<&str>, hi: Option<&str>, m: usize, name: &str) -> Option<Vec<String>> {
    if m == 0 || m > 90_000 {
        return None;
    }
    let base = keys_between(lo, hi, 1)?.pop()?;
    let tag: String = name
        .bytes()
        .take(TAG_BYTES)
        .map(|b| format!("{}", 100 + b as u32))
        .collect();
    let ks: Vec<String> = (1..=m as u64)
        .map(|j| format!("{base}{tag}0{:08}", j * 1024))
        .collect();
    let fits = ks
        .iter()
        .all(|k| lo.is_none_or(|l| k.as_str() > l) && hi.is_none_or(|h| k.as_str() < h))
        && ks.windows(2).all(|w| w[0] < w[1]);
    fits.then_some(ks)
}

/// Longest strictly increasing subsequence (indices into `xs`).
fn lis<T: Ord>(xs: &[T]) -> Vec<usize> {
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; xs.len()];
    for i in 0..xs.len() {
        let pos = tails.partition_point(|&t| xs[t] < xs[i]);
        if pos > 0 {
            prev[i] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(i);
        } else {
            tails[pos] = i;
        }
    }
    let mut out = Vec::new();
    let mut cur = tails.last().copied();
    while let Some(i) = cur {
        out.push(i);
        cur = prev[i];
    }
    out.reverse();
    out
}

/// Rewrite `ops` (from `import_module(repo, module, ..)`) to the minimal set of
/// `Loc` writes. Leaves `ops` unchanged if their shape is not the expected one.
pub fn settle(repo: &Repo, module: &str, ops: &mut Vec<Op>) {
    if let Some(new_ops) = settled(repo, module, ops) {
        *ops = new_ops;
    }
}

fn settled(repo: &Repo, module: &str, ops: &[Op]) -> Option<Vec<Op>> {
    // Layout definitions (exact spacing, executable marker) are placed by
    // `tenun_lang::docs::code_extras` after this, relative to the settled keys.
    let existing: Vec<_> = tenun_lang::module_defs(repo, module)
        .into_iter()
        .filter(|(l, _, _)| !tenun_lang::docs::is_layout(repo, l))
        .collect();
    let old_order: HashMap<Lineage, Arc<str>> =
        existing.iter().map(|(l, _, o)| (*l, o.clone())).collect();
    let deleted: HashSet<Lineage> = ops
        .iter()
        .filter_map(|o| match o {
            Op::Set {
                target: Target::Def(l),
                field: Field::Body,
                value: Value::Tombstone,
                ..
            } => Some(*l),
            _ => None,
        })
        .collect();
    // Names of new definitions (for block tags).
    let names: HashMap<u16, String> = ops
        .iter()
        .filter_map(|o| match o {
            Op::Set {
                target: Target::Local(k),
                field: Field::Name,
                value: Value::Name(n),
                ..
            } => Some((*k, n.to_string())),
            _ => None,
        })
        .collect();
    // File position of every statement.
    let mut seq: Vec<(usize, Entry)> = Vec::new();
    let mut has_loc_op: HashSet<Lineage> = HashSet::new();
    for o in ops {
        if let Op::Set {
            target,
            field: Field::Loc,
            value: Value::Loc { module: m, order },
            ..
        } = o
        {
            if &**m != module {
                return None;
            }
            let e = match target {
                Target::Def(l) => {
                    has_loc_op.insert(*l);
                    Entry::Old(*l)
                }
                Target::Local(k) => Entry::New(*k),
            };
            seq.push((index_of(order)?, e));
        }
    }
    for (l, _, o) in &existing {
        if !deleted.contains(l) && !has_loc_op.contains(l) {
            seq.push((index_of(o)?, Entry::Old(*l)));
        }
    }
    seq.sort_by_key(|(i, _)| *i);
    if seq.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    // Keep the largest set of old definitions already in order.
    let olds: Vec<(usize, (Arc<str>, Lineage))> = seq
        .iter()
        .enumerate()
        .filter_map(|(pos, (_, e))| match e {
            Entry::Old(l) => Some((pos, (old_order.get(l)?.clone(), *l))),
            Entry::New(_) => None,
        })
        .collect();
    if olds.len()
        != seq
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Old(_)))
            .count()
    {
        return None;
    }
    let keys: Vec<(Arc<str>, Lineage)> = olds.iter().map(|(_, k)| k.clone()).collect();
    let kept: HashSet<usize> = lis(&keys).into_iter().map(|i| olds[i].0).collect();

    // Assign a key to every position.
    let mut assigned: Vec<Option<String>> = vec![None; seq.len()];
    let mut pos = 0;
    let mut lo: Option<String> = None;
    while pos < seq.len() {
        if kept.contains(&pos) {
            let Entry::Old(l) = seq[pos].1 else {
                unreachable!()
            };
            let k = old_order[&l].to_string();
            lo = Some(k.clone());
            assigned[pos] = Some(k);
            pos += 1;
            continue;
        }
        let start = pos;
        while pos < seq.len() && !kept.contains(&pos) {
            pos += 1;
        }
        let hi = (pos < seq.len()).then(|| match seq[pos].1 {
            Entry::Old(l) => old_order[&l].to_string(),
            Entry::New(_) => unreachable!(),
        });
        // Definitions inserted between two kept neighbours (or after the
        // last one) form one block. Concurrent blocks at the same spot get the
        // same base key, so a tag from the block's first new name follows it:
        // blocks stay whole and sort by that name on every replica.
        let first_new = (start..pos).find_map(|i| match seq[i].1 {
            Entry::New(k) => names.get(&k).cloned(),
            Entry::Old(_) => None,
        });
        let ks = match first_new {
            Some(name) if lo.is_some() || hi.is_some() => {
                block_keys(lo.as_deref(), hi.as_deref(), pos - start, &name)
            }
            _ => None,
        }
        .map_or_else(
            || keys_between(lo.as_deref(), hi.as_deref(), pos - start),
            Some,
        )?;
        for (j, k) in ks.into_iter().enumerate() {
            assigned[start + j] = Some(k);
        }
    }

    let new_key: HashMap<Entry, String> = seq
        .iter()
        .zip(&assigned)
        .map(|((_, e), k)| (*e, k.clone().unwrap()))
        .collect();
    let mut out = Vec::with_capacity(ops.len());
    for o in ops {
        match o {
            Op::Set {
                target,
                field: Field::Loc,
                value: Value::Loc { module: m, .. },
                base,
            } => {
                let e = match target {
                    Target::Def(l) => Entry::Old(*l),
                    Target::Local(k) => Entry::New(*k),
                };
                let k = &new_key[&e];
                if let Entry::Old(l) = e {
                    if old_order.get(&l).map(|o| &**o) == Some(k.as_str()) {
                        continue; // unchanged: no write
                    }
                }
                out.push(Op::Set {
                    target: *target,
                    field: Field::Loc,
                    value: Value::Loc {
                        module: m.clone(),
                        order: k.as_str().into(),
                    },
                    base: base.clone(),
                });
            }
            o => out.push(o.clone()),
        }
    }
    // Old definitions that moved but had no Loc op (their old key happened to equal order_key(i)).
    for ((_, e), _) in seq.iter().zip(&assigned) {
        if let Entry::Old(l) = e {
            if !has_loc_op.contains(l) {
                let k = &new_key[e];
                if old_order.get(l).map(|o| &**o) != Some(k.as_str()) {
                    out.push(Op::Set {
                        target: Target::Def(*l),
                        field: Field::Loc,
                        value: Value::Loc {
                            module: module.into(),
                            order: k.as_str().into(),
                        },
                        base: repo.frontier(l, Field::Loc),
                    });
                }
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn between_ok(lo: Option<&str>, hi: Option<&str>, m: usize) {
        let ks =
            keys_between(lo, hi, m).unwrap_or_else(|| panic!("no keys between {lo:?} and {hi:?}"));
        assert_eq!(ks.len(), m);
        let mut prev = lo.unwrap_or("").to_string();
        for k in &ks {
            assert!(*k > prev, "{k} !> {prev}");
            if let Some(h) = hi {
                assert!(k.as_str() < h, "{k} !< {h}");
            }
            prev = k.clone();
        }
    }

    #[test]
    fn keys_fit_between_neighbours() {
        between_ok(None, None, 3);
        assert_eq!(
            keys_between(None, None, 2).unwrap(),
            vec!["00001024", "00002048"]
        );
        between_ok(Some("00002048"), Some("00003072"), 1);
        between_ok(Some("00002048"), Some("00002049"), 1);
        between_ok(Some("00002048"), Some("00002049"), 40);
        between_ok(Some("000020485"), Some("00002049"), 5);
        between_ok(None, Some("00000001"), 3);
        between_ok(None, Some("00001024"), 2000);
        between_ok(Some("99999999"), None, 3);
        between_ok(Some("00002048"), None, 5);
        assert!(keys_between(Some("5"), Some("5"), 1).is_none());
    }

    #[test]
    fn block_keys_keep_blocks_whole_and_in_name_order() {
        let (lo, hi) = ("00002048", "00003072");
        let f = block_keys(Some(lo), Some(hi), 2, "formatUsd").unwrap();
        let i = block_keys(Some(lo), Some(hi), 1, "isUsd").unwrap();
        let fm = block_keys(Some(lo), Some(hi), 1, "fmt").unwrap();
        for k in f.iter().chain(&i).chain(&fm) {
            assert!(k.as_str() > lo && k.as_str() < hi, "{k}");
        }
        // Sorted together, each block is whole and blocks are in name order.
        let mut all: Vec<(&String, &str)> = f
            .iter()
            .map(|k| (k, "f"))
            .chain(i.iter().map(|k| (k, "i")))
            .chain(fm.iter().map(|k| (k, "fm")))
            .collect();
        all.sort();
        let order: Vec<&str> = all.iter().map(|x| x.1).collect();
        assert_eq!(order, ["fm", "f", "f", "i"]);
        // After the last definition, and before the first.
        assert!(block_keys(Some("00002048"), None, 3, "a").is_some());
        let k = block_keys(None, Some("00001024"), 1, "a").unwrap();
        assert!(k[0].as_str() < "00001024");
    }

    #[test]
    fn lis_keeps_the_most() {
        assert_eq!(lis(&[1, 2, 3]), vec![0, 1, 2]);
        assert_eq!(lis(&[3, 1, 2]), vec![1, 2]);
        assert_eq!(lis::<u8>(&[]), Vec::<usize>::new());
    }
}
