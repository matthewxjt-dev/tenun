//! Range-based set reconciliation (Meyer 2022; cf. Negentropy).
//!
//! Two peers each hold a sorted set of change ids. They exchange fingerprints
//! of key ranges, recursively splitting ranges whose fingerprints differ, and
//! list ids explicitly once a range is small. Bandwidth is O(d log n) for d
//! differing items, independent of how much history the peers share.

use std::collections::BTreeSet;
use std::ops::Bound;

use crate::hash::Hash;

const SPLIT: usize = 16;
const LIST_BELOW: usize = 8;

/// Wire size of a fingerprint. Bounds are variable-length digest prefixes.
const FP_BYTES: usize = 16;
const ID_BYTES: usize = 33;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Skip,
    Fingerprint([u8; FP_BYTES]),
    Ids(Vec<Hash>),
}

/// Covers `[previous upper, upper)`; `None` is +infinity.
#[derive(Clone, Debug)]
pub struct Range {
    pub upper: Option<Hash>,
    pub mode: Mode,
}

pub type Message = Vec<Range>;

pub fn message_bytes(m: &Message) -> usize {
    m.iter()
        .map(|r| {
            1 + bound_bytes(&r.upper)
                + match &r.mode {
                    Mode::Skip => 0,
                    Mode::Fingerprint(_) => FP_BYTES,
                    Mode::Ids(v) => 4 + v.len() * ID_BYTES,
                }
        })
        .sum()
}

/// Bounds are sent as the shortest digest prefix that separates two
/// neighbouring items (zero-padded), plus a length byte. Infinity is one byte.
fn bound_bytes(b: &Option<Hash>) -> usize {
    match b {
        None => 1,
        Some(h) => 1 + (32 - h.digest.iter().rev().take_while(|x| **x == 0).count()),
    }
}

/// Shortest zero-padded prefix `p` with `prev < p <= next`.
fn separator(prev: &Hash, next: &Hash) -> Hash {
    let mut digest = [0u8; 32];
    for (i, d) in digest.iter_mut().enumerate() {
        *d = next.digest[i];
        if next.digest[i] != prev.digest[i] {
            break;
        }
    }
    Hash { digest, alg: 0 } // alg 0 sorts below every real id with this digest
}

/// Additive fingerprint: sum of ids (mod 2^256) plus count, hashed.
/// Additive so a production index can maintain it incrementally in a tree.
fn fingerprint<'a>(items: impl Iterator<Item = &'a Hash>) -> [u8; FP_BYTES] {
    let mut acc = [0u64; 4];
    let mut n: u64 = 0;
    for h in items {
        let mut carry = 0u128;
        for (i, a) in acc.iter_mut().enumerate() {
            let limb = u64::from_le_bytes(h.digest[i * 8..i * 8 + 8].try_into().unwrap());
            let s = *a as u128 + limb as u128 + carry;
            *a = s as u64;
            carry = s >> 64;
        }
        n += 1;
    }
    let mut buf = [0u8; 40];
    for (i, a) in acc.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&a.to_le_bytes());
    }
    buf[32..].copy_from_slice(&n.to_le_bytes());
    let mut out = [0u8; FP_BYTES];
    out.copy_from_slice(&blake3::hash(&buf).as_bytes()[..FP_BYTES]);
    out
}

/// Items in `[lo, hi)`. An empty or inverted range yields nothing (it used to
/// panic inside `BTreeSet::range`, finding L1).
fn range_iter<'a>(
    set: &'a BTreeSet<Hash>,
    lo: Option<Hash>,
    hi: Option<Hash>,
) -> Box<dyn Iterator<Item = &'a Hash> + 'a> {
    if let (Some(l), Some(h)) = (lo, hi) {
        if l >= h {
            return Box::new(std::iter::empty());
        }
    }
    let lo = lo.map_or(Bound::Unbounded, Bound::Included);
    let hi = hi.map_or(Bound::Unbounded, Bound::Excluded);
    Box::new(set.range((lo, hi)))
}

/// Encode a range as a fingerprint, or as an explicit list if it is small.
fn describe(set: &BTreeSet<Hash>, lo: Option<Hash>, hi: Option<Hash>, out: &mut Message) {
    let items: Vec<Hash> = range_iter(set, lo, hi).copied().collect();
    if items.len() <= LIST_BELOW {
        out.push(Range {
            upper: hi,
            mode: Mode::Ids(items),
        });
        return;
    }
    // Split into SPLIT sub-ranges of roughly equal count.
    let per = items.len().div_ceil(SPLIT);
    let mut start = 0;
    while start < items.len() {
        let end = (start + per).min(items.len());
        let upper = if end == items.len() {
            hi
        } else {
            Some(separator(&items[end - 1], &items[end]))
        };
        out.push(Range {
            upper,
            mode: Mode::Fingerprint(fingerprint(items[start..end].iter())),
        });
        start = end;
    }
}

/// One side of a reconciliation session.
pub struct Peer<'a> {
    pub set: &'a BTreeSet<Hash>,
    /// Ids the other side has and we lack.
    pub need: Vec<Hash>,
    /// Ids we have and the other side lacks.
    pub give: Vec<Hash>,
}

impl<'a> Peer<'a> {
    pub fn new(set: &'a BTreeSet<Hash>) -> Self {
        Peer {
            set,
            need: Vec::new(),
            give: Vec::new(),
        }
    }

    pub fn initiate(&self) -> Message {
        let mut m = Vec::new();
        describe(self.set, None, None, &mut m);
        m
    }

    /// Process a message; returns the reply (empty or all-Skip means done).
    ///
    /// Only a well-formed message is processed ([`check_message`]: strictly
    /// increasing bounds, so the ranges are disjoint and the work and reply
    /// are bounded by the size of the set plus the size of the message). Any
    /// other message gets an empty reply and teaches nothing (finding H1).
    pub fn respond(&mut self, msg: &Message) -> Message {
        if check_message(msg).is_err() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut lo: Option<Hash> = None;
        for r in msg {
            match &r.mode {
                Mode::Skip => out.push(Range {
                    upper: r.upper,
                    mode: Mode::Skip,
                }),
                Mode::Fingerprint(fp) => {
                    if fingerprint(range_iter(self.set, lo, r.upper)) == *fp {
                        out.push(Range {
                            upper: r.upper,
                            mode: Mode::Skip,
                        });
                    } else {
                        describe(self.set, lo, r.upper, &mut out);
                    }
                }
                Mode::Ids(theirs) => {
                    let mine: Vec<Hash> = range_iter(self.set, lo, r.upper).copied().collect();
                    let (mut i, mut j) = (0, 0);
                    while i < mine.len() || j < theirs.len() {
                        match (mine.get(i), theirs.get(j)) {
                            (Some(a), Some(b)) if a == b => {
                                i += 1;
                                j += 1;
                            }
                            (Some(a), Some(b)) if a < b => {
                                self.give.push(*a);
                                i += 1;
                            }
                            (Some(_), Some(b)) => {
                                self.need.push(*b);
                                j += 1;
                            }
                            (Some(a), None) => {
                                self.give.push(*a);
                                i += 1;
                            }
                            (None, Some(b)) => {
                                self.need.push(*b);
                                j += 1;
                            }
                            (None, None) => unreachable!(),
                        }
                    }
                    out.push(Range {
                        upper: r.upper,
                        mode: Mode::Skip,
                    });
                }
            }
            lo = r.upper;
        }
        // Collapse runs of Skip into one, and drop a reply that is only Skips.
        let mut compact: Message = Vec::with_capacity(out.len());
        for r in out {
            if r.mode == Mode::Skip {
                if let Some(last) = compact.last_mut() {
                    if last.mode == Mode::Skip {
                        last.upper = r.upper;
                        continue;
                    }
                }
            }
            compact.push(r);
        }
        if compact.iter().all(|r| r.mode == Mode::Skip) {
            compact.clear();
        }
        compact
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SyncStats {
    pub rounds: usize,
    pub protocol_bytes: usize,
    pub a_needs: usize,
    pub b_needs: usize,
}

/// Run a full in-process reconciliation; returns (ids A needs, ids B needs, stats).
pub fn reconcile(a: &BTreeSet<Hash>, b: &BTreeSet<Hash>) -> (Vec<Hash>, Vec<Hash>, SyncStats) {
    let mut pa = Peer::new(a);
    let mut pb = Peer::new(b);
    let mut st = SyncStats::default();
    let mut msg = pa.initiate();
    let mut to_b = true;
    while !msg.is_empty() {
        st.rounds += 1;
        st.protocol_bytes += message_bytes(&msg);
        msg = if to_b {
            pb.respond(&msg)
        } else {
            pa.respond(&msg)
        };
        to_b = !to_b;
    }
    let mut a_needs = pa.need;
    a_needs.extend(pb.give);
    a_needs.sort_unstable();
    a_needs.dedup();
    let mut b_needs = pb.need;
    b_needs.extend(pa.give);
    b_needs.sort_unstable();
    b_needs.dedup();
    st.a_needs = a_needs.len();
    st.b_needs = b_needs.len();
    (a_needs, b_needs, st)
}

// ---------------------------------------------------------------- wire format

/// Encode a message for transport.
///
/// Layout: `var(n_ranges)`, then per range: bound, mode.
/// * bound: `0xff` for +infinity, else `alg || len || digest[..len]` where the
///   digest is zero-padded on decode (bounds are shortest separating prefixes);
/// * mode: `0` skip, `1 || fp[16]` fingerprint, `2 || var(n) || (alg || digest)*` ids.
pub fn encode_message(m: &Message) -> Vec<u8> {
    use crate::enc::Writer;
    let mut w = Writer::with_capacity(message_bytes(m) + 8);
    w.var(m.len() as u64);
    for r in m {
        match &r.upper {
            None => w.u8(0xff),
            Some(h) => {
                let len = 32 - h.digest.iter().rev().take_while(|x| **x == 0).count();
                w.u8(h.alg);
                w.u8(len as u8);
                w.raw(&h.digest[..len]);
            }
        }
        match &r.mode {
            Mode::Skip => w.u8(0),
            Mode::Fingerprint(fp) => {
                w.u8(1);
                w.raw(fp);
            }
            Mode::Ids(ids) => {
                w.u8(2);
                w.var(ids.len() as u64);
                for id in ids {
                    w.u8(id.alg);
                    w.raw(&id.digest);
                }
            }
        }
    }
    w.buf
}

/// Most ranges in one message.
pub const MAX_RANGES: usize = 1 << 16;
/// Most explicit ids in one message (all ranges together).
pub const MAX_IDS: usize = 1 << 20;

/// Structural rules every message must follow: range bounds strictly
/// increase (only the last range may be unbounded), and each range's ids are
/// strictly sorted and inside the range. Without them one small message
/// could name the whole id space thousands of times (finding H1).
pub fn check_message(m: &Message) -> Result<(), crate::enc::DecodeError> {
    use crate::enc::DecodeError;
    if m.len() > MAX_RANGES {
        return Err(DecodeError("too many ranges"));
    }
    let mut lo: Option<Hash> = None;
    let mut ids = 0usize;
    for (i, r) in m.iter().enumerate() {
        match (lo, r.upper) {
            (_, None) if i + 1 != m.len() => {
                return Err(DecodeError("unbounded range before the last"))
            }
            (Some(l), Some(u)) if u <= l => return Err(DecodeError("range bounds not increasing")),
            _ => {}
        }
        if let Mode::Ids(v) = &r.mode {
            ids += v.len();
            if ids > MAX_IDS {
                return Err(DecodeError("too many ids"));
            }
            for (j, id) in v.iter().enumerate() {
                if j > 0 && v[j - 1] >= *id {
                    return Err(DecodeError("ids not strictly sorted"));
                }
                if lo.is_some_and(|l| *id < l) || r.upper.is_some_and(|u| *id >= u) {
                    return Err(DecodeError("id outside its range"));
                }
            }
        }
        lo = r.upper;
    }
    Ok(())
}

/// Decode a message produced by [`encode_message`]. Also enforces
/// [`check_message`].
pub fn decode_message(b: &[u8]) -> Result<Message, crate::enc::DecodeError> {
    use crate::enc::{DecodeError, Reader};
    let mut r = Reader::new(b);
    let n = r.len(MAX_RANGES)?;
    // A range is at least 2 bytes (bound tag, mode).
    let mut out = Vec::with_capacity(r.capacity(n, 2));
    for _ in 0..n {
        let tag = r.u8()?;
        let upper = if tag == 0xff {
            None
        } else {
            let len = r.u8()? as usize;
            if len > 32 {
                return Err(DecodeError("bound length"));
            }
            let mut digest = [0u8; 32];
            digest[..len].copy_from_slice(r.take(len)?);
            Some(Hash { digest, alg: tag })
        };
        let mode = match r.u8()? {
            0 => Mode::Skip,
            1 => {
                let mut fp = [0u8; FP_BYTES];
                fp.copy_from_slice(r.take(FP_BYTES)?);
                Mode::Fingerprint(fp)
            }
            2 => {
                let k = r.len(MAX_IDS)?;
                let mut ids = Vec::with_capacity(r.capacity(k, 33));
                for _ in 0..k {
                    let alg = r.u8()?;
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(r.take(32)?);
                    ids.push(Hash { digest, alg });
                }
                Mode::Ids(ids)
            }
            _ => return Err(DecodeError("bad range mode")),
        };
        out.push(Range { upper, mode });
    }
    r.done()?;
    check_message(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(range: std::ops::Range<u32>) -> BTreeSet<Hash> {
        range.map(|i| Hash::of(&i.to_le_bytes())).collect()
    }

    /// A full reconciliation where every message crosses the wire encoding.
    #[test]
    fn wire_roundtrip_reconcile() {
        let a = set(0..3000);
        let b = set(40..3100);
        let mut pa = Peer::new(&a);
        let mut pb = Peer::new(&b);
        let mut msg = pa.initiate();
        let mut to_b = true;
        while !msg.is_empty() {
            let bytes = encode_message(&msg);
            let back = decode_message(&bytes).unwrap();
            assert_eq!(encode_message(&back), bytes);
            msg = if to_b {
                pb.respond(&back)
            } else {
                pa.respond(&back)
            };
            to_b = !to_b;
        }
        let mut a_needs: Vec<_> = pa.need.iter().chain(&pb.give).copied().collect();
        a_needs.sort();
        a_needs.dedup();
        let mut b_needs: Vec<_> = pb.need.iter().chain(&pa.give).copied().collect();
        b_needs.sort();
        b_needs.dedup();
        assert_eq!(a_needs.len(), 100);
        assert_eq!(b_needs.len(), 40);
        assert!(decode_message(&[1, 0xff, 9]).is_err());
    }
}
