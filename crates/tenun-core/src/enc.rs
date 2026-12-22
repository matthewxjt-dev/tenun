//! Canonical binary encoding.
//!
//! Positional fields, minimal LEB128 varints, length-prefixed bytes, no floats.
//! The decoder is strict (non-minimal varints, bad tags, trailing bytes and
//! invalid UTF-8 are errors), so every value has exactly one encoding and
//! therefore exactly one hash.

use crate::hash::Hash;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

pub type DResult<T> = Result<T, DecodeError>;

#[derive(Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn with_capacity(n: usize) -> Self {
        Writer {
            buf: Vec::with_capacity(n),
        }
    }
    #[inline]
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    #[inline]
    pub fn var(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(b);
                return;
            }
            self.buf.push(b | 0x80);
        }
    }
    #[inline]
    pub fn bytes(&mut self, b: &[u8]) {
        self.var(b.len() as u64);
        self.buf.extend_from_slice(b);
    }
    #[inline]
    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    #[inline]
    pub fn hash(&mut self, h: &Hash) {
        self.buf.push(h.alg);
        self.buf.extend_from_slice(&h.digest);
    }
    #[inline]
    pub fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
}

pub struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    /// Bytes left to read.
    pub fn remaining(&self) -> usize {
        self.b.len() - self.pos
    }
    /// A safe `Vec::with_capacity` for `n` decoded elements of at least
    /// `min_bytes` encoded bytes each: never more than the remaining input
    /// could hold, and never more than 1024 up front (the vector grows as
    /// elements actually decode). Keeps pre-allocation proportional to the
    /// input, whatever count an attacker writes (finding M6).
    pub fn capacity(&self, n: usize, min_bytes: usize) -> usize {
        n.min(self.remaining() / min_bytes.max(1)).min(1024)
    }
    pub fn done(&self) -> DResult<()> {
        if self.pos == self.b.len() {
            Ok(())
        } else {
            Err(DecodeError("trailing bytes"))
        }
    }
    #[inline]
    pub fn u8(&mut self) -> DResult<u8> {
        let v = *self.b.get(self.pos).ok_or(DecodeError("eof"))?;
        self.pos += 1;
        Ok(v)
    }
    #[inline]
    pub fn var(&mut self) -> DResult<u64> {
        let mut v: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            if shift == 63 && b > 1 {
                return Err(DecodeError("varint overflow"));
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                if b == 0 && shift > 0 {
                    return Err(DecodeError("non-minimal varint"));
                }
                return Ok(v);
            }
            shift += 7;
            if shift > 63 {
                return Err(DecodeError("varint overflow"));
            }
        }
    }
    #[inline]
    pub fn take(&mut self, n: usize) -> DResult<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(DecodeError("len"))?;
        let s = self.b.get(self.pos..end).ok_or(DecodeError("eof"))?;
        self.pos = end;
        Ok(s)
    }
    #[inline]
    pub fn bytes(&mut self) -> DResult<&'a [u8]> {
        let n = self.var()? as usize;
        self.take(n)
    }
    #[inline]
    pub fn str(&mut self) -> DResult<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| DecodeError("utf8"))
    }
    #[inline]
    pub fn hash(&mut self) -> DResult<Hash> {
        let alg = self.u8()?;
        if alg != crate::hash::BLAKE3 && alg != crate::hash::SHA2_256 {
            return Err(DecodeError("unknown hash alg"));
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(self.take(32)?);
        Ok(Hash { digest, alg })
    }
    #[inline]
    pub fn len(&mut self, max: usize) -> DResult<usize> {
        let n = self.var()? as usize;
        if n > max {
            return Err(DecodeError("length limit"));
        }
        Ok(n)
    }
}

// ---------------------------------------------------------------- base64

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648).
pub fn base64_encode(b: &[u8]) -> String {
    let mut out = Vec::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63]);
        out.push(B64[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 {
            B64[(n >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if c.len() > 2 {
            B64[n as usize & 63]
        } else {
            b'='
        });
    }
    String::from_utf8(out).expect("ascii")
}

/// Strict decoding: standard alphabet, padding required, no whitespace and
/// zero padding bits, so every byte string has exactly one accepted encoding.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    // Every group but the last has no padding: decode those through a table.
    const BAD: u8 = 0xff;
    const TABLE: [u8; 256] = {
        let mut t = [BAD; 256];
        let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut i = 0;
        while i < 64 {
            t[abc[i] as usize] = i as u8;
            i += 1;
        }
        t
    };
    let (full, s) = s.split_at(s.len().saturating_sub(4));
    for q in full.as_chunks::<4>().0 {
        let v = [
            TABLE[q[0] as usize],
            TABLE[q[1] as usize],
            TABLE[q[2] as usize],
            TABLE[q[3] as usize],
        ];
        // Valid values are below 64, so a set top bit means BAD.
        if (v[0] | v[1] | v[2] | v[3]) & 0x80 != 0 {
            return None;
        }
        let n = (v[0] as u32) << 18 | (v[1] as u32) << 12 | (v[2] as u32) << 6 | v[3] as u32;
        out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    for (i, q) in s.chunks(4).enumerate() {
        let last = i + 1 == s.len() / 4;
        let pad = q.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &q[..4 - pad] {
            n = n << 6 | val(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        if bytes[keep..].iter().any(|b| *b != 0) {
            return None; // non-zero padding bits
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Some(out)
}

#[cfg(test)]
mod b64_tests {
    use super::*;

    #[test]
    fn base64_round_trip_and_strictness() {
        for n in 0..300usize {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
            let e = base64_encode(&b);
            assert_eq!(base64_decode(&e).as_deref(), Some(&b[..]));
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert!(base64_decode("Zm9=").is_none(), "non-zero padding bits");
        for bad in [
            "Zm8=Zm9v",
            "Zm9vZm8=Zm9v",
            "Zm9v====",
            "Zm9*Zm9v",
            "Zm9vZm9\u{e9}",
            "Zm9vZm9",
        ] {
            assert!(base64_decode(bad).is_none(), "{bad}");
        }
        assert_eq!(
            base64_decode("Zm9vYmFyZm8=").as_deref(),
            Some(&b"foobarfo"[..])
        );
        assert!(
            base64_decode("Zm8").is_none()
                && base64_decode("Zm 8=").is_none()
                && base64_decode("Z===").is_none()
        );
        assert!(
            base64_decode("Zm8=Zm8=").is_none(),
            "padding only at the end"
        );
    }
}
