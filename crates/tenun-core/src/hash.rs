//! Self-describing content hashes (multihash framing).
//!
//! Every hash carries its algorithm code, so stores holding several algorithms
//! coexist and a future migration never has to rewrite history.

use std::fmt;

/// Multicodec code for BLAKE3 (default).
pub const BLAKE3: u8 = 0x1e;
/// Multicodec code for SHA2-256 (reserved for archival / FIPS seals; not yet wired).
pub const SHA2_256: u8 = 0x12;

/// A 32-byte digest tagged with its algorithm.
///
/// Field order matters: `Ord` sorts by digest first, which gives the uniformly
/// distributed key space that range-based set reconciliation relies on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash {
    pub digest: [u8; 32],
    pub alg: u8,
}

impl Hash {
    pub const ZERO: Hash = Hash {
        digest: [0; 32],
        alg: BLAKE3,
    };

    #[inline]
    pub fn of(bytes: &[u8]) -> Hash {
        Hash {
            digest: *blake3::hash(bytes).as_bytes(),
            alg: BLAKE3,
        }
    }

    /// Hash with a domain-separation context, so different object kinds never collide.
    #[inline]
    pub fn keyed(context: &str, bytes: &[u8]) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(context);
        h.update(bytes);
        Hash {
            digest: *h.finalize().as_bytes(),
            alg: BLAKE3,
        }
    }

    /// Multihash wire form: `code || len || digest`.
    pub fn to_multihash(&self) -> [u8; 34] {
        let mut out = [0u8; 34];
        out[0] = self.alg;
        out[1] = 32;
        out[2..].copy_from_slice(&self.digest);
        out
    }

    pub fn short(&self) -> String {
        hex(&self.digest[..6])
    }

    pub fn to_hex(&self) -> String {
        format!("{:02x}{}", self.alg, hex(&self.digest))
    }

    pub fn from_hex(s: &str) -> Option<Hash> {
        if s.len() != 66 {
            return None;
        }
        let b = unhex(s)?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&b[1..]);
        Some(Hash { digest, alg: b[0] })
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.short())
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short())
    }
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
