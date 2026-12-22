//! OpenSSH formats for agent keys, so ordinary Git can sign commits with them
//! (`gpg.format=ssh`) and anyone can check them with `git log --show-signature`
//! and no Tenun binary.
//!
//! * Private keys: the unencrypted `openssh-key-v1` file `ssh-keygen` reads.
//! * Public keys: `ssh-ed25519 AAAA… comment` lines (also `allowed_signers`).
//! * Signatures: the SSHSIG format (`ssh-keygen -Y sign`, PROTOCOL.sshsig),
//!   which Git stores in a commit's `gpgsig` header. [`verify_sshsig`] checks
//!   one strictly, in Rust, so `tenun verify` does not depend on ssh-keygen.
//!
//! Two key types are supported: Ed25519, and OpenSSH's combined
//! `ssh-mldsa44-ed25519@openssh.com` (OpenSSH 10.5 makes them), whose
//! signatures hold an ML-DSA-44 and an Ed25519 signature that must both
//! verify. Forging one takes breaking both, so it holds against a quantum
//! computer, and a flaw in the newer algorithm leaves today's protection.

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::Digest;

use crate::{bail, Result};

pub type Key = [u8; 32];

const KEY_TYPE: &str = "ssh-ed25519";
/// ML-DSA-44 plus Ed25519 (draft-miller-sshm-mldsa44-ed25519-composite-sigs).
const COMBINED_TYPE: &str = "ssh-mldsa44-ed25519@openssh.com";
const MLDSA_PK: usize = 1312;
const MLDSA_SIG: usize = 2420;
const COMBINED_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const COMBINED_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const PRIV_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PRIV_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SIG_END: &str = "-----END SSH SIGNATURE-----";
/// The namespace Git uses for commit and tag signatures.
pub const GIT_NAMESPACE: &str = "git";

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

// ---------------------------------------------------------------- wire helpers

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

struct Rd<'a> {
    b: &'a [u8],
}

impl<'a> Rd<'a> {
    fn u32(&mut self) -> Result<u32> {
        if self.b.len() < 4 {
            bail!("truncated SSH data");
        }
        let (h, t) = self.b.split_at(4);
        self.b = t;
        Ok(u32::from_be_bytes(h.try_into().unwrap()))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            bail!("truncated SSH data");
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// The SSH wire encoding of an Ed25519 public key.
pub fn public_blob(pk: &Key) -> Vec<u8> {
    let mut b = Vec::with_capacity(51);
    put_str(&mut b, KEY_TYPE.as_bytes());
    put_str(&mut b, pk);
    b
}

/// A public key as it appears on the wire.
enum Public<'a> {
    Ed25519(Key),
    Combined {
        mldsa: &'a [u8; MLDSA_PK],
        ed25519: Key,
        id: Key,
    },
}

impl Public<'_> {
    /// The 32 bytes grants name the key by.
    fn id(&self) -> Key {
        match self {
            Public::Ed25519(k) => *k,
            Public::Combined { id, .. } => *id,
        }
    }

    /// The key itself, where only Ed25519 will do.
    fn ed25519(&self) -> Result<Key> {
        match self {
            Public::Ed25519(k) => Ok(*k),
            Public::Combined { .. } => {
                bail!("not an ssh-ed25519 key (Tenun signs its own records with Ed25519)")
            }
        }
    }
}

fn parse_public_blob(blob: &[u8]) -> Result<Public<'_>> {
    let mut r = Rd { b: blob };
    let ty = r.string()?;
    if ty != KEY_TYPE.as_bytes() && ty != COMBINED_TYPE.as_bytes() {
        bail!("unsupported SSH key type (Tenun takes {KEY_TYPE} and {COMBINED_TYPE})");
    }
    let pk = r.string()?;
    if !r.b.is_empty() {
        bail!("trailing bytes after the public key");
    }
    if ty == KEY_TYPE.as_bytes() {
        return pk
            .try_into()
            .map(Public::Ed25519)
            .map_err(|_| crate::Error("bad ssh-ed25519 key length".into()));
    }
    if pk.len() != MLDSA_PK + 32 {
        bail!("bad {COMBINED_TYPE} key length");
    }
    let (m, e) = pk.split_at(MLDSA_PK);
    Ok(Public::Combined {
        mldsa: m.try_into().unwrap(),
        ed25519: e.try_into().unwrap(),
        id: combined_id(pk),
    })
}

/// The 32-byte id of a combined key: a hash of the whole key that is **not** a
/// valid Ed25519 public key. Otherwise about half of all ids would also be
/// some Ed25519 key, and whoever could compute its private key (what a quantum
/// computer does) could sign as this agent with a plain Ed25519 signature.
fn combined_id(pk: &[u8]) -> Key {
    for n in 0u32.. {
        let mut h = sha2::Sha256::new();
        h.update(b"tenun/combined-key-id/v1\0");
        h.update(n.to_be_bytes());
        h.update(pk);
        let id: Key = h.finalize().into();
        if is_combined(&id) {
            return id;
        }
    }
    unreachable!("half of all hashes qualify")
}

/// Is `id` a combined key's id rather than an Ed25519 key?
pub fn is_combined(id: &Key) -> bool {
    VerifyingKey::from_bytes(id).is_err()
}

// ---------------------------------------------------------------- public keys

/// `ssh-ed25519 AAAA… comment` (no comment when it is empty).
pub fn public_line(pk: &Key, comment: &str) -> String {
    let s = format!("{KEY_TYPE} {}", b64().encode(public_blob(pk)));
    let c = comment.trim();
    if c.is_empty() {
        s
    } else {
        format!("{s} {}", c.replace(['\n', '\r'], " "))
    }
}

/// A public key given as `ssh-ed25519 AAAA… [comment]`, a combined key in the
/// same form (its id is returned), or 64 hex characters.
pub fn parse_public(s: &str) -> Result<Key> {
    let s = s.trim();
    let ty = s.split_whitespace().next().unwrap_or("");
    if ty == KEY_TYPE || ty == COMBINED_TYPE {
        let b = s.split_whitespace().nth(1).unwrap_or("");
        let blob = b64()
            .decode(b)
            .map_err(|_| crate::Error(format!("bad base64 in {ty} key")))?;
        let key = parse_public_blob(&blob)?;
        if (ty == KEY_TYPE) != matches!(key, Public::Ed25519(_)) {
            bail!("the key is not the {ty} key it says it is");
        }
        return Ok(key.id());
    }
    crate::perms::parse_key(s)
}

/// SHA256 fingerprint as `ssh-keygen -l` prints it (`SHA256:…`). For a
/// combined key, whose public key the id doesn't hold, the id itself.
pub fn fingerprint(pk: &Key) -> String {
    if is_combined(pk) {
        return format!("TENUN-ID:{}", tenun_core::hash::hex(pk));
    }
    let d = sha2::Sha256::digest(public_blob(pk));
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(d)
    )
}

// ---------------------------------------------------------------- private keys

/// The unencrypted OpenSSH private key file for `seed` (what `ssh-keygen -t
/// ed25519 -N ''` writes). `check` is the random check word; any value works.
/// Used for agent keys, which Git must use unattended.
pub fn private_file(seed: &[u8; 32], comment: &str, check: u32) -> String {
    build_private(seed, comment, check, None)
}

/// bcrypt-pbkdf rounds for new encrypted keys: 4x ssh-keygen's default of 16,
/// to slow offline guessing by an agent that copies the file (finding R2-L1).
pub const KDF_ROUNDS: u32 = 64;

/// A passphrase-protected OpenSSH private key file (`aes256-ctr`, `bcrypt`
/// KDF), byte-compatible with `ssh-keygen -N <passphrase>`. Used for root keys,
/// so a process running as the same user (an agent's shell) cannot sign with
/// the file without the passphrase.
pub fn private_file_encrypted(
    seed: &[u8; 32],
    comment: &str,
    check: u32,
    passphrase: &str,
    salt: &[u8; 16],
) -> String {
    build_private(seed, comment, check, Some((passphrase, salt, KDF_ROUNDS)))
}

fn kdf(passphrase: &str, salt: &[u8], rounds: u32) -> Result<zeroize::Zeroizing<[u8; 48]>> {
    let mut out = zeroize::Zeroizing::new([0u8; 48]);
    bcrypt_pbkdf::bcrypt_pbkdf(passphrase.as_bytes(), salt, rounds, &mut out[..])
        .map_err(|_| crate::Error("bad key-derivation parameters".into()))?;
    Ok(out)
}

fn aes_ctr(key_iv: &[u8; 48], buf: &mut [u8]) -> Result<()> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
    let mut c = Aes256Ctr::new_from_slices(&key_iv[..32], &key_iv[32..])
        .map_err(|_| crate::Error("bad cipher parameters".into()))?;
    c.apply_keystream(buf);
    Ok(())
}

fn build_private(
    seed: &[u8; 32],
    comment: &str,
    check: u32,
    enc: Option<(&str, &[u8; 16], u32)>,
) -> String {
    let sk = SigningKey::from_bytes(seed);
    let pk = sk.verifying_key().to_bytes();
    let mut sec = Vec::new();
    put_u32(&mut sec, check);
    put_u32(&mut sec, check);
    put_str(&mut sec, KEY_TYPE.as_bytes());
    put_str(&mut sec, &pk);
    let mut both = zeroize::Zeroizing::new(seed.to_vec());
    both.extend_from_slice(&pk);
    put_str(&mut sec, &both);
    put_str(&mut sec, comment.as_bytes());
    let block = if enc.is_some() { 16 } else { 8 };
    let mut pad = 1u8;
    while !sec.len().is_multiple_of(block) {
        sec.push(pad);
        pad += 1;
    }
    let mut b = b"openssh-key-v1\0".to_vec();
    match enc {
        None => {
            put_str(&mut b, b"none");
            put_str(&mut b, b"none");
            put_str(&mut b, b"");
        }
        Some((pass, salt, rounds)) => {
            put_str(&mut b, b"aes256-ctr");
            put_str(&mut b, b"bcrypt");
            let mut opts = Vec::new();
            put_str(&mut opts, salt);
            put_u32(&mut opts, rounds);
            put_str(&mut b, &opts);
            let ki = kdf(pass, salt, rounds).expect("fixed parameters are valid");
            aes_ctr(&ki, &mut sec).expect("fixed sizes");
        }
    }
    put_u32(&mut b, 1);
    put_str(&mut b, &public_blob(&pk));
    put_str(&mut b, &sec);
    let enc = b64().encode(&b);
    let mut out = String::from(PRIV_BEGIN);
    out.push('\n');
    for chunk in enc.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(PRIV_END);
    out.push('\n');
    out
}

fn decode_private(text: &str) -> Result<Vec<u8>> {
    let body: String = text
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != PRIV_BEGIN)
        .skip(1)
        .take_while(|l| *l != PRIV_END)
        .collect();
    let b = b64()
        .decode(body.as_bytes())
        .map_err(|_| crate::Error("not an OpenSSH private key file".into()))?;
    if !b.starts_with(b"openssh-key-v1\0") {
        bail!("not an OpenSSH private key file");
    }
    Ok(b)
}

/// Is this OpenSSH private key file passphrase-protected?
pub fn is_encrypted(text: &str) -> bool {
    decode_private(text)
        .ok()
        .and_then(|b| {
            let mut r = Rd { b: &b[15..] };
            r.string().ok().map(|c| c != b"none")
        })
        .unwrap_or(false)
}

/// The public key of an OpenSSH private key file (readable without the passphrase).
pub fn private_file_public(text: &str) -> Result<Key> {
    let b = decode_private(text)?;
    let mut r = Rd { b: &b[15..] };
    r.string()?;
    r.string()?;
    r.string()?;
    if r.u32()? != 1 {
        bail!("key files with several keys are not supported");
    }
    parse_public_blob(r.string()?)?.ed25519()
}

/// The Ed25519 seed in an unencrypted OpenSSH private key file.
pub fn parse_private_file(text: &str) -> Result<[u8; 32]> {
    parse_private_file_with(text, None)
}

/// The Ed25519 seed in an OpenSSH private key file, decrypting it with
/// `passphrase` when it is protected (`aes256-ctr` + `bcrypt`).
pub fn parse_private_file_with(text: &str, passphrase: Option<&str>) -> Result<[u8; 32]> {
    let b = decode_private(text)?;
    let mut r = Rd { b: &b[15..] };
    let cipher = r.string()?.to_vec();
    let kdfname = r.string()?.to_vec();
    let kdfopts = r.string()?.to_vec();
    if r.u32()? != 1 {
        bail!("key files with several keys are not supported");
    }
    let pk = parse_public_blob(r.string()?)?.ed25519()?;
    let mut secret = zeroize::Zeroizing::new(r.string()?.to_vec());
    match (cipher.as_slice(), passphrase) {
        (b"none", _) => {}
        (b"aes256-ctr", Some(pass)) => {
            if kdfname != b"bcrypt" {
                bail!("unsupported key derivation in the key file");
            }
            let mut o = Rd { b: &kdfopts };
            let salt = o.string()?.to_vec();
            let rounds = o.u32()?;
            if !(1..=1000).contains(&rounds) {
                bail!("unsupported key-derivation rounds in the key file");
            }
            aes_ctr(&*kdf(pass, &salt, rounds)?, &mut secret)?;
        }
        (b"aes256-ctr", None) => bail!("the key file is passphrase-protected"),
        _ => bail!(
            "unsupported key file cipher `{}` (use ssh-keygen's default, aes256-ctr)",
            String::from_utf8_lossy(&cipher)
        ),
    }
    let mut s = Rd { b: &secret };
    if s.u32()? != s.u32()? {
        if passphrase.is_some() {
            bail!("wrong passphrase");
        }
        bail!("corrupt private key (check words differ)");
    }
    if s.string()? != KEY_TYPE.as_bytes() {
        bail!("not an ssh-ed25519 key (Tenun keys are Ed25519)");
    }
    let pk2 = s.string()?;
    let both = s.string()?;
    if both.len() != 64 || pk2 != pk || both[32..] != pk {
        bail!("corrupt ssh-ed25519 private key");
    }
    let seed: [u8; 32] = both[..32].try_into().unwrap();
    if SigningKey::from_bytes(&seed).verifying_key().to_bytes() != pk {
        bail!("corrupt ssh-ed25519 private key (seed does not match)");
    }
    Ok(seed)
}

// ---------------------------------------------------------------- SSHSIG

fn signed_data(namespace: &str, hash_alg: &str, msg: &[u8]) -> Result<Vec<u8>> {
    let h: Vec<u8> = match hash_alg {
        "sha512" => sha2::Sha512::digest(msg).to_vec(),
        "sha256" => sha2::Sha256::digest(msg).to_vec(),
        _ => bail!("unsupported SSH signature hash `{hash_alg}`"),
    };
    let mut d = b"SSHSIG".to_vec();
    put_str(&mut d, namespace.as_bytes());
    put_str(&mut d, b"");
    put_str(&mut d, hash_alg.as_bytes());
    put_str(&mut d, &h);
    Ok(d)
}

/// An armored SSHSIG signature over `msg` (sha512), as `ssh-keygen -Y sign`
/// makes it. Tenun itself lets Git and ssh-keygen sign commits; this is for
/// tests and for signing Tenun's own records.
pub fn sign_sshsig(seed: &[u8; 32], namespace: &str, msg: &[u8]) -> String {
    let sk = SigningKey::from_bytes(seed);
    let pk = sk.verifying_key().to_bytes();
    let data = signed_data(namespace, "sha512", msg).expect("sha512 is supported");
    let sig = sk.sign(&data).to_bytes();
    let mut sb = Vec::new();
    put_str(&mut sb, KEY_TYPE.as_bytes());
    put_str(&mut sb, &sig);
    let mut b = b"SSHSIG".to_vec();
    put_u32(&mut b, 1);
    put_str(&mut b, &public_blob(&pk));
    put_str(&mut b, namespace.as_bytes());
    put_str(&mut b, b"");
    put_str(&mut b, b"sha512");
    put_str(&mut b, &sb);
    let enc = b64().encode(&b);
    let mut out = String::from(SIG_BEGIN);
    out.push('\n');
    for chunk in enc.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(SIG_END);
    out
}

/// Is `armored` an SSH signature (as opposed to PGP or X.509)?
pub fn is_sshsig(armored: &str) -> bool {
    armored.trim_start().starts_with(SIG_BEGIN)
}

/// Check an armored SSHSIG over `msg` in `namespace`. Returns the signer's
/// key id. Strict: weak keys, non-canonical signatures, other key types,
/// other namespaces and trailing data are all refused.
pub fn verify_sshsig(armored: &str, namespace: &str, msg: &[u8]) -> Result<Key> {
    let t = armored.trim();
    let Some(inner) = t
        .strip_prefix(SIG_BEGIN)
        .and_then(|x| x.strip_suffix(SIG_END))
    else {
        bail!("not an SSH signature");
    };
    let body: String = inner.split_whitespace().collect();
    let b = b64()
        .decode(body.as_bytes())
        .map_err(|_| crate::Error("bad base64 in SSH signature".into()))?;
    let Some(rest) = b.strip_prefix(b"SSHSIG") else {
        bail!("not an SSHSIG signature");
    };
    let mut r = Rd { b: rest };
    if r.u32()? != 1 {
        bail!("unsupported SSHSIG version");
    }
    let public = parse_public_blob(r.string()?)?;
    let ns = r.string()?;
    if ns != namespace.as_bytes() {
        bail!(
            "signature namespace is `{}`, expected `{namespace}`",
            String::from_utf8_lossy(ns)
        );
    }
    let _reserved = r.string()?;
    let alg = std::str::from_utf8(r.string()?)
        .map_err(|_| crate::Error("bad hash name in SSH signature".into()))?
        .to_string();
    let mut s = Rd { b: r.string()? };
    if !r.b.is_empty() {
        bail!("trailing bytes after the SSH signature");
    }
    let want = match &public {
        Public::Ed25519(_) => KEY_TYPE,
        Public::Combined { .. } => COMBINED_TYPE,
    };
    if s.string()? != want.as_bytes() {
        bail!("SSH signature is not {want}, the type of its key");
    }
    let sig = s.string()?;
    if !s.b.is_empty() {
        bail!("trailing bytes in the SSH signature blob");
    }
    let data = signed_data(namespace, &alg, msg)?;
    match &public {
        Public::Ed25519(pk) => check_ed25519(pk, &data, sig)?,
        Public::Combined { mldsa, ed25519, .. } => {
            if sig.len() != MLDSA_SIG + 64 {
                bail!("bad {COMBINED_TYPE} signature length");
            }
            let (m, e) = sig.split_at(MLDSA_SIG);
            let mut rep = COMBINED_PREFIX.to_vec();
            rep.extend_from_slice(COMBINED_LABEL);
            rep.push(0); // empty context
            rep.extend_from_slice(&sha2::Sha512::digest(&data));
            // Both halves, always.
            check_ed25519(ed25519, &rep, e)?;
            check_mldsa44(mldsa, &rep, m)?;
        }
    }
    Ok(public.id())
}

const MISMATCH: &str = "signature does not match the commit";

fn check_ed25519(pk: &Key, data: &[u8], sig: &[u8]) -> Result<()> {
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| crate::Error("bad ssh-ed25519 signature length".into()))?;
    let vk = VerifyingKey::from_bytes(pk)
        .map_err(|_| crate::Error("invalid Ed25519 public key".into()))?;
    if vk.is_weak() {
        bail!("weak Ed25519 public key");
    }
    vk.verify_strict(data, &Signature::from_bytes(&sig))
        .map_err(|_| crate::Error(MISMATCH.into()))
}

fn check_mldsa44(pk: &[u8; MLDSA_PK], data: &[u8], sig: &[u8]) -> Result<()> {
    let pk = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(&pk[..])
        .map_err(|_| crate::Error("bad ML-DSA key length".into()))?;
    let sig = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(sig)
        .map_err(|_| crate::Error("malformed ML-DSA signature".into()))?;
    if !ml_dsa::VerifyingKey::decode(&pk).verify_with_context(data, COMBINED_LABEL, &sig) {
        bail!("{MISMATCH}");
    }
    Ok(())
}

/// Make a combined key pair at `path` (and `path.pub`) with `ssh-keygen`,
/// which writes the private key 0600. Returns its id.
pub fn generate_combined(path: &std::path::Path, comment: &str) -> Result<Key> {
    let o = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "mldsa44-ed25519", "-N", "", "-C"])
        .arg(comment.replace(['\n', '\r'], " "))
        .arg("-f")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| crate::Error(format!("cannot run ssh-keygen: {e}")))?;
    if !o.status.success() {
        bail!(
            "this ssh-keygen can't make quantum-resistant keys (OpenSSH 10.5 can; see `ssh -V`): {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    parse_public(&std::fs::read_to_string(crate::trust::agent::pub_path(
        path,
    ))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    const PUB: &str = include_str!("../../tests/fixtures/openssh-combined/key.pub");
    const SIG: &str = include_str!("../../tests/fixtures/openssh-combined/message.sig");
    const MSG: &[u8] = include_bytes!("../../tests/fixtures/openssh-combined/message");

    fn armor(b: &[u8]) -> String {
        format!("{SIG_BEGIN}\n{}\n{SIG_END}", b64().encode(b))
    }

    fn raw(sig: &str) -> Vec<u8> {
        let s: String = sig.lines().filter(|l| !l.starts_with("-----")).collect();
        b64().decode(s).unwrap()
    }

    #[test]
    fn a_combined_signature_made_by_openssh_verifies() {
        let id = verify_sshsig(SIG, "git", MSG).unwrap();
        assert_eq!(id, parse_public(PUB).unwrap());
        assert!(is_combined(&id));
        assert!(verify_sshsig(SIG, "git", b"other").is_err());
        assert!(verify_sshsig(SIG, "file", MSG).is_err());
    }

    #[test]
    fn both_halves_of_a_combined_signature_must_hold() {
        let good = raw(SIG);
        let n = good.len();
        // The Ed25519 half is the last 64 bytes; the ML-DSA half is before it.
        for at in [n - 1, n - 64, n - 65, n - 64 - MLDSA_SIG, n - 64 - 1200] {
            let mut b = good.clone();
            b[at] ^= 1;
            assert!(verify_sshsig(&armor(&b), "git", MSG).is_err(), "byte {at}");
        }
        assert!(verify_sshsig(&armor(&good), "git", MSG).is_ok());
        // A change in either half of the public key.
        for at in [60, 60 + MLDSA_PK] {
            let mut b = good.clone();
            b[at] ^= 1;
            assert!(
                verify_sshsig(&armor(&b), "git", MSG).is_err(),
                "key byte {at}"
            );
        }
    }

    #[test]
    fn a_combined_keys_id_is_never_an_ed25519_key() {
        for n in 0..64u8 {
            let id = combined_id(&[n; MLDSA_PK + 32]);
            assert!(VerifyingKey::from_bytes(&id).is_err());
            // And an ordinary key is never taken for a combined one.
            assert!(!is_combined(
                &SigningKey::from_bytes(&seed(n)).verifying_key().to_bytes()
            ));
        }
    }

    #[test]
    fn private_file_round_trips() {
        let f = private_file(&seed(7), "claude #3", 0x01020304);
        assert!(f.starts_with(PRIV_BEGIN));
        assert_eq!(parse_private_file(&f).unwrap(), seed(7));
    }

    #[test]
    fn public_line_round_trips_and_hex_works() {
        let pk = SigningKey::from_bytes(&seed(9)).verifying_key().to_bytes();
        let l = public_line(&pk, "agent x");
        assert!(l.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
        assert_eq!(parse_public(&l).unwrap(), pk);
        assert_eq!(parse_public(&tenun_core::hash::hex(&pk)).unwrap(), pk);
        assert!(fingerprint(&pk).starts_with("SHA256:"));
    }

    #[test]
    fn sshsig_sign_verify_and_refusals() {
        let msg = b"tree abc\nauthor x\n\nhello\n";
        let s = sign_sshsig(&seed(3), "git", msg);
        let pk = SigningKey::from_bytes(&seed(3)).verifying_key().to_bytes();
        assert_eq!(verify_sshsig(&s, "git", msg).unwrap(), pk);
        // other message, other namespace
        assert!(verify_sshsig(&s, "git", b"tree abd").is_err());
        assert!(verify_sshsig(&s, "file", msg).is_err());
        // not armored / garbage
        assert!(verify_sshsig("-----BEGIN PGP SIGNATURE-----", "git", msg).is_err());
        let broken = s.replacen('A', "B", 3);
        assert!(verify_sshsig(&broken, "git", msg).is_err());
    }

    #[test]
    fn encrypted_keys_round_trip_and_wrong_passphrase_fails() {
        let f = private_file_encrypted(&seed(4), "root", 7, "correct horse", &[9u8; 16]);
        assert!(is_encrypted(&f));
        assert!(parse_private_file(&f).is_err());
        assert_eq!(
            parse_private_file_with(&f, Some("correct horse")).unwrap(),
            seed(4)
        );
        let e = parse_private_file_with(&f, Some("wrong")).unwrap_err();
        assert!(e.0.contains("wrong passphrase"), "{e}");
        let pk = SigningKey::from_bytes(&seed(4)).verifying_key().to_bytes();
        assert_eq!(private_file_public(&f).unwrap(), pk);
    }

    #[test]
    fn encrypted_key_is_refused_with_a_reason() {
        // Rewrite the cipher name to something other than "none".
        let f = private_file(&seed(1), "", 1);
        let body: String = f.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut b = b64().decode(body).unwrap();
        let pos = b"openssh-key-v1\0".len() + 4;
        b[pos..pos + 4].copy_from_slice(b"aes!");
        let f2 = format!("{PRIV_BEGIN}\n{}\n{PRIV_END}\n", b64().encode(&b));
        let e = parse_private_file(&f2).unwrap_err();
        assert!(e.0.contains("cipher") || e.0.contains("passphrase"), "{e}");
    }
}

#[cfg(test)]
mod openssh_compat {
    use super::*;

    fn ssh_keygen(args: &[&str]) -> Option<std::process::Output> {
        std::process::Command::new("ssh-keygen")
            .args(args)
            .output()
            .ok()
    }

    /// Keys we encrypt open in ssh-keygen, and keys ssh-keygen encrypts open here.
    #[test]
    fn encrypted_keys_interoperate_with_ssh_keygen() {
        let dir = std::env::temp_dir().join(format!("tenun-sshkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ours = dir.join("ours");
        std::fs::write(
            &ours,
            private_file_encrypted(&[5u8; 32], "c", 1, "pw pw pw", &[3u8; 16]),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let Some(o) = ssh_keygen(&["-y", "-P", "pw pw pw", "-f", ours.to_str().unwrap()]) else {
            return; // no ssh-keygen here
        };
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let pk = SigningKey::from_bytes(&[5u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            parse_public(&String::from_utf8_lossy(&o.stdout)).unwrap(),
            pk
        );
        let theirs = dir.join("theirs");
        let o = ssh_keygen(&[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "pass phrase",
            "-f",
            theirs.to_str().unwrap(),
        ])
        .unwrap();
        assert!(o.status.success());
        let text = std::fs::read_to_string(&theirs).unwrap();
        let seed = parse_private_file_with(&text, Some("pass phrase")).unwrap();
        let pubtext = std::fs::read_to_string(dir.join("theirs.pub")).unwrap();
        assert_eq!(parse_public(&pubtext).unwrap(), Keypair_public(&seed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(non_snake_case)]
    fn Keypair_public(seed: &[u8; 32]) -> Key {
        SigningKey::from_bytes(seed).verifying_key().to_bytes()
    }
}
