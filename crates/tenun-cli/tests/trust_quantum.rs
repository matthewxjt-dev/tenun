//! Agents that sign with OpenSSH's combined ML-DSA-44 + Ed25519 key.

mod trust_common;

use trust_common::*;

const PUB: &str = include_str!("fixtures/openssh-combined/key.pub");

/// Can this machine's ssh-keygen make combined keys (OpenSSH 10.5)?
fn supported(e: &Env) -> bool {
    let k = e.path("probe");
    let ks = k.display().to_string();
    let o = e.run(
        &e.repo,
        "ssh-keygen",
        &["-q", "-t", "mldsa44-ed25519", "-N", "", "-f", &ks],
        None,
    );
    if !o.status.success() {
        eprintln!("skipped: this ssh-keygen has no mldsa44-ed25519");
    }
    o.status.success()
}

#[test]
fn a_quantum_resistant_agent_is_held_to_its_folder() {
    let e = Env::new();
    if !supported(&e) {
        return;
    }
    e.init_trust();
    let wt = e.agent("claude #1", "api/", &["--quantum-resistant"]);
    let (ok, err) = e.commit(&wt, "api/routes.py", "a = 1\n", &[]);
    assert!(ok, "{err}");
    let raw = e.git(&wt, &["cat-file", "commit", "HEAD"]);
    assert!(raw.len() > 4000, "signed with the long signature");
    // Plain Git agrees, with no Tenun.
    assert!(e.git(&wt, &["log", "-1", "--format=%G?"]).starts_with('G'));
    let (ok, err) = e.commit(&wt, "billing/charge.py", "b = 1\n", &[]);
    assert!(!ok && err.contains("claude #1"), "{err}");
    e.git(&wt, &["commit", "-q", "--no-verify", "-m", "out of scope"]);
    let (code, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(code, 1);
    assert_eq!(statuses(&j), ["ok", "refused"], "{j}");
    // Revoking it works like any other agent.
    e.tenun(&e.repo, &["revoke", "claude #1", "--keep-none"]);
    let (_, j) = e.verify(&wt, "main..HEAD", &[]);
    assert_eq!(statuses(&j), ["refused", "refused"], "{j}");
}

/// The Ed25519 half on its own must never count as the combined key.
#[test]
fn the_ordinary_half_alone_is_not_the_agent() {
    use base64::Engine as _;
    use tenun_cli::trust::sshkey;
    let id = sshkey::parse_public(PUB).unwrap();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(PUB.split_whitespace().nth(1).unwrap())
        .unwrap();
    let half: [u8; 32] = blob[blob.len() - 32..].try_into().unwrap();
    assert_ne!(id, half);
    assert!(sshkey::is_combined(&id) && !sshkey::is_combined(&half));
    // Relabelled as an ordinary key it is refused outright.
    let relabelled = PUB.replacen("ssh-mldsa44-ed25519@openssh.com", "ssh-ed25519", 1);
    assert!(sshkey::parse_public(&relabelled).is_err());
}

#[test]
fn a_root_must_be_an_ordinary_key_for_now() {
    let e = Env::new();
    e.init_trust();
    let f = e.repo.join(".tenun-trust.json");
    let mut j: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
    j["roots"][0]["key"] = PUB.trim().into();
    let e = tenun_cli::trust::store::TrustConfig::parse(j.to_string().as_bytes()).unwrap_err();
    assert!(e.to_string().contains("must be an ssh-ed25519 key"), "{e}");
}
