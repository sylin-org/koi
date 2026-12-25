//! Pure sans-I/O OpenSSH `SSHSIG` v1 verifier for hardware-backed operator
//! co-signatures (`ssh-ed25519` and FIDO2 `sk-ssh-ed25519@openssh.com`).
//!
//! Implements OpenSSH `PROTOCOL.sshsig` (hash algorithm `sha512`) so operators
//! can cryptographically sign exact `(roster_hash, proposal_hash)` bytes with
//! a YubiKey, SoloKey, Titan, or SSH agent key via:
//!
//! ```text
//! ssh-keygen -Y sign -f ~/.ssh/id_ed25519_sk -n koi-operator-approval-v1
//! ```
//!
//! For FIDO2 `sk-ssh-ed25519@openssh.com` keys, verification enforces the
//! physical user-presence (UP, `0x01`) flag before accepting the signature.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;

/// Canonical SSHSIG namespace for Koi operator proposal co-signatures.
pub const SSHSIG_APPROVAL_NAMESPACE: &str = "koi-operator-approval-v1";

/// FIDO2 user-presence bit required on `sk-ssh-ed25519@openssh.com` signatures.
pub const FIDO_FLAG_USER_PRESENCE: u8 = 0x01;

const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;
const BEGIN_ARMOR: &str = "-----BEGIN SSH SIGNATURE-----";
const END_ARMOR: &str = "-----END SSH SIGNATURE-----";

/// Errors raised when parsing or verifying an OpenSSH `SSHSIG` v1 blob.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SshSigError {
    #[error("invalid SSHSIG armor or base64 encoding")]
    InvalidEncoding,
    #[error("truncated or malformed SSHSIG binary payload")]
    MalformedPayload,
    #[error("unsupported SSHSIG version or magic header")]
    UnsupportedVersion,
    #[error("unsupported key or hash algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("SSHSIG namespace mismatch")]
    NamespaceMismatch,
    #[error("SSHSIG signer public key does not match enrolled approver key")]
    KeyMismatch,
    #[error("FIDO2 hardware key user-presence touch flag was not set")]
    MissingUserPresence,
    #[error("SSHSIG cryptographic signature verification failed")]
    VerificationFailed,
}

/// Parsed OpenSSH public key eligible for hardware operator approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverPublicKey {
    Ed25519 { raw: [u8; 32] },
    SkEd25519 { raw: [u8; 32], application: String },
}

/// Verified metadata extracted from a valid `SSHSIG` v1 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSshSig {
    pub algorithm: String,
    pub namespace: String,
    pub fido_flags: Option<u8>,
    pub fido_counter: Option<u32>,
}

/// Parses an authorized_keys-format `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` public key line.
pub fn parse_approver_public_key(line: &str) -> Result<ApproverPublicKey, SshSigError> {
    let mut parts = line.split_whitespace();
    let kind = parts.next().ok_or(SshSigError::InvalidEncoding)?;
    let b64 = parts.next().ok_or(SshSigError::InvalidEncoding)?;
    let blob = STANDARD
        .decode(b64)
        .map_err(|_| SshSigError::InvalidEncoding)?;
    let parsed = parse_pubkey_blob(&blob)?;
    match (&parsed, kind) {
        (ApproverPublicKey::Ed25519 { .. }, "ssh-ed25519")
        | (ApproverPublicKey::SkEd25519 { .. }, "sk-ssh-ed25519@openssh.com") => Ok(parsed),
        _ => Err(SshSigError::UnsupportedAlgorithm(kind.to_owned())),
    }
}

/// Verifies an OpenSSH PEM-armored `SSHSIG` v1 signature over `message` against
/// `expected_key` and `expected_namespace`.
pub fn verify_sshsig(
    armored_sig: &str,
    message: &[u8],
    expected_key: &ApproverPublicKey,
    expected_namespace: &str,
) -> Result<VerifiedSshSig, SshSigError> {
    let blob = decode_armor(armored_sig)?;
    let mut r = Reader::new(&blob);

    let magic = r.take(6)?;
    if magic != SSHSIG_MAGIC {
        return Err(SshSigError::UnsupportedVersion);
    }
    let version = r.read_u32()?;
    if version != SSHSIG_VERSION {
        return Err(SshSigError::UnsupportedVersion);
    }

    let pubkey_blob = r.read_bytes()?;
    let signer_key = parse_pubkey_blob(pubkey_blob)?;
    if &signer_key != expected_key {
        return Err(SshSigError::KeyMismatch);
    }

    let namespace = r.read_string()?;
    if namespace != expected_namespace {
        return Err(SshSigError::NamespaceMismatch);
    }
    let reserved = r.read_bytes()?;
    let hash_alg = r.read_string()?;
    if hash_alg != "sha512" {
        return Err(SshSigError::UnsupportedAlgorithm(hash_alg.to_owned()));
    }
    let sig_blob = r.read_bytes()?;
    if !r.is_empty() {
        return Err(SshSigError::MalformedPayload);
    }

    // Reconstruct the exact SSHSIG signed payload per PROTOCOL.sshsig:
    //   "SSHSIG" || string(namespace) || string(reserved) || string("sha512") || string(SHA-512(message))
    let msg_hash = Sha512::digest(message);
    let mut signed_data =
        Vec::with_capacity(6 + 4 + namespace.len() + 4 + reserved.len() + 4 + 6 + 4 + 64);
    signed_data.extend_from_slice(SSHSIG_MAGIC);
    write_bytes(&mut signed_data, namespace.as_bytes());
    write_bytes(&mut signed_data, reserved);
    write_bytes(&mut signed_data, b"sha512");
    write_bytes(&mut signed_data, &msg_hash);

    let mut sr = Reader::new(sig_blob);
    let sig_alg = sr.read_string()?;
    let raw_sig = sr.read_bytes()?;

    match (&signer_key, sig_alg) {
        (ApproverPublicKey::Ed25519 { raw }, "ssh-ed25519") => {
            if !sr.is_empty() || raw_sig.len() != 64 {
                return Err(SshSigError::MalformedPayload);
            }
            UnparsedPublicKey::new(&ED25519, raw)
                .verify(&signed_data, raw_sig)
                .map_err(|_| SshSigError::VerificationFailed)?;
            Ok(VerifiedSshSig {
                algorithm: "ssh-ed25519".to_owned(),
                namespace: namespace.to_owned(),
                fido_flags: None,
                fido_counter: None,
            })
        }
        (ApproverPublicKey::SkEd25519 { raw, application }, "sk-ssh-ed25519@openssh.com") => {
            if raw_sig.len() != 64 {
                return Err(SshSigError::MalformedPayload);
            }
            let flags = sr.read_u8()?;
            let counter = sr.read_u32()?;
            if !sr.is_empty() {
                return Err(SshSigError::MalformedPayload);
            }
            if (flags & FIDO_FLAG_USER_PRESENCE) == 0 {
                return Err(SshSigError::MissingUserPresence);
            }
            // Per OpenSSH PROTOCOL.u2f: FIDO2 sk-ssh-ed25519 signs:
            //   SHA-256(application) || u8(flags) || u32be(counter) || SHA-256(signed_data)
            let app_hash = Sha256::digest(application.as_bytes());
            let data_hash = Sha256::digest(&signed_data);
            let mut fido_msg = Vec::with_capacity(32 + 1 + 4 + 32);
            fido_msg.extend_from_slice(&app_hash);
            fido_msg.push(flags);
            fido_msg.extend_from_slice(&counter.to_be_bytes());
            fido_msg.extend_from_slice(&data_hash);

            UnparsedPublicKey::new(&ED25519, raw)
                .verify(&fido_msg, raw_sig)
                .map_err(|_| SshSigError::VerificationFailed)?;
            Ok(VerifiedSshSig {
                algorithm: "sk-ssh-ed25519@openssh.com".to_owned(),
                namespace: namespace.to_owned(),
                fido_flags: Some(flags),
                fido_counter: Some(counter),
            })
        }
        (_, other) => Err(SshSigError::UnsupportedAlgorithm(other.to_owned())),
    }
}

fn decode_armor(armored: &str) -> Result<Vec<u8>, SshSigError> {
    let mut in_body = false;
    let mut b64 = String::new();
    let mut found_end = false;
    for line in armored.lines().map(str::trim) {
        if line == BEGIN_ARMOR {
            in_body = true;
            continue;
        }
        if line == END_ARMOR && in_body {
            found_end = true;
            break;
        }
        if in_body && !line.is_empty() {
            b64.push_str(line);
        }
    }
    if !found_end || b64.is_empty() {
        return Err(SshSigError::InvalidEncoding);
    }
    STANDARD
        .decode(&b64)
        .map_err(|_| SshSigError::InvalidEncoding)
}

fn parse_pubkey_blob(blob: &[u8]) -> Result<ApproverPublicKey, SshSigError> {
    let mut r = Reader::new(blob);
    let kind = r.read_string()?;
    let key_bytes = r.read_bytes()?;
    let raw: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| SshSigError::MalformedPayload)?;
    match kind {
        "ssh-ed25519" => {
            if !r.is_empty() {
                return Err(SshSigError::MalformedPayload);
            }
            Ok(ApproverPublicKey::Ed25519 { raw })
        }
        "sk-ssh-ed25519@openssh.com" => {
            let application = r.read_string()?.to_owned();
            if !r.is_empty() || application.is_empty() {
                return Err(SshSigError::MalformedPayload);
            }
            Ok(ApproverPublicKey::SkEd25519 { raw, application })
        }
        other => Err(SshSigError::UnsupportedAlgorithm(other.to_owned())),
    }
}

fn write_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SshSigError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(SshSigError::MalformedPayload)?;
        if end > self.buf.len() {
            return Err(SshSigError::MalformedPayload);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, SshSigError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, SshSigError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| SshSigError::MalformedPayload)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], SshSigError> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    fn read_string(&mut self) -> Result<&'a str, SshSigError> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| SshSigError::MalformedPayload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

    fn make_armored_sshsig(
        kp: &Ed25519KeyPair,
        sk_app: Option<(&str, u8, u32)>,
        namespace: &str,
        message: &[u8],
    ) -> (String, String) {
        let raw_pub = kp.public_key().as_ref();
        let mut pub_blob = Vec::new();
        let pub_line = if let Some((app, _, _)) = sk_app {
            write_bytes(&mut pub_blob, b"sk-ssh-ed25519@openssh.com");
            write_bytes(&mut pub_blob, raw_pub);
            write_bytes(&mut pub_blob, app.as_bytes());
            format!(
                "sk-ssh-ed25519@openssh.com {} yubikey@koi",
                STANDARD.encode(&pub_blob)
            )
        } else {
            write_bytes(&mut pub_blob, b"ssh-ed25519");
            write_bytes(&mut pub_blob, raw_pub);
            format!("ssh-ed25519 {} ops@koi", STANDARD.encode(&pub_blob))
        };

        let msg_hash = Sha512::digest(message);
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(SSHSIG_MAGIC);
        write_bytes(&mut signed_data, namespace.as_bytes());
        write_bytes(&mut signed_data, b"");
        write_bytes(&mut signed_data, b"sha512");
        write_bytes(&mut signed_data, &msg_hash);

        let mut sig_blob = Vec::new();
        if let Some((app, flags, counter)) = sk_app {
            let mut fido_msg = Vec::new();
            fido_msg.extend_from_slice(&Sha256::digest(app.as_bytes()));
            fido_msg.push(flags);
            fido_msg.extend_from_slice(&counter.to_be_bytes());
            fido_msg.extend_from_slice(&Sha256::digest(&signed_data));
            let sig = kp.sign(&fido_msg);
            write_bytes(&mut sig_blob, b"sk-ssh-ed25519@openssh.com");
            write_bytes(&mut sig_blob, sig.as_ref());
            sig_blob.push(flags);
            sig_blob.extend_from_slice(&counter.to_be_bytes());
        } else {
            let sig = kp.sign(&signed_data);
            write_bytes(&mut sig_blob, b"ssh-ed25519");
            write_bytes(&mut sig_blob, sig.as_ref());
        }

        let mut outer = Vec::new();
        outer.extend_from_slice(SSHSIG_MAGIC);
        outer.extend_from_slice(&SSHSIG_VERSION.to_be_bytes());
        write_bytes(&mut outer, &pub_blob);
        write_bytes(&mut outer, namespace.as_bytes());
        write_bytes(&mut outer, b"");
        write_bytes(&mut outer, b"sha512");
        write_bytes(&mut outer, &sig_blob);

        let armor = format!("{BEGIN_ARMOR}\n{}\n{END_ARMOR}\n", STANDARD.encode(&outer));
        (pub_line, armor)
    }

    #[test]
    fn verifies_ed25519_and_fido2_sk_sshsig_and_enforces_user_presence() {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let proposal = b"roster_hash:abc123|proposal_hash:def456";

        // 1. Standard ssh-ed25519 co-signature
        let (pub_line, sig) = make_armored_sshsig(&kp, None, SSHSIG_APPROVAL_NAMESPACE, proposal);
        let key = parse_approver_public_key(&pub_line).unwrap();
        let verified = verify_sshsig(&sig, proposal, &key, SSHSIG_APPROVAL_NAMESPACE).unwrap();
        assert_eq!(verified.algorithm, "ssh-ed25519");
        assert!(verify_sshsig(&sig, b"tampered", &key, SSHSIG_APPROVAL_NAMESPACE).is_err());
        assert!(verify_sshsig(&sig, proposal, &key, "wrong-ns").is_err());

        // 2. FIDO2 hardware sk-ssh-ed25519@openssh.com with User Presence (UP = 0x01)
        let (sk_line, sk_sig) = make_armored_sshsig(
            &kp,
            Some(("ssh:koi", FIDO_FLAG_USER_PRESENCE, 42)),
            SSHSIG_APPROVAL_NAMESPACE,
            proposal,
        );
        let sk_key = parse_approver_public_key(&sk_line).unwrap();
        let sk_verified =
            verify_sshsig(&sk_sig, proposal, &sk_key, SSHSIG_APPROVAL_NAMESPACE).unwrap();
        assert_eq!(sk_verified.algorithm, "sk-ssh-ed25519@openssh.com");
        assert_eq!(sk_verified.fido_flags, Some(FIDO_FLAG_USER_PRESENCE));
        assert_eq!(sk_verified.fido_counter, Some(42));

        // 3. FIDO2 signature without User Presence bit must be rejected!
        let (_, no_up_sig) = make_armored_sshsig(
            &kp,
            Some(("ssh:koi", 0x00, 43)),
            SSHSIG_APPROVAL_NAMESPACE,
            proposal,
        );
        assert_eq!(
            verify_sshsig(&no_up_sig, proposal, &sk_key, SSHSIG_APPROVAL_NAMESPACE),
            Err(SshSigError::MissingUserPresence)
        );
    }
}
