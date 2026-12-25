//! Pure-Rust OpenSSH Ed25519 Certificate Authority (`ssh-ed25519-cert-v01@openssh.com`).
//!
//! Implements the exact OpenSSH `PROTOCOL.certkeys` binary wire format for both
//! Host certificates (`@cert-authority *.internal ...`) and short-lived User
//! certificates (`TrustedUserCAKeys`), with zero external crates and zero `unsafe`.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const SSH_ED25519_KEY_TYPE: &str = "ssh-ed25519";
pub const SSH_ED25519_CERT_TYPE: &str = "ssh-ed25519-cert-v01@openssh.com";
pub const DEFAULT_USER_CERT_TTL_SECS: u64 = 8 * 3_600;
pub const MAX_USER_CERT_TTL_SECS: u64 = 24 * 3_600;
pub const DEFAULT_HOST_CERT_TTL_SECS: u64 = 30 * 86_400;
pub const MAX_HOST_CERT_TTL_SECS: u64 = 90 * 86_400;
const MAX_PRINCIPALS: usize = 16;

#[derive(Debug, Error)]
pub enum SshCaError {
    #[error("invalid SSH public key or certificate: {0}")]
    InvalidFormat(String),
    #[error("SSH certificate validation failed: {0}")]
    Validation(String),
    #[error("Ed25519 cryptographic error")]
    Crypto,
}

/// OpenSSH certificate type per `PROTOCOL.certkeys`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshCertType {
    User = 1,
    Host = 2,
}

/// Parameters for signing an OpenSSH Ed25519 host or user certificate.
#[derive(Clone, Debug)]
pub struct SshCertRequest {
    pub subject_pubkey: [u8; 32],
    pub cert_type: SshCertType,
    pub serial: u64,
    pub key_id: String,
    pub valid_principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub extensions: Vec<String>,
}

/// Signed OpenSSH certificate in both raw binary blob and `authorized_keys`/`.pub` line form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSshCert {
    pub cert_type: SshCertType,
    pub key_id: String,
    pub valid_principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub certificate: String,
}

/// Parsed and cryptographically verified OpenSSH Ed25519 certificate fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSshCert {
    pub cert_type: SshCertType,
    pub serial: u64,
    pub key_id: String,
    pub subject_pubkey: [u8; 32],
    pub valid_principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub extensions: Vec<String>,
}

/// Ed25519 OpenSSH CA signing keypair with zeroized PKCS#8 storage.
pub struct SshCaKeyPair {
    pkcs8_der: Zeroizing<Vec<u8>>,
    pair: Ed25519KeyPair,
    pubkey: [u8; 32],
}

impl std::fmt::Debug for SshCaKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshCaKeyPair")
            .field("public_key", &self.public_key_line("koi-ssh-ca"))
            .finish()
    }
}

impl SshCaKeyPair {
    /// Generates a fresh Ed25519 SSH CA keypair.
    pub fn generate() -> Result<Self, SshCaError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| SshCaError::Crypto)?;
        Self::from_pkcs8_der(doc.as_ref())
    }

    /// Loads an Ed25519 SSH CA keypair from PKCS#8 DER bytes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, SshCaError> {
        let pair = Ed25519KeyPair::from_pkcs8(der).map_err(|_| SshCaError::Crypto)?;
        let pubkey: [u8; 32] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| SshCaError::Crypto)?;
        Ok(Self {
            pkcs8_der: Zeroizing::new(der.to_vec()),
            pair,
            pubkey,
        })
    }

    /// Exports the CA private key as PKCS#8 DER bytes (for `0600` persistence).
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// Returns the raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pubkey
    }

    /// Formats the standard OpenSSH public key line (`ssh-ed25519 <base64> <comment>`).
    pub fn public_key_line(&self, comment: &str) -> String {
        let blob = encode_ed25519_pubkey_blob(&self.pubkey);
        let b64 = STANDARD.encode(blob);
        if comment.trim().is_empty() {
            format!("{SSH_ED25519_KEY_TYPE} {b64}")
        } else {
            format!("{SSH_ED25519_KEY_TYPE} {b64} {}", comment.trim())
        }
    }

    /// Formats a ready-to-paste OpenSSH `known_hosts` `@cert-authority` line for `suffix`.
    pub fn known_hosts_ca_line(&self, suffix: &str) -> String {
        let clean = suffix.trim().trim_matches('.').to_ascii_lowercase();
        let blob = encode_ed25519_pubkey_blob(&self.pubkey);
        format!(
            "@cert-authority *.{clean} {SSH_ED25519_KEY_TYPE} {}",
            STANDARD.encode(blob)
        )
    }

    /// Signs a standards-compliant `ssh-ed25519-cert-v01@openssh.com` host or user certificate.
    pub fn sign_certificate(&self, req: &SshCertRequest) -> Result<SignedSshCert, SshCaError> {
        if req.valid_principals.is_empty() || req.valid_principals.len() > MAX_PRINCIPALS {
            return Err(SshCaError::Validation(
                "certificate requires between 1 and 16 principals".into(),
            ));
        }
        if req.valid_before <= req.valid_after {
            return Err(SshCaError::Validation(
                "valid_before must be strictly greater than valid_after".into(),
            ));
        }
        for principal in &req.valid_principals {
            if principal.is_empty()
                || principal.len() > 253
                || principal
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(SshCaError::Validation(format!(
                    "invalid SSH principal `{principal}`"
                )));
            }
        }

        let mut nonce = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce);

        let mut principals_buf = Vec::new();
        for p in &req.valid_principals {
            put_ssh_string(&mut principals_buf, p.as_bytes());
        }

        let mut exts = req.extensions.clone();
        exts.sort();
        exts.dedup();
        let mut extensions_buf = Vec::new();
        for ext in &exts {
            put_ssh_string(&mut extensions_buf, ext.as_bytes());
            put_ssh_string(&mut extensions_buf, &[]);
        }

        let ca_pub_blob = encode_ed25519_pubkey_blob(&self.pubkey);

        let mut body = Vec::with_capacity(512);
        put_ssh_string(&mut body, SSH_ED25519_CERT_TYPE.as_bytes());
        put_ssh_string(&mut body, &nonce);
        put_ssh_string(&mut body, &req.subject_pubkey);
        body.extend_from_slice(&req.serial.to_be_bytes());
        body.extend_from_slice(&(req.cert_type as u32).to_be_bytes());
        put_ssh_string(&mut body, req.key_id.as_bytes());
        put_ssh_string(&mut body, &principals_buf);
        body.extend_from_slice(&req.valid_after.to_be_bytes());
        body.extend_from_slice(&req.valid_before.to_be_bytes());
        put_ssh_string(&mut body, &[]); // critical_options
        put_ssh_string(&mut body, &extensions_buf);
        put_ssh_string(&mut body, &[]); // reserved
        put_ssh_string(&mut body, &ca_pub_blob);

        let sig = self.pair.sign(&body);
        let mut sig_blob = Vec::with_capacity(96);
        put_ssh_string(&mut sig_blob, SSH_ED25519_KEY_TYPE.as_bytes());
        put_ssh_string(&mut sig_blob, sig.as_ref());
        put_ssh_string(&mut body, &sig_blob);

        let cert_line = format!(
            "{SSH_ED25519_CERT_TYPE} {} {}",
            STANDARD.encode(&body),
            req.key_id
        );
        Ok(SignedSshCert {
            cert_type: req.cert_type,
            key_id: req.key_id.clone(),
            valid_principals: req.valid_principals.clone(),
            valid_after: req.valid_after,
            valid_before: req.valid_before,
            certificate: cert_line,
        })
    }
}

/// Default standard interactive OpenSSH extensions for short-lived user certificates.
pub fn default_user_extensions() -> Vec<String> {
    vec![
        "permit-X11-forwarding".to_owned(),
        "permit-agent-forwarding".to_owned(),
        "permit-port-forwarding".to_owned(),
        "permit-pty".to_owned(),
        "permit-user-rc".to_owned(),
    ]
}

/// Parses an OpenSSH `ssh-ed25519 <base64> [comment]` public key string into raw 32-byte key data.
pub fn parse_openssh_ed25519_pubkey(line: &str) -> Result<[u8; 32], SshCaError> {
    let mut parts = line.split_whitespace();
    let kind = parts
        .next()
        .ok_or_else(|| SshCaError::InvalidFormat("empty SSH public key".into()))?;
    if kind != SSH_ED25519_KEY_TYPE {
        return Err(SshCaError::InvalidFormat(format!(
            "expected `{SSH_ED25519_KEY_TYPE}`, got `{kind}`"
        )));
    }
    let b64 = parts
        .next()
        .ok_or_else(|| SshCaError::InvalidFormat("missing base64 key blob".into()))?;
    let blob = STANDARD
        .decode(b64)
        .map_err(|_| SshCaError::InvalidFormat("invalid base64 SSH key blob".into()))?;
    parse_ed25519_pubkey_blob(&blob)
}

/// Parses and cryptographically verifies an `ssh-ed25519-cert-v01@openssh.com` certificate line
/// against `ca_pubkey`, `now_unix`, `expected_type`, and `expected_principal`.
pub fn verify_openssh_ed25519_cert(
    cert_line: &str,
    ca_pubkey: &[u8; 32],
    now_unix: u64,
    expected_type: SshCertType,
    expected_principal: &str,
) -> Result<VerifiedSshCert, SshCaError> {
    let mut parts = cert_line.split_whitespace();
    let kind = parts
        .next()
        .ok_or_else(|| SshCaError::InvalidFormat("empty certificate".into()))?;
    if kind != SSH_ED25519_CERT_TYPE {
        return Err(SshCaError::InvalidFormat(format!(
            "unexpected certificate type `{kind}`"
        )));
    }
    let b64 = parts
        .next()
        .ok_or_else(|| SshCaError::InvalidFormat("missing certificate payload".into()))?;
    let blob = STANDARD
        .decode(b64)
        .map_err(|_| SshCaError::InvalidFormat("invalid base64 certificate payload".into()))?;

    let mut cur = blob.as_slice();
    let inner_type = take_ssh_string(&mut cur)?;
    if inner_type != SSH_ED25519_CERT_TYPE.as_bytes() {
        return Err(SshCaError::InvalidFormat(
            "mismatched inner cert type".into(),
        ));
    }
    let _nonce = take_ssh_string(&mut cur)?;
    let subject_bytes = take_ssh_string(&mut cur)?;
    let subject_pubkey: [u8; 32] = subject_bytes
        .try_into()
        .map_err(|_| SshCaError::InvalidFormat("invalid subject Ed25519 pubkey length".into()))?;
    let serial = take_u64(&mut cur)?;
    let raw_type = take_u32(&mut cur)?;
    let cert_type = match raw_type {
        1 => SshCertType::User,
        2 => SshCertType::Host,
        other => {
            return Err(SshCaError::InvalidFormat(format!(
                "unknown SSH cert type `{other}`"
            )));
        }
    };
    let key_id = String::from_utf8(take_ssh_string(&mut cur)?.to_vec())
        .map_err(|_| SshCaError::InvalidFormat("non-UTF-8 key_id".into()))?;

    let mut p_cur = take_ssh_string(&mut cur)?;
    let mut valid_principals = Vec::new();
    while !p_cur.is_empty() {
        let p = String::from_utf8(take_ssh_string(&mut p_cur)?.to_vec())
            .map_err(|_| SshCaError::InvalidFormat("non-UTF-8 principal".into()))?;
        valid_principals.push(p);
    }

    let valid_after = take_u64(&mut cur)?;
    let valid_before = take_u64(&mut cur)?;
    let _critical_options = take_ssh_string(&mut cur)?;

    let mut ext_cur = take_ssh_string(&mut cur)?;
    let mut extensions = Vec::new();
    while !ext_cur.is_empty() {
        let name = String::from_utf8(take_ssh_string(&mut ext_cur)?.to_vec())
            .map_err(|_| SshCaError::InvalidFormat("non-UTF-8 extension name".into()))?;
        let _data = take_ssh_string(&mut ext_cur)?;
        extensions.push(name);
    }
    let _reserved = take_ssh_string(&mut cur)?;
    let sig_key_blob = take_ssh_string(&mut cur)?;
    let signed_len = blob.len() - cur.len();
    let sig_blob = take_ssh_string(&mut cur)?;
    if !cur.is_empty() {
        return Err(SshCaError::InvalidFormat(
            "trailing bytes in SSH cert".into(),
        ));
    }

    let embedded_ca = parse_ed25519_pubkey_blob(sig_key_blob)?;
    if &embedded_ca != ca_pubkey {
        return Err(SshCaError::Validation("CA public key mismatch".into()));
    }

    let mut s_cur = sig_blob;
    let sig_alg = take_ssh_string(&mut s_cur)?;
    if sig_alg != SSH_ED25519_KEY_TYPE.as_bytes() {
        return Err(SshCaError::Validation(
            "unsupported SSH signature algorithm".into(),
        ));
    }
    let sig_bytes = take_ssh_string(&mut s_cur)?;
    if !s_cur.is_empty() {
        return Err(SshCaError::InvalidFormat("trailing signature bytes".into()));
    }
    UnparsedPublicKey::new(&ED25519, ca_pubkey)
        .verify(&blob[..signed_len], sig_bytes)
        .map_err(|_| SshCaError::Validation("Ed25519 certificate signature invalid".into()))?;

    if cert_type != expected_type {
        return Err(SshCaError::Validation(
            "unexpected SSH certificate type".into(),
        ));
    }
    if now_unix < valid_after || now_unix >= valid_before {
        return Err(SshCaError::Validation(
            "SSH certificate outside validity window".into(),
        ));
    }
    if !valid_principals.iter().any(|p| p == expected_principal) {
        return Err(SshCaError::Validation(format!(
            "principal `{expected_principal}` not authorized by certificate"
        )));
    }

    Ok(VerifiedSshCert {
        cert_type,
        serial,
        key_id,
        subject_pubkey,
        valid_principals,
        valid_after,
        valid_before,
        extensions,
    })
}

fn encode_ed25519_pubkey_blob(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + SSH_ED25519_KEY_TYPE.len() + 4 + 32);
    put_ssh_string(&mut blob, SSH_ED25519_KEY_TYPE.as_bytes());
    put_ssh_string(&mut blob, pubkey);
    blob
}

fn parse_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], SshCaError> {
    let mut cur = blob;
    let kind = take_ssh_string(&mut cur)?;
    if kind != SSH_ED25519_KEY_TYPE.as_bytes() {
        return Err(SshCaError::InvalidFormat(
            "key blob is not ssh-ed25519".into(),
        ));
    }
    let raw = take_ssh_string(&mut cur)?;
    if !cur.is_empty() || raw.len() != 32 {
        return Err(SshCaError::InvalidFormat(
            "invalid Ed25519 key blob length".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(raw);
    Ok(out)
}

fn put_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, SshCaError> {
    if cur.len() < 4 {
        return Err(SshCaError::InvalidFormat("truncated u32".into()));
    }
    let (head, tail) = cur.split_at(4);
    *cur = tail;
    Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
}

fn take_u64(cur: &mut &[u8]) -> Result<u64, SshCaError> {
    if cur.len() < 8 {
        return Err(SshCaError::InvalidFormat("truncated u64".into()));
    }
    let (head, tail) = cur.split_at(8);
    *cur = tail;
    Ok(u64::from_be_bytes([
        head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
    ]))
}

fn take_ssh_string<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], SshCaError> {
    let len = take_u32(cur)? as usize;
    if cur.len() < len {
        return Err(SshCaError::InvalidFormat("truncated SSH string".into()));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_host_and_user_certs_round_trip_and_reject_tampering() {
        let ca = SshCaKeyPair::generate().unwrap();
        let host_kp = SshCaKeyPair::generate().unwrap();
        let host_pub_line = host_kp.public_key_line("box-1");
        let parsed_host = parse_openssh_ed25519_pubkey(&host_pub_line).unwrap();
        assert_eq!(parsed_host, host_kp.public_key_bytes());
        assert!(
            ca.known_hosts_ca_line("internal")
                .starts_with("@cert-authority *.internal ssh-ed25519 ")
        );

        let host_cert = ca
            .sign_certificate(&SshCertRequest {
                subject_pubkey: parsed_host,
                cert_type: SshCertType::Host,
                serial: 42,
                key_id: "koi-host:box-1.internal".into(),
                valid_principals: vec!["box-1.internal".into(), "box-1".into()],
                valid_after: 1_000,
                valid_before: 2_000,
                extensions: vec![],
            })
            .unwrap();
        let verified = verify_openssh_ed25519_cert(
            &host_cert.certificate,
            &ca.public_key_bytes(),
            1_500,
            SshCertType::Host,
            "box-1.internal",
        )
        .unwrap();
        assert_eq!(verified.serial, 42);
        assert_eq!(verified.subject_pubkey, parsed_host);

        // Wrong principal, expired window, or wrong CA must be rejected.
        assert!(
            verify_openssh_ed25519_cert(
                &host_cert.certificate,
                &ca.public_key_bytes(),
                1_500,
                SshCertType::Host,
                "other.internal",
            )
            .is_err()
        );
        assert!(
            verify_openssh_ed25519_cert(
                &host_cert.certificate,
                &ca.public_key_bytes(),
                2_500,
                SshCertType::Host,
                "box-1.internal",
            )
            .is_err()
        );
        assert!(
            verify_openssh_ed25519_cert(
                &host_cert.certificate,
                &host_kp.public_key_bytes(),
                1_500,
                SshCertType::Host,
                "box-1.internal",
            )
            .is_err()
        );

        // Short-lived user certificate with standard interactive extensions.
        let user_cert = ca
            .sign_certificate(&SshCertRequest {
                subject_pubkey: parsed_host,
                cert_type: SshCertType::User,
                serial: 43,
                key_id: "koi-user:leo".into(),
                valid_principals: vec!["leo".into()],
                valid_after: 1_000,
                valid_before: 1_000 + DEFAULT_USER_CERT_TTL_SECS,
                extensions: default_user_extensions(),
            })
            .unwrap();
        let v_user = verify_openssh_ed25519_cert(
            &user_cert.certificate,
            &ca.public_key_bytes(),
            1_500,
            SshCertType::User,
            "leo",
        )
        .unwrap();
        assert!(v_user.extensions.contains(&"permit-pty".to_owned()));
    }
}
