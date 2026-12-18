//! The certificate that carries a machine key in TLS, read for its key
//! alone. Nothing else in it is trusted or used.
use super::document::{self as doc, Fault, PublicKey, Result};

/// DER prefix of an ML-DSA-65 SubjectPublicKeyInfo (RFC 9881): SEQUENCE,
/// AlgorithmIdentifier with OID 2.16.840.1.101.3.4.3.18 and no
/// parameters, then a BIT STRING of the 1952-byte key. Anything else, a
/// classical key included, is not a machine key.
pub const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The machine key a DER certificate carries, or a refusal.
pub fn machine_key(cert: &[u8]) -> Result<PublicKey> {
    let (rest, parsed) =
        x509_parser::parse_x509_certificate(cert).map_err(|_| Fault("certificate"))?;
    if !rest.is_empty() {
        return Err(Fault("certificate"));
    }
    parsed
        .tbs_certificate
        .subject_pki
        .raw
        .strip_prefix(&SPKI_PREFIX[..])
        .filter(|k| k.len() == doc::PUBLIC_KEY)
        .ok_or(Fault("not-a-machine-key"))
        .and_then(PublicKey::from_slice)
}

/// The SubjectPublicKeyInfo for a machine key.
pub fn spki(key: &PublicKey) -> Vec<u8> {
    let mut out = SPKI_PREFIX.to_vec();
    out.extend_from_slice(&key.0[..]);
    out
}
