//! SHA-256 fingerprints of DER bytes, as lowercase hex.

use sha2::{Digest, Sha256};

/// Compute a SHA-256 fingerprint of a DER-encoded certificate.
///
/// Returns the fingerprint as a lowercase hex string.
pub fn fingerprint_sha256(cert_der: &[u8]) -> String {
    let hash = Sha256::digest(cert_der);
    hex_encode(&hash)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_deterministic() {
        let data = b"test certificate DER data";
        let fp1 = fingerprint_sha256(data);
        let fp2 = fingerprint_sha256(data);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_is_hex_string() {
        let data = b"test certificate DER data";
        let fp = fingerprint_sha256(data);
        // SHA-256 produces 32 bytes = 64 hex chars
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn different_data_different_fingerprints() {
        let fp1 = fingerprint_sha256(b"cert A");
        let fp2 = fingerprint_sha256(b"cert B");
        assert_ne!(fp1, fp2);
    }
}
