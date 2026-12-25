//! Deterministic roster-backed X.509 v2 CRL and OCSP status projection.
//!
//! Boundary law: `certmesh` must never import `network`, `workloads`, or `surfaces`.

use crate::certmesh::web::{MachineWebAuthority, WebCertError, WebRootBundle};
use koi_roster::MachineKeyId;
use rcgen::{
    CertificateRevocationListParams, Issuer, KeyIdMethod, KeyPair, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

const CRL_VALIDITY_HOURS: i64 = 24;

/// Signed X.509 v2 Certificate Revocation List generated directly from the local signed roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCrl {
    pub pem: String,
    pub der: Vec<u8>,
    pub crl_number: u64,
    pub revoked_count: usize,
    pub this_update_unix: i64,
    pub next_update_unix: i64,
}

/// Lightweight OCSP-style status view derived deterministically from the local signed roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcspStatusResponse {
    pub serial_hex: String,
    pub status: String,
    pub roster_number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at_unix: Option<i64>,
    pub produced_at_unix: i64,
}

/// Derives a deterministic, positive 16-byte X.509 serial number from a `MachineKeyId`
/// so revoked roster entries appear consistently across all observers.
pub fn serial_bytes_for_key_id(key_id: &MachineKeyId) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"koi-crl-serial-v1:");
    hasher.update(key_id.0.as_bytes());
    let digest = hasher.finalize();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&digest[..16]);
    // Ensure positive non-zero ASN.1 INTEGER encoding (MSB = 0, LSB of first byte = 1).
    serial[0] = (serial[0] & 0x7F) | 0x01;
    serial
}

/// Hex-encoded deterministic CRL serial for `key_id`.
pub fn serial_hex_for_key_id(key_id: &MachineKeyId) -> String {
    koi_roster::crypto::hex_encode(&serial_bytes_for_key_id(key_id))
}

/// Builds a signed X.509 v2 CRL using the keeper's suffix CA (`WebRootBundle`).
pub fn build_suffix_crl(
    bundle: &WebRootBundle,
    roster_number: u64,
    removed_keys: &[MachineKeyId],
    signed_at_ms: u64,
) -> Result<SignedCrl, WebCertError> {
    let key = KeyPair::from_pem(&bundle.suffix_ca_key_pem)?;
    let issuer = Issuer::new(
        crate::certmesh::web::build_suffix_ca_params(&bundle.suffix),
        key,
    );
    sign_crl_with_issuer(&issuer, roster_number, removed_keys, signed_at_ms)
}

/// Builds a signed X.509 v2 CRL using a member's own `MachineWebAuthority`.
pub fn build_machine_crl(
    authority: &MachineWebAuthority,
    roster_number: u64,
    removed_keys: &[MachineKeyId],
    signed_at_ms: u64,
) -> Result<SignedCrl, WebCertError> {
    let key = KeyPair::from_pem(&authority.key_pem)?;
    let issuer = Issuer::new(
        crate::certmesh::web::build_machine_ca_params(&authority.machine_domain, 30),
        key,
    );
    sign_crl_with_issuer(&issuer, roster_number, removed_keys, signed_at_ms)
}

/// Evaluates whether `serial_or_key` corresponds to a revoked entry in `removed_keys`.
pub fn lookup_ocsp_status(
    serial_or_key: &str,
    roster_number: u64,
    removed_keys: &[MachineKeyId],
    signed_at_ms: u64,
) -> OcspStatusResponse {
    let query = serial_or_key.trim().to_ascii_lowercase();
    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let revoked_at = (signed_at_ms / 1000) as i64;

    let is_revoked = removed_keys.iter().any(|k| {
        k.0.eq_ignore_ascii_case(&query) || serial_hex_for_key_id(k).eq_ignore_ascii_case(&query)
    });

    OcspStatusResponse {
        serial_hex: query,
        status: if is_revoked {
            "revoked".to_owned()
        } else {
            "good".to_owned()
        },
        roster_number,
        revoked_at_unix: is_revoked.then_some(revoked_at),
        produced_at_unix: now_unix,
    }
}

fn sign_crl_with_issuer(
    issuer: &Issuer<'_, KeyPair>,
    roster_number: u64,
    removed_keys: &[MachineKeyId],
    signed_at_ms: u64,
) -> Result<SignedCrl, WebCertError> {
    let now = OffsetDateTime::now_utc();
    let this_update = now - Duration::minutes(5);
    let next_update = now + Duration::hours(CRL_VALIDITY_HOURS);
    let revocation_time =
        OffsetDateTime::from_unix_timestamp((signed_at_ms / 1000) as i64).unwrap_or(this_update);

    let revoked_certs: Vec<RevokedCertParams> = removed_keys
        .iter()
        .map(|key_id| RevokedCertParams {
            serial_number: SerialNumber::from_slice(&serial_bytes_for_key_id(key_id)),
            revocation_time,
            reason_code: Some(RevocationReason::CessationOfOperation),
            invalidity_date: None,
        })
        .collect();

    let crl_number_val = roster_number.max(1);
    let params = CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: SerialNumber::from(crl_number_val),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };

    let crl = params.signed_by(issuer)?;
    let pem = crl.pem()?;
    let der = crl.der().to_vec();

    Ok(SignedCrl {
        pem,
        der,
        crl_number: crl_number_val,
        revoked_count: removed_keys.len(),
        this_update_unix: this_update.unix_timestamp(),
        next_update_unix: next_update.unix_timestamp(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certmesh::web::{WebRootBundle, issue_machine_authority};
    use x509_parser::prelude::*;

    #[test]
    fn suffix_and_machine_crls_parse_and_list_removed_keys() {
        let bundle = WebRootBundle::generate("Studio", "internal").unwrap();
        let authority = issue_machine_authority(&bundle, "node-a", 30).unwrap();
        let removed = vec![MachineKeyId("a".repeat(64)), MachineKeyId("b".repeat(64))];

        let crl = build_suffix_crl(&bundle, 7, &removed, 1_750_000_000_000).unwrap();
        assert_eq!(crl.revoked_count, 2);
        assert!(crl.pem.contains("BEGIN X509 CRL"));
        let (rem, parsed) = parse_x509_crl(&crl.der).unwrap();
        assert!(rem.is_empty());
        assert_eq!(parsed.iter_revoked_certificates().count(), 2);

        let machine_crl = build_machine_crl(&authority, 7, &removed, 1_750_000_000_000).unwrap();
        let (_, parsed_m) = parse_x509_crl(&machine_crl.der).unwrap();
        assert_eq!(parsed_m.iter_revoked_certificates().count(), 2);

        let good = lookup_ocsp_status("deadbeef", 7, &removed, 1_750_000_000_000);
        assert_eq!(good.status, "good");
        assert!(good.revoked_at_unix.is_none());

        let rev = lookup_ocsp_status(
            &serial_hex_for_key_id(&removed[0]),
            7,
            &removed,
            1_750_000_000_000,
        );
        assert_eq!(rev.status, "revoked");
        assert_eq!(rev.revoked_at_unix, Some(1_750_000_000));
    }
}
