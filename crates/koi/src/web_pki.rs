//! Pure certificate checks shared by privileged staging and live enrollment.
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};
use x509_parser::{extensions::GeneralName, prelude::*};

pub fn sha256_hex(bytes: &[u8]) -> String {
    koi_roster::crypto::hex_encode(&Sha256::digest(bytes))
}

pub fn certificate(pem: &str) -> Option<CertificateDer<'static>> {
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")?
        .strip_suffix("-----END CERTIFICATE-----")?;
    if !body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b.is_ascii_whitespace() || b"+/=".contains(&b))
    {
        return None;
    }
    CertificateDer::from_pem_slice(pem.as_bytes()).ok()
}

fn ca(der: &[u8]) -> Option<X509Certificate<'_>> {
    let (remaining, cert) = parse_x509_certificate(der).ok()?;
    if !remaining.is_empty()
        || !cert.is_ca()
        || !cert.validity().is_valid()
        || cert
            .key_usage()
            .ok()?
            .is_some_and(|usage| !usage.value.key_cert_sign())
    {
        return None;
    }
    Some(cert)
}

/// Also recognizes an expired self-signed root during managed cleanup.
pub fn managed_root(pem: &str) -> bool {
    let Some(der) = certificate(pem) else {
        return false;
    };
    let Ok(([], cert)) = parse_x509_certificate(&der) else {
        return false;
    };
    let name = cert.subject();
    let Some(org) = name
        .iter_organization()
        .next()
        .and_then(|s| s.as_str().ok())
    else {
        return false;
    };
    !org.is_empty()
        && cert.is_ca()
        && name == cert.issuer()
        && name.iter_common_name().next().and_then(|s| s.as_str().ok())
            == Some(format!("{org} Web Root CA").as_str())
        && cert.verify_signature(None).is_ok()
}

pub fn root_valid(pem: &str) -> bool {
    let Some(der) = certificate(pem) else {
        return false;
    };
    let Some(cert) = ca(&der) else { return false };
    cert.subject() == cert.issuer() && cert.verify_signature(None).is_ok()
}

// A valid chain for one sample leaf alone does not prove the intermediate
// cannot also issue for unrelated names.
pub fn suffix_valid(root: &str, intermediate: &[u8], suffix: &str) -> bool {
    let Some(der) = certificate(root) else {
        return false;
    };
    let (Some(root), Some(cert)) = (ca(&der), ca(intermediate)) else {
        return false;
    };
    if cert.issuer() != root.subject() || cert.verify_signature(Some(root.public_key())).is_err() {
        return false;
    }
    let Ok(Some(constraints)) = cert.name_constraints() else {
        return false;
    };
    if !constraints.critical || constraints.value.excluded_subtrees.is_some() {
        return false;
    }
    let Some(permitted) = &constraints.value.permitted_subtrees else {
        return false;
    };
    !permitted.is_empty()
        && permitted.iter().all(|tree| match &tree.base {
            GeneralName::DNSName(name) => name
                .strip_prefix('.')
                .unwrap_or(name)
                .eq_ignore_ascii_case(suffix),
            _ => false,
        })
}
