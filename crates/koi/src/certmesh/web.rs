//! ADR-048 classical name-constrained web root, machine web authority, and leaf cert issuance.
//!
//! Boundary law: `certmesh` must never import `network`, `workloads`, or `surfaces`.

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
    PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PublicKeyData, SanType, SignatureAlgorithm,
    string::Ia5String,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub mod revocation;

const ROOT_CA_VALIDITY_DAYS: i64 = 3650;
const SUFFIX_CA_VALIDITY_DAYS: i64 = 3650;
pub const MACHINE_VALIDITY_DAYS: u32 = 2;
const CLOCK_SKEW_BUFFER_HOURS: i64 = 1;
const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
const CA_ORG_NAME: &str = "Koi Mesh";

#[derive(Debug, Error)]
pub enum WebCertError {
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("filesystem export error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid DNS name or suffix: {0}")]
    InvalidName(String),
    #[error("web authority failed verification")]
    InvalidAuthority,
}

/// Founded ADR-048 §5 web root bundle.
///
/// The root CA private key is generated solely to sign the single name-constrained
/// intermediate (`suffix_ca`) and is immediately destroyed at founding; it is never
/// stored or returned.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WebRootBundle {
    /// Absent on existing hierarchies. Only the original root can sign this list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub publication: Option<revocation::RootPublication>,
    #[zeroize(skip)]
    pub root_cert_pem: String,
    #[zeroize(skip)]
    pub suffix_ca_cert_pem: String,
    pub suffix_ca_key_pem: String,
    #[zeroize(skip)]
    pub suffix: String,
}

impl fmt::Debug for WebRootBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebRootBundle")
            .field("suffix", &self.suffix)
            .field("root_cert_pem_len", &self.root_cert_pem.len())
            .field("suffix_ca_cert_pem_len", &self.suffix_ca_cert_pem.len())
            .field("suffix_ca_key_pem", &"<redacted>")
            .finish()
    }
}

/// Per-machine intermediate CA (`pathlen:0`, name-constrained to `<machine>.<suffix>`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MachineWebAuthority {
    #[zeroize(skip)]
    pub cert_pem: String,
    pub key_pem: String,
    #[zeroize(skip)]
    pub chain_pem: String,
    #[zeroize(skip)]
    pub machine_domain: String,
}

impl fmt::Debug for MachineWebAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineWebAuthority")
            .field("machine_domain", &self.machine_domain)
            .field("cert_pem_len", &self.cert_pem.len())
            .field("chain_pem_len", &self.chain_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

/// End-entity TLS server certificate signed by a [`MachineWebAuthority`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LeafCertificate {
    #[zeroize(skip)]
    pub cert_pem: String,
    pub key_pem: String,
    #[zeroize(skip)]
    pub full_chain_pem: String,
    #[zeroize(skip)]
    pub dns_names: Vec<String>,
}

impl fmt::Debug for LeafCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeafCertificate")
            .field("dns_names", &self.dns_names)
            .field("cert_pem_len", &self.cert_pem.len())
            .field("full_chain_pem_len", &self.full_chain_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

impl WebRootBundle {
    /// Generates a new ECDSA P-256 web root CA and a single name-constrained
    /// suffix intermediate CA for `suffix`.
    ///
    /// The root CA private key is used only to sign `suffix_ca` and is
    /// immediately destroyed before returning.
    pub fn generate(space_name: &str, suffix: &str) -> Result<Self, WebCertError> {
        Self::generate_inner(space_name, suffix, None)
    }

    fn generate_inner(
        space_name: &str,
        suffix: &str,
        origin: Option<&str>,
    ) -> Result<Self, WebCertError> {
        let space_name = space_name.trim();
        if space_name.is_empty() {
            return Err(WebCertError::InvalidName(
                "space name must not be empty".to_owned(),
            ));
        }
        let suffix = normalize_dns_name(suffix, false)?;

        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let root_params = build_root_ca_params(space_name);
        let root_cert = root_params.self_signed(&root_key)?;
        let root_cert_pem = root_cert.pem();

        let suffix_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut suffix_ca_params = build_suffix_ca_params(&suffix);
        suffix_ca_params.not_after = suffix_ca_params.not_after.min(root_params.not_after);
        let root_issuer = Issuer::from_params(&root_params, &root_key);
        let publication = origin
            .map(|origin| {
                revocation::RootPublication::create(
                    origin,
                    &root_cert_pem,
                    &root_issuer,
                    &mut suffix_ca_params,
                )
            })
            .transpose()?;
        let suffix_ca_cert = suffix_ca_params.signed_by(&suffix_ca_key, &root_issuer)?;

        // No further root signatures are possible. A suffix compromise retires the root.
        drop(root_issuer);
        drop(root_key);

        Ok(Self {
            publication,
            root_cert_pem,
            suffix_ca_cert_pem: suffix_ca_cert.pem(),
            suffix_ca_key_pem: suffix_ca_key.serialize_pem(),
            suffix,
        })
    }
}

/// Issues a leaf-only (`pathlen:0`) sub-authority constrained to `<machine>.<suffix>`.
pub fn issue_machine_authority(
    bundle: &WebRootBundle,
    machine_name: &str,
    validity_days: u32,
) -> Result<MachineWebAuthority, WebCertError> {
    issue_machine_inner(bundle, machine_name, validity_days, None)
}

fn issue_machine_inner(
    bundle: &WebRootBundle,
    machine_name: &str,
    validity_days: u32,
    publication: Option<&revocation::Distribution>,
) -> Result<MachineWebAuthority, WebCertError> {
    if validity_days == 0 {
        return Err(WebCertError::InvalidName(
            "validity_days must be greater than zero".to_owned(),
        ));
    }
    let suffix = normalize_dns_name(&bundle.suffix, false)?;
    let machine_label = normalize_dns_label(machine_name)?;
    let machine_domain = format!("{machine_label}.{suffix}");

    let suffix_key = KeyPair::from_pem(&bundle.suffix_ca_key_pem)?;
    let suffix_issuer = Issuer::new(build_suffix_ca_params(&suffix), suffix_key);

    let machine_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut machine_params =
        build_machine_ca_params(&machine_domain, validity_days.min(MACHINE_VALIDITY_DAYS));
    machine_params.not_after = machine_params
        .not_after
        .min(not_after(&bundle.suffix_ca_cert_pem)?);
    if machine_params.not_after <= OffsetDateTime::now_utc() {
        return Err(WebCertError::InvalidAuthority);
    }
    if let Some(publication) = publication {
        publication.apply(&mut machine_params);
    }
    let machine_cert = machine_params.signed_by(&machine_key, &suffix_issuer)?;

    let cert_pem = machine_cert.pem();
    let chain_pem = join_pem_chain(&[&cert_pem, &bundle.suffix_ca_cert_pem]);

    Ok(MachineWebAuthority {
        cert_pem,
        key_pem: machine_key.serialize_pem(),
        chain_pem,
        machine_domain,
    })
}

/// Builds a canonical SPIFFE URI for `machine_domain` (`<machine>.<suffix>` -> `spiffe://<suffix>/machine/<machine>`).
pub fn spiffe_uri_for_machine_domain(machine_domain: &str) -> Option<String> {
    let normalized = machine_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let (machine, suffix) = normalized.split_once('.')?;
    if !is_valid_dns_label(machine) || suffix.is_empty() {
        return None;
    }
    Some(format!("spiffe://{suffix}/machine/{machine}"))
}

/// Issues a TLS server leaf certificate under `authority`.
///
/// Rejects any DNS name that is not equal to or a subdomain of `authority.machine_domain`.
/// Automatically attaches the machine's SPIFFE URI SAN (`spiffe://<suffix>/machine/<machine>`).
pub fn issue_leaf_cert(
    authority: &MachineWebAuthority,
    dns_names: &[String],
    validity_days: u32,
) -> Result<LeafCertificate, WebCertError> {
    if validity_days == 0 {
        return Err(WebCertError::InvalidName(
            "validity_days must be greater than zero".to_owned(),
        ));
    }
    if dns_names.is_empty() {
        return Err(WebCertError::InvalidName(
            "at least one DNS name is required".to_owned(),
        ));
    }

    let machine_domain = normalize_dns_name(&authority.machine_domain, false)?;
    let mut validated_names = Vec::with_capacity(dns_names.len());
    for raw in dns_names {
        let normalized = normalize_dns_name(raw, true)?;
        if !is_within_domain(&normalized, &machine_domain) {
            return Err(WebCertError::InvalidName(format!(
                "DNS name `{normalized}` is outside machine authority domain `{machine_domain}`"
            )));
        }
        validated_names.push(normalized);
    }

    let authority_key = KeyPair::from_pem(&authority.key_pem)?;
    let authority_issuer = Issuer::new(
        build_machine_ca_params(&machine_domain, validity_days),
        authority_key,
    );

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let spiffe = spiffe_uri_for_machine_domain(&machine_domain);
    let mut leaf_params = build_leaf_params(
        &validated_names,
        spiffe.as_deref(),
        validity_days.min(MACHINE_VALIDITY_DAYS),
    )?;
    leaf_params.not_after = leaf_params.not_after.min(not_after(&authority.cert_pem)?);
    if leaf_params.not_after <= OffsetDateTime::now_utc() {
        return Err(WebCertError::InvalidAuthority);
    }
    revocation::apply_leaf(authority, &mut leaf_params)?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &authority_issuer)?;

    let cert_pem = leaf_cert.pem();
    let full_chain_pem = join_pem_chain(&[&cert_pem, &authority.chain_pem]);

    Ok(LeafCertificate {
        cert_pem,
        key_pem: leaf_key.serialize_pem(),
        full_chain_pem,
        dns_names: validated_names,
    })
}

struct CsrPublicKey {
    alg: &'static SignatureAlgorithm,
    raw: Vec<u8>,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }
}

/// Signs an externally generated PKCS#10 DER CSR (e.g. from local ACME v2) under
/// `authority`, verifying the CSR proof-of-possession signature, strictly enforcing
/// that every requested DNS name lies within `authority.machine_domain`, and
/// embedding the machine's SPIFFE URI SAN.
pub fn issue_leaf_cert_from_csr(
    authority: &MachineWebAuthority,
    csr_der: &[u8],
    dns_names: &[String],
    validity_days: u32,
) -> Result<LeafCertificate, WebCertError> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer as _;

    if validity_days == 0 {
        return Err(WebCertError::InvalidName(
            "validity_days must be greater than zero".to_owned(),
        ));
    }
    if dns_names.is_empty() {
        return Err(WebCertError::InvalidName(
            "at least one DNS name is required".to_owned(),
        ));
    }
    let machine_domain = normalize_dns_name(&authority.machine_domain, false)?;
    let mut validated_names = Vec::with_capacity(dns_names.len());
    for raw in dns_names {
        let normalized = normalize_dns_name(raw, true)?;
        if !is_within_domain(&normalized, &machine_domain) {
            return Err(WebCertError::InvalidName(format!(
                "DNS name `{normalized}` is outside machine authority domain `{machine_domain}`"
            )));
        }
        validated_names.push(normalized);
    }

    let (rest, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|_| WebCertError::InvalidName("malformed PKCS#10 DER CSR".into()))?;
    if !rest.is_empty() || csr.verify_signature().is_err() {
        return Err(WebCertError::InvalidName(
            "CSR signature verification failed".into(),
        ));
    }
    let spki = &csr.certification_request_info.subject_pki;
    let oid = spki.algorithm.algorithm.to_id_string();
    let alg: &'static SignatureAlgorithm = match oid.as_str() {
        "1.2.840.10045.2.1" => &PKCS_ECDSA_P256_SHA256,
        "1.3.101.112" => &PKCS_ED25519,
        other => {
            return Err(WebCertError::InvalidName(format!(
                "unsupported CSR public key algorithm OID `{other}`"
            )));
        }
    };
    let pub_key = CsrPublicKey {
        alg,
        raw: spki.subject_public_key.as_ref().to_vec(),
    };

    let spiffe = spiffe_uri_for_machine_domain(&machine_domain);
    let mut leaf_params = build_leaf_params(
        &validated_names,
        spiffe.as_deref(),
        validity_days.min(MACHINE_VALIDITY_DAYS),
    )?;
    leaf_params.not_after = leaf_params.not_after.min(not_after(&authority.cert_pem)?);
    if leaf_params.not_after <= OffsetDateTime::now_utc() {
        return Err(WebCertError::InvalidAuthority);
    }
    let authority_key = KeyPair::from_pem(&authority.key_pem)?;
    let authority_issuer = Issuer::new(
        build_machine_ca_params(&machine_domain, validity_days),
        authority_key,
    );
    revocation::apply_leaf(authority, &mut leaf_params)?;
    let leaf_cert = leaf_params.signed_by(&pub_key, &authority_issuer)?;

    let cert_pem = leaf_cert.pem();
    let full_chain_pem = join_pem_chain(&[&cert_pem, &authority.chain_pem]);
    Ok(LeafCertificate {
        cert_pem,
        key_pem: String::new(),
        full_chain_pem,
        dns_names: validated_names,
    })
}

/// Exports the full certificate chain and private key as PEM files (`<stem>.crt` and `<stem>.key`)
/// suitable for reverse proxies such as Caddy or Traefik.
pub fn export_pem_files(
    dir: &Path,
    stem: &str,
    leaf: &LeafCertificate,
) -> Result<(PathBuf, PathBuf), WebCertError> {
    validate_file_stem(stem)?;
    fs::create_dir_all(dir)?;

    let cert_path = dir.join(format!("{stem}.crt"));
    let key_path = dir.join(format!("{stem}.key"));

    // Stage privately before writing. Atomic replacement also avoids following
    // an existing symlink or truncating a key while readers still use it.
    use std::io::Write;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    builder.prefix(".koi-");
    for (path, pem) in [
        (&cert_path, &leaf.full_chain_pem),
        (&key_path, &leaf.key_pem),
    ] {
        let mut staged = builder.tempfile_in(dir)?;
        staged.write_all(pem.as_bytes())?;
        staged.as_file().sync_all()?;
        staged.persist(path).map_err(|e| e.error)?;
    }
    Ok((cert_path, key_path))
}

fn build_root_ca_params(space_name: &str) -> CertificateParams {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("{space_name} Web Root CA"));
    dn.push(DnType::OrganizationName, space_name);

    let (not_before, not_after) = validity_window_days(ROOT_CA_VALIDITY_DAYS);
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;
    params
}

pub(crate) fn build_suffix_ca_params(suffix: &str) -> CertificateParams {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("Koi Web Authority (.{suffix})"));
    dn.push(DnType::OrganizationName, CA_ORG_NAME);

    let (not_before, not_after) = validity_window_days(SUFFIX_CA_VALIDITY_DAYS);
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;
    params.name_constraints = Some(domain_name_constraints(suffix));
    params
}

pub(crate) fn build_machine_ca_params(
    machine_domain: &str,
    validity_days: u32,
) -> CertificateParams {
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("Koi Machine Authority ({machine_domain})"),
    );
    dn.push(DnType::OrganizationName, CA_ORG_NAME);

    let (not_before, not_after) = validity_window_days(i64::from(validity_days));
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;
    params.name_constraints = Some(domain_name_constraints(machine_domain));
    params
}

fn build_leaf_params(
    dns_names: &[String],
    spiffe_uri: Option<&str>,
    validity_days: u32,
) -> Result<CertificateParams, WebCertError> {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, &dns_names[0]);
    dn.push(DnType::OrganizationName, CA_ORG_NAME);

    let (not_before, not_after) = validity_window_days(i64::from(validity_days));
    let mut params = CertificateParams::new(dns_names.to_vec())?;
    if let Some(uri) = spiffe_uri {
        let ia5 = Ia5String::try_from(uri.to_owned())?;
        params.subject_alt_names.push(SanType::URI(ia5));
    }
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;
    Ok(params)
}

fn domain_name_constraints(domain: &str) -> NameConstraints {
    NameConstraints {
        permitted_subtrees: vec![
            GeneralSubtree::DnsName(format!(".{domain}")),
            GeneralSubtree::DnsName(domain.to_owned()),
        ],
        excluded_subtrees: Vec::new(),
    }
}

fn validity_window_days(days: i64) -> (OffsetDateTime, OffsetDateTime) {
    let now = OffsetDateTime::now_utc();
    (
        now - Duration::hours(CLOCK_SKEW_BUFFER_HOURS),
        now + Duration::days(days),
    )
}

fn join_pem_chain(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    out
}

fn normalize_dns_label(raw: &str) -> Result<String, WebCertError> {
    let label = raw.trim().to_ascii_lowercase();
    if !is_valid_dns_label(&label) {
        return Err(WebCertError::InvalidName(format!(
            "invalid DNS label `{raw}`"
        )));
    }
    Ok(label)
}

fn normalize_dns_name(raw: &str, allow_wildcard: bool) -> Result<String, WebCertError> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_NAME_LEN {
        return Err(WebCertError::InvalidName(format!(
            "invalid DNS name `{raw}`"
        )));
    }

    let (prefix, rest) = if allow_wildcard {
        if let Some(stripped) = trimmed.strip_prefix("*.") {
            ("*.", stripped)
        } else {
            ("", trimmed.as_str())
        }
    } else {
        ("", trimmed.as_str())
    };

    if rest.is_empty() || rest.starts_with('.') {
        return Err(WebCertError::InvalidName(format!(
            "invalid DNS name `{raw}`"
        )));
    }

    for label in rest.split('.') {
        if !is_valid_dns_label(label) {
            return Err(WebCertError::InvalidName(format!(
                "invalid DNS label `{label}` in `{raw}`"
            )));
        }
    }

    Ok(format!("{prefix}{rest}"))
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DNS_LABEL_LEN
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_within_domain(dns_name: &str, machine_domain: &str) -> bool {
    let base = dns_name.strip_prefix("*.").unwrap_or(dns_name);
    base == machine_domain || base.ends_with(&format!(".{machine_domain}"))
}

fn validate_file_stem(stem: &str) -> Result<(), WebCertError> {
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(WebCertError::InvalidName(format!(
            "invalid export file stem `{stem}`"
        )));
    }
    Ok(())
}

// Validate the actual signing keys as well as the chain. A disposable leaf
// exercises the same name constraints, key usage and signatures as a client.
pub fn not_after(pem: &str) -> Result<OffsetDateTime, WebCertError> {
    let der = single_certificate(pem)?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|_| WebCertError::InvalidAuthority)?;
    Ok(cert.validity().not_after.to_datetime())
}

pub(super) fn fingerprint(pem: &str) -> Result<String, WebCertError> {
    Ok(crate::web_pki::sha256_hex(&single_certificate(pem)?))
}

fn single_certificate(
    pem: &str,
) -> Result<rustls::pki_types::CertificateDer<'static>, WebCertError> {
    crate::web_pki::certificate(pem).ok_or(WebCertError::InvalidAuthority)
}

pub(super) fn check_commitment(
    body: &koi_roster::RosterBody,
    pem: &str,
) -> Result<(), WebCertError> {
    if body
        .web_root_sha256
        .as_ref()
        .is_some_and(|expected| *expected != crate::web_pki::sha256_hex(pem.as_bytes()))
        || !crate::web_pki::root_valid(pem)
    {
        return Err(WebCertError::InvalidAuthority);
    }
    Ok(())
}

pub(super) fn check_root(pinned: Option<&str>, offered: &str) -> Result<(), WebCertError> {
    let der = single_certificate(offered)?;
    if let Some(known) = pinned
        && single_certificate(known)? != der
    {
        return Err(WebCertError::InvalidAuthority);
    }
    Ok(())
}

pub(super) fn verify_machine(
    root: &str,
    authority: &MachineWebAuthority,
    expected: &str,
) -> Result<(), WebCertError> {
    use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
    if authority.machine_domain != expected {
        return Err(WebCertError::InvalidAuthority);
    }
    let chain = CertificateDer::pem_slice_iter(authority.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| WebCertError::InvalidAuthority)?;
    let (_, suffix) = expected
        .split_once('.')
        .ok_or(WebCertError::InvalidAuthority)?;
    if chain.len() != 2
        || chain[0] != single_certificate(&authority.cert_pem)?
        || !crate::web_pki::suffix_valid(root, &chain[1], suffix)
    {
        return Err(WebCertError::InvalidAuthority);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(single_certificate(root)?)
        .map_err(|_| WebCertError::InvalidAuthority)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        roots.into(),
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .build()
    .map_err(|_| WebCertError::InvalidAuthority)?;
    let test = issue_leaf_cert(authority, &[expected.to_owned()], 1)?;
    let name = ServerName::try_from(expected).map_err(|_| WebCertError::InvalidAuthority)?;
    verifier
        .verify_server_cert(
            &single_certificate(&test.cert_pem)?,
            &chain,
            &name,
            &[],
            UnixTime::now(),
        )
        .map_err(|_| WebCertError::InvalidAuthority)?;
    Ok(())
}

pub(super) fn verify_bundle(
    bundle: &WebRootBundle,
    pin: Option<&str>,
    suffix: &str,
    name: &str,
) -> Result<(), WebCertError> {
    check_root(pin, &bundle.root_cert_pem)?;
    if bundle.suffix != suffix {
        return Err(WebCertError::InvalidAuthority);
    }
    revocation::verify_publication(bundle)?;
    let label = koi_wire::sanitize_dns_label(name);
    let machine = issue_machine_authority(bundle, &label, 1)?;
    verify_machine(
        &bundle.root_cert_pem,
        &machine,
        &format!("{label}.{suffix}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn pem_export_is_private_even_when_replacing_an_existing_public_path() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.key");
        let other = dir.path().join("other");
        fs::write(&other, "untouched").unwrap();
        symlink(&other, &path).unwrap();
        let leaf = LeafCertificate {
            key_pem: "private".into(),
            cert_pem: String::new(),
            full_chain_pem: String::new(),
            dns_names: Vec::new(),
        };
        export_pem_files(dir.path(), "service", &leaf).unwrap();
        assert_eq!(fs::read_to_string(other).unwrap(), "untouched");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn suffix_authority_is_exact_even_when_the_signature_is_good() {
        let root = WebRootBundle::generate("test", "example.internal").unwrap();
        let der = single_certificate(&root.suffix_ca_cert_pem).unwrap();
        assert!(crate::web_pki::suffix_valid(
            &root.root_cert_pem,
            &der,
            "example.internal"
        ));
        assert!(!crate::web_pki::suffix_valid(
            &root.root_cert_pem,
            &der,
            "internal"
        ));
        assert!(!crate::web_pki::suffix_valid(
            &root.root_cert_pem,
            &der,
            "child.example.internal"
        ));
    }
}
