//! The web branch's certificates (ADR-048 section 5): P-256 keys, the root
//! and the suffix-limited authority made at founding, machine and renewal
//! authorities, the short-lived certificates a machine issues itself, and
//! the revocation list.
//!
//! Every authority below the root carries name limits on an intermediate,
//! where row 0.1 found clients enforce them: the suffix for the suffix and
//! renewal authorities, one machine's own name for its machine authority,
//! and every IP address excluded. Each authority certificate has a subject
//! of its own (its serial is in it), so a restored machine's new authority
//! never shares a subject with the revoked one.

use std::{collections::BTreeSet, time::Duration};

use aws_lc_rs::{
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CidrSubnet, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, PublicKeyData, RevocationReason, RevokedCertParams,
    SanType, SerialNumber, SignatureAlgorithm,
};
use time::OffsetDateTime;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::{Result, document::POINT};

/// An uncompressed P-256 public point.
pub type Point = [u8; POINT];

/// Why an authority is not signed: the key it would be over is burned.
pub const BURNED: &str = "Refused: an authority over this key was revoked, and no authority is \
     signed over that key again. Its holder makes a new key, and the next approval signs it";

/// The keys no authority is signed over again (review H5): every key that
/// a revoked authority names. Chromium distrusts by key, and Schannel links
/// a certificate to its issuer by key identifier, so a new authority over
/// such a key would be refused with the old one where it is distrusted, or
/// bring back what the old one signed where it is not. Each function here
/// that signs an authority checks it, whoever signs.
#[derive(Clone, Debug, Default)]
pub struct Burned(BTreeSet<Point>);

impl Burned {
    /// The keys named by those `known` authorities whose serial is in
    /// `revoked`.
    pub fn of<'a>(
        revoked: &BTreeSet<Vec<u8>>,
        known: impl IntoIterator<Item = &'a [u8]>,
    ) -> Burned {
        let mut burned = Burned::default();
        for der in known {
            if let Ok(i) = Info::read(der)
                && revoked.contains(&i.serial)
            {
                burned.0.extend(i.point);
            }
        }
        burned
    }

    /// Burns the key `der` names, an authority revoked now; returns its
    /// serial for the revocation list.
    pub fn revoke(&mut self, der: &[u8]) -> Option<Vec<u8>> {
        let i = Info::read(der).ok()?;
        self.0.extend(i.point);
        Some(i.serial)
    }

    pub fn extend(&mut self, other: Burned) {
        self.0.extend(other.0);
    }

    pub fn holds(&self, point: &Point) -> bool {
        self.0.contains(point)
    }

    fn check(&self, point: &Point) -> Result<()> {
        if self.holds(point) {
            return Err(BURNED.into());
        }
        Ok(())
    }
}

/// How far back a certificate's start is set, for clocks that disagree a
/// little (the plan's clock tolerance).
pub const BACKDATE_MS: u64 = 5 * 60 * 1000;

/// A new P-256 key, as PKCS#8.
pub fn generate_key() -> Result<Zeroizing<Vec<u8>>> {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
        .map_err(|_| "Could not make a web key")?;
    Ok(Zeroizing::new(
        pair.to_pkcs8v1()
            .map_err(|_| "Could not encode a web key")?
            .as_ref()
            .to_vec(),
    ))
}

/// The PKCS#8 form of a key derived elsewhere (the suffix authority's, from
/// the words).
pub fn pkcs8_of(pair: &EcdsaKeyPair) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        pair.to_pkcs8v1()
            .map_err(|_| "Could not encode a web key")?
            .as_ref()
            .to_vec(),
    ))
}

/// The public point of a PKCS#8 P-256 key.
pub fn point_of(pkcs8: &[u8]) -> Result<Point> {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
        .map_err(|_| "Not a P-256 web key")?;
    pair.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "Not a P-256 web key".into())
}

fn signer(pkcs8: &[u8]) -> Result<KeyPair> {
    KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(pkcs8), &PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "Not a P-256 web key".into())
}

/// A public key known only by its point: a member's web key, or a keeper's
/// renewal key, which never leave their machines.
struct Public(Point);

impl PublicKeyData for Public {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

fn at(ms: u64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp((ms / 1000) as i64).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn serial() -> Result<[u8; 16]> {
    let mut s = [0u8; 16];
    SystemRandom::new()
        .fill(&mut s)
        .map_err(|_| "No random source")?;
    // Positive, and never a leading zero byte that DER would strip.
    s[0] = (s[0] & 0x7f) | 0x40;
    Ok(s)
}

fn hex8(serial: &[u8]) -> String {
    serial.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

/// What every authority below the root shares.
fn authority_params(
    common_name: String,
    serial: &[u8],
    permitted: &[&str],
    path_len: u8,
    now_ms: u64,
    lifetime: Duration,
) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, common_name);
    p.serial_number = Some(SerialNumber::from_slice(serial));
    p.not_before = at(now_ms.saturating_sub(BACKDATE_MS));
    p.not_after = at(now_ms + lifetime.as_millis() as u64);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: permitted
            .iter()
            .map(|p| GeneralSubtree::DnsName((*p).to_owned()))
            .collect(),
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    p.use_authority_key_identifier_extension = true;
    p.key_identifier_method = KeyIdMethod::Sha256;
    p
}

fn issuer<'a>(cert: &[u8], pkcs8: &[u8]) -> Result<Issuer<'a, KeyPair>> {
    Issuer::from_ca_cert_der(&CertificateDer::from(cert), signer(pkcs8)?)
        .map_err(|_| "Not an authority certificate".into())
}

/// The root lasts this long; replacing it is signed with the words.
pub const ROOT_LIFETIME: Duration = Duration::from_secs(25 * 365 * 86_400);

/// Founding's web part: a root whose key is made here and destroyed when
/// this returns, and the suffix-limited authority it signs over the key
/// the words derive. The root signs nothing else, ever.
pub fn found(suffix: &str, authority_pkcs8: &[u8], now_ms: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "Could not make the web root's key")?;
    let mut root = CertificateParams::default();
    root.distinguished_name = rcgen::DistinguishedName::new();
    root.distinguished_name
        .push(DnType::CommonName, format!("Koi web root {suffix}"));
    root.serial_number = Some(SerialNumber::from_slice(&serial()?));
    root.not_before = at(now_ms.saturating_sub(BACKDATE_MS));
    root.not_after = at(now_ms + ROOT_LIFETIME.as_millis() as u64);
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(3));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root.key_identifier_method = KeyIdMethod::Sha256;
    let root_cert = root
        .self_signed(&root_key)
        .map_err(|_| "Could not sign the web root")?;
    let root_issuer = Issuer::new(root, root_key);
    let s = serial()?;
    let params = authority_params(
        format!("Koi web authority {suffix}"),
        &s,
        &[suffix],
        2,
        now_ms,
        ROOT_LIFETIME,
    );
    let point = point_of(authority_pkcs8)?;
    let authority = params
        .signed_by(&Public(point), &root_issuer)
        .map_err(|_| "Could not sign the web authority")?;
    // The root's key goes with `root_issuer` here.
    Ok((root_cert.der().to_vec(), authority.der().to_vec()))
}

/// A machine web authority: limited to `name.suffix` and below, over the
/// machine's own web key, signed by `issuer_cert` (the suffix authority, or
/// a keeper's renewal authority). A client-only member's authority issues
/// client certificates only.
#[allow(clippy::too_many_arguments)]
pub fn machine_authority(
    burned: &Burned,
    issuer_cert: &[u8],
    issuer_pkcs8: &[u8],
    point: &Point,
    name: &str,
    suffix: &str,
    client_only: bool,
    now_ms: u64,
    lifetime: Duration,
) -> Result<Vec<u8>> {
    burned.check(point)?;
    let s = serial()?;
    let host = format!("{name}.{suffix}");
    let mut params = authority_params(
        format!("Koi web authority {host} {}", hex8(&s)),
        &s,
        &[&host],
        0,
        now_ms,
        lifetime,
    );
    params.extended_key_usages = vec![if client_only {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    }];
    if !client_only {
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
    }
    let issuer = issuer(issuer_cert, issuer_pkcs8)?;
    Ok(params
        .signed_by(&Public(*point), &issuer)
        .map_err(|_| "Could not sign a machine web authority")?
        .der()
        .to_vec())
}

/// A keeper's renewal authority: limited to the suffix, over the keeper's
/// own renewal key, signed by the suffix authority.
#[allow(clippy::too_many_arguments)]
pub fn renewal_authority(
    burned: &Burned,
    suffix_cert: &[u8],
    suffix_pkcs8: &[u8],
    point: &Point,
    keeper: &str,
    suffix: &str,
    now_ms: u64,
    lifetime: Duration,
) -> Result<Vec<u8>> {
    burned.check(point)?;
    let s = serial()?;
    let params = authority_params(
        format!("Koi renewal authority {keeper}.{suffix} {}", hex8(&s)),
        &s,
        &[suffix],
        1,
        now_ms,
        lifetime,
    );
    let issuer = issuer(suffix_cert, suffix_pkcs8)?;
    Ok(params
        .signed_by(&Public(*point), &issuer)
        .map_err(|_| "Could not sign a renewal authority")?
        .der()
        .to_vec())
}

/// The guest issuer's authority: limited to `permitted` (its role name and
/// each guest's name under the suffix), over the issuer's own guest key,
/// signed by `issuer_cert` (the suffix authority, or a keeper's renewal
/// authority). It issues server certificates for those names only.
#[allow(clippy::too_many_arguments)]
pub fn guest_authority(
    burned: &Burned,
    issuer_cert: &[u8],
    issuer_pkcs8: &[u8],
    point: &Point,
    holder: &str,
    suffix: &str,
    permitted: &[String],
    now_ms: u64,
    lifetime: Duration,
) -> Result<Vec<u8>> {
    burned.check(point)?;
    if permitted.is_empty() {
        return Err("A guest authority names at least one name".into());
    }
    let s = serial()?;
    let names: Vec<&str> = permitted.iter().map(String::as_str).collect();
    let mut params = authority_params(
        format!("Koi guest authority {holder}.{suffix} {}", hex8(&s)),
        &s,
        &names,
        0,
        now_ms,
        lifetime,
    );
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = issuer(issuer_cert, issuer_pkcs8)?;
    Ok(params
        .signed_by(&Public(*point), &issuer)
        .map_err(|_| "Could not sign a guest authority")?
        .der()
        .to_vec())
}

/// A guest's certificate (DER) and, on the bundle route, the key made for it
/// (PKCS#8).
pub type GuestCertificate = (Vec<u8>, Option<Zeroizing<Vec<u8>>>);

/// The label a bundle's certificate carries in its subject, so every place
/// that shows the certificate shows it (ADR-048 section 5: the weakest
/// route, where the key crossed once).
pub const BUNDLE_LABEL: &str =
    "Koi bundle: the key was made by Koi and crossed once (weakest route)";

/// A certificate this machine issues itself from its machine authority,
/// for `names`, with a key made for it. Returns the certificate and the
/// key (PKCS#8).
pub fn certificate(
    authority_cert: &[u8],
    web_pkcs8: &[u8],
    names: &[String],
    client_only: bool,
    now_ms: u64,
    lifetime: Duration,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let key = generate_key()?;
    let p = leaf_params(names, client_only, now_ms, lifetime)?;
    let issuer = issuer(authority_cert, web_pkcs8)?;
    let cert = p
        .signed_by(&Public(point_of(&key)?), &issuer)
        .map_err(|_| "Could not sign a certificate")?;
    Ok((cert.der().to_vec(), key))
}

/// A certificate this machine issues from its machine authority for a
/// request another program on it made (the local ACME endpoint): `names`
/// only, over the request's key once its signature checks. Nothing else in
/// the request is taken.
pub fn certificate_for_request(
    authority_cert: &[u8],
    web_pkcs8: &[u8],
    names: &[String],
    request_der: &[u8],
    now_ms: u64,
    lifetime: Duration,
) -> Result<Vec<u8>> {
    use x509_parser::prelude::FromDer;
    let (rest, request) =
        x509_parser::certification_request::X509CertificationRequest::from_der(request_der)
            .map_err(|_| "Not a certificate request")?;
    if !rest.is_empty() {
        return Err("Bytes after the certificate request".into());
    }
    request
        .verify_signature()
        .map_err(|_| "The certificate request's signature does not check")?;
    let key =
        rcgen::SubjectPublicKeyInfo::from_der(request.certification_request_info.subject_pki.raw)
            .map_err(|_| "The certificate request's key is not one this machine signs for")?;
    let p = leaf_params(names, false, now_ms, lifetime)?;
    let cert = p
        .signed_by(&key, &issuer(authority_cert, web_pkcs8)?)
        .map_err(|_| "Could not sign a certificate")?;
    Ok(cert.der().to_vec())
}

/// A guest's certificate for `names` from `authority_cert` (the suffix
/// authority on the operator's computer): over the key of a signing request
/// once its signature checks, or, for a bundle, over a key made here, which
/// is returned (PKCS#8) and carries [`BUNDLE_LABEL`] in its subject.
pub fn guest_certificate(
    authority_cert: &[u8],
    authority_pkcs8: &[u8],
    names: &[String],
    request_der: Option<&[u8]>,
    now_ms: u64,
    lifetime: Duration,
) -> Result<GuestCertificate> {
    let issuer = issuer(authority_cert, authority_pkcs8)?;
    match request_der {
        Some(der) => Ok((
            certificate_for_request(
                authority_cert,
                authority_pkcs8,
                names,
                der,
                now_ms,
                lifetime,
            )?,
            None,
        )),
        None => {
            let key = generate_key()?;
            let mut p = leaf_params(names, false, now_ms, lifetime)?;
            p.distinguished_name
                .push(DnType::OrganizationalUnitName, BUNDLE_LABEL);
            let cert = p
                .signed_by(&Public(point_of(&key)?), &issuer)
                .map_err(|_| "Could not sign a certificate")?;
            Ok((cert.der().to_vec(), Some(key)))
        }
    }
}

fn leaf_params(
    names: &[String],
    client_only: bool,
    now_ms: u64,
    lifetime: Duration,
) -> Result<CertificateParams> {
    let mut p = CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(
        DnType::CommonName,
        names.first().cloned().unwrap_or_default(),
    );
    p.serial_number = Some(SerialNumber::from_slice(&serial()?));
    p.not_before = at(now_ms.saturating_sub(BACKDATE_MS));
    p.not_after = at(now_ms + lifetime.as_millis() as u64);
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = if client_only {
        vec![ExtendedKeyUsagePurpose::ClientAuth]
    } else {
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ]
    };
    p.subject_alt_names = names
        .iter()
        .map(|n| {
            Ok(SanType::DnsName(
                n.clone().try_into().map_err(|_| "Not a DNS name")?,
            ))
        })
        .collect::<Result<_>>()?;
    p.use_authority_key_identifier_extension = true;
    p.key_identifier_method = KeyIdMethod::Sha256;
    Ok(p)
}

/// The revocation list after `add`: the entries of `prior` (when it is a
/// list this authority signed), dropping any revoked longer ago than
/// `keep`, plus the serials in `add`. Signed by the suffix authority.
pub fn revocations(
    suffix_cert: &[u8],
    suffix_pkcs8: &[u8],
    prior: Option<&[u8]>,
    add: &[Vec<u8>],
    now_ms: u64,
    keep: Duration,
    next_update: Duration,
) -> Result<Vec<u8>> {
    let mut entries: Vec<(Vec<u8>, i64)> = Vec::new();
    let mut number: u64 = 1;
    if let Some(prior) = prior {
        let (_, list) = x509_parser::parse_x509_crl(prior).map_err(|_| "Not a revocation list")?;
        number = list
            .crl_number()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0)
            + 1;
        let oldest = (now_ms / 1000) as i64 - keep.as_secs() as i64;
        for r in list.iter_revoked_certificates() {
            let when = r.revocation_date.timestamp();
            if when >= oldest {
                entries.push((r.raw_serial().to_vec(), when));
            }
        }
    }
    for s in add {
        if !entries.iter().any(|(e, _)| e == s) {
            entries.push((s.clone(), (now_ms / 1000) as i64));
        }
    }
    let params = CertificateRevocationListParams {
        this_update: at(now_ms.saturating_sub(BACKDATE_MS)),
        next_update: at(now_ms + next_update.as_millis() as u64),
        crl_number: SerialNumber::from_slice(&number.to_be_bytes()),
        issuing_distribution_point: None,
        revoked_certs: entries
            .into_iter()
            .map(|(s, when)| RevokedCertParams {
                serial_number: SerialNumber::from_slice(&s),
                revocation_time: OffsetDateTime::from_unix_timestamp(when)
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH),
                reason_code: Some(RevocationReason::CessationOfOperation),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let issuer = issuer(suffix_cert, suffix_pkcs8)?;
    Ok(params
        .signed_by(&issuer)
        .map_err(|_| "Could not sign the revocation list")?
        .der()
        .to_vec())
}

/// What the web branch reads from a certificate. Only certificates the
/// roster carries or a keeper returns are read here; the roster's own
/// signature or the chain check came first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub serial: Vec<u8>,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub point: Option<Point>,
    /// The DNS names its name limits permit, for an authority.
    pub permitted: Vec<String>,
    pub subject: Vec<u8>,
    pub issuer: Vec<u8>,
}

impl Info {
    pub fn read(der: &[u8]) -> Result<Info> {
        let (rest, cert) =
            x509_parser::parse_x509_certificate(der).map_err(|_| "Not a certificate")?;
        if !rest.is_empty() {
            return Err("Not a certificate".into());
        }
        let ms = |t: x509_parser::time::ASN1Time| (t.timestamp().max(0) as u64) * 1000;
        let point = cert
            .public_key()
            .subject_public_key
            .data
            .as_ref()
            .try_into()
            .ok();
        let permitted = cert
            .name_constraints()
            .ok()
            .flatten()
            .and_then(|nc| nc.value.permitted_subtrees.as_ref())
            .map(|subtrees| {
                subtrees
                    .iter()
                    .filter_map(|s| match &s.base {
                        x509_parser::extensions::GeneralName::DNSName(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Info {
            serial: cert.raw_serial().to_vec(),
            not_before_ms: ms(cert.validity().not_before),
            not_after_ms: ms(cert.validity().not_after),
            point,
            permitted,
            subject: cert.subject().as_raw().to_vec(),
            issuer: cert.issuer().as_raw().to_vec(),
        })
    }

    /// Whether `parent`'s key signed this certificate.
    pub fn signed_by(der: &[u8], parent: &[u8]) -> bool {
        let (Ok((_, child)), Ok((_, parent))) = (
            x509_parser::parse_x509_certificate(der),
            x509_parser::parse_x509_certificate(parent),
        ) else {
            return false;
        };
        child.issuer() == parent.subject()
            && child.verify_signature(Some(parent.public_key())).is_ok()
    }
}

/// The serials a revocation list names, when `issuer` signed it.
pub fn revoked_serials(list: &[u8], issuer_cert: &[u8]) -> Result<Vec<Vec<u8>>> {
    let (_, crl) = x509_parser::parse_x509_crl(list).map_err(|_| "Not a revocation list")?;
    let (_, issuer) =
        x509_parser::parse_x509_certificate(issuer_cert).map_err(|_| "Not a certificate")?;
    crl.verify_signature(issuer.public_key())
        .map_err(|_| "The revocation list's signature does not verify")?;
    Ok(crl
        .iter_revoked_certificates()
        .map(|r| r.raw_serial().to_vec())
        .collect())
}

/// PEM for one DER certificate.
pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let body = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}
