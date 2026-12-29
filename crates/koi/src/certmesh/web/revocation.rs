//! Issuer-scoped RFC 5280 publication. A machine CA (and every leaf below
//! it) is the unit of revocation. No blanket "good" response for serials.
use super::*;
use rcgen::{
    CertificateRevocationListParams, CrlDistributionPoint, CrlIssuingDistributionPoint,
    KeyIdMethod, RevokedCertParams, SerialNumber,
};

fn point(uri: String) -> CrlDistributionPoint {
    CrlDistributionPoint { uris: vec![uri] }
}

fn sign(
    issuer: &Issuer<'_, &KeyPair>,
    number: u64,
    until: OffsetDateTime,
    partition: Option<String>,
    revoked_certs: Vec<RevokedCertParams>,
) -> Result<Vec<u8>, WebCertError> {
    let now = OffsetDateTime::now_utc();
    if until <= now {
        return Err(WebCertError::InvalidAuthority);
    }
    let crl = CertificateRevocationListParams {
        this_update: now - Duration::minutes(2),
        next_update: until,
        crl_number: SerialNumber::from(number),
        issuing_distribution_point: partition.map(|url| CrlIssuingDistributionPoint {
            distribution_point: point(url),
            scope: None,
        }),
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)?;
    Ok(crl.der().to_vec())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RootPublication {
    pub root_id: String,
    pub der: Vec<u8>,
}

impl RootPublication {
    pub(super) fn create(
        origin: &str,
        pem: &str,
        issuer: &Issuer<'_, &KeyPair>,
        params: &mut CertificateParams,
    ) -> Result<Self, WebCertError> {
        let root_id = fingerprint(pem)?;
        params.crl_distribution_points.push(point(format!(
            "{origin}/.well-known/koi/crl/{root_id}/root.crl"
        )));
        // The offline root signs exactly one CA and is then destroyed. As for
        // any trust anchor, compromise requires retiring the anchor itself.
        let der = sign(issuer, 1, params.not_after, None, vec![])?;
        Ok(Self { root_id, der })
    }
}

impl WebRootBundle {
    pub fn generate_published(
        space: &str,
        suffix: &str,
        founder: &str,
        port: u16,
    ) -> Result<Self, WebCertError> {
        let origin = pond_origin(founder, suffix, port)?;
        Self::generate_inner(space, suffix, Some(&origin))
    }
}

pub fn pond_origin(label: &str, suffix: &str, port: u16) -> Result<String, WebCertError> {
    let label = normalize_dns_label(label)?;
    let suffix = normalize_dns_name(suffix, false)?;
    let host = normalize_dns_name(&format!("koi.{label}.{suffix}"), false)?;
    Ok(format!("http://{host}:{port}"))
}

pub(super) struct Distribution {
    url: String,
    serial: [u8; 16],
}

impl Distribution {
    pub(super) fn apply(&self, params: &mut CertificateParams) {
        params.serial_number = Some(SerialNumber::from_slice(&self.serial));
        params.crl_distribution_points.push(point(self.url.clone()));
    }
}

/// Read the signed issuer address, so journal and link metadata cannot
/// omit or redirect a distribution point independently of the certificate.
fn distribution(pem: &str) -> Result<Option<(String, String)>, WebCertError> {
    use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
    let der = single_certificate(pem)?;
    let invalid = WebCertError::InvalidAuthority;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|_| WebCertError::InvalidAuthority)?;
    let mut found = None;
    for ext in cert.extensions() {
        if ext.oid != x509_parser::oid_registry::OID_X509_EXT_CRL_DISTRIBUTION_POINTS {
            continue;
        }
        let ParsedExtension::CRLDistributionPoints(points) = ext.parsed_extension() else {
            return Err(invalid);
        };
        if points.len() != 1 || found.is_some() {
            return Err(invalid);
        }
        let Some(DistributionPointName::FullName(names)) = &points[0].distribution_point else {
            return Err(invalid);
        };
        let [GeneralName::URI(uri)] = names.as_slice() else {
            return Err(invalid);
        };
        found = Some((
            uri.to_string(),
            koi_roster::crypto::hex_encode(cert.raw_serial()),
        ));
    }
    Ok(found)
}

pub(super) fn apply_leaf(
    authority: &MachineWebAuthority,
    params: &mut CertificateParams,
) -> Result<(), WebCertError> {
    if let Some((uri, serial)) = distribution(&authority.cert_pem)? {
        let base = uri
            .rsplit_once("/machines-")
            .map(|(base, _)| base)
            .ok_or(WebCertError::InvalidAuthority)?;
        params
            .crl_distribution_points
            .push(point(format!("{base}/{serial}.crl")));
    }
    Ok(())
}

pub(in crate::certmesh) fn verify_publication(bundle: &WebRootBundle) -> Result<(), WebCertError> {
    let point = distribution(&bundle.suffix_ca_cert_pem)?;
    let Some(root) = &bundle.publication else {
        return if point.is_none() {
            Ok(())
        } else {
            Err(WebCertError::InvalidAuthority)
        };
    };
    let der = single_certificate(&bundle.root_cert_pem)?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|_| WebCertError::InvalidAuthority)?;
    let (rest, list) =
        x509_parser::parse_x509_crl(&root.der).map_err(|_| WebCertError::InvalidAuthority)?;
    if !rest.is_empty()
        || root.root_id != fingerprint(&bundle.root_cert_pem)?
        || !point.is_some_and(|(url, _)| {
            url.ends_with(&format!("/.well-known/koi/crl/{}/root.crl", root.root_id))
        })
        || list.issuer() != cert.subject()
        || list.verify_signature(cert.public_key()).is_err()
    {
        return Err(WebCertError::InvalidAuthority);
    }
    Ok(())
}

/// Public material only. Never retain the machine signing key in the issuance log.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Issuance {
    pub root_id: String,
    pub member: String,
    pub admitted: u64,
    pub label: String,
    pub serial: [u8; 16],
    pub expires: i64,
    pub revoked_at: Option<i64>,
    pub leaves: Vec<u8>,
}

pub(crate) fn machine_file(keeper: &koi_roster::MachineKeyId) -> String {
    format!("machines-{}.crl", keeper.0)
}

pub(crate) fn issue(
    bundle: &WebRootBundle,
    machine_url: &str,
    member: &koi_roster::MemberEntry,
) -> Result<(MachineWebAuthority, Issuance), WebCertError> {
    let root = bundle
        .publication
        .as_ref()
        .ok_or(WebCertError::InvalidAuthority)?;
    let mut serial = rand::random::<[u8; 16]>();
    serial[0] = (serial[0] & 0x7f) | 0x01;
    let distribution = Distribution {
        url: machine_url.to_owned(),
        serial,
    };
    let label = koi_wire::sanitize_dns_label(&member.name);
    let auth = issue_machine_inner(bundle, &label, MACHINE_VALIDITY_DAYS, Some(&distribution))?;
    let key = KeyPair::from_pem(&auth.key_pem)?;
    let params = build_machine_ca_params(&auth.machine_domain, MACHINE_VALIDITY_DAYS);
    let issuer = Issuer::from_params(&params, &key);
    let end = not_after(&auth.cert_pem)?;
    // All leaves are retired together by revoking this unique machine CA.
    let leaves = sign(&issuer, 1, end, None, vec![])?;
    Ok((
        auth,
        Issuance {
            root_id: root.root_id.clone(),
            serial,
            member: member.key_id.0.clone(),
            admitted: member.admitted_at_ms,
            label,
            expires: end.unix_timestamp(),
            revoked_at: None,
            leaves,
        },
    ))
}

pub(crate) fn machines<'a>(
    bundle: &WebRootBundle,
    machine_url: &str,
    records: impl Iterator<Item = &'a Issuance>,
    number: u64,
) -> Result<Vec<u8>, WebCertError> {
    let root = bundle
        .publication
        .as_ref()
        .ok_or(WebCertError::InvalidAuthority)?;
    let key = KeyPair::from_pem(&bundle.suffix_ca_key_pem)?;
    let params = build_suffix_ca_params(&bundle.suffix);
    let issuer = Issuer::from_params(&params, &key);
    let now = OffsetDateTime::now_utc();
    let mut revoked = Vec::new();
    for r in records.filter(|r| r.root_id == root.root_id && r.expires > now.unix_timestamp()) {
        if let Some(ts) = r.revoked_at {
            revoked.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&r.serial),
                revocation_time: OffsetDateTime::from_unix_timestamp(ts)
                    .map_err(|_| WebCertError::InvalidAuthority)?,
                reason_code: None,
                invalidity_date: None,
            });
        }
    }
    // Each keeper publishes the partition of certificates it actually issued.
    let url = machine_url.to_owned();
    sign(
        &issuer,
        number,
        (now + Duration::minutes(10)).min(not_after(&bundle.suffix_ca_cert_pem)?),
        Some(url),
        revoked,
    )
}
#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    // Independent roots keep Cryptnet's URL cache from masking the negative case.
    // Only the public root reaches disk. Do not modify any Windows trust store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schannel_curl_checks_online_machine_revocation() {
        let version = std::process::Command::new("curl.exe")
            .arg("--version")
            .output()
            .unwrap();
        if !String::from_utf8_lossy(&version.stdout).contains("Schannel") {
            return;
        }
        for revoked in [false, true] {
            let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", http.local_addr().unwrap());
            let bundle =
                WebRootBundle::generate_inner("Koi canary", "internal", Some(&origin)).unwrap();
            let key = koi_roster::KeyPair::generate().unwrap();
            let member = koi_roster::MemberEntry {
                key_id: key.key_id(),
                public_key: key.public_key().clone(),
                name: "canary".into(),
                duties: vec![],
                tags: vec![],
                evidence: koi_roster::AdmissionEvidence::Recovery,
                admitted_at_ms: 1,
            };
            let file = machine_file(&member.key_id);
            let url = format!(
                "{origin}/.well-known/koi/crl/{}/{file}",
                bundle.publication.as_ref().unwrap().root_id
            );
            let (auth, mut record) = issue(&bundle, &url, &member).unwrap();
            let leaf = issue_leaf_cert(&auth, &["koi.canary.internal".into()], 1).unwrap();
            if revoked {
                record.revoked_at = Some(OffsetDateTime::now_utc().unix_timestamp());
            }
            let root = bundle.publication.as_ref().unwrap();
            let prefix = format!("/.well-known/koi/crl/{}", root.root_id);
            let lists = [
                ("root.crl".to_owned(), root.der.clone()),
                (
                    file,
                    machines(&bundle, &url, [&record].into_iter(), 1).unwrap(),
                ),
                (
                    format!("{}.crl", koi_roster::crypto::hex_encode(&record.serial)),
                    record.leaves,
                ),
            ];
            let mut app = axum::Router::new();
            for (name, der) in lists {
                app = app.route(
                    &format!("{prefix}/{name}"),
                    axum::routing::get(move || async move {
                        ([("content-type", "application/pkix-crl")], der)
                    }),
                );
            }
            let server = tokio::spawn(async move { axum::serve(http, app).await.unwrap() });
            let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = https.local_addr().unwrap().port();
            let config = rustls::ServerConfig::builder_with_provider(
                rustls::crypto::aws_lc_rs::default_provider().into(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_slice_iter(leaf.full_chain_pem.as_bytes())
                    .collect::<Result<_, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
            let tls = tokio::spawn(async move {
                let (stream, _) = https.accept().await.unwrap();
                if let Ok(mut s) = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
                    .accept(stream)
                    .await
                    && s.read(&mut [0; 4096]).await.unwrap_or_default() > 0
                {
                    s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                    let _ = s.shutdown().await;
                }
            });
            let dir = tempfile::tempdir().unwrap();
            let pem = dir.path().join("root.pem");
            fs::write(&pem, &bundle.root_cert_pem).unwrap();
            let result = tokio::task::spawn_blocking(move || {
                std::process::Command::new("curl.exe")
                    .args([
                        "-q",
                        "--noproxy",
                        "*",
                        "-sS",
                        "--max-time",
                        "15",
                        "--cacert",
                    ])
                    .arg(pem)
                    .args([
                        "--resolve",
                        &format!("koi.canary.internal:{port}:127.0.0.1"),
                        &format!("https://koi.canary.internal:{port}/"),
                    ])
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            server.abort();
            tls.abort();
            if revoked {
                assert_eq!(result.status.code(), Some(60), "{result:?}");
                assert!(
                    String::from_utf8_lossy(&result.stderr)
                        .to_lowercase()
                        .contains("revoked"),
                    "{result:?}"
                );
            } else {
                assert!(result.status.success(), "{result:?}");
                assert_eq!(&result.stdout, b"ok");
            }
        }
    }
}
