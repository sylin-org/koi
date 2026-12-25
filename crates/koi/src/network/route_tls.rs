//! TLS settings for automatic member calls and post-quantum key-exchange policy.
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use std::{io, sync::Arc};
use tokio_rustls::TlsConnector;

pub(crate) const MESH_PROTOCOL: &[u8] = b"koi-mesh/2";
pub(crate) const EXPORTER: &[u8] = b"EXPORTER-Channel-Binding";

/// Returns a `rustls` `CryptoProvider` whose TLS 1.3 key-exchange groups are
/// strictly restricted to hybrid post-quantum ML-KEM groups (zero classical downgrade).
pub fn pq_only_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
    ];
    provider
}

/// Returns `true` when `group` is a NIST FIPS 203 ML-KEM or hybrid ML-KEM group.
pub fn is_post_quantum_kx(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::secp384r1MLKEM1024
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// Classifies the active TLS 1.3 connection's negotiated key-exchange group.
pub fn describe_kx_group(tls: &rustls::CommonState) -> (bool, &'static str) {
    let Some(kx) = tls.negotiated_key_exchange_group() else {
        return (false, "unknown");
    };
    let name = match kx.name() {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768",
        NamedGroup::secp384r1MLKEM1024 => "SecP384r1MLKEM1024",
        NamedGroup::MLKEM768 => "MLKEM768",
        NamedGroup::MLKEM1024 => "MLKEM1024",
        NamedGroup::X25519 => "X25519",
        NamedGroup::secp256r1 => "secp256r1",
        NamedGroup::secp384r1 => "secp384r1",
        _ => "other",
    };
    (is_post_quantum_kx(kx.name()), name)
}

pub(crate) fn connector_for(root: &str, protocol: &[u8]) -> io::Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    // Koi-to-Koi member transport (`koi-mesh/2`) enforces post-quantum hybrid KX
    // with zero classical downgrade; ordinary HTTPS checks still negotiate PQ-first.
    let provider = if protocol == MESH_PROTOCOL {
        Arc::new(pq_only_provider())
    } else {
        Arc::new(default_provider())
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![protocol.to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}
