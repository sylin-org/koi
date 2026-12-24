//! TLS settings for automatic member calls. No ordinary HTTP fallback.
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::{io, sync::Arc};
use tokio_rustls::TlsConnector;

pub(crate) const MESH_PROTOCOL: &[u8] = b"koi-mesh/2";
pub(crate) const EXPORTER: &[u8] = b"EXPORTER-Channel-Binding";

pub(crate) fn connector_for(root: &str, protocol: &[u8]) -> io::Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![protocol.to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}
