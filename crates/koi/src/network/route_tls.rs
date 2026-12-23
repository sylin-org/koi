//! TLS settings for isolated, versioned routes. No ordinary HTTP fallback.
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::{io, sync::Arc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub(crate) const PROTOCOL: &[u8] = b"koi-route/1";
pub(crate) const MESH_PROTOCOL: &[u8] = b"koi-mesh/2";
pub(crate) const EXPORTER: &[u8] = b"EXPORTER-Channel-Binding";

pub(crate) fn acceptor(chain: &str, key: &str, alpn: &[u8]) -> io::Result<TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(chain.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?,
            PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub(crate) fn connector(root: &str) -> io::Result<TlsConnector> {
    connector_for(root, PROTOCOL)
}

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
