use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub async fn https_get_with_web_root(
    web_root_pem: &str,
    tls_addr: SocketAddr,
    fqdn: &str,
    path: &str,
) -> String {
    let mut roots = RootCertStore::empty();
    let root_der =
        CertificateDer::from_pem_slice(web_root_pem.as_bytes()).expect("parse web root PEM");
    roots.add(root_der).expect("add web root to empty store");
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));

    let tcp = TcpStream::connect(tls_addr)
        .await
        .expect("connect TLS front-door");
    let server_name = ServerName::try_from(fqdn.to_owned()).expect("valid SNI");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 handshake verified solely against local Web Root CA");

    let req = format!("GET {path} HTTP/1.1\r\nHost: {fqdn}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.expect("write request");
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.expect("read response");
    String::from_utf8_lossy(&buf).into_owned()
}
