#![allow(clippy::unwrap_used)]

use axum::{Router, routing::get};
use koi::certmesh::web::{
    WebCertError, WebRootBundle, export_pem_files, issue_leaf_cert, issue_machine_authority,
};
use koi::network::tls_front::TlsFrontDoor;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

const VALIDITY_DAYS: u32 = 30;
const EXPECTED_BODY: &str = "hello-over-trusted-https";

#[tokio::test]
async fn web_pki_and_tls_front_door_end_to_end() {
    // 1. Generate WebRootBundle for "Home Lab" / "home.internal".
    let bundle = WebRootBundle::generate("Home Lab", "home.internal").expect("generate web root");
    assert_eq!(bundle.suffix, "home.internal");
    assert!(bundle.root_cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(bundle.suffix_ca_cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(bundle.suffix_ca_key_pem.contains("BEGIN PRIVATE KEY"));

    // 2. Issue MachineWebAuthority for "nas" and LeafCertificate for ["app.nas.home.internal", "nas.home.internal"].
    let machine_auth =
        issue_machine_authority(&bundle, "nas", VALIDITY_DAYS).expect("issue machine authority");
    assert_eq!(machine_auth.machine_domain, "nas.home.internal");

    let leaf = issue_leaf_cert(
        &machine_auth,
        &[
            "app.nas.home.internal".to_owned(),
            "nas.home.internal".to_owned(),
        ],
        VALIDITY_DAYS,
    )
    .expect("issue leaf cert");
    assert_eq!(
        leaf.dns_names,
        vec!["app.nas.home.internal", "nas.home.internal"]
    );

    // 3. Verify issuing a leaf for "evil.example.com" (and sibling/parent names) is rejected.
    let err = issue_leaf_cert(
        &machine_auth,
        &["evil.example.com".to_owned()],
        VALIDITY_DAYS,
    )
    .expect_err("out-of-domain name must be rejected");
    assert!(matches!(err, WebCertError::InvalidName(_)));

    let sibling_err = issue_leaf_cert(
        &machine_auth,
        &["other.home.internal".to_owned()],
        VALIDITY_DAYS,
    )
    .expect_err("sibling machine domain must be rejected");
    assert!(matches!(sibling_err, WebCertError::InvalidName(_)));

    // 4. Start a real local Axum HTTP backend on 127.0.0.1:0 returning "hello-over-trusted-https".
    let backend_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind backend");
    let backend_addr = backend_listener.local_addr().expect("backend local addr");
    let (backend_tx, backend_rx) = oneshot::channel::<()>();
    let app = Router::new().route("/", get(|| async { EXPECTED_BODY }));
    let backend_task = tokio::spawn(async move {
        let _ = axum::serve(backend_listener, app)
            .with_graceful_shutdown(async move {
                let _ = backend_rx.await;
            })
            .await;
    });

    // 5. Start TlsFrontDoor fronting the backend with leaf.full_chain_pem & leaf.key_pem.
    let front_door = TlsFrontDoor::bind_and_serve(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &leaf.full_chain_pem,
        &leaf.key_pem,
        backend_addr,
    )
    .await
    .expect("start tls front door");
    let front_addr = front_door.local_addr();

    // 6. Connect with a real TlsConnector trusting ONLY bundle.root_cert_pem.
    let mut roots = RootCertStore::empty();
    let root_der =
        CertificateDer::from_pem_slice(bundle.root_cert_pem.as_bytes()).expect("parse root PEM");
    roots.add(root_der).expect("add root cert to store");

    let client_config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("safe default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    // 6a. Valid SNI "app.nas.home.internal" succeeds over TLS 1.3 and serves Axum response.
    let tcp = TcpStream::connect(front_addr)
        .await
        .expect("connect to front door");
    let valid_sni = ServerName::try_from("app.nas.home.internal").expect("valid SNI");
    let mut tls_stream = connector
        .connect(valid_sni, tcp)
        .await
        .expect("TLS handshake for app.nas.home.internal must succeed");
    assert_eq!(
        tls_stream.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );

    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: app.nas.home.internal\r\nConnection: close\r\n\r\n")
        .await
        .expect("write HTTP request");
    tls_stream.flush().await.expect("flush HTTP request");

    let mut response_bytes = Vec::new();
    tls_stream
        .read_to_end(&mut response_bytes)
        .await
        .expect("read HTTP response");
    let response_text = String::from_utf8(response_bytes).expect("utf-8 HTTP response");
    assert!(
        response_text.contains("200 OK"),
        "expected 200 OK, got:\n{response_text}"
    );
    assert!(
        response_text.ends_with(EXPECTED_BODY),
        "expected body `{EXPECTED_BODY}`, got:\n{response_text}"
    );

    // 6b. Mismatched SNI "other.home.internal" fails certificate validation.
    let tcp_bad = TcpStream::connect(front_addr)
        .await
        .expect("connect to front door for negative check");
    let bad_sni = ServerName::try_from("other.home.internal").expect("valid SNI syntax");
    let bad_res = connector.connect(bad_sni, tcp_bad).await;
    assert!(
        bad_res.is_err(),
        "TLS handshake for other.home.internal must fail validation"
    );

    // 7. Test export_pem_files writes valid PEM cert + key files into a temp dir.
    let tmp = tempfile::tempdir().expect("create temp dir");
    let (cert_path, key_path) =
        export_pem_files(tmp.path(), "nas-app", &leaf).expect("export PEM files");
    assert!(cert_path.exists());
    assert!(key_path.exists());

    let exported_chain = std::fs::read(&cert_path).expect("read exported cert file");
    let exported_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&exported_chain)
            .collect::<Result<Vec<_>, _>>()
            .expect("exported chain must be valid PEM");
    assert_eq!(exported_certs.len(), 3, "leaf + machine_ca + suffix_ca");

    let exported_key = std::fs::read(&key_path).expect("read exported key file");
    let _parsed_key =
        PrivateKeyDer::from_pem_slice(&exported_key).expect("exported key must be valid PEM");

    // 8. Cleanly shut down TlsFrontDoor and backend.
    front_door.shutdown().await;
    let _ = backend_tx.send(());
    let _ = backend_task.await;
}
