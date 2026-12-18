//! Row 0.3 and the refusals of Gate 2's key check, through rustls's public
//! interfaces and against OpenSSL 3.5 as an independent implementation.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::BTreeSet,
    io::Read,
    process::{Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio_rustls::rustls::{
    ClientConnection, HandshakeKind, ServerConnection,
    crypto::aws_lc_rs::sign::any_supported_type,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

fn list(keys: &[&PublicKey]) -> (KeyCheck, Arc<AtomicUsize>) {
    let set: BTreeSet<KeyId> = keys.iter().map(|k| k.id()).collect();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let check = KeyCheck::new(Arc::new(move |id: &KeyId| {
        counted.fetch_add(1, Ordering::SeqCst);
        set.contains(id)
    }));
    (check, calls)
}

/// Moves every pending byte from one side to the other.
fn transfer(
    from: &mut impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl rustls::SideData>>,
    to: &mut (
             impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl rustls::SideData>> + ?Sized
         ),
    log: Option<&mut Vec<u8>>,
) -> Result<usize, Error> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    if let Some(log) = log {
        log.extend_from_slice(&bytes);
    }
    let mut input = bytes.as_slice();
    while !input.is_empty() {
        to.read_tls(&mut input).unwrap();
        to.process_new_packets()?;
    }
    Ok(bytes.len())
}

/// Runs a handshake in memory. Returns the outcome and every byte the
/// client sent.
fn handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> (Result<(), Error>, Vec<u8>) {
    let mut sent = Vec::new();
    for _ in 0..16 {
        let moved = match transfer(client, server, Some(&mut sent)) {
            Ok(n) => n,
            Err(e) => return (Err(e), sent),
        };
        let back = match transfer(server, client, None) {
            Ok(n) => n,
            Err(e) => return (Err(e), sent),
        };
        if moved == 0 && back == 0 {
            break;
        }
    }
    if client.is_handshaking() || server.is_handshaking() {
        return (Err(Error::General("handshake did not finish".into())), sent);
    }
    (Ok(()), sent)
}

fn pair(
    server_id: &Identity,
    server_check: KeyCheck,
    client_id: &Identity,
    client_check: KeyCheck,
) -> (ClientConnection, ServerConnection) {
    let client = ClientConnection::new(
        Arc::new(client_config(client_id, client_check).unwrap()),
        server_name(),
    )
    .unwrap();
    let server =
        ServerConnection::new(Arc::new(server_config(server_id, server_check).unwrap())).unwrap();
    (client, server)
}

#[test]
fn listed_peers_accept_each_other_with_hybrid_agreement() {
    let (a, _) = Identity::generate().unwrap();
    let (b, _) = Identity::generate().unwrap();
    let (mut client, mut server) = pair(&a, list(&[&b.key]).0, &b, list(&[&a.key]).0);
    let (result, _) = handshake(&mut client, &mut server);
    result.unwrap();
    assert_eq!(peer_key(&server).unwrap(), b.key);
    assert_eq!(peer_key(&client).unwrap(), a.key);
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

#[test]
fn an_unlisted_key_is_refused_on_either_side() {
    let (a, _) = Identity::generate().unwrap();
    let (b, _) = Identity::generate().unwrap();
    let (stranger, _) = Identity::generate().unwrap();
    // The server lists only a; the client b is unlisted.
    let (mut client, mut server) = pair(&a, list(&[&a.key]).0, &b, list(&[&a.key]).0);
    assert!(handshake(&mut client, &mut server).0.is_err());
    assert!(peer_key(&server).is_none());
    // The client lists only b; the server a is unlisted.
    let (mut client, mut server) = pair(&a, list(&[&b.key]).0, &b, list(&[&stranger.key]).0);
    let (result, _) = handshake(&mut client, &mut server);
    assert!(matches!(
        result,
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure
        ))
    ));
}

#[test]
fn a_classical_key_is_not_a_machine_key() {
    let ecdsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.into()])
        .unwrap()
        .self_signed(&ecdsa)
        .unwrap();
    assert!(machine_key(cert.der()).is_err());
    let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.into()])
        .unwrap()
        .self_signed(&ed)
        .unwrap();
    assert!(machine_key(cert.der()).is_err());
    // ML-DSA-44 and -87 are other algorithms, not weaker or stronger
    // machine keys.
    for alg in [&rcgen::PKCS_ML_DSA_44, &rcgen::PKCS_ML_DSA_87] {
        let k = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.into()])
            .unwrap()
            .self_signed(&k)
            .unwrap();
        assert!(machine_key(cert.der()).is_err());
    }
}

/// A server that presents a listed key's certificate without holding that
/// key: it signs the handshake with its own.
#[derive(Debug)]
struct Impostor(Arc<CertifiedKey>);
impl ResolvesServerCert for Impostor {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[test]
fn a_listed_certificate_without_its_key_fails_the_handshake_signature() {
    let (victim, _) = Identity::generate().unwrap();
    let (thief, _) = Identity::generate().unwrap();
    let (client_id, _) = Identity::generate().unwrap();
    let signer = any_supported_type(&thief.private()).unwrap();
    let forged = Arc::new(CertifiedKey::new(vec![victim.cert.clone()], signer));
    let (check, _) = list(&[&client_id.key]);
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(check))
        .with_cert_resolver(Arc::new(Impostor(forged)));
    config.send_tls13_tickets = 0;
    let mut server = ServerConnection::new(Arc::new(config)).unwrap();
    let mut client = ClientConnection::new(
        Arc::new(client_config(&client_id, list(&[&victim.key]).0).unwrap()),
        server_name(),
    )
    .unwrap();
    let (result, _) = handshake(&mut client, &mut server);
    assert!(
        matches!(
            result,
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        ),
        "{result:?}"
    );
}

#[test]
fn a_recorded_handshake_does_not_complete_again() {
    let (a, _) = Identity::generate().unwrap();
    let (b, _) = Identity::generate().unwrap();
    let (mut client, mut server) = pair(&a, list(&[&b.key]).0, &b, list(&[&a.key]).0);
    let (result, recorded) = handshake(&mut client, &mut server);
    result.unwrap();
    let mut replay =
        ServerConnection::new(Arc::new(server_config(&a, list(&[&b.key]).0).unwrap())).unwrap();
    let mut input = recorded.as_slice();
    let mut failed = false;
    while !input.is_empty() {
        if replay.read_tls(&mut input).unwrap() == 0 {
            break;
        }
        if replay.process_new_packets().is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed || replay.is_handshaking());
    assert!(replay.peer_certificates().is_none());
}

#[test]
fn every_connection_is_a_full_handshake_that_asks_the_roster() {
    let (a, _) = Identity::generate().unwrap();
    let (b, _) = Identity::generate().unwrap();
    let (server_check, server_calls) = list(&[&b.key]);
    let server_config = Arc::new(server_config(&a, server_check).unwrap());
    let client_config = Arc::new(client_config(&b, list(&[&a.key]).0).unwrap());
    for round in 1..=3 {
        let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        handshake(&mut client, &mut server).0.unwrap();
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(server_calls.load(Ordering::SeqCst), round);
    }
}

#[test]
fn the_answer_is_asked_at_each_handshake_so_a_removal_refuses_the_next() {
    let (a, _) = Identity::generate().unwrap();
    let (b, _) = Identity::generate().unwrap();
    let allowed = Arc::new(Mutex::new(true));
    let gate = allowed.clone();
    let b_id = b.key.id();
    let check = KeyCheck::new(Arc::new(move |id: &KeyId| {
        *id == b_id && *gate.lock().unwrap()
    }));
    let server_config = Arc::new(server_config(&a, check).unwrap());
    let client_config = Arc::new(client_config(&b, list(&[&a.key]).0).unwrap());
    let connect = || {
        let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        handshake(&mut client, &mut server).0
    };
    connect().unwrap();
    *allowed.lock().unwrap() = false;
    assert!(connect().is_err());
}

// ------------------------------------------------ OpenSSL 3.5 interop
//
// These two need the `openssl` command at 3.5 or later, which the Linux CI
// image does not have, so they are ignored by default and run by name with
// `--ignored` where it is present. The ledger records each run.

fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// A throwaway folder for OpenSSL's keys and certificates, all test
/// values made for one run.
struct Scratch(tempfile::TempDir);
impl Scratch {
    fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("koi-keycheck-{name}-"))
                .tempdir()
                .unwrap(),
        )
    }
    fn path(&self) -> &std::path::Path {
        self.0.path()
    }
    fn write(&self, name: &str, text: &str) -> String {
        let path = self.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    }
}

/// An OpenSSL-generated ML-DSA-65 key and self-signed certificate.
fn openssl_identity(dir: &Scratch, name: &str) -> (String, String, PublicKey) {
    let key = dir.path().join(format!("{name}.key"));
    let cert = dir.path().join(format!("{name}.pem"));
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ML-DSA-65",
            "-nodes",
            "-days",
            "1",
        ])
        .args(["-subj", "/CN=openssl peer"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL 3.5 on PATH");
    assert!(status.success());
    let text = std::fs::read_to_string(&cert).unwrap();
    let der = rustls::pki_types::CertificateDer::from_pem_slice(text.as_bytes()).unwrap();
    let public = machine_key(&der).unwrap();
    (
        key.to_string_lossy().into_owned(),
        cert.to_string_lossy().into_owned(),
        public,
    )
}

use rustls::pki_types::pem::PemObject;

async fn rust_server_against_openssl_client(listed: bool) -> (bool, String) {
    let dir = Scratch::new("server");
    let (server_id, _) = Identity::generate().unwrap();
    let server_pem = dir.write("server.pem", &pem("CERTIFICATE", &server_id.cert));
    let (key, cert, public) = openssl_identity(&dir, "client");
    let allowed: Vec<&PublicKey> = if listed { vec![&public] } else { vec![] };
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        server_config(&server_id, list(&allowed).0).unwrap(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        match acceptor.accept(stream).await {
            Ok(mut tls) => {
                let peer = peer_key(tls.get_ref().1);
                use tokio::io::AsyncWriteExt;
                let _ = tls.write_all(b"koi\n").await;
                let _ = tls.shutdown().await;
                peer
            }
            Err(_) => None,
        }
    });
    let output = tokio::task::spawn_blocking(move || {
        let mut child = Command::new("openssl")
            .args(["s_client", "-tls1_3", "-groups", "X25519MLKEM768"])
            .args(["-sigalgs", "mldsa65", "-verify_return_error", "-brief"])
            .arg("-connect")
            .arg(format!("127.0.0.1:{port}"))
            .args(["-CAfile", &server_pem, "-cert", &cert, "-key", &key])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        drop(child.stdin.take());
        let mut out = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        child.wait().unwrap();
        out + &err
    })
    .await
    .unwrap();
    let peer = accepted.await.unwrap();
    (peer == Some(public), output)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs OpenSSL 3.5 or later on PATH: run with --ignored"]
async fn rust_listener_accepts_a_listed_openssl_peer_and_refuses_an_unlisted_one() {
    let (accepted, output) = rust_server_against_openssl_client(true).await;
    assert!(accepted, "{output}");
    assert!(output.contains("Signature type: mldsa65"), "{output}");
    assert!(
        output.contains("Negotiated TLS1.3 group: X25519MLKEM768"),
        "{output}"
    );
    let (accepted, output) = rust_server_against_openssl_client(false).await;
    assert!(!accepted, "{output}");
}

async fn rust_client_against_openssl_server(listed: bool) -> Result<PublicKey, String> {
    let dir = Scratch::new("client");
    let (client_id, _) = Identity::generate().unwrap();
    let client_pem = dir.write("client.pem", &pem("CERTIFICATE", &client_id.cert));
    let (key, cert, public) = openssl_identity(&dir, "server");
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let mut server = Command::new("openssl")
        .args(["s_server", "-tls1_3", "-groups", "X25519MLKEM768"])
        .args([
            "-sigalgs",
            "mldsa65",
            "-Verify",
            "1",
            "-verify_return_error",
        ])
        // -www answers without reading stdin, which Windows needs.
        .args(["-naccept", "1", "-www", "-accept"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["-CAfile", &client_pem, "-cert", &cert, "-key", &key])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let allowed: Vec<&PublicKey> = if listed { vec![&public] } else { vec![] };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        client_config(&client_id, list(&allowed).0).unwrap(),
    ));
    let mut result = Err("no connection".to_owned());
    for _ in 0..50 {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(stream) => {
                result = match connector.connect(server_name(), stream).await {
                    Ok(tls) => match peer_key(tls.get_ref().1) {
                        Some(k) if k == public => Ok(k),
                        _ => Err("wrong key".to_owned()),
                    },
                    Err(e) => Err(e.to_string()),
                };
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    let _ = server.kill();
    let _ = server.wait();
    result
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs OpenSSL 3.5 or later on PATH: run with --ignored"]
async fn rust_dialer_accepts_a_listed_openssl_listener_and_refuses_an_unlisted_one() {
    let peer = rust_client_against_openssl_server(true).await;
    assert!(peer.is_ok(), "{peer:?}");
    let refused = rust_client_against_openssl_server(false).await;
    assert!(refused.is_err());
}
