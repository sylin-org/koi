//! The TLS certificate authenticates the ephemeral handshake key only.
//! Machine identity comes from the roster proof over this channel's exporter.
use super::{MachineKeyId, NONCE_BYTES, TransportError};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, NamedGroup, ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group},
        verify_tls13_signature,
    },
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use zeroize::Zeroizing;

pub(super) type Channel = TlsStream<TcpStream>;
type Exporter = Zeroizing<[u8; 32]>;
const ALPN: &[u8] = b"koi-peer/2";
const DNS_NAME: &str = "peer.invalid";
const EXPORT_LABEL: &[u8] = b"koi-peer-v2-channel-binding";
const AUTH_LABEL: &[u8] = b"koi-certmesh/link-auth/v2\0";

#[derive(Debug)]
struct EphemeralCertificate;
impl ServerCertVerifier for EphemeralCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !chain.is_empty() {
            return Err(Error::General("unexpected peer chain".into()));
        }
        // Use WebPKI to check the single-use trust anchor's name, validity
        // and certificate format. Never install it or trust it for Web TLS.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(end_entity.clone().into_owned())?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(roots.into(), default_provider().into())
                .build()
                .map_err(|_| Error::General("invalid ephemeral certificate".into()))?;
        verifier.verify_server_cert(end_entity, chain, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Hybrid ML-KEM-only provider for `koi-peer/2` (prevents HNDL classical downgrade).
fn pq_peer_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
    ];
    provider
}

fn server_config() -> io::Result<TlsAcceptor> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(io::Error::other)?;
    let cert = rcgen::CertificateParams::new(vec![DNS_NAME.to_owned()])
        .and_then(|p| p.self_signed(&key))
        .map_err(io::Error::other)?;
    let mut config = ServerConfig::builder_with_provider(pq_peer_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .map_err(io::Error::other)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[derive(Default)]
pub(super) struct Door(tokio::sync::OnceCell<TlsAcceptor>);
impl Door {
    pub(super) async fn accept(
        &self,
        socket: TcpStream,
    ) -> Result<(Channel, Exporter), TransportError> {
        let acceptor = self
            .0
            .get_or_try_init(|| async {
                tokio::task::spawn_blocking(server_config)
                    .await
                    .map_err(io::Error::other)?
            })
            .await?;
        let socket = crate::tcp::low_latency(socket).into_stream();
        let stream = acceptor.accept(socket).await?;
        let tls = stream.get_ref().1;
        negotiated(tls)?;
        let exporter = tls
            .export_keying_material([0; 32], EXPORT_LABEL, None)
            .map_err(io::Error::other)?;
        Ok((stream.into(), Zeroizing::new(exporter)))
    }
}

pub(super) async fn connect(addr: SocketAddr) -> Result<(Channel, Exporter), TransportError> {
    let mut config = ClientConfig::builder_with_provider(pq_peer_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(EphemeralCertificate))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(DNS_NAME).map_err(io::Error::other)?;
    let socket = TcpStream::connect(addr).await?;
    let socket = crate::tcp::low_latency(socket).into_stream();
    let stream = connector.connect(name, socket).await?;
    let tls = stream.get_ref().1;
    negotiated(tls)?;
    let exporter = tls
        .export_keying_material([0; 32], EXPORT_LABEL, None)
        .map_err(io::Error::other)?;
    Ok((stream.into(), Zeroizing::new(exporter)))
}

fn negotiated(tls: &rustls::CommonState) -> Result<(), TransportError> {
    if tls.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || tls.alpn_protocol() != Some(ALPN)
    {
        return Err(TransportError::Rejected(
            "expected TLS 1.3 and koi-peer/2".into(),
        ));
    }
    let pq = tls.negotiated_key_exchange_group().is_some_and(|kx| {
        matches!(
            kx.name(),
            NamedGroup::X25519MLKEM768
                | NamedGroup::secp256r1MLKEM768
                | NamedGroup::secp384r1MLKEM1024
        )
    });
    if !pq {
        return Err(TransportError::Rejected(
            "koi-peer/2 requires post-quantum hybrid ML-KEM key exchange".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Signer {
    Client = 1,
    Server = 2,
}

pub(super) struct Transcript {
    pub(super) client_nonce: [u8; NONCE_BYTES],
    pub(super) server_nonce: [u8; NONCE_BYTES],
    pub(super) exporter: Exporter,
}

impl Transcript {
    pub(super) fn proof(
        &self,
        role: Signer,
        recipient: &MachineKeyId,
        control_only: bool,
        accepts: bool,
    ) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(200));
        bytes.extend_from_slice(AUTH_LABEL);
        bytes.push(role as u8);
        bytes.extend_from_slice(&self.client_nonce);
        bytes.extend_from_slice(&self.server_nonce);
        bytes.extend_from_slice(recipient.0.as_bytes());
        bytes.extend_from_slice(self.exporter.as_slice());
        bytes.extend_from_slice(&[u8::from(control_only), u8::from(accepts)]);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn separate_tls_sessions_have_distinct_mutually_agreed_exporters() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let door = Door::default();
        let mut prior = None;
        for _ in 0..2 {
            let (client, server) = tokio::join!(connect(listener.local_addr().unwrap()), async {
                door.accept(listener.accept().await.unwrap().0).await
            });
            let (client, a) = client.unwrap();
            let (server, b) = server.unwrap();
            assert!(client.get_ref().0.nodelay().unwrap());
            assert!(server.get_ref().0.nodelay().unwrap());
            assert!(a == b);
            assert!(prior.as_ref() != Some(&a));
            prior = Some(a);
        }
    }

    #[test]
    fn authentication_covers_channel_role_recipient_and_both_decisions() {
        let key = koi_roster::KeyPair::generate().unwrap();
        let peer = koi_roster::KeyPair::generate().unwrap().key_id();
        let mut ctx = Transcript {
            client_nonce: [1; 32],
            server_nonce: [2; 32],
            exporter: Zeroizing::new([3; 32]),
        };
        let expected = ctx.proof(Signer::Client, &peer, true, false);
        let sig = key.sign(&expected).unwrap();
        key.public_key().verify(&expected, &sig).unwrap();
        for proof in [
            ctx.proof(Signer::Server, &peer, true, false),
            ctx.proof(Signer::Client, &peer, false, false),
            ctx.proof(Signer::Client, &peer, true, true),
            ctx.proof(Signer::Client, &key.key_id(), true, false),
        ] {
            assert!(key.public_key().verify(&proof, &sig).is_err());
        }
        ctx.exporter[0] ^= 1;
        assert!(
            key.public_key()
                .verify(&ctx.proof(Signer::Client, &peer, true, false), &sig)
                .is_err()
        );
    }

    #[tokio::test]
    async fn peer_transport_rejects_classical_only_downgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            Door::default().accept(tcp).await
        });

        let mut classical_provider = default_provider();
        classical_provider.kx_groups = vec![kx_group::X25519];
        let mut config = ClientConfig::builder_with_provider(classical_provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(EphemeralCertificate))
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let connector = TlsConnector::from(Arc::new(config));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(DNS_NAME).unwrap().to_owned();
        let client_res = connector.connect(name, tcp).await;
        let server_res = server.await.unwrap();
        assert!(
            client_res.is_err() || server_res.is_err(),
            "classical-only X25519 peer client must be rejected by PQ-only koi-peer/2 server"
        );
    }
}
