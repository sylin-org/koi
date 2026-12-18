//! The key check inside TLS (ADR-048 section 2).
//!
//! A peer proves it holds a machine key with a mutual TLS 1.3 handshake:
//! hybrid X25519MLKEM768 key agreement and an ML-DSA-65 handshake
//! signature. A self-signed certificate is only the container that carries
//! the key. Chain validation is replaced by one question, asked of the
//! caller's roster: is this key listed, never seen removed, and is the
//! roster fresh? The library still verifies the handshake signature, over
//! exactly the key that was looked up. There is no fallback and no
//! resumption, because a resumed session would skip the roster check.
use crate::{
    container::{self, spki},
    document::{KeyId, PublicKey},
};
use std::{
    fmt,
    sync::{Arc, OnceLock},
};
use tokio_rustls::rustls::{
    self, CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    ServerConfig, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms,
        aws_lc_rs::{default_provider, kx_group::X25519MLKEM768},
        verify_tls13_signature_with_raw_key,
    },
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
        UnixTime,
    },
    server::{
        NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    version::TLS13,
};

/// The server name every peer connection uses. Never resolved: identity is
/// the key, and the verifier ignores the name.
pub const SERVER_NAME: &str = "koi.invalid";

/// ML-DSA-65 alone, taken from the aws-lc-rs provider's own table so that
/// no second copy of the verification code is linked.
fn algorithms() -> &'static WebPkiSupportedAlgorithms {
    static ALGORITHMS: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    ALGORITHMS.get_or_init(|| {
        let table = default_provider().signature_verification_algorithms;
        let row = table
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
            .expect("the aws-lc-rs provider verifies ML-DSA-65");
        WebPkiSupportedAlgorithms {
            all: row.1,
            mapping: std::slice::from_ref(row),
        }
    })
}

/// Hybrid key agreement and ML-DSA-65 signatures only.
pub fn provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.kx_groups = vec![X25519MLKEM768];
    provider.signature_verification_algorithms = *algorithms();
    Arc::new(provider)
}

/// The machine key a certificate carries, or an error if it carries
/// anything else.
pub fn machine_key(cert: &CertificateDer<'_>) -> Result<PublicKey, Error> {
    container::machine_key(cert)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
}

/// The roster question. It answers for the key id at the moment of the
/// handshake, from the caller's held roster, removals and clock.
pub type Listed = Arc<dyn Fn(&KeyId) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct KeyCheck {
    listed: Listed,
}

impl fmt::Debug for KeyCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyCheck")
    }
}

impl KeyCheck {
    pub fn new(listed: Listed) -> Self {
        Self { listed }
    }

    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        let key = machine_key(end_entity)?;
        if (self.listed)(&key.id()) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let key = machine_key(cert)?;
        let spki = spki(&key);
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki.as_slice()),
            dss,
            algorithms(),
        )
    }
}

impl ServerCertVerifier for KeyCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity, intermediates)
            .map(|()| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is never offered".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}

impl ClientCertVerifier for KeyCheck {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity, intermediates)
            .map(|()| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is never offered".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}

/// A machine key and the self-signed certificate that carries it in TLS.
/// The private key stays inside: no interface returns it.
pub struct Identity {
    pub key: PublicKey,
    pub cert: CertificateDer<'static>,
    pkcs8: PrivatePkcs8KeyDer<'static>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("key", &crate::document::hex(&self.key.id()))
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Wraps a PKCS#8 ML-DSA-65 private key. The certificate is rebuilt on
    /// every start; nothing else trusts it.
    pub(crate) fn from_pkcs8(pkcs8: &[u8]) -> crate::Result<Self> {
        let pair =
            rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.into(), &rcgen::PKCS_ML_DSA_65)?;
        let mut params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "koi machine key");
        let cert = params.self_signed(&pair)?.der().clone();
        let key = machine_key(&cert).map_err(|e| e.to_string())?;
        Ok(Self {
            key,
            cert,
            pkcs8: PrivatePkcs8KeyDer::from(pkcs8.to_vec()),
        })
    }

    /// A new machine key, and its PKCS#8 bytes for the caller to keep
    /// privately.
    pub(crate) fn generate() -> crate::Result<(Self, zeroize::Zeroizing<Vec<u8>>)> {
        let pair =
            aws_lc_rs::signature::PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_65_SIGNING)
                .map_err(|_| "Could not generate a machine key")?;
        let pkcs8 = zeroize::Zeroizing::new(
            pair.to_pkcs8v1()
                .map_err(|_| "Could not encode a machine key")?
                .as_ref()
                .to_vec(),
        );
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    fn private(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.pkcs8.clone_key())
    }
}

/// The listener side: mutual TLS, the key check on the client.
pub fn server_config(identity: &Identity, check: KeyCheck) -> Result<ServerConfig, Error> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(check))
        .with_single_cert(vec![identity.cert.clone()], identity.private())?;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(config)
}

/// The dialing side: the key check on the server, and no resumption.
pub fn client_config(identity: &Identity, check: KeyCheck) -> Result<ClientConfig, Error> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(check))
        .with_client_auth_cert(vec![identity.cert.clone()], identity.private())?;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME).expect("valid name")
}

/// The machine key a finished connection proved.
pub fn peer_key(session: &rustls::CommonState) -> Option<PublicKey> {
    machine_key(session.peer_certificates()?.first()?).ok()
}

#[cfg(test)]
mod tests;
