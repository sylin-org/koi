//! DNS-over-TLS (RFC 7858) listener backed directly by [`DnsZone`].
//!
//! Boundary law: `network` must never import `certmesh`, `workloads`, or `surfaces`.

use crate::network::dns::DnsZone;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const MAX_CONCURRENT_DOT_CONNECTIONS: usize = 128;
const MAX_DOT_MESSAGE_BYTES: usize = 4096;
const DOT_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum DotError {
    #[error("DoT I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DoT PEM error: {0}")]
    Pem(String),
    #[error("DoT TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Running RFC 7858 DNS-over-TLS server (2-byte length-prefixed DNS frames over TLS 1.3).
pub struct DotServer {
    local_addr: SocketAddr,
    shutdown: Option<watch::Sender<bool>>,
    accept_task: JoinHandle<()>,
}

impl DotServer {
    pub async fn bind_and_serve(
        listen_addr: SocketAddr,
        full_chain_pem: &str,
        key_pem: &str,
        dns_zone: Arc<DnsZone>,
    ) -> Result<Self, DotError> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(full_chain_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| DotError::Pem(e.to_string()))?;
        if certs.is_empty() {
            return Err(DotError::Pem("empty certificate chain PEM".into()));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| DotError::Pem(e.to_string()))?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        cfg.alpn_protocols = vec![b"dot".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(cfg));

        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let (tx, rx) = watch::channel(false);

        let accept_task = tokio::spawn(super::limited::serve(
            listener,
            rx,
            MAX_CONCURRENT_DOT_CONNECTIONS,
            move |stream, peer_addr| {
                handle_dot_connection(acceptor.clone(), stream, peer_addr, Arc::clone(&dns_zone))
            },
        ));

        Ok(Self {
            local_addr,
            shutdown: Some(tx),
            accept_task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        let _ = self.accept_task.await;
    }
}

async fn handle_dot_connection(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer_addr: SocketAddr,
    dns_zone: Arc<DnsZone>,
) {
    let Ok(Ok(mut tls)) = tokio::time::timeout(DOT_IO_TIMEOUT, acceptor.accept(tcp)).await else {
        return;
    };
    let is_loopback = peer_addr.ip().to_canonical().is_loopback();
    loop {
        let mut len_buf = [0u8; 2];
        let Ok(Ok(_)) = tokio::time::timeout(DOT_IO_TIMEOUT, tls.read_exact(&mut len_buf)).await
        else {
            break;
        };
        let len = usize::from(u16::from_be_bytes(len_buf));
        if len == 0 || len > MAX_DOT_MESSAGE_BYTES {
            break;
        }
        let mut req = vec![0u8; len];
        let Ok(Ok(_)) = tokio::time::timeout(DOT_IO_TIMEOUT, tls.read_exact(&mut req)).await else {
            break;
        };
        let Some(reply) = dns_zone.answer_wire_for_client(&req, is_loopback) else {
            break;
        };
        if reply.len() > u16::MAX as usize {
            break;
        }
        let reply_len = (reply.len() as u16).to_be_bytes();
        let Ok(Ok(())) = tokio::time::timeout(DOT_IO_TIMEOUT, async {
            tls.write_all(&reply_len).await?;
            tls.write_all(&reply).await?;
            tls.flush().await
        })
        .await
        else {
            break;
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Kernel;
    use koi_wire::DnsRecordSpec;
    use rcgen::{CertificateParams, KeyPair as RcgenKey, PKCS_ECDSA_P256_SHA256};
    use rustls::pki_types::ServerName;
    use simple_dns::rdata::RData;
    use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn dot_serves_dns_queries_over_tls13() {
        let zone = DnsZone::new("internal", Kernel::new());
        zone.put_operator_record(&DnsRecordSpec {
            name: "phone-test".into(),
            rtype: "A".into(),
            value: "192.168.1.77".into(),
            ttl_secs: 60,
        })
        .unwrap();

        let kp = RcgenKey::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec!["dns.box.internal".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let server = DotServer::bind_and_serve(
            "127.0.0.1:0".parse().unwrap(),
            &cert.pem(),
            &kp.serialize_pem(),
            Arc::clone(&zone),
        )
        .await
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"dot".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(server.local_addr()).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("dns.box.internal").unwrap(), tcp)
            .await
            .unwrap();

        let mut pkt = Packet::new_query(77);
        pkt.questions.push(Question::new(
            Name::new("phone-test.internal").unwrap(),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        let wire = pkt.build_bytes_vec().unwrap();
        tls.write_all(&(wire.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tls.write_all(&wire).await.unwrap();
        tls.flush().await.unwrap();

        let mut rlen = [0u8; 2];
        tls.read_exact(&mut rlen).await.unwrap();
        let mut rbuf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        tls.read_exact(&mut rbuf).await.unwrap();
        let parsed = Packet::parse(&rbuf).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert!(
            matches!(&parsed.answers[0].rdata, RData::A(a) if Ipv4Addr::from(a.address) == Ipv4Addr::new(192, 168, 1, 77))
        );

        server.shutdown().await;
    }
}
