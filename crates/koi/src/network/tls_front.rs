//! Minimal exact-service TLS 1.3 front-door forwarding to a local upstream port.
//!
//! Boundary law: `network` must never import `certmesh`, `workloads`, or `surfaces`.

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Error)]
pub enum TlsFrontError {
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PEM certificate or private key: {0}")]
    Pem(String),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Exact-service TLS 1.3 reverse proxy fronting a single local `upstream` socket.
pub struct TlsFrontDoor {
    local_addr: SocketAddr,
    shutdown: Option<watch::Sender<bool>>,
    accept_task: JoinHandle<()>,
}

impl TlsFrontDoor {
    /// Parses `full_chain_pem` and `key_pem`, builds a TLS 1.3 `rustls::ServerConfig`,
    /// binds `listen_addr` before returning, and forwards accepted TLS streams to `upstream`.
    pub async fn bind_and_serve(
        listen_addr: SocketAddr,
        full_chain_pem: &str,
        key_pem: &str,
        upstream: SocketAddr,
    ) -> Result<Self, TlsFrontError> {
        let certs = parse_cert_chain(full_chain_pem)?;
        let key = parse_private_key(key_pem)?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;

        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let (tx, mut rx) = watch::channel(false);
        let conn_tx = tx.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rx.wait_for(|shutting_down| *shutting_down) => break,
                    accepted = listener.accept() => {
                        let Ok((tcp_stream, _peer)) = accepted else {
                            continue;
                        };
                        let conn_acceptor = acceptor.clone();
                        let mut conn_rx = conn_tx.subscribe();
                        tokio::spawn(async move {
                            tokio::select! {
                                biased;
                                _ = conn_rx.wait_for(|shutting_down| *shutting_down) => {}
                                _ = proxy_tls_connection(conn_acceptor, tcp_stream, upstream) => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown: Some(tx),
            accept_task,
        })
    }

    /// Returns the bound local socket address of the TLS listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals the front-door listener to stop accepting and waits for the accept loop to exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        let _ = self.accept_task.await;
    }
}

async fn proxy_tls_connection(
    acceptor: TlsAcceptor,
    tcp_stream: TcpStream,
    upstream: SocketAddr,
) {
    let Ok(mut tls_stream) = acceptor.accept(tcp_stream).await else {
        return;
    };
    let Ok(mut upstream_stream) = TcpStream::connect(upstream).await else {
        let _ = tls_stream.shutdown().await;
        return;
    };
    let _ = copy_bidirectional(&mut tls_stream, &mut upstream_stream).await;
    let _ = tls_stream.shutdown().await;
    let _ = upstream_stream.shutdown().await;
}

fn parse_cert_chain(full_chain_pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsFrontError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(full_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| TlsFrontError::Pem(err.to_string()))?;
    if certs.is_empty() {
        return Err(TlsFrontError::Pem(
            "certificate chain PEM contained no certificates".to_owned(),
        ));
    }
    Ok(certs)
}

fn parse_private_key(key_pem: &str) -> Result<PrivateKeyDer<'static>, TlsFrontError> {
    PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| TlsFrontError::Pem(err.to_string()))
}
