//! SNI-aware TLS 1.3 front-door router forwarding `{prefix}.<machine>.<suffix>`
//! traffic to local upstream ports with loopback vs. LAN upstream separation.
//!
//! Boundary law: `network` must never import `certmesh`, `workloads`, or `surfaces`.

use super::route_tls::{MESH_PROTOCOL, describe_kx_group};
use crate::kernel::metrics::DaemonMetrics;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Error)]
pub enum TlsFrontError {
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PEM certificate or private key: {0}")]
    Pem(String),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Target upstream configuration for one SNI hostname (`{prefix}.<machine>.<suffix>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsRouteTarget {
    /// Upstream socket for LAN/remote callers.
    pub upstream: SocketAddr,
    /// Optional distinct upstream for local loopback callers (`peer.ip().is_loopback()`).
    /// Enables Koi itself to serve the full Operator UI to local browsers while serving
    /// the strictly read-only Pond UI to LAN callers at the exact same HTTPS hostname.
    pub loopback_upstream: Option<SocketAddr>,
    /// When true, only loopback callers (`peer.ip().is_loopback()`) are forwarded.
    pub loopback_only: bool,
    /// When true, the TLS 1.3 handshake advertises ALPN `h2` alongside `http/1.1`
    /// for native HTTP/2 and gRPC passthrough to this upstream.
    pub alpn_h2: bool,
}

impl TlsRouteTarget {
    pub fn simple(upstream: SocketAddr) -> Self {
        Self {
            upstream,
            loopback_upstream: None,
            loopback_only: false,
            alpn_h2: false,
        }
    }

    pub fn with_h2(mut self, enabled: bool) -> Self {
        self.alpn_h2 = enabled;
        self
    }
}

/// Maximum concurrent TLS 1.3 front-door connections permitted before shedding load.
pub const MAX_CONCURRENT_TLS_CONNECTIONS: usize = 512;

/// Live, hot-swappable SNI routing table shared with [`TlsFrontDoor`].
#[derive(Clone, Default)]
pub struct TlsRouteTable {
    inner: Arc<RwLock<RouteTableState>>,
}

#[derive(Default)]
struct RouteTableState {
    by_sni: BTreeMap<String, TlsRouteTarget>,
    default_target: Option<TlsRouteTarget>,
}

/// ALPN and forwarding decisions taken from the same routing snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub upstream: SocketAddr,
    pub alpn_h2: bool,
}

impl TlsRouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically replaces all SNI routes and the optional fallback target.
    pub fn replace_all(
        &self,
        routes: BTreeMap<String, TlsRouteTarget>,
        default_target: Option<TlsRouteTarget>,
    ) {
        let mut normalized = BTreeMap::new();
        for (fqdn, target) in routes {
            let key = fqdn.trim().trim_matches('.').to_ascii_lowercase();
            if !key.is_empty() {
                normalized.insert(key, target);
            }
        }
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.by_sni = normalized;
        guard.default_target = default_target;
    }

    fn lookup(&self, sni: Option<&str>) -> Option<TlsRouteTarget> {
        let mut name = [0u8; 253];
        let key = match sni {
            Some(host) => {
                let bytes = host.trim().trim_matches('.').as_bytes();
                if !bytes.is_ascii() {
                    return None;
                }
                let normalized = name.get_mut(..bytes.len())?;
                normalized.copy_from_slice(bytes);
                normalized.make_ascii_lowercase();
                Some(std::str::from_utf8(normalized).ok()?)
            }
            None => None,
        };
        let routes = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        key.and_then(|k| routes.by_sni.get(k).copied())
            .or(routes.default_target)
    }

    pub fn resolve_target(
        &self,
        sni: Option<&str>,
        peer_addr: SocketAddr,
    ) -> Option<ResolvedRoute> {
        let target = self.lookup(sni)?;
        let local = peer_addr.ip().to_canonical().is_loopback();
        if target.loopback_only && !local {
            return None;
        }
        let upstream = if local {
            target.loopback_upstream.unwrap_or(target.upstream)
        } else {
            target.upstream
        };
        Some(ResolvedRoute {
            upstream,
            alpn_h2: target.alpn_h2,
        })
    }

    pub fn allows_h2(&self, sni: Option<&str>) -> bool {
        self.lookup(sni).is_some_and(|target| target.alpn_h2)
    }

    pub fn resolve(&self, sni: Option<&str>, peer_addr: SocketAddr) -> Option<SocketAddr> {
        self.resolve_target(sni, peer_addr)
            .map(|route| route.upstream)
    }
}

pub(crate) type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;

pub(crate) trait MeshHandler: Send + Sync {
    fn accept(
        self: Arc<Self>,
        stream: ServerStream,
    ) -> futures_util::future::BoxFuture<'static, ()>;
}

/// Live, hot-swappable dual-stack TLS certificate resolver.
///
/// Allows atomic in-memory leaf certificate rotation without closing the bound TCP
/// listener or dropping active HTTP/2, WebSocket, or `KOI/2` streams, and selects
/// a post-quantum certificate chain when loaded and offered by `ClientHello`.
#[derive(Debug)]
struct HotSwapCertResolver {
    inner: RwLock<CertSlots>,
}

#[derive(Debug)]
struct CertSlots {
    classical: Arc<CertifiedKey>,
    post_quantum: Option<Arc<CertifiedKey>>,
}

impl HotSwapCertResolver {
    fn new(classical: Arc<CertifiedKey>) -> Self {
        Self {
            inner: RwLock::new(CertSlots {
                classical,
                post_quantum: None,
            }),
        }
    }

    fn swap_classical(&self, next: Arc<CertifiedKey>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.classical = next;
    }

    fn set_post_quantum(&self, next: Option<Arc<CertifiedKey>>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.post_quantum = next;
    }
}

impl ResolvesServerCert for HotSwapCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(pq) = &guard.post_quantum
            && pq
                .key
                .choose_scheme(client_hello.signature_schemes())
                .is_some()
        {
            return Some(Arc::clone(pq));
        }
        Some(Arc::clone(&guard.classical))
    }
}

/// TLS 1.3 SNI front-door reverse proxy forwarding verified hostnames to local upstreams.
pub struct TlsFrontDoor {
    local_addr: SocketAddr,
    routes: TlsRouteTable,
    certs: Arc<HotSwapCertResolver>,
    shutdown: Option<watch::Sender<bool>>,
    accept_task: JoinHandle<()>,
}

impl TlsFrontDoor {
    /// Parses `full_chain_pem` and `key_pem`, builds a TLS 1.3 `rustls::ServerConfig`,
    /// binds `listen_addr` before returning, and forwards all accepted TLS streams to
    /// a single `upstream`.
    pub async fn bind_and_serve(
        listen_addr: SocketAddr,
        full_chain_pem: &str,
        key_pem: &str,
        upstream: SocketAddr,
    ) -> Result<Self, TlsFrontError> {
        let routes = TlsRouteTable::new();
        routes.replace_all(BTreeMap::new(), Some(TlsRouteTarget::simple(upstream)));
        Self::bind_sni_router(listen_addr, full_chain_pem, key_pem, routes).await
    }

    /// Binds a live SNI-routed TLS 1.3 listener backed by `routes` (which can be
    /// updated dynamically at runtime without dropping existing connections).
    pub async fn bind_sni_router(
        listen_addr: SocketAddr,
        full_chain_pem: &str,
        key_pem: &str,
        routes: TlsRouteTable,
    ) -> Result<Self, TlsFrontError> {
        Self::bind_with_mesh(listen_addr, full_chain_pem, key_pem, routes, None).await
    }

    pub(crate) async fn bind_with_mesh(
        listen_addr: SocketAddr,
        full_chain_pem: &str,
        key_pem: &str,
        routes: TlsRouteTable,
        mesh: Option<Arc<dyn MeshHandler>>,
    ) -> Result<Self, TlsFrontError> {
        Self::bind_with_mesh_and_metrics(listen_addr, full_chain_pem, key_pem, routes, mesh, None)
            .await
    }

    pub(crate) async fn bind_with_mesh_and_metrics(
        listen_addr: SocketAddr,
        full_chain_pem: &str,
        key_pem: &str,
        routes: TlsRouteTable,
        mesh: Option<Arc<dyn MeshHandler>>,
        metrics: Option<Arc<DaemonMetrics>>,
    ) -> Result<Self, TlsFrontError> {
        let initial_key = build_certified_key(full_chain_pem, key_pem)?;
        let cert_resolver = Arc::new(HotSwapCertResolver::new(initial_key));

        let build_cfg = |alpn: Vec<Vec<u8>>| -> Result<Arc<ServerConfig>, TlsFrontError> {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&cert_resolver) as Arc<dyn ResolvesServerCert>);
            cfg.alpn_protocols = alpn;
            Ok(Arc::new(cfg))
        };

        let mut http1_alpn = Vec::new();
        let mut h2_alpn = Vec::new();
        if mesh.is_some() {
            // The two paths never fall back to each other. HTTP clients without
            // ALPN keep the existing opaque TCP forwarding behavior.
            http1_alpn.push(MESH_PROTOCOL.to_vec());
            h2_alpn.push(MESH_PROTOCOL.to_vec());
        }
        http1_alpn.push(b"http/1.1".to_vec());
        h2_alpn.push(b"h2".to_vec());
        h2_alpn.push(b"http/1.1".to_vec());

        let http1_cfg = build_cfg(http1_alpn)?;
        let h2_cfg = build_cfg(h2_alpn)?;
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let (tx, rx) = watch::channel(false);
        let conn_routes = routes.clone();
        let accept_task = tokio::spawn(super::limited::serve(
            listener,
            rx,
            MAX_CONCURRENT_TLS_CONNECTIONS,
            move |stream, addr| {
                proxy_tls_connection(
                    http1_cfg.clone(),
                    h2_cfg.clone(),
                    stream,
                    addr,
                    conn_routes.clone(),
                    mesh.clone(),
                    metrics.clone(),
                )
            },
        ));

        Ok(Self {
            local_addr,
            routes,
            certs: cert_resolver,
            shutdown: Some(tx),
            accept_task,
        })
    }

    /// Atomically rotates the live TLS leaf certificate and key in memory with
    /// zero listener downtime and zero dropped in-flight streams.
    pub fn swap_certificate(
        &self,
        full_chain_pem: &str,
        key_pem: &str,
    ) -> Result<(), TlsFrontError> {
        let next = build_certified_key(full_chain_pem, key_pem)?;
        self.certs.swap_classical(next);
        Ok(())
    }

    /// Installs or clears an optional post-quantum (e.g. RFC 9881 ML-DSA-65)
    /// certificate chain served automatically to PQ-capable `ClientHello`s.
    pub fn set_post_quantum_certificate(
        &self,
        cert_and_key: Option<(&str, &str)>,
    ) -> Result<(), TlsFrontError> {
        let next = match cert_and_key {
            Some((chain, key)) => Some(build_certified_key(chain, key)?),
            None => None,
        };
        self.certs.set_post_quantum(next);
        Ok(())
    }

    /// Returns the bound local socket address of the TLS listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a handle to the live SNI routing table.
    pub fn routes(&self) -> &TlsRouteTable {
        &self.routes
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
    http1_cfg: Arc<ServerConfig>,
    h2_cfg: Arc<ServerConfig>,
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    routes: TlsRouteTable,
    handler: Option<Arc<dyn MeshHandler>>,
    metrics: Option<Arc<DaemonMetrics>>,
) {
    let acceptor =
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp_stream);
    let Ok(Ok(handshake)) = tokio::time::timeout(Duration::from_secs(5), acceptor).await else {
        return;
    };
    // Mesh negotiation is independent of the HTTP routing table.
    let route = routes.resolve_target(handshake.client_hello().server_name(), peer_addr);
    let selected_cfg = if route.is_some_and(|r| r.alpn_h2) {
        h2_cfg
    } else {
        http1_cfg
    };
    let Ok(Ok(tls_stream)) =
        tokio::time::timeout(Duration::from_secs(5), handshake.into_stream(selected_cfg)).await
    else {
        return;
    };
    if let Some(m) = &metrics {
        let (is_pq, _) = describe_kx_group(tls_stream.get_ref().1);
        m.inc_tls_handshake(is_pq);
    }
    if tls_stream.get_ref().1.alpn_protocol() == Some(MESH_PROTOCOL) {
        if let Some(handler) = handler {
            handler.accept(tls_stream).await;
        }
        return;
    }
    let Some(ResolvedRoute { upstream, .. }) = route else {
        return;
    };
    let Ok(Ok(upstream_stream)) =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(upstream)).await
    else {
        return;
    };
    proxy_with_idle(tls_stream, upstream_stream, Duration::from_secs(90)).await;
}

// Either direction counts as activity. Long-lived one-way streams can outlive
// the deadline indefinitely. A stalled write cannot keep the session alive.
async fn proxy_with_idle<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    a: A,
    b: B,
    idle: Duration,
) {
    async fn relay(
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
        progress: &tokio::sync::Notify,
    ) -> std::io::Result<()> {
        let mut buf = [0; 8192];
        loop {
            let n = from.read(&mut buf).await?;
            if n == 0 {
                return to.shutdown().await;
            }
            to.write_all(&buf[..n]).await?;
            to.flush().await?;
            progress.notify_one();
        }
    }
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let progress = tokio::sync::Notify::new();
    let copy = async { tokio::try_join!(relay(ar, bw, &progress), relay(br, aw, &progress)) };
    tokio::pin!(copy);
    loop {
        tokio::select! {
            _=&mut copy=>break,
            result=tokio::time::timeout(idle,progress.notified())=>if result.is_err(){break;},
        }
    }
}

fn build_certified_key(
    full_chain_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertifiedKey>, TlsFrontError> {
    let certs = parse_cert_chain(full_chain_pem)?;
    let key = parse_private_key(key_pem)?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn one_way_progress_renews_idle_deadline_but_silence_closes_both_halves() {
        let (a, mut writer) = tokio::io::duplex(32);
        let (b, mut reader) = tokio::io::duplex(32);
        let task = tokio::spawn(proxy_with_idle(a, b, Duration::from_secs(10)));
        for byte in 0..4 {
            writer.write_u8(byte).await.unwrap();
            assert_eq!(reader.read_u8().await.unwrap(), byte);
            tokio::time::advance(Duration::from_secs(6)).await;
        }
        tokio::time::advance(Duration::from_secs(12)).await;
        task.await.unwrap();
        assert!(reader.read_u8().await.is_err());
        assert!(writer.read_u8().await.is_err());
    }

    #[test]
    fn dual_stack_peers_keep_the_same_route_boundary() {
        let table = TlsRouteTable::new();
        let operator = "127.0.0.1:5641".parse().unwrap();
        let pond = "127.0.0.1:5643".parse().unwrap();
        let split = TlsRouteTarget {
            upstream: pond,
            loopback_upstream: Some(operator),
            loopback_only: false,
            alpn_h2: false,
        };
        table.replace_all(
            BTreeMap::from([
                ("door".into(), split),
                (
                    "private".into(),
                    TlsRouteTarget {
                        loopback_only: true,
                        ..split
                    },
                ),
                ("ordinary".into(), TlsRouteTarget::simple(pond)),
            ]),
            None,
        );
        for addr in ["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1"] {
            let peer = addr.parse().unwrap();
            assert_eq!(table.resolve(Some("door"), peer), Some(operator));
            assert_eq!(table.resolve(Some("private"), peer), Some(operator));
            assert_eq!(table.resolve(Some("ordinary"), peer), Some(pond));
        }
        for addr in ["192.0.2.1:1", "[2001:db8::1]:1", "[::ffff:192.0.2.1]:1"] {
            let peer = addr.parse().unwrap();
            assert_eq!(table.resolve(Some("door"), peer), Some(pond));
            assert_eq!(table.resolve(Some("private"), peer), None);
            assert_eq!(table.resolve(Some("ordinary"), peer), Some(pond));
        }
        assert!(!table.allows_h2(Some("ordinary")));
        table.replace_all(
            BTreeMap::from([(
                "grpc.box.internal".into(),
                TlsRouteTarget::simple(pond).with_h2(true),
            )]),
            None,
        );
        assert!(table.allows_h2(Some("grpc.box.internal")));
        assert!(!table.allows_h2(Some("other.box.internal")));
    }

    #[tokio::test]
    async fn hot_swap_rotates_cert_without_rebind_and_records_pq_vs_classical_handshakes() {
        use rcgen::{CertificateParams, KeyPair as RcgenKey, PKCS_ECDSA_P256_SHA256};
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        use rustls::pki_types::ServerName;

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    if s.read_exact(&mut b).await.is_ok() {
                        let _ = s.write_all(b"PONG").await;
                    }
                });
            }
        });

        let kp1 = RcgenKey::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let c1 = CertificateParams::new(vec!["svc.box.internal".to_owned()])
            .unwrap()
            .self_signed(&kp1)
            .unwrap();
        let metrics = Arc::new(DaemonMetrics::default());
        let routes = TlsRouteTable::new();
        routes.replace_all(BTreeMap::new(), Some(TlsRouteTarget::simple(backend_addr)));

        let door = TlsFrontDoor::bind_with_mesh_and_metrics(
            "127.0.0.1:0".parse().unwrap(),
            &c1.pem(),
            &kp1.serialize_pem(),
            routes,
            None,
            Some(Arc::clone(&metrics)),
        )
        .await
        .unwrap();

        // 1. Default PQ client negotiates X25519MLKEM768 against cert #1.
        let mut roots1 = rustls::RootCertStore::empty();
        roots1.add(c1.der().clone()).unwrap();
        let pq_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots1)
            .with_no_client_auth();
        let mut s1 = tokio_rustls::TlsConnector::from(Arc::new(pq_cfg))
            .connect(
                ServerName::try_from("svc.box.internal").unwrap(),
                TcpStream::connect(door.local_addr()).await.unwrap(),
            )
            .await
            .unwrap();
        s1.write_all(b"PING").await.unwrap();
        let mut out1 = [0u8; 4];
        s1.read_exact(&mut out1).await.unwrap();
        assert_eq!(&out1, b"PONG");

        // 2. Hot-swap to brand-new cert #2 in memory without closing listener.
        let kp2 = RcgenKey::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let c2 = CertificateParams::new(vec!["svc.box.internal".to_owned()])
            .unwrap()
            .self_signed(&kp2)
            .unwrap();
        door.swap_certificate(&c2.pem(), &kp2.serialize_pem())
            .unwrap();

        // 3. Classical-only client verifies cert #2 is served immediately and recorded as classical.
        let mut roots2 = rustls::RootCertStore::empty();
        roots2.add(c2.der().clone()).unwrap();
        let mut classical_provider = default_provider();
        classical_provider.kx_groups = vec![kx_group::X25519];
        let cl_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots2)
            .with_no_client_auth();
        let mut s2 = tokio_rustls::TlsConnector::from(Arc::new(cl_cfg))
            .connect(
                ServerName::try_from("svc.box.internal").unwrap(),
                TcpStream::connect(door.local_addr()).await.unwrap(),
            )
            .await
            .unwrap();
        s2.write_all(b"PING").await.unwrap();
        let mut out2 = [0u8; 4];
        s2.read_exact(&mut out2).await.unwrap();
        assert_eq!(&out2, b"PONG");

        let snap = metrics.snapshot();
        assert_eq!(snap.tls_handshakes_pq, 1);
        assert_eq!(snap.tls_handshakes_classical, 1);

        door.shutdown().await;
        backend_task.abort();
    }
}
