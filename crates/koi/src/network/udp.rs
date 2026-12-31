//! Demand-driven shared host UDP socket hub.
//!
//! Multiple subscribers requesting the same `(local_addr, port)` share one OS
//! `UdpSocket` and receive loop. Each subscriber applies its own optional sender
//! filter at delivery time without disturbing peers, receives every
//! byte-identical datagram (occurrence semantics), and sees explicit
//! `StreamEvent::Gap { missed }` notifications on lag.
//!
//! Dropping the last subscriber immediately cancels the receive loop and
//! releases the OS socket. Datagrams never advance `FactStore` revisions.

use crate::kernel::Kernel;
use crate::kernel::sync::MutexRecoverExt;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::Stream;
use koi_wire::{Coverage, StreamEvent, UdpBindingRow, UdpDatagram};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

const MAX_UDP_PACKET_BYTES: usize = 65_507;
const MAX_BINDINGS: usize = 64;
const MAX_SUBSCRIBERS: usize = 64;
const MAX_BASE64_BYTES: usize = 87_344;
const DATAGRAM_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Error)]
pub enum UdpError {
    #[error("UDP binding or subscriber limit reached")]
    Capacity,
    #[error("UDP hub is stopping")]
    Closed,
    #[error("invalid address `{0}`")]
    InvalidAddr(String),
    #[error("invalid base64 payload: {0}")]
    InvalidPayload(String),
    #[error("no active UDP binding on `{0}`")]
    NotBound(SocketAddr),
    #[error("UDP socket error: {0}")]
    Io(#[from] std::io::Error),
}

struct SharedBinding {
    local_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    tx: broadcast::Sender<UdpDatagram>,
    subscribers: usize,
    generation: Arc<()>,
    recv_task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Registry {
    active: BTreeMap<SocketAddr, SharedBinding>,
    closed: bool,
}

/// Manages all demand-driven shared host UDP bindings.
pub struct UdpHub {
    kernel: Arc<Kernel>,
    bindings: Mutex<Registry>,
}

impl UdpHub {
    pub fn new(kernel: Arc<Kernel>) -> Arc<Self> {
        Arc::new(Self {
            kernel,
            bindings: Mutex::default(),
        })
    }

    /// Acquires or shares a real OS UDP binding on `bind_addr` and attaches a
    /// subscriber stream. When `bind_addr.port() == 0`, the OS assigns an
    /// ephemeral port which is returned on `UdpSubscription::local_addr()`.
    pub async fn listen(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
        from_filter: Option<IpAddr>,
    ) -> Result<UdpSubscription, UdpError> {
        // Concrete socket addresses need no async name resolution. Bind, attach
        // and publish in the same critical section as the final unsubscribe.
        let mut registry = self.bindings.lock_or_recover();
        if registry.closed {
            return Err(UdpError::Closed);
        }
        let bindings = &mut registry.active;
        let local_addr = if bindings.contains_key(&bind_addr) {
            bind_addr
        } else {
            if bindings.len() >= MAX_BINDINGS {
                return Err(UdpError::Capacity);
            }
            let socket = std::net::UdpSocket::bind(bind_addr)?;
            socket.set_nonblocking(true)?;
            let socket = Arc::new(UdpSocket::from_std(socket)?);
            let local_addr = socket.local_addr()?;
            let (tx, _) = broadcast::channel(DATAGRAM_CHANNEL_CAPACITY);
            let generation = Arc::new(());
            let weak = Arc::downgrade(self);
            let current = generation.clone();
            let recv_sock = socket.clone();
            let recv_tx = tx.clone();
            let kernel = self.kernel.clone();
            let recv_task = tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
                let binding_id = format!("{:032x}", rand::random::<u128>());
                let mut seq = 0u64;
                loop {
                    let (n, peer) = match recv_sock.recv_from(&mut buf).await {
                        Ok(item) => item,
                        Err(e) if retry_receive(&e) => continue,
                        Err(e) => {
                            tracing::warn!(error=%e,%local_addr,"UDP receiver stopped");
                            if let Some(hub) = weak.upgrade() {
                                hub.detach(local_addr, &current, true);
                            }
                            break;
                        }
                    };
                    seq = seq.wrapping_add(1);
                    let _ = recv_tx.send(UdpDatagram {
                        binding_id: binding_id.clone(),
                        seq,
                        received_at_ms: kernel.now_ms(),
                        local_addr: local_addr.to_string(),
                        from: peer.to_string(),
                        payload_b64: BASE64.encode(&buf[..n]),
                        len: n,
                    });
                }
            });
            bindings.insert(
                local_addr,
                SharedBinding {
                    local_addr,
                    socket,
                    tx,
                    subscribers: 0,
                    generation,
                    recv_task,
                },
            );
            local_addr
        };
        let binding = bindings
            .get_mut(&local_addr)
            .expect("binding just acquired");
        if binding.subscribers >= MAX_SUBSCRIBERS {
            return Err(UdpError::Capacity);
        }
        binding.subscribers += 1;
        let sub = UdpSubscription::new(
            self.clone(),
            local_addr,
            binding.generation.clone(),
            from_filter,
            binding.tx.subscribe(),
        );
        self.publish_bindings(bindings);
        Ok(sub)
    }

    pub async fn shutdown(&self) {
        let bindings = {
            let mut registry = self.bindings.lock_or_recover();
            registry.closed = true;
            let old = std::mem::take(&mut registry.active);
            self.publish_bindings(&registry.active);
            old
        };
        for b in bindings.values() {
            b.recv_task.abort();
        }
        for b in bindings.into_values() {
            let _ = b.recv_task.await;
        }
    }

    /// Sends a single datagram through an existing active shared UDP binding.
    pub async fn send(
        &self,
        bind_addr: SocketAddr,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<usize, UdpError> {
        if payload.len() > MAX_UDP_PACKET_BYTES {
            return Err(oversize());
        }
        let socket = {
            let guard = self.bindings.lock_or_recover();
            guard
                .active
                .get(&bind_addr)
                .map(|b| Arc::clone(&b.socket))
                .ok_or(UdpError::NotBound(bind_addr))?
        };
        Ok(socket.send_to(payload, target).await?)
    }

    /// Sends base64-encoded bytes through an active binding.
    pub async fn send_b64(
        &self,
        bind_addr: SocketAddr,
        target: SocketAddr,
        payload_b64: &str,
    ) -> Result<usize, UdpError> {
        if payload_b64.len() > MAX_BASE64_BYTES {
            return Err(oversize());
        }
        let bytes = BASE64
            .decode(payload_b64)
            .map_err(|e| UdpError::InvalidPayload(e.to_string()))?;
        self.send(bind_addr, target, &bytes).await
    }

    pub fn active_binding_count(&self) -> usize {
        self.bindings.lock_or_recover().active.len()
    }

    fn detach(&self, addr: SocketAddr, generation: &Arc<()>, failed: bool) {
        let mut registry = self.bindings.lock_or_recover();
        let bindings = &mut registry.active;
        let Some(binding) = bindings.get_mut(&addr) else {
            return;
        };
        if !Arc::ptr_eq(&binding.generation, generation) {
            return;
        }
        if failed || binding.subscribers == 1 {
            if !failed {
                binding.recv_task.abort();
            }
            bindings.remove(&addr);
        } else {
            binding.subscribers -= 1;
        }
        self.publish_bindings(bindings);
    }

    fn publish_bindings(&self, bindings: &BTreeMap<SocketAddr, SharedBinding>) {
        let rows: Vec<UdpBindingRow> = {
            bindings
                .values()
                .map(|b| UdpBindingRow {
                    binding_key: b.local_addr.to_string(),
                    address: b.local_addr.ip().to_string(),
                    port: b.local_addr.port(),
                    network_scope: if b.local_addr.ip().is_loopback() {
                        "loopback".into()
                    } else {
                        "lan".into()
                    },
                    subscriber_count: b.subscribers as u64,
                    lease_count: 0,
                    state: "bound".into(),
                })
                .collect()
        };
        self.kernel.store().udp_bindings.publish_if_changed(
            rows,
            Coverage::Available,
            self.kernel.store().global_rev_counter(),
        );
    }
}

fn oversize() -> UdpError {
    UdpError::InvalidPayload(format!(
        "maximum datagram length is {MAX_UDP_PACKET_BYTES} bytes"
    ))
}

fn retry_receive(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    ) || error.raw_os_error() == Some(10054)
}

/// Owned subscription handle to one shared UDP binding.
///
/// Dropping this handle detaches the reader and releases the underlying OS
/// socket immediately if it was the last active subscriber.
pub struct UdpSubscription {
    hub: Arc<UdpHub>,
    local_addr: SocketAddr,
    generation: Arc<()>,
    from_filter: Option<IpAddr>,
    inner: Pin<Box<dyn Stream<Item = StreamEvent<UdpDatagram>> + Send>>,
}

impl UdpSubscription {
    fn new(
        hub: Arc<UdpHub>,
        local_addr: SocketAddr,
        generation: Arc<()>,
        from_filter: Option<IpAddr>,
        rx: broadcast::Receiver<UdpDatagram>,
    ) -> Self {
        let inner = Box::pin(futures_util::stream::unfold(
            (rx, from_filter),
            |(mut rx, filter)| async move {
                loop {
                    match rx.recv().await {
                        Ok(dgram) => {
                            if let Some(want_ip) = filter {
                                let matches = dgram
                                    .from
                                    .parse::<SocketAddr>()
                                    .is_ok_and(|addr| addr.ip() == want_ip);
                                if !matches {
                                    continue;
                                }
                            }
                            return Some((StreamEvent::Item(dgram), (rx, filter)));
                        }
                        Err(RecvError::Lagged(missed)) => {
                            return Some((StreamEvent::Gap { missed }, (rx, filter)));
                        }
                        Err(RecvError::Closed) => return None,
                    }
                }
            },
        ));
        Self {
            hub,
            local_addr,
            generation,
            from_filter,
            inner,
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn from_filter(&self) -> Option<IpAddr> {
        self.from_filter
    }
}

impl Stream for UdpSubscription {
    type Item = StreamEvent<UdpDatagram>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl Drop for UdpSubscription {
    fn drop(&mut self) {
        self.hub.detach(self.local_addr, &self.generation, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use std::time::Duration;

    #[test]
    fn windows_reset_is_a_datagram_failure_not_a_socket_failure() {
        assert!(retry_receive(&std::io::Error::from_raw_os_error(10054)));
        assert!(retry_receive(&std::io::ErrorKind::ConnectionReset.into()));
        assert!(!retry_receive(&std::io::ErrorKind::InvalidInput.into()));
    }

    fn local() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    #[tokio::test]
    async fn udp_caps_apply_before_allocation_and_decode() {
        let hub = UdpHub::new(Kernel::new());
        let mut held = vec![];
        for _ in 0..64 {
            held.push(hub.listen(local(), None).await.unwrap());
        }
        assert!(hub.listen(local(), None).await.is_err());
        let addr = held[0].local_addr();
        for _ in 1..64 {
            held.push(hub.listen(addr, None).await.unwrap());
        }
        assert!(hub.listen(addr, None).await.is_err());
        held.pop();
        assert!(hub.listen(addr, None).await.is_ok());
    }

    #[tokio::test]
    async fn udp_oversize_rejected_before_base64_or_binding_lookup() {
        let hub = UdpHub::new(Kernel::new());
        for value in ["?".repeat(87345), BASE64.encode(vec![0; 65508])] {
            assert!(
                matches!(hub.send_b64(local(),local(),&value).await,Err(UdpError::InvalidPayload(message)) if message.contains("65507"))
            );
        }
    }

    #[tokio::test]
    async fn runtime_shutdown_closes_even_held_subscriptions() {
        let runtime = crate::network::NetworkRuntime::start(Kernel::new(), None, None, false).await;
        let hub = runtime.udp.clone();
        let mut held = hub.listen(local(), None).await.unwrap();
        let addr = held.local_addr();
        runtime.shutdown().await;
        assert_eq!(hub.active_binding_count(), 0);
        assert!(hub.listen(local(), None).await.is_err());
        assert!(held.next().await.is_none());
        UdpSocket::bind(addr).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_last_drop_and_listen_never_returns_a_zombie_subscription() {
        let hub = UdpHub::new(Kernel::new());
        let peer = UdpSocket::bind(local()).await.unwrap();
        for _ in 0..80 {
            let first = hub.listen(local(), None).await.unwrap();
            let addr = first.local_addr();
            let dropper = tokio::spawn(async move {
                drop(first);
            });
            let next = hub.listen(addr, None).await;
            dropper.await.unwrap();
            let mut next = match next {
                Ok(next) => next,
                Err(UdpError::Io(e)) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::timeout(Duration::from_secs(1), async {
                        loop {
                            tokio::task::yield_now().await;
                            if let Ok(sub) = hub.listen(addr, None).await {
                                break sub;
                            }
                        }
                    })
                    .await
                    .unwrap()
                }
                Err(e) => panic!("{e}"),
            };
            peer.send_to(b"ping", addr).await.unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(1), next.next())
                    .await
                    .unwrap(),
                Some(StreamEvent::Item(_))
            ));
            drop(next);
            assert_eq!(hub.active_binding_count(), 0);
        }
    }
}
