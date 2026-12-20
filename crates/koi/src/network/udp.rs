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
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::Stream;
use koi_wire::{Coverage, StreamEvent, UdpBindingRow, UdpDatagram};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

const MAX_UDP_PACKET_BYTES: usize = 65_507;
const DATAGRAM_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Error)]
pub enum UdpError {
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
    subscribers: AtomicUsize,
    recv_task: tokio::task::JoinHandle<()>,
}

/// Manages all demand-driven shared host UDP bindings.
pub struct UdpHub {
    kernel: Arc<Kernel>,
    bindings: Mutex<BTreeMap<SocketAddr, Arc<SharedBinding>>>,
}

impl UdpHub {
    pub fn new(kernel: Arc<Kernel>) -> Arc<Self> {
        Arc::new(Self {
            kernel,
            bindings: Mutex::new(BTreeMap::new()),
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
        // Fast path: share an existing active socket (only for non-zero port).
        if bind_addr.port() != 0 {
            let existing = {
                let guard = self.bindings.lock().expect("udp hub lock poisoned");
                guard.get(&bind_addr).cloned()
            };
            if let Some(binding) = existing {
                binding.subscribers.fetch_add(1, Ordering::SeqCst);
                let rx = binding.tx.subscribe();
                self.publish_bindings();
                return Ok(UdpSubscription::new(
                    Arc::clone(self),
                    binding.local_addr,
                    from_filter,
                    rx,
                ));
            }
        }

        // Bind outside the lock, then race-safely insert (reusing if another
        // task won the bind race on the same concrete address).
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = socket.local_addr()?;

        let binding = {
            let mut guard = self.bindings.lock().expect("udp hub lock poisoned");
            if let Some(existing) = guard.get(&local_addr) {
                existing.subscribers.fetch_add(1, Ordering::SeqCst);
                Arc::clone(existing)
            } else {
                let (tx, _) = broadcast::channel(DATAGRAM_CHANNEL_CAPACITY);
                let recv_sock = Arc::clone(&socket);
                let recv_tx = tx.clone();
                let recv_kernel = Arc::clone(&self.kernel);
                let seq = AtomicU64::new(0);

                let recv_task = tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
                    while let Ok((n, peer)) = recv_sock.recv_from(&mut buf).await {
                        let dgram = UdpDatagram {
                            seq: seq.fetch_add(1, Ordering::SeqCst) + 1,
                            received_at_ms: recv_kernel.now_ms(),
                            local_addr: local_addr.to_string(),
                            from: peer.to_string(),
                            payload_b64: BASE64.encode(&buf[..n]),
                            len: n,
                        };
                        let _ = recv_tx.send(dgram);
                    }
                });

                let created = Arc::new(SharedBinding {
                    local_addr,
                    socket,
                    tx,
                    subscribers: AtomicUsize::new(1),
                    recv_task,
                });
                guard.insert(local_addr, Arc::clone(&created));
                created
            }
        };

        let rx = binding.tx.subscribe();
        self.publish_bindings();

        Ok(UdpSubscription::new(
            Arc::clone(self),
            local_addr,
            from_filter,
            rx,
        ))
    }

    /// Sends a single datagram through an existing active shared UDP binding.
    pub async fn send(
        &self,
        bind_addr: SocketAddr,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<usize, UdpError> {
        let socket = {
            let guard = self.bindings.lock().expect("udp hub lock poisoned");
            guard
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
        let bytes = BASE64
            .decode(payload_b64)
            .map_err(|e| UdpError::InvalidPayload(e.to_string()))?;
        self.send(bind_addr, target, &bytes).await
    }

    pub fn active_binding_count(&self) -> usize {
        self.bindings.lock().expect("udp hub lock poisoned").len()
    }

    fn release_subscriber(&self, local_addr: SocketAddr) {
        let removed = {
            let mut guard = self.bindings.lock().expect("udp hub lock poisoned");
            if let Some(binding) = guard.get(&local_addr) {
                let prev = binding.subscribers.fetch_sub(1, Ordering::SeqCst);
                if prev <= 1 {
                    guard.remove(&local_addr)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(binding) = removed {
            binding.recv_task.abort();
            drop(binding);
        }
        self.publish_bindings();
    }

    fn publish_bindings(&self) {
        let rows: Vec<UdpBindingRow> = {
            let guard = self.bindings.lock().expect("udp hub lock poisoned");
            guard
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
                    subscriber_count: b.subscribers.load(Ordering::SeqCst) as u64,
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

/// Owned subscription handle to one shared UDP binding.
///
/// Dropping this handle detaches the reader and releases the underlying OS
/// socket immediately if it was the last active subscriber.
pub struct UdpSubscription {
    hub: Arc<UdpHub>,
    local_addr: SocketAddr,
    from_filter: Option<IpAddr>,
    inner: Pin<Box<dyn Stream<Item = StreamEvent<UdpDatagram>> + Send>>,
}

impl UdpSubscription {
    fn new(
        hub: Arc<UdpHub>,
        local_addr: SocketAddr,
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
        self.hub.release_subscriber(self.local_addr);
    }
}
