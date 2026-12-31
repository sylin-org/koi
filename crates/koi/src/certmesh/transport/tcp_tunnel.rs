//! Zero-sidecar authenticated L4 TCP mesh tunneling over ML-DSA-65 `KOI/2` channels.
//!
//! Exposes non-HTTP TCP upstreams (PostgreSQL, SSH, Redis, MQTT, etc.) strictly to
//! joined Certmesh members authorized by a local [`MeshAclPolicy`], without binding
//! unauthenticated LAN ports or running external sidecar proxies.

use super::*;
use crate::kernel::sync::MutexRecoverExt;
use koi_roster::{MeshAclDecision, MeshAclPolicy};
use koi_wire::sanitize_dns_label;
use std::collections::BTreeMap;
use tokio::io::copy_bidirectional;

/// Maximum local TCP mesh services registered on one daemon.
pub const MAX_TCP_MESH_SERVICES: usize = 64;

/// Local TCP upstream target and its capability-scoped mesh ACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpMeshTarget {
    pub upstream: SocketAddr,
    pub acl: MeshAclPolicy,
}

/// Thread-safe registry mapping named L4 services (`"postgres"`, `"redis"`, etc.)
/// to local loopback/LAN TCP upstreams protected by [`MeshAclPolicy`].
#[derive(Default)]
pub struct TcpMeshRegistry {
    // Replacing/removing the registration drops its only sender. Even an
    // immediate re-register with identical values cannot revive an old relay.
    services: Mutex<BTreeMap<String, (TcpMeshTarget, watch::Sender<()>)>>,
}

impl TcpMeshRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, name: &str, target: TcpMeshTarget) -> Result<String, TransportError> {
        let key = sanitize_dns_label(name);
        if key.is_empty() {
            return Err(TransportError::InvalidFrame(
                "TCP mesh service name must be a valid DNS label".into(),
            ));
        }
        let mut guard = self.services.lock_or_recover();
        if !guard.contains_key(&key) && guard.len() >= MAX_TCP_MESH_SERVICES {
            return Err(TransportError::Rejected(
                "TCP mesh service registry capacity reached".into(),
            ));
        }
        if guard.get(&key).is_none_or(|(old, _)| old != &target) {
            guard.insert(key.clone(), (target, watch::channel(()).0));
        }
        Ok(key)
    }

    pub fn unregister(&self, name: &str) -> bool {
        let key = sanitize_dns_label(name);
        self.services.lock_or_recover().remove(&key).is_some()
    }

    pub fn lookup(&self, name: &str) -> Option<TcpMeshTarget> {
        let key = sanitize_dns_label(name);
        self.services
            .lock_or_recover()
            .get(&key)
            .map(|(t, _)| t.clone())
    }

    fn subscribe(&self, name: &str) -> Option<(TcpMeshTarget, watch::Receiver<()>)> {
        self.services
            .lock_or_recover()
            .get(&sanitize_dns_label(name))
            .map(|(t, tx)| (t.clone(), tx.subscribe()))
    }

    pub fn list(&self) -> Vec<(String, TcpMeshTarget)> {
        self.services
            .lock_or_recover()
            .iter()
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect()
    }
}

/// Handle to a local loopback TCP listener forwarding accepted connections over
/// mutually authenticated `KOI/2` tunnels to a remote peer's registered L4 service.
pub struct TcpMeshForwarder {
    local_addr: SocketAddr,
    shutdown: Option<watch::Sender<bool>>,
    task: JoinHandle<()>,
}

impl TcpMeshForwarder {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        let _ = self.task.await;
    }
}

impl PeerRuntime {
    /// Registers a named local TCP upstream exposed exclusively over authenticated `KOI/2`
    /// channels to peers satisfying `acl`.
    pub fn register_tcp_service(
        &self,
        name: &str,
        upstream: SocketAddr,
        acl: MeshAclPolicy,
    ) -> Result<String, TransportError> {
        self.tcp_services
            .register(name, TcpMeshTarget { upstream, acl })
    }

    /// Removes a previously registered L4 TCP mesh service.
    pub fn unregister_tcp_service(&self, name: &str) -> bool {
        self.tcp_services.unregister(name)
    }

    /// Opens an authenticated L4 TCP tunnel to `service` on remote peer `peer_addr`.
    pub async fn open_tcp_tunnel(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        service: &str,
    ) -> Result<Channel, TransportError> {
        let service_name = sanitize_dns_label(service);
        if service_name.is_empty() {
            return Err(TransportError::InvalidFrame(
                "invalid TCP mesh service name".into(),
            ));
        }
        let (mut stream, _peer_id) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.dial_authenticated_peer(peer_addr))
                .await
                .map_err(|_| TransportError::Timeout)??;

        write_frame(
            &mut stream,
            &WireFrame::TcpTunnelOpen {
                service: service_name,
            },
        )
        .await?;

        match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream))
            .await
            .map_err(|_| TransportError::Timeout)??
        {
            WireFrame::TcpTunnelReady { accepted: true, .. } => Ok(stream),
            WireFrame::TcpTunnelReady {
                accepted: false,
                reason,
            } => Err(TransportError::Rejected(
                reason.unwrap_or_else(|| "remote peer denied TCP tunnel".into()),
            )),
            other => Err(TransportError::InvalidFrame(format!(
                "expected TcpTunnelReady, got {other:?}"
            ))),
        }
    }

    /// Binds a local loopback listener that transparently tunnels every local TCP
    /// connection over mutually authenticated `KOI/2` to `service` on `peer_addr`.
    pub async fn bind_tcp_forwarder(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        service: String,
    ) -> Result<TcpMeshForwarder, TransportError> {
        if !bind_addr.ip().is_loopback() {
            return Err(TransportError::Rejected(
                "TCP mesh forwarder must bind to loopback".into(),
            ));
        }
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (tx, mut rx) = watch::channel(false);
        let runtime = Arc::clone(self);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = rx.wait_for(|v| *v).await; } => break,
                    incoming = listener.accept() => {
                        let Ok((mut client, _)) = incoming else { continue };
                        let rt = Arc::clone(&runtime);
                        let svc = service.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tunnel) = rt.open_tcp_tunnel(peer_addr, &svc).await {
                                let _ = copy_bidirectional(&mut client, &mut tunnel).await;
                            }
                        });
                    }
                }
            }
        });
        Ok(TcpMeshForwarder {
            local_addr,
            shutdown: Some(tx),
            task,
        })
    }

    pub(super) async fn handle_tcp_tunnel_open(
        self: &Arc<Self>,
        stream: &mut Channel,
        peer: &MachineKeyId,
        service: String,
    ) -> Result<(), TransportError> {
        let decision = {
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
            if *self.shutdown_tx.borrow()
                || !accepts_peer_locked(&guard, peer, self.kernel.now_ms())
            {
                Err("caller is not an active roster member".to_owned())
            } else if let Some((target, changes)) = self.tcp_services.subscribe(&service) {
                match guard.store.current().and_then(|r| r.body.member(peer)) {
                    Some(member) => match target.acl.evaluate(member) {
                        MeshAclDecision::Allowed => Ok((
                            target.upstream,
                            changes,
                            guard
                                .store
                                .current()
                                .expect("member has roster")
                                .hash
                                .clone(),
                        )),
                        MeshAclDecision::Denied(reason) => Err(reason),
                    },
                    None => Err("caller not present in current signed roster".to_owned()),
                }
            } else {
                Err(format!("unknown TCP mesh service `{service}`"))
            }
        };

        let (upstream_addr, mut changes, hash) = match decision {
            Ok(addr) => addr,
            Err(reason) => {
                let _ = write_frame(
                    stream,
                    &WireFrame::TcpTunnelReady {
                        accepted: false,
                        reason: Some(reason),
                    },
                )
                .await;
                return Ok(());
            }
        };

        let revoked = self.route_revoked(&hash);
        tokio::pin!(revoked);
        let mut upstream =
            match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(upstream_addr))
                .await
            {
                Ok(Ok(conn)) => conn,
                _ => {
                    let _ = write_frame(
                        stream,
                        &WireFrame::TcpTunnelReady {
                            accepted: false,
                            reason: Some("upstream TCP service unavailable".into()),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };

        tokio::select! {
            biased;
            _ = &mut revoked => return Ok(()),
            _ = changes.changed() => return Ok(()),
            result = write_frame(
            stream,
            &WireFrame::TcpTunnelReady {
                accepted: true,
                reason: None,
            },
        ) => result?,
        }
        tokio::select! {
            biased;
            _ = revoked => {},
            _ = changes.changed() => {},
            _ = copy_bidirectional(stream, &mut upstream) => {},
        }
        Ok(())
    }
}

#[test]
fn replacement_and_readd_invalidate_only_old_tcp_leases() {
    let registry = TcpMeshRegistry::new();
    let mut target = TcpMeshTarget {
        upstream: SocketAddr::from(([127, 0, 0, 1], 1234)),
        acl: MeshAclPolicy {
            allow_tags: vec![],
            deny_tags: vec![],
            allow_machines: vec![],
            deny_machines: vec![],
        },
    };
    registry.register("app", target.clone()).expect("register");
    let (_, first) = registry.subscribe("app").expect("lease");
    registry.register("app", target.clone()).expect("same");
    assert!(first.has_changed().is_ok());
    target.upstream.set_port(1235);
    registry.register("app", target.clone()).expect("replace");
    assert!(first.has_changed().is_err());
    let (_, second) = registry.subscribe("app").expect("lease");
    assert!(registry.unregister("app"));
    registry.register("app", target).expect("readd");
    assert!(second.has_changed().is_err());
}
