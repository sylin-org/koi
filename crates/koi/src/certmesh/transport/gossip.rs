//! Multi-subnet unicast route gossip state carried over authenticated `KOI/2` peer links.
//!
//! Enables routed / multi-VLAN / WireGuard peers to discover and advertise HTTPS and
//! L4 TCP service routes directly over their mutually authenticated ML-DSA-65 links
//! without requiring L2 mDNS multicast.

use crate::kernel::sync::MutexRecoverExt;
use koi_roster::MachineKeyId;
use koi_wire::sanitize_dns_label;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// Maximum routes accepted from any single peer over unicast gossip.
pub const MAX_GOSSIP_ROUTES_PER_PEER: usize = 64;

/// Compact route advertisement exchanged on an authenticated `KOI/2` link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipRoute {
    pub prefix: String,
    pub port: u16,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub alpn_h2: bool,
    #[serde(default)]
    pub ready: bool,
}

/// Verified route entry attributed to a specific authenticated roster peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerGossipRoute {
    pub peer_key_id: MachineKeyId,
    pub peer_ip: IpAddr,
    pub route: GossipRoute,
}

/// Thread-safe, bounded unicast route directory indexed by authenticated `MachineKeyId`.
#[derive(Default)]
pub struct GossipRouteTable {
    changed: tokio::sync::watch::Sender<()>,
    by_peer: Mutex<BTreeMap<MachineKeyId, (IpAddr, Vec<GossipRoute>)>>,
}

impl GossipRouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Replaces the peer advertisements after sanitizing and bounding them.
    pub fn replace_peer_routes(
        &self,
        peer_key_id: MachineKeyId,
        peer_ip: IpAddr,
        routes: Vec<GossipRoute>,
    ) {
        let mut clean = Vec::with_capacity(routes.len().min(MAX_GOSSIP_ROUTES_PER_PEER));
        for mut route in routes.into_iter().take(MAX_GOSSIP_ROUTES_PER_PEER) {
            let prefix = sanitize_dns_label(&route.prefix);
            if prefix.is_empty() || route.port == 0 {
                continue;
            }
            route.prefix = prefix;
            if route.protocol.trim().is_empty() {
                route.protocol = "https".to_owned();
            } else {
                route.protocol = route.protocol.trim().to_ascii_lowercase();
            }
            if !clean.iter().any(|r: &GossipRoute| r.prefix == route.prefix) {
                clean.push(route);
            }
        }
        let mut guard = self.by_peer.lock_or_recover();
        if guard
            .get(&peer_key_id)
            .map_or(clean.is_empty(), |(ip, old)| {
                *ip == peer_ip && old == &clean
            })
        {
            return;
        }
        self.changed.send_replace(());
        if clean.is_empty() {
            guard.remove(&peer_key_id);
        } else {
            guard.insert(peer_key_id, (peer_ip, clean));
        }
    }

    /// Removes all gossiped routes attributed to `peer_key_id` when its link ends.
    pub fn remove_peer(&self, peer_key_id: &MachineKeyId) {
        if self.by_peer.lock_or_recover().remove(peer_key_id).is_some() {
            self.changed.send_replace(());
        }
    }

    /// Returns a deterministic snapshot of all currently active gossiped peer routes.
    pub fn snapshot(&self) -> Vec<PeerGossipRoute> {
        let guard = self.by_peer.lock_or_recover();
        let mut out = Vec::new();
        for (peer_key_id, (peer_ip, routes)) in guard.iter() {
            for route in routes {
                out.push(PeerGossipRoute {
                    peer_key_id: peer_key_id.clone(),
                    peer_ip: *peer_ip,
                    route: route.clone(),
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn gossip_table_sanitizes_bounds_and_evicts_by_peer() {
        let table = GossipRouteTable::new();
        let peer_a = MachineKeyId("a".repeat(64));
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5));

        table.replace_peer_routes(
            peer_a.clone(),
            ip_a,
            vec![
                GossipRoute {
                    prefix: "  Grafana / Prod ".into(),
                    port: 443,
                    protocol: "".into(),
                    alpn_h2: true,
                    ready: true,
                },
                GossipRoute {
                    prefix: "invalid-zero".into(),
                    port: 0,
                    protocol: "https".into(),
                    alpn_h2: false,
                    ready: true,
                },
                GossipRoute {
                    prefix: "grafana-prod".into(),
                    port: 8443,
                    protocol: "https".into(),
                    alpn_h2: false,
                    ready: true,
                },
            ],
        );

        let snap = table.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].route.prefix, "grafana-prod");
        assert_eq!(snap[0].route.protocol, "https");
        assert_eq!(snap[0].peer_ip, ip_a);

        table.remove_peer(&peer_a);
        assert!(table.snapshot().is_empty());
    }
}
