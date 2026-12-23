//! Network providers bounded context (mDNS, local DNS, readiness probes,
//! shared UDP bindings).
//!
//! Boundary law: may depend only on `kernel` and `platform`, never on
//! `certmesh`, `workloads`, or `surfaces`.

pub mod dns;
pub mod health;
pub mod mdns;
pub(crate) mod route_tls;
pub mod tls_front;
pub mod udp;

use crate::kernel::Kernel;
use dns::{DEFAULT_DNS_ZONE, DnsServer, DnsZone};
use health::{HealthConfig, HealthProber};
use mdns::MdnsEngine;
use std::net::SocketAddr;
use std::sync::Arc;
use udp::UdpHub;

/// Coordinates all live network providers for a running Koi daemon.
pub struct NetworkRuntime {
    pub health: HealthProber,
    pub dns_zone: Arc<DnsZone>,
    pub dns_server: Option<DnsServer>,
    pub udp: Arc<UdpHub>,
    pub mdns: Option<MdnsEngine>,
}

impl NetworkRuntime {
    /// Starts the standard network providers for `koi serve`.
    ///
    /// - Health prober and shared UDP hub always start cleanly (zero idle sockets).
    /// - Local DNS binds only when `dns_bind` is configured.
    /// - Multicast mDNS joins gently when `enable_mdns` is true, falling back
    ///   without aborting startup if the host network forbids multicast.
    pub async fn start(
        kernel: Arc<Kernel>,
        dns_bind: Option<SocketAddr>,
        dns_zone_name: Option<String>,
        enable_mdns: bool,
    ) -> Self {
        let health = HealthProber::spawn(Arc::clone(&kernel), HealthConfig::default());
        let udp = UdpHub::new(Arc::clone(&kernel));
        let zone_name = dns_zone_name.unwrap_or_else(|| DEFAULT_DNS_ZONE.to_owned());

        let (dns_zone, dns_server) = match dns_bind {
            Some(addr) => {
                match DnsServer::bind_and_serve(addr, &zone_name, Arc::clone(&kernel)).await {
                    Ok(server) => {
                        let zone = Arc::clone(&server.zone);
                        (zone, Some(server))
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, %addr, "local DNS listener unavailable; continuing without DNS listener");
                        (DnsZone::new(zone_name, Arc::clone(&kernel)), None)
                    }
                }
            }
            None => (DnsZone::new(zone_name, Arc::clone(&kernel)), None),
        };

        let mdns = if enable_mdns {
            match MdnsEngine::start_multicast(Arc::clone(&kernel)).await {
                Ok(engine) => {
                    for st in ["_koi-door._tcp", "_koi-route._tcp", "_mcp._tcp"] {
                        let _ = engine.browse(st).await;
                    }
                    Some(engine)
                }
                Err(err) => {
                    tracing::warn!(error = %err, "mDNS multicast unavailable; continuing without multicast");
                    None
                }
            }
        } else {
            None
        };

        Self {
            health,
            dns_zone,
            dns_server,
            udp,
            mdns,
        }
    }

    pub async fn shutdown(self) {
        self.health.shutdown().await;
        if let Some(dns) = self.dns_server {
            dns.shutdown().await;
        }
        if let Some(mdns) = self.mdns {
            mdns.shutdown().await;
        }
    }
}
