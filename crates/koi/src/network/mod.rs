//! Network providers bounded context (mDNS, local DNS, readiness probes,
//! shared UDP bindings).
//!
//! Boundary law: may depend only on `kernel` and `platform`, never on
//! `certmesh`, `workloads`, or `surfaces`.

pub(crate) mod direct;
pub mod dns;

pub mod health;
mod limited;
pub mod mdns;
pub(crate) mod route_tls;
pub mod tls_front;
pub mod udp;

use crate::kernel::Kernel;
use dns::{DEFAULT_DNS_ZONE, DnsServer, DnsZone};
use health::{HealthConfig, HealthProber};
use mdns::{MdnsEngine, MdnsSupervisor};
use std::net::SocketAddr;
use std::sync::Arc;
use udp::UdpHub;

/// Coordinates all live network providers for a running Koi daemon.
pub struct NetworkRuntime {
    pub health: HealthProber,
    pub dns_zone: Arc<DnsZone>,
    pub dns_server: Option<DnsServer>,
    offer_shutdown: tokio::sync::watch::Sender<bool>,
    offer_task: tokio::task::JoinHandle<()>,
    pub udp: Arc<UdpHub>,
    pub mdns: Option<MdnsSupervisor>,
}

impl NetworkRuntime {
    /// Starts the standard network providers for `koi serve`.
    ///
    /// - Health prober and shared UDP hub always start cleanly (zero idle sockets).
    /// - Local DNS binds only when `dns_bind` is configured.
    /// - Multicast discovery retries independently if the LAN is late at boot.
    pub async fn start(
        kernel: Arc<Kernel>,
        dns_bind: Option<SocketAddr>,
        dns_zone_name: Option<String>,
        enable_mdns: bool,
    ) -> Self {
        let health = HealthProber::spawn(Arc::clone(&kernel), HealthConfig::default());
        let udp = UdpHub::new(Arc::clone(&kernel));
        let zone_name = dns_zone_name.unwrap_or_else(|| DEFAULT_DNS_ZONE.to_owned());

        let dns_zone = DnsZone::new(zone_name, kernel.clone());
        let (offer_shutdown, stop) = tokio::sync::watch::channel(false);
        let offer_task = dns_zone.watch_offers(stop);
        let dns_server = match dns_bind {
            Some(addr) => match DnsServer::bind(addr, dns_zone.clone()).await {
                Ok(server) => Some(server),
                Err(error) => {
                    tracing::warn!(%error, %addr, "local DNS listener unavailable, continuing with in-memory DNS");
                    None
                }
            },
            None => None,
        };

        let mdns = if enable_mdns {
            Some(MdnsSupervisor::start(kernel, MdnsEngine::start_multicast).await)
        } else {
            mdns::unavailable(&kernel, "mDNS disabled by configuration");
            None
        };

        Self {
            health,
            dns_zone,
            dns_server,
            offer_shutdown,
            offer_task,
            udp,
            mdns,
        }
    }

    pub async fn shutdown(self) {
        self.offer_shutdown.send_replace(true);
        let _ = self.offer_task.await;
        self.udp.shutdown().await;
        self.health.shutdown().await;
        if let Some(dns) = self.dns_server {
            dns.shutdown().await;
        }
        if let Some(mdns) = self.mdns {
            mdns.shutdown().await;
        }
    }
}
