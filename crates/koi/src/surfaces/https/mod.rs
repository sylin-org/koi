//! Reactive SNI TLS 1.3 front-door router (`{prefix}.<machine>.<suffix> -> local port`),
//! Certmesh → Local DNS auto-naming bridge, and automatic machine-wide OS Web Root +
//! split-DNS integration (ADR-048/049).
//!
//! Koi dogfoods this exact routing machinery for itself: `koi.<machine>.<suffix>/ui`
//! is registered as built-in route `prefix = "koi"` with loopback browsers routed to
//! the Operator UI and LAN browsers routed to the read-only Pond UI.
//!
//! Boundary law: lives in `surfaces` (composition root) so `network`, `certmesh`,
//! and `platform` remain completely decoupled bounded contexts.

use crate::kernel::sync::MutexRecoverExt;
mod types;
pub use types::*;
mod coordinator;
use coordinator::run_coordinator;
mod reconcile;
pub use reconcile::select_verified_mesh_routes;
use reconcile::*;
mod direct;
mod route_store;
use route_store::OperatorRouteStore;
mod onboarding;
pub use onboarding::*;
mod dns_sync;
mod worker;

use crate::certmesh::{CertmeshNode, OnboardingPolicy, SpaceSummary};
use crate::kernel::Kernel;
use crate::kernel::discovery::{
    KOI_DOOR_SERVICE_TYPE, KOI_MCP_SERVICE_TYPE, KOI_ROUTE_SERVICE_TYPE, observed_address,
    route_hint,
};
use crate::kernel::grant::CallerContext;
use crate::kernel::intent::{endpoint_id_for, service_id_for};
use crate::kernel::lan::{listener_ip, usable_address};
use crate::kernel::persist::{PersistError, StateDir};
use crate::network::dns::DnsZone;
use crate::network::tls_front::{TlsFrontDoor, TlsRouteTable, TlsRouteTarget};
use crate::platform::install::sha256_hex;
use crate::platform::network_posture::{
    NetworkPosture, NetworkProfile, OnboardingMode, can_advertise_door,
};
use crate::platform::{self, SystemTrustStatus, TrustScope, current_adapter, is_process_elevated};
use koi_wire::{
    ExposurePolicy, Lifetime, Locality, OfferSpec, ReadinessMode, ReplaceOffersRequest,
    sanitize_dns_label,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const LEAF_VALIDITY_DAYS: u32 = crate::certmesh::web::MACHINE_VALIDITY_DAYS;

const WEB_ROOT_PATH: &str = "/v1/certmesh/web-root";
const APPLE_PROFILE_PATH: &str = "/v1/certmesh/apple-profile";

use crate::kernel::grant::{KOI_DOOR_OWNER, KOI_ROUTE_OWNER, OPERATOR_ROUTE_OWNER};
const ROUTES_FILE: &str = "routes.json";
const ROUTES_SCHEMA: u32 = 1;
const TIMED_ONBOARDING_WINDOW_MS: u64 = 15 * 60 * 1_000;

/// Live coordinator that:
/// 1. Dogfoods Koi's own `{prefix}.<machine>.<suffix> -> local port` SNI TLS 1.3 router
///    for Koi (`koi.<machine>.<suffix>/ui`), explicit `koi map` routes, and local/Docker HTTP offers.
/// 2. Projects all active machine names and `{prefix}.<machine>.<suffix>` routes into
///    Koi's cooperative local `DnsZone` (serving `127.0.0.1` to local callers and LAN IP to peers).
/// 3. When running elevated with `auto_system_trust`, automatically installs the
///    space Web Root CA machine-wide and wires OS split-DNS for `*.<suffix>`.
pub struct HttpsPondHandle {
    pub(super) diagnostic: Arc<tokio::sync::Mutex<Option<tokio::time::Instant>>>,
    direct: direct::Direct,
    member_dir: Mutex<Option<PathBuf>>,
    info: Arc<Mutex<HttpsInfoResponse>>,
    info_tx: watch::Sender<HttpsInfoResponse>,
    operator_routes: Arc<OperatorRouteStore>,
    routes_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    os_gate: Arc<tokio::sync::Mutex<()>>,
    repairs: Mutex<Option<tokio::sync::mpsc::Sender<worker::Repair>>>,
}

impl Drop for HttpsPondHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl HttpsPondHandle {
    /// Creates an unarmed handle that can be shared into `HttpProviders` before
    /// listeners bind, then activated with [`Self::arm`] or [`Self::arm_with_trust`].
    pub fn new() -> Arc<Self> {
        let (shutdown_tx, _) = watch::channel(false);
        let (routes_tx, _) = watch::channel(0u64);
        let initial = HttpsInfoResponse::default();
        let (info_tx, _) = watch::channel(initial.clone());
        Arc::new(Self {
            direct: Default::default(),
            member_dir: Mutex::new(None),
            diagnostic: Default::default(),
            info: Arc::new(Mutex::new(initial)),
            info_tx,
            operator_routes: Arc::new(OperatorRouteStore::new()),
            routes_tx,
            shutdown_tx,
            task: Mutex::new(None),
            os_gate: Default::default(),
            repairs: Default::default(),
        })
    }

    /// Subscribes to live `HttpsInfoResponse` changes (used by `/v1/watch/ui` SSE).
    pub fn subscribe_info(&self) -> watch::Receiver<HttpsInfoResponse> {
        self.info_tx.subscribe()
    }

    /// Arm local member IPC only for a machine daemon, never for embedded
    /// HTTP servers. No privileged path can be supplied over the network.
    pub(crate) fn enable_member_routing(&self, directory: PathBuf) {
        *self.member_dir.lock_or_recover() = Some(directory);
    }

    // No caller-provided paths, roots or host records cross the privilege boundary.
    pub(crate) async fn repair_trust(&self) -> Result<SystemTrustStatus, String> {
        let tx = self
            .repairs
            .lock_or_recover()
            .clone()
            .ok_or("HTTPS worker not running")?;
        let (reply, rx) = tokio::sync::oneshot::channel();
        tx.try_send(reply)
            .map_err(|_| "trust repair busy or unavailable")?;
        tokio::time::timeout(std::time::Duration::from_secs(45), rx)
            .await
            .map_err(|_| "trust repair timed out")?
            .map_err(|_| "HTTPS worker stopped".to_owned())
    }

    /// Triggers an immediate coordinator reconciliation (e.g. after trusting a network).
    pub fn poke(&self) {
        self.routes_tx.send_modify(|generation| *generation += 1);
    }

    /// Subscribes to the route mutation revision counter (advances only on committed mutations).
    pub fn subscribe_route_revisions(&self) -> watch::Receiver<u64> {
        self.routes_tx.subscribe()
    }

    /// Lists eligible LAN Koi machines discovered via `_koi-door._tcp` mDNS that are
    /// not yet members of this node's space.
    pub fn eligible_machines(
        &self,
        kernel: &Kernel,
        certmesh_node: &CertmeshNode,
    ) -> Vec<EligibleMachineRow> {
        let local_name = certmesh_node.local_name().to_ascii_lowercase();
        let local_lan_ip = kernel.lan_ip();
        let member_names: HashSet<String> = kernel
            .store()
            .machines
            .snapshot()
            .rows
            .iter()
            .map(|m| m.name.to_ascii_lowercase())
            .collect();

        let offers = kernel.store().offers.snapshot();
        // Deduplicate by machine name and always prefer IPv4 over IPv6 when a
        // dual-stack host advertises both A and AAAA records over mDNS.
        let mut by_name: BTreeMap<String, (bool, EligibleMachineRow)> = BTreeMap::new();
        for offer in &offers.rows {
            let Some(ip) = observed_address(offer, KOI_DOOR_SERVICE_TYPE) else {
                continue;
            };
            if local_lan_ip.map(IpAddr::V4) == Some(ip)
                && offer.port == certmesh_node.peer_addr().port()
            {
                continue;
            }
            let name_lower = offer.service_name.to_ascii_lowercase();
            if name_lower == local_name || member_names.contains(&name_lower) {
                continue;
            }
            let is_v4 = ip.is_ipv4();
            if let Some((existing_is_v4, _)) = by_name.get(&name_lower)
                && *existing_is_v4
                && !is_v4
            {
                continue;
            }
            let peer_addr = SocketAddr::new(ip, offer.port).to_string();
            by_name.insert(
                name_lower,
                (
                    is_v4,
                    EligibleMachineRow {
                        name: offer.service_name.clone(),
                        host: offer.host.clone(),
                        address: offer.address.clone(),
                        peer_port: offer.port,
                        peer_addr,
                    },
                ),
            );
        }
        by_name.into_values().map(|(_, row)| row).collect()
    }

    /// Starts the reactive DNS + SNI TLS 1.3 coordinator without OS trust-store
    /// mutations (safe default for tests and unprivileged user-space runs).
    pub fn arm(
        &self,
        tls_bind: Option<SocketAddr>,
        upstream_pond_addr: Option<SocketAddr>,
        certmesh_node: Arc<CertmeshNode>,
        dns_zone: Arc<DnsZone>,
        kernel: Arc<Kernel>,
    ) {
        self.arm_with_trust(
            tls_bind,
            None,
            upstream_pond_addr,
            certmesh_node,
            dns_zone,
            kernel,
            SystemTrustConfig::default(),
        );
    }

    /// Starts the reactive DNS + SNI TLS 1.3 coordinator with explicit loopback
    /// Operator upstream, LAN Pond upstream, and OS system-trust configuration.
    // Keep the public trust and listener inputs explicit for callers.
    #[allow(clippy::too_many_arguments)]
    pub fn arm_with_trust(
        &self,
        tls_bind: Option<SocketAddr>,
        operator_addr: Option<SocketAddr>,
        upstream_pond_addr: Option<SocketAddr>,
        certmesh_node: Arc<CertmeshNode>,
        dns_zone: Arc<DnsZone>,
        kernel: Arc<Kernel>,
        trust_cfg: SystemTrustConfig,
    ) {
        let mut slot = self.task.lock_or_recover();
        let previous = slot.take();
        if let Some(old) = &previous {
            old.abort();
        }
        self.shutdown_tx.send_replace(false);
        let shutdown_rx = self.shutdown_tx.subscribe();
        let routes_rx = self.routes_tx.subscribe();
        let info_for_task = Arc::clone(&self.info);
        let info_tx = self.info_tx.clone();
        let op_routes = Arc::clone(&self.operator_routes);
        let directory = self.member_dir.lock_or_recover().clone();
        let gate = self.os_gate.clone();
        let (tx, repairs) = tokio::sync::mpsc::channel(1);
        *self.repairs.lock_or_recover() = Some(tx);
        let handle = tokio::spawn(async move {
            if let Some(old) = previous {
                let _ = old.await;
            }
            let worker = worker::Worker::start(
                certmesh_node.clone(),
                kernel.clone(),
                trust_cfg.clone(),
                gate,
                repairs,
            );
            run_coordinator(
                worker,
                directory,
                tls_bind,
                operator_addr,
                upstream_pond_addr,
                certmesh_node,
                dns_zone,
                kernel,
                trust_cfg,
                op_routes,
                routes_rx,
                info_for_task,
                info_tx,
                shutdown_rx,
            )
            .await;
        });
        *slot = Some(handle);
    }

    /// Returns all currently active HTTPS routes (`koi`, operator-mapped, and auto-projected local offers).
    pub fn routes(&self) -> Vec<IngressRouteRow> {
        self.info().routes
    }

    /// Convenience constructor that creates and immediately arms the coordinator.
    pub fn start(
        tls_bind: Option<SocketAddr>,
        upstream_pond_addr: Option<SocketAddr>,
        certmesh_node: Arc<CertmeshNode>,
        dns_zone: Arc<DnsZone>,
        kernel: Arc<Kernel>,
    ) -> Arc<Self> {
        let handle = Self::new();
        handle.arm(
            tls_bind,
            upstream_pond_addr,
            certmesh_node,
            dns_zone,
            kernel,
        );
        handle
    }

    /// Returns a snapshot of the current HTTPS Pond, routes, and OS trust state.
    pub fn info(&self) -> HttpsInfoResponse {
        self.info.lock_or_recover().clone()
    }

    /// Stops the coordinator and shuts down any live `TlsFrontDoor`.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.direct.stop().await;
        let task = self.task.lock_or_recover().take();
        if let Some(handle) = task {
            let _ = handle.await;
        }
    }
}

fn default_trust_detail(is_elevated: bool, auto_trust_enabled: bool) -> String {
    if is_elevated && auto_trust_enabled {
        "Elevated service mode: Web Root CA and split-DNS activate automatically once a space is founded.".to_owned()
    } else if is_elevated {
        "Running elevated with automatic OS trust disabled (--no-auto-system-trust).".to_owned()
    } else {
        "Running unprivileged (per-user): install whole-machine (`koi install --machine --apply` as Administrator/root) for automatic machine-wide Web Root trust and split-DNS.".to_owned()
    }
}

fn format_https_url(fqdn: &str, port: u16, path: &str) -> String {
    if port == 443 {
        format!("https://{fqdn}{path}")
    } else {
        format!("https://{fqdn}:{port}{path}")
    }
}

#[cfg(test)]
mod tests;
