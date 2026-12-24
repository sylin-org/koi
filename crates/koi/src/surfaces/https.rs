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

mod dns_sync;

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

const LEAF_VALIDITY_DAYS: u32 = 30;

const WEB_ROOT_PATH: &str = "/v1/certmesh/web-root";
const APPLE_PROFILE_PATH: &str = "/v1/certmesh/apple-profile";

use crate::kernel::grant::{KOI_DOOR_OWNER, KOI_ROUTE_OWNER, OPERATOR_ROUTE_OWNER};
const ROUTES_FILE: &str = "routes.json";
const ROUTES_SCHEMA: u32 = 1;
const TIMED_ONBOARDING_WINDOW_MS: u64 = 15 * 60 * 1_000;

/// Verified HTTPS route announced over mDNS (`_koi-route._tcp`) by another joined member
/// of this space. Only routes whose machine matches the signed Certmesh roster are admitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRouteRow {
    pub prefix: String,
    pub machine: String,
    pub fqdn: String,
    pub url: String,
    pub address: String,
    pub port: u16,
    /// Authoritative `service_id` of the verified `_koi-route._tcp` offer (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Authoritative `endpoint_id` of the verified `_koi-route._tcp` offer (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
}

/// Phone, tablet, and router onboarding bundle returned by `GET /v1/certmesh/onboarding-qr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingQrResponse {
    pub space_name: String,
    pub suffix: String,
    pub lan_ip: String,
    pub pond_port: u16,
    pub dns_port: u16,
    pub ios_url: String,
    pub ios_qr_svg: String,
    pub android_url: String,
    pub android_qr_svg: String,
    pub pihole_snippet: String,
    pub adguard_snippet: String,
    pub unbound_snippet: String,
}

/// Discovered LAN machine running Koi outside a space, eligible for one-click invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibleMachineRow {
    pub name: String,
    pub host: String,
    pub address: String,
    pub peer_port: u16,
    pub peer_addr: String,
}

/// Operator request to map a local app at `upstream` under `{prefix}.<machine>.<suffix>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRouteSpec {
    /// Subdomain prefix under `<machine>.<suffix>` (e.g. `"grafana"`, `"ollama"`).
    pub prefix: String,
    /// Local upstream socket address or port number (e.g. `"127.0.0.1:3000"` or `"3000"`).
    pub upstream: String,
    /// Optional default URL path shown in clickable UI links (e.g. `"/ui"` or `""`).
    #[serde(default)]
    pub path: String,
    /// When true, only local loopback browsers on this host may reach this route.
    #[serde(default)]
    pub loopback_only: bool,
}

/// Errors returned when creating, replacing, or removing an operator HTTPS route.
#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    /// Caller supplied an invalid prefix, reserved route name, or invalid upstream address.
    #[error("{0}")]
    Invalid(String),
    /// Durable persistence of `routes.json` failed; authoritative state was left unchanged.
    #[error("failed to persist operator routes: {0}")]
    Persist(#[from] PersistError),
}

/// Active SNI TLS 1.3 ingress route served by Koi's front-door.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressRouteRow {
    pub prefix: String,
    pub fqdn: String,
    pub url: String,
    pub upstream: String,
    /// `"builtin"` (Koi itself), `"operator"` (`koi map` / `PUT /v1/routes`), or `"offer:<owner>"` (auto-projected local/Docker HTTP offer).
    pub source: String,
    pub loopback_only: bool,
    /// Authoritative kernel `service_id` backing this selected route upstream, when attributed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Authoritative kernel `endpoint_id` backing this selected route upstream, when attributed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
}

/// Configuration controlling automatic OS Web Root trust & split-DNS integration.
#[derive(Clone, Debug)]
pub struct SystemTrustConfig {
    /// When `true` and the process holds Administrator/root privileges, Koi automatically
    /// installs the space's name-constrained Web Root CA machine-wide and configures
    /// split-DNS (Windows NRPT / `systemd-resolved` on port 53, or fenced hosts fallback).
    pub auto_system_trust: bool,
    /// Bound local DNS port (if DNS server is enabled). Port `53` activates native
    /// OS split-DNS (`nrpt` / `systemd-resolved`); other ports use the fenced hosts fallback.
    pub dns_bind_port: Option<u16>,
    /// Directory where exported `koi-web-root-<suffix>.crt` files are written before OS import.
    /// An empty path selects a fresh private directory for each import.
    pub cert_dir: PathBuf,
    /// Onboarding mode (`ask`, `timed`, or `relaxed`) while this node is `Outside` a space.
    pub onboarding_mode: OnboardingMode,
    /// When `true`, advertises `_koi-door._tcp` over mDNS while `Outside` on trusted LANs.
    /// Defaults to `false` in unit tests so tests stay quiet; `koi serve` enables it.
    pub enable_door_advertisement: bool,
}

impl Default for SystemTrustConfig {
    fn default() -> Self {
        Self {
            auto_system_trust: false,
            dns_bind_port: None,
            cert_dir: PathBuf::new(),
            onboarding_mode: OnboardingMode::default(),
            enable_door_advertisement: false,
        }
    }
}

/// Public status payload served by `GET /v1/certmesh/https-info`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsInfoResponse {
    pub active: bool,
    pub listen_addr: Option<String>,
    pub space_name: Option<String>,
    pub suffix: Option<String>,
    pub machine_name: Option<String>,
    pub https_urls: Vec<String>,
    pub routes: Vec<IngressRouteRow>,
    #[serde(default)]
    pub mesh_routes: Vec<MeshRouteRow>,
    #[serde(default)]
    pub lan_ip: Option<String>,
    #[serde(default)]
    pub pond_port: Option<u16>,
    pub web_root_url: String,
    pub web_root_available: bool,
    /// Whether issued web certificates advertise a CRL or OCSP location.
    #[serde(default)]
    pub web_revocation_available: bool,
    /// This front door has no authenticated handoff to mapped applications.
    #[serde(default)]
    pub route_caller_verification: RouteCallerVerification,
    pub system_trust: SystemTrustStatus,
    pub network_posture: NetworkPosture,
    pub onboarding_mode: OnboardingMode,
}

impl Default for HttpsInfoResponse {
    fn default() -> Self {
        Self {
            active: false,
            listen_addr: None,
            space_name: None,
            suffix: None,
            machine_name: None,
            https_urls: Vec::new(),
            routes: Vec::new(),
            mesh_routes: Vec::new(),
            lan_ip: None,
            pond_port: None,
            web_root_url: WEB_ROOT_PATH.to_owned(),
            web_root_available: false,
            web_revocation_available: false,
            route_caller_verification: RouteCallerVerification::Unsupported,
            system_trust: SystemTrustStatus {
                is_elevated: is_process_elevated(),
                auto_trust_enabled: false,
                web_root_installed: false,
                web_root_scope: "none".to_owned(),
                web_root_sha256: None,
                split_dns_configured: false,
                split_dns_method: "none".to_owned(),
                detail: String::new(),
            },
            network_posture: NetworkPosture {
                profile: NetworkProfile::Unknown,
                gateway_ip: None,
                gateway_mac: None,
                fingerprint: None,
                is_home_safe: false,
                reason: "Network not yet identified".to_owned(),
            },
            onboarding_mode: OnboardingMode::default(),
        }
    }
}

/// A missing field from an older daemon grants no caller assurance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCallerVerification {
    #[default]
    Unsupported,
}

// Persisted raw routes must never silently lose a newer protection requirement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorRouteEntry {
    prefix: String,
    upstream: SocketAddr,
    path: String,
    loopback_only: bool,
}

/// Transactional store for operator-mapped routes.
///
/// Lock order is strictly `mutation_lock` -> `committed`:
/// - All mutations (`attach_state_dir`, `put_route`, `remove_route`) acquire
///   `mutation_lock` so disk persistence and in-memory commit execute in a strict
///   total order and failed saves never leak into `committed`.
/// - Read-only coordinator passes (`reconcile_routes`, `build_operator_route_offers`)
///   only briefly acquire `committed` and never block on filesystem I/O.
struct OperatorRouteStore {
    mutation_lock: Mutex<Option<Arc<StateDir>>>,
    committed: Mutex<BTreeMap<String, OperatorRouteEntry>>,
}

impl OperatorRouteStore {
    fn new() -> Self {
        Self {
            mutation_lock: Mutex::new(None),
            committed: Mutex::new(BTreeMap::new()),
        }
    }

    fn snapshot_entries(&self) -> Vec<OperatorRouteEntry> {
        self.committed
            .lock()
            .expect("operator routes lock")
            .values()
            .cloned()
            .collect()
    }
}

/// Live coordinator that:
/// 1. Dogfoods Koi's own `{prefix}.<machine>.<suffix> -> local port` SNI TLS 1.3 router
///    for Koi (`koi.<machine>.<suffix>/ui`), explicit `koi map` routes, and local/Docker HTTP offers.
/// 2. Projects all active machine names and `{prefix}.<machine>.<suffix>` routes into
///    Koi's cooperative local `DnsZone` (serving `127.0.0.1` to local callers and LAN IP to peers).
/// 3. When running elevated with `auto_system_trust`, automatically installs the
///    space Web Root CA machine-wide and wires OS split-DNS for `*.<suffix>`.
pub struct HttpsPondHandle {
    member_dir: Mutex<Option<PathBuf>>,
    info: Arc<Mutex<HttpsInfoResponse>>,
    info_tx: watch::Sender<HttpsInfoResponse>,
    operator_routes: Arc<OperatorRouteStore>,
    routes_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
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
            member_dir: Mutex::new(None),
            info: Arc::new(Mutex::new(initial)),
            info_tx,
            operator_routes: Arc::new(OperatorRouteStore::new()),
            routes_tx,
            shutdown_tx,
            task: Mutex::new(None),
        })
    }

    /// Attaches a durable [`StateDir`], loading any previously persisted operator
    /// routes (`routes.json`) so `koi map` routes and explicit unmaps survive restarts.
    pub fn attach_state_dir(&self, dir: Arc<StateDir>) -> Result<(), PersistError> {
        let mut state_dir_guard = self
            .operator_routes
            .mutation_lock
            .lock()
            .expect("operator routes mutation lock");
        if let Some((_, entries)) =
            dir.read_versioned::<Vec<OperatorRouteEntry>>(ROUTES_FILE, ROUTES_SCHEMA)?
        {
            let mut committed = self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock");
            for entry in entries {
                let clean = sanitize_dns_label(&entry.prefix);
                if !clean.is_empty() && clean != "koi" {
                    committed.insert(
                        clean.clone(),
                        OperatorRouteEntry {
                            prefix: clean,
                            ..entry
                        },
                    );
                }
            }
        }
        *state_dir_guard = Some(dir);
        drop(state_dir_guard);
        self.poke();
        Ok(())
    }

    /// Subscribes to live `HttpsInfoResponse` changes (used by `/v1/watch/ui` SSE).
    pub fn subscribe_info(&self) -> watch::Receiver<HttpsInfoResponse> {
        self.info_tx.subscribe()
    }

    /// Arm local member IPC only for a machine daemon, never for embedded
    /// HTTP servers. No privileged path can be supplied over the network.
    pub(crate) fn enable_member_routing(&self, directory: PathBuf) {
        *self.member_dir.lock().expect("member directory") = Some(directory);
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
        let shutdown_rx = self.shutdown_tx.subscribe();
        let routes_rx = self.routes_tx.subscribe();
        let info_for_task = Arc::clone(&self.info);
        let info_tx = self.info_tx.clone();
        let op_routes = Arc::clone(&self.operator_routes);
        let handle = tokio::spawn(run_coordinator(
            self.member_dir.lock().expect("member directory").clone(),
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
        ));
        *self.task.lock().expect("https pond task lock") = Some(handle);
    }

    /// Maps a local app at `spec.upstream` under `{prefix}.<machine>.<suffix>`.
    ///
    /// Transactional: when a durable [`StateDir`] is attached, `routes.json` must be
    /// atomically written before authoritative in-memory state or reconciliation changes.
    pub fn put_route(&self, spec: IngressRouteSpec) -> Result<IngressRouteRow, RouteError> {
        let prefix = sanitize_dns_label(&spec.prefix);
        if prefix.is_empty() {
            return Err(RouteError::Invalid(
                "route prefix must be a valid DNS label (e.g. `grafana`)".to_owned(),
            ));
        }
        if prefix == "koi" {
            return Err(RouteError::Invalid(
                "prefix `koi` is reserved for Koi's own UI route".to_owned(),
            ));
        }
        let upstream = parse_local_upstream(&spec.upstream).map_err(RouteError::Invalid)?;
        let path = normalize_display_path(&spec.path);
        let entry = OperatorRouteEntry {
            prefix: prefix.clone(),
            upstream,
            path: path.clone(),
            loopback_only: spec.loopback_only,
        };

        {
            let state_dir_guard = self
                .operator_routes
                .mutation_lock
                .lock()
                .expect("operator routes mutation lock");
            let mut candidate = self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock")
                .clone();
            candidate.insert(prefix.clone(), entry);
            if let Some(dir) = state_dir_guard.as_ref() {
                let entries: Vec<OperatorRouteEntry> = candidate.values().cloned().collect();
                dir.write_versioned(ROUTES_FILE, ROUTES_SCHEMA, &entries)?;
            }
            *self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock") = candidate;
        }
        self.poke();

        let snap = self.info();
        let (fqdn, url) = match (snap.machine_name.as_deref(), snap.suffix.as_deref()) {
            (Some(machine), Some(suffix)) => {
                let label = sanitize_dns_label(machine);
                let fqdn = format!("{prefix}.{label}.{suffix}");
                let port = snap
                    .listen_addr
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .map(|a| a.port())
                    .unwrap_or(443);
                let url = format_https_url(&fqdn, port, &path);
                (fqdn, url)
            }
            _ => (
                prefix.clone(),
                format!("https://{prefix}.<machine>.<suffix>{path}"),
            ),
        };

        let stable_id = format!("route:{prefix}");
        let service_id = service_id_for(OPERATOR_ROUTE_OWNER, &stable_id);
        let endpoint_id = endpoint_id_for(
            OPERATOR_ROUTE_OWNER,
            &stable_id,
            &upstream.ip().to_string(),
            upstream.port(),
        );

        Ok(IngressRouteRow {
            prefix,
            fqdn,
            url,
            upstream: upstream.to_string(),
            source: "operator".to_owned(),
            loopback_only: spec.loopback_only,
            service_id: Some(service_id),
            endpoint_id: Some(endpoint_id),
        })
    }

    /// Removes an operator-mapped `{prefix}` route.
    ///
    /// Transactional: when a durable [`StateDir`] is attached, `routes.json` must be
    /// atomically written before the route is removed from authoritative in-memory state.
    pub fn remove_route(&self, prefix: &str) -> Result<bool, RouteError> {
        let clean = sanitize_dns_label(prefix);
        if clean == "koi" {
            return Err(RouteError::Invalid(
                "built-in route `koi` cannot be removed".to_owned(),
            ));
        }

        let removed = {
            let state_dir_guard = self
                .operator_routes
                .mutation_lock
                .lock()
                .expect("operator routes mutation lock");
            let mut candidate = self
                .operator_routes
                .committed
                .lock()
                .expect("operator routes lock")
                .clone();
            if candidate.remove(&clean).is_none() {
                false
            } else {
                if let Some(dir) = state_dir_guard.as_ref() {
                    let entries: Vec<OperatorRouteEntry> = candidate.values().cloned().collect();
                    dir.write_versioned(ROUTES_FILE, ROUTES_SCHEMA, &entries)?;
                }
                *self
                    .operator_routes
                    .committed
                    .lock()
                    .expect("operator routes lock") = candidate;
                true
            }
        };
        if removed {
            self.poke();
        }
        Ok(removed)
    }

    /// Returns a snapshot of committed operator-mapped route prefixes and upstreams.
    pub fn operator_route_entries(&self) -> Vec<(String, String, String, bool)> {
        self.operator_routes
            .snapshot_entries()
            .into_iter()
            .map(|e| (e.prefix, e.upstream.to_string(), e.path, e.loopback_only))
            .collect()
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
        self.info.lock().expect("https pond info lock").clone()
    }

    /// Stops the coordinator and shuts down any live `TlsFrontDoor`.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let task = self.task.lock().expect("https pond task lock").take();
        if let Some(handle) = task {
            let _ = handle.await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_coordinator(
    member_dir: Option<PathBuf>,
    tls_bind: Option<SocketAddr>,
    operator_addr: Option<SocketAddr>,
    upstream_pond_addr: Option<SocketAddr>,
    certmesh_node: Arc<CertmeshNode>,
    dns_zone: Arc<DnsZone>,
    kernel: Arc<Kernel>,
    trust_cfg: SystemTrustConfig,
    operator_routes: Arc<OperatorRouteStore>,
    mut routes_rx: watch::Receiver<u64>,
    info: Arc<Mutex<HttpsInfoResponse>>,
    info_tx: watch::Sender<HttpsInfoResponse>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let member = member_dir.and_then(|dir| {
        let router = super::mesh::Router::new(certmesh_node.clone(), info_tx.subscribe(), dir);
        match router.listen() {
            Ok(guard) => Some((router, guard)),
            Err(err) => {
                tracing::warn!(%err,"Member IPC unavailable; ordinary HTTPS remains unverified");
                None
            }
        }
    });
    let mut machines_rx = kernel.store().machines.subscribe();
    let mut links_rx = kernel.store().links.subscribe();
    let mut offers_rx = kernel.store().offers.subscribe();
    let mut web_cert_rx = certmesh_node.subscribe_web_cert();
    let _ = machines_rx.borrow_and_update();
    let _ = links_rx.borrow_and_update();
    let _ = offers_rx.borrow_and_update();
    let _ = routes_rx.borrow_and_update();
    let _ = web_cert_rx.borrow_and_update();

    let route_table = TlsRouteTable::new();
    let is_elevated = is_process_elevated();
    let onboarding_mode = trust_cfg.onboarding_mode;
    let window_expires_at_ms = kernel.now_ms().saturating_add(TIMED_ONBOARDING_WINDOW_MS);
    let mut active_front_door: Option<TlsFrontDoor> = None;
    let mut active_cert_identity: Option<(String, String, String)> = None;
    let mut installed_root_key: Option<(String, String)> = None;
    let mut dns_sync = dns_sync::DnsSync::default();
    let mut lan_rx = kernel.lan();
    let mut door_advertised = None;
    let mut last_route_offers: Vec<OfferSpec> = Vec::new();
    let mut last_operator_route_offers: Vec<OfferSpec> = Vec::new();
    let mut last_posture_check_ms: u64 = 0;
    let mut checked_link = None;
    let mut current_posture = NetworkPosture {
        profile: NetworkProfile::Unknown,
        gateway_ip: None,
        gateway_mac: None,
        fingerprint: None,
        is_home_safe: false,
        reason: "Network not yet identified".to_owned(),
    };
    let mut trust_status = SystemTrustStatus {
        is_elevated,
        auto_trust_enabled: trust_cfg.auto_system_trust,
        web_root_installed: false,
        web_root_scope: "none".to_owned(),
        web_root_sha256: None,
        split_dns_configured: false,
        split_dns_method: "none".to_owned(),
        detail: default_trust_detail(is_elevated, trust_cfg.auto_system_trust),
    };

    loop {
        let selected = lan_rx.borrow_and_update().clone();
        let lan_ip = selected.as_ref().map(|link| link.ip);
        if checked_link != selected {
            last_posture_check_ms = 0;
            checked_link = selected.clone();
            certmesh_node.set_onboarding_policy(OnboardingPolicy {
                mode: onboarding_mode,
                home_safe: false,
                window_expires_at_ms,
            });
        }
        let now_ms = kernel.now_ms();
        let summary = certmesh_node.space_summary();

        // Refresh OS network posture on startup and every 30s (or when explicitly poked).
        if trust_cfg.enable_door_advertisement
            && (last_posture_check_ms == 0
                || now_ms.saturating_sub(last_posture_check_ms) >= 30_000)
        {
            let trusted = certmesh_node.trusted_networks();
            current_posture = tokio::task::spawn_blocking(move || {
                selected
                    .map(|link| current_adapter().detect_network_posture(&link, &trusted))
                    .unwrap_or_else(NetworkPosture::unknown)
            })
            .await
            .unwrap_or_else(|_| NetworkPosture::unknown());
            if *lan_rx.borrow() != checked_link {
                continue;
            }
            last_posture_check_ms = now_ms.max(1);
            // Remember the current gateway fingerprint once a space is active on a safe LAN.
            if summary.is_some()
                && current_posture.is_home_safe
                && let Some(fp) = current_posture.fingerprint.clone()
            {
                let node = certmesh_node.clone();
                match tokio::task::spawn_blocking(move || node.trust_network_fingerprint(fp)).await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::warn!(%error,"failed to remember network"),
                    Err(error) => tracing::warn!(%error,"network persistence job failed"),
                }
            }
            certmesh_node.set_onboarding_policy(OnboardingPolicy {
                mode: onboarding_mode,
                home_safe: current_posture.is_home_safe,
                window_expires_at_ms,
            });
            // Detect live OS hostname changes (e.g. `hostnamectl set-hostname`) and
            // reconcile with the active Certmesh roster & name-constrained cert authority.
            if let Ok(live_host) =
                tokio::task::spawn_blocking(platform::detect_local_hostname).await
            {
                let _ = certmesh_node.reconcile_os_hostname(&live_host).await;
            }
        }

        // Advertise `_koi-door._tcp` over mDNS ONLY when Outside a space AND on a home-safe LAN.
        if trust_cfg.enable_door_advertisement {
            let desired = listener_ip(lan_ip, certmesh_node.peer_addr())
                .filter(|_| summary.is_none() && can_advertise_door(&current_posture));
            if desired != door_advertised {
                match desired {
                    Some(ip) => {
                        publish_koi_door_offer(&kernel, &certmesh_node, onboarding_mode, ip)
                    }
                    None => withdraw_koi_door_offer(&kernel),
                }
                door_advertised = desired;
            }
        }

        if let (Some(bind_addr), Some(space)) = (tls_bind, &summary)
            && (upstream_pond_addr.is_some() || operator_addr.is_some())
            && space.has_web_root
        {
            let label = sanitize_dns_label(&space.local_machine_name);
            let expected_domain = format!("{label}.{}", space.suffix);
            let auth_domain = space.web_authority_domain.clone().unwrap_or_default();
            let authority_matches = auth_domain.eq_ignore_ascii_case(&expected_domain);
            let identity = (space.suffix.clone(), label.clone(), auth_domain);
            if active_cert_identity.as_ref() != Some(&identity)
                && !label.is_empty()
                && authority_matches
            {
                if let Some(old) = active_front_door.take() {
                    old.shutdown().await;
                }
                let host_fqdn = format!("{label}.{}", space.suffix);
                let wildcard_fqdn = format!("*.{label}.{}", space.suffix);
                match certmesh_node.issue_member_leaf(
                    &label,
                    &[host_fqdn.clone(), wildcard_fqdn],
                    LEAF_VALIDITY_DAYS,
                ) {
                    Ok(leaf) => {
                        match TlsFrontDoor::bind_with_mesh(
                            bind_addr,
                            &leaf.full_chain_pem,
                            &leaf.key_pem,
                            route_table.clone(),
                            member.as_ref().map(|(router, _)| {
                                router.clone() as Arc<dyn crate::network::tls_front::MeshHandler>
                            }),
                        )
                        .await
                        {
                            Ok(front_door) => {
                                let bound = front_door.local_addr();
                                let koi_fqdn = format!("koi.{label}.{}", space.suffix);
                                let primary_url = format_https_url(&koi_fqdn, bound.port(), "");
                                tracing::info!(
                                    listen = %bound,
                                    %primary_url,
                                    "TLS 1.3 SNI front-door active"
                                );
                                println!("  TLS 1.3 SNI front-door live on {primary_url}");
                                kernel.record_activity(
                                    "certmesh.https_ready",
                                    koi_fqdn,
                                    format!("TLS 1.3 SNI front-door active on {primary_url}"),
                                );
                                active_front_door = Some(front_door);
                                active_cert_identity = Some(identity);
                            }
                            Err(err) => {
                                tracing::warn!(%bind_addr, error = %err, "failed to bind TLS 1.3 SNI front-door");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to issue wildcard TLS 1.3 leaf cert");
                    }
                }
            }
        }

        // Project explicit operator-mapped routes (`koi map`) into the kernel as
        // real offers (`owner = "operator-route"`) so `HealthProber`, `explain`,
        // `ask services`, and MCP all observe their live upstream readiness.
        let desired_op_offers =
            build_operator_route_offers(&summary, &operator_routes, &certmesh_node);
        if desired_op_offers != last_operator_route_offers {
            let _ = kernel.replace_offers(
                &CallerContext::local_operator(),
                ReplaceOffersRequest {
                    owner: OPERATOR_ROUTE_OWNER.to_owned(),
                    offers: desired_op_offers.clone(),
                },
            );
            last_operator_route_offers = desired_op_offers;
        }

        // Reconcile Koi's SNI routes (built-in `koi`, operator-mapped, and auto-projected local offers)
        // and feed every route FQDN straight into local DNS + OS split-DNS.
        let active_port = active_front_door
            .as_ref()
            .map(|d| d.local_addr().port())
            .or_else(|| tls_bind.map(|a| a.port()))
            .unwrap_or(443);
        let (route_rows, local_route_fqdns) = reconcile_routes(
            &summary,
            active_port,
            operator_addr,
            upstream_pond_addr.map(super::normalize_loopback),
            &operator_routes,
            &kernel,
            &route_table,
        );

        let lan_https = active_front_door.as_ref().and_then(|door| {
            let bind = door.local_addr();
            listener_ip(lan_ip, bind).map(|ip| std::net::SocketAddrV4::new(ip, bind.port()))
        });

        // Announce non-loopback HTTPS routes (`_koi-route._tcp`) and Koi's own read-only
        // MCP endpoint (`_mcp._tcp`) over mDNS when running live on a LAN.
        if trust_cfg.enable_door_advertisement {
            let desired_offers = build_mesh_route_offers(&summary, lan_https, &route_rows);
            if desired_offers != last_route_offers {
                let _ = kernel.replace_offers(
                    &CallerContext::local_operator(),
                    ReplaceOffersRequest {
                        owner: KOI_ROUTE_OWNER.to_owned(),
                        offers: desired_offers.clone(),
                    },
                );
                last_route_offers = desired_offers;
            }
        }

        let mesh_routes = if lan_ip.is_some() {
            reconcile_mesh_routes(&summary, &kernel)
        } else {
            vec![]
        };
        let hosts_records = reconcile_dns(
            &summary,
            lan_https.map(|a| *a.ip()),
            &local_route_fqdns,
            &mesh_routes,
            &dns_zone,
            &kernel,
        );

        // Publish intermediate state immediately so the UI sees live HTTPS routes even
        // while OS `certutil` / split-DNS commands run in spawn_blocking below.
        update_info(
            &info,
            &info_tx,
            &summary,
            active_front_door.as_ref(),
            lan_ip,
            upstream_pond_addr,
            &trust_status,
            &current_posture,
            onboarding_mode,
            route_rows.clone(),
            mesh_routes.clone(),
        );

        // Automatic machine-wide Web Root CA & OS split-DNS integration when running
        // elevated (Administrator/SYSTEM/root) with auto_system_trust enabled.
        if let Some(space) = &summary
            && trust_cfg.auto_system_trust
            && is_elevated
        {
            if space.has_web_root
                && let Some(pem) = certmesh_node.web_root_pem()
            {
                let digest = sha256_hex(pem.as_bytes());
                let key = (space.suffix.clone(), digest.clone());
                if installed_root_key.as_ref() != Some(&key) {
                    let suffix_owned = space.suffix.clone();
                    let cert_dir = trust_cfg.cert_dir.clone();
                    let pem_owned = pem.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let private;
                        let cert_dir = if cert_dir.as_os_str().is_empty() {
                            private = tempfile::tempdir()?;
                            private.path()
                        } else {
                            cert_dir.as_path()
                        };
                        platform::install_web_root_ca(
                            current_adapter(),
                            TrustScope::Machine,
                            &suffix_owned,
                            &pem_owned,
                            cert_dir,
                        )
                    })
                    .await;
                    match res {
                        Ok(Ok(sha)) => {
                            installed_root_key = Some(key);
                            trust_status.web_root_installed = true;
                            trust_status.web_root_scope = TrustScope::Machine.as_str().to_owned();
                            trust_status.web_root_sha256 = Some(sha);
                            trust_status.detail =
                                format!("Machine-wide Web Root CA trusted for *.{}", space.suffix);
                            println!(
                                "  Web Root CA installed machine-wide for *.{}",
                                space.suffix
                            );
                            kernel.record_activity(
                                "certmesh.web_root_installed",
                                space.suffix.clone(),
                                format!(
                                    "Installed name-constrained Web Root CA machine-wide for *.{}",
                                    space.suffix
                                ),
                            );
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "automatic machine-wide Web Root CA install failed");
                            trust_status.detail = format!("Web Root install failed: {err}");
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Web Root CA install task panicked");
                        }
                    }
                }
            }

            let port = trust_cfg.dns_bind_port;
            let adapter = current_adapter();
            match dns_sync
                .reconcile(
                    space.suffix.clone(),
                    hosts_records,
                    adapter.managed_hosts_path(),
                    move |suffix, records| platform::sync_split_dns(adapter, suffix, port, records),
                )
                .await
            {
                Some(Ok(method)) => {
                    if !trust_status.split_dns_configured {
                        println!(
                            "  OS split-DNS active for *.{} (via {method})",
                            space.suffix
                        );
                        kernel.record_activity(
                            "certmesh.split_dns_ready",
                            space.suffix.clone(),
                            format!(
                                "Configured OS name resolution for *.{} via {method}",
                                space.suffix
                            ),
                        );
                    }
                    trust_status.split_dns_configured = true;
                    trust_status.split_dns_method = method;
                }
                Some(Err(err)) => {
                    if trust_status.split_dns_method != "retrying" {
                        kernel.record_activity(
                            "certmesh.split_dns_retry",
                            space.suffix.clone(),
                            "OS name resolution update failed. Retrying in 15 seconds.".to_owned(),
                        );
                    }
                    trust_status.split_dns_configured = false;
                    trust_status.split_dns_method = "retrying".to_owned();
                    tracing::warn!(error = %err, "automatic OS split-DNS sync failed");
                }
                None => {}
            }
        } else {
            dns_sync = dns_sync::DnsSync::default();
            trust_status.split_dns_configured = false;
            trust_status.split_dns_method = "none".to_owned();
        }

        update_info(
            &info,
            &info_tx,
            &summary,
            active_front_door.as_ref(),
            lan_ip,
            upstream_pond_addr,
            &trust_status,
            &current_posture,
            onboarding_mode,
            route_rows,
            mesh_routes,
        );

        tokio::select! {
            biased;
            _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
            _ = dns_sync.wake() => {}
            res = lan_rx.changed() => {
                if res.is_err() { break; }
                last_posture_check_ms = 0;
                dns_sync.link_changed();
            }
            res = machines_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = machines_rx.borrow_and_update();
            }
            res = links_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = links_rx.borrow_and_update();
            }
            res = offers_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = offers_rx.borrow_and_update();
            }
            res = routes_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = routes_rx.borrow_and_update();
            }
            res = web_cert_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = web_cert_rx.borrow_and_update();
            }
        }
    }

    if let Some(front_door) = active_front_door {
        front_door.shutdown().await;
    }
}

fn reconcile_routes(
    summary: &Option<SpaceSummary>,
    port: u16,
    operator_addr: Option<SocketAddr>,
    pond_addr: Option<SocketAddr>,
    operator_routes: &OperatorRouteStore,
    kernel: &Kernel,
    route_table: &TlsRouteTable,
) -> (Vec<IngressRouteRow>, Vec<(String, bool)>) {
    let Some(space) = summary else {
        route_table.replace_all(BTreeMap::new(), None);
        return (Vec::new(), Vec::new());
    };

    let host_label = sanitize_dns_label(&space.local_machine_name);
    if host_label.is_empty() {
        route_table.replace_all(BTreeMap::new(), None);
        return (Vec::new(), Vec::new());
    }

    let mut sni_map: BTreeMap<String, TlsRouteTarget> = BTreeMap::new();
    let mut rows: Vec<IngressRouteRow> = Vec::new();
    let mut claimed_prefixes: HashSet<String> = HashSet::new();

    // 1. Koi dogfoods its own `{prefix}.<host>.<suffix>` route:
    //    `koi.<host>.<suffix>/ui` -> loopback browsers get Operator UI, LAN gets Pond read-only.
    let koi_target = match (pond_addr, operator_addr) {
        (Some(pond), op) => Some(TlsRouteTarget {
            upstream: pond,
            loopback_upstream: op,
            loopback_only: false,
        }),
        (None, Some(op)) => Some(TlsRouteTarget {
            upstream: op,
            loopback_upstream: Some(op),
            loopback_only: true,
        }),
        (None, None) => None,
    };

    let host_fqdn = format!("{host_label}.{}", space.suffix);
    let koi_fqdn = format!("koi.{host_label}.{}", space.suffix);

    if let Some(target) = koi_target {
        sni_map.insert(koi_fqdn.clone(), target);
        sni_map.insert(host_fqdn.clone(), target);
        claimed_prefixes.insert("koi".to_owned());
        let display_upstream = operator_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| target.upstream.to_string());
        rows.push(IngressRouteRow {
            prefix: "koi".to_owned(),
            fqdn: koi_fqdn.clone(),
            url: format_https_url(&koi_fqdn, port, ""),
            upstream: display_upstream,
            source: "builtin".to_owned(),
            loopback_only: target.loopback_only,
            service_id: None,
            endpoint_id: None,
        });
    }

    // 2. Explicit operator-mapped routes (`koi map <prefix> <port>` / `PUT /v1/routes`).
    let op_entries = operator_routes.snapshot_entries();
    for entry in op_entries {
        if !claimed_prefixes.insert(entry.prefix.clone()) {
            continue;
        }
        let fqdn = format!("{}.{host_label}.{}", entry.prefix, space.suffix);
        sni_map.insert(
            fqdn.clone(),
            TlsRouteTarget {
                upstream: entry.upstream,
                loopback_upstream: None,
                loopback_only: entry.loopback_only,
            },
        );
        let stable_id = format!("route:{}", entry.prefix);
        let service_id = service_id_for(OPERATOR_ROUTE_OWNER, &stable_id);
        let endpoint_id = endpoint_id_for(
            OPERATOR_ROUTE_OWNER,
            &stable_id,
            &entry.upstream.ip().to_string(),
            entry.upstream.port(),
        );
        rows.push(IngressRouteRow {
            prefix: entry.prefix,
            fqdn: fqdn.clone(),
            url: format_https_url(&fqdn, port, &entry.path),
            upstream: entry.upstream.to_string(),
            source: "operator".to_owned(),
            loopback_only: entry.loopback_only,
            service_id: Some(service_id),
            endpoint_id: Some(endpoint_id),
        });
    }

    // 3. Auto-projected local HTTP / Docker / MCP offers on this host (`owner != "mdns"`).
    let offers = kernel.store().offers.snapshot();
    for offer in &offers.rows {
        if offer.owner == "mdns"
            || offer.owner == KOI_ROUTE_OWNER
            || offer.owner == KOI_DOOR_OWNER
            || offer.owner == OPERATOR_ROUTE_OWNER
            || offer.port == 0
        {
            continue;
        }
        let is_http = offer.kind.eq_ignore_ascii_case("_http._tcp")
            || offer.kind.eq_ignore_ascii_case("_https._tcp")
            || offer.kind.eq_ignore_ascii_case(KOI_MCP_SERVICE_TYPE);
        let direct_port_only = offer.scheme.eq_ignore_ascii_case("direct")
            || offer.scheme.eq_ignore_ascii_case("port");
        if !is_http || direct_port_only {
            continue;
        }
        let prefix = sanitize_dns_label(&offer.service_name);
        if prefix.is_empty() || !claimed_prefixes.insert(prefix.clone()) {
            continue;
        }
        let upstream_ip = match offer.address.parse::<IpAddr>() {
            Ok(ip) if !ip.is_unspecified() => ip,
            _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let upstream = SocketAddr::new(upstream_ip, offer.port);
        let loopback_only = offer.exposure == "local_only";
        let fqdn = format!("{prefix}.{host_label}.{}", space.suffix);
        sni_map.insert(
            fqdn.clone(),
            TlsRouteTarget {
                upstream,
                loopback_upstream: None,
                loopback_only,
            },
        );
        rows.push(IngressRouteRow {
            prefix,
            fqdn: fqdn.clone(),
            url: format_https_url(&fqdn, port, ""),
            upstream: upstream.to_string(),
            source: format!("offer:{}", offer.owner),
            loopback_only,
            service_id: Some(service_id_for(&offer.owner, &offer.stable_id)),
            endpoint_id: Some(offer.endpoint_id.clone()),
        });
    }

    // DNS follows the actual SNI table, including the host alias and local-only routes.
    let local_fqdns = sni_map
        .iter()
        .map(|(name, target)| (name.clone(), target.loopback_only))
        .collect();
    route_table.replace_all(sni_map, koi_target);
    (rows, local_fqdns)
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

fn build_operator_route_offers(
    summary: &Option<SpaceSummary>,
    operator_routes: &OperatorRouteStore,
    certmesh_node: &CertmeshNode,
) -> Vec<OfferSpec> {
    let entries = operator_routes.snapshot_entries();
    if entries.is_empty() {
        return Vec::new();
    }
    let host_label = summary
        .as_ref()
        .map(|s| sanitize_dns_label(&s.local_machine_name))
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| sanitize_dns_label(&certmesh_node.local_name()));
    let suffix = summary
        .as_ref()
        .map(|s| s.suffix.as_str())
        .unwrap_or("internal");

    entries
        .into_iter()
        .map(|entry| {
            let fqdn = if host_label.is_empty() {
                entry.prefix.clone()
            } else {
                format!("{}.{host_label}.{suffix}", entry.prefix)
            };
            let probe_path = if entry.path.is_empty() {
                "/".to_owned()
            } else {
                entry.path.clone()
            };
            OfferSpec {
                stable_id: format!("route:{}", entry.prefix),
                generation: format!("{}:{}:{}", entry.upstream, probe_path, entry.loopback_only),
                service_name: entry.prefix,
                kind: "_http._tcp".to_owned(),
                host: fqdn,
                address: entry.upstream.ip().to_string(),
                port: entry.upstream.port(),
                locality: if entry.upstream.ip().is_loopback() {
                    Locality::Loopback
                } else {
                    Locality::Lan
                },
                network_scope: if entry.loopback_only {
                    "local".to_owned()
                } else {
                    "lan".to_owned()
                },
                scheme: "http".to_owned(),
                project: "mapped-routes".to_owned(),
                exposure: if entry.loopback_only {
                    ExposurePolicy::LocalOnly
                } else {
                    ExposurePolicy::MeshHttps
                },
                lifetime: Lifetime::Durable,
                readiness: ReadinessMode::Http { path: probe_path },
                origin: OPERATOR_ROUTE_OWNER.to_owned(),
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn update_info(
    slot: &Mutex<HttpsInfoResponse>,
    info_tx: &watch::Sender<HttpsInfoResponse>,
    summary: &Option<SpaceSummary>,
    front_door: Option<&TlsFrontDoor>,
    lan_ip: Option<Ipv4Addr>,
    upstream_pond_addr: Option<SocketAddr>,
    trust_status: &SystemTrustStatus,
    posture: &NetworkPosture,
    onboarding_mode: OnboardingMode,
    routes: Vec<IngressRouteRow>,
    mesh_routes: Vec<MeshRouteRow>,
) {
    let mut next = HttpsInfoResponse {
        system_trust: trust_status.clone(),
        network_posture: posture.clone(),
        onboarding_mode,
        routes,
        mesh_routes,
        lan_ip: lan_ip.map(|ip| ip.to_string()),
        pond_port: upstream_pond_addr
            .filter(|a| listener_ip(lan_ip, *a).is_some())
            .map(|a| a.port()),
        ..HttpsInfoResponse::default()
    };
    if let Some(space) = summary {
        next.space_name = Some(space.space_name.clone());
        next.suffix = Some(space.suffix.clone());
        next.machine_name = Some(space.local_machine_name.clone());
        next.web_root_available = space.has_web_root;

        if let Some(door) = front_door {
            let bound = door.local_addr();
            let label = sanitize_dns_label(&space.local_machine_name);
            next.active = true;
            next.listen_addr = Some(bound.to_string());
            if !label.is_empty() {
                next.https_urls = vec![
                    format_https_url(&format!("koi.{label}.{}", space.suffix), bound.port(), ""),
                    format_https_url(
                        &format!("{label}.{}", space.suffix),
                        bound.port(),
                        "/koi/ui",
                    ),
                ];
            }
        }
    }
    let changed = {
        let mut guard = slot.lock().expect("https pond info lock");
        if *guard == next {
            false
        } else {
            *guard = next.clone();
            true
        }
    };
    if changed {
        info_tx.send_replace(next);
    }
}

fn publish_koi_door_offer(
    kernel: &Kernel,
    node: &CertmeshNode,
    mode: OnboardingMode,
    ip: Ipv4Addr,
) {
    let name = node.local_name();
    let offer = OfferSpec {
        stable_id: format!("door:{}", sanitize_dns_label(&name)),
        generation: format!("{}:{ip}", mode.as_str()),
        service_name: name.clone(),
        kind: KOI_DOOR_SERVICE_TYPE.to_owned(),
        host: name,
        address: ip.to_string(),
        port: node.peer_addr().port(),
        locality: Locality::Lan,
        network_scope: "lan".to_owned(),
        scheme: mode.as_str().to_owned(),
        project: String::new(),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        readiness: ReadinessMode::Declared,
        origin: KOI_DOOR_OWNER.to_owned(),
    };
    let _ = kernel.replace_offers(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: KOI_DOOR_OWNER.to_owned(),
            offers: vec![offer],
        },
    );
}

fn withdraw_koi_door_offer(kernel: &Kernel) {
    let _ = kernel.replace_offers(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: KOI_DOOR_OWNER.to_owned(),
            offers: Vec::new(),
        },
    );
}

/// Publishes LAN IPs into `DnsZone` (marking this machine's own FQDNs for loopback
/// substitution on local DNS queries) and returns the records for local OS hosts-file
/// fallback (mapping this machine's own FQDNs to `127.0.0.1` so local browsers take
/// the loopback Operator path).
fn reconcile_dns(
    summary: &Option<SpaceSummary>,
    lan_https: Option<Ipv4Addr>,
    local_route_fqdns: &[(String, bool)],
    mesh_routes: &[MeshRouteRow],
    dns_zone: &DnsZone,
    kernel: &Kernel,
) -> Vec<(String, IpAddr)> {
    let Some(space) = summary else {
        dns_zone.replace_certmesh_records_with_local_loopback(None, Vec::new(), HashSet::new());
        return Vec::new();
    };

    let mut zone_by_name: BTreeMap<String, IpAddr> = BTreeMap::new();
    let mut hosts_by_name: BTreeMap<String, IpAddr> = BTreeMap::new();
    let mut local_loopback_fqdns: HashSet<String> = HashSet::new();

    let local_lan_ip = IpAddr::V4(lan_https.unwrap_or(Ipv4Addr::LOCALHOST));
    for (fqdn, loopback_only) in local_route_fqdns {
        let addr = if *loopback_only {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            local_lan_ip
        };
        zone_by_name.insert(fqdn.clone(), addr);
        hosts_by_name.insert(fqdn.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        local_loopback_fqdns.insert(fqdn.clone());
    }

    let links = kernel.store().links.snapshot();
    for link in &links.rows {
        let Ok(sock) = link.address.parse::<SocketAddr>() else {
            continue;
        };
        if !usable_address(sock.ip()) {
            continue;
        }
        let peer_label = sanitize_dns_label(&link.peer_name);
        if peer_label.is_empty() || peer_label == "unknown" {
            continue;
        }
        let peer_host = format!("{peer_label}.{}", space.suffix);
        let peer_koi = format!("koi.{peer_label}.{}", space.suffix);
        zone_by_name.insert(peer_host.clone(), sock.ip());
        zone_by_name.insert(peer_koi.clone(), sock.ip());
        hosts_by_name.insert(peer_host, sock.ip());
        hosts_by_name.insert(peer_koi, sock.ip());
    }

    // Verified mesh routes announced via `_koi-route._tcp` by active roster members.
    // Link-proven peer records above take precedence for `<peer>.<suffix>` if both exist.
    for route in mesh_routes {
        let Ok(ip) = route.address.parse::<IpAddr>() else {
            continue;
        };
        zone_by_name.entry(route.fqdn.clone()).or_insert(ip);
        hosts_by_name.entry(route.fqdn.clone()).or_insert(ip);
        let peer_host = format!("{}.{}", route.machine, space.suffix);
        zone_by_name.entry(peer_host.clone()).or_insert(ip);
        hosts_by_name.entry(peer_host).or_insert(ip);
    }

    dns_zone.replace_certmesh_records_with_local_loopback(
        Some(&space.suffix),
        zone_by_name.into_iter().collect(),
        local_loopback_fqdns,
    );
    hosts_by_name.into_iter().collect()
}

fn build_mesh_route_offers(
    summary: &Option<SpaceSummary>,
    lan_https: Option<std::net::SocketAddrV4>,
    route_rows: &[IngressRouteRow],
) -> Vec<OfferSpec> {
    let (Some(space), Some(door)) = (summary, lan_https) else {
        return Vec::new();
    };
    let host_label = sanitize_dns_label(&space.local_machine_name);
    if host_label.is_empty() {
        return Vec::new();
    }
    let lan_ip = door.ip();
    let port = door.port();
    let mut offers = Vec::new();

    for route in route_rows {
        if route.loopback_only {
            continue;
        }
        let instance = format!("{}--{host_label}", route.prefix);
        offers.push(OfferSpec {
            stable_id: format!("route:{instance}"),
            generation: format!("{lan_ip}:{port}"),
            service_name: instance,
            kind: KOI_ROUTE_SERVICE_TYPE.to_owned(),
            host: host_label.clone(),
            address: lan_ip.to_string(),
            port,
            locality: Locality::Lan,
            network_scope: "lan".to_owned(),
            scheme: "https".to_owned(),
            project: route.url.clone(),
            exposure: ExposurePolicy::LanDiscoverable,
            lifetime: Lifetime::Session,
            readiness: ReadinessMode::Declared,
            origin: KOI_ROUTE_OWNER.to_owned(),
        });
    }

    // Advertise Koi's own read-only MCP endpoint so AI agents and tools can discover
    // healthy infra MCP endpoints across the LAN automatically.
    if !route_rows
        .iter()
        .any(|r| r.prefix == "koi" && !r.loopback_only)
    {
        return offers;
    }
    let mcp_instance = format!("koi-mcp-{host_label}");
    let koi_fqdn = format!("koi.{host_label}.{}", space.suffix);
    offers.push(OfferSpec {
        stable_id: format!("mcp:{host_label}"),
        generation: format!("{lan_ip}:{port}"),
        service_name: mcp_instance,
        kind: KOI_MCP_SERVICE_TYPE.to_owned(),
        host: host_label,
        address: lan_ip.to_string(),
        port,
        locality: Locality::Lan,
        network_scope: "lan".to_owned(),
        scheme: "https".to_owned(),
        project: format_https_url(&koi_fqdn, port, "/v1/mcp"),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        readiness: ReadinessMode::Declared,
        origin: KOI_ROUTE_OWNER.to_owned(),
    });

    offers
}

fn reconcile_mesh_routes(summary: &Option<SpaceSummary>, kernel: &Kernel) -> Vec<MeshRouteRow> {
    let Some(space) = summary else {
        return Vec::new();
    };
    let local_label = sanitize_dns_label(&space.local_machine_name);
    let active_members: HashSet<String> = kernel
        .store()
        .machines
        .snapshot()
        .rows
        .iter()
        .map(|m| sanitize_dns_label(&m.name))
        .filter(|l| !l.is_empty() && l != &local_label)
        .collect();
    if active_members.is_empty() {
        return Vec::new();
    }

    let offers = kernel.store().offers.snapshot();
    select_verified_mesh_routes(&space.suffix, &active_members, &offers.rows)
}

/// Roster-filtered discovery hints (peer proof is still required): only accepts `_koi-route._tcp` mDNS offers
/// whose machine label belongs to `active_members` (the verified signed Certmesh roster),
/// deduplicating by `(prefix, machine)` while preferring IPv4 over IPv6.
pub fn select_verified_mesh_routes(
    suffix: &str,
    active_members: &HashSet<String>,
    offers: &[koi_wire::OfferRow],
) -> Vec<MeshRouteRow> {
    let mut by_key: BTreeMap<(String, String), (bool, MeshRouteRow)> = BTreeMap::new();
    for offer in offers {
        let Some((prefix, machine, ip)) = route_hint(offer) else {
            continue;
        };
        if !active_members.contains(&machine) {
            continue;
        }
        let is_v4 = ip.is_ipv4();
        let key = (machine.clone(), prefix.clone());
        if let Some((existing_v4, _)) = by_key.get(&key)
            && *existing_v4
            && !is_v4
        {
            continue;
        }
        let fqdn = format!("{prefix}.{machine}.{suffix}");
        let url = format_https_url(&fqdn, offer.port, "");
        by_key.insert(
            key,
            (
                is_v4,
                MeshRouteRow {
                    prefix,
                    machine,
                    fqdn,
                    url,
                    address: ip.to_string(),
                    port: offer.port,
                    service_id: Some(service_id_for(&offer.owner, &offer.stable_id)),
                    endpoint_id: Some(offer.endpoint_id.clone()),
                },
            ),
        );
    }
    by_key.into_values().map(|(_, row)| row).collect()
}

/// Renders a crisp, zero-dependency inline SVG QR code for `content`.
pub fn render_qr_svg(content: &str) -> Result<String, String> {
    use qrcode::QrCode;
    use qrcode::render::svg;

    let code = QrCode::new(content.as_bytes()).map_err(|e| format!("QR encode failed: {e}"))?;
    let image = code
        .render::<svg::Color<'_>>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .dark_color(svg::Color("#0b0f17"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

/// Renders a standalone Night-Garden Recovery QR Card SVG designed to be screenshotted
/// onto a phone or saved as a file.
pub fn render_recovery_card_svg(
    space_name: &str,
    suffix: &str,
    qr_payload: &str,
    encrypted: bool,
) -> Result<String, String> {
    use qrcode::QrCode;
    use qrcode::render::svg;

    let code = QrCode::new(qr_payload.as_bytes()).map_err(|e| format!("QR encode failed: {e}"))?;
    let raw_qr = code
        .render::<svg::Color<'_>>()
        .min_dimensions(260, 260)
        .max_dimensions(260, 260)
        .quiet_zone(true)
        .dark_color(svg::Color("#0b0f17"))
        .light_color(svg::Color("#ffffff"))
        .build();
    // Strip the outer XML header if present so we can embed the inner <svg> cleanly.
    let inner_qr = raw_qr.find("<svg").map(|i| &raw_qr[i..]).unwrap_or(&raw_qr);

    let safe_space = xml_escape(space_name);
    let safe_suffix = xml_escape(suffix);
    let badge_text = if encrypted {
        "PASSPHRASE-ENCRYPTED · SCREENSHOT SAFE"
    } else {
        "UNENCRYPTED VAULT TOKEN · KEEP SECRET"
    };
    let badge_color = if encrypted { "#2dd4bf" } else { "#f59e0b" };
    let footer = if encrypted {
        "Scan or paste token + enter your passphrase in Koi Calm Recovery"
    } else {
        "Store in 1Password / Bitwarden or print — anyone with this QR controls the space"
    };

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="420" height="520" viewBox="0 0 420 520">
  <rect width="420" height="520" rx="20" fill="#0b0f17" stroke="#223047" stroke-width="2"/>
  <text x="28" y="42" fill="#2dd4bf" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="11" letter-spacing="2">KOI CERTMESH · ADR-048 RECOVERY CARD</text>
  <text x="28" y="74" fill="#f1f5f9" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="24" font-weight="600">{safe_space}</text>
  <text x="28" y="98" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="13">*.{safe_suffix}</text>
  <rect x="28" y="114" width="364" height="26" rx="6" fill="#131c2b" stroke="{badge_color}" stroke-opacity="0.45"/>
  <text x="210" y="131" text-anchor="middle" fill="{badge_color}" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="10.5" font-weight="600" letter-spacing="1">{badge_text}</text>
  <rect x="70" y="158" width="280" height="280" rx="14" fill="#ffffff"/>
  <g transform="translate(80,168)">{inner_qr}</g>
  <text x="210" y="468" text-anchor="middle" fill="#cbd5e1" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="12">{footer}</text>
  <text x="210" y="492" text-anchor="middle" fill="#64748b" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="10">PBKDF2-HMAC-SHA256 (210k) + AES-256-GCM · ML-DSA-65 Offline Authority</text>
</svg>"##
    ))
}

/// Renders an Apple Configuration Profile (`.mobileconfig`) installing the space's
/// name-constrained Web Root CA on iOS, iPadOS, and macOS in two taps.
pub fn render_apple_mobileconfig(
    space_name: &str,
    suffix: &str,
    root_cert_pem: &str,
) -> Result<String, String> {
    let der_b64: String = root_cert_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    if der_b64.is_empty() {
        return Err("Web Root PEM does not contain certificate data".to_owned());
    }
    let digest = sha256_hex(root_cert_pem.as_bytes());
    let profile_uuid = deterministic_uuid(&digest, "profile");
    let cert_uuid = deterministic_uuid(&digest, "cert");
    let safe_space = xml_escape(space_name);
    let safe_suffix = xml_escape(suffix);

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>koi-{safe_suffix}.crt</string>
      <key>PayloadContent</key>
      <data>{der_b64}</data>
      <key>PayloadDescription</key>
      <string>Name-constrained local Web Root CA for *.{safe_suffix} ({safe_space})</string>
      <key>PayloadDisplayName</key>
      <string>Koi Web Root ({safe_space} · *.{safe_suffix})</string>
      <key>PayloadIdentifier</key>
      <string>org.sylin.koi.webroot.{safe_suffix}.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{cert_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the Koi local Web Root CA strictly name-constrained to *.{safe_suffix}. Never trusts public internet domains.</string>
  <key>PayloadDisplayName</key>
  <string>Koi Local HTTPS ({safe_space} · *.{safe_suffix})</string>
  <key>PayloadIdentifier</key>
  <string>org.sylin.koi.webroot.{safe_suffix}</string>
  <key>PayloadOrganization</key>
  <string>Koi Mesh ({safe_space})</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    ))
}

/// Builds the complete Phone, Tablet & Router onboarding payload (iOS `.mobileconfig` QR,
/// Android `.crt` QR, and Pi-hole / AdGuard / Unbound split-DNS snippets).
pub fn build_onboarding_qr(info: &HttpsInfoResponse) -> Result<OnboardingQrResponse, String> {
    let space_name = info
        .space_name
        .clone()
        .ok_or_else(|| "no active Certmesh space".to_owned())?;
    let suffix = info
        .suffix
        .clone()
        .ok_or_else(|| "no active space suffix".to_owned())?;
    let lan_ip = info
        .lan_ip
        .clone()
        .ok_or_else(|| "no eligible LAN interface".to_owned())?;
    // Use the Pond HTTP LAN port for initial certificate bootstrap so phones can fetch
    // the Web Root CA profile before they trust HTTPS.
    let pond_port = info
        .pond_port
        .ok_or_else(|| "Pond is not listening on the LAN".to_owned())?;
    let dns_port = 53u16;
    let ios_url = format!("http://{lan_ip}:{pond_port}{APPLE_PROFILE_PATH}");
    let android_url = format!("http://{lan_ip}:{pond_port}{WEB_ROOT_PATH}");
    let ios_qr_svg = render_qr_svg(&ios_url)?;
    let android_qr_svg = render_qr_svg(&android_url)?;

    let pihole_snippet =
        format!("# /etc/dnsmasq.d/99-koi-{suffix}.conf\nserver=/{suffix}/{lan_ip}#{dns_port}");
    let adguard_snippet = format!("[/{suffix}/]{lan_ip}:{dns_port}");
    let unbound_snippet =
        format!("forward-zone:\n  name: \"{suffix}.\"\n  forward-addr: {lan_ip}@{dns_port}");

    Ok(OnboardingQrResponse {
        space_name,
        suffix,
        lan_ip,
        pond_port,
        dns_port,
        ios_url,
        ios_qr_svg,
        android_url,
        android_qr_svg,
        pihole_snippet,
        adguard_snippet,
        unbound_snippet,
    })
}

fn deterministic_uuid(seed_hex: &str, salt: &str) -> String {
    let h = sha256_hex(format!("{seed_hex}:{salt}").as_bytes());
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
    .to_ascii_uppercase()
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn format_https_url(fqdn: &str, port: u16, path: &str) -> String {
    if port == 443 {
        format!("https://{fqdn}{path}")
    } else {
        format!("https://{fqdn}:{port}{path}")
    }
}

fn parse_local_upstream(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        if port == 0 {
            return Err("upstream port must be greater than 0".to_owned());
        }
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    trimmed.parse::<SocketAddr>().map_err(|e| {
        format!("invalid upstream `{trimmed}` (expected port like `3000` or `127.0.0.1:3000`): {e}")
    })
}

fn normalize_display_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use koi_wire::OfferRow;

    fn mdns_route_offer(instance: &str, address: &str, port: u16) -> OfferRow {
        OfferRow {
            offer_id: format!("mdns:{instance}:{address}"),
            endpoint_id: format!("ep:{instance}:{address}"),
            owner: "mdns".to_owned(),
            stable_id: format!("mdns:{instance}"),
            generation: format!("{address}:{port}"),
            service_name: instance.to_owned(),
            kind: KOI_ROUTE_SERVICE_TYPE.to_owned(),
            host: "peer.local".to_owned(),
            address: address.to_owned(),
            port,
            locality: "lan".to_owned(),
            network_scope: "lan".to_owned(),
            scheme: String::new(),
            exposure: "local_only".to_owned(),
            lifetime: "session".to_owned(),
            project: String::new(),
            readiness_mode: "declared".to_owned(),
            readiness_path: String::new(),
        }
    }

    #[test]
    fn verified_mesh_routes_enforce_roster_membership_and_prefer_ipv4() {
        let mut members = HashSet::new();
        members.insert("example-lab-server".to_owned());

        let offers = vec![
            // Spoofed route from an unauthenticated LAN machine — MUST be rejected.
            mdns_route_offer("grafana--rogue-laptop", "192.168.1.99", 443),
            // Dual-stack verified member route — IPv4 must win over IPv6.
            mdns_route_offer("ollama--example-lab-server", "2001:db8::95", 443),
            mdns_route_offer("ollama--example-lab-server", "192.0.2.95", 443),
            mdns_route_offer("secret--example-lab-server", "fe80::2", 443),
            mdns_route_offer("secret--example-lab-server", "169.254.100.1", 443),
            mdns_route_offer("secret--example lab server", "192.0.2.65", 443),
            mdns_route_offer("secret--example-lab-server (2)", "192.0.2.66", 443),
            // Loopback address must be rejected.
            mdns_route_offer("secret--example-lab-server", "127.0.0.1", 443),
        ];

        let routes = select_verified_mesh_routes("internal", &members, &offers);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "ollama");
        assert_eq!(routes[0].machine, "example-lab-server");
        assert_eq!(routes[0].fqdn, "ollama.example-lab-server.internal");
        assert_eq!(routes[0].url, "https://ollama.example-lab-server.internal");
        assert_eq!(routes[0].address, "192.0.2.95");
    }

    fn dns_a(zone: &DnsZone, name: &str, local: bool) -> Vec<Ipv4Addr> {
        use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE, rdata::RData};
        let mut q = Packet::new_query(1);
        q.questions.push(Question::new(
            Name::new(name).unwrap(),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        let wire = zone
            .answer_wire_for_client(&q.build_bytes_vec().unwrap(), local)
            .unwrap();
        Packet::parse(&wire)
            .unwrap()
            .answers
            .iter()
            .filter_map(|rr| match &rr.rdata {
                RData::A(a) => Some(Ipv4Addr::from(a.address)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn dns_does_not_publish_retained_or_private_upstreams() {
        use crate::kernel::lan::Link;
        let kernel = Kernel::new();
        let (tx, rx) = watch::channel(None);
        kernel.inject_lan(rx);
        let zone = DnsZone::new("internal", kernel);
        let mut o = mdns_route_offer("sample", "192.0.2.5", 443);
        o.owner = "demo".into();
        o.locality = "lan".into();
        o.exposure = "lan_discoverable".into();
        zone.replace_offer_records(&[o.clone()]);
        let name = "sample.internal";
        assert!(dns_a(&zone, name, false).is_empty());
        let link = Link::test_link();
        tx.send_replace(Some(link.clone()));
        assert_eq!(dns_a(&zone, name, false), vec![link.ip]);
        tx.send_replace(Some(Link {
            ip: Ipv4Addr::new(192, 0, 2, 6),
            ..link.clone()
        }));
        assert!(dns_a(&zone, name, false).is_empty());
        assert_eq!(dns_a(&zone, name, true), vec![link.ip]);
        tx.send_replace(Some(link));
        o.exposure = "mesh_https".into();
        zone.replace_offer_records(&[o]);
        assert!(dns_a(&zone, name, false).is_empty());
    }

    #[tokio::test]
    async fn coordinator_tracks_lan_without_an_unrelated_offer_event() {
        use crate::kernel::lan::Link;
        let kernel = Kernel::new();
        let (tx, rx) = watch::channel(None);
        kernel.inject_lan(rx);
        let node =
            CertmeshNode::start("127.0.0.1:0".parse().unwrap(), "desk", kernel.clone(), None)
                .unwrap();
        node.found_space(crate::certmesh::FoundSpaceRequest {
            name: "Lab".into(),
            suffix: "lab.internal".into(),
            mode: koi_roster::RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();
        let zone = DnsZone::new("lab.internal", kernel.clone());
        let hp = HttpsPondHandle::new();
        let mut info = hp.subscribe_info();
        hp.arm(
            Some("127.0.0.1:0".parse().unwrap()),
            Some("0.0.0.0:5643".parse().unwrap()),
            node.clone(),
            zone.clone(),
            kernel.clone(),
        );
        let first = Link::test_link();
        let second = Link {
            ip: Ipv4Addr::new(192, 0, 2, 6),
            ..first.clone()
        };
        for selected in [None, Some(first.clone()), Some(second), None, Some(first)] {
            let ip = selected.as_ref().map(|l| l.ip);
            tx.send_replace(selected);
            let snapshot = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                info.wait_for(|i| i.active && i.lan_ip == ip.map(|v| v.to_string())),
            )
            .await
            .unwrap()
            .unwrap()
            .clone();
            assert_eq!(snapshot.pond_port, ip.map(|_| 5643));
            assert_eq!(build_onboarding_qr(&snapshot).is_ok(), ip.is_some());
            assert_eq!(
                serde_json::to_value(&snapshot)
                    .unwrap()
                    .get("lan_ip")
                    .unwrap()
                    .is_null(),
                ip.is_none()
            );
            let name = "koi.desk.lab.internal";
            assert!(dns_a(&zone, name, false).is_empty());
            assert_eq!(dns_a(&zone, name, true), vec![Ipv4Addr::LOCALHOST]);
            reconcile_dns(
                &node.space_summary(),
                ip,
                &[
                    (name.into(), false),
                    ("private.desk.lab.internal".into(), true),
                ],
                &[],
                &zone,
                &kernel,
            );
            assert_eq!(
                dns_a(&zone, name, false),
                ip.into_iter().collect::<Vec<_>>()
            );
            assert!(dns_a(&zone, "private.desk.lab.internal", false).is_empty());
            let endpoint = ip.map(|v| std::net::SocketAddrV4::new(v, 443));
            let offers = build_mesh_route_offers(&node.space_summary(), endpoint, &snapshot.routes);
            assert_eq!(offers.len(), if ip.is_some() { 2 } else { 0 });
            assert!(offers.iter().all(|o| o.address == ip.unwrap().to_string()));
        }
        hp.shutdown().await;
        node.shutdown().await;
    }

    #[test]
    fn apple_mobileconfig_and_qr_svg_render_cleanly() {
        let fake_pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
        let xml = render_apple_mobileconfig("home", "internal", fake_pem).expect("mobileconfig");
        assert!(xml.contains("com.apple.security.root"));
        assert!(xml.contains("<data>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A</data>"));
        assert!(xml.contains("koi-internal.crt"));
        // Deterministic UUIDs across repeated generations.
        let xml2 = render_apple_mobileconfig("home", "internal", fake_pem).expect("mobileconfig");
        assert_eq!(xml, xml2);

        let svg =
            render_qr_svg("http://192.0.2.37:5643/v1/certmesh/apple-profile").expect("qr svg");
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }
}
