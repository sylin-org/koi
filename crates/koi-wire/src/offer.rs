use crate::schema::Coverage;
use serde::{Deserialize, Serialize};

/// Concrete network reachability of a listener binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Locality {
    Loopback,
    Lan,
}

impl Locality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Lan => "lan",
        }
    }
}

/// Requested exposure level for an admitted offer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposurePolicy {
    #[default]
    LocalOnly,
    LanDiscoverable,
    MeshHttps,
}

impl ExposurePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::LanDiscoverable => "lan_discoverable",
            Self::MeshHttps => "mesh_https",
        }
    }
}

/// Default lease TTL in milliseconds when an offer declares [`Lifetime::Lease`]
/// without specifying an explicit `lease_ttl_ms`.
pub const DEFAULT_OFFER_LEASE_TTL_MS: u64 = 60_000;

/// Declared lifetime for consumers.
///
/// - [`Lifetime::Session`]: owner-replaced state retained until withdrawn or daemon restart.
/// - [`Lifetime::Lease`]: actively enforced by the kernel using `OfferSpec::lease_ttl_ms`
///   (defaulting to [`DEFAULT_OFFER_LEASE_TTL_MS`]); re-submitting identical offers renews
///   the lease without advancing revisions, and elapsed leases are evicted automatically.
/// - [`Lifetime::Durable`]: descriptive marker for operator/durable offers (not automatically
///   replayed across restarts unless persisted by the owning subsystem).
///
/// Readiness reports carry an independent, enforced TTL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    #[default]
    Session,
    Lease,
    Durable,
}

impl Lifetime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Lease => "lease",
            Self::Durable => "durable",
        }
    }
}

/// How readiness is established for an offer's current binding generation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ReadinessMode {
    /// No probe configured; advertisement alone never implies readiness.
    #[default]
    Declared,
    /// Host probes an HTTP path on the bound endpoint.
    Http { path: String },
    /// Host performs a TCP connect check on the bound endpoint.
    Tcp,
    /// Workload engine or publisher supplies explicit readiness evidence.
    Reported,
}

impl ReadinessMode {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Http { .. } => "http",
            Self::Tcp => "tcp",
            Self::Reported => "reported",
        }
    }
}

/// Universal workload or application offer admitted into Koi's Intent Ledger.
///
/// Docker, Podman, Kubernetes bridges, and native applications all project into
/// this exact contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferSpec {
    /// Deterministic identity that survives container/process recreation.
    pub stable_id: String,
    /// Exact runtime instance identity (container ID, pod UID, binding generation).
    /// Replacing a workload on the same port bumps `generation` and invalidates
    /// prior readiness evidence.
    pub generation: String,
    pub service_name: String,
    /// Application or DNS-SD service type (e.g. `_http._tcp`, `_inference._tcp`, `_mcp._tcp`).
    pub kind: String,
    pub host: String,
    pub address: String,
    pub port: u16,
    pub locality: Locality,
    /// Logical network scope (e.g. `lan`, `loopback`, `mesh:home.internal`).
    pub network_scope: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub exposure: ExposurePolicy,
    #[serde(default)]
    pub lifetime: Lifetime,
    /// Optional lease TTL in milliseconds when `lifetime == Lifetime::Lease`.
    /// Defaults to [`DEFAULT_OFFER_LEASE_TTL_MS`] when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ttl_ms: Option<u64>,
    #[serde(default)]
    pub readiness: ReadinessMode,
    /// Optional explicit origin tag (`docker`, `podman`, `kubernetes`, `app`, `mdns`).
    #[serde(default = "default_origin")]
    pub origin: String,
}

fn default_origin() -> String {
    "app".to_owned()
}

/// Atomically replaces the complete desired offer set owned by `owner`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceOffersRequest {
    pub owner: String,
    pub offers: Vec<OfferSpec>,
}

/// One leased writer's entire observation. Reports use producer generations
/// from this request. Standalone reports must use the published generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationRequest {
    pub writer: String,
    pub owner: String,
    pub offers: Vec<OfferSpec>,
    pub reports: Vec<ReadinessReport>,
}

/// Attributed readiness or health observation for one exact `(endpoint_id, generation)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessReport {
    pub endpoint_id: String,
    pub generation: String,
    pub observer: String,
    pub kind: String,
    pub ok: bool,
    pub detail: String,
    /// How long this evidence stays fresh before expiring (milliseconds).
    pub ttl_ms: u64,
}

/// Reports loss or recovery of an external observer (e.g. Docker engine disconnect).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerCoverageUpdate {
    pub owner: String,
    pub coverage: Coverage,
}

/// Operator-managed durable DNS record in Koi's cooperative local zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordSpec {
    /// Short name (relative to zone) or FQDN (e.g. `printer` or `printer.koi.internal`).
    pub name: String,
    /// Record type: `A`, `AAAA`, or `TXT`.
    pub rtype: String,
    pub value: String,
    #[serde(default = "default_dns_ttl")]
    pub ttl_secs: u32,
}

fn default_dns_ttl() -> u32 {
    60
}

/// Request to listen on a shared host UDP binding (occurrence stream).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpListenRequest {
    /// Local bind IP (defaults to `127.0.0.1` for safe loopback binding).
    #[serde(default = "default_loopback_ip")]
    pub bind_addr: String,
    pub port: u16,
    /// Optional sender IP filter applied at delivery without affecting the shared socket.
    #[serde(default)]
    pub from: Option<String>,
}

fn default_loopback_ip() -> String {
    "127.0.0.1".to_owned()
}

/// Request to send one datagram from a bound shared UDP socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpSendRequest {
    #[serde(default = "default_loopback_ip")]
    pub bind_addr: String,
    pub port: u16,
    pub target: String,
    /// Base64-encoded datagram payload.
    pub payload_b64: String,
}

/// One received UDP datagram on an occurrence stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpDatagram {
    /// Sequence numbers restart for each socket incarnation. Empty on older peers.
    #[serde(default)]
    pub binding_id: String,
    pub seq: u64,
    pub received_at_ms: u64,
    pub local_addr: String,
    pub from: String,
    /// Base64-encoded payload bytes.
    pub payload_b64: String,
    pub len: usize,
}

/// Canonical `service_id` for a given `(owner, stable_id)` pair.
pub fn service_id_for(owner: &str, stable_id: &str) -> String {
    format!("svc:{}:{}", id_segment(owner), id_segment(stable_id))
}

/// Canonical `endpoint_id` for a given `(owner, stable_id, address, port)` tuple.
pub fn endpoint_id_for(owner: &str, stable_id: &str, address: &str, port: u16) -> String {
    format!(
        "ep:{}:{}:{}:{port}",
        id_segment(owner),
        id_segment(stable_id),
        id_segment(address)
    )
}

/// Escape the escape character first, so a literal "%3A" stays distinct from ":".
pub fn id_segment(raw: &str) -> String {
    raw.replace('%', "%25").replace(':', "%3A")
}
