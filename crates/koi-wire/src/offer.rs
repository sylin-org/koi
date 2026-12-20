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

/// Ownership lifetime of an admitted intent.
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
