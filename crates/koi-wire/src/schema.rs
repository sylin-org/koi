use linqr_wire::WireQuery;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Named queryable fact tables exposed by Koi's `linqr` kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Services,
    Endpoints,
    Evidence,
    Offers,
    MdnsRecords,
    DnsRecords,
    Machines,
    Links,
    Knocks,
    UdpBindings,
    Attention,
    Views,
}

impl Source {
    pub const ALL: &'static [Source] = &[
        Source::Services,
        Source::Endpoints,
        Source::Evidence,
        Source::Offers,
        Source::MdnsRecords,
        Source::DnsRecords,
        Source::Machines,
        Source::Links,
        Source::Knocks,
        Source::UdpBindings,
        Source::Attention,
        Source::Views,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Services => "services",
            Self::Endpoints => "endpoints",
            Self::Evidence => "evidence",
            Self::Offers => "offers",
            Self::MdnsRecords => "mdns_records",
            Self::DnsRecords => "dns_records",
            Self::Machines => "machines",
            Self::Links => "links",
            Self::Knocks => "knocks",
            Self::UdpBindings => "udp_bindings",
            Self::Attention => "attention",
            Self::Views => "views",
        }
    }
}

/// Output shape for a `linqr-wire` question.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryOutput {
    #[default]
    Rows,
    Exists,
    Count,
    /// Distinct `service_id` count across matching rows (`services` or `endpoints`).
    CountServices,
}

/// A typed wire query targeting one Koi fact table.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRequest {
    pub source: Source,
    #[serde(default)]
    pub output: QueryOutput,
    #[serde(default)]
    pub query: WireQuery,
}

impl QueryRequest {
    pub fn rows(source: Source) -> Self {
        Self {
            source,
            output: QueryOutput::Rows,
            query: WireQuery::default(),
        }
    }
}

/// Truthful coverage of the underlying source(s) that produced an answer.
///
/// An empty result under `Available` means nothing matched; under `Unavailable`
/// or `Stale` it means observation coverage is degraded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Coverage {
    #[default]
    Available,
    Stale {
        reason: String,
    },
    Unavailable {
        reason: String,
    },
}

/// Every query and watch answer carries its value, source coverage, and revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer<T> {
    pub value: T,
    pub coverage: Coverage,
    pub revision: u64,
}

/// Compile-time identity of the daemon serving this response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfo {
    pub git_revision: Option<String>,
    /// None when the build could not inspect a Git worktree.
    pub modified: Option<bool>,
    pub target: String,
    pub arch: String,
}

/// Protection of private journal material on the reporting daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySealing {
    Sealed,
    FilesystemOnly,
}

/// Process-local operational health and backpressure counters.
///
/// Strictly local in-memory diagnostics; never transmitted externally (`STACK-0001` D10).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonCounters {
    pub mdns_packets_dropped: u64,
    pub dns_queries_served: u64,
    pub dns_queries_failed: u64,
    pub http_requests_rejected: u64,
    pub peer_handshakes_rejected: u64,
    pub leases_expired: u64,
    /// TLS 1.3 front-door handshakes that negotiated post-quantum ML-KEM key exchange.
    #[serde(default)]
    pub tls_handshakes_pq: u64,
    /// TLS 1.3 front-door handshakes that fell back to classical ECDH key exchange.
    #[serde(default)]
    pub tls_handshakes_classical: u64,
}

/// Coarse daemon status summary derived from the kernel snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// Older daemons did not report this property.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_sealing: Option<KeySealing>,
    /// Opaque per-process identifier. Empty when talking to a legacy daemon.
    #[serde(default)]
    pub instance_id: String,
    pub version: String,
    /// Absent on older v1 daemons. Never infer it from the client binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildInfo>,
    pub api_version: String,
    pub revision: u64,
    pub uptime_ms: u64,
    pub attention_count: usize,
    pub counts: BTreeMap<String, usize>,
    /// Process-local operational health counters (absent on older daemons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters: Option<DaemonCounters>,
}

/// Local registration API lifetime. A reconnect to the same instance repeats Ready.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DaemonLifecycle {
    Ready { instance_id: String },
    Stopping { instance_id: String },
}

/// Ordered occurrence stream delivery with explicit lag signaling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum StreamEvent<T> {
    Item(T),
    Gap { missed: u64 },
}

/// Outcome of one link in a `koi explain` causal chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Ok,
    Waiting,
    Warn,
    Failed,
    Unknown,
}

/// A declaration and a measurement convey different levels of evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationState {
    Advertised,
    Untested,
    Responding,
    NotResponding,
    Stale,
}

impl ObservationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Advertised => "advertised",
            Self::Untested => "untested",
            Self::Responding => "responding",
            Self::NotResponding => "not_responding",
            Self::Stale => "stale",
        }
    }
}

/// One attributed observation in an explanation chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<ObservationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<u64>,
    pub layer: String,
    pub status: StepStatus,
    pub observer: String,
    pub detail: String,
}

/// Plain-language causal explanation for a service, endpoint, or machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    #[serde(default)]
    pub endpoint_ids: Vec<String>,
    pub target: String,
    pub found: bool,
    pub verdict: String,
    pub steps: Vec<ExplainStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}
