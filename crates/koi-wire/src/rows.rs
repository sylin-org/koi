use linqr::Queryable;
use serde::{Deserialize, Serialize};

/// Logical service projected from offers, discovery, and attributed evidence.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRow {
    #[linqr(key)]
    pub service_id: String,
    pub name: String,
    pub kind: String,
    pub host: String,
    pub owner: String,
    pub origin: String,
    pub network_scope: String,
    pub project: String,
    pub ready: bool,
    pub endpoint_count: u64,
    pub condition: String,
    pub primary_url: String,
}

/// Concrete reachable or local endpoint bound to a specific workload generation.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRow {
    #[linqr(key)]
    pub endpoint_id: String,
    pub service_id: String,
    pub service_name: String,
    pub kind: String,
    pub generation: String,
    pub address: String,
    pub port: u16,
    pub locality: String,
    pub url: String,
    pub owner: String,
    pub origin: String,
    pub network_scope: String,
    pub ready: bool,
    pub condition: String,
    pub observer: String,
    pub checked_at_ms: u64,
}

/// One attributed piece of evidence about a service, endpoint, or machine.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRow {
    /// Immutable ledger attribution. Older daemons did not include it.
    #[serde(default)]
    pub owner: String,
    #[linqr(key)]
    pub evidence_id: String,
    pub subject_id: String,
    pub generation: String,
    pub observer: String,
    pub kind: String,
    pub ok: bool,
    pub detail: String,
    pub network_scope: String,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Admitted workload or application offer stored in the Intent Ledger.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferRow {
    #[linqr(key)]
    pub offer_id: String,
    pub endpoint_id: String,
    pub owner: String,
    pub stable_id: String,
    pub generation: String,
    pub service_name: String,
    pub kind: String,
    pub host: String,
    pub address: String,
    pub port: u16,
    pub locality: String,
    pub network_scope: String,
    #[serde(default)]
    pub scheme: String,
    pub exposure: String,
    pub lifetime: String,
    pub project: String,
    pub readiness_mode: String,
    pub readiness_path: String,
}

/// Raw DNS-SD / mDNS observation per host interface.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdnsRecordRow {
    #[linqr(key)]
    pub record_id: String,
    pub interface: String,
    pub service_type: String,
    pub instance: String,
    pub host: String,
    pub address: String,
    pub port: u16,
    pub network_scope: String,
    pub ttl_secs: u32,
}

/// Effective local DNS zone record with explicit owner precedence.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordRow {
    #[linqr(key)]
    pub record_id: String,
    pub zone: String,
    pub fqdn: String,
    pub rtype: String,
    pub value: String,
    pub owner: String,
    pub precedence: u32,
    pub ttl_secs: u32,
}

/// Certmesh member machine projected from the signed roster and local state.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineRow {
    #[linqr(key)]
    pub machine_key_id: String,
    pub name: String,
    pub is_local: bool,
    pub duties: String,
    pub state: String,
    pub web_root_status: String,
    pub adopted_epoch: u64,
    pub adopted_number: u64,
}

/// Live ADR-048 peer link state for a listed machine key.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRow {
    #[linqr(key)]
    pub peer_key_id: String,
    pub peer_name: String,
    pub state: String,
    pub address: String,
    pub address_proven: bool,
    pub peer_can_call_us: bool,
}

/// Pending machine join request observed during an open join window.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnockRow {
    #[linqr(key)]
    pub request_id: String,
    pub requested_name: String,
    pub machine_key_id: String,
    pub address: String,
    pub evidence_kind: String,
    pub evidence_summary: String,
    pub collision_warning: String,
    pub received_at_ms: u64,
}

/// Active demand-driven host UDP socket binding.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpBindingRow {
    #[linqr(key)]
    pub binding_key: String,
    pub address: String,
    pub port: u16,
    pub network_scope: String,
    pub subscriber_count: u64,
    pub lease_count: u64,
    pub state: String,
}

/// One human-actionable attention item. An empty table means healthy.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionRow {
    #[linqr(key)]
    pub attention_id: String,
    pub severity: String,
    pub category: String,
    pub subject: String,
    pub summary: String,
    pub next_action: String,
}

/// Saved portable LinqR view shared across UI, CLI, and MCP.
#[derive(Queryable, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedViewRow {
    #[linqr(key)]
    pub view_id: String,
    pub title: String,
    pub source: String,
    pub spec_json: String,
}

/// One bounded operational transition emitted on the activity occurrence stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    pub subject: String,
    pub summary: String,
}
