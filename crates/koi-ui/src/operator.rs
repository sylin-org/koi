//! Presentation input for operational screens.
//!
//! This is a read projection, never a second state owner. `koi-serve` builds it
//! from one captured composition status; the desktop decodes the same endpoint.

use koi_common::{capability::CapabilityStatus, pond::PondStatus};
use koi_dns::{DnsCatalogSnapshot, DnsRuntimeStatus};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSnapshot {
    pub revision: u64,
    /// Authenticated inspection projection; never supplied by public Pond.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns: Option<koi_common::mdns_browser::BrowserSnapshot>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRuntimeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_catalog: Option<DnsCatalogSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pond: Option<PondStatus>,
    /// Native host integration is supplied by the desktop adapter. Browser and
    /// LAN presentations leave it absent rather than guessing OS state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostIntegrationStatus>,
    /// Certmesh as the operator screen shows it. Authenticated inspection
    /// only; never supplied by public Pond. Absent when Certmesh is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certmesh: Option<CertmeshView>,
}

/// What the Certmesh destination shows: the machine state and its reason,
/// the roster, and one row per other listed machine. Provisional, like the
/// `/v1/certmesh` surface it is projected from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertmeshView {
    /// `outside`, `asking`, `cut-off` or `member`.
    pub state: String,
    pub state_reason: String,
    pub key: Option<String>,
    pub roster: Option<String>,
    pub epoch: Option<u64>,
    pub number: Option<u64>,
    pub freshness_reason: Option<String>,
    pub keeper: bool,
    pub listener: Option<String>,
    #[serde(default)]
    pub links: Vec<CertmeshLinkView>,
    /// The account the service runs as (D1).
    #[serde(default)]
    pub account: String,
    /// What protects the mesh and what can take it over, in plain words.
    #[serde(default)]
    pub protects: Vec<String>,
    #[serde(default)]
    pub can_take_over: Vec<String>,
    /// Phase 4. The join window's end, while one is open.
    #[serde(default)]
    pub window_deadline_ms: Option<u64>,
    /// The requests this keeper holds in the open window. Read-only: they
    /// are admitted with `koi certmesh admit`.
    #[serde(default)]
    pub waiting: Vec<CertmeshWaitingView>,
    /// While this machine asks to join: its phrase and fingerprint.
    #[serde(default)]
    pub joining: Option<CertmeshJoiningView>,
    /// Phase 5. What wants a decision here, in plain words. Empty means
    /// healthy.
    #[serde(default)]
    pub attention: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertmeshWaitingView {
    pub name: String,
    pub from: String,
    /// Whether the newcomer's own peer port answered with its key. No
    /// fingerprint: only the joining machine shows its own (review M1).
    pub port_answers: bool,
    pub invite: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertmeshJoiningView {
    pub name: String,
    pub phrase: String,
    pub fingerprint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertmeshLinkView {
    pub name: String,
    pub key: String,
    /// The link table's word: `idle`, `calling`, `joined` or `refused`.
    pub state: String,
    pub address: Option<String>,
    /// Whether this machine's last call there got an answer, and whether
    /// the peer says its last call here did (P9).
    pub answered: bool,
    pub peer_answered: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIntegrationStatus {
    pub service_installed: bool,
    pub service_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_detail: Option<String>,
}

impl OperatorSnapshot {
    pub fn capability(&self, name: &str) -> Option<&CapabilityStatus> {
        self.capabilities.iter().find(|item| item.name == name)
    }
}
