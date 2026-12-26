use crate::Coverage;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersResponse {
    pub prefix: String,
    pub local_machine: String,
    pub suffix: String,
    pub roster_stale: bool,
    pub coverage: Coverage,
    pub peers: Vec<MeshPeerRow>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Verified,
    Expired,
    Revoked,
    Unverified,
}

/// Verified describes roster membership. The member transport still verifies
/// the actual target on each call. A route announcement alone proves nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerRow {
    pub machine_key_id: String,
    pub machine_name: String,
    pub is_local: bool,
    pub fqdn: String,
    pub https_url: String,
    pub endpoint_ready: Option<bool>,
    pub trust_state: TrustState,
    pub member_callable: bool,
}
