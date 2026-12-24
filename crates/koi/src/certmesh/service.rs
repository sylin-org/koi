//! Ceremony DTOs, shared admission rules, and the socket-free service adapter.
use super::{node::CertmeshNode, projection::PendingKnock};
use crate::kernel::{
    Kernel,
    persist::{PersistError, StateDir},
};
use koi_roster::{
    AdmissionEvidence, InviteSecret, JoinRequest, RecoverySheet, RosterBody, RosterMode,
    SignedRoster, SpacePin,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CertmeshError {
    #[error("fresh operator approval required for this proposal")]
    ApprovalRequired,
    #[error("certmesh crypto error: {0}")]
    Crypto(#[from] koi_roster::CryptoError),
    #[error("certmesh roster error: {0}")]
    Roster(#[from] koi_roster::RosterError),
    #[error("certmesh join error: {0}")]
    Join(#[from] koi_roster::JoinError),
    #[error("certmesh words error: {0}")]
    Words(#[from] koi_roster::WordsError),
    #[error("certmesh persistence error: {0}")]
    Persist(#[from] PersistError),
    #[error("no active space founded on this machine")]
    NotFounded,
    #[error("this machine does not hold an operator key")]
    NoOperatorKey,
    #[error("a space is already active on this machine")]
    AlreadyInSpace,
    #[error("invalid request: {0}")]
    Invalid(String),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FoundSpaceRequest {
    pub name: String,
    pub suffix: String,
    #[serde(default = "default_mode")]
    pub mode: RosterMode,
    /// Optional 24 recovery words generated in the UI; if omitted, Koi generates a fresh sheet.
    #[serde(default)]
    pub recovery_words: Option<Vec<String>>,
    #[serde(default)]
    pub machine_name: Option<String>,
}

pub(crate) fn founding_sheet(
    words: Option<Vec<String>>,
    confirmed: bool,
) -> Result<RecoverySheet, CertmeshError> {
    match words.map(zeroize::Zeroizing::new) {
        None if !confirmed => Ok(RecoverySheet::generate()),
        Some(words)
            if words.len() == 24
                && words
                    .iter()
                    .all(|w| !w.is_empty() && !w.contains(char::is_whitespace)) =>
        {
            RecoverySheet::parse(&zeroize::Zeroizing::new(words.join(" ")))
                .map_err(|_| CertmeshError::Invalid("invalid recovery sheet".into()))
        }
        _ => Err(CertmeshError::Invalid("expected 24 recovery words".into())),
    }
}

#[derive(Clone)]
pub(super) struct InviteWindow {
    secret: InviteSecret,
    expires_ms: u64,
}

impl InviteWindow {
    pub(super) fn open(secret: InviteSecret, now_ms: u64) -> Self {
        Self {
            secret,
            expires_ms: now_ms.saturating_add(15 * 60_000),
        }
    }
}

pub(super) fn active_secret(
    window: &mut Option<InviteWindow>,
    now_ms: u64,
) -> Option<&InviteSecret> {
    if window.as_ref().is_some_and(|w| now_ms >= w.expires_ms) {
        *window = None;
    }
    window.as_ref().map(|w| &w.secret)
}

pub(super) fn check_admission(
    body: &RosterBody,
    pending: &PendingKnock,
    window: Option<&InviteWindow>,
    pin: Option<&SpacePin>,
    now_ms: u64,
) -> Result<(), CertmeshError> {
    let label = koi_wire::sanitize_dns_label(&pending.request.requested_name);
    if label.is_empty()
        || body
            .members
            .iter()
            .any(|m| koi_wire::sanitize_dns_label(&m.name) == label)
    {
        return Err(CertmeshError::Invalid(
            "empty or duplicate machine DNS label".into(),
        ));
    }
    if pending.evidence_kind == AdmissionEvidence::Invite
        && !window.zip(pin).is_some_and(|(w, p)| {
            now_ms < w.expires_ms && pending.request.verify_invite(p, &w.secret).unwrap_or(false)
        })
    {
        return Err(CertmeshError::Invalid("invite window has closed".into()));
    }
    Ok(())
}

fn default_mode() -> RosterMode {
    RosterMode::Automatic
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FoundSpaceResponse {
    pub pin: String,
    pub space_name: String,
    pub suffix: String,
    pub machine_key_id: String,
    pub recovery_words: Vec<String>,
    pub spot_check_indices: [usize; 3],
    pub epoch: u64,
    pub number: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteRequest {
    #[serde(default)]
    pub keeper_hints: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InviteResponse {
    pub pin: String,
    pub join_string: zeroize::Zeroizing<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JoinSpaceRequest {
    pub join_string: zeroize::Zeroizing<String>,
    #[serde(default)]
    pub machine_name: Option<String>,
    #[serde(default)]
    pub address_hint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinSpaceResponse {
    pub pin: String,
    pub machine_key_id: String,
    pub phrase: [String; 4],
    pub request: JoinRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdmitBatchRequest {
    pub request_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdmitBatchResponse {
    pub admitted: usize,
    pub epoch: u64,
    pub number: u64,
    pub proof_chain: Vec<SignedRoster>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoveMemberRequest {
    pub machine_key_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoveMemberResponse {
    pub removed_key_id: String,
    pub epoch: u64,
    pub number: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenameMemberRequest {
    pub machine_key_id: String,
    pub new_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenameMemberResponse {
    pub machine_key_id: String,
    pub old_name: String,
    pub new_name: String,
    pub epoch: u64,
    pub number: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRenameRow {
    pub machine_key_id: String,
    pub current_name: String,
    pub requested_name: String,
    pub requested_at_ms: u64,
}

/// An offline node with the same journal, projections, and ceremonies as a live one.
/// Does not bind a door, dial peers or start background tasks.
pub struct CertmeshService(Arc<CertmeshNode>);

impl std::ops::Deref for CertmeshService {
    type Target = CertmeshNode;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl CertmeshService {
    pub fn new(
        kernel: Arc<Kernel>,
        local_name: impl Into<String>,
    ) -> Result<Arc<Self>, CertmeshError> {
        Self::open(kernel, local_name.into(), None)
    }
    pub fn open_with_state_dir(
        kernel: Arc<Kernel>,
        local_name: impl Into<String>,
        dir: Arc<StateDir>,
    ) -> Result<Arc<Self>, CertmeshError> {
        Self::open(kernel, local_name.into(), Some(dir))
    }
    fn open(
        kernel: Arc<Kernel>,
        name: String,
        dir: Option<Arc<StateDir>>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let node = CertmeshNode::prepare(([0, 0, 0, 0], 0).into(), name, kernel, dir)?;
        Ok(Arc::new(Self(node)))
    }
    pub fn open_invite(&self, req: InviteRequest) -> Result<InviteResponse, CertmeshError> {
        self.0.open_invite(req.keeper_hints)
    }
    pub fn join_space(&self, req: JoinSpaceRequest) -> Result<JoinSpaceResponse, CertmeshError> {
        self.0.prepare_join(req).map(|(result, _)| result)
    }
}
