//! Unified live Certmesh node combining durable `StateDir` journal, real
//! ML-DSA-65 TCP `PeerRuntime` door/links, and ADR-048 web PKI ceremonies.

pub mod approval;
use approval::{Approval, Change};
mod authority;
mod ceremonies;
mod governance;
mod journal;
mod membership;
mod onboarding;
mod operator;
mod publication;
mod reconcile;
use super::projection::{PendingKnock, knock_rows};
use super::transport::authority::Offer;
use crate::certmesh::service::{
    AdmitBatchRequest, AdmitBatchResponse, CertmeshError, FoundSpaceRequest, FoundSpaceResponse,
    InviteResponse, JoinSpaceRequest, JoinSpaceResponse, PendingRenameRow, RemoveMemberRequest,
    RemoveMemberResponse, RenameMemberRequest, RenameMemberResponse,
};
use crate::certmesh::transport::{
    DialOutcome, Handover, IncomingInviteOffer, InviteOfferReply, PeerRuntime,
    RenameRequestOutcome, TransportError, WireFrame,
};
use crate::certmesh::web::{
    self, LeafCertificate, MachineWebAuthority, WebCertError, WebRootBundle,
};
use crate::kernel::Kernel;
use crate::kernel::OnboardingMode;
use crate::kernel::persist::{PersistError, StateDir};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS;
use koi_roster::{
    AdmissionEvidence, Duty, InviteSecret, JoinRequest, JoinString, KeyPair, LinkState, LinkTable,
    MachineKeyId, MemberEntry, MeshStore, PeerAddress, RemovalPreview, RosterBody, RosterMode,
    SignedRoster, SpacePin, WaitPolicy, sample_check_indices,
};
use koi_roster::{LinkEffect, LinkEvent};
use koi_wire::sanitize_dns_label;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{Duration, Instant};

#[cfg(test)]
use journal::{CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA, CertmeshNodeJournal};
#[cfg(test)]
mod relay_tests;
#[cfg(test)]
mod tests;

/// Record of the peer currently holding operator authority delegated by this machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedPeerInfo {
    pub key_id: String,
    pub name: String,
    pub address: String,
}

/// Live governance posture of this Certmesh node (Keeper/Operator authority & delegation state).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceStatus {
    #[serde(default)]
    pub totp_enabled: bool,
    pub has_operator_key: bool,
    pub is_keeper: bool,
    pub has_web_root: bool,
    pub delegated_to: Option<DelegatedPeerInfo>,
    pub delegated_from: Option<String>,
    #[serde(default)]
    pub pending_renames: Vec<PendingRenameRow>,
}

/// Response returned after promoting or demoting a member's Keeper duty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DutyChangeResponse {
    pub machine_key_id: String,
    pub machine_name: String,
    pub is_keeper: bool,
    pub epoch: u64,
    pub number: u64,
}

/// Response returned after delegating Operator authority to another member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateOperatorResponse {
    pub delegated_to: DelegatedPeerInfo,
    pub epoch: u64,
    pub number: u64,
}

/// Response returned after gracefully reclaiming Operator authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimOperatorResponse {
    pub reclaimed_from: String,
    pub has_operator_key: bool,
}

/// Request to execute Calm Recovery / Emergency Epoch Reclaim using a 24-word sheet
/// or a passphrase-encrypted Recovery QR token (`koi-recovery:v1-enc:...`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverSpaceRequest {
    #[serde(default)]
    pub rotate_recovery: bool,
    pub recovery_input: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub restore_removed_keys: Vec<String>,
}

/// Response returned after completing Calm Recovery (`epoch + 1`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverSpaceResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_words: Option<Vec<String>>,
    pub space_name: String,
    pub epoch: u64,
    pub number: u64,
    pub operator_key_id: String,
    pub restored_count: usize,
}

/// Live onboarding posture controlling how this node responds to incoming LAN `InviteOffer`s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingPolicy {
    pub mode: OnboardingMode,
    pub home_safe: bool,
    /// Expiry timestamp (epoch ms) for `OnboardingMode::Timed`. Ignored in `Relaxed` and `Ask`.
    pub window_expires_at_ms: u64,
}

impl Default for OnboardingPolicy {
    fn default() -> Self {
        Self {
            mode: OnboardingMode::default(),
            home_safe: false,
            window_expires_at_ms: u64::MAX,
        }
    }
}

/// Pending LAN invite received by an `ask`-mode workstation awaiting local confirmation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingInviteRow {
    pub offer_id: String,
    pub space_name: String,
    pub suffix: String,
    pub keeper_name: String,
    pub join_string: zeroize::Zeroizing<String>,
    pub phrase: String,
    pub received_at_ms: u64,
}

/// Result of one-click keeper fleet onboarding (`POST /v1/certmesh/invite-fleet`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteFleetResponse {
    pub admitted: Vec<String>,
    pub awaiting_confirmation: Vec<String>,
    pub declined: Vec<String>,
    pub epoch: u64,
    pub number: u64,
}

/// Shared under one lock. Transactions stage a clone, persist it, then commit
/// and project while holding the same lock. Never signal sockets from a staged copy.
#[derive(Clone)]
pub(super) struct CertmeshState {
    pub(super) machine_key: Arc<KeyPair>,
    pub(super) local_name: String,
    pub(super) last_os_hostname: String,
    pub(super) pending_os_rename: Option<String>,
    totp: Option<koi_roster::totp::Totp>,
    enrollment: Option<approval::Pending>,
    staged_operator: Option<operator::StagedOperator>,
    pub(super) operator_key: Option<Arc<KeyPair>>,
    pub(super) web_root: Option<WebRootBundle>,
    publication: publication::Ledger,
    pond_port: Option<u16>,
    pub(super) web_root_cert_pem: Option<String>,
    pub(super) machine_authority: Option<MachineWebAuthority>,
    peer_issuers: HashMap<MachineKeyId, MachineWebAuthority>,
    pub(super) trusted_networks: Vec<String>,
    pub(super) onboarding: OnboardingPolicy,
    pub(super) incoming_invites: BTreeMap<String, IncomingInviteRow>,
    pub(super) store: MeshStore,
    pub(super) links: LinkTable,
    pub(super) active_invite: Option<super::service::InviteWindow>,
    pub(super) pending_knocks: BTreeMap<String, PendingKnock>,
    pub(super) pending_renames: BTreeMap<String, PendingRenameRow>,
    pub(super) admitted_request_ids: BTreeSet<String>,
    pub(super) keeper_hints: Vec<String>,
    pub(super) peer_addrs: BTreeMap<String, String>,
    pub(super) active_join_request: Option<JoinRequest>,
    pub(super) delegated_to: Option<DelegatedPeerInfo>,
    pub(super) delegated_from: Option<String>,
    pub(super) owner: Option<Weak<CertmeshNode>>,
    pub(super) active_conns: HashMap<MachineKeyId, super::transport::ActiveConnection>,
    pub(super) conn_ids: HashMap<MachineKeyId, koi_roster::ConnId>,
    pub(super) next_conn_id: u64,
    pub(super) retry_at: HashMap<MachineKeyId, Instant>,
    pub(super) invite_handler: Option<super::transport::InviteOfferHandler>,
    pub(super) rename_request_handler: Option<super::transport::RenameRequestHandler>,
}
impl CertmeshState {
    pub(super) fn detached(machine_key: KeyPair, store: MeshStore, links: LinkTable) -> Self {
        Self {
            machine_key: Arc::new(machine_key),
            store,
            links,
            local_name: String::new(),
            last_os_hostname: String::new(),
            pending_os_rename: None,
            totp: None,
            enrollment: None,
            staged_operator: None,
            operator_key: None,
            web_root: None,
            publication: Default::default(),
            pond_port: None,
            web_root_cert_pem: None,
            machine_authority: None,
            peer_issuers: Default::default(),
            trusted_networks: Vec::new(),
            onboarding: OnboardingPolicy::default(),
            incoming_invites: BTreeMap::new(),
            active_invite: None,
            pending_knocks: BTreeMap::new(),
            pending_renames: BTreeMap::new(),
            admitted_request_ids: BTreeSet::new(),
            keeper_hints: Vec::new(),
            peer_addrs: BTreeMap::new(),
            active_join_request: None,
            delegated_to: None,
            delegated_from: None,
            owner: None,
            active_conns: Default::default(),
            conn_ids: Default::default(),
            next_conn_id: 1,
            retry_at: HashMap::new(),
            invite_handler: None,
            rename_request_handler: None,
        }
    }

    pub(super) fn enqueue_verified(&mut self, pin: &SpacePin, request: JoinRequest, now_ms: u64) {
        let phrase = request
            .phrase()
            .map(|p| p.join(" "))
            .unwrap_or_else(|_| "unknown".to_owned());
        let (evidence_kind, evidence_summary) =
            match super::service::active_secret(&mut self.active_invite, now_ms) {
                Some(secret) if request.verify_invite(pin, secret).unwrap_or(false) => (
                    AdmissionEvidence::Invite,
                    format!("Invite verified · phrase: {phrase}"),
                ),
                _ => (AdmissionEvidence::Phrase, format!("Phrase: {phrase}")),
            };
        super::admission::enqueue(
            &mut self.pending_knocks,
            request.request_id.clone(),
            PendingKnock {
                request,
                evidence_kind,
                evidence_summary,
                received_at_ms: now_ms,
            },
            super::admission::MAX_KNOCKS,
            |item| item.received_at_ms,
        );
    }
    pub(super) fn pinned_root(&self) -> Option<&str> {
        self.web_root
            .as_ref()
            .map(|b| b.root_cert_pem.as_str())
            .or(self.web_root_cert_pem.as_deref())
    }

    fn verify_bundle(&self, bundle: &WebRootBundle) -> Result<(), CertmeshError> {
        let roster = self.store.current().ok_or(CertmeshError::NotFounded)?;
        let own = self.store.own_key_id();
        let local = roster
            .body
            .member(own)
            .filter(|member| self.store.is_listed(own) && member.has_duty(Duty::Keeper))
            .ok_or_else(|| {
                CertmeshError::Invalid("receiving machine is not an active keeper".into())
            })?;
        web::check_commitment(&roster.body, &bundle.root_cert_pem).map_err(web_err)?;
        web::verify_bundle(bundle, self.pinned_root(), &roster.body.suffix, &local.name)
            .map_err(web_err)
    }
}

/// Summary of the active Certmesh space on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceSummary {
    pub freshness: koi_roster::Freshness,
    pub space_name: String,
    pub suffix: String,
    pub local_machine_name: String,
    pub has_web_root: bool,
    /// Domain currently authorized by this machine's TLS signing material
    /// (`<label>.<suffix>` for keepers, or `MachineWebAuthority.machine_domain`
    /// for non-keeper members).
    pub web_authority_domain: Option<String>,
}

/// One journal, peer door and web authority for a machine.
pub struct CertmeshNode {
    pub(super) mailbox: super::messages::Mailbox,
    otp_failures: Mutex<(u64, u8)>,
    peer_addr: SocketAddr,
    kernel: Arc<Kernel>,
    state_dir: Option<Arc<StateDir>>,
    journal_version: Mutex<Option<[u8; 32]>>,
    state: Arc<Mutex<CertmeshState>>,
    runtime: Arc<PeerRuntime>,
    self_weak: Mutex<Weak<Self>>,
    front_shutdown_tx: watch::Sender<bool>,
    web_cert_tx: watch::Sender<u64>,
    sync_notify: Arc<tokio::sync::Notify>,
}

impl Drop for CertmeshNode {
    fn drop(&mut self) {
        let _ = self.front_shutdown_tx.send(true);
    }
}

impl CertmeshNode {
    async fn work<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Self) -> Result<T, CertmeshError> + Send + 'static,
    ) -> Result<T, CertmeshError> {
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let node = self
            .self_weak
            .lock()
            .expect("node handle")
            .upgrade()
            .ok_or_else(|| CertmeshError::Invalid("node stopped".into()))?;
        let permit = SLOTS
            .acquire()
            .await
            .map_err(|e| CertmeshError::Invalid(e.to_string()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job(&node)
        })
        .await
        .map_err(|e| CertmeshError::Invalid(e.to_string()))?
    }

    /// Starts a live `CertmeshNode`, binding a real TCP door at `peer_bind` and
    /// optionally restoring keys, proof chain, and web PKI from `state_dir`.
    pub fn start(
        peer_bind: SocketAddr,
        local_name: impl Into<String>,
        kernel: Arc<Kernel>,
        state_dir: Option<Arc<StateDir>>,
    ) -> Result<Arc<Self>, CertmeshError> {
        Self::start_with_pond(peer_bind, local_name, kernel, state_dir, None)
    }

    pub(crate) fn start_with_pond(
        peer_bind: SocketAddr,
        local_name: impl Into<String>,
        kernel: Arc<Kernel>,
        state_dir: Option<Arc<StateDir>>,
        pond_port: Option<u16>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let std_listener = std::net::TcpListener::bind(peer_bind).map_err(PersistError::Io)?;
        std_listener
            .set_nonblocking(true)
            .map_err(PersistError::Io)?;
        let peer_addr = std_listener.local_addr().map_err(PersistError::Io)?;
        let listener = TcpListener::from_std(std_listener).map_err(PersistError::Io)?;

        let node = Self::prepare(peer_addr, local_name.into(), kernel, state_dir)?;
        if let Some(port) = pond_port {
            node.configure_publication(port);
        }
        node.runtime.listen(listener);
        node.spawn_startup_reconnect();
        Ok(node)
    }

    /// Returns the live bound TCP socket address for incoming peer connections.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns this node's ML-DSA-65 `MachineKeyId`.
    pub fn local_key_id(&self) -> MachineKeyId {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .machine_key
            .key_id()
    }

    /// Returns the current `LinkState` for `peer`, if tracked by `PeerRuntime`.
    pub fn link_state(&self, peer: &MachineKeyId) -> Option<LinkState> {
        let rt = self.current_runtime();
        rt.link_state(peer)
    }

    /// Dials `peer_addr` over real TCP to catch up on the latest `ProofChain` and
    /// promote the peer link to `LinkState::Joined` (`address_proven = true`).
    pub async fn sync_with_peer(
        &self,
        peer_addr: SocketAddr,
    ) -> Result<DialOutcome, CertmeshError> {
        let rt = self.current_runtime();
        let outcome = rt.dial_peer(peer_addr, None).await.map_err(transport_err)?;

        Ok(outcome)
    }

    fn attach_handlers_to_runtime(self: &Arc<Self>, rt: &Arc<PeerRuntime>) {
        let weak_inv = Arc::downgrade(self);
        rt.set_invite_handler(Some(Arc::new(move |offer| match weak_inv.upgrade() {
            Some(node) => node.handle_incoming_invite_offer(offer),
            None => InviteOfferReply {
                accepted: false,
                pending_confirmation: false,
                request: None,
                reason: Some("node shutting down".into()),
            },
        })));

        let weak_rename = Arc::downgrade(self);
        rt.set_rename_request_handler(Some(Arc::new(move |peer_id, new_name| {
            match weak_rename.upgrade() {
                Some(node) => node.handle_incoming_rename_request(peer_id, new_name),
                None => RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("node shutting down".into()),
                },
            }
        })));
    }

    /// Stop the single peer door and all live links.
    pub async fn shutdown(&self) {
        self.front_shutdown_tx.send_replace(true);
        self.runtime.shutdown().await;
    }
    pub fn publish_local_gossip_routes(&self, routes: Vec<super::transport::GossipRoute>) {
        self.runtime.publish_local_gossip_routes(routes);
    }
    pub fn gossip_routes(&self) -> Vec<super::transport::PeerGossipRoute> {
        self.runtime.gossip_routes()
    }
    pub fn subscribe_gossip(&self) -> watch::Receiver<()> {
        self.runtime.subscribe_gossip()
    }

    pub(crate) fn message_now(&self) -> u64 {
        self.kernel.now_ms()
    }

    pub(super) fn current_runtime(&self) -> Arc<PeerRuntime> {
        self.runtime.clone()
    }

    pub fn publish_snapshot(&self) {
        let guard = self.state.lock().expect("node state");
        super::projection::publish(&self.kernel, &guard);
    }
}

fn web_err(err: WebCertError) -> CertmeshError {
    CertmeshError::Invalid(err.to_string())
}

fn transport_err(err: TransportError) -> CertmeshError {
    match err {
        TransportError::Roster(r) => CertmeshError::Roster(r),
        TransportError::Crypto(c) => CertmeshError::Crypto(c),
        other => CertmeshError::Invalid(other.to_string()),
    }
}
