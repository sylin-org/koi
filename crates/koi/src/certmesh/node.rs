//! Unified live Certmesh node combining durable `StateDir` journal, real
//! ML-DSA-65 TCP `PeerRuntime` door/links, and ADR-048 web PKI ceremonies.

use super::projection::{PendingKnock, knock_rows, roster_rows};
use super::transport::authority::Offer;
use crate::certmesh::service::{
    AdmitBatchRequest, AdmitBatchResponse, CertmeshError, FoundSpaceRequest, FoundSpaceResponse,
    InviteResponse, JoinSpaceRequest, JoinSpaceResponse, PendingRenameRow, RemoveMemberRequest,
    RemoveMemberResponse, RenameMemberRequest, RenameMemberResponse,
};
use crate::certmesh::transport::{
    DialOutcome, IncomingInviteOffer, InviteOfferReply, OperatorReclaimOutcome,
    OperatorTransferOutcome, PeerRuntime, RenameRequestOutcome, TransportError,
};
use crate::certmesh::web::{
    self, LeafCertificate, MachineWebAuthority, WebCertError, WebRootBundle,
};
use crate::kernel::Kernel;
use crate::kernel::persist::{PersistError, StateDir};
use crate::platform::network_posture::{OnboardingMode, can_auto_accept_invite};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS;
use koi_roster::{
    AdmissionEvidence, Duty, InviteSecret, JoinRequest, JoinString, KeyPair, LinkState, LinkTable,
    MachineKeyId, MemberEntry, MeshStore, PeerAddress, RemovalPreview, RosterBody, RosterMode,
    SignedRoster, SpacePin, WaitPolicy, sample_check_indices,
};
use koi_wire::{AttentionRow, Coverage, MachineRow, sanitize_dns_label};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(test)]
mod tests;

const CERTMESH_JOURNAL_FILE: &str = "certmesh.journal.json";
const CERTMESH_JOURNAL_SCHEMA: u32 = 1;

#[derive(Serialize, Deserialize)]
struct CertmeshNodeJournal {
    local_name: String,
    machine_key_pkcs8_b64: zeroize::Zeroizing<String>,
    operator_key_pkcs8_b64: Option<zeroize::Zeroizing<String>>,
    pin: Option<String>,
    checkpoint: Option<String>,
    proof_chain: Vec<SignedRoster>,
    #[serde(default)]
    memory: Option<koi_roster::roster::StoreMemory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_root: Option<WebRootBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_root_cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_authority: Option<MachineWebAuthority>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted_networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keeper_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    peer_addrs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_join_request: Option<JoinRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegated_to: Option<DelegatedPeerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegated_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_os_hostname: Option<String>,
}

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
    pub recovery_input: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub restore_removed_keys: Vec<String>,
}

/// Response returned after completing Calm Recovery (`epoch + 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverSpaceResponse {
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
            home_safe: true,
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

#[derive(Clone)]
struct NodeState {
    machine_key: Arc<KeyPair>,
    local_name: String,
    last_os_hostname: String,
    pending_os_rename: Option<String>,
    operator_key: Option<Arc<KeyPair>>,
    web_root: Option<WebRootBundle>,
    web_root_cert_pem: Option<String>,
    machine_authority: Option<MachineWebAuthority>,
    trusted_networks: Vec<String>,
    onboarding: OnboardingPolicy,
    incoming_invites: BTreeMap<String, IncomingInviteRow>,
    store: MeshStore,
    links: LinkTable,
    active_invite: Option<super::service::InviteWindow>,
    pending_knocks: BTreeMap<String, PendingKnock>,
    pending_renames: BTreeMap<String, PendingRenameRow>,
    admitted_request_ids: BTreeSet<String>,
    keeper_hints: Vec<String>,
    peer_addrs: BTreeMap<String, String>,
    active_join_request: Option<JoinRequest>,
    delegated_to: Option<DelegatedPeerInfo>,
    delegated_from: Option<String>,
}

impl NodeState {
    fn pinned_root(&self) -> Option<&str> {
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

/// Live Certmesh daemon node uniting durable persistence, ML-DSA-65 peer TCP
/// Summary of the active Certmesh space on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceSummary {
    pub space_name: String,
    pub suffix: String,
    pub local_machine_name: String,
    pub has_web_root: bool,
    /// Domain currently authorized by this machine's TLS signing material
    /// (`<label>.<suffix>` for keepers, or `MachineWebAuthority.machine_domain`
    /// for non-keeper members).
    pub web_authority_domain: Option<String>,
}

/// transport (`PeerRuntime`), and name-constrained ADR-048 web PKI ceremonies.
pub struct CertmeshNode {
    peer_addr: SocketAddr,
    kernel: Arc<Kernel>,
    state_dir: Option<Arc<StateDir>>,
    state: Mutex<NodeState>,
    runtime: Mutex<Arc<PeerRuntime>>,
    self_weak: Mutex<Weak<Self>>,
    front_shutdown_tx: watch::Sender<bool>,
    web_cert_tx: watch::Sender<u64>,
    sync_notify: Arc<tokio::sync::Notify>,
    front_accept_handle: Mutex<Option<JoinHandle<()>>>,
    forward_handles: Mutex<Vec<JoinHandle<()>>>,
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

    async fn sync_after_dial(
        &self,
        runtime: &Arc<PeerRuntime>,
        addr: Option<SocketAddr>,
    ) -> Result<(), CertmeshError> {
        let runtime = runtime.clone();
        self.work(move |node| {
            if let Some(addr) = addr {
                node.record_outbound_peer_addr(&runtime, addr);
            }
            node.sync_runtime_state(&runtime);
            Ok(())
        })
        .await
    }

    /// Starts a live `CertmeshNode`, binding a real TCP door at `peer_bind` and
    /// optionally restoring keys, proof chain, and web PKI from `state_dir`.
    pub fn start(
        peer_bind: SocketAddr,
        local_name: impl Into<String>,
        kernel: Arc<Kernel>,
        state_dir: Option<Arc<StateDir>>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let loaded = match &state_dir {
            Some(dir) => dir.read_versioned::<CertmeshNodeJournal>(
                CERTMESH_JOURNAL_FILE,
                CERTMESH_JOURNAL_SCHEMA,
            )?,
            None => None,
        };

        let startup_os_hostname = local_name.into();
        let (
            machine_key,
            operator_key,
            local_name,
            last_os_hostname,
            pending_os_rename,
            web_root,
            web_root_cert_pem,
            machine_authority,
            trusted_networks,
            store,
            mut links,
            keeper_hints,
            peer_addrs,
            active_join_request,
            delegated_to,
            delegated_from,
        ) = match loaded {
            Some((_, journal)) => {
                let mk_bytes = zeroize::Zeroizing::new(
                    BASE64
                        .decode(journal.machine_key_pkcs8_b64.as_bytes())
                        .map_err(|e| {
                            CertmeshError::Invalid(format!("bad machine key base64: {e}"))
                        })?,
                );
                let machine_key = KeyPair::from_pkcs8(&mk_bytes)?;
                let operator_key = match journal.operator_key_pkcs8_b64 {
                    Some(b64) => {
                        let ok_bytes =
                            zeroize::Zeroizing::new(BASE64.decode(b64.as_bytes()).map_err(
                                |e| CertmeshError::Invalid(format!("bad operator key base64: {e}")),
                            )?);
                        Some(KeyPair::from_pkcs8(&ok_bytes)?)
                    }
                    None => None,
                };
                let own_id = machine_key.key_id();
                let mut store = match journal.pin {
                    Some(pin) => {
                        MeshStore::asking(own_id.clone(), SpacePin(pin), journal.checkpoint.clone())
                    }
                    None => MeshStore::outside(own_id.clone()),
                };
                if !journal.proof_chain.is_empty() {
                    store.apply_proof(&journal.proof_chain)?;
                }
                if let Some(memory) = journal.memory {
                    store.restore_memory(memory, kernel.now_ms())?;
                }
                let mut links = LinkTable::new(own_id.clone(), WaitPolicy::default());
                links.sync_roster(&store.active_member_keys());
                let prev_os_host = journal
                    .last_os_hostname
                    .unwrap_or_else(|| journal.local_name.clone());
                let is_member = store
                    .current()
                    .is_some_and(|r| r.body.member(&own_id).is_some());
                let os_drifted = !startup_os_hostname.is_empty()
                    && sanitize_dns_label(&startup_os_hostname)
                        != sanitize_dns_label(&prev_os_host)
                    && !sanitize_dns_label(&startup_os_hostname).is_empty();
                let (effective_local_name, pending_rename) = if is_member {
                    (
                        journal.local_name,
                        os_drifted.then_some(startup_os_hostname.clone()),
                    )
                } else if os_drifted {
                    // Outside a space: immediately adopt the new OS hostname.
                    (startup_os_hostname.clone(), None)
                } else {
                    (journal.local_name, None)
                };
                (
                    machine_key,
                    operator_key,
                    effective_local_name,
                    prev_os_host,
                    pending_rename,
                    journal.web_root,
                    journal.web_root_cert_pem,
                    journal.machine_authority,
                    journal.trusted_networks,
                    store,
                    links,
                    journal.keeper_hints,
                    journal.peer_addrs,
                    journal.active_join_request,
                    journal.delegated_to,
                    journal.delegated_from,
                )
            }
            None => {
                let machine_key = KeyPair::generate()?;
                let own_id = machine_key.key_id();
                let links = LinkTable::new(own_id.clone(), WaitPolicy::default());
                (
                    machine_key,
                    None,
                    startup_os_hostname.clone(),
                    startup_os_hostname,
                    None,
                    None,
                    None,
                    None,
                    Vec::new(),
                    MeshStore::outside(own_id),
                    links,
                    Vec::new(),
                    BTreeMap::new(),
                    None,
                    None,
                    None,
                )
            }
        };

        links.sync_roster(&store.active_member_keys());

        let std_listener = std::net::TcpListener::bind(peer_bind).map_err(PersistError::Io)?;
        std_listener
            .set_nonblocking(true)
            .map_err(PersistError::Io)?;
        let peer_addr = std_listener.local_addr().map_err(PersistError::Io)?;
        let listener = TcpListener::from_std(std_listener).map_err(PersistError::Io)?;

        if let Some(roster) = store.current() {
            for pem in web_root
                .as_ref()
                .map(|bundle| &bundle.root_cert_pem)
                .into_iter()
                .chain(web_root_cert_pem.as_ref())
            {
                web::check_commitment(&roster.body, pem).map_err(web_err)?;
            }
            if let Some(bundle) = &web_root {
                let der = crate::web_pki::certificate(&bundle.suffix_ca_cert_pem)
                    .ok_or_else(|| CertmeshError::Invalid("invalid suffix intermediate".into()))?;
                if !crate::web_pki::suffix_valid(&bundle.root_cert_pem, &der, &roster.body.suffix) {
                    return Err(CertmeshError::Invalid(
                        "suffix signing certificate does not match roster".into(),
                    ));
                }
            }
        }
        let machine_key = Arc::new(machine_key);
        let runtime = PeerRuntime::prepare(
            peer_addr,
            Arc::clone(&machine_key),
            store.clone(),
            Arc::clone(&kernel),
        );
        runtime.set_web_root_bundle(web_root.clone());

        let (front_shutdown_tx, front_shutdown_rx) = watch::channel(false);
        let (web_cert_tx, _) = watch::channel(0u64);
        let default_window_expires = kernel.now_ms().saturating_add(15 * 60 * 1_000);

        let node = Arc::new(Self {
            peer_addr,
            kernel,
            state_dir,
            state: Mutex::new(NodeState {
                machine_key,
                local_name,
                last_os_hostname,
                pending_os_rename,
                operator_key: operator_key.map(Arc::new),
                web_root,
                web_root_cert_pem,
                machine_authority,
                trusted_networks,
                onboarding: OnboardingPolicy {
                    mode: OnboardingMode::default(),
                    home_safe: true,
                    window_expires_at_ms: default_window_expires,
                },
                incoming_invites: BTreeMap::new(),
                store,
                links,
                active_invite: None,
                pending_knocks: BTreeMap::new(),
                pending_renames: BTreeMap::new(),
                admitted_request_ids: BTreeSet::new(),
                keeper_hints,
                peer_addrs,
                active_join_request,
                delegated_to,
                delegated_from,
            }),
            runtime: Mutex::new(runtime),
            self_weak: Mutex::new(Weak::new()),
            front_shutdown_tx,
            web_cert_tx,
            sync_notify: Arc::new(tokio::sync::Notify::new()),
            front_accept_handle: Mutex::new(None),
            forward_handles: Mutex::new(Vec::new()),
        });

        *node.self_weak.lock().expect("self weak lock poisoned") = Arc::downgrade(&node);
        node.attach_handlers_to_runtime(&node.current_runtime());
        node.current_runtime().activate(Some(Arc::downgrade(&node)));

        let weak_node = Arc::downgrade(&node);
        let accept_handle = tokio::spawn(front_accept_loop(listener, weak_node, front_shutdown_rx));
        *node
            .front_accept_handle
            .lock()
            .expect("front accept handle lock poisoned") = Some(accept_handle);

        node.publish_snapshot();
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

    /// Ceremony 1: Founds a new private space (epoch 0, number 1), generates the
    /// name-constrained `WebRootBundle`, syncs `PeerRuntime`, persists the journal,
    /// and publishes `machines`/`links`/`attention`.
    pub fn found_space(&self, req: FoundSpaceRequest) -> Result<FoundSpaceResponse, CertmeshError> {
        self.found_with_confirmation(req, false)
    }

    pub(crate) fn found_with_confirmation(
        &self,
        req: FoundSpaceRequest,
        confirmed: bool,
    ) -> Result<FoundSpaceResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if guard.store.pin().is_some() {
            return Err(CertmeshError::AlreadyInSpace);
        }

        let space_name = req.name.trim().to_owned();
        let suffix = req.suffix.trim().trim_matches('.').to_ascii_lowercase();
        if space_name.is_empty() || suffix.is_empty() {
            return Err(CertmeshError::Invalid(
                "space name and suffix must be non-empty".into(),
            ));
        }

        let web_root = WebRootBundle::generate(&space_name, &suffix).map_err(web_err)?;

        let sheet = super::service::founding_sheet(req.recovery_words, confirmed)?;
        let recovery_key = sheet.derive_recovery_key()?;
        let operator_key = KeyPair::generate()?;
        let own_key_id = guard.machine_key.key_id();
        let own_public_key = guard.machine_key.public_key().clone();
        let machine_name = req
            .machine_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| guard.local_name.clone());

        let body = RosterBody {
            space_name: space_name.clone(),
            suffix: suffix.clone(),
            mode: req.mode,
            epoch: 0,
            number: 1,
            prev_hash: None,
            web_root_sha256: Some(crate::web_pki::sha256_hex(
                web_root.root_cert_pem.as_bytes(),
            )),
            recovery_key_id: recovery_key.key_id(),
            recovery_public_key: recovery_key.public_key().clone(),
            operator_key_id: operator_key.key_id(),
            operator_public_key: operator_key.public_key().clone(),
            members: vec![MemberEntry {
                key_id: own_key_id.clone(),
                public_key: own_public_key,
                name: machine_name.clone(),
                duties: vec![Duty::Keeper, Duty::LanNames],
                evidence: AdmissionEvidence::Recovery,
                admitted_at_ms: now_ms,
            }],
            removed_keys: Vec::new(),
            restored_keys: Vec::new(),
            stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
            signed_at_ms: now_ms,
        };

        let genesis = SignedRoster::sign(body, &recovery_key, None)?;
        let pin = SpacePin(genesis.hash.clone());
        let spot_check_indices = sample_check_indices(&pin);

        let store = MeshStore::from_genesis(own_key_id.clone(), genesis, confirmed)?;
        let new_rt = PeerRuntime::prepare(
            self.peer_addr,
            Arc::clone(&guard.machine_key),
            store.clone(),
            Arc::clone(&self.kernel),
        );
        new_rt.set_web_root_bundle(Some(web_root.clone()));

        guard.links.sync_roster(&store.active_member_keys());
        guard.store = store;
        guard.operator_key = Some(Arc::new(operator_key));
        guard.web_root = Some(web_root);
        guard.local_name = machine_name;
        guard.pending_knocks.clear();
        guard.admitted_request_ids.clear();
        guard.active_invite = None;
        guard.incoming_invites.clear();

        self.persist_locked(&guard)?;
        *live = guard;
        let guard = live;
        let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
        drop(guard);

        let old_rt = self.swap_runtime(new_rt);
        tokio::spawn(async move {
            old_rt.shutdown().await;
        });

        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.founded",
            space_name.clone(),
            format!(
                "Founded space `{space_name}` ({suffix}), pin {}",
                &pin.0[..12]
            ),
        );

        let recovery_words = sheet.words().iter().map(|w| (*w).to_owned()).collect();
        Ok(FoundSpaceResponse {
            pin: pin.0,
            space_name,
            suffix,
            machine_key_id: own_key_id.0,
            recovery_words,
            spot_check_indices,
            epoch: 0,
            number: 1,
        })
    }

    /// Ceremony 2a: Opens a join window, includes `self.peer_addr()` in `keeper_hints`,
    /// sets `active_invite` on `PeerRuntime`, and returns a `koi-join:v1:...` string.
    pub fn open_invite(&self, extra_hints: Vec<String>) -> Result<InviteResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let (pin, secret, join_string, machines, attention) = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let pin = guard
                .store
                .pin()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let checkpoint = guard.store.checkpoint().map(ToOwned::to_owned);
            let secret = InviteSecret::generate();

            let mut hints = Vec::new();
            for hint in extra_hints {
                let trimmed = hint.trim();
                if !trimmed.is_empty() && !hints.iter().any(|h: &PeerAddress| h.0 == trimmed) {
                    hints.push(PeerAddress(trimmed.to_owned()));
                }
            }
            if !self.peer_addr.ip().is_unspecified() {
                let own = self.peer_addr.to_string();
                if !hints.iter().any(|h| h.0 == own) {
                    hints.push(PeerAddress(own));
                }
            } else if hints.is_empty()
                && let Some(lan_ip) =
                    crate::kernel::lan::listener_ip(self.kernel.lan_ip(), self.peer_addr)
            {
                hints.push(PeerAddress(format!("{lan_ip}:{}", self.peer_addr.port())));
            }

            let join_string =
                JoinString::new(pin.clone(), checkpoint, hints, Some(secret.clone()))?.encode()?;
            guard.active_invite = Some(super::service::InviteWindow::open(secret.clone(), now_ms));

            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            (pin, secret, join_string, machines, attention)
        };

        let rt = self.current_runtime();
        rt.set_active_invite(Some(secret));

        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.invite_opened",
            pin.0.clone(),
            "Opened join window with invite token",
        );

        Ok(InviteResponse {
            pin: pin.0,
            join_string,
        })
    }

    /// Ceremony 2b: Decodes `JoinString`, switches into `Asking`, persists the active
    /// `JoinRequest` + keeper hints, and automatically dials the first keeper hint over TCP.
    pub async fn join_and_knock(
        &self,
        req: JoinSpaceRequest,
    ) -> Result<JoinSpaceResponse, CertmeshError> {
        let (pin, own_id, phrase, join_req, first_hint, old_rt, machines, attention) = self
            .work(move |node| {
                let now_ms = node.kernel.now_ms();
                let parsed = JoinString::decode(req.join_string.trim())?;

                let (pin, own_id, phrase, join_req, first_hint, new_rt, machines, attention) = {
                    let mut live = node
                        .state
                        .lock()
                        .expect("certmesh node state lock poisoned");
                    let mut guard = live.clone();
                    if guard.store.pin().is_some() {
                        return Err(CertmeshError::AlreadyInSpace);
                    }

                    let machine_name = req
                        .machine_name
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or_else(|| guard.local_name.clone());
                    let addr_hint = req
                        .address_hint
                        .filter(|a| !a.trim().is_empty())
                        .unwrap_or_else(|| node.peer_addr.to_string());

                    let join_req = JoinRequest::create(
                        &parsed.pin,
                        machine_name.clone(),
                        &guard.machine_key,
                        Some(PeerAddress(addr_hint)),
                        now_ms,
                        parsed.invite.as_ref(),
                    )?;
                    let phrase_refs = join_req.phrase()?;
                    let phrase = [
                        phrase_refs[0].to_owned(),
                        phrase_refs[1].to_owned(),
                        phrase_refs[2].to_owned(),
                        phrase_refs[3].to_owned(),
                    ];

                    let own_id = guard.machine_key.key_id();
                    let store = MeshStore::asking(
                        own_id.clone(),
                        parsed.pin.clone(),
                        parsed.checkpoint.clone(),
                    );
                    let new_rt = PeerRuntime::prepare(
                        node.peer_addr,
                        Arc::clone(&guard.machine_key),
                        store.clone(),
                        Arc::clone(&node.kernel),
                    );

                    let keeper_hints: Vec<String> =
                        parsed.keeper_hints.iter().map(|h| h.0.clone()).collect();
                    let first_hint = keeper_hints.first().cloned();

                    guard.store = store;
                    guard.local_name = machine_name;
                    guard.keeper_hints = keeper_hints;
                    guard.active_join_request = Some(join_req.clone());

                    node.persist_locked(&guard)?;
                    *live = guard;
                    let guard = live;
                    let (machines, attention) = node.build_machines_and_attention(&guard, now_ms);
                    (
                        parsed.pin, own_id, phrase, join_req, first_hint, new_rt, machines,
                        attention,
                    )
                };

                let old_rt = node.swap_runtime(new_rt);
                Ok((
                    pin, own_id, phrase, join_req, first_hint, old_rt, machines, attention,
                ))
            })
            .await?;
        old_rt.shutdown().await;

        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.joining",
            pin.0.clone(),
            format!("Entered Asking state for space {}", &pin.0[..12]),
        );

        if let Some(hint) = first_hint {
            let keeper_addr: SocketAddr = hint.parse().map_err(|e| {
                CertmeshError::Invalid(format!("invalid keeper hint `{hint}`: {e}"))
            })?;
            let rt = self.current_runtime();
            let outcome = rt
                .dial_peer(keeper_addr, Some(join_req.clone()))
                .await
                .map_err(transport_err)?;
            if outcome == DialOutcome::Refused {
                return Err(CertmeshError::Invalid(format!(
                    "keeper {keeper_addr} refused knock"
                )));
            }
        }

        Ok(JoinSpaceResponse {
            pin: pin.0,
            machine_key_id: own_id.0,
            phrase,
            request: join_req,
        })
    }

    /// Ceremony 2d: Syncs newly arrived TCP knocks from `PeerRuntime`, signs one roster
    /// admitting all selected `request_ids`, applies it to `PeerRuntime`, persists
    /// the journal, and publishes updated `machines`/`links`/`knocks`.
    pub fn admit_batch(&self, req: AdmitBatchRequest) -> Result<AdmitBatchResponse, CertmeshError> {
        if req.request_ids.is_empty() {
            return Err(CertmeshError::Invalid("no request_ids selected".into()));
        }

        let now_ms = self.kernel.now_ms();
        let rt = self.current_runtime();
        let tcp_knocks = rt.pending_knocks();

        let (signed, response, machines, knocks, attention, admitted_summary) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            let pin = guard
                .store
                .pin()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;

            self.ingest_tcp_knocks_locked(&mut guard, &pin, tcp_knocks, now_ms)?;

            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();

            let mut admitted_names = Vec::new();
            for req_id in &req.request_ids {
                let pending = guard
                    .pending_knocks
                    .get(req_id)
                    .ok_or_else(|| CertmeshError::Invalid(format!("unknown knock `{req_id}`")))?;
                super::service::check_admission(
                    &next_body,
                    pending,
                    guard.active_invite.as_ref(),
                    guard.store.pin(),
                    now_ms,
                )?;
                next_body.members.push(MemberEntry {
                    key_id: pending.request.machine_key_id.clone(),
                    public_key: pending.request.public_key.clone(),
                    name: pending.request.requested_name.clone(),
                    duties: Vec::new(),
                    evidence: pending.evidence_kind,
                    admitted_at_ms: now_ms,
                });
                admitted_names.push(pending.request.requested_name.clone());
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed.clone())?;

            for req_id in &req.request_ids {
                if let Some(pending) = guard.pending_knocks.remove(req_id)
                    && let Some(hint) = pending.request.address_hint.as_ref()
                    && hint.0.parse::<SocketAddr>().is_ok()
                {
                    guard
                        .peer_addrs
                        .insert(pending.request.machine_key_id.0, hint.0.clone());
                }
                guard.admitted_request_ids.insert(req_id.clone());
            }

            let active_keys = guard.store.active_member_keys();
            guard.links.sync_roster(&active_keys);
            let proof_chain = guard.store.proof_chain();
            guard.active_invite = None;

            self.persist_locked(&guard)?;
            *live = guard;
            let guard = live;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let knocks = knock_rows(&guard.store, &guard.pending_knocks);
            let resp = AdmitBatchResponse {
                admitted: admitted_names.len(),
                epoch,
                number,
                proof_chain,
            };
            let summary = (
                admitted_names.join(", "),
                admitted_names.len(),
                epoch,
                number,
            );
            (signed, resp, machines, knocks, attention, summary)
        };

        rt.set_active_invite(None);
        rt.apply_local_roster(signed)?;

        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .knocks
            .publish_if_changed(knocks, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);

        let (names_joined, count, epoch, number) = admitted_summary;
        self.kernel.record_activity(
            "certmesh.admitted",
            names_joined,
            format!("Admitted {count} machine(s) in roster #{epoch}.{number}"),
        );
        self.nudge_peer_sync();

        Ok(response)
    }

    /// Dials `peer_addr` over real TCP to catch up on the latest `ProofChain` and
    /// promote the peer link to `LinkState::Joined` (`address_proven = true`).
    pub async fn sync_with_peer(
        &self,
        peer_addr: SocketAddr,
    ) -> Result<DialOutcome, CertmeshError> {
        let rt = self.current_runtime();
        let outcome = rt.dial_peer(peer_addr, None).await.map_err(transport_err)?;

        if outcome == DialOutcome::Joined {
            self.sync_after_dial(&rt, Some(peer_addr)).await?;
        }

        Ok(outcome)
    }

    /// Previews impact before removing a member from the active roster.
    pub fn preview_removal(&self, key_id: &str) -> Result<RemovalPreview, CertmeshError> {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        Ok(guard
            .store
            .preview_removal(&MachineKeyId(key_id.to_owned()))?)
    }

    /// Removes a member from the roster, immediately drops its live TCP link via
    /// `PeerRuntime`, persists the journal, and publishes updated `machines`/`links`.
    pub fn remove_member(
        &self,
        req: RemoveMemberRequest,
    ) -> Result<RemoveMemberResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let (signed, response, machines, knocks, attention, removed_name) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let target = MachineKeyId(req.machine_key_id.clone());
            let removed_name = current
                .body
                .member(&target)
                .map(|m| m.name.clone())
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!("member `{}` not found", target.0))
                })?;

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();
            next_body.members.retain(|m| m.key_id != target);
            if !next_body.removed_keys.contains(&target) {
                next_body.removed_keys.push(target.clone());
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed.clone())?;
            guard.peer_addrs.remove(&target.0);
            let active_keys = guard.store.active_member_keys();
            guard.links.sync_roster(&active_keys);

            self.persist_locked(&guard)?;
            *live = guard;
            let guard = live;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let knocks = knock_rows(&guard.store, &guard.pending_knocks);
            let resp = RemoveMemberResponse {
                removed_key_id: target.0,
                epoch,
                number,
            };
            (signed, resp, machines, knocks, attention, removed_name)
        };

        let rt = self.current_runtime();
        rt.apply_local_roster(signed)?;

        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .knocks
            .publish_if_changed(knocks, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);

        self.kernel.record_activity(
            "certmesh.removed",
            removed_name.clone(),
            format!(
                "Removed `{removed_name}` in roster #{}.{}",
                response.epoch, response.number
            ),
        );
        self.nudge_peer_sync();

        Ok(response)
    }

    /// Renames an active member in-place in the signed roster without rotating its
    /// ML-DSA-65 identity or consuming a removal-memory slot.
    ///
    /// Enforces case-insensitive DNS-label uniqueness across all active members,
    /// broadcasts the updated roster over live links, and causes keepers to immediately
    /// re-issue a fresh name-constrained `MachineWebAuthority` for `<new>.<suffix>`.
    pub fn rename_member(
        &self,
        req: RenameMemberRequest,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        let new_name = req.new_name.trim().to_owned();
        let new_label = sanitize_dns_label(&new_name);
        if new_name.is_empty() || new_label.is_empty() {
            return Err(CertmeshError::Invalid(
                "new machine name must contain at least one DNS-safe character".into(),
            ));
        }

        let now_ms = self.kernel.now_ms();
        let (signed, response, machines, attention) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let target = MachineKeyId(req.machine_key_id.clone());
            let old_name = current
                .body
                .member(&target)
                .map(|m| m.name.clone())
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!("member `{}` not found", target.0))
                })?;

            if let Some(conflict) = current
                .body
                .members
                .iter()
                .find(|m| m.key_id != target && sanitize_dns_label(&m.name) == new_label)
            {
                return Err(CertmeshError::Invalid(format!(
                    "machine name `{new_name}` collides with existing member `{}`",
                    conflict.name
                )));
            }

            if old_name == new_name {
                live.pending_renames.remove(&target.0);
                return Ok(RenameMemberResponse {
                    machine_key_id: target.0,
                    old_name,
                    new_name,
                    epoch: current.body.epoch,
                    number: current.body.number,
                });
            }

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();
            if let Some(member) = next_body.members.iter_mut().find(|m| m.key_id == target) {
                member.name = new_name.clone();
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed.clone())?;
            guard.pending_renames.remove(&target.0);
            if guard.machine_key.key_id() == target {
                guard.local_name = new_name.clone();
            }
            if let Some(delegated) = guard.delegated_to.as_mut()
                && delegated.key_id == target.0
            {
                delegated.name = new_name.clone();
            }

            self.persist_locked(&guard)?;
            *live = guard;
            let guard = live;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let resp = RenameMemberResponse {
                machine_key_id: target.0,
                old_name,
                new_name,
                epoch,
                number,
            };
            (signed, resp, machines, attention)
        };

        let rt = self.current_runtime();
        rt.apply_local_roster(signed)?;

        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.renamed",
            response.new_name.clone(),
            format!(
                "Renamed `{}` to `{}` in roster #{}.{}",
                response.old_name, response.new_name, response.epoch, response.number
            ),
        );
        self.nudge_peer_sync();

        Ok(response)
    }

    /// Approves a pending self-reported hostname rename recorded in manual spaces.
    pub fn approve_pending_rename(
        &self,
        machine_key_id: &str,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        let pending = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard
                .pending_renames
                .get(machine_key_id)
                .cloned()
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!(
                        "no pending rename request for `{machine_key_id}`"
                    ))
                })?
        };
        self.rename_member(RenameMemberRequest {
            machine_key_id: pending.machine_key_id,
            new_name: pending.requested_name,
        })
    }

    /// Dismisses a pending self-reported hostname rename request.
    pub fn dismiss_pending_rename(&self, machine_key_id: &str) -> bool {
        let removed = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard.pending_renames.remove(machine_key_id).is_some()
        };
        if removed {
            self.publish_snapshot();
        }
        removed
    }

    /// Subscribes to newly received/persisted `MachineWebAuthority` updates on this node.
    /// Survives internal `PeerRuntime` swaps cleanly.
    pub fn subscribe_web_cert(&self) -> watch::Receiver<u64> {
        self.web_cert_tx.subscribe()
    }

    /// Reconciles a detected OS hostname change against this node's active Certmesh membership.
    ///
    /// - If outside a space: updates `local_name` and `last_os_hostname` immediately.
    /// - If this node holds Operator authority: commits an in-place `rename_member` directly.
    /// - If a joined non-operator member: sends an authenticated `WireFrame::RenameRequest`
    ///   to known peers so the Operator updates the roster and re-issues a fresh
    ///   name-constrained `MachineWebAuthority`.
    pub async fn reconcile_os_hostname(
        &self,
        live_os_hostname: &str,
    ) -> Result<bool, CertmeshError> {
        let trimmed = live_os_hostname.trim();
        let live_label = sanitize_dns_label(trimmed);
        if trimmed.is_empty() || live_label.is_empty() {
            return Ok(false);
        }

        let name = trimmed.to_owned();
        let outcome = self
            .work(move |node| {
                let trimmed = name.as_str();
                let (
                    own_id,
                    is_member,
                    has_op,
                    already_matches_os,
                    already_matches_roster,
                    peer_targets,
                ) = {
                    let mut live = node
                        .state
                        .lock()
                        .expect("certmesh node state lock poisoned");
                    let mut guard = live.clone();
                    let own_id = guard.machine_key.key_id();
                    let current_roster_name = guard
                        .store
                        .current()
                        .and_then(|r| r.body.member(&own_id))
                        .map(|m| m.name.clone());
                    let is_member = current_roster_name.is_some();

                    if !is_member {
                        let changed = sanitize_dns_label(&guard.local_name) != live_label
                            || sanitize_dns_label(&guard.last_os_hostname) != live_label;
                        if changed {
                            guard.local_name = trimmed.to_owned();
                            guard.last_os_hostname = trimmed.to_owned();
                            guard.pending_os_rename = None;
                            node.persist_locked(&guard)?;
                            *live = guard;
                        }
                        return Ok(Err(changed));
                    }

                    let os_unchanged = guard.pending_os_rename.is_none()
                        && sanitize_dns_label(&guard.last_os_hostname) == live_label;
                    let roster_matches = current_roster_name
                        .as_deref()
                        .is_some_and(|n| sanitize_dns_label(n) == live_label);
                    if roster_matches {
                        if sanitize_dns_label(&guard.last_os_hostname) != live_label
                            || guard.pending_os_rename.is_some()
                        {
                            guard.last_os_hostname = trimmed.to_owned();
                            guard.pending_os_rename = None;
                            node.persist_locked(&guard)?;
                            *live = guard;
                        }
                        return Ok(Err(false));
                    }

                    let mut targets: Vec<SocketAddr> = Vec::new();
                    let mut seen: BTreeSet<SocketAddr> = BTreeSet::new();
                    for raw in guard.peer_addrs.values().chain(guard.keeper_hints.iter()) {
                        if let Ok(addr) = raw.parse::<SocketAddr>()
                            && addr != node.peer_addr
                            && seen.insert(addr)
                        {
                            targets.push(addr);
                        }
                    }

                    (
                        own_id,
                        is_member,
                        guard.operator_key.is_some(),
                        os_unchanged,
                        roster_matches,
                        targets,
                    )
                };

                if !is_member || already_matches_os || already_matches_roster {
                    return Ok(Err(false));
                }

                if has_op {
                    node.rename_member(RenameMemberRequest {
                        machine_key_id: own_id.0,
                        new_name: trimmed.to_owned(),
                    })?;
                    let mut live = node
                        .state
                        .lock()
                        .expect("certmesh node state lock poisoned");
                    let mut guard = live.clone();
                    guard.last_os_hostname = trimmed.to_owned();
                    guard.pending_os_rename = None;
                    node.persist_locked(&guard)?;
                    *live = guard;
                    return Ok(Err(true));
                }

                Ok(Ok(peer_targets))
            })
            .await?;
        let peer_targets = match outcome {
            Ok(targets) => targets,
            Err(done) => return Ok(done),
        };

        // Joined member: ask peers (seeking the active Operator) over ML-DSA-65.
        let rt = self.current_runtime();
        let mut accepted_or_pending = false;
        for addr in peer_targets {
            if let Ok(outcome) = rt.send_rename_request(addr, trimmed.to_owned()).await {
                if outcome.accepted {
                    accepted_or_pending = true;
                    // Re-dial immediately so the freshly signed roster + MachineWebCert arrive now.
                    let _ = rt.dial_peer(addr, None).await;
                    self.sync_after_dial(&rt, None).await?;
                    break;
                }
                if outcome.pending {
                    accepted_or_pending = true;
                    // Keep the live ML-DSA-65 link green so operator approval pushes
                    // the updated roster and MachineWebAuthority immediately.
                    let _ = rt.dial_peer(addr, None).await;
                    self.sync_after_dial(&rt, None).await?;
                    break;
                }
            }
        }

        let trimmed = trimmed.to_owned();
        self.work(move |node| {
            let mut live = node
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            if accepted_or_pending {
                guard.last_os_hostname = trimmed.to_owned();
                guard.pending_os_rename = None;
                node.persist_locked(&guard)?;
                *live = guard;
                return Ok(true);
            }
            // Keep pending_os_rename queued so the next reconnect/sync cycle retries cleanly.
            live.pending_os_rename = Some(trimmed.to_owned());
            Ok(false)
        })
        .await
    }

    /// Returns the founded or received space Web Root CA certificate PEM, if available.
    pub fn web_root_pem(&self) -> Option<String> {
        {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if let Some(bundle) = &guard.web_root {
                return Some(bundle.root_cert_pem.clone());
            }
            if let Some(pem) = &guard.web_root_cert_pem {
                return Some(pem.clone());
            }
        }
        None
    }

    /// Returns metadata for the active space (if founded or joined) and whether
    /// this node currently holds either the keeper Web Root bundle or its own
    /// name-constrained `MachineWebAuthority`.
    pub fn space_summary(&self) -> Option<SpaceSummary> {
        // Sync any newly adopted roster proof chain and MachineWebAuthority from
        // PeerRuntime into durable journal state so joined members survive restarts.
        let rt = self.current_runtime();
        self.sync_runtime_state(&rt);

        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let own_id = guard.machine_key.key_id();
        let has_web_root = guard.web_root.is_some()
            || (guard.web_root_cert_pem.is_some() && guard.machine_authority.is_some());
        if let Some(current) = guard.store.current() {
            let local_machine_name = current
                .body
                .members
                .iter()
                .find(|m| m.key_id == own_id)
                .map(|m| m.name.clone())
                .unwrap_or_else(|| guard.local_name.clone());
            let web_authority_domain = if guard.web_root.is_some() {
                let label = sanitize_dns_label(&local_machine_name);
                (!label.is_empty()).then(|| format!("{label}.{}", current.body.suffix))
            } else {
                guard
                    .machine_authority
                    .as_ref()
                    .map(|a| a.machine_domain.clone())
            };
            return Some(SpaceSummary {
                space_name: current.body.space_name.clone(),
                suffix: current.body.suffix.clone(),
                local_machine_name,
                has_web_root,
                web_authority_domain,
            });
        }
        let local_name = guard.local_name.clone();
        let web_authority_domain = guard
            .machine_authority
            .as_ref()
            .map(|a| a.machine_domain.clone());
        drop(guard);
        let (space_name, suffix, member_name) = rt.active_space_meta()?;
        Some(SpaceSummary {
            space_name,
            suffix,
            local_machine_name: member_name.unwrap_or(local_name),
            has_web_root,
            web_authority_domain,
        })
    }

    /// Issues a TLS leaf certificate for `dns_names` under `<machine_name>.<suffix>`.
    ///
    /// On a founding keeper this derives from `WebRootBundle`; on a joined member it
    /// signs directly from the peer's own name-constrained `MachineWebAuthority`,
    /// refusing to sign if the authority's permitted domain does not yet match
    /// `<machine_name>.<suffix>` (e.g. during an in-flight rename re-issuance).
    pub fn issue_member_leaf(
        &self,
        machine_name: &str,
        dns_names: &[String],
        validity_days: u32,
    ) -> Result<LeafCertificate, CertmeshError> {
        let (bundle, machine_auth, suffix) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let suffix = guard.store.current().map(|r| r.body.suffix.clone());
            (
                guard.web_root.clone().filter(|_| {
                    guard.store.is_listed(guard.store.own_key_id())
                        && guard
                            .store
                            .current()
                            .and_then(|r| r.body.member(guard.store.own_key_id()))
                            .is_some_and(|m| m.has_duty(Duty::Keeper))
                }),
                guard.machine_authority.clone(),
                suffix,
            )
        };
        if let Some(bundle) = bundle {
            let authority = web::issue_machine_authority(
                &bundle,
                &sanitize_dns_label(machine_name),
                validity_days,
            )
            .map_err(web_err)?;
            return web::issue_leaf_cert(&authority, dns_names, validity_days).map_err(web_err);
        }
        if let Some(authority) = machine_auth {
            let label = sanitize_dns_label(machine_name);
            if let Some(suffix) = suffix
                && !label.is_empty()
            {
                let expected_domain = format!("{label}.{suffix}");
                if !authority
                    .machine_domain
                    .eq_ignore_ascii_case(&expected_domain)
                {
                    return Err(CertmeshError::Invalid(format!(
                        "awaiting name-constrained machine web authority for `{expected_domain}` (currently `{}`)",
                        authority.machine_domain
                    )));
                }
            }
            return web::issue_leaf_cert(&authority, dns_names, validity_days).map_err(web_err);
        }
        Err(CertmeshError::NotFounded)
    }

    /// Updates this node's live LAN onboarding policy (mode, network safety, window expiry).
    pub fn set_onboarding_policy(&self, policy: OnboardingPolicy) {
        let mut guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let closed = !policy.home_safe
            || (policy.mode == OnboardingMode::Timed
                && policy.window_expires_at_ms <= self.kernel.now_ms());
        guard.onboarding = policy;
        if closed {
            guard.active_invite = None;
            drop(guard);
            self.current_runtime().set_active_invite(None);
        }
    }

    /// Returns this node's current LAN onboarding policy.
    pub fn onboarding_policy(&self) -> OnboardingPolicy {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .onboarding
            .clone()
    }

    /// Returns the local host's configured display name.
    pub fn local_name(&self) -> String {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .local_name
            .clone()
    }

    /// Returns persisted trusted home network fingerprints.
    pub fn trusted_networks(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .trusted_networks
            .clone()
    }

    /// Persists a network gateway fingerprint as a trusted home LAN.
    pub fn trust_network_fingerprint(&self, fingerprint: String) -> Result<(), CertmeshError> {
        let fp = fingerprint.trim().to_owned();
        if fp.is_empty() {
            return Ok(());
        }
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if !guard.trusted_networks.contains(&fp) {
            guard.trusted_networks.push(fp);
            self.persist_locked(&guard)?;
            *live = guard;
        }
        Ok(())
    }

    /// Returns pending LAN invite offers awaiting local operator confirmation (`ask` mode).
    pub fn incoming_invites(&self) -> Vec<IncomingInviteRow> {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .incoming_invites
            .values()
            .cloned()
            .collect()
    }

    /// Accepts a pending LAN invite offer on an `ask`-mode workstation and knocks the keeper.
    pub async fn accept_incoming_invite(
        &self,
        offer_id: &str,
    ) -> Result<JoinSpaceResponse, CertmeshError> {
        let offer = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard.incoming_invites.remove(offer_id).ok_or_else(|| {
                CertmeshError::Invalid(format!("unknown invite offer `{offer_id}`"))
            })?
        };
        self.join_and_knock(JoinSpaceRequest {
            join_string: offer.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
    }

    /// Dismisses a pending LAN invite offer on an `ask`-mode workstation.
    pub fn ignore_incoming_invite(&self, offer_id: &str) -> bool {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .incoming_invites
            .remove(offer_id)
            .is_some()
    }

    /// One-click fleet onboarding (Keeper side): opens an invite, delivers `InviteOffer`s
    /// to all selected `targets` concurrently, batch-admits every auto-accepted knock in one
    /// signed roster, and syncs each admitted peer so it promotes to `Joined` and receives
    /// its name-constrained `MachineWebAuthority` + Web Root CA immediately.
    pub async fn invite_and_admit_fleet(
        &self,
        targets: Vec<SocketAddr>,
        keeper_hints: Vec<String>,
    ) -> Result<InviteFleetResponse, CertmeshError> {
        if targets.is_empty() {
            return Err(CertmeshError::Invalid("no target machines selected".into()));
        }
        let summary = self
            .work(|node| node.space_summary().ok_or(CertmeshError::NotFounded))
            .await?;
        let invite = self.open_invite(keeper_hints)?;
        let offer = IncomingInviteOffer {
            join_string: invite.join_string,
            space_name: summary.space_name,
            suffix: summary.suffix,
            keeper_name: summary.local_machine_name,
        };

        let mut handles = Vec::with_capacity(targets.len());
        for target in targets {
            let offer_clone = offer.clone();
            handles.push(tokio::spawn(async move {
                (
                    target,
                    PeerRuntime::send_invite_offer(target, offer_clone).await,
                )
            }));
        }

        let mut accepted_targets: Vec<(SocketAddr, JoinRequest)> = Vec::new();
        let mut awaiting_confirmation = Vec::new();
        let mut declined = Vec::new();

        for handle in handles {
            let Ok((target, res)) = handle.await else {
                continue;
            };
            match res {
                Ok(reply) if reply.accepted => {
                    if let Some(req) = reply.request {
                        accepted_targets.push((target, req));
                    } else {
                        declined.push(format!("{target}: accepted without JoinRequest"));
                    }
                }
                Ok(reply) if reply.pending_confirmation => {
                    awaiting_confirmation.push(target.to_string());
                }
                Ok(reply) => {
                    let why = reply.reason.unwrap_or_else(|| "declined invite".to_owned());
                    declined.push(format!("{target}: {why}"));
                }
                Err(err) => {
                    declined.push(format!("{target}: {err}"));
                }
            }
        }

        let mut admitted_names = Vec::new();
        let (mut epoch, mut number) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard
                .store
                .current()
                .map(|r| (r.body.epoch, r.body.number))
                .unwrap_or((0, 0))
        };

        if !accepted_targets.is_empty() {
            let (accepted_targets, request_ids, names) = self
                .work(move |node| {
                    let mut admitted_names = Vec::new();
                    let now_ms = node.kernel.now_ms();
                    let request_ids: Vec<String> = {
                        let mut guard = node
                            .state
                            .lock()
                            .expect("certmesh node state lock poisoned");
                        let pin = guard
                            .store
                            .pin()
                            .cloned()
                            .ok_or(CertmeshError::NotFounded)?;
                        let mut ids = Vec::new();
                        for (_, req) in &accepted_targets {
                            let rid = req.request_id.clone();
                            let name = req.requested_name.clone();
                            node.ingest_tcp_knocks_locked(
                                &mut guard,
                                &pin,
                                vec![req.clone()],
                                now_ms,
                            )?;
                            if guard.pending_knocks.contains_key(&rid) {
                                ids.push(rid);
                                admitted_names.push(name);
                            }
                        }
                        ids
                    };

                    Ok((accepted_targets, request_ids, admitted_names))
                })
                .await?;
            admitted_names.extend(names);
            if !request_ids.is_empty() {
                let batch = self
                    .work(move |node| node.admit_batch(AdmitBatchRequest { request_ids }))
                    .await?;
                epoch = batch.epoch;
                number = batch.number;

                // Push the signed roster & MachineWebAuthority to every admitted peer right away.
                let mut sync_tasks = Vec::with_capacity(accepted_targets.len());
                for (target, _) in accepted_targets {
                    let rt = self.current_runtime();
                    sync_tasks.push(tokio::spawn(async move {
                        let _ = rt.dial_peer(target, None).await;
                    }));
                }
                for t in sync_tasks {
                    let _ = t.await;
                }
                self.nudge_peer_sync();
            }
        }

        Ok(InviteFleetResponse {
            admitted: admitted_names,
            awaiting_confirmation,
            declined,
            epoch,
            number,
        })
    }

    /// Returns the local node's current Keeper/Operator governance and delegation state.
    pub fn governance_status(&self) -> GovernanceStatus {
        let rt = self.current_runtime();
        self.sync_runtime_state(&rt);
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let own_id = guard.machine_key.key_id();
        let is_keeper = guard
            .store
            .current()
            .and_then(|r| r.body.member(&own_id))
            .is_some_and(|m| m.duties.contains(&Duty::Keeper));
        GovernanceStatus {
            has_operator_key: guard.operator_key.is_some(),
            is_keeper,
            has_web_root: guard.web_root.is_some(),
            delegated_to: guard.delegated_to.clone(),
            delegated_from: guard.delegated_from.clone(),
            pending_renames: guard.pending_renames.values().cloned().collect(),
        }
    }

    /// Promotes or demotes a member's `Duty::Keeper` status, signs `number + 1`,
    /// broadcasts the updated roster over live links, and streams the space's
    /// `WebRootBundle` to newly promoted co-keepers.
    pub fn set_member_keeper_duty(
        &self,
        machine_key_id: &str,
        keeper: bool,
    ) -> Result<DutyChangeResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let target = MachineKeyId(machine_key_id.to_owned());
        let (signed, response, machines, attention, web_root) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let mut next_body = current.body.clone();
            let member = next_body
                .members
                .iter_mut()
                .find(|m| m.key_id == target)
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!("member `{}` not found", target.0))
                })?;
            let machine_name = member.name.clone();
            let currently_keeper = member.duties.contains(&Duty::Keeper);
            if currently_keeper == keeper {
                return Ok(DutyChangeResponse {
                    machine_key_id: target.0,
                    machine_name,
                    is_keeper: keeper,
                    epoch: current.body.epoch,
                    number: current.body.number,
                });
            }

            if keeper {
                member.duties.push(Duty::Keeper);
            } else {
                let keeper_count = current
                    .body
                    .members
                    .iter()
                    .filter(|m| m.duties.contains(&Duty::Keeper))
                    .count();
                if keeper_count <= 1 {
                    return Err(CertmeshError::Invalid(
                        "cannot demote the last remaining Keeper; promote another machine first"
                            .into(),
                    ));
                }
                member.duties.retain(|d| *d != Duty::Keeper);
            }

            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed.clone())?;
            self.persist_locked(&guard)?;
            *live = guard;
            let guard = live;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let resp = DutyChangeResponse {
                machine_key_id: target.0,
                machine_name,
                is_keeper: keeper,
                epoch,
                number,
            };
            (signed, resp, machines, attention, guard.web_root.clone())
        };

        let rt = self.current_runtime();
        if let Some(bundle) = web_root {
            rt.set_web_root_bundle(Some(bundle));
        }
        rt.apply_local_roster(signed)?;
        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            if response.is_keeper {
                "certmesh.keeper_promoted"
            } else {
                "certmesh.keeper_demoted"
            },
            response.machine_name.clone(),
            format!(
                "{} `{}` as Keeper in roster #{}.{}",
                if response.is_keeper {
                    "Promoted"
                } else {
                    "Stepped down"
                },
                response.machine_name,
                response.epoch,
                response.number
            ),
        );
        self.nudge_peer_sync();
        Ok(response)
    }

    /// Cleanly delegates active Operator authority (plus Keeper duty & Web Root bundle)
    /// to another joined member over a mutually-authenticated ML-DSA-65 link.
    ///
    /// This machine clears its local operator key only
    /// after the target persists the key and confirms with `OperatorTransferAck`.
    pub async fn delegate_operator(
        &self,
        target_key_id: &str,
        explicit_addr: Option<SocketAddr>,
    ) -> Result<DelegateOperatorResponse, CertmeshError> {
        let target = MachineKeyId(target_key_id.to_owned());
        if target == self.local_key_id() {
            return Err(CertmeshError::Invalid(
                "this machine already holds Operator authority".into(),
            ));
        }

        // Ensure target holds Duty::Keeper first so it can operate fully if this machine sleeps.
        let id = target_key_id.to_owned();
        let duty_res = self
            .work(move |node| node.set_member_keeper_duty(&id, true))
            .await?;

        let target_addr = match explicit_addr {
            Some(addr) => addr,
            None => self.resolve_peer_socket_addr(&target).ok_or_else(|| {
                CertmeshError::Invalid(format!(
                    "no live address known for `{}` â€” sync peer first or pass target_addr",
                    duty_res.machine_name
                ))
            })?,
        };

        let (op_pkcs8_b64, web_root, sent_id) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;
            let pkcs8 = op_key.to_pkcs8()?;
            (
                zeroize::Zeroizing::new(BASE64.encode(pkcs8.as_slice())),
                guard.web_root.clone(),
                op_key.key_id(),
            )
        };

        let rt = self.current_runtime();
        let outcome = rt
            .send_operator_transfer(target_addr, &target, op_pkcs8_b64, web_root)
            .await
            .map_err(transport_err)?;
        if !outcome.accepted {
            return Err(CertmeshError::Invalid(
                outcome
                    .reason
                    .unwrap_or_else(|| "target rejected operator delegation".into()),
            ));
        }

        let delegated_info = DelegatedPeerInfo {
            key_id: target.0,
            name: duty_res.machine_name.clone(),
            address: target_addr.to_string(),
        };
        let info = delegated_info.clone();
        self.work(move |node| {
            {
                let mut live = node
                    .state
                    .lock()
                    .expect("certmesh node state lock poisoned");
                let mut guard = live.clone();
                if guard.operator_key.as_ref().map(|k| k.key_id()) != Some(sent_id) {
                    return Err(CertmeshError::Invalid(
                        "operator changed during delegation".into(),
                    ));
                }
                guard.operator_key = None;
                guard.delegated_to = Some(info);
                node.persist_locked(&guard)?;
                *live = guard;
            }

            Ok(())
        })
        .await?;
        // Keep the live ML-DSA-65 peer link green immediately after the transfer RPC.
        let _ = rt.dial_peer(target_addr, None).await;
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_delegated",
            delegated_info.name.clone(),
            format!(
                "Delegated Operator authority to `{}` ({})",
                delegated_info.name, delegated_info.address
            ),
        );

        Ok(DelegateOperatorResponse {
            delegated_to: delegated_info,
            epoch: duty_res.epoch,
            number: duty_res.number,
        })
    }

    /// Gracefully reclaims Operator authority back from the machine it was delegated to
    /// over a mutually-authenticated ML-DSA-65 link (no recovery words required while online).
    pub async fn reclaim_operator(
        &self,
        explicit_addr: Option<SocketAddr>,
    ) -> Result<ReclaimOperatorResponse, CertmeshError> {
        let (target_addr, target_label, expected_peer_id) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if guard.operator_key.is_some() && guard.delegated_to.is_none() {
                return Ok(ReclaimOperatorResponse {
                    reclaimed_from: "local".into(),
                    has_operator_key: true,
                });
            }
            let delegate = guard.delegated_to.as_ref().ok_or_else(|| {
                CertmeshError::Invalid("no recorded delegate identity, use recovery".into())
            })?;
            let addr = match explicit_addr {
                Some(addr) => addr,
                None => delegate
                    .address
                    .parse()
                    .map_err(|_| CertmeshError::Invalid("invalid delegate address".into()))?,
            };
            (
                addr,
                delegate.name.clone(),
                MachineKeyId(delegate.key_id.clone()),
            )
        };
        let rt = self.current_runtime();
        let outcome = rt
            .request_operator_reclaim(target_addr, &expected_peer_id)
            .await
            .map_err(transport_err)?;
        if !outcome.accepted {
            return Err(CertmeshError::Invalid(outcome.reason.unwrap_or_else(
                || "delegated machine refused operator reclaim".into(),
            )));
        }

        self.work(move |node| {
            {
                let mut live = node
                    .state
                    .lock()
                    .expect("certmesh node state lock poisoned");
                if live.operator_key.is_none()
                    || live.delegated_to.as_ref().map(|d| &d.key_id) != Some(&expected_peer_id.0)
                {
                    return Err(CertmeshError::Invalid(
                        "delegation changed during reclaim".into(),
                    ));
                }
                let mut next = live.clone();
                next.delegated_to = None;
                node.persist_locked(&next)?;
                *live = next;
            }
            Ok(())
        })
        .await?;
        let _ = rt.dial_peer(target_addr, None).await;
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_reclaimed",
            target_label.clone(),
            format!("Reclaimed Operator authority from `{target_label}`"),
        );

        Ok(ReclaimOperatorResponse {
            reclaimed_from: target_label,
            has_operator_key: true,
        })
    }

    /// Emergency / Calm Recovery (ADR-048): unlocks the offline recovery authority from
    /// an encrypted Recovery QR token (`koi-recovery:v1-enc:...`), compact vault token,
    /// or 24-word sheet, starts `epoch + 1` with a fresh `operator_key` on this machine,
    /// ensures this machine holds `Duty::Keeper`, and broadcasts the new epoch across the mesh.
    pub fn recover_space(
        &self,
        req: RecoverSpaceRequest,
    ) -> Result<RecoverSpaceResponse, CertmeshError> {
        let recovery_input = zeroize::Zeroizing::new(req.recovery_input);
        let passphrase = req.passphrase.map(zeroize::Zeroizing::new);
        let sheet = koi_roster::decode_recovery_input(
            &recovery_input,
            passphrase.as_ref().map(|p| p.as_str()),
        )
        .map_err(|e| CertmeshError::Invalid(e.to_string()))?;
        let recovery_key = sheet.derive_recovery_key()?;
        let now_ms = self.kernel.now_ms();

        let (signed, resp, machines, attention, web_root) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;

            if recovery_key.key_id() != current.body.recovery_key_id {
                return Err(CertmeshError::Invalid(
                    "recovery key does not match this space's recovery authority".into(),
                ));
            }

            let new_operator_key = KeyPair::generate()?;
            let own_id = guard.machine_key.key_id();
            let own_pub = guard.machine_key.public_key().clone();
            let local_name = guard.local_name.clone();

            let mut next_body = current.body.clone();
            if next_body.web_root_sha256.is_none()
                && let Some(pem) = guard.pinned_root()
            {
                web::check_commitment(&current.body, pem).map_err(web_err)?;
                next_body.web_root_sha256 = Some(crate::web_pki::sha256_hex(pem.as_bytes()));
            }
            // Only the recovering machine may be reinstated from local credentials.
            // Discard entries a rogue operator re-listed without recovery approval.
            next_body
                .members
                .retain(|m| !guard.store.remembered_removals().contains(&m.key_id));
            next_body.epoch += 1;
            next_body.number = current.body.number + 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.operator_key_id = new_operator_key.key_id();
            next_body.operator_public_key = new_operator_key.public_key().clone();
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();

            // Ensure this recovering machine is an active Keeper member.
            if let Some(local_member) = next_body.members.iter_mut().find(|m| m.key_id == own_id) {
                if !local_member.duties.contains(&Duty::Keeper) {
                    local_member.duties.push(Duty::Keeper);
                }
            } else {
                next_body.members.push(MemberEntry {
                    key_id: own_id.clone(),
                    public_key: own_pub,
                    name: local_name,
                    duties: vec![Duty::Keeper, Duty::LanNames],
                    evidence: AdmissionEvidence::Recovery,
                    admitted_at_ms: now_ms,
                });
            }

            // Carry every locally remembered removal across recovery, even
            // if a rogue operator omitted it from the most recent body.
            let mut removed = guard.store.remembered_removals().clone();
            let mut restored_count = 0;
            for raw in &req.restore_removed_keys {
                let target = MachineKeyId(raw.trim().to_owned());
                if !removed.remove(&target) {
                    return Err(CertmeshError::Invalid(
                        "key is not currently removed".into(),
                    ));
                }
                // Listed keys require an explicit restoration. Unlisted keys
                // become eligible to rejoin through recovery epoch pruning.
                if next_body.member(&target).is_some() && !next_body.restored_keys.contains(&target)
                {
                    next_body.restored_keys.push(target);
                }
                restored_count += 1;
            }
            if removed.remove(&own_id) && !next_body.restored_keys.contains(&own_id) {
                next_body.restored_keys.push(own_id);
            }
            next_body.removed_keys = removed.into_iter().collect();

            let signed = SignedRoster::sign(next_body, &recovery_key, None)?;
            let space_name = signed.body.space_name.clone();
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            let operator_key_id = signed.body.operator_key_id.0.clone();

            guard.store.apply_roster(signed.clone())?;
            let active_keys = guard.store.active_member_keys();
            guard.links.sync_roster(&active_keys);
            guard.store.confirm_recovery_sheet();
            guard.operator_key = Some(Arc::new(new_operator_key));
            guard.delegated_to = None;
            guard.delegated_from = None;
            self.persist_locked(&guard)?;
            *live = guard;
            let guard = live;

            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let resp = RecoverSpaceResponse {
                space_name,
                epoch,
                number,
                operator_key_id,
                restored_count,
            };
            (signed, resp, machines, attention, guard.web_root.clone())
        };

        let rt = self.current_runtime();
        if let Some(bundle) = web_root {
            rt.set_web_root_bundle(Some(bundle));
        }
        rt.apply_local_roster(signed)?;
        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.space_recovered",
            resp.space_name.clone(),
            format!(
                "Calm Recovery completed for `{}`: rotated Operator key in epoch {} #{}",
                resp.space_name, resp.epoch, resp.number
            ),
        );
        self.nudge_peer_sync();
        Ok(resp)
    }

    fn resolve_peer_socket_addr(&self, peer_key: &MachineKeyId) -> Option<SocketAddr> {
        self.kernel
            .store()
            .links
            .snapshot()
            .rows
            .iter()
            .find(|l| l.peer_key_id == peer_key.0)
            .and_then(|l| l.address.parse::<SocketAddr>().ok())
    }

    /// Called under the peer state lock. Never acquire that lock from here.
    /// A local roster transaction may already have committed a newer version.
    pub(super) fn commit_runtime_store(
        &self,
        runtime: &PeerRuntime,
        before: &MeshStore,
        next: &MeshStore,
    ) -> Result<(), CertmeshError> {
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if !std::ptr::eq(Arc::as_ptr(&self.current_runtime()), runtime)
            || live.store.current().map(|r| &r.hash) != before.current().map(|r| &r.hash)
            || live.store.pin() != before.pin()
        {
            return Err(CertmeshError::Invalid("runtime was superseded".into()));
        }
        let mut candidate = live.clone();
        if let (Some(roster), Some(root)) = (next.current(), live.pinned_root()) {
            web::check_commitment(&roster.body, root).map_err(web_err)?;
        }
        candidate.store = next.clone();
        candidate.links.sync_roster(&next.active_member_keys());
        let own = candidate.machine_key.key_id();
        if next.is_listed(&own)
            && let Some(member) = next.current().and_then(|r| r.body.member(&own))
        {
            candidate.active_join_request = None;
            candidate.local_name = member.name.clone();
        }
        self.persist_locked(&candidate)?;
        *live = candidate;
        Ok(())
    }

    fn sync_runtime_state(&self, rt: &PeerRuntime) {
        {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if !std::ptr::eq(Arc::as_ptr(&self.current_runtime()), rt) {
                return;
            }
            let mut guard = live.clone();
            let mut dirty = false;
            // Persist newly proven peer addresses while avoiding overwriting a known
            // listening port (`:5642`) with a transient inbound client ephemeral port.
            let default_peer_port = if self.peer_addr.port() == 0 {
                5642
            } else {
                self.peer_addr.port()
            };
            let live_links = self.kernel.store().links.snapshot();
            for link in &live_links.rows {
                if link.state == "joined"
                    && let Ok(sock) = link.address.parse::<SocketAddr>()
                {
                    let candidate = if sock.ip().is_loopback() {
                        // Preserve exact ephemeral ports in loopback tests.
                        sock
                    } else if sock.port() == default_peer_port {
                        sock
                    } else if let Some(existing) = guard
                        .peer_addrs
                        .get(&link.peer_key_id)
                        .and_then(|s| s.parse::<SocketAddr>().ok())
                        && existing.ip() == sock.ip()
                    {
                        // Keep the already-known listening port on the same LAN IP.
                        existing
                    } else {
                        // Normalize transient inbound client ports to the peer door port.
                        SocketAddr::new(sock.ip(), default_peer_port)
                    };
                    let cand_str = candidate.to_string();
                    if guard.peer_addrs.get(&link.peer_key_id).map(String::as_str)
                        != Some(cand_str.as_str())
                    {
                        guard.peer_addrs.insert(link.peer_key_id.clone(), cand_str);
                        dirty = true;
                    }
                }
            }

            if dirty {
                if let Err(error) = self.persist_locked(&guard) {
                    tracing::warn!(%error,"failed to save peer state");
                    return;
                }
                *live = guard;
            }
        }
    }

    fn record_outbound_peer_addr(&self, _rt: &PeerRuntime, peer_addr: SocketAddr) {
        let live_links = self.kernel.store().links.snapshot();
        let addr_str = peer_addr.to_string();
        if let Some(link) = live_links
            .rows
            .iter()
            .find(|l| l.state == "joined" && l.address == addr_str)
        {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            if guard.peer_addrs.get(&link.peer_key_id).map(String::as_str)
                != Some(addr_str.as_str())
            {
                guard.peer_addrs.insert(link.peer_key_id.clone(), addr_str);
                if let Err(error) = self.persist_locked(&guard) {
                    tracing::warn!(%error,"failed to save peer state");
                    return;
                }
                *live = guard;
            }
        }
    }

    /// Wakes the background peer convergence loop to redial unjoined peers and
    /// fan out newly signed rosters immediately.
    pub fn nudge_peer_sync(&self) {
        self.sync_notify.notify_one();
    }

    fn collect_redial_targets(&self) -> (Vec<SocketAddr>, Option<JoinRequest>) {
        let live_links = self.kernel.store().links.snapshot();
        let joined_keys: BTreeSet<String> = live_links
            .rows
            .iter()
            .filter(|l| l.state == "joined")
            .map(|l| l.peer_key_id.clone())
            .collect();

        // Discover current LAN IPs for roster members from `_koi-route._tcp` mDNS
        // offers (`koi--<machine>`) as a DHCP-resilient fallback when no persisted
        // peer address exists yet.
        let mut mdns_peer_ip: BTreeMap<String, IpAddr> = BTreeMap::new();
        let offers = self.kernel.store().offers.snapshot();
        for offer in &offers.rows {
            let Some((_, label, ip)) = crate::kernel::discovery::route_hint(offer) else {
                continue;
            };
            let replace = match mdns_peer_ip.get(&label) {
                None => true,
                Some(existing) => existing.is_ipv6() && ip.is_ipv4(),
            };
            if replace {
                mdns_peer_ip.insert(label, ip);
            }
        }

        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if guard.store.pin().is_none() {
            return (Vec::new(), None);
        }
        let own_id = guard.machine_key.key_id();
        let mut addrs: Vec<SocketAddr> = Vec::new();
        let mut seen: BTreeSet<SocketAddr> = BTreeSet::new();
        let mut push_addr = |addr: SocketAddr| {
            if addr != self.peer_addr && seen.insert(addr) {
                addrs.push(addr);
            }
        };

        let pending_join = if let Some(current) = guard.store.current() {
            let default_peer_port = if self.peer_addr.port() == 0 {
                5642
            } else {
                self.peer_addr.port()
            };
            for m in &current.body.members {
                if m.key_id == own_id || joined_keys.contains(&m.key_id.0) {
                    continue;
                }
                if let Some(raw) = guard.peer_addrs.get(&m.key_id.0)
                    && let Ok(addr) = raw.parse::<SocketAddr>()
                {
                    push_addr(addr);
                    continue;
                }
                let label = sanitize_dns_label(&m.name);
                if let Some(&ip) = mdns_peer_ip.get(&label) {
                    push_addr(SocketAddr::new(ip, default_peer_port));
                }
            }
            // If no peer is joined yet, also try persisted keeper hints.
            if joined_keys.is_empty() {
                for hint in &guard.keeper_hints {
                    if let Ok(addr) = hint.parse::<SocketAddr>() {
                        push_addr(addr);
                    }
                }
            }
            None
        } else {
            for hint in &guard.keeper_hints {
                if let Ok(addr) = hint.parse::<SocketAddr>() {
                    push_addr(addr);
                }
            }
            guard.active_join_request.clone()
        };

        (addrs, pending_join)
    }

    fn spawn_startup_reconnect(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let notify = Arc::clone(&self.sync_notify);
        let mut shutdown_rx = self.front_shutdown_tx.subscribe();
        tokio::spawn(async move {
            // Brief startup settle so local listeners & initial mDNS sweep warm up.
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(350)) => {}
                _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => return,
            }

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let Some(node) = weak.upgrade() else {
                    break;
                };
                let (targets, join_req) = node.collect_redial_targets();
                if !targets.is_empty() {
                    let rt = node.current_runtime();
                    let mut dials = Vec::with_capacity(targets.len());
                    for addr in targets {
                        let rt_c = Arc::clone(&rt);
                        let jr_c = join_req.clone();
                        dials.push(tokio::spawn(async move {
                            let res = tokio::time::timeout(
                                std::time::Duration::from_secs(3),
                                rt_c.dial_peer(addr, jr_c),
                            )
                            .await;
                            matches!(res, Ok(Ok(DialOutcome::Joined)))
                        }));
                    }
                    let mut any_joined = false;
                    for d in dials {
                        if matches!(d.await, Ok(true)) {
                            any_joined = true;
                        }
                    }
                    if any_joined && let Err(error) = node.sync_after_dial(&rt, None).await {
                        tracing::warn!(%error,"could not synchronize peer state");
                    }
                }
                let pending_rename = node
                    .state
                    .lock()
                    .expect("certmesh node state lock poisoned")
                    .pending_os_rename
                    .clone();
                if let Some(new_host) = pending_rename {
                    let _ = node.reconcile_os_hostname(&new_host).await;
                }
                drop(node);

                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
                    _ = notify.notified() => {
                        // Coalesce burst mutations briefly before dialing.
                        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(20)) => {}
                }
            }
        });
    }

    pub(super) fn commit_authority(
        &self,
        runtime: &PeerRuntime,
        store: &MeshStore,
        offer: &Offer,
    ) -> Result<(), CertmeshError> {
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if !std::ptr::eq(Arc::as_ptr(&self.current_runtime()), runtime)
            || store.current().map(|r| &r.hash) != live.store.current().map(|r| &r.hash)
        {
            return Err(CertmeshError::Invalid("superseded web authority".into()));
        }
        web::check_root(live.pinned_root(), offer.root()).map_err(web_err)?;
        let mut next = live.clone();
        match offer {
            Offer::Keeper(bundle) => next.web_root = Some(bundle.clone()),
            Offer::Machine(root, authority) => {
                next.web_root_cert_pem = Some(root.clone());
                next.machine_authority = Some(authority.clone());
            }
        }
        self.persist_locked(&next)?;
        *live = next;
        self.web_cert_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
        Ok(())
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

        let weak_xfer = Arc::downgrade(self);
        let weak_reclaim = Arc::downgrade(self);
        rt.set_operator_handlers(
            Some(Arc::new(move |peer_id, op_b64, web_root| {
                match weak_xfer.upgrade() {
                    Some(node) => node.handle_incoming_operator_transfer(peer_id, op_b64, web_root),
                    None => OperatorTransferOutcome {
                        accepted: false,
                        reason: Some("node shutting down".into()),
                    },
                }
            })),
            Some(Arc::new(move |peer_id| match weak_reclaim.upgrade() {
                Some(node) => node.handle_incoming_operator_reclaim(peer_id),
                None => OperatorReclaimOutcome {
                    accepted: false,
                    operator_key_pkcs8_b64: None,
                    web_root: None,
                    reason: Some("node shutting down".into()),
                },
            })),
        );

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

    fn handle_incoming_rename_request(
        &self,
        peer_key_id: MachineKeyId,
        new_name: String,
    ) -> RenameRequestOutcome {
        let trimmed = new_name.trim().to_owned();
        let new_label = sanitize_dns_label(&trimmed);
        if trimmed.is_empty() || new_label.is_empty() {
            return RenameRequestOutcome {
                accepted: false,
                pending: false,
                reason: Some(
                    "new machine name must contain at least one DNS-safe character".into(),
                ),
            };
        }

        let now_ms = self.kernel.now_ms();
        let (mode, current_name, collision) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if guard.operator_key.is_none() {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("this machine does not hold active Operator authority".into()),
                };
            }
            let Some(current) = guard.store.current() else {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("no active roster".into()),
                };
            };
            let Some(member) = current.body.member(&peer_key_id) else {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("requester is not an active member".into()),
                };
            };
            let collision = current
                .body
                .members
                .iter()
                .find(|m| m.key_id != peer_key_id && sanitize_dns_label(&m.name) == new_label)
                .map(|m| m.name.clone());
            (current.body.mode, member.name.clone(), collision)
        };

        if let Some(conflict) = collision {
            return RenameRequestOutcome {
                accepted: false,
                pending: false,
                reason: Some(format!(
                    "machine name `{trimmed}` collides with existing member `{conflict}`"
                )),
            };
        }

        if current_name == trimmed {
            return RenameRequestOutcome {
                accepted: true,
                pending: false,
                reason: None,
            };
        }

        if mode == RosterMode::Automatic {
            return match self.rename_member(RenameMemberRequest {
                machine_key_id: peer_key_id.0,
                new_name: trimmed,
            }) {
                Ok(_) => RenameRequestOutcome {
                    accepted: true,
                    pending: false,
                    reason: None,
                },
                Err(err) => RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some(err.to_string()),
                },
            };
        }

        {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard.pending_renames.insert(
                peer_key_id.0.clone(),
                PendingRenameRow {
                    machine_key_id: peer_key_id.0,
                    current_name: current_name.clone(),
                    requested_name: trimmed.clone(),
                    requested_at_ms: now_ms,
                },
            );
        }
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.rename_requested",
            trimmed.clone(),
            format!("`{current_name}` reported hostname change to `{trimmed}` (awaiting approval)"),
        );
        RenameRequestOutcome {
            accepted: false,
            pending: true,
            reason: Some("manual space requires operator approval to commit rename".into()),
        }
    }

    fn handle_incoming_operator_transfer(
        &self,
        sender_key_id: MachineKeyId,
        operator_key_pkcs8_b64: zeroize::Zeroizing<String>,
        web_root: Option<WebRootBundle>,
    ) -> OperatorTransferOutcome {
        // Ensure we have the latest roster synced from PeerRuntime before validating.
        let rt = self.current_runtime();
        self.sync_runtime_state(&rt);

        let Ok(pkcs8) = BASE64
            .decode(operator_key_pkcs8_b64.as_bytes())
            .map(zeroize::Zeroizing::new)
        else {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("invalid operator key base64".into()),
            };
        };
        let Ok(op_key) = KeyPair::from_pkcs8(&pkcs8) else {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("invalid ML-DSA-65 operator key PKCS#8".into()),
            };
        };

        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        let Some(current) = guard.store.current() else {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("this machine has no adopted roster".into()),
            };
        };
        if !guard.store.is_listed(&sender_key_id)
            || !current
                .body
                .member(&sender_key_id)
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("sender is not an active member of this space".into()),
            };
        }
        if !guard.store.is_listed(guard.store.own_key_id())
            || !current
                .body
                .member(guard.store.own_key_id())
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("operator target has no keeper duty".into()),
            };
        }
        if op_key.key_id() != current.body.operator_key_id {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("operator key does not match current roster operator_key_id".into()),
            };
        }

        let sender_name = current
            .body
            .member(&sender_key_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| sender_key_id.0.clone());
        if let Some(bundle) = &web_root
            && guard.verify_bundle(bundle).is_err()
        {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("invalid keeper authority".into()),
            };
        }
        guard.operator_key = Some(Arc::new(op_key));
        if let Some(bundle) = web_root.clone() {
            guard.web_root = Some(bundle);
        }
        guard.delegated_from = Some(sender_key_id.0);
        guard.delegated_to = None;
        if let Err(err) = self.persist_locked(&guard) {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some(format!("failed to persist operator key: {err}")),
            };
        }
        *live = guard;
        drop(live);

        if let Some(bundle) = web_root {
            rt.set_web_root_bundle(Some(bundle));
        }
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_received",
            sender_name.clone(),
            format!("Accepted delegated Operator authority from `{sender_name}`"),
        );
        OperatorTransferOutcome {
            accepted: true,
            reason: None,
        }
    }

    fn handle_incoming_operator_reclaim(
        &self,
        requester_key_id: MachineKeyId,
    ) -> OperatorReclaimOutcome {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if guard.delegated_from.as_deref() != Some(requester_key_id.0.as_str())
            || !guard.store.is_listed(&requester_key_id)
            || !guard
                .store
                .current()
                .and_then(|r| r.body.member(&requester_key_id))
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some(
                    "only the original delegating machine may gracefully reclaim Operator authority"
                        .into(),
                ),
            };
        }
        let Some(op_key) = guard.operator_key.as_ref().filter(|op| {
            guard
                .store
                .current()
                .is_some_and(|r| r.body.operator_key_id == op.key_id())
        }) else {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some("this machine no longer holds Operator authority".into()),
            };
        };
        let Ok(pkcs8) = op_key.to_pkcs8() else {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some("failed to export operator key".into()),
            };
        };
        let web_root = guard.web_root.clone();
        OperatorReclaimOutcome {
            accepted: true,
            operator_key_pkcs8_b64: Some(zeroize::Zeroizing::new(BASE64.encode(pkcs8.as_slice()))),
            web_root,
            reason: None,
        }
    }

    /// Journal a matching key before acknowledging receipt. Retain the remote
    /// identity until the holder confirms its own durable release.
    pub(super) fn accept_reclaimed(
        &self,
        peer: &MachineKeyId,
        encoded: zeroize::Zeroizing<String>,
        bundle: Option<WebRootBundle>,
    ) -> Result<(), CertmeshError> {
        let bytes = BASE64
            .decode(encoded.as_bytes())
            .map(zeroize::Zeroizing::new)
            .map_err(|_| CertmeshError::Invalid("invalid reclaimed key".into()))?;
        let key = KeyPair::from_pkcs8(&bytes)?;
        {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let current = live.store.current().ok_or(CertmeshError::NotFounded)?;
            if live.delegated_to.as_ref().map(|d| &d.key_id) != Some(&peer.0)
                || !live.store.is_listed(peer)
                || !current
                    .body
                    .member(peer)
                    .is_some_and(|m| m.has_duty(Duty::Keeper))
                || key.key_id() != current.body.operator_key_id
            {
                return Err(CertmeshError::Invalid(
                    "reclaim identity or authority changed".into(),
                ));
            }
            let mut next = live.clone();
            if let Some(bundle) = &bundle {
                next.verify_bundle(bundle)?;
                next.web_root = Some(bundle.clone());
            }
            next.operator_key = Some(Arc::new(key));
            self.persist_locked(&next)?;
            *live = next;
        }
        if let Some(bundle) = bundle {
            self.current_runtime().set_web_root_bundle(Some(bundle));
        }
        Ok(())
    }

    pub(super) fn finish_reclaim(
        &self,
        peer: &MachineKeyId,
        hash: &str,
    ) -> Result<(), CertmeshError> {
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if live.delegated_from.as_deref() != Some(&peer.0)
            || !live.store.is_listed(peer)
            || live.store.current().is_none_or(|r| r.hash != hash)
        {
            return Err(CertmeshError::Invalid(
                "reclaim state changed during acknowledgement".into(),
            ));
        }
        let mut next = live.clone();
        next.delegated_from = None;
        next.operator_key = None;
        self.persist_locked(&next)?;
        *live = next;
        drop(live);
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_returned",
            peer.0.clone(),
            "Released operator key after signed acknowledgement",
        );
        Ok(())
    }

    fn handle_incoming_invite_offer(&self, offer: IncomingInviteOffer) -> InviteOfferReply {
        let now_ms = self.kernel.now_ms();
        let parsed = match JoinString::decode(&offer.join_string) {
            Ok(j) => j,
            Err(err) => {
                return InviteOfferReply {
                    accepted: false,
                    pending_confirmation: false,
                    request: None,
                    reason: Some(format!("invalid join string: {err}")),
                };
            }
        };

        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if guard.store.pin().is_some() || guard.store.current().is_some() {
            return InviteOfferReply {
                accepted: false,
                pending_confirmation: false,
                request: None,
                reason: Some("already member of a space".into()),
            };
        }

        let policy = guard.onboarding.clone();
        if !policy.home_safe {
            return InviteOfferReply {
                accepted: false,
                pending_confirmation: false,
                request: None,
                reason: Some("public or away network â€” LAN onboarding paused".into()),
            };
        }

        let window_open = now_ms <= policy.window_expires_at_ms;
        let posture = crate::platform::network_posture::NetworkPosture {
            profile: crate::platform::network_posture::NetworkProfile::Private,
            gateway_ip: None,
            gateway_mac: None,
            fingerprint: None,
            is_home_safe: policy.home_safe,
            reason: String::new(),
        };

        let machine_name = guard.local_name.clone();
        let peer_hint = PeerAddress(self.peer_addr.to_string());
        let join_req = match JoinRequest::create(
            &parsed.pin,
            machine_name,
            &guard.machine_key,
            Some(peer_hint),
            now_ms,
            parsed.invite.as_ref(),
        ) {
            Ok(req) => req,
            Err(err) => {
                return InviteOfferReply {
                    accepted: false,
                    pending_confirmation: false,
                    request: None,
                    reason: Some(format!("failed to sign join request: {err}")),
                };
            }
        };

        if can_auto_accept_invite(policy.mode, &posture, window_open) {
            let own_id = guard.machine_key.key_id();
            let asking_store =
                MeshStore::asking(own_id, parsed.pin.clone(), parsed.checkpoint.clone());
            let new_rt = PeerRuntime::prepare(
                self.peer_addr,
                Arc::clone(&guard.machine_key),
                asking_store.clone(),
                Arc::clone(&self.kernel),
            );
            guard.store = asking_store;
            guard.keeper_hints = parsed.keeper_hints.iter().map(|h| h.0.clone()).collect();
            guard.active_join_request = Some(join_req.clone());
            guard.incoming_invites.clear();
            if self.persist_locked(&guard).is_err() {
                return InviteOfferReply {
                    accepted: false,
                    pending_confirmation: false,
                    request: None,
                    reason: Some("failed to save invitation".into()),
                };
            }
            *live = guard;
            drop(live);

            let old_rt = self.swap_runtime(new_rt);
            tokio::spawn(async move {
                old_rt.shutdown().await;
            });

            self.kernel.record_activity(
                "certmesh.invite_auto_accepted",
                offer.space_name.clone(),
                format!(
                    "Auto-accepted LAN invite from `{}` into `{}` ({})",
                    offer.keeper_name, offer.space_name, offer.suffix
                ),
            );
            return InviteOfferReply {
                accepted: true,
                pending_confirmation: false,
                request: Some(join_req),
                reason: None,
            };
        }

        // Ask mode (or expired timed window): queue clean local confirmation with 4-word phrase.
        let phrase = join_req
            .phrase()
            .map(|p| p.join(" "))
            .unwrap_or_else(|_| "unknown".to_owned());
        let offer_id = join_req.request_id.clone();
        super::admission::enqueue(
            &mut live.incoming_invites,
            offer_id.clone(),
            IncomingInviteRow {
                offer_id,
                space_name: offer.space_name.clone(),
                suffix: offer.suffix.clone(),
                keeper_name: offer.keeper_name.clone(),
                join_string: offer.join_string,
                phrase,
                received_at_ms: now_ms,
            },
            super::admission::MAX_INVITES,
            |item| item.received_at_ms,
        );
        self.kernel.record_activity(
            "certmesh.invite_received",
            offer.space_name.clone(),
            format!(
                "Received LAN invite from `{}` for `{}` ({}) â€” awaiting local confirmation",
                offer.keeper_name, offer.space_name, offer.suffix
            ),
        );
        InviteOfferReply {
            accepted: false,
            pending_confirmation: true,
            request: None,
            reason: Some("waiting for local operator confirmation".into()),
        }
    }

    /// Cleanly shuts down the TCP door listener, active forwarders, and `PeerRuntime`.
    pub async fn shutdown(&self) {
        let _ = self.front_shutdown_tx.send(true);

        let accept_handle = self
            .front_accept_handle
            .lock()
            .expect("front accept handle lock poisoned")
            .take();
        if let Some(handle) = accept_handle {
            let _ = handle.await;
        }

        let rt = self.current_runtime();
        rt.shutdown().await;

        let forward_handles = {
            let mut guard = self
                .forward_handles
                .lock()
                .expect("forward handles lock poisoned");
            std::mem::take(&mut *guard)
        };
        for handle in forward_handles {
            let _ = handle.await;
        }
    }

    pub(super) fn current_runtime(&self) -> Arc<PeerRuntime> {
        Arc::clone(&self.runtime.lock().expect("certmesh runtime lock poisoned"))
    }

    fn swap_runtime(&self, new_rt: Arc<PeerRuntime>) -> Arc<PeerRuntime> {
        if let Some(node) = self
            .self_weak
            .lock()
            .expect("self weak lock poisoned")
            .upgrade()
        {
            node.attach_handlers_to_runtime(&new_rt);
        }
        let mut guard = self.runtime.lock().expect("certmesh runtime lock poisoned");
        let old = std::mem::replace(&mut *guard, Arc::clone(&new_rt));
        drop(guard);
        new_rt.activate(Some(
            self.self_weak
                .lock()
                .expect("self weak lock poisoned")
                .clone(),
        ));
        old
    }

    fn persist_locked(&self, guard: &NodeState) -> Result<(), CertmeshError> {
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        let mk_pkcs8 = guard.machine_key.to_pkcs8()?;
        let op_pkcs8_b64 = match &guard.operator_key {
            Some(op) => Some(zeroize::Zeroizing::new(
                BASE64.encode(op.to_pkcs8()?.as_slice()),
            )),
            None => None,
        };
        let journal = CertmeshNodeJournal {
            local_name: guard.local_name.clone(),
            machine_key_pkcs8_b64: zeroize::Zeroizing::new(BASE64.encode(mk_pkcs8.as_slice())),
            operator_key_pkcs8_b64: op_pkcs8_b64,
            pin: guard.store.pin().map(|p| p.0.clone()),
            checkpoint: guard.store.checkpoint().map(ToOwned::to_owned),
            proof_chain: guard.store.proof_chain(),
            memory: Some(guard.store.memory()),
            web_root: guard.web_root.clone(),
            web_root_cert_pem: guard.web_root_cert_pem.clone(),
            machine_authority: guard.machine_authority.clone(),
            trusted_networks: guard.trusted_networks.clone(),
            keeper_hints: guard.keeper_hints.clone(),
            peer_addrs: guard.peer_addrs.clone(),
            active_join_request: guard.active_join_request.clone(),
            delegated_to: guard.delegated_to.clone(),
            delegated_from: guard.delegated_from.clone(),
            last_os_hostname: Some(guard.last_os_hostname.clone()),
        };
        dir.write_versioned(CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA, &journal)?;
        Ok(())
    }

    fn ingest_tcp_knocks_locked(
        &self,
        guard: &mut NodeState,
        pin: &SpacePin,
        tcp_knocks: Vec<JoinRequest>,
        now_ms: u64,
    ) -> Result<(), CertmeshError> {
        for request in tcp_knocks {
            if guard.admitted_request_ids.contains(&request.request_id)
                || guard.pending_knocks.contains_key(&request.request_id)
            {
                continue;
            }
            if request.verify(pin).is_err() {
                continue;
            }
            let phrase = request
                .phrase()
                .map(|p| p.join(" "))
                .unwrap_or_else(|_| "unknown".to_owned());
            let (evidence_kind, evidence_summary) =
                match super::service::active_secret(&mut guard.active_invite, now_ms) {
                    Some(secret) if request.verify_invite(pin, secret).unwrap_or(false) => (
                        AdmissionEvidence::Invite,
                        format!("Invite verified Â· phrase: {phrase}"),
                    ),
                    _ => (AdmissionEvidence::Phrase, format!("Phrase: {phrase}")),
                };
            super::admission::enqueue(
                &mut guard.pending_knocks,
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
        Ok(())
    }

    fn publish_snapshot(&self) {
        let now_ms = self.kernel.now_ms();
        let (machines, attention) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            self.build_machines_and_attention(&guard, now_ms)
        };
        self.publish_machines_and_attention(machines, attention);
    }

    fn publish_machines_and_attention(
        &self,
        machines: Vec<MachineRow>,
        attention: Vec<AttentionRow>,
    ) {
        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);
    }

    fn build_machines_and_attention(
        &self,
        guard: &NodeState,
        now_ms: u64,
    ) -> (Vec<MachineRow>, Vec<AttentionRow>) {
        roster_rows(
            &guard.store,
            &guard.links,
            guard.machine_key.key_id(),
            guard.web_root.is_some(),
            now_ms,
        )
    }
}

async fn front_accept_loop(
    listener: TcpListener,
    weak_node: Weak<CertmeshNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Some(node) = weak_node.upgrade() else {
            break;
        };

        let (inbound, remote_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "certmesh node tcp accept error");
                super::transport::accept_backoff().await;
                continue;
            }
        };

        let _ = inbound.set_nodelay(true);
        node.current_runtime().accept_stream(inbound, remote_addr);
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
