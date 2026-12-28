//! Real ML-DSA-65 authenticated peer-to-peer TLS 1.3 link and door transport (ADR-048 §14).
//!
//! Boundary law: may import only `koi_roster`, `crate::kernel`, and
//! `crate::certmesh::service` (plus standard/async/crypto crates).

pub use gossip::{GossipRoute, GossipRouteTable, PeerGossipRoute};
pub use tcp_tunnel::{TcpMeshForwarder, TcpMeshRegistry, TcpMeshTarget};
pub use wire::WireFrame;
use wire::{accept_backoff, check_frame_size, read_frame, read_proof_or_control, write_frame};
pub(super) mod authority;
#[cfg(test)]
mod authority_tests;
mod control;
mod dial;
mod framing;
#[cfg(test)]
mod framing_tests;
pub mod gossip;
mod handshake;
mod link_task;
mod listener;
pub mod tcp_tunnel;
mod wire;
use framing::FrameReader;
mod channel;
mod renewal;
use channel::{Channel, Signer, Transcript};

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use super::node::CertmeshState as PeerState;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use koi_roster::{
    Duty, JoinRequest, KeyPair, LinkEffect, LinkEvent, LinkState, LinkTable, MachineKeyId,
    MeshStore, PeerAddress, PublicKey, RosterError, Signature, SignedRoster, SignedStamp,
    WaitPolicy,
};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::certmesh::web::{self, MachineWebAuthority, WebRootBundle};
use crate::kernel::Kernel;

/// Wire protocol version for ADR-048 §14 peer transport.
pub const PROTOCOL_VERSION: u8 = 2;

/// Maximum concurrent unauthenticated / knocking connections allowed at the door.
pub const DOOR_CAPACITY: usize = 32;

/// Maximum frame size before authentication and for all non-roster messages.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// A JSON proof carries multiple signed rosters, including their canonical bytes.
/// Only authenticated knock exchanges and live links can carry these larger frames.
const MAX_PROOF_BYTES: usize = 1024 * 1024;

/// Maximum time allowed for mutual ML-DSA-65 handshake + knock exchange.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const NONCE_BYTES: usize = 32;
const RECLAIM_ACK: &[u8] = b"koi-certmesh/reclaim-saved/v1\0";
const LINK_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Errors returned by the Certmesh TCP transport.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("handshake timed out")]
    Timeout,
    #[error("wire frame length {0} exceeds maximum {1}")]
    FrameTooLarge(usize, usize),
    #[error("invalid wire frame: {0}")]
    InvalidFrame(String),
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("peer key_id does not match public key")]
    KeyIdMismatch,
    #[error("cryptographic verification failed: {0}")]
    Crypto(#[from] koi_roster::CryptoError),
    #[error("roster verification failed: {0}")]
    Roster(#[from] RosterError),
    #[error("peer rejected handshake or knock: {0}")]
    Rejected(String),
}

/// Result of dialing a remote Certmesh peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialOutcome {
    /// Both peers hold valid rosters listing one another and promoted the link to `Joined`.
    Joined,
    /// A `JoinRequest` knock was delivered and recorded by the remote peer.
    KnockAccepted,
    /// The remote peer refused to promote the connection to a link.
    Refused,
}

/// Incoming LAN invite offer delivered by a keeper to an `Outside` machine's door.
#[derive(Clone)]
pub struct IncomingInviteOffer {
    pub join_string: zeroize::Zeroizing<String>,
    pub space_name: String,
    pub suffix: String,
    pub keeper_name: String,
}

/// Reply returned by a target machine to a keeper's `InviteOffer`.
#[derive(Debug, Clone)]
pub struct InviteOfferReply {
    pub accepted: bool,
    pub pending_confirmation: bool,
    pub request: Option<JoinRequest>,
    pub reason: Option<String>,
}

/// Callback installed by `CertmeshNode` to evaluate incoming `InviteOffer` frames.
pub type InviteOfferHandler = Arc<dyn Fn(IncomingInviteOffer) -> InviteOfferReply + Send + Sync>;

/// Result of handling an authenticated `WireFrame::OperatorTransfer`.
#[derive(Debug, Clone)]
pub struct OperatorTransferOutcome {
    pub accepted: bool,
    pub reason: Option<String>,
}

/// Result of handling an authenticated `WireFrame::OperatorReclaimRequest`.
#[derive(Clone)]
pub struct OperatorReclaimOutcome {
    pub accepted: bool,
    pub operator_key_pkcs8_b64: Option<zeroize::Zeroizing<String>>,
    pub web_root: Option<WebRootBundle>,
    pub reason: Option<String>,
}

/// Callback invoked when an authenticated peer sends `WireFrame::OperatorTransfer`.
pub type OperatorTransferHandler = Arc<
    dyn Fn(
            MachineKeyId,
            zeroize::Zeroizing<String>,
            Option<WebRootBundle>,
        ) -> OperatorTransferOutcome
        + Send
        + Sync,
>;

/// Callback invoked when an authenticated peer sends `WireFrame::OperatorReclaimRequest`.
pub type OperatorReclaimHandler = Arc<dyn Fn(MachineKeyId) -> OperatorReclaimOutcome + Send + Sync>;

/// Result of handling an authenticated `WireFrame::RenameRequest`.
#[derive(Debug, Clone)]
pub struct RenameRequestOutcome {
    pub accepted: bool,
    pub pending: bool,
    pub reason: Option<String>,
}

/// Callback invoked when an authenticated member reports an OS hostname change.
pub type RenameRequestHandler =
    Arc<dyn Fn(MachineKeyId, String) -> RenameRequestOutcome + Send + Sync>;

enum Promotion {
    Refused,
    Reuse,
    Joined {
        conn_id: koi_roster::ConnId,
        close_rx: watch::Receiver<bool>,
        summary: Option<(u64, u64, String)>,
    },
}

#[derive(Clone)]
pub(super) struct ActiveConnection {
    local_ip: Option<std::net::IpAddr>,
    close: watch::Sender<bool>,
    outbound: bool,
    since: tokio::time::Instant,
}

/// Live ADR-048 §14 TCP peer runtime with bounded door semaphore and ML-DSA-65 mutual auth.
pub struct PeerRuntime {
    local_addr: SocketAddr,
    kernel: Arc<Kernel>,
    state: Arc<Mutex<PeerState>>,
    dials: Mutex<HashMap<SocketAddr, Weak<tokio::sync::Mutex<bool>>>>,
    admission: Mutex<super::admission::AdmissionLimits>,
    door: channel::Door,
    door_semaphore: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    roster_tx: watch::Sender<Option<Vec<SignedRoster>>>,
    stamp_tx: watch::Sender<()>,
    web_cert_tx: watch::Sender<Option<(String, MachineWebAuthority)>>,
    gossip_routes: GossipRouteTable,
    local_gossip_tx: watch::Sender<Vec<GossipRoute>>,
    tcp_services: TcpMeshRegistry,
    listener_handle: Mutex<Option<JoinHandle<()>>>,
    link_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for PeerRuntime {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
    }
}

// Keep the permit with the actual job, including after a caller times out.
async fn peer_work<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, TransportError> + Send + 'static,
) -> Result<T, TransportError> {
    static WORK: Semaphore = Semaphore::const_new(16);
    let permit = WORK.acquire().await.map_err(std::io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(std::io::Error::other)?
}

impl PeerRuntime {
    // The live runtime owns the adopted stamps. Never authorize a connection
    // from the journal, UI projection or address hints.
    pub(super) async fn route_revoked(&self, hash: &str) {
        let mut roster = self.roster_tx.subscribe();
        let mut stamps = self.stamp_tx.subscribe();
        let mut stop = self.shutdown_tx.subscribe();
        let mut jumps = self.kernel.clock_changes();
        loop {
            // Subscribe before the check, so a change while arming is never lost.
            let now = self.kernel.now_ms();
            let Some(freshness) = self.route_state(|store, _| {
                (store.current()?.hash == hash)
                    .then(|| store.freshness(now))
                    .flatten()
            }) else {
                return;
            };
            let expiry = async {
                if let koi_roster::Freshness::Fresh { valid_until_ms } = freshness {
                    tokio::time::sleep(Duration::from_millis(
                        valid_until_ms.saturating_sub(now).saturating_add(1),
                    ))
                    .await;
                } else {
                    std::future::pending::<()>().await
                }
            };
            tokio::select! {
                _=stop.changed()=>return,
                _=roster.changed()=>{},
                _=stamps.changed()=>{},
                _=expiry=>{},
                _=jumps.next()=>{},
            }
        }
    }

    pub(super) fn route_state<T>(
        &self,
        read: impl FnOnce(&MeshStore, &KeyPair) -> Option<T>,
    ) -> Option<T> {
        let guard = self.state.lock().ok()?;
        if *self.shutdown_tx.borrow()
            || !guard
                .store
                .freshness(self.kernel.now_ms())
                .is_some_and(koi_roster::Freshness::allows_traffic)
            || !guard.store.is_listed(&guard.machine_key.key_id())
        {
            return None;
        }
        read(&guard.store, &guard.machine_key)
    }

    pub(super) fn prepare(
        local_addr: SocketAddr,
        state: Arc<Mutex<PeerState>>,
        kernel: Arc<Kernel>,
    ) -> Arc<Self> {
        let (shutdown_tx, _) = watch::channel(false);
        let initial_chain = {
            let guard = state.lock().expect("node state");
            guard.store.current().map(|_| guard.store.proof_chain())
        };
        let (roster_tx, _) = watch::channel(initial_chain);
        let (web_cert_tx, _) = watch::channel(None);

        Arc::new(Self {
            local_addr,
            kernel,
            state,
            dials: Mutex::default(),
            admission: Mutex::default(),
            door: channel::Door::default(),
            door_semaphore: Arc::new(Semaphore::new(DOOR_CAPACITY)),
            shutdown_tx,
            roster_tx,
            stamp_tx: watch::channel(()).0,
            web_cert_tx,
            gossip_routes: GossipRouteTable::new(),
            local_gossip_tx: watch::channel(Vec::new()).0,
            tcp_services: TcpMeshRegistry::new(),
            listener_handle: Mutex::new(None),
            link_handles: Mutex::new(Vec::new()),
        })
    }

    /// Returns the bound local TCP socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Publishes this node's local route advertisements to all joined `KOI/2` peers
    /// for multi-subnet unicast discovery.
    pub fn publish_local_gossip_routes(&self, routes: Vec<GossipRoute>) {
        self.local_gossip_tx.send_replace(routes);
    }

    /// Returns a deterministic snapshot of all currently active peer routes learned
    /// over authenticated unicast `KOI/2` links.
    pub fn gossip_routes(&self) -> Vec<PeerGossipRoute> {
        self.gossip_routes.snapshot()
    }

    /// Sets or clears the active single-use invite secret for incoming knocks.
    pub fn set_active_invite(&self, invite: Option<koi_roster::InviteSecret>) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.active_invite =
            invite.map(|secret| super::service::InviteWindow::open(secret, self.kernel.now_ms()));
        self.publish_kernel_tables(&guard);
    }

    /// Supplies the founding keeper's `WebRootBundle` so this runtime automatically
    /// issues name-constrained per-machine authorities to joined peers over live links.
    pub fn set_web_root_bundle(&self, bundle: Option<WebRootBundle>) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.web_root = bundle;
    }

    /// Registers the callback invoked when a remote keeper delivers a `WireFrame::InviteOffer`.
    pub fn set_invite_handler(&self, handler: Option<InviteOfferHandler>) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.invite_handler = handler;
    }

    /// Registers callbacks for authenticated operator delegation and graceful reclaim.
    pub fn set_operator_handlers(
        &self,
        transfer: Option<OperatorTransferHandler>,
        reclaim: Option<OperatorReclaimHandler>,
    ) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.operator_transfer_handler = transfer;
        guard.operator_reclaim_handler = reclaim;
    }

    /// Registers the callback invoked when an authenticated member reports a hostname change.
    pub fn set_rename_request_handler(&self, handler: Option<RenameRequestHandler>) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.rename_request_handler = handler;
    }

    /// Returns the `WebRootBundle` received by a promoted co-keeper over a live link, if any.
    pub fn received_keeper_web_root(&self) -> Option<WebRootBundle> {
        self.state
            .lock()
            .expect("peer state lock poisoned")
            .web_root
            .clone()
    }

    /// Returns the `(root_cert_pem, MachineWebAuthority)` received from a keeper, if any.
    pub fn received_web_cert(&self) -> Option<(String, MachineWebAuthority)> {
        let guard = self.state.lock().expect("peer state");
        guard
            .web_root_cert_pem
            .clone()
            .zip(guard.machine_authority.clone())
    }

    /// Subscribes to newly received `(root_cert_pem, MachineWebAuthority)` bundles on a joined peer.
    pub fn subscribe_web_cert(&self) -> watch::Receiver<Option<(String, MachineWebAuthority)>> {
        self.web_cert_tx.subscribe()
    }

    /// Applies a locally signed roster, reconciles `LinkTable`, immediately drops
    /// any removed peer's TCP connection, and publishes updated links to `Kernel`.
    pub fn apply_local_roster(&self, roster: SignedRoster) -> Result<(), RosterError> {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        let mut next = guard.store.clone();
        next.apply_roster(roster)?;
        self.commit_update(&mut guard, next)
            .map_err(|err| RosterError::InvalidRoster(err.to_string()))?;
        self.roster_changed(&mut guard);
        Ok(())
    }

    pub(super) fn roster_changed(&self, guard: &mut PeerState) {
        let active_keys = guard.store.active_member_keys();
        let effects = guard.links.sync_roster(&active_keys);
        for effect in effects {
            if matches!(effect.effect, LinkEffect::Close(_) | LinkEffect::DeleteLink) {
                close_peer_conn_locked(guard, &effect.peer_key);
            }
        }

        let active_set: HashSet<MachineKeyId> = active_keys.into_iter().collect();
        guard.retry_at.retain(|key, _| active_set.contains(key));
        if let Some(owner) = guard.owner.as_ref().and_then(Weak::upgrade) {
            owner.nudge_peer_sync();
        }
        guard
            .pending_knocks
            .retain(|_, k| !active_set.contains(&k.request.machine_key_id));
        let stale_conns: Vec<MachineKeyId> = guard
            .active_conns
            .keys()
            .filter(|k| !active_set.contains(*k))
            .cloned()
            .collect();
        for peer_key in stale_conns {
            close_peer_conn_locked(guard, &peer_key);
        }

        self.publish_kernel_tables(guard);
        self.roster_tx
            .send_replace(guard.store.current().map(|_| guard.store.proof_chain()));
    }

    /// Returns all currently recorded pending join requests.
    pub fn pending_knocks(&self) -> Vec<JoinRequest> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard
            .pending_knocks
            .values()
            .map(|entry| entry.request.clone())
            .collect()
    }

    /// Returns the current `LinkState` for `peer`, if listed in `LinkTable`.
    pub fn link_state(&self, peer: &MachineKeyId) -> Option<LinkState> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard.links.get(peer).map(|m| m.state)
    }

    /// Returns `(space_name, suffix, local_member_name)` if this runtime has adopted a roster.
    pub fn active_space_meta(&self) -> Option<(String, String, Option<String>)> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        let cur = guard.store.current()?;
        let own_id = guard.machine_key.key_id();
        let member_name = cur
            .body
            .members
            .iter()
            .find(|m| m.key_id == own_id)
            .map(|m| m.name.clone());
        Some((
            cur.body.space_name.clone(),
            cur.body.suffix.clone(),
            member_name,
        ))
    }

    /// Returns a snapshot of the runtime's current signed roster proof chain.
    pub fn proof_chain(&self) -> Vec<SignedRoster> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard.store.proof_chain()
    }

    /// Returns a snapshot of currently active member keys from `MeshStore`.
    pub fn store_snapshot_members(&self) -> Vec<MachineKeyId> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard.store.active_member_keys()
    }

    pub(in crate::certmesh) fn adopt_and_reconcile(
        &self,
        chain: &[SignedRoster],
        stamp: Option<SignedStamp>,
    ) -> Result<(), TransportError> {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        self.adopt_proof(&mut guard, chain, stamp)?;
        Ok(())
    }

    fn publish_kernel_tables(&self, guard: &PeerState) {
        super::projection::publish(&self.kernel, guard);
    }
}

fn close_peer_conn_locked(guard: &mut PeerState, peer_key: &MachineKeyId) {
    guard.conn_ids.remove(peer_key);
    if let Some(close_tx) = guard.active_conns.remove(peer_key) {
        let _ = close_tx.close.send(true);
    }
}

fn can_issue(guard: &PeerState, peer: &MachineKeyId, now: u64) -> bool {
    accepts_peer_locked(guard, peer, now)
        && guard
            .store
            .current()
            .and_then(|r| r.body.member(guard.store.own_key_id()))
            .is_some_and(|m| m.has_duty(Duty::Keeper))
}

fn accepts_peer_locked(guard: &PeerState, peer_key_id: &MachineKeyId, now_ms: u64) -> bool {
    let own_id = guard.machine_key.key_id();
    if !guard.store.is_listed(&own_id) || !guard.store.is_listed(peer_key_id) {
        return false;
    }
    guard
        .store
        .freshness(now_ms)
        .is_some_and(|f| f.allows_traffic())
}

fn current_summary_locked(guard: &PeerState) -> (Option<u64>, Option<u64>, Option<String>) {
    match guard.store.current() {
        Some(r) => (
            Some(r.body.epoch),
            Some(r.body.number),
            Some(r.hash.clone()),
        ),
        None => (None, None, None),
    }
}

fn random_nonce() -> [u8; NONCE_BYTES] {
    let mut nonce = [0u8; NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    nonce
}

fn decode_nonce(encoded: &str) -> Result<[u8; NONCE_BYTES], TransportError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| TransportError::InvalidFrame(format!("invalid nonce base64: {e}")))?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        TransportError::InvalidFrame(format!(
            "invalid nonce length: expected {NONCE_BYTES}, got {}",
            v.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_auth_retains_the_v1_shape_and_defaults_to_a_live_link() {
        let key = KeyPair::generate().unwrap();
        let frame = WireFrame::Auth {
            transcript_sig: key.sign(b"fixture").unwrap(),
            control_only: false,
            accepts_peer: true,
            epoch: Some(0),
            number: Some(1),
            roster_hash: None,
        };
        let encoded = serde_json::to_value(frame).unwrap();
        assert!(encoded.get("control_only").is_none());
        assert!(matches!(
            serde_json::from_value::<WireFrame>(encoded).unwrap(),
            WireFrame::Auth {
                control_only: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn reject_oversize_prefixes_before_reading_the_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        for limit in [MAX_FRAME_BYTES, MAX_PROOF_BYTES] {
            client.write_u32((limit + 1) as u32).await.unwrap();
        }
        client.shutdown().await.unwrap();
        assert!(matches!(
            read_frame(&mut server).await,
            Err(TransportError::FrameTooLarge(_, MAX_FRAME_BYTES))
        ));
        assert!(matches!(
            read_proof_or_control(&mut server).await,
            Err(TransportError::FrameTooLarge(_, MAX_PROOF_BYTES))
        ));
        assert!(check_frame_size(&WireFrame::LinkPing, MAX_FRAME_BYTES + 1).is_err());
        let proof = WireFrame::LinkRoster { chain: vec![] };
        assert!(check_frame_size(&proof, MAX_PROOF_BYTES).is_ok());
        assert!(check_frame_size(&proof, MAX_PROOF_BYTES + 1).is_err());
    }
}
