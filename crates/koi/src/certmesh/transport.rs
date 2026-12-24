//! Real ML-DSA-65 authenticated peer-to-peer TLS 1.3 link and door transport (ADR-048 §14).
//!
//! Boundary law: may import only `koi_roster`, `crate::kernel`, and
//! `crate::certmesh::service` (plus standard/async/crypto crates).

pub(super) mod authority;
#[cfg(test)]
mod authority_tests;
mod framing;
#[cfg(test)]
mod framing_tests;
use framing::FrameReader;
mod channel;
mod renewal;
use channel::{Channel, Signer, Transcript};

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use koi_roster::{
    Duty, JoinRequest, KeyPair, LinkEffect, LinkEvent, LinkState, LinkTable, MachineKeyId,
    MeshStore, PeerAddress, PublicKey, RosterError, Signature, SignedRoster, SignedStamp,
    WaitPolicy,
};
use koi_wire::{Coverage, KnockRow, LinkRow};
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

/// JSON-encoded frames exchanged over the length-prefixed TLS stream.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireFrame {
    Hello {
        version: u8,
        key_id: MachineKeyId,
        public_key: PublicKey,
        nonce_b64: String,
    },
    Auth {
        transcript_sig: Signature,
        /// Scheduling hint only. One authenticated request never takes the
        /// peer's long-lived link slot. Older v1 peers omit or ignore this.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        control_only: bool,
        accepts_peer: bool,
        epoch: Option<u64>,
        number: Option<u64>,
        roster_hash: Option<String>,
    },
    KnockRequest {
        request: JoinRequest,
    },
    KnockRoster {
        chain: Vec<SignedRoster>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stamp: Option<SignedStamp>,
    },
    KnockDone {
        accepts_peer: bool,
    },
    LinkSummary {
        epoch: u64,
        number: u64,
        roster_hash: String,
    },
    LinkStamp {
        stamp: SignedStamp,
    },
    LinkRoster {
        chain: Vec<SignedRoster>,
    },
    MachineWebCert {
        root_cert_pem: String,
        authority: MachineWebAuthority,
    },
    /// Delivered over an authenticated ML-DSA-65 link exclusively to members
    /// holding `Duty::Keeper` in the signed roster.
    KeeperWebRoot {
        bundle: WebRootBundle,
    },
    /// Mutually-authenticated operator authority handover within an epoch.
    OperatorTransfer {
        operator_key_pkcs8_b64: zeroize::Zeroizing<String>,
        web_root: Option<WebRootBundle>,
    },
    OperatorTransferAck {
        accepted: bool,
        reason: Option<String>,
    },
    /// Mutually-authenticated graceful reclaim request from the original delegator.
    OperatorReclaimRequest,
    OperatorReclaimAck {
        signature: Signature,
    },
    OperatorReclaimComplete,
    OperatorReclaimReply {
        challenge: [u8; NONCE_BYTES],
        accepted: bool,
        operator_key_pkcs8_b64: Option<zeroize::Zeroizing<String>>,
        web_root: Option<WebRootBundle>,
        reason: Option<String>,
    },
    InviteOffer {
        join_string: zeroize::Zeroizing<String>,
        space_name: String,
        suffix: String,
        keeper_name: String,
    },
    InviteReply {
        accepted: bool,
        pending_confirmation: bool,
        request: Option<JoinRequest>,
        reason: Option<String>,
    },
    /// Mutually-authenticated self-reported OS hostname change from a joined member.
    RenameRequest {
        new_name: String,
    },
    RenameReply {
        accepted: bool,
        pending: bool,
        reason: Option<String>,
    },
    LinkPing,
    LinkPong,
    LinkAlreadyJoined,
}

// All payloads can contain peer-supplied strings. Keep error diagnostics
// useful without exposing keys, invites or other raw fields.
impl std::fmt::Debug for WireFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::Hello { .. } => "Hello",
            Self::Auth { .. } => "Auth",
            Self::KnockRequest { .. } => "KnockRequest",
            Self::KnockRoster { .. } => "KnockRoster",
            Self::KnockDone { .. } => "KnockDone",
            Self::LinkSummary { .. } => "LinkSummary",
            Self::LinkStamp { .. } => "LinkStamp",
            Self::LinkRoster { .. } => "LinkRoster",
            Self::MachineWebCert { .. } => "MachineWebCert",
            Self::KeeperWebRoot { .. } => "KeeperWebRoot",
            Self::OperatorTransfer { .. } => "OperatorTransfer",
            Self::OperatorTransferAck { .. } => "OperatorTransferAck",
            Self::OperatorReclaimRequest => "OperatorReclaimRequest",
            Self::OperatorReclaimAck { .. } => "OperatorReclaimAck",
            Self::OperatorReclaimComplete => "OperatorReclaimComplete",
            Self::OperatorReclaimReply { .. } => "OperatorReclaimReply",
            Self::InviteOffer { .. } => "InviteOffer",
            Self::InviteReply { .. } => "InviteReply",
            Self::RenameRequest { .. } => "RenameRequest",
            Self::RenameReply { .. } => "RenameReply",
            Self::LinkPing => "LinkPing",
            Self::LinkPong => "LinkPong",
            Self::LinkAlreadyJoined => "LinkAlreadyJoined",
        };
        write!(f, "{kind} [REDACTED]")
    }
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

struct RecordedKnock {
    request: JoinRequest,
    evidence_kind: &'static str,
    evidence_summary: String,
    received_at_ms: u64,
}

enum Promotion {
    Refused,
    Reuse,
    Joined {
        conn_id: koi_roster::ConnId,
        close_rx: watch::Receiver<bool>,
        summary: Option<(u64, u64, String)>,
    },
}

struct ActiveConnection {
    close: watch::Sender<bool>,
    outbound: bool,
    since: tokio::time::Instant,
}

struct PeerState {
    machine_key: Arc<KeyPair>,
    owner: Option<Weak<super::node::CertmeshNode>>,
    store: MeshStore,
    links: LinkTable,
    active_invite: Option<super::service::InviteWindow>,
    pending_knocks: Vec<RecordedKnock>,
    active_conns: HashMap<MachineKeyId, ActiveConnection>,
    conn_ids: HashMap<MachineKeyId, koi_roster::ConnId>,
    next_conn_id: u64,
    web_root_bundle: Option<WebRootBundle>,
    received_web_cert: Option<(String, MachineWebAuthority)>,
    received_keeper_web_root: Option<WebRootBundle>,
    invite_handler: Option<InviteOfferHandler>,
    operator_transfer_handler: Option<OperatorTransferHandler>,
    operator_reclaim_handler: Option<OperatorReclaimHandler>,
    rename_request_handler: Option<RenameRequestHandler>,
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

    /// Binds a TCP listener immediately and starts the bounded-door accept loop.
    pub fn bind(
        addr: SocketAddr,
        machine_key: KeyPair,
        store: MeshStore,
        kernel: Arc<Kernel>,
    ) -> std::io::Result<Arc<Self>> {
        let std_listener = std::net::TcpListener::bind(addr)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;

        let runtime = Self::prepare(local_addr, Arc::new(machine_key), store, kernel);
        runtime.activate(None);
        let shutdown_rx = runtime.shutdown_tx.subscribe();
        let weak_rt = Arc::downgrade(&runtime);
        let accept_handle = tokio::spawn(accept_loop(listener, weak_rt, shutdown_rx));
        *runtime
            .listener_handle
            .lock()
            .expect("listener handle lock poisoned") = Some(accept_handle);
        Ok(runtime)
    }

    // A node already owns a front listener. Do not spawn another listener or
    // publish any state while a founding or joining transaction is in flight.
    pub(super) fn prepare(
        local_addr: SocketAddr,
        machine_key: Arc<KeyPair>,
        store: MeshStore,
        kernel: Arc<Kernel>,
    ) -> Arc<Self> {
        let own_key_id = machine_key.key_id();
        let mut links = LinkTable::new(own_key_id, WaitPolicy::default());
        links.sync_roster(&store.active_member_keys());

        let (shutdown_tx, _) = watch::channel(false);
        let initial_chain = store.current().map(|_| store.proof_chain());
        let (roster_tx, _) = watch::channel(initial_chain);
        let (web_cert_tx, _) = watch::channel(None);

        let state = Arc::new(Mutex::new(PeerState {
            machine_key,
            owner: None,
            store,
            links,
            active_invite: None,
            pending_knocks: Vec::new(),
            active_conns: HashMap::new(),
            conn_ids: HashMap::new(),
            next_conn_id: 1,
            web_root_bundle: None,
            received_web_cert: None,
            received_keeper_web_root: None,
            invite_handler: None,
            operator_transfer_handler: None,
            operator_reclaim_handler: None,
            rename_request_handler: None,
        }));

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
            listener_handle: Mutex::new(None),
            link_handles: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn activate(self: &Arc<Self>, owner: Option<Weak<super::node::CertmeshNode>>) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.owner = owner;
        self.publish_kernel_tables(&guard);
        drop(guard);
        self.start_stamping();
    }

    /// Returns the bound local TCP socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Hands an externally accepted TCP connection directly into the Door
    /// semaphore while preserving the true remote `peer_addr`.
    pub fn accept_stream(self: &Arc<Self>, stream: TcpStream, peer_addr: SocketAddr) {
        let Ok(permit) = Arc::clone(&self.door_semaphore).try_acquire_owned() else {
            tracing::debug!(%peer_addr, "certmesh door full; dropping incoming connection");
            return;
        };
        let rt = Arc::clone(self);
        let handle = tokio::spawn(async move {
            rt.handle_incoming(stream, peer_addr, permit).await;
        });
        let mut handles = self
            .link_handles
            .lock()
            .expect("link handles lock poisoned");
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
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
        guard.web_root_bundle = bundle;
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

    /// Performs a mutually-authenticated ML-DSA-65 handshake with `addr` and requests
    /// an in-place roster rename + name-constrained certificate re-issuance.
    pub async fn send_rename_request(
        self: &Arc<Self>,
        addr: SocketAddr,
        new_name: String,
    ) -> Result<RenameRequestOutcome, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, _peer_id) = self.dial_authenticated_peer(addr).await?;
            write_frame(&mut stream, &WireFrame::RenameRequest { new_name }).await?;
            for _ in 0..8 {
                match read_frame(&mut stream).await? {
                    WireFrame::RenameReply {
                        accepted,
                        pending,
                        reason,
                    } => {
                        let _ = stream.shutdown().await;
                        return Ok(RenameRequestOutcome {
                            accepted,
                            pending,
                            reason,
                        });
                    }
                    WireFrame::LinkSummary { .. }
                    | WireFrame::LinkStamp { .. }
                    | WireFrame::LinkRoster { .. }
                    | WireFrame::MachineWebCert { .. }
                    | WireFrame::KeeperWebRoot { .. }
                    | WireFrame::LinkPing
                    | WireFrame::LinkPong => continue,
                    other => {
                        return Err(TransportError::InvalidFrame(format!(
                            "expected RenameReply, got {other:?}"
                        )));
                    }
                }
            }
            Err(TransportError::InvalidFrame(
                "peer did not send RenameReply".into(),
            ))
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    /// Returns the `WebRootBundle` received by a promoted co-keeper over a live link, if any.
    pub fn received_keeper_web_root(&self) -> Option<WebRootBundle> {
        self.state
            .lock()
            .expect("peer state lock poisoned")
            .received_keeper_web_root
            .clone()
    }

    /// Performs a mutually-authenticated ML-DSA-65 handshake with `addr` and delivers
    /// the operator key + WebRoot bundle for clean delegation within the current epoch.
    pub async fn send_operator_transfer(
        self: &Arc<Self>,
        addr: SocketAddr,
        expected_peer_id: &MachineKeyId,
        operator_key_pkcs8_b64: zeroize::Zeroizing<String>,
        web_root: Option<WebRootBundle>,
    ) -> Result<OperatorTransferOutcome, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, peer_id) = self.dial_authenticated_peer(addr).await?;
            if &peer_id != expected_peer_id {
                return Err(TransportError::KeyIdMismatch);
            }
            write_frame(
                &mut stream,
                &WireFrame::OperatorTransfer {
                    operator_key_pkcs8_b64,
                    web_root,
                },
            )
            .await?;
            for _ in 0..8 {
                match read_frame(&mut stream).await? {
                    WireFrame::OperatorTransferAck { accepted, reason } => {
                        let _ = stream.shutdown().await;
                        return Ok(OperatorTransferOutcome { accepted, reason });
                    }
                    WireFrame::LinkSummary { .. }
                    | WireFrame::LinkStamp { .. }
                    | WireFrame::LinkRoster { .. }
                    | WireFrame::MachineWebCert { .. }
                    | WireFrame::KeeperWebRoot { .. }
                    | WireFrame::LinkPing
                    | WireFrame::LinkPong => continue,
                    other => {
                        return Err(TransportError::InvalidFrame(format!(
                            "expected OperatorTransferAck, got {other:?}"
                        )));
                    }
                }
            }
            Err(TransportError::InvalidFrame(
                "peer did not send OperatorTransferAck".into(),
            ))
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    /// Performs a mutually-authenticated ML-DSA-65 handshake with `addr` and requests
    /// graceful operator reclaim back to this original delegator.
    pub async fn request_operator_reclaim(
        self: &Arc<Self>,
        addr: SocketAddr,
        expected_peer_id: &MachineKeyId,
    ) -> Result<OperatorReclaimOutcome, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, peer_id) = self.dial_authenticated_peer(addr).await?;
            if &peer_id != expected_peer_id {
                return Err(TransportError::KeyIdMismatch);
            }
            write_frame(&mut stream, &WireFrame::OperatorReclaimRequest).await?;
            for _ in 0..8 {
                match read_frame(&mut stream).await? {
                    WireFrame::OperatorReclaimReply {
                        challenge,
                        accepted,
                        operator_key_pkcs8_b64,
                        web_root,
                        reason,
                    } => {
                        if accepted {
                            let (owner, key) = self.reclaim_participants()?;
                            let encoded = operator_key_pkcs8_b64.ok_or_else(|| {
                                TransportError::InvalidFrame("missing operator key".into())
                            })?;
                            let signature = peer_work(move || {
                                owner
                                    .accept_reclaimed(&peer_id, encoded, web_root)
                                    .map_err(|e| TransportError::Rejected(e.to_string()))?;
                                Ok(key.sign_with_label(RECLAIM_ACK, &challenge)?)
                            })
                            .await?;
                            write_frame(&mut stream, &WireFrame::OperatorReclaimAck { signature })
                                .await?;
                            if !matches!(
                                read_frame(&mut stream).await?,
                                WireFrame::OperatorReclaimComplete
                            ) {
                                return Err(TransportError::Rejected(
                                    "operator release not confirmed".into(),
                                ));
                            }
                        }
                        return Ok(OperatorReclaimOutcome {
                            accepted,
                            operator_key_pkcs8_b64: None,
                            web_root: None,
                            reason,
                        });
                    }
                    WireFrame::LinkSummary { .. }
                    | WireFrame::LinkStamp { .. }
                    | WireFrame::LinkRoster { .. }
                    | WireFrame::MachineWebCert { .. }
                    | WireFrame::KeeperWebRoot { .. }
                    | WireFrame::LinkPing
                    | WireFrame::LinkPong => continue,
                    other => {
                        return Err(TransportError::InvalidFrame(format!(
                            "expected OperatorReclaimReply, got {other:?}"
                        )));
                    }
                }
            }
            Err(TransportError::InvalidFrame(
                "peer did not send OperatorReclaimReply".into(),
            ))
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    fn reclaim_participants(
        &self,
    ) -> Result<(Arc<super::node::CertmeshNode>, Arc<KeyPair>), TransportError> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        let owner = guard
            .owner
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| TransportError::Rejected("missing operator journal".into()))?;
        Ok((owner, Arc::clone(&guard.machine_key)))
    }

    async fn dial_authenticated_peer(
        &self,
        addr: SocketAddr,
    ) -> Result<(Channel, MachineKeyId), TransportError> {
        self.dial_channel(addr, true).await
    }

    async fn dial_channel(
        &self,
        addr: SocketAddr,
        control_only: bool,
    ) -> Result<(Channel, MachineKeyId), TransportError> {
        let (stream, peer_key_id, client_accepts, server_accepts) =
            self.negotiate(addr, control_only).await?;
        if !(client_accepts && server_accepts) {
            return Err(TransportError::Rejected(
                "both peers must be active roster members for operator transfer/reclaim".into(),
            ));
        }
        Ok((stream, peer_key_id))
    }

    async fn negotiate(
        &self,
        addr: SocketAddr,
        control_only: bool,
    ) -> Result<(Channel, MachineKeyId, bool, bool), TransportError> {
        let (mut stream, exporter) = channel::connect(addr).await?;
        let client_nonce = random_nonce();
        let (own_key_id, own_public_key) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            (
                guard.machine_key.key_id(),
                guard.machine_key.public_key().clone(),
            )
        };
        write_frame(
            &mut stream,
            &WireFrame::Hello {
                version: PROTOCOL_VERSION,
                key_id: own_key_id.clone(),
                public_key: own_public_key,
                nonce_b64: URL_SAFE_NO_PAD.encode(client_nonce),
            },
        )
        .await?;
        let (peer_key_id, peer_public_key, server_nonce) = match read_frame(&mut stream).await? {
            WireFrame::Hello {
                version,
                key_id,
                public_key,
                nonce_b64,
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(TransportError::UnsupportedVersion(version));
                }
                if public_key.key_id() != key_id {
                    return Err(TransportError::KeyIdMismatch);
                }
                let nonce = decode_nonce(&nonce_b64)?;
                (key_id, public_key, nonce)
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Hello, got {other:?}"
                )));
            }
        };
        let now_ms = self.kernel.now_ms();
        let transcript = Transcript {
            client_nonce,
            server_nonce,
            exporter,
        };
        let (client_accepts, epoch, number, roster_hash, key, payload) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
            let (epoch, number, roster_hash) = current_summary_locked(&guard);
            let payload = transcript.proof(Signer::Client, &peer_key_id, control_only, accepts);
            (
                accepts,
                epoch,
                number,
                roster_hash,
                guard.machine_key.clone(),
                payload,
            )
        };
        let client_sig = peer_work(move || Ok(key.sign(&payload)?)).await?;
        write_frame(
            &mut stream,
            &WireFrame::Auth {
                transcript_sig: client_sig,
                control_only,
                accepts_peer: client_accepts,
                epoch,
                number,
                roster_hash,
            },
        )
        .await?;
        let server_accepts = match read_frame(&mut stream).await? {
            WireFrame::Auth {
                transcript_sig,
                accepts_peer,
                control_only: echo,
                ..
            } => {
                if echo != control_only {
                    return Err(TransportError::Rejected(
                        "peer channel mode mismatch".into(),
                    ));
                }
                let expected =
                    transcript.proof(Signer::Server, &own_key_id, control_only, accepts_peer);
                peer_work(move || Ok(peer_public_key.verify(&expected, &transcript_sig)?)).await?;
                accepts_peer
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Auth, got {other:?}"
                )));
            }
        };
        Ok((stream, peer_key_id, client_accepts, server_accepts))
    }

    /// Returns the `(root_cert_pem, MachineWebAuthority)` received from a keeper, if any.
    pub fn received_web_cert(&self) -> Option<(String, MachineWebAuthority)> {
        self.state
            .lock()
            .expect("peer state lock poisoned")
            .received_web_cert
            .clone()
    }

    /// Subscribes to newly received `(root_cert_pem, MachineWebAuthority)` bundles on a joined peer.
    pub fn subscribe_web_cert(&self) -> watch::Receiver<Option<(String, MachineWebAuthority)>> {
        self.web_cert_tx.subscribe()
    }

    /// Sends a single `WireFrame::InviteOffer` to an eligible peer's door and waits for its reply.
    pub async fn send_invite_offer(
        addr: SocketAddr,
        offer: IncomingInviteOffer,
    ) -> Result<InviteOfferReply, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, _) = channel::connect(addr).await?;
            write_frame(
                &mut stream,
                &WireFrame::InviteOffer {
                    join_string: offer.join_string,
                    space_name: offer.space_name,
                    suffix: offer.suffix,
                    keeper_name: offer.keeper_name,
                },
            )
            .await?;
            match read_frame(&mut stream).await? {
                WireFrame::InviteReply {
                    accepted,
                    pending_confirmation,
                    request,
                    reason,
                } => Ok(InviteOfferReply {
                    accepted,
                    pending_confirmation,
                    request,
                    reason,
                }),
                other => Err(TransportError::InvalidFrame(format!(
                    "expected InviteReply, got {other:?}"
                ))),
            }
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    /// Applies a locally signed roster, reconciles `LinkTable`, immediately drops
    /// any removed peer's TCP connection, and publishes updated links to `Kernel`.
    pub fn apply_local_roster(&self, roster: SignedRoster) -> Result<(), RosterError> {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        guard.store.apply_roster(roster)?;

        let active_keys = guard.store.active_member_keys();
        let effects = guard.links.sync_roster(&active_keys);
        for effect in effects {
            if matches!(effect.effect, LinkEffect::Close(_) | LinkEffect::DeleteLink) {
                close_peer_conn_locked(&mut guard, &effect.peer_key);
            }
        }

        let active_set: HashSet<MachineKeyId> = active_keys.into_iter().collect();
        guard
            .pending_knocks
            .retain(|k| !active_set.contains(&k.request.machine_key_id));
        let stale_conns: Vec<MachineKeyId> = guard
            .active_conns
            .keys()
            .filter(|k| !active_set.contains(*k))
            .cloned()
            .collect();
        for peer_key in stale_conns {
            close_peer_conn_locked(&mut guard, &peer_key);
        }

        let chain = guard.store.proof_chain();
        self.publish_kernel_tables(&guard);
        drop(guard);
        self.roster_tx.send_replace(Some(chain));
        Ok(())
    }

    /// Returns all currently recorded pending join requests.
    pub fn pending_knocks(&self) -> Vec<JoinRequest> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard
            .pending_knocks
            .iter()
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

    /// Connects to `addr` over TCP, performs ML-DSA-65 mutual authentication,
    /// exchanges knock/proof-chain frames if needed, and keeps any joined link alive.
    pub async fn dial_peer(
        self: &Arc<Self>,
        addr: SocketAddr,
        pending_join: Option<JoinRequest>,
    ) -> Result<DialOutcome, TransportError> {
        // A startup retry can overlap a foreground sync. Replacing a socket
        // while the other end is still promoting it breaks the live link.
        // Share only overlapping successful dials, never cache a stale result.
        let flight = {
            let mut active = self.dials.lock().expect("dial table poisoned");
            active.retain(|_, entry| entry.strong_count() > 0);
            active
                .get(&addr)
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| {
                    let flight = Arc::new(tokio::sync::Mutex::new(false));
                    active.insert(addr, Arc::downgrade(&flight));
                    flight
                })
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut joined = flight.lock().await;
            if *joined
                && self
                    .state
                    .lock()
                    .expect("peer state lock poisoned")
                    .links
                    .iter()
                    .any(|(_, link)| {
                        link.state == LinkState::Joined
                            && link
                                .address
                                .as_ref()
                                .is_some_and(|a| a.0 == addr.to_string())
                    })
            {
                return Ok(DialOutcome::Joined);
            }
            let outcome = self.dial_peer_inner(addr, pending_join).await?;
            *joined = outcome == DialOutcome::Joined;
            Ok(outcome)
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    /// Signals listener and all live link tasks to exit cleanly.
    pub async fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
        {
            let mut guard = self.state.lock().expect("peer state lock poisoned");
            let peers: Vec<MachineKeyId> = guard.active_conns.keys().cloned().collect();
            for peer in peers {
                close_peer_conn_locked(&mut guard, &peer);
            }
        }

        let listener_handle = self
            .listener_handle
            .lock()
            .expect("listener handle lock poisoned")
            .take();
        if let Some(handle) = listener_handle {
            let _ = handle.await;
        }

        let handles = {
            let mut guard = self
                .link_handles
                .lock()
                .expect("link handles lock poisoned");
            std::mem::take(&mut *guard)
        };
        // A closing peer may no longer drain TLS, including a proof already
        // being flushed. Bound the whole drain, not each socket in sequence.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        for mut handle in handles {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    async fn dial_peer_inner(
        self: &Arc<Self>,
        addr: SocketAddr,
        pending_join: Option<JoinRequest>,
    ) -> Result<DialOutcome, TransportError> {
        let (mut stream, peer_key_id, client_accepts, server_accepts) =
            self.negotiate(addr, false).await?;
        if !(client_accepts && server_accepts) {
            let had_pending_join = pending_join.is_some();
            if let Some(request) = pending_join {
                write_frame(&mut stream, &WireFrame::KnockRequest { request }).await?;
            } else if client_accepts && !server_accepts {
                let chain = self.proof_chain();
                if !chain.is_empty() {
                    write_frame(&mut stream, &self.knock_proof(chain)).await?;
                } else {
                    write_frame(
                        &mut stream,
                        &WireFrame::KnockDone {
                            accepts_peer: client_accepts,
                        },
                    )
                    .await?;
                }
            } else {
                write_frame(
                    &mut stream,
                    &WireFrame::KnockDone {
                        accepts_peer: client_accepts,
                    },
                )
                .await?;
            }

            match read_proof_or_control(&mut stream).await? {
                WireFrame::KnockRoster { chain, stamp } => {
                    let runtime = self.clone();
                    let peer = peer_key_id.clone();
                    let now_accepts = peer_work(move || {
                        runtime.adopt_and_reconcile(&chain, stamp)?;
                        let guard = runtime.state.lock().expect("peer state lock poisoned");
                        Ok(accepts_peer_locked(&guard, &peer, runtime.kernel.now_ms()))
                    })
                    .await?;
                    write_frame(
                        &mut stream,
                        &WireFrame::KnockDone {
                            accepts_peer: now_accepts,
                        },
                    )
                    .await?;
                    if !(now_accepts && server_accepts) {
                        let mut guard = self.state.lock().expect("peer state lock poisoned");
                        guard
                            .links
                            .apply(&peer_key_id, LinkEvent::KnockRefused { we_called: true });
                        self.publish_kernel_tables(&guard);
                        return Ok(DialOutcome::Refused);
                    }
                }
                WireFrame::KnockDone {
                    accepts_peer: false,
                } => {
                    if had_pending_join {
                        return Ok(DialOutcome::KnockAccepted);
                    }
                    let mut guard = self.state.lock().expect("peer state lock poisoned");
                    guard
                        .links
                        .apply(&peer_key_id, LinkEvent::KnockRefused { we_called: true });
                    self.publish_kernel_tables(&guard);
                    return Ok(DialOutcome::Refused);
                }
                WireFrame::KnockDone { accepts_peer: true } => {
                    if !client_accepts {
                        return Ok(DialOutcome::Refused);
                    }
                }
                other => {
                    return Err(TransportError::InvalidFrame(format!(
                        "unexpected knock response frame: {other:?}"
                    )));
                }
            }
        }

        // Wait for server's LinkSummary confirmation so both sides are Joined before returning.
        let server_version = match read_frame(&mut stream).await? {
            WireFrame::LinkSummary { epoch, number, .. } => (epoch, number),
            WireFrame::LinkAlreadyJoined
                if self.link_state(&peer_key_id) == Some(LinkState::Joined) =>
            {
                return Ok(DialOutcome::Joined);
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected LinkSummary, got {other:?}"
                )));
            }
        };

        let (conn_id, close_rx, summary) =
            match self.promote_to_joined(&peer_key_id, PeerAddress(addr.to_string()), true) {
                Promotion::Joined {
                    conn_id,
                    close_rx,
                    summary,
                } => (conn_id, close_rx, summary),
                Promotion::Refused => return Ok(DialOutcome::Refused),
                Promotion::Reuse => return Ok(DialOutcome::Joined),
            };

        if let Some((epoch, number, roster_hash)) = summary {
            let _ = write_frame(
                &mut stream,
                &WireFrame::LinkSummary {
                    epoch,
                    number,
                    roster_hash,
                },
            )
            .await;
            if (epoch, number) > server_version {
                let chain = self.proof_chain();
                if !chain.is_empty() {
                    let _ = write_frame(&mut stream, &WireFrame::LinkRoster { chain }).await;
                }
            }
        }

        let rt = Arc::clone(self);
        let peer_for_task = peer_key_id.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();
        let handle = tokio::spawn(async move {
            rt.run_live_link(stream, peer_for_task, conn_id, close_rx, shutdown_rx)
                .await;
        });
        let mut handles = self
            .link_handles
            .lock()
            .expect("link handles lock poisoned");
        handles.retain(|h| !h.is_finished());
        handles.push(handle);

        Ok(DialOutcome::Joined)
    }

    async fn handle_incoming(
        self: &Arc<Self>,
        stream: TcpStream,
        peer_addr: SocketAddr,
        permit: OwnedSemaphorePermit,
    ) {
        let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let (mut channel, exporter) = self.door.accept(stream).await?;
            let peer = self
                .incoming_handshake(&mut channel, exporter, peer_addr.ip())
                .await?;
            Ok::<_, TransportError>((channel, peer))
        })
        .await;

        let (mut stream, peer_key_id) = match handshake {
            Ok(Ok((stream, Some(peer)))) => (stream, peer),
            Ok(Ok((_, None))) => return,
            Ok(Err(err)) => {
                tracing::debug!(%peer_addr, error = %err, "incoming certmesh handshake closed");
                return;
            }
            Err(_) => {
                tracing::debug!(%peer_addr, "incoming certmesh handshake timed out");
                return;
            }
        };

        let (conn_id, close_rx, summary) =
            match self.promote_to_joined(&peer_key_id, PeerAddress(peer_addr.to_string()), false) {
                Promotion::Joined {
                    conn_id,
                    close_rx,
                    summary,
                } => (conn_id, close_rx, summary),
                Promotion::Refused => return,
                Promotion::Reuse => {
                    let _ = write_frame(&mut stream, &WireFrame::LinkAlreadyJoined).await;
                    return;
                }
            };

        // Release door capacity as soon as the connection is promoted to an active link.
        drop(permit);

        if let Some((epoch, number, roster_hash)) = summary
            && write_frame(
                &mut stream,
                &WireFrame::LinkSummary {
                    epoch,
                    number,
                    roster_hash,
                },
            )
            .await
            .is_err()
        {
            self.cleanup_ended_link(&peer_key_id, conn_id);
            return;
        }

        let shutdown_rx = self.shutdown_tx.subscribe();
        self.run_live_link(stream, peer_key_id, conn_id, close_rx, shutdown_rx)
            .await;
    }

    fn limit_admission(&self, ip: std::net::IpAddr) -> Result<(), TransportError> {
        if self
            .admission
            .lock()
            .expect("admission limiter")
            .allow(ip, std::time::Instant::now())
        {
            Ok(())
        } else {
            Err(TransportError::Rejected("admission rate limit".into()))
        }
    }

    async fn incoming_handshake(
        self: &Arc<Self>,
        stream: &mut Channel,
        exporter: zeroize::Zeroizing<[u8; 32]>,
        ip: std::net::IpAddr,
    ) -> Result<Option<MachineKeyId>, TransportError> {
        let (peer_key_id, peer_public_key, client_nonce) = match read_frame(stream).await? {
            WireFrame::Hello {
                version,
                key_id,
                public_key,
                nonce_b64,
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(TransportError::UnsupportedVersion(version));
                }
                if public_key.key_id() != key_id {
                    return Err(TransportError::KeyIdMismatch);
                }
                let nonce = decode_nonce(&nonce_b64)?;
                (key_id, public_key, nonce)
            }
            WireFrame::InviteOffer {
                join_string,
                space_name,
                suffix,
                keeper_name,
            } => {
                self.limit_admission(ip)?;
                let handler = self
                    .state
                    .lock()
                    .expect("peer state lock poisoned")
                    .invite_handler
                    .clone();
                let reply = match handler {
                    Some(cb) => {
                        peer_work(move || {
                            Ok(cb(IncomingInviteOffer {
                                join_string,
                                space_name,
                                suffix,
                                keeper_name,
                            }))
                        })
                        .await?
                    }
                    None => InviteOfferReply {
                        accepted: false,
                        pending_confirmation: false,
                        request: None,
                        reason: Some("LAN invite onboarding is disabled on this machine".into()),
                    },
                };
                write_frame(
                    stream,
                    &WireFrame::InviteReply {
                        accepted: reply.accepted,
                        pending_confirmation: reply.pending_confirmation,
                        request: reply.request,
                        reason: reply.reason,
                    },
                )
                .await?;
                return Ok(None);
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Hello or InviteOffer, got {other:?}"
                )));
            }
        };

        let server_nonce = random_nonce();
        let (own_key_id, own_public_key) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            (
                guard.machine_key.key_id(),
                guard.machine_key.public_key().clone(),
            )
        };

        write_frame(
            stream,
            &WireFrame::Hello {
                version: PROTOCOL_VERSION,
                key_id: own_key_id.clone(),
                public_key: own_public_key,
                nonce_b64: URL_SAFE_NO_PAD.encode(server_nonce),
            },
        )
        .await?;

        let transcript = Transcript {
            client_nonce,
            server_nonce,
            exporter,
        };
        let (peer_accepts, control_only) = match read_frame(stream).await? {
            WireFrame::Auth {
                transcript_sig,
                accepts_peer,
                control_only,
                ..
            } => {
                let expected =
                    transcript.proof(Signer::Client, &own_key_id, control_only, accepts_peer);
                peer_work(move || Ok(peer_public_key.verify(&expected, &transcript_sig)?)).await?;
                (accepts_peer, control_only)
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Auth, got {other:?}"
                )));
            }
        };

        let now_ms = self.kernel.now_ms();
        let (server_accepts, epoch, number, roster_hash, key, payload) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
            let (epoch, number, roster_hash) = current_summary_locked(&guard);
            let payload = transcript.proof(Signer::Server, &peer_key_id, control_only, accepts);
            (
                accepts,
                epoch,
                number,
                roster_hash,
                guard.machine_key.clone(),
                payload,
            )
        };
        let server_sig = peer_work(move || Ok(key.sign(&payload)?)).await?;

        write_frame(
            stream,
            &WireFrame::Auth {
                transcript_sig: server_sig,
                control_only,
                accepts_peer: server_accepts,
                epoch,
                number,
                roster_hash,
            },
        )
        .await?;

        // Keep the door permit and handshake deadline for the entire exchange.
        // A concurrent sync redial must not tear down a pending reply.
        if control_only {
            if peer_accepts && server_accepts {
                let request = read_frame(stream).await?;
                self.reply_to_control(stream, &peer_key_id, request).await?;
            }
            return Ok(None);
        }
        if peer_accepts && server_accepts {
            return Ok(Some(peer_key_id));
        }

        // Knock / proof-chain exchange.
        let proof_chain = match read_proof_or_control(stream).await? {
            WireFrame::KnockRequest { request } => {
                self.limit_admission(ip)?;
                if request.machine_key_id != peer_key_id {
                    return Err(TransportError::Rejected(
                        "knock request machine_key_id does not match authenticated peer".into(),
                    ));
                }
                let runtime = self.clone();
                let caller = peer_key_id.clone();
                peer_work(move || {
                    let peer_key_id = caller;
                    let now_ms = runtime.kernel.now_ms();
                    let guard = runtime.state.lock().expect("peer state lock poisoned");
                    let pin =
                        guard.store.pin().cloned().ok_or_else(|| {
                            TransportError::Rejected("node has no space pin".into())
                        })?;
                    drop(guard);
                    request.verify(&pin)?;
                    let phrase = request
                        .phrase()
                        .map(|p| p.join(" "))
                        .unwrap_or_else(|_| "unknown".into());
                    let mut guard = runtime.state.lock().expect("peer state lock poisoned");
                    if guard.store.pin() != Some(&pin) {
                        return Err(TransportError::Rejected("space changed".into()));
                    }
                    let (evidence_kind, evidence_summary) =
                        match super::service::active_secret(&mut guard.active_invite, now_ms) {
                            Some(secret)
                                if request.verify_invite(&pin, secret).unwrap_or(false) =>
                            {
                                ("invite", format!("Invite verified · phrase: {phrase}"))
                            }
                            _ => ("phrase", format!("Phrase: {phrase}")),
                        };
                    let already_member = guard
                        .store
                        .current()
                        .is_some_and(|r| r.body.member(&request.machine_key_id).is_some());
                    if !already_member {
                        let req_name = request.requested_name.clone();
                        if let Some(existing) = guard
                            .pending_knocks
                            .iter_mut()
                            .find(|k| k.request.request_id == request.request_id)
                        {
                            existing.request = request;
                            existing.evidence_kind = evidence_kind;
                            existing.evidence_summary = evidence_summary;
                            existing.received_at_ms = now_ms;
                        } else {
                            if guard.pending_knocks.len() >= super::admission::MAX_KNOCKS {
                                guard.pending_knocks.remove(0);
                            }
                            guard.pending_knocks.push(RecordedKnock {
                                request,
                                evidence_kind,
                                evidence_summary,
                                received_at_ms: now_ms,
                            });
                        }
                        runtime.publish_kernel_tables(&guard);
                        runtime.kernel.record_activity(
                            "certmesh.knock_received",
                            req_name.clone(),
                            format!("Machine `{req_name}` knocked ({evidence_kind})"),
                        );
                    }

                    Ok(if accepts_peer_locked(&guard, &peer_key_id, now_ms) {
                        Some(guard.store.proof_chain())
                    } else {
                        None
                    })
                })
                .await?
            }
            WireFrame::KnockRoster { chain, stamp } => {
                let runtime = self.clone();
                let peer = peer_key_id.clone();
                let now_accepts = peer_work(move || {
                    runtime.adopt_and_reconcile(&chain, stamp)?;
                    let guard = runtime.state.lock().expect("peer state lock poisoned");
                    Ok(accepts_peer_locked(&guard, &peer, runtime.kernel.now_ms()))
                })
                .await?;
                write_frame(
                    stream,
                    &WireFrame::KnockDone {
                        accepts_peer: now_accepts,
                    },
                )
                .await?;
                return Ok(now_accepts.then_some(peer_key_id));
            }
            WireFrame::KnockDone { .. } => {
                let now_ms = self.kernel.now_ms();
                let guard = self.state.lock().expect("peer state lock poisoned");
                if accepts_peer_locked(&guard, &peer_key_id, now_ms) {
                    Some(guard.store.proof_chain())
                } else {
                    None
                }
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected KnockRequest or KnockDone, got {other:?}"
                )));
            }
        };

        let Some(chain) = proof_chain else {
            write_frame(
                stream,
                &WireFrame::KnockDone {
                    accepts_peer: false,
                },
            )
            .await?;
            return Ok(None);
        };

        // Only offered when `peer_key_id` is listed in our active roster.
        write_frame(stream, &self.knock_proof(chain)).await?;

        match read_frame(stream).await? {
            WireFrame::KnockDone { accepts_peer: true } => Ok(Some(peer_key_id)),
            WireFrame::KnockDone {
                accepts_peer: false,
            } => Ok(None),
            other => Err(TransportError::InvalidFrame(format!(
                "expected KnockDone, got {other:?}"
            ))),
        }
    }

    fn promote_to_joined(
        &self,
        peer_key_id: &MachineKeyId,
        address: PeerAddress,
        outbound: bool,
    ) -> Promotion {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        if !accepts_peer_locked(&guard, peer_key_id, now_ms) || *self.shutdown_tx.borrow() {
            return Promotion::Refused;
        }
        // Two simultaneous dials otherwise each close the socket selected by
        // the other endpoint. During handshake overlap, both keep the socket
        // initiated by the smaller authenticated machine ID. Later reconnects
        // can replace even a half-open connection in either direction.
        if let Some(active) = guard.active_conns.get(peer_key_id)
            && active.outbound != outbound
            && active.since.elapsed() < HANDSHAKE_TIMEOUT
            && active.outbound == (guard.store.own_key_id().0 < peer_key_id.0)
        {
            return Promotion::Reuse;
        }

        let conn_id = koi_roster::ConnId(guard.next_conn_id);
        guard.next_conn_id += 1;

        let effects = guard.links.apply(
            peer_key_id,
            LinkEvent::BecameLink {
                conn: conn_id,
                address,
            },
        );
        for effect in effects {
            if let LinkEffect::Close(old_conn) = effect
                && guard.conn_ids.get(peer_key_id) == Some(&old_conn)
            {
                close_peer_conn_locked(&mut guard, peer_key_id);
            }
        }

        let (close_tx, close_rx) = watch::channel(false);
        if let Some(prev_tx) = guard.active_conns.insert(
            peer_key_id.clone(),
            ActiveConnection {
                close: close_tx,
                outbound,
                since: tokio::time::Instant::now(),
            },
        ) {
            let _ = prev_tx.close.send(true);
        }
        guard.conn_ids.insert(peer_key_id.clone(), conn_id);

        let summary = guard
            .store
            .current()
            .map(|r| (r.body.epoch, r.body.number, r.hash.clone()));

        self.publish_kernel_tables(&guard);
        Promotion::Joined {
            conn_id,
            close_rx,
            summary,
        }
    }

    async fn reply_to_control(
        self: &Arc<Self>,
        stream: &mut Channel,
        peer: &MachineKeyId,
        request: WireFrame,
    ) -> Result<(), TransportError> {
        // Membership may have changed while waiting for the request. Drop the
        // lock before calling any handler, which can itself change the roster.
        let (transfer, reclaim, rename, roster_hash) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            if *self.shutdown_tx.borrow()
                || !accepts_peer_locked(&guard, peer, self.kernel.now_ms())
            {
                return Err(TransportError::Rejected("inactive control peer".into()));
            }
            (
                guard.operator_transfer_handler.clone(),
                guard.operator_reclaim_handler.clone(),
                guard.rename_request_handler.clone(),
                guard
                    .store
                    .current()
                    .ok_or(RosterError::NoPin)?
                    .hash
                    .clone(),
            )
        };
        let caller = peer.clone();
        let reply = peer_work(move || {
            let peer = caller;
            Ok(match request {
                WireFrame::OperatorTransfer {
                    operator_key_pkcs8_b64,
                    web_root,
                } => {
                    let outcome = match transfer {
                        Some(cb) => cb(peer.clone(), operator_key_pkcs8_b64, web_root),
                        None => OperatorTransferOutcome {
                            accepted: false,
                            reason: Some("operator transfer handler unavailable".into()),
                        },
                    };
                    WireFrame::OperatorTransferAck {
                        accepted: outcome.accepted,
                        reason: outcome.reason,
                    }
                }
                WireFrame::OperatorReclaimRequest => {
                    let outcome = match reclaim {
                        Some(cb) => cb(peer.clone()),
                        None => OperatorReclaimOutcome {
                            accepted: false,
                            operator_key_pkcs8_b64: None,
                            web_root: None,
                            reason: Some("operator reclaim handler unavailable".into()),
                        },
                    };
                    WireFrame::OperatorReclaimReply {
                        challenge: random_nonce(),
                        accepted: outcome.accepted,
                        operator_key_pkcs8_b64: outcome.operator_key_pkcs8_b64,
                        web_root: outcome.web_root,
                        reason: outcome.reason,
                    }
                }
                WireFrame::RenameRequest { new_name } => {
                    let outcome = match rename {
                        Some(cb) => cb(peer.clone(), new_name),
                        None => RenameRequestOutcome {
                            accepted: false,
                            pending: false,
                            reason: Some("rename request handler unavailable".into()),
                        },
                    };
                    WireFrame::RenameReply {
                        accepted: outcome.accepted,
                        pending: outcome.pending,
                        reason: outcome.reason,
                    }
                }
                _ => {
                    return Err(TransportError::InvalidFrame(
                        "expected a control request".into(),
                    ));
                }
            })
        })
        .await?;
        write_frame(stream, &reply).await?;
        if let WireFrame::OperatorReclaimReply {
            accepted: true,
            challenge,
            ..
        } = reply
        {
            let WireFrame::OperatorReclaimAck { signature } =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(stream))
                    .await
                    .map_err(|_| TransportError::Timeout)??
            else {
                return Err(TransportError::InvalidFrame(
                    "expected signed reclaim acknowledgement".into(),
                ));
            };
            let runtime = self.clone();
            let caller = peer.clone();
            peer_work(move || {
                let peer = &caller;
                {
                    let guard = runtime.state.lock().expect("peer state lock poisoned");
                    if !accepts_peer_locked(&guard, peer, runtime.kernel.now_ms()) {
                        return Err(TransportError::Rejected("inactive reclaim peer".into()));
                    }
                    let member = guard
                        .store
                        .current()
                        .and_then(|r| r.body.member(peer))
                        .ok_or(RosterError::InvalidSigner)?;
                    member
                        .public_key
                        .verify_with_label(RECLAIM_ACK, &challenge, &signature)?;
                }
                runtime
                    .reclaim_participants()?
                    .0
                    .finish_reclaim(peer, &roster_hash)
                    .map_err(|e| TransportError::Rejected(e.to_string()))?;
                Ok(())
            })
            .await?;
            write_frame(stream, &WireFrame::OperatorReclaimComplete).await?;
        }
        Ok(())
    }

    async fn run_live_link(
        self: &Arc<Self>,
        mut stream: Channel,
        peer_key_id: MachineKeyId,
        conn_id: koi_roster::ConnId,
        mut close_rx: watch::Receiver<bool>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut reader = FrameReader::new(MAX_PROOF_BYTES);
        let mut last_rx_at = tokio::time::Instant::now();
        let start = last_rx_at + LINK_KEEPALIVE_INTERVAL;
        let mut keepalive = tokio::time::interval_at(start, LINK_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut known_hash = None;
        let mut roster_rx = self.roster_tx.subscribe();
        let _ = roster_rx.borrow_and_update();
        let mut stamp_rx = self.stamp_tx.subscribe();
        stamp_rx.mark_changed();
        let mut sent = HashMap::new();

        // If we are a keeper holding the space's WebRootBundle, immediately issue and
        // deliver this peer's own name-constrained MachineWebAuthority + public Web Root CA
        // over the mutually-authenticated ML-DSA-65 link (ADR-048 §5).
        let mut last_issued_peer_name: Option<String> = None;
        if let Some((peer_name, root_cert_pem, authority)) =
            self.issue_web_cert_for_peer(&peer_key_id)
        {
            if write_frame(
                &mut stream,
                &WireFrame::MachineWebCert {
                    root_cert_pem,
                    authority,
                },
            )
            .await
            .is_err()
            {
                let _ = stream.shutdown().await;
                self.cleanup_ended_link(&peer_key_id, conn_id);
                return;
            }
            last_issued_peer_name = Some(peer_name);
        }

        // If this peer also holds `Duty::Keeper`, share the space's WebRootBundle so
        // it operates as a full co-keeper even when the founding keeper sleeps.
        if let Some(bundle) = self.keeper_web_root_for_peer(&peer_key_id)
            && write_frame(&mut stream, &WireFrame::KeeperWebRoot { bundle })
                .await
                .is_err()
        {
            let _ = stream.shutdown().await;
            self.cleanup_ended_link(&peer_key_id, conn_id);
            return;
        }

        loop {
            if *close_rx.borrow() || *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = close_rx.changed() => {
                    if *close_rx.borrow() {
                        break;
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                Ok(()) = stamp_rx.changed() => {
                    let stamps = self.unsent_stamps(&mut sent);
                    for stamp in stamps {
                        if write_frame(&mut stream,&WireFrame::LinkStamp {stamp}).await.is_err() {
                            self.cleanup_ended_link(&peer_key_id,conn_id);
                            return;
                        }
                    }
                }
                changed = roster_rx.changed() => {
                    if changed.is_ok() {
                        let chain = roster_rx.borrow_and_update().clone();
                        if let Some(chain) = chain
                            && !chain.is_empty()
                        {
                            // Adoption fans out to all links. Do not echo a large
                            // proof to the same peer that just supplied it.
                            if chain.last().map(|r| &r.hash) != known_hash.as_ref()
                                && write_frame(&mut stream, &WireFrame::LinkRoster { chain }).await.is_err() {
                                break;
                            }
                            if let Some(current_name) = self.member_name_for_peer(&peer_key_id)
                                && last_issued_peer_name.as_deref() != Some(current_name.as_str())
                                && let Some((peer_name, root_cert_pem, authority)) =
                                    self.issue_web_cert_for_peer(&peer_key_id)
                            {
                                if write_frame(
                                    &mut stream,
                                    &WireFrame::MachineWebCert {
                                        root_cert_pem,
                                        authority,
                                    },
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                last_issued_peer_name = Some(peer_name);
                            }
                            if let Some(bundle) = self.keeper_web_root_for_peer(&peer_key_id)
                                && write_frame(&mut stream, &WireFrame::KeeperWebRoot { bundle }).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                _ = keepalive.tick() => {
                    if write_frame(&mut stream, &WireFrame::LinkPing).await.is_err() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(last_rx_at + LINK_KEEPALIVE_INTERVAL * 3) => break,
                frame = reader.next(&mut stream) => {
                    let received_at = tokio::time::Instant::now();
                    match frame {
                        Ok(WireFrame::LinkPing) => {
                            if write_frame(&mut stream, &WireFrame::LinkPong).await.is_err() {
                                break;
                            }
                        }
                        Ok(WireFrame::LinkPong) => {}
                        Ok(WireFrame::LinkStamp {stamp}) => {
                            let runtime=self.clone();let peer_key_id=peer_key_id.clone();
                            if let Err(error) = peer_work(move||runtime.receive_stamp(stamp,&peer_key_id,conn_id)).await {
                                tracing::debug!(%error, "discarded keeper stamp");
                                continue;
                            }
                        }
                        Ok(WireFrame::LinkSummary { epoch, number, .. }) => {
                            if let Some(chain) = self.newer_proof_chain_than(epoch, number)
                                && write_frame(&mut stream, &WireFrame::LinkRoster { chain }).await.is_err()
                            {
                                break;
                            }
                        }
                        Ok(WireFrame::LinkRoster { chain }) => {
                            let hash=chain.last().map(|r|r.hash.clone());
                            let runtime=self.clone();
                            if peer_work(move||runtime.adopt_and_reconcile(&chain,None)).await.is_err(){continue;}
                            known_hash=hash;
                        }
                        Ok(WireFrame::MachineWebCert {
                            root_cert_pem,
                            authority,
                        }) => {
                            let runtime=self.clone();let peer_key_id=peer_key_id.clone();
                            if let Err(error) = peer_work(move||runtime.accept_authority(&peer_key_id, conn_id, authority::Offer::Machine(root_cert_pem,authority))).await {
                                tracing::warn!(%error,"rejected machine web authority");
                                continue;
                            }
                        }
                        Ok(WireFrame::KeeperWebRoot { bundle }) => {
                            let runtime=self.clone();let peer_key_id=peer_key_id.clone();
                            if let Err(error) = peer_work(move||runtime.accept_authority(&peer_key_id, conn_id, authority::Offer::Keeper(bundle))).await {
                                tracing::warn!(%error,"rejected keeper web root");
                                continue;
                            }
                        }
                        // Governance requires a separately signed control channel.
                        Ok(_) => break,
                        Err(_) => break,
                    }
                    last_rx_at = received_at;
                }
            }
        }

        let _ = stream.shutdown().await;
        self.cleanup_ended_link(&peer_key_id, conn_id);
    }

    fn member_name_for_peer(&self, peer_key_id: &MachineKeyId) -> Option<String> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard
            .store
            .current()?
            .body
            .members
            .iter()
            .find(|m| m.key_id == *peer_key_id)
            .map(|m| m.name.clone())
    }

    fn issue_web_cert_for_peer(
        &self,
        peer_key_id: &MachineKeyId,
    ) -> Option<(String, String, MachineWebAuthority)> {
        let (bundle, peer_name) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            if !can_issue(&guard, peer_key_id, self.kernel.now_ms()) {
                return None;
            }
            let bundle = guard.web_root_bundle.clone()?;
            let peer_name = guard
                .store
                .current()?
                .body
                .members
                .iter()
                .find(|m| m.key_id == *peer_key_id)
                .map(|m| m.name.clone())?;
            (bundle, peer_name)
        };
        let authority =
            web::issue_machine_authority(&bundle, &koi_wire::sanitize_dns_label(&peer_name), 30)
                .ok()?;
        Some((peer_name, bundle.root_cert_pem.clone(), authority))
    }

    fn keeper_web_root_for_peer(&self, peer_key_id: &MachineKeyId) -> Option<WebRootBundle> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        if !can_issue(&guard, peer_key_id, self.kernel.now_ms()) {
            return None;
        }
        let bundle = guard.web_root_bundle.clone()?;
        let is_keeper = guard
            .store
            .current()?
            .body
            .member(peer_key_id)?
            .duties
            .contains(&koi_roster::Duty::Keeper);
        is_keeper.then_some(bundle)
    }

    fn newer_proof_chain_than(
        &self,
        peer_epoch: u64,
        peer_number: u64,
    ) -> Option<Vec<SignedRoster>> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        let cur = guard.store.current()?;
        if (cur.body.epoch, cur.body.number) > (peer_epoch, peer_number) {
            Some(guard.store.proof_chain())
        } else {
            None
        }
    }

    fn adopt_and_reconcile(
        &self,
        chain: &[SignedRoster],
        stamp: Option<SignedStamp>,
    ) -> Result<(), TransportError> {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        self.adopt_proof(&mut guard, chain, stamp)?;
        let active_keys = guard.store.active_member_keys();
        let effects = guard.links.sync_roster(&active_keys);
        for effect in effects {
            if matches!(effect.effect, LinkEffect::Close(_) | LinkEffect::DeleteLink) {
                close_peer_conn_locked(&mut guard, &effect.peer_key);
            }
        }
        let active_set: HashSet<MachineKeyId> = active_keys.into_iter().collect();
        guard
            .pending_knocks
            .retain(|k| !active_set.contains(&k.request.machine_key_id));
        let stale_conns: Vec<MachineKeyId> = guard
            .active_conns
            .keys()
            .filter(|k| !active_set.contains(*k))
            .cloned()
            .collect();
        for peer_key in stale_conns {
            close_peer_conn_locked(&mut guard, &peer_key);
        }

        self.publish_kernel_tables(&guard);
        Ok(())
    }

    fn cleanup_ended_link(&self, peer_key_id: &MachineKeyId, conn_id: koi_roster::ConnId) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        if guard.conn_ids.get(peer_key_id) == Some(&conn_id) {
            guard.conn_ids.remove(peer_key_id);
            guard.active_conns.remove(peer_key_id);
            guard
                .links
                .apply(peer_key_id, LinkEvent::ConnectionEnded { conn: conn_id });
            self.publish_kernel_tables(&guard);
        }
    }

    fn publish_kernel_tables(&self, guard: &PeerState) {
        let mut links = Vec::new();
        let name_by_key: HashMap<&str, &str> = guard
            .store
            .current()
            .map(|r| {
                r.body
                    .members
                    .iter()
                    .map(|m| (m.key_id.0.as_str(), m.name.as_str()))
                    .collect()
            })
            .unwrap_or_default();

        for (peer_id, link) in guard.links.iter() {
            links.push(LinkRow {
                peer_key_id: peer_id.0.clone(),
                peer_name: name_by_key
                    .get(peer_id.0.as_str())
                    .copied()
                    .unwrap_or("unknown")
                    .to_owned(),
                state: link.state.as_str().to_owned(),
                address: link
                    .address
                    .as_ref()
                    .map(|a| a.0.clone())
                    .unwrap_or_default(),
                address_proven: link.address_proven,
                peer_can_call_us: link.state == LinkState::Joined,
            });
        }

        let knocks: Vec<KnockRow> = guard
            .pending_knocks
            .iter()
            .map(|entry| {
                let collision_warning = guard
                    .store
                    .current()
                    .and_then(|r| {
                        r.body
                            .members
                            .iter()
                            .find(|m| m.name.eq_ignore_ascii_case(&entry.request.requested_name))
                    })
                    .map(|m| format!("Collides with existing member `{}`", m.name))
                    .unwrap_or_default();

                KnockRow {
                    request_id: entry.request.request_id.clone(),
                    requested_name: entry.request.requested_name.clone(),
                    machine_key_id: entry.request.machine_key_id.0.clone(),
                    address: entry
                        .request
                        .address_hint
                        .as_ref()
                        .map(|a| a.0.clone())
                        .unwrap_or_default(),
                    evidence_kind: entry.evidence_kind.to_owned(),
                    evidence_summary: entry.evidence_summary.clone(),
                    collision_warning,
                    received_at_ms: entry.received_at_ms,
                }
            })
            .collect();

        let rev = self.kernel.store().global_rev_counter();
        if guard.store.current().is_some() {
            let (machines, attention) = super::projection::roster_rows(
                &guard.store,
                &guard.links,
                guard.machine_key.key_id(),
                guard.web_root_bundle.is_some() || guard.received_web_cert.is_some(),
                self.kernel.now_ms(),
            );
            self.kernel
                .store()
                .set_attention_slice("certmesh", attention);
            self.kernel
                .store()
                .machines
                .publish_if_changed(machines, Coverage::Available, rev);
        }
        self.kernel
            .store()
            .links
            .publish_if_changed(links, Coverage::Available, rev);
        self.kernel
            .store()
            .knocks
            .publish_if_changed(knocks, Coverage::Available, rev);
    }
}

async fn accept_loop(
    listener: TcpListener,
    weak_rt: Weak<PeerRuntime>,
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

        let Some(rt) = weak_rt.upgrade() else {
            break;
        };

        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "certmesh tcp accept error");
                accept_backoff().await;
                continue;
            }
        };

        let Ok(permit) = Arc::clone(&rt.door_semaphore).try_acquire_owned() else {
            tracing::warn!(%peer_addr, "certmesh door full ({DOOR_CAPACITY}); dropping connection");
            drop(stream);
            continue;
        };

        let rt_task = Arc::clone(&rt);
        let handle = tokio::spawn(async move {
            rt_task.handle_incoming(stream, peer_addr, permit).await;
        });
        let mut handles = rt.link_handles.lock().expect("link handles lock poisoned");
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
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

fn check_frame_size(frame: &WireFrame, len: usize) -> Result<(), TransportError> {
    let max = match frame {
        WireFrame::KnockRoster { .. } | WireFrame::LinkRoster { .. } => MAX_PROOF_BYTES,
        _ => MAX_FRAME_BYTES,
    };
    if len > max {
        return Err(TransportError::FrameTooLarge(len, max));
    }
    Ok(())
}

async fn write_frame(stream: &mut Channel, frame: &WireFrame) -> Result<(), TransportError> {
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(frame)?);
    check_frame_size(frame, payload.len())?;
    let len_prefix = (payload.len() as u32).to_be_bytes();
    // A peer that stops reading must not stall the link inside a select arm.
    tokio::time::timeout(LINK_KEEPALIVE_INTERVAL, async {
        stream.write_all(&len_prefix).await?;
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout)??;
    Ok(())
}

async fn read_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<WireFrame, TransportError> {
    read_bounded_frame(stream, MAX_FRAME_BYTES).await
}

async fn read_proof_or_control(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<WireFrame, TransportError> {
    read_bounded_frame(stream, MAX_PROOF_BYTES).await
}

pub(super) async fn accept_backoff() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

async fn read_bounded_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    max: usize,
) -> Result<WireFrame, TransportError> {
    FrameReader::new(max).next(stream).await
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
