//! Real ML-DSA-65 authenticated peer-to-peer TCP link and door transport (ADR-048 §14).
//!
//! Boundary law: may import only `koi_roster`, `crate::kernel`, and
//! `crate::certmesh::service` (plus standard/async/crypto crates).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use koi_roster::{
    Duty, JoinRequest, KeyPair, LinkEffect, LinkEvent, LinkState, LinkTable, MachineKeyId,
    MeshStore, PeerAddress, PublicKey, RosterError, Signature, SignedRoster, WaitPolicy,
};
use koi_wire::{Coverage, KnockRow, LinkRow, MachineRow};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::certmesh::web::{self, MachineWebAuthority, WebRootBundle};
use crate::kernel::Kernel;

/// Wire protocol version for ADR-048 §14 peer transport.
pub const PROTOCOL_VERSION: u8 = 1;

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
const LINK_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const LABEL_LINK_AUTH: &[u8] = b"koi-certmesh/link-auth/v1\0";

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

/// JSON-encoded frames exchanged over the length-prefixed TCP stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    },
    KnockDone {
        accepts_peer: bool,
    },
    LinkSummary {
        epoch: u64,
        number: u64,
        roster_hash: String,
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
        operator_key_pkcs8_b64: String,
        web_root: Option<WebRootBundle>,
    },
    OperatorTransferAck {
        accepted: bool,
        reason: Option<String>,
    },
    /// Mutually-authenticated graceful reclaim request from the original delegator.
    OperatorReclaimRequest,
    OperatorReclaimReply {
        accepted: bool,
        operator_key_pkcs8_b64: Option<String>,
        web_root: Option<WebRootBundle>,
        reason: Option<String>,
    },
    InviteOffer {
        join_string: String,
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
}

/// Incoming LAN invite offer delivered by a keeper to an `Outside` machine's door.
#[derive(Debug, Clone)]
pub struct IncomingInviteOffer {
    pub join_string: String,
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
#[derive(Debug, Clone)]
pub struct OperatorReclaimOutcome {
    pub accepted: bool,
    pub operator_key_pkcs8_b64: Option<String>,
    pub web_root: Option<WebRootBundle>,
    pub reason: Option<String>,
}

/// Callback invoked when an authenticated peer sends `WireFrame::OperatorTransfer`.
pub type OperatorTransferHandler = Arc<
    dyn Fn(MachineKeyId, String, Option<WebRootBundle>) -> OperatorTransferOutcome + Send + Sync,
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

struct PeerState {
    machine_key: KeyPair,
    store: MeshStore,
    links: LinkTable,
    active_invite: Option<koi_roster::InviteSecret>,
    pending_knocks: Vec<RecordedKnock>,
    active_conns: HashMap<MachineKeyId, watch::Sender<bool>>,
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
    door_semaphore: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    roster_tx: watch::Sender<Option<Vec<SignedRoster>>>,
    web_cert_tx: watch::Sender<Option<(String, MachineWebAuthority)>>,
    listener_handle: Mutex<Option<JoinHandle<()>>>,
    link_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for PeerRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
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
            || !matches!(
                guard.store.freshness(self.kernel.now_ms()),
                Some(koi_roster::Freshness::Fresh { .. })
            )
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

        let own_key_id = machine_key.key_id();
        let mut links = LinkTable::new(own_key_id, WaitPolicy::default());
        links.sync_roster(&store.active_member_keys());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let initial_chain = store.current().map(|_| store.proof_chain());
        let (roster_tx, _) = watch::channel(initial_chain);
        let (web_cert_tx, _) = watch::channel(None);

        let state = Arc::new(Mutex::new(PeerState {
            machine_key,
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

        let runtime = Arc::new(Self {
            local_addr,
            kernel,
            state,
            door_semaphore: Arc::new(Semaphore::new(DOOR_CAPACITY)),
            shutdown_tx,
            roster_tx,
            web_cert_tx,
            listener_handle: Mutex::new(None),
            link_handles: Mutex::new(Vec::new()),
        });

        {
            let guard = runtime.state.lock().expect("peer state lock poisoned");
            runtime.publish_kernel_tables(&guard);
        }

        let weak_rt = Arc::downgrade(&runtime);
        let accept_handle = tokio::spawn(accept_loop(listener, weak_rt, shutdown_rx));
        *runtime
            .listener_handle
            .lock()
            .expect("listener handle lock poisoned") = Some(accept_handle);

        Ok(runtime)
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
        guard.active_invite = invite;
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
        operator_key_pkcs8_b64: String,
        web_root: Option<WebRootBundle>,
    ) -> Result<OperatorTransferOutcome, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, _peer_id) = self.dial_authenticated_peer(addr).await?;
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
    ) -> Result<OperatorReclaimOutcome, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, _peer_id) = self.dial_authenticated_peer(addr).await?;
            write_frame(&mut stream, &WireFrame::OperatorReclaimRequest).await?;
            for _ in 0..8 {
                match read_frame(&mut stream).await? {
                    WireFrame::OperatorReclaimReply {
                        accepted,
                        operator_key_pkcs8_b64,
                        web_root,
                        reason,
                    } => {
                        let _ = stream.shutdown().await;
                        return Ok(OperatorReclaimOutcome {
                            accepted,
                            operator_key_pkcs8_b64,
                            web_root,
                            reason,
                        });
                    }
                    WireFrame::LinkSummary { .. }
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

    async fn dial_authenticated_peer(
        &self,
        addr: SocketAddr,
    ) -> Result<(TcpStream, MachineKeyId), TransportError> {
        let mut stream = TcpStream::connect(addr).await?;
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
        let (client_accepts, epoch, number, roster_hash, client_sig) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
            let (epoch, number, roster_hash) = current_summary_locked(&guard);
            let payload = auth_transcript(&client_nonce, &server_nonce, &peer_key_id);
            let sig = guard.machine_key.sign(&payload)?;
            (accepts, epoch, number, roster_hash, sig)
        };
        write_frame(
            &mut stream,
            &WireFrame::Auth {
                transcript_sig: client_sig,
                control_only: true,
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
                ..
            } => {
                let expected = auth_transcript(&client_nonce, &server_nonce, &own_key_id);
                peer_public_key.verify(&expected, &transcript_sig)?;
                accepts_peer
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Auth, got {other:?}"
                )));
            }
        };
        if !(client_accepts && server_accepts) {
            return Err(TransportError::Rejected(
                "both peers must be active roster members for operator transfer/reclaim".into(),
            ));
        }
        Ok((stream, peer_key_id))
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
            let mut stream = TcpStream::connect(addr).await?;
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
        let _ = self.roster_tx.send(Some(chain));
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
        let outcome =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.dial_peer_inner(addr, pending_join))
                .await
                .map_err(|_| TransportError::Timeout)??;
        Ok(outcome)
    }

    /// Signals listener and all live link tasks to exit cleanly.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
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
        for handle in handles {
            let _ = handle.await;
        }
    }

    async fn dial_peer_inner(
        self: &Arc<Self>,
        addr: SocketAddr,
        pending_join: Option<JoinRequest>,
    ) -> Result<DialOutcome, TransportError> {
        let mut stream = TcpStream::connect(addr).await?;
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
        let (client_accepts, epoch, number, roster_hash, client_sig) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
            let (epoch, number, roster_hash) = current_summary_locked(&guard);
            let payload = auth_transcript(&client_nonce, &server_nonce, &peer_key_id);
            let sig = guard.machine_key.sign(&payload)?;
            (accepts, epoch, number, roster_hash, sig)
        };

        write_frame(
            &mut stream,
            &WireFrame::Auth {
                transcript_sig: client_sig,
                control_only: false,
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
                ..
            } => {
                let expected = auth_transcript(&client_nonce, &server_nonce, &own_key_id);
                peer_public_key.verify(&expected, &transcript_sig)?;
                accepts_peer
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Auth, got {other:?}"
                )));
            }
        };

        if !(client_accepts && server_accepts) {
            let had_pending_join = pending_join.is_some();
            if let Some(request) = pending_join {
                write_frame(&mut stream, &WireFrame::KnockRequest { request }).await?;
            } else if client_accepts && !server_accepts {
                let chain = self.current_proof_chain();
                if !chain.is_empty() {
                    write_frame(&mut stream, &WireFrame::KnockRoster { chain }).await?;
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
                WireFrame::KnockRoster { chain } => {
                    let now_ms = self.kernel.now_ms();
                    let now_accepts = {
                        let mut guard = self.state.lock().expect("peer state lock poisoned");
                        guard.store.apply_proof(&chain)?;
                        let active_keys = guard.store.active_member_keys();
                        let effects = guard.links.sync_roster(&active_keys);
                        for effect in effects {
                            if matches!(
                                effect.effect,
                                LinkEffect::Close(_) | LinkEffect::DeleteLink
                            ) {
                                close_peer_conn_locked(&mut guard, &effect.peer_key);
                            }
                        }
                        let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
                        self.publish_kernel_tables(&guard);
                        accepts
                    };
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
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected LinkSummary, got {other:?}"
                )));
            }
        };

        let promoted = self.promote_to_joined(&peer_key_id, PeerAddress(addr.to_string()));
        let Some((conn_id, close_rx, summary)) = promoted else {
            return Ok(DialOutcome::Refused);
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
                let chain = self.current_proof_chain();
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
        mut stream: TcpStream,
        peer_addr: SocketAddr,
        permit: OwnedSemaphorePermit,
    ) {
        let handshake =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.incoming_handshake(&mut stream)).await;

        let peer_key_id = match handshake {
            Ok(Ok(Some(peer_key_id))) => peer_key_id,
            Ok(Ok(None)) => return,
            Ok(Err(err)) => {
                tracing::debug!(%peer_addr, error = %err, "incoming certmesh handshake closed");
                return;
            }
            Err(_) => {
                tracing::debug!(%peer_addr, "incoming certmesh handshake timed out");
                return;
            }
        };

        let Some((conn_id, close_rx, summary)) =
            self.promote_to_joined(&peer_key_id, PeerAddress(peer_addr.to_string()))
        else {
            return;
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

    async fn incoming_handshake(
        &self,
        stream: &mut TcpStream,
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
                let handler = self
                    .state
                    .lock()
                    .expect("peer state lock poisoned")
                    .invite_handler
                    .clone();
                let reply = match handler {
                    Some(cb) => cb(IncomingInviteOffer {
                        join_string,
                        space_name,
                        suffix,
                        keeper_name,
                    }),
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

        let (peer_accepts, control_only) = match read_frame(stream).await? {
            WireFrame::Auth {
                transcript_sig,
                accepts_peer,
                control_only,
                ..
            } => {
                let expected = auth_transcript(&client_nonce, &server_nonce, &own_key_id);
                peer_public_key.verify(&expected, &transcript_sig)?;
                (accepts_peer, control_only)
            }
            other => {
                return Err(TransportError::InvalidFrame(format!(
                    "expected Auth, got {other:?}"
                )));
            }
        };

        let now_ms = self.kernel.now_ms();
        let (server_accepts, epoch, number, roster_hash, server_sig) = {
            let guard = self.state.lock().expect("peer state lock poisoned");
            let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
            let (epoch, number, roster_hash) = current_summary_locked(&guard);
            let payload = auth_transcript(&client_nonce, &server_nonce, &peer_key_id);
            let sig = guard.machine_key.sign(&payload)?;
            (accepts, epoch, number, roster_hash, sig)
        };

        write_frame(
            stream,
            &WireFrame::Auth {
                transcript_sig: server_sig,
                control_only: false,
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
                if request.machine_key_id != peer_key_id {
                    return Err(TransportError::Rejected(
                        "knock request machine_key_id does not match authenticated peer".into(),
                    ));
                }
                let now_ms = self.kernel.now_ms();
                let mut guard = self.state.lock().expect("peer state lock poisoned");
                let pin = guard
                    .store
                    .pin()
                    .cloned()
                    .ok_or_else(|| TransportError::Rejected("node has no space pin".into()))?;
                request.verify(&pin)?;
                let phrase = request
                    .phrase()
                    .map(|p| p.join(" "))
                    .unwrap_or_else(|_| "unknown".into());
                let (evidence_kind, evidence_summary) = match &guard.active_invite {
                    Some(secret) if request.verify_invite(&pin, secret).unwrap_or(false) => {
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
                        guard.pending_knocks.push(RecordedKnock {
                            request,
                            evidence_kind,
                            evidence_summary,
                            received_at_ms: now_ms,
                        });
                    }
                    self.publish_kernel_tables(&guard);
                    self.kernel.record_activity(
                        "certmesh.knock_received",
                        req_name.clone(),
                        format!("Machine `{req_name}` knocked ({evidence_kind})"),
                    );
                }

                if accepts_peer_locked(&guard, &peer_key_id, now_ms) {
                    Some(guard.store.proof_chain())
                } else {
                    None
                }
            }
            WireFrame::KnockRoster { chain } => {
                let now_ms = self.kernel.now_ms();
                let now_accepts = {
                    let mut guard = self.state.lock().expect("peer state lock poisoned");
                    guard.store.apply_proof(&chain)?;
                    let active_keys = guard.store.active_member_keys();
                    let effects = guard.links.sync_roster(&active_keys);
                    for effect in effects {
                        if matches!(effect.effect, LinkEffect::Close(_) | LinkEffect::DeleteLink) {
                            close_peer_conn_locked(&mut guard, &effect.peer_key);
                        }
                    }
                    let accepts = accepts_peer_locked(&guard, &peer_key_id, now_ms);
                    self.publish_kernel_tables(&guard);
                    accepts
                };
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
        write_frame(stream, &WireFrame::KnockRoster { chain }).await?;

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

    #[allow(clippy::type_complexity)]
    fn promote_to_joined(
        &self,
        peer_key_id: &MachineKeyId,
        address: PeerAddress,
    ) -> Option<(
        koi_roster::ConnId,
        watch::Receiver<bool>,
        Option<(u64, u64, String)>,
    )> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        if !accepts_peer_locked(&guard, peer_key_id, now_ms) {
            return None;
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
        if let Some(prev_tx) = guard.active_conns.insert(peer_key_id.clone(), close_tx) {
            let _ = prev_tx.send(true);
        }
        guard.conn_ids.insert(peer_key_id.clone(), conn_id);

        let summary = guard
            .store
            .current()
            .map(|r| (r.body.epoch, r.body.number, r.hash.clone()));

        self.publish_kernel_tables(&guard);
        Some((conn_id, close_rx, summary))
    }

    async fn reply_to_control(
        &self,
        stream: &mut TcpStream,
        peer: &MachineKeyId,
        request: WireFrame,
    ) -> Result<(), TransportError> {
        // Membership may have changed while waiting for the request. Drop the
        // lock before calling any handler, which can itself change the roster.
        let (transfer, reclaim, rename) = {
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
            )
        };
        let reply = match request {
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
        };
        write_frame(stream, &reply).await
    }

    async fn run_live_link(
        &self,
        mut stream: TcpStream,
        peer_key_id: MachineKeyId,
        conn_id: koi_roster::ConnId,
        mut close_rx: watch::Receiver<bool>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let start = tokio::time::Instant::now() + LINK_KEEPALIVE_INTERVAL;
        let mut keepalive = tokio::time::interval_at(start, LINK_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut roster_rx = self.roster_tx.subscribe();
        let _ = roster_rx.borrow_and_update();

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
                changed = roster_rx.changed() => {
                    if changed.is_ok() {
                        let chain = roster_rx.borrow_and_update().clone();
                        if let Some(chain) = chain
                            && !chain.is_empty()
                        {
                            if write_frame(&mut stream, &WireFrame::LinkRoster { chain }).await.is_err() {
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
                frame = read_proof_or_control(&mut stream) => {
                    match frame {
                        Ok(WireFrame::LinkPing) => {
                            if write_frame(&mut stream, &WireFrame::LinkPong).await.is_err() {
                                break;
                            }
                        }
                        Ok(WireFrame::LinkPong) => {}
                        Ok(WireFrame::LinkSummary { epoch, number, .. }) => {
                            if let Some(chain) = self.newer_proof_chain_than(epoch, number)
                                && write_frame(&mut stream, &WireFrame::LinkRoster { chain }).await.is_err()
                            {
                                break;
                            }
                        }
                        Ok(WireFrame::LinkRoster { chain }) => {
                            if let Some(advanced_chain) = self.apply_peer_proof_chain(&chain) {
                                let _ = self.roster_tx.send(Some(advanced_chain));
                            }
                        }
                        Ok(WireFrame::MachineWebCert {
                            root_cert_pem,
                            authority,
                        }) => {
                            self.record_received_web_cert(root_cert_pem, authority);
                        }
                        Ok(WireFrame::KeeperWebRoot { bundle }) => {
                            self.record_received_keeper_web_root(bundle);
                        }
                        // Older v1 clients send governance requests on an ordinary link.
                        Ok(request) => {
                            if self.reply_to_control(&mut stream, &peer_key_id, request).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        let _ = stream.shutdown().await;
        self.cleanup_ended_link(&peer_key_id, conn_id);
    }

    fn current_proof_chain(&self) -> Vec<SignedRoster> {
        let guard = self.state.lock().expect("peer state lock poisoned");
        guard.store.proof_chain()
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
        let authority = web::issue_machine_authority(&bundle, &peer_name, 30).ok()?;
        Some((peer_name, bundle.root_cert_pem.clone(), authority))
    }

    fn keeper_web_root_for_peer(&self, peer_key_id: &MachineKeyId) -> Option<WebRootBundle> {
        let guard = self.state.lock().expect("peer state lock poisoned");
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

    fn record_received_keeper_web_root(&self, bundle: WebRootBundle) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        let own_id = guard.machine_key.key_id();
        let is_keeper = guard
            .store
            .current()
            .and_then(|r| r.body.member(&own_id))
            .is_some_and(|m| m.duties.contains(&koi_roster::Duty::Keeper));
        if !is_keeper {
            return;
        }
        let suffix = bundle.suffix.clone();
        guard.web_root_bundle = Some(bundle.clone());
        guard.received_keeper_web_root = Some(bundle);
        self.publish_kernel_tables(&guard);
        drop(guard);
        self.kernel.record_activity(
            "certmesh.keeper_promoted",
            suffix.clone(),
            format!("Promoted to co-keeper with Web Root CA authority for `*.{suffix}`"),
        );
    }

    fn record_received_web_cert(&self, root_cert_pem: String, authority: MachineWebAuthority) {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        let domain = authority.machine_domain.clone();
        guard.received_web_cert = Some((root_cert_pem.clone(), authority.clone()));
        self.publish_kernel_tables(&guard);
        drop(guard);
        let _ = self.web_cert_tx.send(Some((root_cert_pem, authority)));
        self.kernel.record_activity(
            "certmesh.machine_web_authority_received",
            domain.clone(),
            format!("Received name-constrained machine web authority for `{domain}`"),
        );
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

    fn apply_peer_proof_chain(&self, chain: &[SignedRoster]) -> Option<Vec<SignedRoster>> {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        let before = guard
            .store
            .current()
            .map(|r| (r.body.epoch, r.body.number, r.hash.clone()));
        if guard.store.apply_proof(chain).is_err() {
            return None;
        }
        let after = guard
            .store
            .current()
            .map(|r| (r.body.epoch, r.body.number, r.hash.clone()));
        if after == before {
            return None;
        }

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
        Some(guard.store.proof_chain())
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
        if let Some(current) = guard.store.current() {
            let own_id = guard.machine_key.key_id();
            let now_ms = self.kernel.now_ms();
            let local_state = match guard.store.node_state(now_ms, &guard.links) {
                koi_roster::NodeState::Outside => "outside".to_owned(),
                koi_roster::NodeState::Asking => "asking".to_owned(),
                koi_roster::NodeState::Member => "member".to_owned(),
                koi_roster::NodeState::CutOff { reason } => format!("cut_off:{reason:?}"),
            };
            let machines: Vec<MachineRow> = current
                .body
                .members
                .iter()
                .map(|m| {
                    let is_local = m.key_id == own_id;
                    let duties = m
                        .duties
                        .iter()
                        .map(|d| match d {
                            Duty::Keeper => "keeper",
                            Duty::GuestIssuer => "guest_issuer",
                            Duty::LanNames => "lan_names",
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    MachineRow {
                        machine_key_id: m.key_id.0.clone(),
                        name: m.name.clone(),
                        is_local,
                        duties,
                        state: if is_local {
                            local_state.clone()
                        } else {
                            "listed".to_owned()
                        },
                        web_root_status: if is_local
                            && guard.web_root_bundle.is_none()
                            && guard.received_web_cert.is_none()
                        {
                            "pending".to_owned()
                        } else {
                            "ready".to_owned()
                        },
                        adopted_epoch: current.body.epoch,
                        adopted_number: current.body.number,
                    }
                })
                .collect();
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
        let _ = close_tx.send(true);
    }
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

fn auth_transcript(
    client_nonce: &[u8; NONCE_BYTES],
    server_nonce: &[u8; NONCE_BYTES],
    peer_key_id: &MachineKeyId,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LABEL_LINK_AUTH.len() + NONCE_BYTES * 2 + peer_key_id.0.len());
    out.extend_from_slice(LABEL_LINK_AUTH);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(peer_key_id.0.as_bytes());
    out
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

async fn write_frame(stream: &mut TcpStream, frame: &WireFrame) -> Result<(), TransportError> {
    let payload = serde_json::to_vec(frame)?;
    check_frame_size(frame, payload.len())?;
    let len_prefix = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len_prefix).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> Result<WireFrame, TransportError> {
    read_bounded_frame(stream, MAX_FRAME_BYTES).await
}

async fn read_proof_or_control(stream: &mut TcpStream) -> Result<WireFrame, TransportError> {
    read_bounded_frame(stream, MAX_PROOF_BYTES).await
}

async fn read_bounded_frame(
    stream: &mut TcpStream,
    max: usize,
) -> Result<WireFrame, TransportError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(TransportError::InvalidFrame("empty wire frame".into()));
    }
    if len > max {
        return Err(TransportError::FrameTooLarge(len, max));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    let frame = serde_json::from_slice(&payload)?;
    check_frame_size(&frame, len)?;
    Ok(frame)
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
