use super::*;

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
    /// Unicast service-route gossip exchanged over an authenticated peer link for
    /// multi-subnet / routed discovery without requiring L2 mDNS multicast.
    RouteGossip {
        routes: Vec<gossip::GossipRoute>,
    },
    /// Requests switching an authenticated `KOI/2` control channel into a raw
    /// full-duplex L4 TCP tunnel to a named local upstream (subject to `MeshAclPolicy`).
    TcpTunnelOpen {
        service: String,
    },
    /// Reply indicating whether the L4 TCP tunnel is open and ready for raw stream I/O.
    TcpTunnelReady {
        accepted: bool,
        reason: Option<String>,
    },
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
            Self::RouteGossip { .. } => "RouteGossip",
            Self::TcpTunnelOpen { .. } => "TcpTunnelOpen",
            Self::TcpTunnelReady { .. } => "TcpTunnelReady",
        };
        write!(f, "{kind} [REDACTED]")
    }
}

pub(super) fn check_frame_size(frame: &WireFrame, len: usize) -> Result<(), TransportError> {
    let max = match frame {
        WireFrame::KnockRoster { .. } | WireFrame::LinkRoster { .. } => MAX_PROOF_BYTES,
        _ => MAX_FRAME_BYTES,
    };
    if len > max {
        return Err(TransportError::FrameTooLarge(len, max));
    }
    Ok(())
}

pub(super) async fn write_frame(
    stream: &mut Channel,
    frame: &WireFrame,
) -> Result<(), TransportError> {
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

pub(super) async fn read_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<WireFrame, TransportError> {
    read_bounded_frame(stream, MAX_FRAME_BYTES).await
}

pub(super) async fn read_proof_or_control(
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
