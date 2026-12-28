use super::*;

impl PeerRuntime {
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

    /// Authenticate the expected keeper before sending a handover request.
    pub(in crate::certmesh) async fn operator_rpc(
        self: &Arc<Self>,
        addr: SocketAddr,
        expected: &MachineKeyId,
        request: WireFrame,
    ) -> Result<WireFrame, TransportError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let (mut stream, peer) = self.dial_authenticated_peer(addr).await?;
            if &peer != expected {
                return Err(TransportError::KeyIdMismatch);
            }
            write_frame(&mut stream, &request).await?;
            read_proof_or_control(&mut stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    pub(in crate::certmesh) fn receive_operator_proof(
        &self,
        chain: &[SignedRoster],
    ) -> Result<(), TransportError> {
        let mut guard =
            crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        self.adopt_proof(&mut guard, chain, None)
    }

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
    pub(super) async fn reply_to_control(
        self: &Arc<Self>,
        stream: &mut Channel,
        peer: &MachineKeyId,
        request: WireFrame,
    ) -> Result<(), TransportError> {
        if let WireFrame::TcpTunnelOpen { service } = request {
            return self.handle_tcp_tunnel_open(stream, peer, service).await;
        }
        // Membership may have changed while waiting for the request. Drop the
        // lock before calling any handler, which can itself change the roster.
        let (owner, rename) = {
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
            if *self.shutdown_tx.borrow()
                || !accepts_peer_locked(&guard, peer, self.kernel.now_ms())
            {
                return Err(TransportError::Rejected("inactive control peer".into()));
            }
            (
                guard.owner.as_ref().and_then(Weak::upgrade),
                guard.rename_request_handler.clone(),
            )
        };
        let runtime = self.clone();
        let caller = peer.clone();
        let reply = peer_work(move || {
            let peer = caller;
            Ok(match request {
                WireFrame::OperatorPrepare {
                    chain,
                    authorization,
                    web_root,
                } => {
                    let node = owner.ok_or_else(|| {
                        TransportError::Rejected("operator journal unavailable".into())
                    })?;
                    let proposal = node
                        .receive_prepare(&peer, &chain, authorization, web_root)
                        .map_err(|e| TransportError::Rejected(e.to_string()))?;
                    WireFrame::OperatorPrepared { proposal }
                }
                WireFrame::OperatorReclaim { proposal } => {
                    let node = owner.ok_or_else(|| {
                        TransportError::Rejected("operator journal unavailable".into())
                    })?;
                    let chain = node
                        .commit_handover(&peer, proposal, None)
                        .map_err(|e| TransportError::Rejected(e.to_string()))?;
                    WireFrame::LinkRoster { chain }
                }
                WireFrame::LinkRoster { chain } => {
                    runtime.receive_operator_proof(&chain)?;
                    WireFrame::OperatorCommitted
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
        Ok(())
    }
}
