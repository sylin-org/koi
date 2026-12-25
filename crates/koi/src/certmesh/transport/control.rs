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
    ) -> Result<(Arc<crate::certmesh::node::CertmeshNode>, Arc<KeyPair>), TransportError> {
        let guard = crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        let owner = guard
            .owner
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| TransportError::Rejected("missing operator journal".into()))?;
        Ok((owner, Arc::clone(&guard.machine_key)))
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
        let (transfer, reclaim, rename, roster_hash) = {
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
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
                    let guard = crate::kernel::sync::lock_authority(
                        &runtime.state,
                        "peer state lock poisoned",
                    );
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
}
