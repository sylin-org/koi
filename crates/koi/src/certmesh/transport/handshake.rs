use super::*;

impl PeerRuntime {
    pub(super) async fn dial_authenticated_peer(
        &self,
        addr: SocketAddr,
    ) -> Result<(Channel, MachineKeyId), TransportError> {
        self.dial_channel(addr, true).await
    }
    pub(super) async fn dial_channel(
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
    pub(super) async fn negotiate(
        &self,
        addr: SocketAddr,
        control_only: bool,
    ) -> Result<(Channel, MachineKeyId, bool, bool), TransportError> {
        let (mut stream, exporter) = channel::connect(addr).await?;
        let client_nonce = random_nonce();
        let (own_key_id, own_public_key) = {
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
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
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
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
    pub(super) async fn incoming_handshake(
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
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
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
            let guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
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
                let request = read_proof_or_control(stream).await?;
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
                    let guard = crate::kernel::sync::lock_authority(
                        &runtime.state,
                        "peer state lock poisoned",
                    );
                    let pin =
                        guard.store.pin().cloned().ok_or_else(|| {
                            TransportError::Rejected("node has no space pin".into())
                        })?;
                    drop(guard);
                    request.verify(&pin)?;

                    let mut guard = crate::kernel::sync::lock_authority(
                        &runtime.state,
                        "peer state lock poisoned",
                    );
                    if guard.store.pin() != Some(&pin) {
                        return Err(TransportError::Rejected("space changed".into()));
                    }
                    if !guard.store.is_listed(&peer_key_id) {
                        let name = request.requested_name.clone();
                        guard.enqueue_verified(&pin, request, now_ms);
                        runtime.publish_kernel_tables(&guard);
                        runtime.kernel.record_activity(
                            "certmesh.knock_received",
                            name,
                            "Received a signed join request",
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
                    let guard = crate::kernel::sync::lock_authority(
                        &runtime.state,
                        "peer state lock poisoned",
                    );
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
                let guard =
                    crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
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
}
