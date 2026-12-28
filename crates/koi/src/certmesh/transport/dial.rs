use super::*;

impl PeerRuntime {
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
            let mut active =
                crate::kernel::sync::lock_authority(&self.dials, "dial table poisoned");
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
                        let guard = crate::kernel::sync::lock_authority(
                            &runtime.state,
                            "peer state lock poisoned",
                        );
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
                        let mut guard = crate::kernel::sync::lock_authority(
                            &self.state,
                            "peer state lock poisoned",
                        );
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
                    let mut guard = crate::kernel::sync::lock_authority(
                        &self.state,
                        "peer state lock poisoned",
                    );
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
        let server_summary = match read_frame(&mut stream).await? {
            WireFrame::LinkSummary {
                epoch,
                number,
                roster_hash,
            } => (epoch, number, roster_hash),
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

        let (conn_id, close_rx, summary) = match self.promote_to_joined(
            &peer_key_id,
            PeerAddress(addr.to_string()),
            true,
            stream.get_ref().0.local_addr().ok().map(|a| a.ip()),
        ) {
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
        }

        let rt = Arc::clone(self);
        let peer_for_task = peer_key_id.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();
        let handle = tokio::spawn(async move {
            rt.run_live_link(
                stream,
                peer_for_task,
                conn_id,
                close_rx,
                shutdown_rx,
                Some(server_summary),
            )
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
    pub(super) async fn handle_incoming(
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

        let (conn_id, close_rx, summary) = match self.promote_to_joined(
            &peer_key_id,
            PeerAddress(peer_addr.to_string()),
            false,
            stream.get_ref().0.local_addr().ok().map(|a| a.ip()),
        ) {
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
        self.run_live_link(stream, peer_key_id, conn_id, close_rx, shutdown_rx, None)
            .await;
    }
    fn promote_to_joined(
        &self,
        peer_key_id: &MachineKeyId,
        address: PeerAddress,
        outbound: bool,
        local_ip: Option<std::net::IpAddr>,
    ) -> Promotion {
        let now_ms = self.kernel.now_ms();
        let mut guard =
            crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        if !accepts_peer_locked(&guard, peer_key_id, now_ms) || *self.shutdown_tx.borrow() {
            return Promotion::Refused;
        }
        // Two simultaneous dials otherwise each close the socket selected by
        // the other endpoint. During handshake overlap, both keep the socket
        // initiated by the smaller authenticated machine ID. Later reconnects
        // can replace even a half-open connection in either direction.
        if let Some(active) = guard.active_conns.get(peer_key_id)
            && active.local_ip == local_ip
            && guard
                .links
                .get(peer_key_id)
                .and_then(|link| link.address.as_ref())
                .and_then(|old| old.0.parse::<SocketAddr>().ok())
                .zip(address.0.parse::<SocketAddr>().ok())
                .is_some_and(|(old, new)| old.ip() == new.ip())
            && active.outbound != outbound
            && active.since.elapsed() < HANDSHAKE_TIMEOUT
            && active.outbound == (guard.store.own_key_id().0 < peer_key_id.0)
        {
            return Promotion::Reuse;
        }

        // A replacement starts its own gossip generation at its proven IP.
        self.gossip_routes.remove_peer(peer_key_id);
        guard.retry_at.remove(peer_key_id);
        let address = if !outbound && let Ok(sock) = address.0.parse::<SocketAddr>() {
            let known = guard
                .peer_addrs
                .get(&peer_key_id.0)
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .filter(|a| a.ip() == sock.ip());
            let hint = guard
                .keeper_hints
                .iter()
                .filter_map(|a| a.parse::<SocketAddr>().ok())
                .find(|a| a.ip() == sock.ip());
            PeerAddress(
                known
                    .or(hint)
                    .unwrap_or_else(|| SocketAddr::new(sock.ip(), self.local_addr.port()))
                    .to_string(),
            )
        } else {
            address
        };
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
                local_ip,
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
}
