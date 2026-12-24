use super::*;

impl PeerRuntime {
    pub(super) async fn run_live_link(
        self: &Arc<Self>,
        mut stream: Channel,
        peer_key_id: MachineKeyId,
        conn_id: koi_roster::ConnId,
        mut close_rx: watch::Receiver<bool>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let owner = self
            .state
            .lock()
            .expect("peer state")
            .owner
            .as_ref()
            .and_then(Weak::upgrade);
        if let Some(owner) = owner {
            let peer = peer_key_id.clone();
            if let Err(error) = peer_work(move || {
                owner
                    .remember_peer(&peer, conn_id)
                    .map_err(|err| TransportError::Rejected(err.to_string()))
            })
            .await
            {
                tracing::warn!(%error,"could not save peer address");
            }
        }
        let mut reader = FrameReader::new(MAX_PROOF_BYTES);
        let mut last_rx_at = tokio::time::Instant::now();
        let start = last_rx_at + LINK_KEEPALIVE_INTERVAL;
        let mut keepalive = tokio::time::interval_at(start, LINK_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut broken = false;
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
                _ = tokio::time::sleep_until(last_rx_at + LINK_KEEPALIVE_INTERVAL * 3) => {broken=true;break;},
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
                        Err(TransportError::Io(_)) => break,
                        Ok(_) | Err(_) => {broken=true;break;},
                    }
                    last_rx_at = received_at;
                }
            }
        }

        let _ = stream.shutdown().await;
        self.end_link(&peer_key_id, conn_id, broken);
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
            let bundle = guard.web_root.clone()?;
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
        let bundle = guard.web_root.clone()?;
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
    pub(super) fn cleanup_ended_link(&self, key: &MachineKeyId, conn: koi_roster::ConnId) {
        self.end_link(key, conn, false);
    }
    fn end_link(&self, key: &MachineKeyId, conn: koi_roster::ConnId, broken: bool) {
        let mut guard = self.state.lock().expect("peer state");
        if guard.conn_ids.get(key) != Some(&conn) {
            return;
        }
        guard.conn_ids.remove(key);
        let active = guard.active_conns.remove(key);
        if let Some(link) = guard.links.get_mut(key) {
            if active.is_some_and(|a| a.since.elapsed() >= link.wait) {
                link.note_stable_joined();
            }
            link.apply(if broken {
                LinkEvent::RuleBroken { conn }
            } else {
                LinkEvent::ConnectionEnded { conn }
            });
            let wait = link.wait;
            guard
                .retry_at
                .insert(key.clone(), tokio::time::Instant::now() + wait);
        }
        self.publish_kernel_tables(&guard);
        if let Some(owner) = guard.owner.as_ref().and_then(Weak::upgrade) {
            owner.nudge_peer_sync();
        }
    }
}
