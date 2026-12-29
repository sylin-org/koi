use super::*;

struct IssuedAuthority {
    peer_name: String,
    issued_not_after: time::OffsetDateTime,
    renew_at: tokio::time::Instant,
}

impl PeerRuntime {
    pub(super) async fn run_live_link(
        self: &Arc<Self>,
        mut stream: Channel,
        peer_key_id: MachineKeyId,
        conn_id: koi_roster::ConnId,
        mut close_rx: watch::Receiver<bool>,
        mut shutdown_rx: watch::Receiver<bool>,
        mut peer_summary: Option<(u64, u64, String)>,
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
        // A commit can race the handshake, peer persistence or task scheduling.
        // Always reconcile the latest proof against the actual peer summary,
        // including on the very first poll. Inbound links await that summary.
        let mut roster_rx = self.roster_tx.subscribe();
        roster_rx.mark_changed();
        let mut stamp_rx = self.stamp_tx.subscribe();
        stamp_rx.mark_changed();
        let mut gossip_rx = self.local_gossip_tx.subscribe();
        if !gossip_rx.borrow().is_empty() {
            gossip_rx.mark_changed();
        }
        let mut sent = HashMap::new();

        let mut issued: Option<IssuedAuthority> = None;
        let mut idle = false;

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
                Ok(()) = roster_rx.changed(), if peer_summary.is_some() => {
                    let Some((epoch, number, hash)) = &peer_summary else { continue };
                    let Some(chain) = roster_rx.borrow_and_update().clone() else { continue };
                    let Some(current) = chain.last() else { continue };
                    let version = (current.body.epoch, current.body.number);
                    let current_hash = current.hash.clone();
                    if version > (*epoch, *number) {
                        if write_frame(&mut stream, &WireFrame::LinkRoster { chain }).await.is_err() {
                            break;
                        }
                        peer_summary = Some((version.0, version.1, current_hash.clone()));
                    } else if version != (*epoch, *number) || &current_hash != hash {
                        // A summary alone never authorizes adoption or issuance.
                        continue;
                    }

                    // Never send authority from a newer roster ahead of its proof.
                    let runtime = self.clone();
                    let peer = peer_key_id.clone();
                    let proof = current_hash.clone();
                    let previous = issued.as_ref().map(|v| v.peer_name.clone());
                    let Ok(offer) = peer_work(move || Ok(runtime.issue_web_cert_for_peer(&peer, &proof, previous.as_deref()))).await else { break };
                    if let Some((peer_name, root_cert_pem, authority)) = offer {
                        let Ok(issued_not_after) = web::not_after(&authority.cert_pem) else { break };
                        let Ok(lifetime) = Duration::try_from(issued_not_after - time::OffsetDateTime::now_utc()) else { break };
                        let renew_at = tokio::time::Instant::now() + (lifetime / 2).max(Duration::from_secs(1));
                        #[cfg(test)]
                        let renew_at = self.renewal_cap.get().map_or(renew_at, |cap| renew_at.min(tokio::time::Instant::now() + *cap));
                        if write_frame(&mut stream, &WireFrame::MachineWebCert { root_cert_pem, authority }).await.is_err() {
                            break;
                        }
                        issued = Some(IssuedAuthority { peer_name, issued_not_after, renew_at });
                    }
                    if let Some(bundle) = self.keeper_web_root_for_peer(&peer_key_id, &current_hash)
                        && write_frame(&mut stream, &WireFrame::KeeperWebRoot { bundle }).await.is_err()
                    {
                        break;
                    }
                }
                _ = async {
                    if let Some(last) = &issued {
                        tokio::time::sleep_until(last.renew_at).await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    tracing::debug!(expires=?issued.as_ref().map(|v|v.issued_not_after),"renewing peer web authority");
                    issued = None;
                    roster_rx.mark_changed();
                }
                Ok(()) = gossip_rx.changed() => {
                    let routes = gossip_rx.borrow_and_update().clone();
                    if write_frame(&mut stream, &WireFrame::RouteGossip { routes }).await.is_err()
                    {
                        break;
                    }
                }
                _ = keepalive.tick() => {
                    if write_frame(&mut stream, &WireFrame::LinkPing).await.is_err() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(last_rx_at + LINK_KEEPALIVE_INTERVAL * 3) => {
                    idle = true;
                    break;
                }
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
                        Ok(WireFrame::LinkSummary { epoch, number, roster_hash }) => {
                            if peer_summary.is_none() {
                                peer_summary = Some((epoch, number, roster_hash));
                                roster_rx.mark_changed();
                            }
                        }
                        Ok(WireFrame::LinkRoster { chain }) => {
                            let summary=chain.last().map(|r|(r.body.epoch,r.body.number,r.hash.clone()));
                            let runtime=self.clone();
                            if peer_work(move||runtime.adopt_and_reconcile(&chain,None)).await.is_err(){continue;}
                            // Do not echo a large proof back to its source.
                            peer_summary=summary;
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
                        Ok(WireFrame::RouteGossip { routes }) => {
                            let guard = crate::kernel::sync::lock_authority(&self.state, "peer state");
                            if guard.conn_ids.get(&peer_key_id) != Some(&conn_id) {
                                break;
                            }
                            if let Ok(addr) = stream.get_ref().0.peer_addr() {
                                self.gossip_routes.replace_peer_routes(peer_key_id.clone(), addr.ip(), routes);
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

        // Revocation closes the link immediately. Give a connected former
        // member the signed reason even when close wins the roster watch race.
        // Never wait on its acknowledgement or resume serving the link.
        if *close_rx.borrow() {
            let proof = {
                let guard = crate::kernel::sync::lock_authority(&self.state, "peer state");
                guard
                    .store
                    .current()
                    .filter(|r| r.body.removed_keys.contains(&peer_key_id))
                    .map(|_| guard.store.proof_chain())
            };
            if let Some(chain) = proof {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    write_frame(&mut stream, &WireFrame::LinkRoster { chain }),
                )
                .await;
            }
        }
        let _ = stream.shutdown().await;
        self.end_link(&peer_key_id, conn_id, broken, idle);
    }
    fn issue_web_cert_for_peer(
        &self,
        peer_key_id: &MachineKeyId,
        hash: &str,
        previous_name: Option<&str>,
    ) -> Option<(String, String, MachineWebAuthority)> {
        let (bundle, peer_name) = {
            let mut guard =
                crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
            if !can_issue(&guard, peer_key_id, self.kernel.now_ms()) {
                return None;
            }
            let current = guard.store.current()?;
            let name = &current.body.member(peer_key_id)?.name;
            if current.hash != hash || previous_name == Some(name.as_str()) {
                return None;
            }
            let name = name.clone();
            if guard.web_root.as_ref()?.publication.is_some() {
                let owner = guard.owner.as_ref()?.upgrade()?;
                let auth = owner.issue_recorded(&mut guard, peer_key_id).ok()?;
                return Some((name, guard.web_root.as_ref()?.root_cert_pem.clone(), auth));
            }
            (guard.web_root.clone()?, name)
        };
        let authority = web::issue_machine_authority(
            &bundle,
            &koi_wire::sanitize_dns_label(&peer_name),
            web::MACHINE_VALIDITY_DAYS,
        )
        .ok()?;
        Some((peer_name, bundle.root_cert_pem.clone(), authority))
    }
    fn keeper_web_root_for_peer(
        &self,
        peer_key_id: &MachineKeyId,
        hash: &str,
    ) -> Option<WebRootBundle> {
        let guard = crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        if !can_issue(&guard, peer_key_id, self.kernel.now_ms()) {
            return None;
        }
        let current = guard.store.current()?;
        if current.hash != hash || !current.body.member(peer_key_id)?.has_duty(Duty::Keeper) {
            return None;
        }
        guard.web_root.clone()
    }
    /// Called by the reconnect loop when the selected local IPv4 address moves.
    /// Only retire sockets using the old source. The next pass dials immediately
    /// using the peer's last authenticated endpoint, with normal proof and backoff.
    pub(in crate::certmesh) fn retire_local_address(&self, old: std::net::Ipv4Addr) {
        self.retire_links(Some(old));
    }
    pub(in crate::certmesh) fn retire_links(&self, old: Option<std::net::Ipv4Addr>) {
        let mut guard = crate::kernel::sync::lock_authority(&self.state, "peer state");
        if old.is_none() {
            guard.retry_at.clear();
        }
        let affected: Vec<_> = guard
            .active_conns
            .iter()
            .filter(|(_, active)| old.is_none_or(|ip| active.local_ip == Some(ip.into())))
            .filter_map(|(key, _)| guard.conn_ids.get(key).map(|&id| (key.clone(), id)))
            .collect();
        if affected.is_empty() {
            return;
        }
        tracing::info!(
            links = affected.len(),
            "reconnecting Certmesh links after network or clock change"
        );
        for (key, conn) in affected {
            close_peer_conn_locked(&mut guard, &key);
            self.gossip_routes.remove_peer(&key);
            guard.links.apply(&key, LinkEvent::ConnectionEnded { conn });
            guard.retry_at.remove(&key);
        }
        self.publish_kernel_tables(&guard);
    }

    pub(super) fn cleanup_ended_link(&self, key: &MachineKeyId, conn: koi_roster::ConnId) {
        self.end_link(key, conn, false, false);
    }
    fn end_link(&self, key: &MachineKeyId, conn: koi_roster::ConnId, broken: bool, idle: bool) {
        let mut guard = crate::kernel::sync::lock_authority(&self.state, "peer state");
        if guard
            .conn_ids
            .get(key)
            .is_some_and(|current| *current != conn)
        {
            return;
        }
        self.gossip_routes.remove_peer(key);
        if !guard.conn_ids.contains_key(key) {
            return;
        }
        guard.conn_ids.remove(key);
        let active = guard.active_conns.remove(key);
        if let Some(link) = guard.links.get_mut(key) {
            if !idle && active.is_some_and(|a| a.since.elapsed() >= link.wait) {
                link.note_stable_joined();
            }
            link.apply(if broken {
                LinkEvent::RuleBroken { conn }
            } else {
                LinkEvent::ConnectionEnded { conn }
            });
            if idle {
                link.apply(LinkEvent::CallNoAnswer);
            }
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
