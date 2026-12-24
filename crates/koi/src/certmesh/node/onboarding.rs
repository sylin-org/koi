use super::*;

impl CertmeshNode {
    /// Updates this node's live LAN onboarding policy (mode, network safety, window expiry).
    pub fn set_onboarding_policy(&self, policy: OnboardingPolicy) {
        let mut guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let closed = !policy.home_safe
            || (policy.mode == OnboardingMode::Timed
                && policy.window_expires_at_ms <= self.kernel.now_ms());
        guard.onboarding = policy;
        if closed {
            guard.active_invite = None;
        }
    }
    /// Returns this node's current LAN onboarding policy.
    pub fn onboarding_policy(&self) -> OnboardingPolicy {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .onboarding
            .clone()
    }
    /// Returns the local host's configured display name.
    pub fn local_name(&self) -> String {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .local_name
            .clone()
    }
    /// Returns persisted trusted home network fingerprints.
    pub fn trusted_networks(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .trusted_networks
            .clone()
    }
    /// Persists a network gateway fingerprint as a trusted home LAN.
    pub fn trust_network_fingerprint(&self, fingerprint: String) -> Result<(), CertmeshError> {
        let fp = fingerprint.trim().to_owned();
        if fp.is_empty() {
            return Ok(());
        }
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if !guard.trusted_networks.contains(&fp) {
            guard.trusted_networks.push(fp);
            self.persist_locked(&guard)?;
            *live = guard;
        }
        Ok(())
    }
    /// Returns pending LAN invite offers awaiting local operator confirmation (`ask` mode).
    pub fn incoming_invites(&self) -> Vec<IncomingInviteRow> {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .incoming_invites
            .values()
            .cloned()
            .collect()
    }
    /// Accepts a pending LAN invite offer on an `ask`-mode workstation and knocks the keeper.
    pub async fn accept_incoming_invite(
        &self,
        offer_id: &str,
    ) -> Result<JoinSpaceResponse, CertmeshError> {
        let offer = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard.incoming_invites.remove(offer_id).ok_or_else(|| {
                CertmeshError::Invalid(format!("unknown invite offer `{offer_id}`"))
            })?
        };
        self.join_and_knock(JoinSpaceRequest {
            join_string: offer.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
    }
    /// Dismisses a pending LAN invite offer on an `ask`-mode workstation.
    pub fn ignore_incoming_invite(&self, offer_id: &str) -> bool {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .incoming_invites
            .remove(offer_id)
            .is_some()
    }
    /// One-click fleet onboarding (Keeper side): opens an invite, delivers `InviteOffer`s
    /// to all selected `targets` concurrently, batch-admits every auto-accepted knock in one
    /// signed roster, and syncs each admitted peer so it promotes to `Joined` and receives
    /// its name-constrained `MachineWebAuthority` + Web Root CA immediately.
    pub async fn invite_and_admit_fleet(
        &self,
        targets: Vec<SocketAddr>,
        keeper_hints: Vec<String>,
    ) -> Result<InviteFleetResponse, CertmeshError> {
        if targets.is_empty() {
            return Err(CertmeshError::Invalid("no target machines selected".into()));
        }
        let summary = self
            .work(|node| node.space_summary().ok_or(CertmeshError::NotFounded))
            .await?;
        let invite = self.open_invite(keeper_hints)?;
        let offer = IncomingInviteOffer {
            join_string: invite.join_string,
            space_name: summary.space_name,
            suffix: summary.suffix,
            keeper_name: summary.local_machine_name,
        };

        let mut handles = Vec::with_capacity(targets.len());
        for target in targets {
            let offer_clone = offer.clone();
            handles.push(tokio::spawn(async move {
                (
                    target,
                    PeerRuntime::send_invite_offer(target, offer_clone).await,
                )
            }));
        }

        let mut accepted_targets: Vec<(SocketAddr, JoinRequest)> = Vec::new();
        let mut awaiting_confirmation = Vec::new();
        let mut declined = Vec::new();

        for handle in handles {
            let Ok((target, res)) = handle.await else {
                continue;
            };
            match res {
                Ok(reply) if reply.accepted => {
                    if let Some(req) = reply.request {
                        accepted_targets.push((target, req));
                    } else {
                        declined.push(format!("{target}: accepted without JoinRequest"));
                    }
                }
                Ok(reply) if reply.pending_confirmation => {
                    awaiting_confirmation.push(target.to_string());
                }
                Ok(reply) => {
                    let why = reply.reason.unwrap_or_else(|| "declined invite".to_owned());
                    declined.push(format!("{target}: {why}"));
                }
                Err(err) => {
                    declined.push(format!("{target}: {err}"));
                }
            }
        }

        let mut admitted_names = Vec::new();
        let (mut epoch, mut number) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard
                .store
                .current()
                .map(|r| (r.body.epoch, r.body.number))
                .unwrap_or((0, 0))
        };

        if !accepted_targets.is_empty() {
            let (accepted_targets, request_ids, names) = self
                .work(move |node| {
                    let mut admitted_names = Vec::new();
                    let now_ms = node.kernel.now_ms();
                    let request_ids: Vec<String> = {
                        let mut guard = node
                            .state
                            .lock()
                            .expect("certmesh node state lock poisoned");
                        let pin = guard
                            .store
                            .pin()
                            .cloned()
                            .ok_or(CertmeshError::NotFounded)?;
                        let mut ids = Vec::new();
                        for (_, req) in &accepted_targets {
                            let rid = req.request_id.clone();
                            let name = req.requested_name.clone();
                            node.ingest_tcp_knocks_locked(
                                &mut guard,
                                &pin,
                                vec![req.clone()],
                                now_ms,
                            )?;
                            if guard.pending_knocks.contains_key(&rid) {
                                ids.push(rid);
                                admitted_names.push(name);
                            }
                        }
                        ids
                    };

                    Ok((accepted_targets, request_ids, admitted_names))
                })
                .await?;
            if self.governance_status().totp_enabled {
                // The response to an invitation determines the actual key set.
                // Leave verified knocks for one reviewed, explicit admission.
                awaiting_confirmation.extend(
                    accepted_targets
                        .iter()
                        .map(|(target, _)| target.to_string()),
                );
                self.publish_snapshot();
                return Ok(InviteFleetResponse {
                    admitted: vec![],
                    awaiting_confirmation,
                    declined,
                    epoch,
                    number,
                });
            }
            admitted_names.extend(names);
            if !request_ids.is_empty() {
                let batch = self
                    .work(move |node| node.admit_batch(AdmitBatchRequest { request_ids }))
                    .await?;
                epoch = batch.epoch;
                number = batch.number;

                // Push the signed roster & MachineWebAuthority to every admitted peer right away.
                let mut sync_tasks = Vec::with_capacity(accepted_targets.len());
                for (target, _) in accepted_targets {
                    let rt = self.current_runtime();
                    sync_tasks.push(tokio::spawn(async move {
                        let _ = rt.dial_peer(target, None).await;
                    }));
                }
                for t in sync_tasks {
                    let _ = t.await;
                }
                self.nudge_peer_sync();
            }
        }

        Ok(InviteFleetResponse {
            admitted: admitted_names,
            awaiting_confirmation,
            declined,
            epoch,
            number,
        })
    }
    pub(super) fn handle_incoming_invite_offer(
        &self,
        offer: IncomingInviteOffer,
    ) -> InviteOfferReply {
        let now_ms = self.kernel.now_ms();
        let parsed = match JoinString::decode(&offer.join_string) {
            Ok(j) => j,
            Err(err) => {
                return InviteOfferReply {
                    accepted: false,
                    pending_confirmation: false,
                    request: None,
                    reason: Some(format!("invalid join string: {err}")),
                };
            }
        };

        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if guard.store.pin().is_some() || guard.store.current().is_some() {
            return InviteOfferReply {
                accepted: false,
                pending_confirmation: false,
                request: None,
                reason: Some("already member of a space".into()),
            };
        }

        let policy = guard.onboarding.clone();
        if !policy.home_safe {
            return InviteOfferReply {
                accepted: false,
                pending_confirmation: false,
                request: None,
                reason: Some("public or away network — LAN onboarding paused".into()),
            };
        }

        let window_open = now_ms <= policy.window_expires_at_ms;
        let machine_name = guard.local_name.clone();
        let peer_hint = PeerAddress(self.peer_addr.to_string());
        let join_req = match JoinRequest::create(
            &parsed.pin,
            machine_name,
            &guard.machine_key,
            Some(peer_hint),
            now_ms,
            parsed.invite.as_ref(),
        ) {
            Ok(req) => req,
            Err(err) => {
                return InviteOfferReply {
                    accepted: false,
                    pending_confirmation: false,
                    request: None,
                    reason: Some(format!("failed to sign join request: {err}")),
                };
            }
        };

        if policy.mode.auto_accept(policy.home_safe, window_open) {
            let own_id = guard.machine_key.key_id();
            let asking_store =
                MeshStore::asking(own_id, parsed.pin.clone(), parsed.checkpoint.clone());

            guard.store = asking_store;
            guard.keeper_hints = parsed.keeper_hints.iter().map(|h| h.0.clone()).collect();
            guard.active_join_request = Some(join_req.clone());
            guard.incoming_invites.clear();
            if self.persist_locked(&guard).is_err() {
                return InviteOfferReply {
                    accepted: false,
                    pending_confirmation: false,
                    request: None,
                    reason: Some("failed to save invitation".into()),
                };
            }
            *live = guard;
            self.runtime.roster_changed(&mut live);
            drop(live);

            self.kernel.record_activity(
                "certmesh.invite_auto_accepted",
                offer.space_name.clone(),
                format!(
                    "Auto-accepted LAN invite from `{}` into `{}` ({})",
                    offer.keeper_name, offer.space_name, offer.suffix
                ),
            );
            return InviteOfferReply {
                accepted: true,
                pending_confirmation: false,
                request: Some(join_req),
                reason: None,
            };
        }

        // Ask mode (or expired timed window): queue clean local confirmation with 4-word phrase.
        let phrase = join_req
            .phrase()
            .map(|p| p.join(" "))
            .unwrap_or_else(|_| "unknown".to_owned());
        let offer_id = join_req.request_id.clone();
        crate::certmesh::admission::enqueue(
            &mut live.incoming_invites,
            offer_id.clone(),
            IncomingInviteRow {
                offer_id,
                space_name: offer.space_name.clone(),
                suffix: offer.suffix.clone(),
                keeper_name: offer.keeper_name.clone(),
                join_string: offer.join_string,
                phrase,
                received_at_ms: now_ms,
            },
            crate::certmesh::admission::MAX_INVITES,
            |item| item.received_at_ms,
        );
        self.kernel.record_activity(
            "certmesh.invite_received",
            offer.space_name.clone(),
            format!(
                "Received LAN invite from `{}` for `{}` ({}) — awaiting local confirmation",
                offer.keeper_name, offer.space_name, offer.suffix
            ),
        );
        InviteOfferReply {
            accepted: false,
            pending_confirmation: true,
            request: None,
            reason: Some("waiting for local operator confirmation".into()),
        }
    }
}
