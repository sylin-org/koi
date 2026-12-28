use super::*;

impl CertmeshNode {
    /// Returns the local node's current Keeper/Operator governance and delegation state.
    pub fn governance_status(&self) -> GovernanceStatus {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let own_id = guard.machine_key.key_id();
        let is_keeper = guard
            .store
            .current()
            .and_then(|r| r.body.member(&own_id))
            .is_some_and(|m| m.duties.contains(&Duty::Keeper));
        GovernanceStatus {
            totp_enabled: guard.totp.is_some(),
            has_operator_key: guard.operator_key.is_some(),
            is_keeper,
            has_web_root: guard.web_root.is_some(),
            delegated_to: guard.delegated_to.clone(),
            delegated_from: guard.delegated_from.clone(),
            pending_renames: guard.pending_renames.values().cloned().collect(),
        }
    }
    /// Promotes or demotes a member's `Duty::Keeper` status, signs `number + 1`,
    /// broadcasts the updated roster over live links, and streams the space's
    /// `WebRootBundle` to newly promoted co-keepers.
    pub fn set_member_keeper_duty(
        &self,
        machine_key_id: &str,
        keeper: bool,
    ) -> Result<DutyChangeResponse, CertmeshError> {
        self.duties_approved(machine_key_id, keeper, Approval::default())
    }

    pub fn duties_approved(
        &self,
        machine_key_id: &str,
        keeper: bool,
        approval: Approval,
    ) -> Result<DutyChangeResponse, CertmeshError> {
        self.apply_duty(
            machine_key_id,
            keeper,
            Change::Duties {
                machine_key_id: machine_key_id.into(),
                keeper,
            },
            approval,
        )
    }

    /// Explicitly sign both duties for a replacement member. A keeper-only
    /// approval cannot authorize changes to LAN naming.
    pub(crate) fn member_duties_approved(
        &self,
        machine_key_id: &str,
        keeper: bool,
        lan_names: bool,
        approval: Approval,
    ) -> Result<DutyChangeResponse, CertmeshError> {
        self.apply_duty(
            machine_key_id,
            keeper,
            Change::MemberDuties {
                machine_key_id: machine_key_id.into(),
                keeper,
                lan_names,
            },
            approval,
        )
    }

    fn apply_duty(
        &self,
        machine_key_id: &str,
        keeper: bool,
        change: Change,
        approval: Approval,
    ) -> Result<DutyChangeResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let target = MachineKeyId(machine_key_id.to_owned());
        let names = match &change {
            Change::MemberDuties { lan_names, .. } => Some(*lan_names),
            _ => None,
        };
        let response = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            self.authorize(&mut guard, &change, &approval)?;
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let mut next_body = current.body.clone();
            let member = next_body
                .members
                .iter_mut()
                .find(|m| m.key_id == target)
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!("member `{}` not found", target.0))
                })?;
            let machine_name = member.name.clone();
            let currently_keeper = member.duties.contains(&Duty::Keeper);
            let current_names = member.has_duty(Duty::LanNames);
            if currently_keeper == keeper && names.is_none_or(|v| v == current_names) {
                // Delegating to an existing keeper still consumes an approval
                // before any key leaves this machine.
                if guard.totp.is_some() {
                    self.persist_locked(&guard)?;
                    *live = guard;
                }
                return Ok(DutyChangeResponse {
                    machine_key_id: target.0,
                    machine_name,
                    is_keeper: keeper,
                    epoch: current.body.epoch,
                    number: current.body.number,
                });
            }

            if keeper && !currently_keeper {
                member.duties.push(Duty::Keeper);
            } else if !keeper && currently_keeper {
                let keeper_count = current
                    .body
                    .members
                    .iter()
                    .filter(|m| m.duties.contains(&Duty::Keeper))
                    .count();
                if keeper_count <= 1 {
                    return Err(CertmeshError::Invalid(
                        "cannot demote the last remaining Keeper; promote another machine first"
                            .into(),
                    ));
                }
                member.duties.retain(|d| *d != Duty::Keeper);
            }

            if let Some(enable) = names
                && enable != current_names
            {
                if enable {
                    member.duties.push(Duty::LanNames);
                } else {
                    member.duties.retain(|d| *d != Duty::LanNames);
                }
            }
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed)?;
            self.persist_locked(&guard)?;
            *live = guard;
            self.runtime.roster_changed(&mut live);
            DutyChangeResponse {
                machine_key_id: target.0,
                machine_name,
                is_keeper: keeper,
                epoch,
                number,
            }
        };
        if let Some(enabled) = names {
            self.kernel.record_activity(
                "certmesh.duties_changed",
                response.machine_name.clone(),
                format!(
                    "Keeper {keeper}, LAN names {enabled} in roster #{}.{}",
                    response.epoch, response.number
                ),
            );
        } else {
            self.kernel.record_activity(
                if response.is_keeper {
                    "certmesh.keeper_promoted"
                } else {
                    "certmesh.keeper_demoted"
                },
                response.machine_name.clone(),
                format!(
                    "{} `{}` as Keeper in roster #{}.{}",
                    if response.is_keeper {
                        "Promoted"
                    } else {
                        "Stepped down"
                    },
                    response.machine_name,
                    response.epoch,
                    response.number
                ),
            );
        }
        self.nudge_peer_sync();
        Ok(response)
    }
    /// Cleanly delegates active Operator authority (plus Keeper duty & Web Root bundle)
    /// to another joined member over a mutually-authenticated ML-DSA-65 link.
    ///
    /// This machine clears its local operator key only
    /// after the target persists the key and confirms with `OperatorTransferAck`.
    pub async fn delegate_operator(
        &self,
        target_key_id: &str,
        explicit_addr: Option<SocketAddr>,
    ) -> Result<DelegateOperatorResponse, CertmeshError> {
        self.delegate_approved(target_key_id, explicit_addr, Approval::default())
            .await
    }

    pub async fn delegate_approved(
        &self,
        target_key_id: &str,
        explicit_addr: Option<SocketAddr>,
        approval: Approval,
    ) -> Result<DelegateOperatorResponse, CertmeshError> {
        let target = MachineKeyId(target_key_id.to_owned());
        if target == self.local_key_id() {
            return Err(CertmeshError::Invalid(
                "this machine already holds Operator authority".into(),
            ));
        }

        // Ensure target holds Duty::Keeper first so it can operate fully if this machine sleeps.
        let id = target_key_id.to_owned();
        let duty_res = self
            .work(move |node| {
                node.apply_duty(
                    &id,
                    true,
                    Change::DelegateOperator {
                        machine_key_id: id.clone(),
                        target_addr: explicit_addr,
                    },
                    approval,
                )
            })
            .await?;

        let target_addr = match explicit_addr {
            Some(addr) => addr,
            None => self.resolve_peer_socket_addr(&target).ok_or_else(|| {
                CertmeshError::Invalid(format!(
                    "no live address known for `{}` — sync peer first or pass target_addr",
                    duty_res.machine_name
                ))
            })?,
        };

        let (op_pkcs8_b64, web_root, sent_id) =
            {
                let guard = self
                    .state
                    .lock()
                    .expect("certmesh node state lock poisoned");
                if guard.store.current().is_none_or(|r| {
                    (r.body.epoch, r.body.number) != (duty_res.epoch, duty_res.number)
                }) {
                    return Err(CertmeshError::ApprovalRequired);
                }
                let op_key = guard
                    .operator_key
                    .as_ref()
                    .ok_or(CertmeshError::NoOperatorKey)?;
                let pkcs8 = op_key.to_pkcs8()?;
                (
                    zeroize::Zeroizing::new(BASE64.encode(pkcs8.as_slice())),
                    guard.web_root.clone(),
                    op_key.key_id(),
                )
            };

        let rt = self.current_runtime();
        let outcome = rt
            .send_operator_transfer(target_addr, &target, op_pkcs8_b64, web_root)
            .await
            .map_err(transport_err)?;
        if !outcome.accepted {
            return Err(CertmeshError::Invalid(
                outcome
                    .reason
                    .unwrap_or_else(|| "target rejected operator delegation".into()),
            ));
        }

        let delegated_info = DelegatedPeerInfo {
            key_id: target.0,
            name: duty_res.machine_name.clone(),
            address: target_addr.to_string(),
        };
        let info = delegated_info.clone();
        self.work(move |node| {
            {
                let mut live = node
                    .state
                    .lock()
                    .expect("certmesh node state lock poisoned");
                let mut guard = live.clone();
                if guard.operator_key.as_ref().map(|k| k.key_id()) != Some(sent_id) {
                    return Err(CertmeshError::Invalid(
                        "operator changed during delegation".into(),
                    ));
                }
                guard.operator_key = None;
                guard.delegated_to = Some(info);
                node.persist_locked(&guard)?;
                *live = guard;
            }

            Ok(())
        })
        .await?;
        // Keep the live ML-DSA-65 peer link green immediately after the transfer RPC.
        let _ = rt.dial_peer(target_addr, None).await;
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_delegated",
            delegated_info.name.clone(),
            format!(
                "Delegated Operator authority to `{}` ({})",
                delegated_info.name, delegated_info.address
            ),
        );

        Ok(DelegateOperatorResponse {
            delegated_to: delegated_info,
            epoch: duty_res.epoch,
            number: duty_res.number,
        })
    }
    /// Gracefully reclaims Operator authority back from the machine it was delegated to
    /// over a mutually-authenticated ML-DSA-65 link (no recovery words required while online).
    pub async fn reclaim_operator(
        &self,
        explicit_addr: Option<SocketAddr>,
    ) -> Result<ReclaimOperatorResponse, CertmeshError> {
        let (target_addr, target_label, expected_peer_id) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if guard.operator_key.is_some() && guard.delegated_to.is_none() {
                return Ok(ReclaimOperatorResponse {
                    reclaimed_from: "local".into(),
                    has_operator_key: true,
                });
            }
            let delegate = guard.delegated_to.as_ref().ok_or_else(|| {
                CertmeshError::Invalid("no recorded delegate identity, use recovery".into())
            })?;
            let addr = match explicit_addr {
                Some(addr) => addr,
                None => delegate
                    .address
                    .parse()
                    .map_err(|_| CertmeshError::Invalid("invalid delegate address".into()))?,
            };
            (
                addr,
                delegate.name.clone(),
                MachineKeyId(delegate.key_id.clone()),
            )
        };
        let rt = self.current_runtime();
        let outcome = rt
            .request_operator_reclaim(target_addr, &expected_peer_id)
            .await
            .map_err(transport_err)?;
        if !outcome.accepted {
            return Err(CertmeshError::Invalid(outcome.reason.unwrap_or_else(
                || "delegated machine refused operator reclaim".into(),
            )));
        }

        self.work(move |node| {
            {
                let mut live = node
                    .state
                    .lock()
                    .expect("certmesh node state lock poisoned");
                if live.operator_key.is_none()
                    || live.delegated_to.as_ref().map(|d| &d.key_id) != Some(&expected_peer_id.0)
                {
                    return Err(CertmeshError::Invalid(
                        "delegation changed during reclaim".into(),
                    ));
                }
                let mut next = live.clone();
                next.delegated_to = None;
                node.persist_locked(&next)?;
                *live = next;
            }
            Ok(())
        })
        .await?;
        let _ = rt.dial_peer(target_addr, None).await;
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_reclaimed",
            target_label.clone(),
            format!("Reclaimed Operator authority from `{target_label}`"),
        );

        Ok(ReclaimOperatorResponse {
            reclaimed_from: target_label,
            has_operator_key: true,
        })
    }
    /// Emergency / Calm Recovery (ADR-048): unlocks the offline recovery authority from
    /// an encrypted Recovery QR token (`koi-recovery:v1-enc:...`), compact vault token,
    /// or 24-word sheet, starts `epoch + 1` with a fresh `operator_key` on this machine,
    /// ensures this machine holds `Duty::Keeper`, and broadcasts the new epoch across the mesh.
    pub fn recover_space(
        &self,
        req: RecoverSpaceRequest,
    ) -> Result<RecoverSpaceResponse, CertmeshError> {
        let recovery_input = zeroize::Zeroizing::new(req.recovery_input);
        let passphrase = req.passphrase.map(zeroize::Zeroizing::new);
        let sheet = koi_roster::decode_recovery_input(
            &recovery_input,
            passphrase.as_ref().map(|p| p.as_str()),
        )
        .map_err(|e| CertmeshError::Invalid(e.to_string()))?;
        let recovery_key = sheet.derive_recovery_key()?;
        let now_ms = self.kernel.now_ms();

        let resp = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;

            if recovery_key.key_id() != current.body.recovery_key_id {
                return Err(CertmeshError::Invalid(
                    "recovery key does not match this space's recovery authority".into(),
                ));
            }

            let new_operator_key = KeyPair::generate()?;
            let own_id = guard.machine_key.key_id();
            let own_pub = guard.machine_key.public_key().clone();
            let local_name = guard.local_name.clone();

            let mut next_body = current.body.clone();
            if next_body.web_root_sha256.is_none()
                && let Some(pem) = guard.pinned_root()
            {
                web::check_commitment(&current.body, pem).map_err(web_err)?;
                next_body.web_root_sha256 = Some(crate::web_pki::sha256_hex(pem.as_bytes()));
            }
            // Only the recovering machine may be reinstated from local credentials.
            // Discard entries a rogue operator re-listed without recovery approval.
            next_body
                .members
                .retain(|m| !guard.store.remembered_removals().contains(&m.key_id));
            next_body.epoch += 1;
            next_body.number = current.body.number + 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.operator_key_id = new_operator_key.key_id();
            next_body.operator_public_key = new_operator_key.public_key().clone();
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();

            // Ensure this recovering machine is an active Keeper member.
            if let Some(local_member) = next_body.members.iter_mut().find(|m| m.key_id == own_id) {
                if !local_member.duties.contains(&Duty::Keeper) {
                    local_member.duties.push(Duty::Keeper);
                }
            } else {
                next_body.members.push(MemberEntry {
                    key_id: own_id.clone(),
                    public_key: own_pub,
                    name: local_name,
                    duties: vec![Duty::Keeper, Duty::LanNames],
                    tags: Vec::new(),
                    evidence: AdmissionEvidence::Recovery,
                    admitted_at_ms: now_ms,
                });
            }

            // Carry every locally remembered removal across recovery, even
            // if a rogue operator omitted it from the most recent body.
            let mut removed = guard.store.remembered_removals().clone();
            let mut restored_count = 0;
            for raw in &req.restore_removed_keys {
                let target = MachineKeyId(raw.trim().to_owned());
                if !removed.remove(&target) {
                    return Err(CertmeshError::Invalid(
                        "key is not currently removed".into(),
                    ));
                }
                // Listed keys require an explicit restoration. Unlisted keys
                // become eligible to rejoin through recovery epoch pruning.
                if next_body.member(&target).is_some() && !next_body.restored_keys.contains(&target)
                {
                    next_body.restored_keys.push(target);
                }
                restored_count += 1;
            }
            if removed.remove(&own_id) && !next_body.restored_keys.contains(&own_id) {
                next_body.restored_keys.push(own_id);
            }
            next_body.removed_keys = removed.into_iter().collect();

            let signed = SignedRoster::sign(next_body, &recovery_key, None)?;
            let space_name = signed.body.space_name.clone();
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            let operator_key_id = signed.body.operator_key_id.0.clone();

            guard.store.apply_roster(signed)?;

            guard.store.confirm_recovery_sheet();
            guard.totp = None;
            guard.enrollment = None;
            guard.operator_key = Some(Arc::new(new_operator_key));
            guard.delegated_to = None;
            guard.delegated_from = None;
            self.persist_locked(&guard)?;
            *live = guard;
            self.runtime.roster_changed(&mut live);
            RecoverSpaceResponse {
                space_name,
                epoch,
                number,
                operator_key_id,
                restored_count,
            }
        };
        self.kernel.record_activity(
            "certmesh.space_recovered",
            resp.space_name.clone(),
            format!(
                "Calm Recovery completed for `{}`: rotated Operator key in epoch {} #{}",
                resp.space_name, resp.epoch, resp.number
            ),
        );
        self.nudge_peer_sync();
        Ok(resp)
    }
}
