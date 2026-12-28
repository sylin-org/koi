use super::*;

impl CertmeshNode {
    /// Previews impact before removing a member from the active roster.
    pub fn preview_removal(&self, key_id: &str) -> Result<RemovalPreview, CertmeshError> {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        Ok(guard
            .store
            .preview_removal(&MachineKeyId(key_id.to_owned()))?)
    }
    /// Removes a member from the roster, immediately drops its live TCP link via
    /// `PeerRuntime`, persists the journal, and publishes updated `machines`/`links`.
    pub fn remove_member(
        &self,
        req: RemoveMemberRequest,
    ) -> Result<RemoveMemberResponse, CertmeshError> {
        self.remove_member_approved(req, Approval::default())
    }
    pub fn remove_member_approved(
        &self,
        req: RemoveMemberRequest,
        approval: Approval,
    ) -> Result<RemoveMemberResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let (response, removed_name) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            self.authorize(&mut guard, &Change::Remove(req.clone()), &approval)?;
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let target = MachineKeyId(req.machine_key_id.clone());
            let removed_name = current
                .body
                .member(&target)
                .map(|m| m.name.clone())
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!("member `{}` not found", target.0))
                })?;

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();
            next_body.members.retain(|m| m.key_id != target);
            if !next_body.removed_keys.contains(&target) {
                next_body.removed_keys.push(target.clone());
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed)?;
            guard.reconcile_issuance();
            guard.peer_addrs.remove(&target.0);

            self.persist_locked(&guard)?;
            *live = guard;
            self.runtime.roster_changed(&mut live);
            let resp = RemoveMemberResponse {
                removed_key_id: target.0,
                epoch,
                number,
            };
            (resp, removed_name)
        };

        self.kernel.record_activity(
            "certmesh.removed",
            removed_name.clone(),
            format!(
                "Removed `{removed_name}` in roster #{}.{}",
                response.epoch, response.number
            ),
        );
        self.nudge_peer_sync();

        Ok(response)
    }
    /// Renames an active member in-place in the signed roster without rotating its
    /// ML-DSA-65 identity or consuming a removal-memory slot.
    ///
    /// Enforces case-insensitive DNS-label uniqueness across all active members,
    /// broadcasts the updated roster over live links, and causes keepers to immediately
    /// re-issue a fresh name-constrained `MachineWebAuthority` for `<new>.<suffix>`.
    pub fn rename_member(
        &self,
        req: RenameMemberRequest,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        self.rename_member_approved(req, Approval::default())
    }
    pub fn rename_member_approved(
        &self,
        req: RenameMemberRequest,
        approval: Approval,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        self.rename_checked(req, approval, false)
    }

    fn rename_checked(
        &self,
        req: RenameMemberRequest,
        approval: Approval,
        require_pending: bool,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        let new_name = req.new_name.trim().to_owned();
        let new_label = sanitize_dns_label(&new_name);
        if new_name.is_empty() || new_label.is_empty() {
            return Err(CertmeshError::Invalid(
                "new machine name must contain at least one DNS-safe character".into(),
            ));
        }

        let now_ms = self.kernel.now_ms();
        let response = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            if require_pending
                && guard
                    .pending_renames
                    .get(&req.machine_key_id)
                    .is_none_or(|pending| pending.requested_name != req.new_name)
            {
                return Err(CertmeshError::Invalid("rename request changed".into()));
            }
            self.authorize(&mut guard, &Change::Rename(req.clone()), &approval)?;
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let target = MachineKeyId(req.machine_key_id.clone());
            let old_name = current
                .body
                .member(&target)
                .map(|m| m.name.clone())
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!("member `{}` not found", target.0))
                })?;

            if let Some(conflict) = current
                .body
                .members
                .iter()
                .find(|m| m.key_id != target && sanitize_dns_label(&m.name) == new_label)
            {
                return Err(CertmeshError::Invalid(format!(
                    "machine name `{new_name}` collides with existing member `{}`",
                    conflict.name
                )));
            }

            if old_name == new_name {
                guard.pending_renames.remove(&target.0);
                if guard.totp.is_some() {
                    self.persist_locked(&guard)?;
                }
                *live = guard;
                return Ok(RenameMemberResponse {
                    machine_key_id: target.0,
                    old_name,
                    new_name,
                    epoch: current.body.epoch,
                    number: current.body.number,
                });
            }

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();
            if let Some(member) = next_body.members.iter_mut().find(|m| m.key_id == target) {
                member.name = new_name.clone();
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed)?;
            guard.reconcile_issuance();
            guard.pending_renames.remove(&target.0);
            if guard.machine_key.key_id() == target {
                guard.local_name = new_name.clone();
            }
            if let Some(delegated) = guard.delegated_to.as_mut()
                && delegated.key_id == target.0
            {
                delegated.name = new_name.clone();
            }

            self.persist_locked(&guard)?;
            *live = guard;
            self.runtime.roster_changed(&mut live);
            RenameMemberResponse {
                machine_key_id: target.0,
                old_name,
                new_name,
                epoch,
                number,
            }
        };
        self.kernel.record_activity(
            "certmesh.renamed",
            response.new_name.clone(),
            format!(
                "Renamed `{}` to `{}` in roster #{}.{}",
                response.old_name, response.new_name, response.epoch, response.number
            ),
        );
        self.nudge_peer_sync();

        Ok(response)
    }
    /// Approves a pending self-reported hostname rename recorded in manual spaces.
    pub fn approve_pending_rename(
        &self,
        machine_key_id: &str,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        self.approve_pending_rename_approved(machine_key_id, Approval::default())
    }

    pub fn approve_pending_rename_approved(
        &self,
        machine_key_id: &str,
        approval: Approval,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        let pending = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard
                .pending_renames
                .get(machine_key_id)
                .cloned()
                .ok_or_else(|| {
                    CertmeshError::Invalid(format!(
                        "no pending rename request for `{machine_key_id}`"
                    ))
                })?
        };
        self.rename_checked(
            RenameMemberRequest {
                machine_key_id: pending.machine_key_id,
                new_name: pending.requested_name,
            },
            approval,
            true,
        )
    }
    /// Dismisses a pending self-reported hostname rename request.
    pub fn dismiss_pending_rename(&self, machine_key_id: &str) -> bool {
        let removed = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard.pending_renames.remove(machine_key_id).is_some()
        };
        if removed {
            self.publish_snapshot();
        }
        removed
    }
    pub(super) fn handle_incoming_rename_request(
        &self,
        peer_key_id: MachineKeyId,
        new_name: String,
    ) -> RenameRequestOutcome {
        let trimmed = new_name.trim().to_owned();
        let new_label = sanitize_dns_label(&trimmed);
        if trimmed.is_empty() || new_label.is_empty() {
            return RenameRequestOutcome {
                accepted: false,
                pending: false,
                reason: Some(
                    "new machine name must contain at least one DNS-safe character".into(),
                ),
            };
        }

        let now_ms = self.kernel.now_ms();
        let (mode, current_name, collision) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if guard.operator_key.is_none() {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("this machine does not hold active Operator authority".into()),
                };
            }
            let Some(current) = guard.store.current() else {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("no active roster".into()),
                };
            };
            let Some(member) = current.body.member(&peer_key_id) else {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some("requester is not an active member".into()),
                };
            };
            let collision = current
                .body
                .members
                .iter()
                .find(|m| m.key_id != peer_key_id && sanitize_dns_label(&m.name) == new_label)
                .map(|m| m.name.clone());
            (current.body.mode, member.name.clone(), collision)
        };

        if let Some(conflict) = collision {
            return RenameRequestOutcome {
                accepted: false,
                pending: false,
                reason: Some(format!(
                    "machine name `{trimmed}` collides with existing member `{conflict}`"
                )),
            };
        }

        if current_name == trimmed {
            return RenameRequestOutcome {
                accepted: true,
                pending: false,
                reason: None,
            };
        }

        if mode == RosterMode::Automatic && !self.governance_status().totp_enabled {
            return match self.rename_member(RenameMemberRequest {
                machine_key_id: peer_key_id.0,
                new_name: trimmed,
            }) {
                Ok(_) => RenameRequestOutcome {
                    accepted: true,
                    pending: false,
                    reason: None,
                },
                Err(err) => RenameRequestOutcome {
                    accepted: false,
                    pending: false,
                    reason: Some(err.to_string()),
                },
            };
        }

        {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if guard
                .pending_renames
                .get(&peer_key_id.0)
                .is_some_and(|p| p.requested_name == trimmed)
            {
                return RenameRequestOutcome {
                    accepted: false,
                    pending: true,
                    reason: Some("awaiting operator approval".into()),
                };
            }
            guard.pending_renames.insert(
                peer_key_id.0.clone(),
                PendingRenameRow {
                    machine_key_id: peer_key_id.0,
                    current_name: current_name.clone(),
                    requested_name: trimmed.clone(),
                    requested_at_ms: now_ms,
                },
            );
        }
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.rename_requested",
            trimmed.clone(),
            format!("`{current_name}` reported hostname change to `{trimmed}` (awaiting approval)"),
        );
        RenameRequestOutcome {
            accepted: false,
            pending: true,
            reason: Some("operator approval required to commit rename".into()),
        }
    }
}
