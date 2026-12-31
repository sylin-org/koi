use super::*;

/// Local-only facts omitted by the compact proof. Never accepted from a peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreMemory {
    #[serde(default)]
    pub(super) retired_recovery_seen: bool,
    remembered_removals: Vec<MachineKeyId>,
    pub(super) stamps: Vec<SignedStamp>,
    pub(super) recovery_sheet_verified: bool,
}

/// Pure sans-I/O ADR-048 node state machine and roster verifier.
#[derive(Clone, Debug)]
pub struct MeshStore {
    own_key_id: MachineKeyId,
    pin: Option<SpacePin>,
    checkpoint: Option<String>,
    current: Option<SignedRoster>,
    epoch_anchor: Option<SignedRoster>,
    epoch_history: Vec<SignedRoster>,
    handovers: Vec<SignedRoster>,
    retired_recovery_keys: BTreeSet<MachineKeyId>,
    remembered_removals: BTreeSet<MachineKeyId>,
    pub(super) stamps: BTreeMap<MachineKeyId, SignedStamp>,
    pub(super) retired_recovery_seen: bool,
    pub(super) recovery_sheet_verified: bool,
}

impl MeshStore {
    /// Creates an unpinned `Outside` node.
    pub fn outside(own_key_id: MachineKeyId) -> Self {
        Self {
            own_key_id,
            pin: None,
            checkpoint: None,
            current: None,
            epoch_anchor: None,
            epoch_history: Vec::new(),
            handovers: Vec::new(),
            retired_recovery_keys: BTreeSet::new(),
            remembered_removals: BTreeSet::new(),
            stamps: BTreeMap::new(),
            retired_recovery_seen: false,
            recovery_sheet_verified: true,
        }
    }

    /// Creates an `Asking` node holding a `SpacePin` and optional `checkpoint`
    /// from a join string.
    pub fn asking(own_key_id: MachineKeyId, pin: SpacePin, checkpoint: Option<String>) -> Self {
        Self {
            own_key_id,
            pin: Some(pin),
            checkpoint,
            current: None,
            epoch_anchor: None,
            epoch_history: Vec::new(),
            handovers: Vec::new(),
            retired_recovery_keys: BTreeSet::new(),
            remembered_removals: BTreeSet::new(),
            stamps: BTreeMap::new(),
            retired_recovery_seen: false,
            recovery_sheet_verified: true,
        }
    }

    /// Initializes a `MeshStore` from a newly founded genesis roster.
    pub fn from_genesis(
        own_key_id: MachineKeyId,
        genesis: SignedRoster,
        recovery_sheet_verified: bool,
    ) -> Result<Self, RosterError> {
        verify_genesis_roster(&genesis, None)?;
        check_proof_size(std::slice::from_ref(&genesis))?;
        let pin = SpacePin(genesis.hash.clone());
        Ok(Self {
            own_key_id,
            pin: Some(pin),
            checkpoint: None,
            current: Some(genesis.clone()),
            epoch_anchor: Some(genesis.clone()),
            epoch_history: vec![genesis],
            handovers: Vec::new(),
            retired_recovery_keys: BTreeSet::new(),
            remembered_removals: BTreeSet::new(),
            stamps: BTreeMap::new(),
            retired_recovery_seen: false,
            recovery_sheet_verified,
        })
    }

    /// Export local state alongside the verified proof, without changing its wire format.
    /// Preserve a verified local warning without adopting rejected candidate state.
    pub fn retain_warnings(&mut self, candidate: &Self) -> bool {
        let changed = candidate.retired_recovery_seen
            && !self.retired_recovery_seen
            && self.pin == candidate.pin;
        self.retired_recovery_seen |= changed;
        changed
    }

    pub fn memory(&self) -> StoreMemory {
        StoreMemory {
            retired_recovery_seen: self.retired_recovery_seen,
            remembered_removals: self.remembered_removals.iter().cloned().collect(),
            stamps: self.stamps.values().cloned().collect(),
            recovery_sheet_verified: self.recovery_sheet_verified,
        }
    }

    /// Restore only after proof verification. A journal cannot erase a signed removal.
    pub fn restore_memory(&mut self, memory: StoreMemory, _now_ms: u64) -> Result<(), RosterError> {
        let mut next = self.clone();
        if !next.stamps.is_empty()
            || memory.remembered_removals.len() > MAX_REMOVALS
            || memory.stamps.len() > MAX_MEMBERS
            || (self.current.is_none() && !memory.remembered_removals.is_empty())
        {
            return Err(RosterError::InvalidJournal);
        }
        let mut seen = BTreeSet::new();
        for key in memory.remembered_removals {
            if crypto::hex_decode_32(&key.0).is_err() || !seen.insert(key.clone()) {
                return Err(RosterError::InvalidJournal);
            }
            next.remembered_removals.insert(key);
        }
        if next.remembered_removals.len() > MAX_REMOVALS {
            return Err(RosterError::RemovalLimitExceeded);
        }
        seen.clear();
        for stamp in memory.stamps {
            if !seen.insert(stamp.keeper_key_id.clone()) {
                return Err(RosterError::InvalidJournal);
            }
            next.restore_stamp(stamp)?;
        }
        next.retired_recovery_seen |= memory.retired_recovery_seen;
        next.recovery_sheet_verified = memory.recovery_sheet_verified;
        *self = next;
        Ok(())
    }

    /// Latest accepted stamp per active keeper for the current roster.
    pub fn stamps(&self) -> impl Iterator<Item = &SignedStamp> {
        self.stamps.values()
    }

    /// Marks the recovery sheet as verified (clears `RecoverySheetUnverified` attention).
    pub fn confirm_recovery_sheet(&mut self) {
        self.recovery_sheet_verified = true;
    }

    /// Returns this node's own `MachineKeyId`.
    pub fn own_key_id(&self) -> &MachineKeyId {
        &self.own_key_id
    }

    /// Returns the pinned `SpacePin`, if joined or asking.
    pub fn pin(&self) -> Option<&SpacePin> {
        self.pin.as_ref()
    }

    /// Returns the sticky checkpoint roster hash, if any recovery key has been retired.
    pub fn checkpoint(&self) -> Option<&str> {
        self.checkpoint.as_deref()
    }

    /// Returns the currently held roster, if any.
    pub fn current(&self) -> Option<&SignedRoster> {
        self.current.as_ref()
    }

    /// Returns the current epoch's anchor roster, if any.
    pub fn epoch_anchor(&self) -> Option<&SignedRoster> {
        self.epoch_anchor.as_ref()
    }

    /// Returns the remembered removal set.
    pub fn remembered_removals(&self) -> &BTreeSet<MachineKeyId> {
        &self.remembered_removals
    }

    /// Returns `true` if `key_id` is listed in the current roster AND not remembered as removed.
    pub fn is_listed(&self, key_id: &MachineKeyId) -> bool {
        let Some(ref cur) = self.current else {
            return false;
        };
        !self.remembered_removals.contains(key_id) && cur.body.member(key_id).is_some()
    }

    /// Returns all currently active members (listed in `current` and not remembered as removed).
    pub fn active_members(&self) -> Vec<&MemberEntry> {
        let Some(ref cur) = self.current else {
            return Vec::new();
        };
        cur.body
            .members
            .iter()
            .filter(|m| !self.remembered_removals.contains(&m.key_id))
            .collect()
    }

    /// Returns all currently active remote `MachineKeyId`s for `LinkTable::sync_roster`.
    pub fn active_member_keys(&self) -> Vec<MachineKeyId> {
        self.active_members()
            .into_iter()
            .map(|m| m.key_id.clone())
            .collect()
    }

    /// Offers a single signed roster directly to this node, enforcing ADR-048 §3 rules.
    pub fn draft_epoch_start(&self) -> Result<RosterBody, RosterError> {
        let anchor = &self.epoch_anchor.as_ref().ok_or(RosterError::NoPin)?.body;
        let current = self.current.as_ref().ok_or(RosterError::NoPin)?;
        let mut body = current.body.clone();
        body.epoch = anchor
            .epoch
            .checked_add(1)
            .ok_or(RosterError::NumberOutOfRange)?;
        body.number = anchor
            .number
            .checked_add(1)
            .ok_or(RosterError::NumberOutOfRange)?;
        body.prev_hash = Some(current.hash.clone());
        body.restored_keys.clear();
        Ok(body)
    }

    pub fn apply_roster(&mut self, roster: SignedRoster) -> Result<ApplyOutcome, RosterError> {
        let pin = self.pin.clone().ok_or(RosterError::NoPin)?;
        roster.verify_self_integrity()?;
        if self.current.as_ref().is_some_and(|r| r.hash == roster.hash) {
            return Ok(ApplyOutcome::Ignored);
        }
        let mut proof: Vec<_> = self.epoch_history.iter().collect();
        if self
            .current
            .as_ref()
            .is_some_and(|cur| cur.body.epoch == roster.body.epoch)
        {
            proof.extend(&self.handovers);
        }
        proof.push(&roster);
        check_proof_size(&proof)?;

        // Case 1: Node has no roster yet — must receive valid genesis matching pin.
        let Some(current) = self.current.clone() else {
            verify_genesis_roster(&roster, Some(&pin))?;
            self.current = Some(roster.clone());
            self.epoch_anchor = Some(roster.clone());
            self.epoch_history = vec![roster];
            return Ok(ApplyOutcome::Adopted {
                newly_removed: Vec::new(),
                forgotten: Vec::new(),
                refused_listed: Vec::new(),
            });
        };

        if roster.body.prev_hash.is_none() {
            return Err(RosterError::GenesisNotAllowed);
        }

        // Ignore rosters strictly behind in total order, unless signed by a retired recovery key
        // at or above our current epoch.
        if roster.body.epoch < current.body.epoch {
            return Ok(ApplyOutcome::Ignored);
        }

        let anchor = self.epoch_anchor.clone().ok_or(RosterError::NoPin)?;

        // A signer ID is an assertion. Verify against the previously trusted key
        // before recording a sticky alarm, even for a same-epoch rival.
        if self.retired_recovery_keys.contains(&roster.signer_key_id) {
            let retired = self
                .epoch_history
                .iter()
                .find(|r| r.body.recovery_key_id == roster.signer_key_id)
                .ok_or(RosterError::InvalidSigner)?;
            retired.body.recovery_public_key.verify_with_label(
                LABEL_ROSTER_SIGNING,
                &roster.body_bytes,
                &roster.signature,
            )?;
            self.retired_recovery_seen = true;
            return Err(RosterError::RetiredRecoveryKey);
        }

        if roster.body.epoch > current.body.epoch {
            // Epoch start transition.
            if roster.body.epoch != anchor.body.epoch + 1 {
                return Err(RosterError::InvalidEpochStep {
                    expected: anchor.body.epoch + 1,
                    actual: roster.body.epoch,
                });
            }

            // If we started from a join string carrying a checkpoint from a later epoch and
            // are currently on genesis, the first epoch-start reaching us must match checkpoint.
            if let Some(ref cp) = self.checkpoint
                && !self.epoch_history.iter().any(|e| &e.hash == cp)
                && &roster.hash != cp
            {
                return Err(RosterError::RetiredRecoveryKey);
            }

            verify_epoch_start(&anchor, &roster)?;
            if self
                .retired_recovery_keys
                .contains(&roster.body.recovery_key_id)
            {
                return Err(RosterError::RetiredRecoveryKey);
            }

            let update = compute_epoch_start_removals(&self.remembered_removals, &roster.body)?;
            let mut candidate = self.epoch_history.clone();
            candidate.push(roster.clone());
            check_proof_size(&candidate)?;

            let retires_recovery = roster.body.recovery_key_id != anchor.body.recovery_key_id;
            if retires_recovery {
                self.retired_recovery_keys
                    .insert(anchor.body.recovery_key_id.clone());
                self.checkpoint = Some(roster.hash.clone());
            }

            self.remembered_removals = update.remembered;
            self.stamps.clear();
            self.epoch_anchor = Some(roster.clone());
            self.epoch_history.push(roster.clone());
            self.handovers.clear();
            self.current = Some(roster);

            Ok(ApplyOutcome::Adopted {
                newly_removed: update.newly_removed,
                forgotten: update.forgotten,
                refused_listed: update.refused_listed,
            })
        } else {
            // Intra-epoch transition (roster.body.epoch == current.body.epoch).
            if roster.rank() <= current.rank() {
                return Ok(ApplyOutcome::Ignored);
            }

            // If a join string supplied a checkpoint we have not yet reached, refuse advancing
            // an uncheckpointed epoch.
            if let Some(ref cp) = self.checkpoint
                && !self.epoch_history.iter().any(|e| &e.hash == cp)
            {
                return Err(RosterError::RetiredRecoveryKey);
            }

            verify_intra_epoch(&anchor, &current, &roster)?;

            let update = compute_intra_epoch_removals(&self.remembered_removals, &roster.body)?;
            if roster.new_operator_signature.is_some()
                && self
                    .handovers
                    .iter()
                    .chain([&anchor])
                    .any(|r| r.body.operator_key_id == roster.body.operator_key_id)
            {
                return Err(RosterError::InvalidSigner);
            }
            let mut candidate = self.epoch_history.clone();
            candidate.extend(self.handovers.iter().cloned());
            candidate.push(roster.clone());
            check_proof_size(&candidate)?;
            if roster.new_operator_signature.is_some() {
                self.handovers.push(roster.clone());
            }

            self.remembered_removals = update.remembered;
            self.stamps.clear();
            self.current = Some(roster);

            Ok(ApplyOutcome::Adopted {
                newly_removed: update.newly_removed,
                forgotten: update.forgotten,
                refused_listed: update.refused_listed,
            })
        }
    }

    /// Verifies and offers a complete proof chain `[genesis, ..., latest]` from the pin,
    /// enforcing total order, checkpoint stickiness, and bounded removal memory.
    pub fn apply_proof(&mut self, chain: &[SignedRoster]) -> Result<ApplyOutcome, RosterError> {
        let pin = self.pin.clone().ok_or(RosterError::NoPin)?;
        if chain.is_empty() || chain.len() > MAX_PROOF_FRAMES {
            return Err(RosterError::InvalidProofLength(chain.len()));
        }

        // 1. Verify entire proof chain from pin.
        check_proof_size(chain)?;
        let mut handovers: Vec<SignedRoster> = Vec::new();
        chain[0].verify_self_integrity()?;
        verify_genesis_roster(&chain[0], Some(&pin))?;

        let mut epoch_starts = vec![chain[0].clone()];
        for (idx, frame) in chain.iter().enumerate().skip(1) {
            frame.verify_self_integrity()?;
            if frame.body.prev_hash.is_none() {
                return Err(RosterError::GenesisNotAllowed);
            }
            let anchor = epoch_starts.last().expect("non-empty epoch_starts");
            if frame.body.epoch > anchor.body.epoch {
                if !handovers.is_empty() {
                    return Err(RosterError::InvalidProofOrder);
                }
                verify_epoch_start(anchor, frame)?;
                epoch_starts.push(frame.clone());
            } else if frame.body.epoch == anchor.body.epoch {
                let active = handovers.last().unwrap_or(anchor);
                verify_intra_epoch(anchor, active, frame)?;
                if frame.rank() <= active.rank() {
                    return Err(RosterError::InvalidProofOrder);
                }
                if frame.new_operator_signature.is_some() {
                    if handovers
                        .iter()
                        .chain([anchor])
                        .any(|r| r.body.operator_key_id == frame.body.operator_key_id)
                    {
                        return Err(RosterError::InvalidSigner);
                    }
                    handovers.push(frame.clone());
                } else if idx != chain.len() - 1 {
                    return Err(RosterError::InvalidProofOrder);
                }
            } else {
                return Err(RosterError::InvalidEpochStep {
                    expected: anchor.body.epoch,
                    actual: frame.body.epoch,
                });
            }
        }

        let target = chain.last().expect("non-empty chain");

        // 2. Order check against held roster (if any).
        if let Some(ref current) = self.current
            && target.rank() <= current.rank()
        {
            return Ok(ApplyOutcome::Ignored);
        }

        // 3. Checkpoint stickiness check.
        if let Some(ref cp) = self.checkpoint
            && !epoch_starts.iter().any(|e| &e.hash == cp)
        {
            // Every epoch transition above was signature verified.
            self.retired_recovery_seen |= epoch_starts.iter().skip(1).any(|e| {
                self.retired_recovery_keys.contains(&e.signer_key_id)
                    && !self.epoch_history.iter().any(|known| known.hash == e.hash)
            });
            return Err(RosterError::RetiredRecoveryKey);
        }

        // 4. Compute new state (remembered removals, checkpoint, retired keys).
        // A full proof cannot bypass a rotation already adopted in this epoch.
        if self
            .current
            .as_ref()
            .is_some_and(|cur| cur.body.epoch == target.body.epoch)
            && !handovers
                .iter()
                .map(|r| &r.hash)
                .take(self.handovers.len())
                .eq(self.handovers.iter().map(|r| &r.hash))
        {
            return Err(RosterError::InvalidSigner);
        }
        let held_epoch_hashes: BTreeSet<&str> =
            self.epoch_history.iter().map(|e| e.hash.as_str()).collect();
        let mut new_remembered = self.remembered_removals.clone();
        let mut new_checkpoint = self.checkpoint.clone();
        let mut new_retired = self.retired_recovery_keys.clone();
        let mut all_newly_removed = Vec::new();
        let mut all_forgotten = Vec::new();

        for (idx, epoch_start) in epoch_starts.iter().enumerate() {
            if held_epoch_hashes.contains(epoch_start.hash.as_str()) {
                continue;
            }
            if idx == 0 {
                continue;
            }
            let prev_anchor = &epoch_starts[idx - 1];
            let update = compute_epoch_start_removals(&new_remembered, &epoch_start.body)?;
            new_remembered = update.remembered;
            all_newly_removed.extend(update.newly_removed);
            all_forgotten.extend(update.forgotten);

            if epoch_start.body.recovery_key_id != prev_anchor.body.recovery_key_id {
                if new_retired.contains(&epoch_start.body.recovery_key_id) {
                    return Err(RosterError::RetiredRecoveryKey);
                }
                new_retired.insert(prev_anchor.body.recovery_key_id.clone());
                new_checkpoint = Some(epoch_start.hash.clone());
            }
        }

        let last_anchor = epoch_starts.last().expect("non-empty").clone();
        let mut refused_listed = Vec::new();
        // Every retained handover is an observed roster. A later operator
        // cannot erase removals observed during catch-up by omitting them.
        for handover in handovers.iter().filter(|r| r.hash != target.hash) {
            let update = compute_intra_epoch_removals(&new_remembered, &handover.body)?;
            new_remembered = update.remembered;
            all_newly_removed.extend(update.newly_removed);
        }
        if target.hash != last_anchor.hash {
            let update = compute_intra_epoch_removals(&new_remembered, &target.body)?;
            new_remembered = update.remembered;
            all_newly_removed.extend(update.newly_removed);
            refused_listed = update.refused_listed;
        } else {
            for m in &target.body.members {
                if new_remembered.contains(&m.key_id) {
                    refused_listed.push(m.key_id.clone());
                }
            }
        }

        // 5. Adopt atomically.
        self.remembered_removals = new_remembered;
        self.checkpoint = new_checkpoint;
        self.retired_recovery_keys = new_retired;
        self.epoch_history = epoch_starts;
        self.handovers = handovers;
        self.epoch_anchor = Some(last_anchor);
        self.current = Some(target.clone());
        self.stamps.clear();

        Ok(ApplyOutcome::Adopted {
            newly_removed: all_newly_removed,
            forgotten: all_forgotten,
            refused_listed,
        })
    }

    /// Verifies and records a keeper's [`SignedStamp`] for the currently held roster.
    /// Returns true only when this stamp advances the keeper's high-water mark.
    pub fn apply_stamp_at(&mut self, stamp: SignedStamp, now_ms: u64) -> Result<bool, RosterError> {
        if stamp.stamped_at_ms > now_ms.saturating_add(CLOCK_TOLERANCE_MS) {
            return Err(RosterError::StampInFuture);
        }
        self.restore_stamp(stamp)
    }

    fn restore_stamp(&mut self, stamp: SignedStamp) -> Result<bool, RosterError> {
        let Some(ref current) = self.current else {
            return Err(RosterError::NoPin);
        };
        if stamp.roster_hash != current.hash {
            return Err(RosterError::StampRosterMismatch);
        }
        if self.remembered_removals.contains(&stamp.keeper_key_id) {
            return Err(RosterError::NotAKeeper);
        }
        let Some(member) = current.body.member(&stamp.keeper_key_id) else {
            return Err(RosterError::NotAKeeper);
        };
        if !member.has_duty(Duty::Keeper) {
            return Err(RosterError::NotAKeeper);
        }
        stamp.verify(&member.public_key)?;

        if self
            .stamps
            .get(&stamp.keeper_key_id)
            .is_some_and(|old| old.stamped_at_ms >= stamp.stamped_at_ms)
        {
            return Ok(false);
        }
        self.stamps.insert(stamp.keeper_key_id.clone(), stamp);
        Ok(true)
    }

    /// Computes roster freshness at `now_ms` per ADR-048 §3 / format §5.
    pub fn freshness(&self, now_ms: u64) -> Option<Freshness> {
        let cur = self.current.as_ref()?;
        if cur.body.signed_at_ms > now_ms.saturating_add(CLOCK_TOLERANCE_MS) {
            return Some(Freshness::ClockSkew);
        }

        let active_keepers: BTreeSet<&MachineKeyId> = cur
            .body
            .members
            .iter()
            .filter(|m| m.has_duty(Duty::Keeper) && !self.remembered_removals.contains(&m.key_id))
            .map(|m| &m.key_id)
            .collect();

        if active_keepers.is_empty() {
            return Some(Freshness::Unbounded);
        }

        let mut latest = cur.body.signed_at_ms;
        let mut saw_future_stamp = false;

        for (keeper_id, stamp) in &self.stamps {
            if stamp.roster_hash != cur.hash || !active_keepers.contains(keeper_id) {
                continue;
            }
            if stamp.stamped_at_ms > now_ms.saturating_add(CLOCK_TOLERANCE_MS) {
                saw_future_stamp = true;
            } else {
                latest = latest.max(stamp.stamped_at_ms);
            }
        }

        let window_ms = u64::from(cur.body.stamp_window_secs) * 1_000;
        let until = latest.saturating_add(window_ms);
        if saw_future_stamp {
            return Some(Freshness::ClockSkew);
        }
        if now_ms <= until {
            Some(Freshness::Fresh {
                valid_until_ms: until,
            })
        } else {
            Some(Freshness::Stale {
                expired_at_ms: until,
            })
        }
    }

    /// Computes the ADR-048 §14 node state from stored roster, freshness, and links.
    pub fn node_state(&self, now_ms: u64, links: &LinkTable) -> NodeState {
        if self.pin.is_none() {
            return NodeState::Outside;
        }
        if self.current.is_none() {
            return NodeState::Asking;
        }
        let Some(freshness) = self.freshness(now_ms) else {
            return NodeState::Asking;
        };

        match freshness {
            Freshness::Stale { expired_at_ms } => {
                return NodeState::CutOff {
                    reason: CutOffReason::RosterStale { expired_at_ms },
                };
            }
            Freshness::ClockSkew => {
                return NodeState::CutOff {
                    reason: CutOffReason::ClockSkew,
                };
            }
            Freshness::Fresh { .. } | Freshness::Unbounded => {}
        }

        if !self.is_listed(&self.own_key_id) {
            return NodeState::CutOff {
                reason: CutOffReason::NotListedInRoster,
            };
        }

        let has_remote_members = self
            .active_members()
            .iter()
            .any(|m| m.key_id != self.own_key_id);
        if has_remote_members && links.joined_keys().is_empty() && links.refused_count() > 0 {
            return NodeState::CutOff {
                reason: CutOffReason::RefusedByPeers {
                    refused_count: links.refused_count(),
                },
            };
        }

        NodeState::Member
    }

    /// Computes all current [`AttentionItem`] warnings for operator UX.
    pub fn attention(&self, now_ms: u64, links: &LinkTable) -> Vec<AttentionItem> {
        let mut items = Vec::new();
        let state = self.node_state(now_ms, links);
        if let NodeState::CutOff { reason } = state {
            items.push(AttentionItem::CutOff { reason });
        }

        if let Some(freshness) = self.freshness(now_ms) {
            match freshness {
                Freshness::Unbounded => items.push(AttentionItem::NoKeeper),
                Freshness::Stale { expired_at_ms } => {
                    items.push(AttentionItem::StaleRoster { expired_at_ms })
                }
                Freshness::ClockSkew => items.push(AttentionItem::ClockSkew),
                Freshness::Fresh { .. } => {
                    let keeper_count = self
                        .active_members()
                        .iter()
                        .filter(|m| m.has_duty(Duty::Keeper))
                        .count();
                    if keeper_count == 1 {
                        items.push(AttentionItem::SingleKeeper);
                    }
                }
            }
        }

        let weak_names: Vec<String> = self
            .active_members()
            .into_iter()
            .filter(|m| m.evidence == AdmissionEvidence::NameAndAddress)
            .map(|m| m.name.clone())
            .collect();
        if !weak_names.is_empty() {
            items.push(AttentionItem::WeakEvidenceMembers { names: weak_names });
        }

        if self.retired_recovery_seen {
            items.push(AttentionItem::RetiredRecoveryAttempted);
        }

        if self.remembered_removals.len() >= (MAX_REMOVALS * 3) / 4 {
            items.push(AttentionItem::NearRemovalLimit {
                remembered: self.remembered_removals.len(),
                limit: MAX_REMOVALS,
            });
        }

        if !self.recovery_sheet_verified {
            items.push(AttentionItem::RecoverySheetUnverified);
        }

        items
    }

    /// Computes a structured human-readable impact summary before confirming a removal.
    pub fn preview_removal(
        &self,
        target_key_id: &MachineKeyId,
    ) -> Result<RemovalPreview, RosterError> {
        let cur = self.current.as_ref().ok_or(RosterError::NoPin)?;
        let active = self.active_members();
        let target = active
            .iter()
            .find(|m| &m.key_id == target_key_id)
            .copied()
            .ok_or_else(|| RosterError::MemberNotFound(target_key_id.clone()))?;

        let lost_duties = target.duties.clone();
        let remaining_keepers = active
            .iter()
            .filter(|m| &m.key_id != target_key_id && m.has_duty(Duty::Keeper))
            .count();
        let will_leave_no_keepers = remaining_keepers == 0;
        let will_leave_single_keeper = remaining_keepers == 1;
        let requires_guest_issuer_reassignment = target.has_duty(Duty::GuestIssuer);
        let total_members_after = active.len().saturating_sub(1);

        let mut warnings = Vec::new();
        if target_key_id == &self.own_key_id {
            warnings.push("This removes the local machine from the mesh.".into());
        }
        if will_leave_no_keepers {
            warnings.push(
                "Removing this keeper leaves zero keepers; freshness enforcement will pause."
                    .into(),
            );
        } else if will_leave_single_keeper {
            warnings
                .push("Only one keeper will remain; losing it will halt roster stamping.".into());
        }
        if requires_guest_issuer_reassignment {
            warnings.push(
                "Target holds the GuestIssuer duty; assign a replacement for appliance certificates."
                    .into(),
            );
        }
        if target.has_duty(Duty::LanNames) {
            warnings.push("Target holds the LanNames duty.".into());
        }

        let summary = format!(
            "Remove '{}' ({} remaining members, {} remaining keepers, {} warnings) from '{}'",
            target.name,
            total_members_after,
            remaining_keepers,
            warnings.len(),
            cur.body.space_name
        );

        Ok(RemovalPreview {
            target_key_id: target.key_id.clone(),
            target_name: target.name.clone(),
            lost_duties,
            remaining_keepers,
            will_leave_no_keepers,
            will_leave_single_keeper,
            requires_guest_issuer_reassignment,
            total_members_after,
            warnings,
            summary,
        })
    }

    /// Exports the current proof chain `[genesis, ..., current]` for peer catch-up.
    pub fn proof_chain(&self) -> Vec<SignedRoster> {
        let mut chain = self.epoch_history.clone();
        chain.extend(self.handovers.iter().cloned());
        if let Some(ref cur) = self.current
            && chain.last().map(|r| &r.hash) != Some(&cur.hash)
        {
            chain.push(cur.clone());
        }
        chain
    }
}

fn check_proof_size<T: Serialize>(chain: &[T]) -> Result<(), RosterError> {
    if chain.len() > MAX_PROOF_FRAMES
        || serde_json::to_vec(chain)
            .map_err(|e| RosterError::Serialization(e.to_string()))?
            .len()
            > MAX_CHAIN_BYTES
    {
        return Err(RosterError::InvalidProofLength(chain.len()));
    }
    Ok(())
}

fn verify_genesis_roster(
    genesis: &SignedRoster,
    expected_pin: Option<&SpacePin>,
) -> Result<(), RosterError> {
    genesis.verify_self_integrity()?;
    check_proof_size(std::slice::from_ref(genesis))?;
    if genesis.new_operator_signature.is_some() {
        return Err(RosterError::InvalidSigner);
    }
    if genesis.body.prev_hash.is_some() || genesis.body.epoch != 0 {
        return Err(RosterError::InvalidRoster(
            "genesis roster must have epoch 0 and prev_hash None".into(),
        ));
    }
    if let Some(pin) = expected_pin
        && genesis.hash != pin.0
    {
        return Err(RosterError::PinMismatch);
    }
    if !genesis.body.removed_keys.is_empty() || !genesis.body.restored_keys.is_empty() {
        return Err(RosterError::InvalidRoster(
            "genesis roster cannot contain removed or restored keys".into(),
        ));
    }
    if genesis.new_recovery_signature.is_some() {
        return Err(RosterError::UnexpectedNewRecoverySignature);
    }
    if genesis.signer_key_id != genesis.body.recovery_key_id {
        return Err(RosterError::InvalidSigner);
    }
    genesis
        .body
        .recovery_public_key
        .verify_with_label(
            LABEL_ROSTER_SIGNING,
            &genesis.body_bytes,
            &genesis.signature,
        )
        .map_err(RosterError::from)
}

fn verify_epoch_start(anchor: &SignedRoster, next: &SignedRoster) -> Result<(), RosterError> {
    if next.new_operator_signature.is_some() {
        return Err(RosterError::InvalidSigner);
    }
    if next.body.epoch != anchor.body.epoch + 1 {
        return Err(RosterError::InvalidEpochStep {
            expected: anchor.body.epoch + 1,
            actual: next.body.epoch,
        });
    }
    if next.body.number <= anchor.body.number
        || next.body.number > anchor.body.number.saturating_add(MAX_NUMBER_STEP)
    {
        return Err(RosterError::NumberOutOfRange);
    }
    if next.signer_key_id != anchor.body.recovery_key_id {
        return Err(RosterError::InvalidSigner);
    }
    anchor.body.recovery_public_key.verify_with_label(
        LABEL_ROSTER_SIGNING,
        &next.body_bytes,
        &next.signature,
    )?;

    if anchor.body.web_root_sha256.is_some() && next.body.web_root_sha256.is_none() {
        return Err(RosterError::InvalidRoster(
            "web root commitment removed".into(),
        ));
    }
    let recovery_changed = next.body.recovery_key_id != anchor.body.recovery_key_id
        || next.body.recovery_public_key != anchor.body.recovery_public_key;

    if recovery_changed {
        let Some(ref new_sig) = next.new_recovery_signature else {
            return Err(RosterError::MissingNewRecoverySignature);
        };
        next.body.recovery_public_key.verify_with_label(
            LABEL_ROSTER_NEW_RECOVERY_SIGNING,
            &next.body_bytes,
            new_sig,
        )?;
    } else if next.new_recovery_signature.is_some() {
        return Err(RosterError::UnexpectedNewRecoverySignature);
    }

    Ok(())
}

fn verify_intra_epoch(
    anchor: &SignedRoster,
    active: &SignedRoster,
    next: &SignedRoster,
) -> Result<(), RosterError> {
    if next.body.epoch != anchor.body.epoch {
        return Err(RosterError::InvalidEpochStep {
            expected: anchor.body.epoch,
            actual: next.body.epoch,
        });
    }
    if next.body.number <= anchor.body.number
        || next.body.number > anchor.body.number.saturating_add(MAX_NUMBER_STEP)
    {
        return Err(RosterError::NumberOutOfRange);
    }
    if !next.body.restored_keys.is_empty() {
        return Err(RosterError::RestoreOutsideEpochStart);
    }
    if next.new_recovery_signature.is_some() {
        return Err(RosterError::UnexpectedNewRecoverySignature);
    }
    if next.body.recovery_key_id != anchor.body.recovery_key_id
        || next.body.recovery_public_key != anchor.body.recovery_public_key
        || next.body.web_root_sha256 != anchor.body.web_root_sha256
        || next.body.suffix != anchor.body.suffix
    {
        return Err(RosterError::AuthorityChangedInEpoch);
    }
    let rotated = next.body.operator_key_id != active.body.operator_key_id;
    if rotated {
        let sig = next
            .new_operator_signature
            .as_ref()
            .ok_or(RosterError::AuthorityChangedInEpoch)?;
        next.body.operator_public_key.verify_with_label(
            LABEL_NEW_OPERATOR,
            &next.body_bytes,
            sig,
        )?;
    } else if next.new_operator_signature.is_some() {
        return Err(RosterError::InvalidSigner);
    }
    if next.signer_key_id != active.body.operator_key_id {
        return Err(RosterError::InvalidSigner);
    }
    active
        .body
        .operator_public_key
        .verify_with_label(LABEL_ROSTER_SIGNING, &next.body_bytes, &next.signature)
        .map_err(RosterError::from)
}

struct RemovalUpdate {
    remembered: BTreeSet<MachineKeyId>,
    newly_removed: Vec<MachineKeyId>,
    forgotten: Vec<MachineKeyId>,
    refused_listed: Vec<MachineKeyId>,
}

fn compute_epoch_start_removals(
    prior: &BTreeSet<MachineKeyId>,
    body: &RosterBody,
) -> Result<RemovalUpdate, RosterError> {
    let listed: BTreeSet<&MachineKeyId> = body.members.iter().map(|m| &m.key_id).collect();
    let carried: BTreeSet<&MachineKeyId> = body.removed_keys.iter().collect();
    let restored: BTreeSet<&MachineKeyId> = body.restored_keys.iter().collect();

    let mut next = BTreeSet::new();
    let mut forgotten = Vec::new();
    for k in prior {
        if restored.contains(k) {
            continue;
        }
        if listed.contains(k) || carried.contains(k) {
            next.insert(k.clone());
        } else {
            forgotten.push(k.clone());
        }
    }

    let mut newly_removed = Vec::new();
    for k in &body.removed_keys {
        if next.insert(k.clone()) {
            newly_removed.push(k.clone());
        }
    }

    if next.len() > MAX_REMOVALS {
        return Err(RosterError::RemovalLimitExceeded);
    }

    let refused_listed = body
        .members
        .iter()
        .filter(|m| next.contains(&m.key_id))
        .map(|m| m.key_id.clone())
        .collect();

    Ok(RemovalUpdate {
        remembered: next,
        newly_removed,
        forgotten,
        refused_listed,
    })
}

fn compute_intra_epoch_removals(
    prior: &BTreeSet<MachineKeyId>,
    body: &RosterBody,
) -> Result<RemovalUpdate, RosterError> {
    let mut next = prior.clone();
    let mut newly_removed = Vec::new();
    for k in &body.removed_keys {
        if next.insert(k.clone()) {
            newly_removed.push(k.clone());
        }
    }
    if next.len() > MAX_REMOVALS {
        return Err(RosterError::RemovalLimitExceeded);
    }
    let refused_listed = body
        .members
        .iter()
        .filter(|m| next.contains(&m.key_id))
        .map(|m| m.key_id.clone())
        .collect();

    Ok(RemovalUpdate {
        remembered: next,
        newly_removed,
        forgotten: Vec::new(),
        refused_listed,
    })
}
