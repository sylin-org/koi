//! Keeper renewals and the commit point for authenticated peer updates.

use super::*;

impl PeerRuntime {
    pub(super) fn commit_update(
        &self,
        guard: &mut PeerState,
        candidate: MeshStore,
    ) -> Result<(), TransportError> {
        if let Some(owner) = &guard.owner {
            owner
                .upgrade()
                .ok_or_else(|| TransportError::Rejected("node stopped".into()))?
                .commit_runtime_store(guard, &candidate)
                .map_err(|err| TransportError::Rejected(format!("journal update failed: {err}")))?;
        }
        guard.store = candidate;
        Ok(())
    }

    // A rejoining member may have a stale copy of exactly the same roster.
    // Send a signed freshness proof before either side authorizes the live link.
    pub(super) fn knock_proof(&self, chain: Vec<SignedRoster>) -> WireFrame {
        let guard = crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        let stamp = guard
            .store
            .stamps()
            .filter(|s| chain.last().is_some_and(|r| r.hash == s.roster_hash))
            .max_by_key(|s| s.stamped_at_ms)
            .cloned();
        WireFrame::KnockRoster { chain, stamp }
    }

    pub(super) fn retain_warnings(
        &self,
        guard: &mut PeerState,
        candidate: &MeshStore,
    ) -> Result<(), TransportError> {
        let mut current = guard.store.clone();
        if current.retain_warnings(candidate) {
            self.commit_update(guard, current)?;
            self.publish_kernel_tables(guard);
        }
        Ok(())
    }

    pub(super) fn adopt_proof(
        &self,
        guard: &mut PeerState,
        chain: &[SignedRoster],
        stamp: Option<SignedStamp>,
    ) -> Result<(), TransportError> {
        let mut next = guard.store.clone();
        let advanced = match next.apply_proof(chain) {
            Ok(outcome) => matches!(outcome, koi_roster::ApplyOutcome::Adopted { .. }),
            Err(error) => {
                self.retain_warnings(guard, &next)?;
                return Err(error.into());
            }
        };
        let renewed = if let Some(stamp) = stamp
            && next.current().is_some_and(|r| r.hash == stamp.roster_hash)
        {
            next.apply_stamp_at(stamp, self.kernel.now_ms())?
        } else {
            false
        };
        if advanced || renewed {
            self.commit_update(guard, next)?;
            if advanced {
                self.roster_changed(guard);
            }
            if renewed {
                if !advanced {
                    self.publish_kernel_tables(guard);
                }
                self.stamp_tx.send_replace(());
            }
        }
        Ok(())
    }

    pub(super) fn unsent_stamps(
        &self,
        sent: &mut HashMap<MachineKeyId, (String, u64)>,
    ) -> Vec<SignedStamp> {
        let guard = crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        sent.retain(|_, (hash, _)| guard.store.current().is_some_and(|r| r.hash == *hash));
        guard
            .store
            .stamps()
            .filter(|s| {
                let mark = (s.roster_hash.clone(), s.stamped_at_ms);
                sent.insert(s.keeper_key_id.clone(), mark.clone()) != Some(mark)
            })
            .cloned()
            .collect()
    }

    pub(super) fn receive_stamp(
        &self,
        stamp: SignedStamp,
        peer: &MachineKeyId,
        conn: koi_roster::ConnId,
    ) -> Result<(), TransportError> {
        let mut guard =
            crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        if guard.conn_ids.get(peer) != Some(&conn) || !guard.store.is_listed(peer) {
            return Err(TransportError::Rejected("inactive link".into()));
        }
        self.commit_stamp(&mut guard, stamp)
    }

    fn commit_stamp(
        &self,
        guard: &mut PeerState,
        stamp: SignedStamp,
    ) -> Result<(), TransportError> {
        let mut next = guard.store.clone();
        if next.apply_stamp_at(stamp, self.kernel.now_ms())? {
            self.commit_update(guard, next)?;
            self.publish_kernel_tables(guard);
            self.stamp_tx.send_replace(());
        }
        Ok(())
    }

    pub(in crate::certmesh) fn renew_if_due(&self) -> Result<Option<Duration>, TransportError> {
        let mut guard =
            crate::kernel::sync::lock_authority(&self.state, "peer state lock poisoned");
        let Some(roster) = guard.store.current() else {
            return Ok(None);
        };
        let own = guard.store.own_key_id();
        if !guard.store.is_listed(own)
            || !roster
                .body
                .member(own)
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return Ok(None);
        }
        let interval = u64::from((roster.body.stamp_window_secs / 3).clamp(60, 28800)) * 1000;
        let last = guard
            .store
            .stamps()
            .find(|s| &s.keeper_key_id == own)
            .map_or(roster.body.signed_at_ms, |s| {
                s.stamped_at_ms.max(roster.body.signed_at_ms)
            });
        let now = self.kernel.now_ms();
        let elapsed = now.saturating_sub(last);
        if elapsed < interval {
            return Ok(Some(Duration::from_millis(interval - elapsed)));
        }
        let stamp = SignedStamp::sign(roster.hash.clone(), &guard.machine_key, now)?;
        self.commit_stamp(&mut guard, stamp)?;
        Ok(Some(Duration::from_millis(interval)))
    }

    pub(in crate::certmesh) fn enforce_freshness(
        &self,
        was_cut_off: &mut bool,
    ) -> Option<Duration> {
        use koi_roster::Freshness;
        let mut guard = crate::kernel::sync::lock_authority(&self.state, "peer state");
        let now = self.kernel.now_ms();
        let freshness = guard.store.freshness(now)?;
        if *was_cut_off && freshness.allows_traffic() {
            self.publish_kernel_tables(&guard);
            if let Some(owner) = guard.owner.as_ref().and_then(Weak::upgrade) {
                owner.nudge_peer_sync();
            }
        }
        *was_cut_off = !freshness.allows_traffic();
        match freshness {
            Freshness::Stale { .. } | Freshness::ClockSkew => {
                let effects = guard.links.stop_accepting_all();
                for effect in effects {
                    close_peer_conn_locked(&mut guard, &effect.peer_key);
                    self.gossip_routes.remove_peer(&effect.peer_key);
                }
                self.publish_kernel_tables(&guard);
                if let Some(owner) = guard.owner.as_ref().and_then(Weak::upgrade) {
                    owner.nudge_peer_sync();
                }
                Some(Duration::from_secs(30))
            }
            Freshness::Fresh { valid_until_ms } => Some(Duration::from_millis(
                valid_until_ms.saturating_sub(now).saturating_add(1),
            )),
            Freshness::Unbounded => None,
        }
    }

    pub(super) fn start_stamping(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let mut shutdown = self.shutdown_tx.subscribe();
        let mut roster = self.roster_tx.subscribe();
        let mut jumps = self.kernel.clock_changes();
        let mut stamps = self.stamp_tx.subscribe();
        let mut was_cut_off = false;
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let Some(runtime) = weak.upgrade() else { break };
                let started = tokio::time::Instant::now();
                let cutoff = runtime.enforce_freshness(&mut was_cut_off);
                let wait = peer_work(move || runtime.renew_if_due())
                    .await
                    .unwrap_or_else(|error| {
                        tracing::warn!(%error,"keeper renewal failed");
                        Some(Duration::from_secs(60))
                    });
                let wait = wait.into_iter().chain(cutoff).min();
                tokio::select! {
                    _=shutdown.changed()=>break,
                    change = roster.changed() => if change.is_err() { break },
                    change = stamps.changed() => if change.is_err() { break },
                    _=jumps.next()=>{},
                    _=tokio::time::sleep_until(started+wait.unwrap_or_default()), if wait.is_some()=>{}
                }
            }
        });
    }
}
