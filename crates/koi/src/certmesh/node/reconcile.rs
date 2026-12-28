use super::*;

struct Redial {
    key: Option<MachineKeyId>,
    addr: SocketAddr,
    join: Option<JoinRequest>,
}
struct RetrySchedule {
    join_wait: Duration,
    join_at: Option<Instant>,
    wake: Option<Instant>,
}
impl RetrySchedule {
    fn at(&mut self, due: Instant) {
        self.wake = Some(self.wake.map_or(due, |w| w.min(due)));
    }
}
impl CertmeshNode {
    /// Reconciles a detected OS hostname change against this node's active Certmesh membership.
    ///
    /// - If outside a space: updates `local_name` and `last_os_hostname` immediately.
    /// - If this node holds Operator authority: commits an in-place `rename_member` directly.
    /// - If a joined non-operator member: sends an authenticated `WireFrame::RenameRequest`
    ///   to known peers so the Operator updates the roster and re-issues a fresh
    ///   name-constrained `MachineWebAuthority`.
    pub async fn reconcile_os_hostname(
        &self,
        live_os_hostname: &str,
    ) -> Result<bool, CertmeshError> {
        let trimmed = live_os_hostname.trim();
        let live_label = sanitize_dns_label(trimmed);
        if trimmed.is_empty() || live_label.is_empty() {
            return Ok(false);
        }

        let name = trimmed.to_owned();
        let outcome = self
            .work(move |node| {
                let trimmed = name.as_str();
                let (
                    own_id,
                    is_member,
                    has_op,
                    already_matches_os,
                    already_matches_roster,
                    peer_targets,
                ) = {
                    let mut live = node
                        .state
                        .lock()
                        .expect("certmesh node state lock poisoned");
                    let mut guard = live.clone();
                    let own_id = guard.machine_key.key_id();
                    let current_roster_name = guard
                        .store
                        .current()
                        .and_then(|r| r.body.member(&own_id))
                        .map(|m| m.name.clone());
                    let is_member = current_roster_name.is_some();

                    if !is_member {
                        let changed = sanitize_dns_label(&guard.local_name) != live_label
                            || sanitize_dns_label(&guard.last_os_hostname) != live_label;
                        if changed {
                            guard.local_name = trimmed.to_owned();
                            guard.last_os_hostname = trimmed.to_owned();
                            guard.pending_os_rename = None;
                            node.persist_locked(&guard)?;
                            *live = guard;
                        }
                        return Ok(Err(changed));
                    }

                    let os_unchanged = guard.pending_os_rename.is_none()
                        && sanitize_dns_label(&guard.last_os_hostname) == live_label;
                    let roster_matches = current_roster_name
                        .as_deref()
                        .is_some_and(|n| sanitize_dns_label(n) == live_label);
                    if roster_matches {
                        if sanitize_dns_label(&guard.last_os_hostname) != live_label
                            || guard.pending_os_rename.is_some()
                        {
                            guard.last_os_hostname = trimmed.to_owned();
                            guard.pending_os_rename = None;
                            node.persist_locked(&guard)?;
                            *live = guard;
                        }
                        return Ok(Err(false));
                    }

                    let mut targets: Vec<SocketAddr> = Vec::new();
                    let mut seen: BTreeSet<SocketAddr> = BTreeSet::new();
                    for raw in guard.peer_addrs.values().chain(guard.keeper_hints.iter()) {
                        if let Ok(addr) = raw.parse::<SocketAddr>()
                            && addr != node.peer_addr
                            && seen.insert(addr)
                        {
                            targets.push(addr);
                        }
                    }

                    (
                        own_id,
                        is_member,
                        guard.operator_key.is_some(),
                        os_unchanged,
                        roster_matches,
                        targets,
                    )
                };

                if !is_member || already_matches_os || already_matches_roster {
                    return Ok(Err(false));
                }

                if has_op {
                    if node.governance_status().totp_enabled {
                        let outcome =
                            node.handle_incoming_rename_request(own_id, trimmed.to_owned());
                        return Ok(Err(outcome.accepted));
                    }
                    node.rename_member(RenameMemberRequest {
                        machine_key_id: own_id.0,
                        new_name: trimmed.to_owned(),
                    })?;
                    let mut live = node
                        .state
                        .lock()
                        .expect("certmesh node state lock poisoned");
                    let mut guard = live.clone();
                    guard.last_os_hostname = trimmed.to_owned();
                    guard.pending_os_rename = None;
                    node.persist_locked(&guard)?;
                    *live = guard;
                    return Ok(Err(true));
                }

                Ok(Ok(peer_targets))
            })
            .await?;
        let peer_targets = match outcome {
            Ok(targets) => targets,
            Err(done) => return Ok(done),
        };

        // Joined member: ask peers (seeking the active Operator) over ML-DSA-65.
        let rt = self.current_runtime();
        let mut accepted_or_pending = false;
        for addr in peer_targets {
            if let Ok(outcome) = rt.send_rename_request(addr, trimmed.to_owned()).await {
                if outcome.accepted {
                    accepted_or_pending = true;
                    // Re-dial immediately so the freshly signed roster + MachineWebCert arrive now.
                    let _ = rt.dial_peer(addr, None).await;

                    break;
                }
                if outcome.pending {
                    accepted_or_pending = true;
                    // Keep the live ML-DSA-65 link green so operator approval pushes
                    // the updated roster and MachineWebAuthority immediately.
                    let _ = rt.dial_peer(addr, None).await;

                    break;
                }
            }
        }

        let trimmed = trimmed.to_owned();
        self.work(move |node| {
            let mut live = node
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            if accepted_or_pending {
                guard.last_os_hostname = trimmed.to_owned();
                guard.pending_os_rename = None;
                node.persist_locked(&guard)?;
                *live = guard;
                return Ok(true);
            }
            // Keep pending_os_rename queued so the next reconnect/sync cycle retries cleanly.
            live.pending_os_rename = Some(trimmed.to_owned());
            Ok(false)
        })
        .await
    }
    pub(super) fn resolve_peer_socket_addr(&self, peer_key: &MachineKeyId) -> Option<SocketAddr> {
        self.state
            .lock()
            .expect("node state")
            .links
            .get(peer_key)?
            .address
            .as_ref()?
            .0
            .parse()
            .ok()
    }
    /// Wakes the background peer convergence loop to redial unjoined peers and
    /// fan out newly signed rosters immediately.
    pub fn nudge_peer_sync(&self) {
        self.sync_notify.notify_one();
    }
    fn collect_redial_targets(&self, schedule: &mut RetrySchedule) -> Vec<Redial> {
        // Discover current LAN IPs for roster members from `_koi-route._tcp` mDNS
        // offers (`koi--<machine>`) as a DHCP-resilient fallback when no persisted
        // peer address exists yet.
        let mut mdns_peer_ip: BTreeMap<String, IpAddr> = BTreeMap::new();
        let offers = self.kernel.store().offers.snapshot();
        for offer in &offers.rows {
            let Some((_, label, ip)) = crate::kernel::discovery::route_hint(offer) else {
                continue;
            };
            let replace = match mdns_peer_ip.get(&label) {
                None => true,
                Some(existing) => existing.is_ipv6() && ip.is_ipv4(),
            };
            if replace {
                mdns_peer_ip.insert(label, ip);
            }
        }

        let mut guard = crate::kernel::sync::lock_authority(&self.state, "node state");
        let now = Instant::now();
        let mut targets = Vec::new();
        schedule.wake = None;
        if guard.pending_os_rename.is_some() {
            schedule.at(now + Duration::from_secs(30));
        }
        let Some(roster) = guard.store.current() else {
            // Before admission we have addresses but no authenticated peer key.
            if let Some(request) = guard.active_join_request.clone() {
                let due = *schedule.join_at.get_or_insert(now + Duration::from_secs(1));
                if now >= due {
                    for addr in guard
                        .keeper_hints
                        .iter()
                        .filter_map(|s| s.parse::<SocketAddr>().ok())
                    {
                        if addr != self.peer_addr {
                            targets.push(Redial {
                                addr,
                                key: None,
                                join: Some(request.clone()),
                            });
                        }
                    }
                    schedule.join_wait = (schedule.join_wait * 2).min(Duration::from_secs(60));
                    schedule.join_at = Some(now + schedule.join_wait);
                }
                schedule.at(schedule.join_at.expect("join deadline"));
            }
            return targets;
        };
        let peers: Vec<_> = roster
            .body
            .members
            .iter()
            .map(|member| {
                (
                    member.key_id.clone(),
                    sanitize_dns_label(&member.name),
                    member.has_duty(Duty::Keeper),
                )
            })
            .collect();
        for (key, label, keeper) in peers {
            let Some(link) = guard.links.get(&key) else {
                continue;
            };
            if link.state == LinkState::Joined {
                continue;
            }
            if let Some(&due) = guard.retry_at.get(&key)
                && now < due
            {
                schedule.at(due);
                continue;
            }
            let saved = guard
                .peer_addrs
                .get(&key.0)
                .and_then(|a| a.parse::<SocketAddr>().ok());
            let discovered = mdns_peer_ip
                .get(&label)
                .map(|ip| SocketAddr::new(*ip, self.peer_addr.port()));
            let mut options = Vec::new();
            for addr in saved.into_iter().chain(discovered).chain(
                guard
                    .keeper_hints
                    .iter()
                    .filter(|_| keeper)
                    .filter_map(|a| a.parse().ok()),
            ) {
                if addr != self.peer_addr && !addr.ip().is_unspecified() && !options.contains(&addr)
                {
                    options.push(addr);
                }
            }
            let current = link.address.as_ref().and_then(|a| a.0.parse().ok());
            let offset = if link.last_call_no_answer {
                options
                    .iter()
                    .position(|a| Some(*a) == current)
                    .map_or(0, |i| i + 1)
            } else {
                0
            };
            if !options.is_empty() {
                let addr = options[offset % options.len()];
                guard
                    .links
                    .apply(&key, LinkEvent::ToldAddress(PeerAddress(addr.to_string())));
            }
            for effect in guard.links.apply(&key, LinkEvent::TimeToCall) {
                if let LinkEffect::Dial(addr) = effect
                    && let Ok(addr) = addr.0.parse::<SocketAddr>()
                    && addr != self.peer_addr
                {
                    targets.push(Redial {
                        key: Some(key.clone()),
                        addr,
                        join: None,
                    });
                }
            }
        }
        if !targets.is_empty() {
            crate::certmesh::projection::publish(&self.kernel, &guard);
        }
        targets
    }
    fn finish_redial(&self, key: &MachineKeyId, refused: bool) {
        let mut guard = crate::kernel::sync::lock_authority(&self.state, "node state");
        let Some(link) = guard.links.get_mut(key) else {
            return;
        };
        if link.state == LinkState::Joined {
            return;
        }
        // An authenticated refusal already increased this link's wait.
        if !refused || link.state != LinkState::Refused {
            link.apply(LinkEvent::CallNoAnswer);
        }
        let wait = link.wait;
        guard.retry_at.insert(key.clone(), Instant::now() + wait);
        crate::certmesh::projection::publish(&self.kernel, &guard);
    }
    pub(super) fn spawn_startup_reconnect(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let notify = self.sync_notify.clone();
        let mut shutdown = self.front_shutdown_tx.subscribe();
        let mut offers = self.kernel.store().offers.subscribe();
        let mut lan = self.kernel.lan();
        let mut previous_ip = lan.borrow_and_update().as_ref().map(|l| l.ip);
        let mut watching_lan = true;
        let mut resumes = self.kernel.resumes();
        tokio::spawn(async move {
            let mut schedule = RetrySchedule {
                join_wait: Duration::from_secs(1),
                join_at: None,
                wake: None,
            };
            tokio::select! {
             _=tokio::time::sleep(Duration::from_millis(350))=>{},
             _=shutdown.changed()=>return,
            }
            loop {
                let Some(node) = weak.upgrade() else { break };
                if *shutdown.borrow() {
                    break;
                }
                // Keep the last selected address across DHCP's offline interval.
                // A watch notification can also be queued during a dial batch.
                let selected = lan.borrow_and_update().as_ref().map(|l| l.ip);
                if let Some(ip) = selected
                    && let Some(old) = previous_ip.replace(ip)
                    && old != ip
                {
                    node.runtime.retire_local_address(old);
                }
                let targets = node.collect_redial_targets(&mut schedule);
                let mut tasks = tokio::task::JoinSet::new();
                for Redial { key, addr, join } in targets {
                    let rt = node.current_runtime();
                    tasks.spawn(async move {
                        let result =
                            tokio::time::timeout(Duration::from_secs(3), rt.dial_peer(addr, join))
                                .await;
                        (key, matches!(result, Ok(Ok(DialOutcome::Refused))))
                    });
                }
                let mut retry = false;
                while !tasks.is_empty() {
                    tokio::select! {
                     _=shutdown.changed()=>return,
                     done=tasks.join_next()=>if let Some(Ok((Some(key),refused)))=done{
                        node.finish_redial(&key,refused);
                        retry=true;
                     }
                    }
                }
                let rename = node
                    .state
                    .lock()
                    .expect("node state")
                    .pending_os_rename
                    .clone();
                if let Some(name) = rename {
                    let _ = node.reconcile_os_hostname(&name).await;
                }
                drop(node);
                if retry {
                    continue;
                }
                tokio::select! {
                    _=shutdown.changed()=>break,
                    _=resumes.next()=>{
                        if let Some(node)=weak.upgrade(){
                            node.kernel.tick();
                            node.runtime.retire_links(None);
                            schedule.join_at=None;
                        }
                    },
                    _=notify.notified()=>tokio::time::sleep(Duration::from_millis(80)).await,
                    changed=lan.changed(), if watching_lan => watching_lan = changed.is_ok(),
                    changed=offers.changed()=>if changed.is_err(){break},
                    _=tokio::time::sleep_until(schedule.wake.unwrap_or_else(Instant::now)),if schedule.wake.is_some()=>{}
                }
            }
        });
    }
}
