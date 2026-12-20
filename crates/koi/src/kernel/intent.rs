use crate::kernel::activity::ActivityHub;
use crate::kernel::clock::Clock;
use crate::kernel::store::FactStore;
use koi_wire::{
    AttentionRow, Coverage, EndpointRow, EvidenceRow, OfferRow, OfferSpec, ReadinessReport,
    ServiceRow,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct OwnerSlot {
    coverage: Coverage,
    offers: Vec<OfferSpec>,
}

#[derive(Default)]
struct LedgerState {
    owners: BTreeMap<String, OwnerSlot>,
    /// Keyed by `(endpoint_id, observer)` so multiple observers (e.g. Docker
    /// healthcheck vs host HTTP probe) stay separately attributed.
    evidence: BTreeMap<(String, String), EvidenceRow>,
}

/// Admits universal `OfferSpec`s and attributed readiness evidence, projecting
/// deterministic `offers`, `endpoints`, `services`, `evidence`, and `attention`
/// tables into `FactStore`.
///
/// Key invariants:
/// - Replacing an offer on the same port with a new `generation` immediately
///   invalidates prior readiness evidence for the old generation.
/// - Disconnecting an owner marks coverage `Unavailable` without wiping out
///   retained endpoints or confusing it with clean withdrawal.
/// - Identical inputs with no expired deadlines publish zero revisions.
pub struct IntentLedger {
    state: Mutex<LedgerState>,
    store: Arc<FactStore>,
    activity: Arc<ActivityHub>,
    clock: Arc<dyn Clock>,
}

impl IntentLedger {
    pub fn new(store: Arc<FactStore>, activity: Arc<ActivityHub>, clock: Arc<dyn Clock>) -> Self {
        Self {
            state: Mutex::new(LedgerState::default()),
            store,
            activity,
            clock,
        }
    }

    /// Atomically replaces the complete desired offer set owned by `owner`.
    pub fn replace_offers(&self, owner: &str, mut offers: Vec<OfferSpec>) -> u64 {
        offers.sort_by(|a, b| {
            a.stable_id
                .cmp(&b.stable_id)
                .then(a.address.cmp(&b.address))
                .then(a.port.cmp(&b.port))
        });

        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock().expect("intent ledger lock poisoned");
        let slot = guard.owners.entry(owner.to_owned()).or_default();
        let prev_offers = slot.offers.clone();
        let prev_coverage = slot.coverage.clone();
        slot.offers = offers.clone();
        slot.coverage = Coverage::Available;

        if prev_offers == offers && prev_coverage == Coverage::Available {
            return self.store.revision();
        }

        // Record concise activity transitions for added/replaced/withdrawn offers.
        let prev_map: BTreeMap<&str, &OfferSpec> = prev_offers
            .iter()
            .map(|o| (o.stable_id.as_str(), o))
            .collect();
        let next_map: BTreeMap<&str, &OfferSpec> =
            offers.iter().map(|o| (o.stable_id.as_str(), o)).collect();

        for (id, next) in &next_map {
            match prev_map.get(id) {
                None => {
                    self.activity.record(
                        now_ms,
                        "offer.admitted",
                        format!("{owner}/{id}"),
                        format!(
                            "Admitted {} ({}) on {}:{} (gen {})",
                            next.service_name, next.kind, next.address, next.port, next.generation
                        ),
                    );
                }
                Some(prev) if prev.generation != next.generation => {
                    self.activity.record(
                        now_ms,
                        "offer.replaced",
                        format!("{owner}/{id}"),
                        format!(
                            "Replaced {} gen {} -> {} on {}:{}",
                            next.service_name,
                            prev.generation,
                            next.generation,
                            next.address,
                            next.port
                        ),
                    );
                }
                _ => {}
            }
        }
        for (id, prev) in &prev_map {
            if !next_map.contains_key(id) {
                self.activity.record(
                    now_ms,
                    "offer.withdrawn",
                    format!("{owner}/{id}"),
                    format!("Withdrew {} ({})", prev.service_name, prev.kind),
                );
            }
        }

        self.reconcile_locked(&mut guard, now_ms);
        self.store.revision()
    }

    /// Updates an external observer's coverage (e.g. Docker engine disconnect).
    pub fn set_owner_coverage(&self, owner: &str, coverage: Coverage) -> u64 {
        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock().expect("intent ledger lock poisoned");
        let slot = guard.owners.entry(owner.to_owned()).or_default();
        if slot.coverage == coverage {
            return self.store.revision();
        }
        slot.coverage = coverage.clone();
        self.activity.record(
            now_ms,
            "coverage.changed",
            owner.to_owned(),
            format!("Owner {owner} coverage -> {coverage:?}"),
        );
        self.reconcile_locked(&mut guard, now_ms);
        self.store.revision()
    }

    /// Records attributed readiness evidence for an exact `(endpoint_id, generation)`.
    pub fn report_readiness(&self, report: ReadinessReport) -> u64 {
        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock().expect("intent ledger lock poisoned");

        // Look up the current endpoint's network_scope (if known) for grant sealing.
        let scope = find_endpoint_scope(&guard, &report.endpoint_id)
            .unwrap_or_else(|| "lan".to_owned());

        let row = EvidenceRow {
            evidence_id: format!("{}@{}", report.endpoint_id, report.observer),
            subject_id: report.endpoint_id.clone(),
            generation: report.generation.clone(),
            observer: report.observer.clone(),
            kind: report.kind.clone(),
            ok: report.ok,
            detail: report.detail.clone(),
            network_scope: scope,
            observed_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(report.ttl_ms),
        };

        let key = (report.endpoint_id.clone(), report.observer.clone());
        let status_changed = guard
            .evidence
            .get(&key)
            .is_none_or(|prev| prev.ok != row.ok || prev.generation != row.generation);
        guard.evidence.insert(key, row);

        if status_changed {
            self.activity.record(
                now_ms,
                if report.ok {
                    "evidence.ready"
                } else {
                    "evidence.unhealthy"
                },
                report.endpoint_id,
                format!(
                    "{} ({}) on gen {}: {}",
                    report.observer,
                    if report.ok { "ok" } else { "failed" },
                    report.generation,
                    report.detail
                ),
            );
        }

        self.reconcile_locked(&mut guard, now_ms);
        self.store.revision()
    }

    /// Advances deadline-driven state (evicting expired evidence) without
    /// advancing revisions when nothing actually expired.
    pub fn tick(&self) -> bool {
        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock().expect("intent ledger lock poisoned");
        let before_len = guard.evidence.len();
        guard.evidence.retain(|_, ev| ev.expires_at_ms > now_ms);
        if guard.evidence.len() == before_len {
            return false;
        }
        self.reconcile_locked(&mut guard, now_ms)
    }

    fn reconcile_locked(&self, guard: &mut LedgerState, now_ms: u64) -> bool {
        // Evict expired evidence first.
        guard.evidence.retain(|_, ev| ev.expires_at_ms > now_ms);

        let mut offer_rows = Vec::new();
        let mut endpoint_rows = Vec::new();
        let mut attention_rows = Vec::new();
        let mut active_endpoint_gens: BTreeMap<String, String> = BTreeMap::new();
        let mut overall_coverage = Coverage::Available;

        // First pass: materialize offers and endpoints, track active generations.
        for (owner, slot) in &guard.owners {
            if let Coverage::Unavailable { reason } = &slot.coverage {
                overall_coverage = Coverage::Stale {
                    reason: format!("{owner}: {reason}"),
                };
                attention_rows.push(AttentionRow {
                    attention_id: format!("coverage:{owner}"),
                    severity: "warn".into(),
                    category: "coverage".into(),
                    subject: owner.clone(),
                    summary: format!("Observer {owner} is unavailable: {reason}"),
                    next_action: format!("Check that {owner} is running and reachable by Koi."),
                });
            }

            let owner_unavailable = !matches!(slot.coverage, Coverage::Available);

            for spec in &slot.offers {
                let offer_id = format!("{owner}::{}", spec.stable_id);
                let service_id = format!("svc:{owner}:{}", spec.stable_id);
                let endpoint_id = format!("ep:{owner}:{}:{}:{}", spec.stable_id, spec.address, spec.port);

                active_endpoint_gens.insert(endpoint_id.clone(), spec.generation.clone());

                let readiness_path = match &spec.readiness {
                    koi_wire::ReadinessMode::Http { path } => path.clone(),
                    _ => String::new(),
                };

                offer_rows.push(OfferRow {
                    offer_id,
                    endpoint_id: endpoint_id.clone(),
                    owner: owner.clone(),
                    stable_id: spec.stable_id.clone(),
                    generation: spec.generation.clone(),
                    service_name: spec.service_name.clone(),
                    kind: spec.kind.clone(),
                    host: spec.host.clone(),
                    address: spec.address.clone(),
                    port: spec.port,
                    locality: spec.locality.as_str().into(),
                    network_scope: spec.network_scope.clone(),
                    exposure: spec.exposure.as_str().into(),
                    lifetime: spec.lifetime.as_str().into(),
                    project: spec.project.clone(),
                    readiness_mode: spec.readiness.code().into(),
                    readiness_path,
                });

                // Only fresh evidence matching this EXACT endpoint generation counts!
                let matching_evidence: Vec<&EvidenceRow> = guard
                    .evidence
                    .values()
                    .filter(|ev| {
                        ev.subject_id == endpoint_id
                            && ev.generation == spec.generation
                            && ev.expires_at_ms > now_ms
                    })
                    .collect();

                let latest = matching_evidence
                    .iter()
                    .max_by_key(|ev| ev.observed_at_ms)
                    .copied();

                let (ready, condition, observer, checked_at_ms) = if owner_unavailable {
                    (
                        false,
                        "stale".to_owned(),
                        latest.map(|e| e.observer.clone()).unwrap_or_default(),
                        latest.map(|e| e.observed_at_ms).unwrap_or(0),
                    )
                } else if let Some(ev) = latest {
                    let cond = if ev.ok {
                        "responding".to_owned()
                    } else {
                        "not_responding".to_owned()
                    };
                    (ev.ok, cond, ev.observer.clone(), ev.observed_at_ms)
                } else {
                    (false, "found".to_owned(), String::new(), 0)
                };

                let scheme = if !spec.scheme.is_empty() {
                    spec.scheme.as_str()
                } else if spec.kind.contains("https") {
                    "https"
                } else if spec.kind.contains("http") {
                    "http"
                } else {
                    ""
                };
                let url = if scheme.is_empty() {
                    format!("{}:{}", spec.address, spec.port)
                } else {
                    format!("{scheme}://{}:{}", spec.address, spec.port)
                };

                endpoint_rows.push(EndpointRow {
                    endpoint_id,
                    service_id,
                    service_name: spec.service_name.clone(),
                    kind: spec.kind.clone(),
                    generation: spec.generation.clone(),
                    address: spec.address.clone(),
                    port: spec.port,
                    locality: spec.locality.as_str().into(),
                    url,
                    owner: owner.clone(),
                    origin: spec.origin.clone(),
                    network_scope: spec.network_scope.clone(),
                    ready,
                    condition,
                    observer,
                    checked_at_ms,
                });
            }
        }

        // Prune evidence for removed endpoints or superseded generations so stale
        // evidence can never leak into queries or revive after a port reuse.
        guard.evidence.retain(|_, ev| {
            active_endpoint_gens
                .get(&ev.subject_id)
                .is_some_and(|active_gen| active_gen == &ev.generation)
        });

        // Second pass: aggregate endpoints into logical services.
        let mut by_service: BTreeMap<String, Vec<&EndpointRow>> = BTreeMap::new();
        for ep in &endpoint_rows {
            by_service.entry(ep.service_id.clone()).or_default().push(ep);
        }

        // Preserve project/host metadata from offers.
        let meta_by_service: BTreeMap<String, (&str, &str)> = guard
            .owners
            .iter()
            .flat_map(|(owner, slot)| {
                slot.offers.iter().map(move |o| {
                    (
                        format!("svc:{owner}:{}", o.stable_id),
                        (o.host.as_str(), o.project.as_str()),
                    )
                })
            })
            .collect();

        let mut service_rows = Vec::with_capacity(by_service.len());
        for (service_id, eps) in by_service {
            let first = eps[0];
            let (host, project) = meta_by_service
                .get(&service_id)
                .copied()
                .unwrap_or(("", ""));
            let ready_ep = eps.iter().find(|e| e.ready).copied();
            let ready = ready_ep.is_some();
            let condition = if ready {
                "responding".to_owned()
            } else if eps.iter().any(|e| e.condition == "stale") {
                "stale".to_owned()
            } else if eps.iter().any(|e| e.condition == "not_responding") {
                "not_responding".to_owned()
            } else {
                "found".to_owned()
            };
            let primary_url = ready_ep
                .map(|e| e.url.clone())
                .unwrap_or_else(|| first.url.clone());

            service_rows.push(ServiceRow {
                service_id,
                name: first.service_name.clone(),
                kind: first.kind.clone(),
                host: host.to_owned(),
                owner: first.owner.clone(),
                origin: first.origin.clone(),
                network_scope: first.network_scope.clone(),
                project: project.to_owned(),
                ready,
                endpoint_count: eps.len() as u64,
                condition,
                primary_url,
            });
        }

        // Ensure deterministic ordering on every table.
        offer_rows.sort_by(|a, b| a.offer_id.cmp(&b.offer_id));
        endpoint_rows.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        service_rows.sort_by(|a, b| a.service_id.cmp(&b.service_id));
        attention_rows.sort_by(|a, b| a.attention_id.cmp(&b.attention_id));
        let evidence_rows: Vec<EvidenceRow> = guard.evidence.values().cloned().collect();

        // Check if every known owner is unavailable (then overall is Unavailable).
        if !guard.owners.is_empty()
            && guard
                .owners
                .values()
                .all(|slot| matches!(slot.coverage, Coverage::Unavailable { .. }))
        {
            let reasons: BTreeSet<&str> = guard
                .owners
                .values()
                .filter_map(|slot| match &slot.coverage {
                    Coverage::Unavailable { reason } => Some(reason.as_str()),
                    _ => None,
                })
                .collect();
            overall_coverage = Coverage::Unavailable {
                reason: reasons.into_iter().collect::<Vec<_>>().join("; "),
            };
        }

        let rev = self.store.global_rev_counter();
        let mut changed = false;
        changed |= self
            .store
            .offers
            .publish_if_changed(offer_rows, overall_coverage.clone(), rev);
        changed |= self
            .store
            .evidence
            .publish_if_changed(evidence_rows, overall_coverage.clone(), rev);
        changed |= self
            .store
            .endpoints
            .publish_if_changed(endpoint_rows, overall_coverage.clone(), rev);
        changed |= self
            .store
            .services
            .publish_if_changed(service_rows, overall_coverage, rev);
        changed |= self
            .store
            .attention
            .publish_if_changed(attention_rows, Coverage::Available, rev);
        changed
    }
}

fn find_endpoint_scope(guard: &LedgerState, endpoint_id: &str) -> Option<String> {
    for (owner, slot) in &guard.owners {
        for spec in &slot.offers {
            let candidate = format!("ep:{owner}:{}:{}:{}", spec.stable_id, spec.address, spec.port);
            if candidate == endpoint_id {
                return Some(spec.network_scope.clone());
            }
        }
    }
    None
}
