use super::{
    KernelError,
    grant::{CallerContext, Role},
};
use crate::kernel::activity::ActivityHub;
use crate::kernel::clock::Clock;
use crate::kernel::store::FactStore;
use koi_wire::{
    AttentionRow, Coverage, EndpointRow, EvidenceRow, OfferRow, OfferSpec, ReadinessReport,
    ServiceRow,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

/// Canonical `service_id` for a given `(owner, stable_id)` pair.
pub fn service_id_for(owner: &str, stable_id: &str) -> String {
    format!("svc:{owner}:{stable_id}")
}

/// Canonical `endpoint_id` for a given `(owner, stable_id, address, port)` tuple.
pub fn endpoint_id_for(owner: &str, stable_id: &str, address: &str, port: u16) -> String {
    format!("ep:{owner}:{stable_id}:{address}:{port}")
}

#[derive(Default)]
struct OwnerSlot {
    coverage: Coverage,
    offers: Vec<OfferSpec>,
}

struct ActiveEndpointMeta {
    generation: String,
    network_scope: String,
    owner_unavailable: bool,
    endpoint_idx: usize,
    service_idx: usize,
}

struct LedgerState {
    owners: BTreeMap<String, OwnerSlot>,
    /// Keyed by `endpoint_id -> observer -> EvidenceRow` for O(1) lookup per endpoint.
    evidence_by_endpoint: HashMap<String, BTreeMap<String, EvidenceRow>>,
    /// Indexed active endpoints rebuilt on offer/coverage mutations.
    active_endpoints: HashMap<String, ActiveEndpointMeta>,
    /// Cached sorted table projections updated incrementally on readiness reports.
    cached_endpoints: Vec<EndpointRow>,
    cached_services: Vec<ServiceRow>,
    service_endpoint_indices: Vec<Vec<usize>>,
    cached_evidence: Vec<EvidenceRow>,
    evidence_index: HashMap<(String, String), usize>,
    overall_coverage: Coverage,
    min_evidence_expiry_ms: u64,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            owners: BTreeMap::new(),
            evidence_by_endpoint: HashMap::new(),
            active_endpoints: HashMap::new(),
            cached_endpoints: Vec::new(),
            cached_services: Vec::new(),
            service_endpoint_indices: Vec::new(),
            cached_evidence: Vec::new(),
            evidence_index: HashMap::new(),
            overall_coverage: Coverage::Available,
            min_evidence_expiry_ms: u64::MAX,
        }
    }
}

/// Admits universal `OfferSpec`s and attributed readiness evidence, projecting
/// deterministic `offers`, `endpoints`, `services`, `evidence`, and `attention`
/// tables into `FactStore`.
///
/// Key invariants:
/// - Replacing an offer on the same port with a new `generation` immediately
///   invalidates prior readiness evidence for the old generation.
/// - Late or out-of-order reports for superseded generations or unknown endpoints
///   are rejected *before* writing so current evidence and revisions survive intact.
/// - Disconnecting an owner marks coverage `Unavailable` without wiping out
///   retained endpoints or confusing it with clean withdrawal.
/// - Identical inputs with no expired deadlines publish zero revisions.
/// - Readiness updates apply incrementally in O(1) per endpoint instead of
///   rebuilding offers/attention or scanning all evidence per endpoint.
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

    /// Check the entire batch against the current endpoint owners under the
    /// same lock as publication. Never infer ownership by parsing endpoint IDs.
    pub(super) fn report_readiness_batch(
        &self,
        caller: &CallerContext,
        reports: Vec<ReadinessReport>,
    ) -> Result<u64, KernelError> {
        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock().expect("intent ledger lock poisoned");
        let allowed = match caller.role {
            Role::Operator => true,
            Role::Workload => reports.iter().all(|report| {
                guard
                    .active_endpoints
                    .get(&report.endpoint_id)
                    .is_some_and(|meta| {
                        let ep = &guard.cached_endpoints[meta.endpoint_idx];
                        caller.can_report_evidence(&ep.owner, &ep.network_scope, &report.observer)
                    })
            }),
            Role::AgentRead | Role::PondReadOnly => false,
        };
        if !allowed {
            return Err(KernelError::Forbidden(
                "unauthorized readiness endpoint or observer".into(),
            ));
        }
        let mut evidence_changed = false;
        let mut endpoints_changed = false;
        let mut services_changed = false;
        let mut evidence_needs_rebuild = false;

        // Evict any expired evidence in-memory BEFORE applying the incoming batch,
        // without publishing an intermediate snapshot that could momentarily flip
        // refreshed endpoints to `not ready`.
        if guard.min_evidence_expiry_ms <= now_ms {
            let mut expired_endpoints = Vec::new();
            let mut next_min = u64::MAX;
            guard.evidence_by_endpoint.retain(|ep_id, obs_map| {
                let before = obs_map.len();
                obs_map.retain(|_, ev| {
                    if ev.expires_at_ms > now_ms {
                        if ev.expires_at_ms < next_min {
                            next_min = ev.expires_at_ms;
                        }
                        true
                    } else {
                        false
                    }
                });
                if obs_map.len() != before {
                    expired_endpoints.push(ep_id.clone());
                }
                !obs_map.is_empty()
            });
            guard.min_evidence_expiry_ms = next_min;
            if !expired_endpoints.is_empty() {
                evidence_changed = true;
                evidence_needs_rebuild = true;
                for ep_id in &expired_endpoints {
                    if let Some(meta) = guard.active_endpoints.get(ep_id) {
                        let generation = meta.generation.clone();
                        let owner_unavailable = meta.owner_unavailable;
                        let ep_idx = meta.endpoint_idx;
                        let svc_idx = meta.service_idx;
                        let (ready, condition, observer, checked_at_ms) =
                            compute_endpoint_readiness(
                                guard.evidence_by_endpoint.get(ep_id),
                                &generation,
                                owner_unavailable,
                                now_ms,
                            );
                        let ep_row = &mut guard.cached_endpoints[ep_idx];
                        if ep_row.ready != ready
                            || ep_row.condition != condition
                            || ep_row.observer != observer
                            || ep_row.checked_at_ms != checked_at_ms
                        {
                            ep_row.ready = ready;
                            ep_row.condition = condition;
                            ep_row.observer = observer;
                            ep_row.checked_at_ms = checked_at_ms;
                            endpoints_changed = true;
                        }
                        let svc_ep_indices = &guard.service_endpoint_indices[svc_idx];
                        let (svc_ready, svc_condition, svc_primary_url) =
                            compute_service_summary(&guard.cached_endpoints, svc_ep_indices);
                        let svc_row = &mut guard.cached_services[svc_idx];
                        if svc_row.ready != svc_ready
                            || svc_row.condition != svc_condition
                            || svc_row.primary_url != svc_primary_url
                        {
                            svc_row.ready = svc_ready;
                            svc_row.condition = svc_condition;
                            svc_row.primary_url = svc_primary_url;
                            services_changed = true;
                        }
                    }
                }
            }
        }

        for report in reports {
            // Gate strictly BEFORE writing: unknown endpoint or stale generation is ignored.
            let Some(meta) = guard.active_endpoints.get(&report.endpoint_id) else {
                continue;
            };
            if meta.generation != report.generation {
                continue;
            }
            let scope = meta.network_scope.clone();
            let owner_unavailable = meta.owner_unavailable;
            let ep_idx = meta.endpoint_idx;
            let svc_idx = meta.service_idx;
            let expires_at_ms = now_ms.saturating_add(report.ttl_ms);
            if expires_at_ms <= now_ms {
                continue;
            }

            let row = EvidenceRow {
                owner: guard.cached_endpoints[ep_idx].owner.clone(),
                evidence_id: format!("{}@{}", report.endpoint_id, report.observer),
                subject_id: report.endpoint_id.clone(),
                generation: report.generation.clone(),
                observer: report.observer.clone(),
                kind: report.kind.clone(),
                ok: report.ok,
                detail: report.detail.clone(),
                network_scope: scope,
                observed_at_ms: now_ms,
                expires_at_ms,
            };

            let ep_map = guard
                .evidence_by_endpoint
                .entry(report.endpoint_id.clone())
                .or_default();
            let prev_row = ep_map.get(&report.observer);
            if prev_row == Some(&row) {
                continue;
            }
            let status_changed =
                prev_row.is_none_or(|prev| prev.ok != row.ok || prev.generation != row.generation);
            ep_map.insert(report.observer.clone(), row.clone());

            let key = (report.endpoint_id.clone(), report.observer.clone());
            if !evidence_needs_rebuild && let Some(&ev_idx) = guard.evidence_index.get(&key) {
                guard.cached_evidence[ev_idx] = row;
            } else {
                evidence_needs_rebuild = true;
            }
            evidence_changed = true;
            if expires_at_ms < guard.min_evidence_expiry_ms {
                guard.min_evidence_expiry_ms = expires_at_ms;
            }

            if status_changed {
                self.activity.record(
                    now_ms,
                    if report.ok {
                        "evidence.ready"
                    } else {
                        "evidence.unhealthy"
                    },
                    report.endpoint_id.clone(),
                    format!(
                        "{} ({}) on gen {}: {}",
                        report.observer,
                        if report.ok { "ok" } else { "failed" },
                        report.generation,
                        report.detail
                    ),
                );
            }

            // Recompute ONLY this endpoint in O(observers_on_this_endpoint).
            let (ready, condition, observer, checked_at_ms) = compute_endpoint_readiness(
                guard.evidence_by_endpoint.get(&report.endpoint_id),
                &report.generation,
                owner_unavailable,
                now_ms,
            );
            let ep_row = &mut guard.cached_endpoints[ep_idx];
            if ep_row.ready != ready
                || ep_row.condition != condition
                || ep_row.observer != observer
                || ep_row.checked_at_ms != checked_at_ms
            {
                ep_row.ready = ready;
                ep_row.condition = condition;
                ep_row.observer = observer;
                ep_row.checked_at_ms = checked_at_ms;
                endpoints_changed = true;
            }

            // Recompute ONLY this endpoint's parent service in O(endpoints_of_this_service).
            let svc_ep_indices = &guard.service_endpoint_indices[svc_idx];
            let (svc_ready, svc_condition, svc_primary_url) =
                compute_service_summary(&guard.cached_endpoints, svc_ep_indices);
            let svc_row = &mut guard.cached_services[svc_idx];
            if svc_row.ready != svc_ready
                || svc_row.condition != svc_condition
                || svc_row.primary_url != svc_primary_url
            {
                svc_row.ready = svc_ready;
                svc_row.condition = svc_condition;
                svc_row.primary_url = svc_primary_url;
                services_changed = true;
            }
        }

        if !evidence_changed {
            return Ok(self.store.revision());
        }

        if evidence_needs_rebuild {
            rebuild_cached_evidence_locked(&mut guard);
        }

        let rev = self.store.global_rev_counter();
        let coverage = guard.overall_coverage.clone();
        if evidence_changed {
            self.store.evidence.publish_known_changed(
                guard.cached_evidence.clone(),
                coverage.clone(),
                rev,
            );
        }
        if endpoints_changed {
            self.store.endpoints.publish_known_changed(
                guard.cached_endpoints.clone(),
                coverage.clone(),
                rev,
            );
        }
        if services_changed {
            self.store
                .services
                .publish_known_changed(guard.cached_services.clone(), coverage, rev);
        }

        Ok(self.store.revision())
    }

    /// Advances deadline-driven state (evicting expired evidence) without
    /// advancing revisions when nothing actually expired.
    pub fn tick(&self) -> bool {
        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock().expect("intent ledger lock poisoned");
        if guard.min_evidence_expiry_ms > now_ms {
            return false;
        }
        self.evict_expired_locked(&mut guard, now_ms)
    }

    fn evict_expired_locked(&self, guard: &mut LedgerState, now_ms: u64) -> bool {
        let mut removed_any = false;
        let mut next_min = u64::MAX;
        guard.evidence_by_endpoint.retain(|_, obs_map| {
            let before = obs_map.len();
            obs_map.retain(|_, ev| {
                if ev.expires_at_ms > now_ms {
                    if ev.expires_at_ms < next_min {
                        next_min = ev.expires_at_ms;
                    }
                    true
                } else {
                    false
                }
            });
            if obs_map.len() != before {
                removed_any = true;
            }
            !obs_map.is_empty()
        });
        guard.min_evidence_expiry_ms = next_min;
        if !removed_any {
            return false;
        }
        self.reconcile_locked(guard, now_ms)
    }

    fn reconcile_locked(&self, guard: &mut LedgerState, now_ms: u64) -> bool {
        // Evict expired evidence first.
        let mut min_expiry = u64::MAX;
        guard.evidence_by_endpoint.retain(|_, obs_map| {
            obs_map.retain(|_, ev| {
                if ev.expires_at_ms > now_ms {
                    if ev.expires_at_ms < min_expiry {
                        min_expiry = ev.expires_at_ms;
                    }
                    true
                } else {
                    false
                }
            });
            !obs_map.is_empty()
        });

        let mut offer_rows = Vec::new();
        let mut endpoint_rows = Vec::new();
        let mut attention_rows = Vec::new();
        let mut active_endpoint_gens: HashMap<String, (String, String, bool)> = HashMap::new();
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
                let service_id = service_id_for(owner, &spec.stable_id);
                let endpoint_id = endpoint_id_for(owner, &spec.stable_id, &spec.address, spec.port);

                active_endpoint_gens.insert(
                    endpoint_id.clone(),
                    (
                        spec.generation.clone(),
                        spec.network_scope.clone(),
                        owner_unavailable,
                    ),
                );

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
                    scheme: spec.scheme.clone(),
                    exposure: spec.exposure.as_str().into(),
                    lifetime: spec.lifetime.as_str().into(),
                    project: spec.project.clone(),
                    readiness_mode: spec.readiness.code().into(),
                    readiness_path,
                });

                let (ready, condition, observer, checked_at_ms) = compute_endpoint_readiness(
                    guard.evidence_by_endpoint.get(&endpoint_id),
                    &spec.generation,
                    owner_unavailable,
                    now_ms,
                );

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
        min_expiry = u64::MAX;
        guard.evidence_by_endpoint.retain(|ep_id, obs_map| {
            let Some((active_gen, _, _)) = active_endpoint_gens.get(ep_id) else {
                return false;
            };
            obs_map.retain(|_, ev| {
                if &ev.generation == active_gen {
                    if ev.expires_at_ms < min_expiry {
                        min_expiry = ev.expires_at_ms;
                    }
                    true
                } else {
                    false
                }
            });
            !obs_map.is_empty()
        });
        guard.min_evidence_expiry_ms = min_expiry;

        // Ensure deterministic ordering on offers, endpoints, and attention.
        offer_rows.sort_by(|a, b| a.offer_id.cmp(&b.offer_id));
        endpoint_rows.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        attention_rows.sort_by(|a, b| a.attention_id.cmp(&b.attention_id));

        // Second pass: aggregate sorted endpoints into sorted logical services and record indices.
        let mut by_service: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, ep) in endpoint_rows.iter().enumerate() {
            by_service
                .entry(ep.service_id.clone())
                .or_default()
                .push(idx);
        }

        let meta_by_service: HashMap<String, (&str, &str)> = guard
            .owners
            .iter()
            .flat_map(|(owner, slot)| {
                slot.offers.iter().map(move |o| {
                    (
                        service_id_for(owner, &o.stable_id),
                        (o.host.as_str(), o.project.as_str()),
                    )
                })
            })
            .collect();

        let mut service_rows = Vec::with_capacity(by_service.len());
        let mut service_endpoint_indices = Vec::with_capacity(by_service.len());
        let mut service_index_by_id: HashMap<String, usize> =
            HashMap::with_capacity(by_service.len());

        for (service_id, ep_indices) in by_service {
            let svc_idx = service_rows.len();
            let first = &endpoint_rows[ep_indices[0]];
            let (host, project) = meta_by_service
                .get(&service_id)
                .copied()
                .unwrap_or(("", ""));
            let (ready, condition, primary_url) =
                compute_service_summary(&endpoint_rows, &ep_indices);

            service_index_by_id.insert(service_id.clone(), svc_idx);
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
                endpoint_count: ep_indices.len() as u64,
                condition,
                primary_url,
            });
            service_endpoint_indices.push(ep_indices);
        }

        // Build O(1) active endpoint lookup index pointing directly into cached tables.
        let mut active_endpoints = HashMap::with_capacity(endpoint_rows.len());
        for (ep_idx, ep) in endpoint_rows.iter().enumerate() {
            if let Some((generation, scope, owner_unavailable)) =
                active_endpoint_gens.get(&ep.endpoint_id)
                && let Some(&svc_idx) = service_index_by_id.get(&ep.service_id)
            {
                active_endpoints.insert(
                    ep.endpoint_id.clone(),
                    ActiveEndpointMeta {
                        generation: generation.clone(),
                        network_scope: scope.clone(),
                        owner_unavailable: *owner_unavailable,
                        endpoint_idx: ep_idx,
                        service_idx: svc_idx,
                    },
                );
            }
        }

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

        guard.active_endpoints = active_endpoints;
        guard.cached_endpoints = endpoint_rows.clone();
        guard.cached_services = service_rows.clone();
        guard.service_endpoint_indices = service_endpoint_indices;
        guard.overall_coverage = overall_coverage.clone();
        rebuild_cached_evidence_locked(guard);
        let evidence_rows = guard.cached_evidence.clone();

        let rev = self.store.global_rev_counter();
        let mut changed = false;
        changed |= self
            .store
            .offers
            .publish_if_changed(offer_rows, overall_coverage.clone(), rev);
        changed |=
            self.store
                .evidence
                .publish_if_changed(evidence_rows, overall_coverage.clone(), rev);
        changed |=
            self.store
                .endpoints
                .publish_if_changed(endpoint_rows, overall_coverage.clone(), rev);
        changed |= self
            .store
            .services
            .publish_if_changed(service_rows, overall_coverage, rev);
        changed |= self.store.set_attention_slice("intent", attention_rows);
        changed
    }
}

fn rebuild_cached_evidence_locked(guard: &mut LedgerState) {
    let mut flat: Vec<((String, String), EvidenceRow)> = guard
        .evidence_by_endpoint
        .iter()
        .flat_map(|(ep_id, obs_map)| {
            obs_map
                .iter()
                .map(move |(obs, row)| ((ep_id.clone(), obs.clone()), row.clone()))
        })
        .collect();
    flat.sort_by(|(a, _), (b, _)| a.cmp(b));
    guard.evidence_index.clear();
    guard.evidence_index.reserve(flat.len());
    guard.cached_evidence.clear();
    guard.cached_evidence.reserve(flat.len());
    for (idx, (key, row)) in flat.into_iter().enumerate() {
        guard.evidence_index.insert(key, idx);
        guard.cached_evidence.push(row);
    }
}

fn compute_endpoint_readiness(
    obs_map: Option<&BTreeMap<String, EvidenceRow>>,
    expected_generation: &str,
    owner_unavailable: bool,
    now_ms: u64,
) -> (bool, String, String, u64) {
    let latest = obs_map.and_then(|map| {
        map.values()
            .filter(|ev| ev.generation == expected_generation && ev.expires_at_ms > now_ms)
            .max_by_key(|ev| ev.observed_at_ms)
    });

    if owner_unavailable {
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
    }
}

fn compute_service_summary(
    endpoints: &[EndpointRow],
    ep_indices: &[usize],
) -> (bool, String, String) {
    let first = &endpoints[ep_indices[0]];
    let mut ready_ep: Option<&EndpointRow> = None;
    let mut any_stale = false;
    let mut any_not_responding = false;
    for &idx in ep_indices {
        let ep = &endpoints[idx];
        if ep.ready && ready_ep.is_none() {
            ready_ep = Some(ep);
        } else if ep.condition == "stale" {
            any_stale = true;
        } else if ep.condition == "not_responding" {
            any_not_responding = true;
        }
    }
    if let Some(ep) = ready_ep {
        (true, "responding".to_owned(), ep.url.clone())
    } else if any_stale {
        (false, "stale".to_owned(), first.url.clone())
    } else if any_not_responding {
        (false, "not_responding".to_owned(), first.url.clone())
    } else {
        (false, "found".to_owned(), first.url.clone())
    }
}
