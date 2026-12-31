use super::{
    KernelError,
    grant::{CallerContext, Owner, Role},
};
use crate::kernel::activity::ActivityHub;
use crate::kernel::clock::Clock;
use crate::kernel::store::FactStore;
use crate::kernel::sync::MutexRecoverExt;
use koi_wire::{
    AttentionRow, Coverage, DEFAULT_OFFER_LEASE_TTL_MS, EndpointRow, EvidenceRow, Lifetime,
    OfferRow, OfferSpec, ReadinessReport, ServiceRow,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

pub use koi_wire::{endpoint_id_for, service_id_for};

/// Maximum distinct offer owners permitted simultaneously in [`IntentLedger`].
pub const MAX_OFFER_OWNERS: usize = 256;
/// Maximum offers permitted per owner in a single [`IntentLedger::replace_offers`] call.
pub const MAX_OFFERS_PER_OWNER: usize = 2048;

#[derive(Default)]
struct OwnerSlot {
    // Raw producer generations remain in offers for idempotent replacement.
    writer: Option<String>,
    generations: HashMap<String, String>,
    operator_published: bool,
    coverage: Coverage,
    offers: Vec<OfferSpec>,
    /// Per-offer lease expiration deadline in elapsed ms (`Some` only when `Lifetime::Lease`).
    lease_deadlines: Vec<Option<u64>>,
}

fn compute_lease_deadlines(offers: &[OfferSpec], now_ms: u64) -> Vec<Option<u64>> {
    offers
        .iter()
        .map(|o| {
            if o.lifetime == Lifetime::Lease {
                let ttl = o.lease_ttl_ms.unwrap_or(DEFAULT_OFFER_LEASE_TTL_MS).max(1);
                Some(now_ms.saturating_add(ttl))
            } else {
                None
            }
        })
        .collect()
}

// Wire timestamps stay in Unix time. TTL and arrival ordering never
// compare Unix observations with a process deadline.
struct TimedEvidence {
    row: EvidenceRow,
    arrived: u64,
    deadline: u64,
}

struct ActiveEndpointMeta {
    generation: String,
    network_scope: String,
    owner_unavailable: bool,
    endpoint_idx: usize,
    service_idx: usize,
}

// A failure is sustained while its evidence remains continuously valid.
struct ProbeEpisode {
    generation: String,
    tracker: linqr_stream::SustainedTracker<(), EvidenceRow>,
    due: u64,
    fired: bool,
}

impl ProbeEpisode {
    fn start(row: &EvidenceRow, elapsed: u64, grace: std::time::Duration) -> Self {
        use linqr::prelude::*;
        let mut tracker =
            linqr_stream::SustainedTracker::new(grace, 1, EvidenceRow::rule(|ev| !ev.ok))
                .expect("positive bounded duration and static rule");
        tracker
            .push_arrival(probe_time(elapsed), (), row.clone())
            .expect("first observation");
        Self {
            generation: row.generation.clone(),
            tracker,
            due: elapsed.saturating_add(grace.as_micros().div_ceil(1000) as u64),
            fired: false,
        }
    }
}
fn probe_time(ms: u64) -> linqr::value::Timestamp {
    linqr::value::Timestamp::from_micros(ms.saturating_mul(1000).min(i64::MAX as u64) as i64)
}

struct LedgerState {
    arrival: u64,
    // Once full, always issue fresh generations for new admissions. Never
    // evict a tombstone and accidentally accept a delayed pre-withdrawal result.
    retired: BTreeSet<u64>,
    probe_grace: std::time::Duration,
    failures: HashMap<String, ProbeEpisode>,
    alerts_changed: bool,
    owners: BTreeMap<Owner, OwnerSlot>,
    /// Keyed by `endpoint_id -> observer -> EvidenceRow` for O(1) lookup per endpoint.
    evidence_by_endpoint: HashMap<String, BTreeMap<String, TimedEvidence>>,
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
    min_lease_expiry_ms: u64,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            arrival: 0,
            retired: Default::default(),
            probe_grace: std::time::Duration::from_secs(10),
            failures: HashMap::new(),
            alerts_changed: false,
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
            min_lease_expiry_ms: u64::MAX,
        }
    }
}

const MAX_RETIRED: usize = 65_536;

fn generation_key(id: &str, generation: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    (id, generation).hash(&mut h);
    h.finish()
}

fn id_for(owner: &str, spec: &OfferSpec) -> String {
    endpoint_id_for(owner, &spec.stable_id, &spec.address, spec.port)
}

impl LedgerState {
    fn retire(&mut self, id: &str, generation: &str) {
        if self.retired.len() < MAX_RETIRED {
            self.retired.insert(generation_key(id, generation));
        }
    }

    fn generations(
        &mut self,
        owner: &Owner,
        offers: &[OfferSpec],
        reset: bool,
    ) -> HashMap<String, String> {
        let mut result = HashMap::new();
        let mut retired = Vec::new();
        if let Some(slot) = self.owners.get(owner) {
            let next = index_offers(offers);
            for old in &slot.offers {
                let id = id_for(owner.as_str(), old);
                let effective = &slot.generations[&id];
                if !reset
                    && next
                        .get(&(old.stable_id.as_str(), old.address.as_str(), old.port))
                        .is_some_and(|new| {
                            new.generation == old.generation
                                && new.readiness == old.readiness
                                && new.scheme == old.scheme
                                && new.network_scope == old.network_scope
                                && new.kind == old.kind
                                && new.origin == old.origin
                                && new.locality == old.locality
                        })
                {
                    result.insert(id, effective.clone());
                } else {
                    retired.push((id, effective.clone()));
                }
            }
        }
        for (id, generation) in retired {
            self.retire(&id, &generation);
        }
        for offer in offers {
            let id = id_for(owner.as_str(), offer);
            result.entry(id.clone()).or_insert_with(|| {
                if self.retired.len() == MAX_RETIRED
                    || self
                        .retired
                        .contains(&generation_key(&id, &offer.generation))
                {
                    format!("koi-{:032x}", rand::random::<u128>())
                } else {
                    offer.generation.clone()
                }
            });
        }
        result
    }

    fn check_capacity(&self, key: &Owner) -> Result<(), KernelError> {
        if !self.owners.contains_key(key)
            && self
                .owners
                .keys()
                .filter(|existing| std::mem::discriminant(*existing) == std::mem::discriminant(key))
                .count()
                >= MAX_OFFER_OWNERS
        {
            return Err(KernelError::Capacity(format!(
                "maximum {MAX_OFFER_OWNERS} concurrent owners in this namespace reached"
            )));
        }
        Ok(())
    }

    fn next_expiry(&self) -> u64 {
        let ttl = self.min_lease_expiry_ms.min(self.min_evidence_expiry_ms);
        self.failures
            .values()
            .filter(|e| !e.fired)
            .map(|e| e.due)
            .min()
            .unwrap_or(u64::MAX)
            .min(ttl)
    }

    fn observe_probe(&mut self, row: &EvidenceRow, elapsed: u64) {
        if row.observer != super::grant::HEALTH_OBSERVER {
            return;
        }
        if row.ok {
            self.alerts_changed |= self
                .failures
                .remove(&row.subject_id)
                .is_some_and(|e| e.fired);
            return;
        }
        let episode = self
            .failures
            .entry(row.subject_id.clone())
            .or_insert_with(|| ProbeEpisode::start(row, elapsed, self.probe_grace));
        if !episode.fired
            && episode
                .tracker
                .advance_tick(probe_time(elapsed))
                .is_ok_and(|hits| !hits.is_empty())
        {
            episode.fired = true;
            self.alerts_changed = true;
        }
    }

    fn prune_failures(&mut self) {
        self.failures.retain(|id, episode| {
            let keep = self
                .evidence_by_endpoint
                .get(id)
                .and_then(|rows| rows.get(super::grant::HEALTH_OBSERVER))
                .is_some_and(|row| row.row.generation == episode.generation && !row.row.ok);
            self.alerts_changed |= !keep && episode.fired;
            keep
        });
    }
    fn publish_alerts(&mut self, store: &FactStore) -> bool {
        if !std::mem::take(&mut self.alerts_changed) {
            return false;
        }
        let alerts = self
            .failures
            .iter()
            .filter(|(_, episode)| episode.fired)
            .map(|(id, _)| AttentionRow {
                attention_id: format!("readiness:{id}"),
                category: "readiness".into(),
                subject: id.clone(),
                severity: "warn".into(),
                summary: "Readiness probes continue to fail".into(),
                next_action: "Check the endpoint and its latest probe evidence.".into(),
            })
            .collect();
        store.set_attention_slice("readiness", alerts)
    }

    fn recompute_min_lease_expiry(&mut self) {
        self.min_lease_expiry_ms = self
            .owners
            .values()
            .flat_map(|slot| slot.lease_deadlines.iter().flatten().copied())
            .min()
            .unwrap_or(u64::MAX);
    }

    fn expire_leases(&mut self, now_ms: u64) -> Vec<(String, OfferSpec)> {
        if self.min_lease_expiry_ms > now_ms {
            return Vec::new();
        }
        let mut expired = Vec::new();
        for (owner, slot) in &mut self.owners {
            if !slot
                .lease_deadlines
                .iter()
                .any(|d| d.is_some_and(|ts| ts <= now_ms))
            {
                continue;
            }
            let mut kept_offers = Vec::with_capacity(slot.offers.len());
            let mut kept_deadlines = Vec::with_capacity(slot.lease_deadlines.len());
            for (offer, deadline) in slot.offers.drain(..).zip(slot.lease_deadlines.drain(..)) {
                if deadline.is_some_and(|ts| ts <= now_ms) {
                    expired.push((owner.as_str().to_owned(), offer));
                } else {
                    kept_offers.push(offer);
                    kept_deadlines.push(deadline);
                }
            }
            slot.offers = kept_offers;
            slot.lease_deadlines = kept_deadlines;
        }
        for (owner, offer) in &expired {
            let id = id_for(owner, offer);
            if let Some(generation) = self
                .owners
                .get_mut(&Owner::parse(owner))
                .and_then(|slot| slot.generations.remove(&id))
            {
                self.retire(&id, &generation);
            }
        }
        self.owners.retain(|_, slot| {
            !slot.offers.is_empty()
                || (slot.writer.is_none() && !matches!(slot.coverage, Coverage::Available))
        });
        self.recompute_min_lease_expiry();
        expired
    }

    fn expire(&mut self, now_ms: u64) -> BTreeSet<String> {
        let mut affected = BTreeSet::new();
        if self.min_evidence_expiry_ms <= now_ms {
            let mut next = u64::MAX;
            self.evidence_by_endpoint.retain(|id, rows| {
                rows.retain(|_, ev| {
                    if ev.deadline <= now_ms {
                        affected.insert(id.clone());
                        false
                    } else {
                        next = next.min(ev.deadline);
                        true
                    }
                });
                !rows.is_empty()
            });
            self.min_evidence_expiry_ms = next;
            self.prune_failures();
        }
        affected
    }
}

fn index_offers(offers: &[OfferSpec]) -> BTreeMap<(&str, &str, u16), &OfferSpec> {
    offers
        .iter()
        .map(|o| ((o.stable_id.as_str(), o.address.as_str(), o.port), o))
        .collect()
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
    pub(super) expiry_changed: Arc<tokio::sync::Notify>,
    // Serialize attention publications with their originating mutations.
    publication: Mutex<()>,
    metrics: Arc<super::metrics::DaemonMetrics>,
    state: Mutex<LedgerState>,
    store: Arc<FactStore>,
    activity: Arc<ActivityHub>,
    clock: Arc<dyn Clock>,
}

impl IntentLedger {
    pub(super) fn next_expiry_ms(&self) -> Option<u64> {
        let next = self.state.lock_or_recover().next_expiry();
        (next != u64::MAX).then_some(next)
    }
    pub(super) fn set_probe_grace(&self, grace: std::time::Duration) {
        self.state.lock_or_recover().probe_grace = grace.clamp(
            std::time::Duration::from_micros(1),
            std::time::Duration::from_secs(86_400),
        );
    }

    pub fn new(store: Arc<FactStore>, activity: Arc<ActivityHub>, clock: Arc<dyn Clock>) -> Self {
        Self::with_metrics(Default::default(), store, activity, clock)
    }

    pub(super) fn with_metrics(
        metrics: Arc<super::metrics::DaemonMetrics>,
        store: Arc<FactStore>,
        activity: Arc<ActivityHub>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            metrics,
            expiry_changed: Default::default(),
            publication: Mutex::new(()),
            state: Mutex::new(LedgerState::default()),
            store,
            activity,
            clock,
        }
    }

    /// Atomically replaces the complete desired offer set owned by `owner`.
    /// Identical duplicates collapse and conflicting duplicates fail. Distinct addresses
    /// and ports for the same logical service remain independently removable.
    pub fn replace_offers(&self, owner: &str, offers: Vec<OfferSpec>) -> Result<u64, KernelError> {
        self.publish(owner, offers, true)
    }

    pub(super) fn operator_published(&self, owner: &str) -> bool {
        self.state
            .lock_or_recover()
            .owners
            .get(&Owner::parse(owner))
            .is_some_and(|slot| slot.operator_published)
    }

    pub(super) fn publish(
        &self,
        owner: &str,
        offers: Vec<OfferSpec>,
        operator_published: bool,
    ) -> Result<u64, KernelError> {
        self.publish_observed(owner, offers, operator_published, Coverage::Available)
    }
    pub(super) fn publish_observed(
        &self,
        owner: &str,
        offers: Vec<OfferSpec>,
        operator_published: bool,
        coverage: Coverage,
    ) -> Result<u64, KernelError> {
        self.publish_snapshot(owner, offers, operator_published, coverage, None)
    }

    pub(super) fn publish_snapshot(
        &self,
        owner: &str,
        offers: Vec<OfferSpec>,
        operator_published: bool,
        coverage: Coverage,
        snapshot: Option<(&CallerContext, String, Vec<ReadinessReport>)>,
    ) -> Result<u64, KernelError> {
        let writer = snapshot.as_ref().map(|(_, id, _)| id.clone());
        if offers.len() > MAX_OFFERS_PER_OWNER {
            return Err(KernelError::Capacity(format!(
                "owner {owner} exceeded maximum {MAX_OFFERS_PER_OWNER} offers"
            )));
        }
        let mut metadata = BTreeMap::new();
        for spec in &offers {
            let shared = (
                &spec.service_name,
                &spec.kind,
                &spec.host,
                &spec.origin,
                &spec.network_scope,
                &spec.project,
            );
            if metadata
                .insert(&spec.stable_id, shared)
                .is_some_and(|prior| prior != shared)
            {
                return Err(KernelError::InvalidObservation(format!(
                    "inconsistent service metadata for {}",
                    spec.stable_id
                )));
            }
        }
        let indexed = index_offers(&offers);
        if offers
            .iter()
            .any(|o| indexed[&(o.stable_id.as_str(), o.address.as_str(), o.port)] != o)
        {
            return Err(KernelError::InvalidObservation(
                "conflicting duplicate endpoint".into(),
            ));
        }
        let offers: Vec<_> = indexed.into_values().cloned().collect();
        let mut evidence = Vec::new();
        if let Some((caller, id, reports)) = snapshot {
            if id.trim().is_empty()
                || id.len() > 128
                || reports.len() > MAX_OFFERS_PER_OWNER
                || offers
                    .iter()
                    .any(|o| o.lifetime != Lifetime::Lease || o.lease_ttl_ms == Some(0))
            {
                return Err(KernelError::InvalidObservation(
                    "expected bounded reports, writer ID and leased offers".into(),
                ));
            }
            let index: HashMap<_, _> = offers.iter().map(|o| (id_for(owner, o), o)).collect();
            let mut seen = BTreeSet::new();
            for report in reports {
                let spec = index.get(&report.endpoint_id).ok_or_else(|| {
                    KernelError::InvalidObservation("report outside snapshot".into())
                })?;
                if !operator_published
                    && !caller.can_report_evidence(owner, &spec.network_scope, &report.observer)
                {
                    return Err(KernelError::Forbidden(
                        "unauthorized snapshot observer".into(),
                    ));
                }
                if report.generation != spec.generation
                    || report.ttl_ms == 0
                    || report.observer.trim().is_empty()
                    || !seen.insert(report.endpoint_id.clone())
                {
                    return Err(KernelError::InvalidObservation(
                        "expected one current report per reported endpoint".into(),
                    ));
                }
                evidence.push((report, spec.network_scope.clone()));
            }
            if offers.iter().any(|o| {
                matches!(o.readiness, koi_wire::ReadinessMode::Reported)
                    && !seen.contains(&id_for(owner, o))
            }) {
                return Err(KernelError::InvalidObservation(
                    "missing reported readiness".into(),
                ));
            }
        }
        let _turn = self.publication.lock_or_recover();
        let now_ms = self.clock.now_ms();
        let elapsed = self.clock.elapsed_ms();
        self.flush_leases(elapsed);
        let mut guard = self.state.lock_or_recover();
        let previous = guard.next_expiry();
        let key = Owner::parse(owner);
        if guard
            .owners
            .get(&key)
            .is_some_and(|slot| slot.writer != writer && !slot.offers.is_empty())
        {
            return Err(KernelError::Forbidden(
                "owner already has another publisher".into(),
            ));
        }
        if !offers.is_empty() || coverage != Coverage::Available {
            guard.check_capacity(&key)?;
        }
        if writer.is_none()
            && let Some(slot) = guard.owners.get_mut(&key)
            && slot.operator_published == operator_published
            && slot.offers == offers
            && slot.coverage == coverage
        {
            // Renew identical Lease offers in place without bumping revisions.
            if offers.iter().any(|o| o.lifetime == Lifetime::Lease) {
                slot.lease_deadlines = compute_lease_deadlines(&offers, elapsed);
                guard.recompute_min_lease_expiry();
                if guard.next_expiry() != previous {
                    self.expiry_changed.notify_one();
                }
            }
            return Ok(self.store.revision());
        }
        let reset = guard.owners.get(&key).is_some_and(|slot| {
            slot.operator_published != operator_published
                || (slot.coverage != Coverage::Available && coverage == Coverage::Available)
        });
        let generations = guard.generations(&key, &offers, reset);
        // All fallible admission checks precede this point. Replace the writer's
        // evidence and inventory under the same lock and project them only once.
        if writer.is_some() {
            guard.expire(elapsed);
            for (report, scope) in evidence {
                let row = EvidenceRow {
                    owner: owner.into(),
                    evidence_id: format!("{}@{}", report.endpoint_id, report.observer),
                    subject_id: report.endpoint_id.clone(),
                    generation: generations[&report.endpoint_id].clone(),
                    observer: report.observer.clone(),
                    kind: report.kind,
                    ok: report.ok,
                    detail: report.detail,
                    network_scope: scope,
                    observed_at_ms: now_ms,
                    expires_at_ms: now_ms.saturating_add(report.ttl_ms),
                };
                if guard
                    .failures
                    .get(&report.endpoint_id)
                    .is_some_and(|ep| ep.generation != row.generation)
                {
                    guard.failures.remove(&report.endpoint_id);
                    guard.alerts_changed = true;
                }
                guard.observe_probe(&row, elapsed);
                guard.arrival += 1;
                let timed = TimedEvidence {
                    row,
                    arrived: guard.arrival,
                    deadline: elapsed.saturating_add(report.ttl_ms),
                };
                guard.evidence_by_endpoint.insert(
                    report.endpoint_id,
                    BTreeMap::from([(report.observer, timed)]),
                );
            }
        }
        // Owner is the outer map key. index_offers canonicalizes each slice by
        // (stable_id, address, port), independent of sibling count and lease churn.
        let prev_offers = if offers.is_empty() && coverage == Coverage::Available {
            guard
                .owners
                .remove(&key)
                .map(|slot| slot.offers)
                .unwrap_or_default()
        } else {
            let deadlines = compute_lease_deadlines(&offers, elapsed);
            let slot = guard.owners.entry(key).or_default();
            slot.writer = writer;
            slot.generations = generations;
            slot.operator_published = operator_published;
            let prev = std::mem::replace(&mut slot.offers, offers.clone());
            slot.lease_deadlines = deadlines;
            slot.coverage = coverage;
            prev
        };
        guard.recompute_min_lease_expiry();
        if guard.next_expiry() != previous {
            self.expiry_changed.notify_one();
        }
        self.reconcile(guard, elapsed);
        self.expiry_changed.notify_one();
        drop(_turn);

        let prev_map = index_offers(&prev_offers);
        let next_map = index_offers(&offers);
        for (id, next) in &next_map {
            match prev_map.get(id) {
                None => {
                    self.activity.record(
                        now_ms,
                        "offer.admitted",
                        format!("{owner}/{}@{}:{}", id.0, id.1, id.2),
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
                        format!("{owner}/{}@{}:{}", id.0, id.1, id.2),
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
                    format!("{owner}/{}@{}:{}", id.0, id.1, id.2),
                    format!("Withdrew {} ({})", prev.service_name, prev.kind),
                );
            }
        }

        Ok(self.store.revision())
    }

    /// Updates an external observer's coverage (e.g. Docker engine disconnect).
    pub fn set_owner_coverage(&self, owner: &str, coverage: Coverage) -> Result<u64, KernelError> {
        self.set_writer_coverage(owner, coverage, None)
    }

    pub(super) fn set_writer_coverage(
        &self,
        owner: &str,
        coverage: Coverage,
        writer: Option<&str>,
    ) -> Result<u64, KernelError> {
        let _turn = self.publication.lock_or_recover();
        let now_ms = self.clock.now_ms();
        let elapsed = self.clock.elapsed_ms();
        self.flush_leases(elapsed);
        let mut guard = self.state.lock_or_recover();
        let key = Owner::parse(owner);
        if let Some(slot) = guard.owners.get(&key) {
            if slot.writer.as_deref() != writer
                || (writer.is_some() && coverage == Coverage::Available)
            {
                return Err(KernelError::Forbidden(
                    "coverage requires the current publisher and recovery snapshot".into(),
                ));
            }
        } else if writer.is_some() {
            // No retained inventory to invalidate. Do not reserve a writer indefinitely.
            return Ok(self.store.revision());
        }
        if coverage == Coverage::Available && !guard.owners.contains_key(&key) {
            return Ok(self.store.revision());
        }
        guard.check_capacity(&key)?;
        let slot = guard.owners.entry(key.clone()).or_default();
        if slot.coverage == coverage {
            return Ok(self.store.revision());
        }
        if coverage == Coverage::Available && !slot.offers.is_empty() {
            let offers = slot.offers.clone();
            let generations = guard.generations(&key, &offers, true);
            guard
                .owners
                .get_mut(&key)
                .expect("existing owner")
                .generations = generations;
        }
        let slot = guard.owners.entry(key.clone()).or_default();
        slot.coverage = coverage.clone();
        if slot.offers.is_empty() && coverage == Coverage::Available {
            guard.owners.remove(&key);
        }
        self.reconcile(guard, elapsed);
        drop(_turn);
        self.activity.record(
            now_ms,
            "coverage.changed",
            owner.to_owned(),
            format!("Owner {owner} coverage -> {coverage:?}"),
        );
        Ok(self.store.revision())
    }

    /// Check the entire batch against the current endpoint owners under the
    /// same lock as publication. Never infer ownership by parsing endpoint IDs.
    pub(super) fn report_readiness_batch(
        &self,
        caller: &CallerContext,
        reports: Vec<ReadinessReport>,
    ) -> Result<u64, KernelError> {
        let _turn = self.publication.lock_or_recover();
        let now_ms = self.clock.now_ms();
        let elapsed = self.clock.elapsed_ms();
        self.flush_leases(elapsed);
        let mut guard = self.state.lock_or_recover();
        let allowed = match caller.role() {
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
        let mut seen = BTreeSet::new();
        let mut additions = HashMap::new();
        let mut batch = Vec::new();
        for report in reports.into_iter().rev() {
            let Some(meta) = guard.active_endpoints.get(&report.endpoint_id) else {
                continue;
            };
            if meta.owner_unavailable
                || meta.generation != report.generation
                || report.ttl_ms == 0
                || !seen.insert((report.endpoint_id.clone(), report.observer.clone()))
            {
                continue;
            }
            let rows = guard.evidence_by_endpoint.get(&report.endpoint_id);
            if !rows.is_some_and(|r| {
                r.get(&report.observer)
                    .is_some_and(|ev| ev.deadline > elapsed)
            }) {
                let count = additions
                    .entry(report.endpoint_id.clone())
                    .or_insert_with(|| {
                        rows.map_or(0, |r| r.values().filter(|ev| ev.deadline > elapsed).count())
                    });
                *count += 1;
                if *count > 64 {
                    return Err(KernelError::Capacity(
                        "maximum 64 observers per endpoint".into(),
                    ));
                }
            }
            batch.push(report);
        }
        let mut endpoints_changed = false;
        let mut services_changed = false;
        let mut events = Vec::new();
        // Recompute expired and refreshed rows once, after the complete batch.
        let previous = guard.next_expiry();
        let mut affected = guard.expire(elapsed);
        let mut renewed_min = false;
        let mut evidence_needs_rebuild = !affected.is_empty();

        for report in batch.into_iter().rev() {
            // Gate strictly BEFORE writing: unknown endpoint or stale generation is ignored.
            let Some(meta) = guard.active_endpoints.get(&report.endpoint_id) else {
                continue;
            };
            if meta.generation != report.generation {
                continue;
            }
            let scope = meta.network_scope.clone();
            let ep_idx = meta.endpoint_idx;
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

            guard.observe_probe(&row, elapsed);
            let deadline = elapsed.saturating_add(report.ttl_ms);
            let min = guard.min_evidence_expiry_ms;
            guard.arrival += 1;
            let arrived = guard.arrival;
            let ep_map = guard
                .evidence_by_endpoint
                .entry(report.endpoint_id.clone())
                .or_default();
            let prev_row = ep_map.get(&report.observer);
            if prev_row.is_some_and(|prev| {
                prev.row == row
                    && prev.deadline == deadline
                    && ep_map.values().all(|ev| ev.arrived <= prev.arrived)
            }) {
                continue;
            }
            renewed_min |= prev_row.is_some_and(|prev| prev.deadline == min && deadline > min);
            let status_changed = prev_row
                .is_none_or(|prev| prev.row.ok != row.ok || prev.row.generation != row.generation);
            ep_map.insert(
                report.observer.clone(),
                TimedEvidence {
                    row: row.clone(),
                    arrived,
                    deadline,
                },
            );

            let key = (report.endpoint_id.clone(), report.observer.clone());
            if !evidence_needs_rebuild && let Some(&ev_idx) = guard.evidence_index.get(&key) {
                guard.cached_evidence[ev_idx] = row;
            } else {
                evidence_needs_rebuild = true;
            }
            affected.insert(report.endpoint_id.clone());
            if deadline < guard.min_evidence_expiry_ms {
                guard.min_evidence_expiry_ms = deadline;
            }

            if status_changed {
                events.push((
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
                ));
            }
        }
        if affected.is_empty() {
            return Ok(self.store.revision());
        }
        let mut parents = BTreeSet::new();
        for id in affected {
            let Some(meta) = guard.active_endpoints.get(&id) else {
                continue;
            };
            let ep_idx = meta.endpoint_idx;
            parents.insert(meta.service_idx);
            let (ready, condition, observer, checked_at_ms) = compute_endpoint_readiness(
                guard.evidence_by_endpoint.get(&id),
                &meta.generation,
                meta.owner_unavailable,
                elapsed,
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
        }
        for svc_idx in parents {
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

        if evidence_needs_rebuild {
            rebuild_cached_evidence_locked(&mut guard);
        }

        if renewed_min {
            guard.min_evidence_expiry_ms = guard
                .evidence_by_endpoint
                .values()
                .flat_map(|items| items.values())
                .map(|ev| ev.deadline)
                .min()
                .unwrap_or(u64::MAX);
        }
        if previous != guard.next_expiry() {
            self.expiry_changed.notify_one();
        }
        let _projection = self.store.projection();
        let rev = self.store.global_rev_counter();
        let coverage = guard.overall_coverage.clone();
        self.store.evidence.publish_if_changed(
            guard.cached_evidence.clone(),
            coverage.clone(),
            rev,
        );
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

        guard.publish_alerts(&self.store);
        drop(_projection);
        drop(guard);
        drop(_turn);
        for (kind, id, summary) in events {
            self.activity.record(now_ms, kind, id, summary);
        }
        Ok(self.store.revision())
    }

    /// Advances deadline-driven state (evicting expired leases and readiness
    /// evidence) without advancing revisions when nothing actually expired.
    pub fn tick(&self) -> bool {
        let _turn = self.publication.lock_or_recover();
        self.tick_locked(self.clock.elapsed_ms())
    }

    fn flush_leases(&self, elapsed: u64) {
        if self.state.lock_or_recover().min_lease_expiry_ms <= elapsed {
            self.tick_locked(elapsed);
        }
    }

    fn tick_locked(&self, elapsed: u64) -> bool {
        let now_ms = self.clock.now_ms();
        let mut guard = self.state.lock_or_recover();
        let expired_leases = guard.expire_leases(elapsed);
        let expired_evidence = guard.expire(elapsed);
        let mut fired = false;
        for episode in guard.failures.values_mut() {
            if !episode.fired && episode.due <= elapsed {
                episode.fired = true;
                fired = true;
            }
        }
        guard.alerts_changed |= fired;
        if expired_leases.is_empty() && expired_evidence.is_empty() {
            return guard.publish_alerts(&self.store);
        }
        self.metrics.add_leases_expired(expired_leases.len() as u64);
        let changed = self.reconcile(guard, elapsed);
        for (owner, offer) in expired_leases {
            self.activity.record(
                now_ms,
                "offer.expired",
                format!(
                    "{owner}/{}@{}:{}",
                    offer.stable_id, offer.address, offer.port
                ),
                format!(
                    "Expired lease for {} ({}) on {}:{}",
                    offer.service_name, offer.kind, offer.address, offer.port
                ),
            );
        }
        changed
    }

    fn reconcile(&self, mut guard: std::sync::MutexGuard<'_, LedgerState>, now_ms: u64) -> bool {
        debug_assert!(guard.min_lease_expiry_ms > now_ms);
        guard.expire(now_ms);
        let mut offer_rows = Vec::new();
        let mut endpoint_rows = Vec::new();
        let mut attention_rows = Vec::new();
        let mut active_endpoint_gens: HashMap<String, (String, String, bool)> = HashMap::new();
        let mut overall_coverage = Coverage::Available;

        // First pass: materialize offers and endpoints, track active generations.
        for (key, slot) in &guard.owners {
            let owner = key.as_str().to_owned();
            if let Coverage::Unavailable { reason } | Coverage::Stale { reason } = &slot.coverage {
                let item = format!("{owner}: {reason}");
                overall_coverage = Coverage::Stale {
                    reason: match overall_coverage {
                        Coverage::Stale { reason } => format!("{reason}; {item}"),
                        _ => item,
                    },
                };
                attention_rows.push(AttentionRow {
                    attention_id: format!("coverage:{owner}"),
                    severity: "warn".into(),
                    category: "coverage".into(),
                    subject: owner.clone(),
                    summary: format!("Incomplete coverage for {owner}: {reason}"),
                    next_action: format!("Check that {owner} is running and reachable by Koi."),
                });
            }

            let owner_unavailable = !matches!(slot.coverage, Coverage::Available);

            for spec in &slot.offers {
                let service_id = service_id_for(&owner, &spec.stable_id);
                let endpoint_id =
                    endpoint_id_for(&owner, &spec.stable_id, &spec.address, spec.port);

                let generation = &slot.generations[&endpoint_id];
                active_endpoint_gens.insert(
                    endpoint_id.clone(),
                    (
                        generation.clone(),
                        spec.network_scope.clone(),
                        owner_unavailable,
                    ),
                );

                let readiness_path = match &spec.readiness {
                    koi_wire::ReadinessMode::Http { path } => path.clone(),
                    _ => String::new(),
                };

                offer_rows.push(OfferRow {
                    offer_id: format!("offer:{endpoint_id}"),
                    endpoint_id: endpoint_id.clone(),
                    owner: owner.clone(),
                    stable_id: spec.stable_id.clone(),
                    generation: generation.clone(),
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
                    generation,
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
                let authority = match spec.address.parse::<std::net::IpAddr>() {
                    Ok(ip) => std::net::SocketAddr::new(ip, spec.port).to_string(),
                    Err(_) => format!("{}:{}", spec.address, spec.port),
                };
                let url = if scheme.is_empty() {
                    authority
                } else {
                    format!("{scheme}://{authority}")
                };

                endpoint_rows.push(EndpointRow {
                    endpoint_id,
                    service_id,
                    service_name: spec.service_name.clone(),
                    kind: spec.kind.clone(),
                    generation: generation.clone(),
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
        let mut min_expiry = u64::MAX;
        guard.evidence_by_endpoint.retain(|ep_id, obs_map| {
            let Some((active_gen, _, _)) = active_endpoint_gens.get(ep_id) else {
                return false;
            };
            obs_map.retain(|_, ev| {
                if &ev.row.generation == active_gen {
                    if ev.deadline < min_expiry {
                        min_expiry = ev.deadline;
                    }
                    true
                } else {
                    false
                }
            });
            !obs_map.is_empty()
        });
        guard.min_evidence_expiry_ms = min_expiry;
        guard.prune_failures();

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
                        service_id_for(owner.as_str(), &o.stable_id),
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
        rebuild_cached_evidence_locked(&mut guard);
        let evidence_rows = guard.cached_evidence.clone();

        let _projection = self.store.projection();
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
        changed |= guard.publish_alerts(&self.store);
        drop(guard);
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
                .map(move |(obs, row)| ((ep_id.clone(), obs.clone()), row.row.clone()))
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
    obs_map: Option<&BTreeMap<String, TimedEvidence>>,
    expected_generation: &str,
    owner_unavailable: bool,
    now_ms: u64,
) -> (bool, String, String, u64) {
    let latest = obs_map.and_then(|map| {
        map.values()
            .filter(|ev| ev.row.generation == expected_generation && ev.deadline > now_ms)
            .max_by_key(|ev| ev.arrived)
            .map(|ev| &ev.row)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::clock::ManualClock;
    use koi_wire::{ExposurePolicy, Locality, ReadinessMode};

    fn lease_spec(
        stable_id: &str,
        port: u16,
        lifetime: Lifetime,
        ttl_ms: Option<u64>,
    ) -> OfferSpec {
        OfferSpec {
            stable_id: stable_id.into(),
            generation: "g1".into(),
            service_name: stable_id.into(),
            kind: "_http._tcp".into(),
            host: "dev".into(),
            address: "127.0.0.1".into(),
            port,
            locality: Locality::Loopback,
            network_scope: "loopback".into(),
            scheme: "http".into(),
            project: String::new(),
            exposure: ExposurePolicy::LocalOnly,
            lifetime,
            lease_ttl_ms: ttl_ms,
            readiness: ReadinessMode::Declared,
            origin: "app".into(),
        }
    }

    #[test]
    fn lease_offers_renew_without_churn_and_expire_on_tick() {
        let clock = ManualClock::new(10_000);
        let store = Arc::new(FactStore::new());
        let activity = Arc::new(ActivityHub::new());
        let ledger = IntentLedger::new(
            Arc::clone(&store),
            Arc::clone(&activity),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        let lease = lease_spec("ephemeral", 8081, Lifetime::Lease, Some(5_000));
        let session = lease_spec("steady", 8082, Lifetime::Session, None);
        let rev1 = ledger
            .replace_offers("app", vec![lease.clone(), session.clone()])
            .unwrap();
        assert_eq!(store.offers.snapshot().rows.len(), 2);

        // Renewing before expiry keeps the lease alive without bumping revisions.
        clock.advance_ms(4_000);
        let rev2 = ledger.replace_offers("app", vec![lease, session]).unwrap();
        assert_eq!(rev1, rev2);
        assert!(!ledger.tick());

        // Past the original deadline (15_000) the renewed lease (expires at 19_000) is still live.
        clock.advance_ms(2_000); // now = 16_000
        assert!(!ledger.tick());
        assert_eq!(store.offers.snapshot().rows.len(), 2);

        // Past the renewed deadline (19_000), only the Lease offer expires; Session survives.
        clock.advance_ms(3_000); // now = 19_000
        assert!(ledger.tick());
        let remaining = store.offers.snapshot().rows.clone();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].stable_id, "steady");
        assert!(
            activity
                .recent()
                .iter()
                .any(|ev| ev.kind == "offer.expired" && ev.subject.contains("ephemeral"))
        );
        // Subsequent ticks with no active leases are zero-churn.
        clock.advance_ms(60_000);
        assert!(!ledger.tick());
    }

    #[test]
    fn capacity_ceilings_bound_offers_and_owners() {
        let clock = ManualClock::new(1_000);
        let store = Arc::new(FactStore::new());
        let activity = Arc::new(ActivityHub::new());
        let ledger = IntentLedger::new(
            Arc::clone(&store),
            Arc::clone(&activity),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        let too_many: Vec<OfferSpec> = (0..=MAX_OFFERS_PER_OWNER)
            .map(|i| {
                lease_spec(
                    &format!("svc-{i}"),
                    1000 + (i % 50000) as u16,
                    Lifetime::Session,
                    None,
                )
            })
            .collect();
        assert!(matches!(
            ledger.replace_offers("flood", too_many),
            Err(KernelError::Capacity(_))
        ));

        for i in 0..MAX_OFFER_OWNERS {
            ledger
                .replace_offers(
                    &format!("owner-{i}"),
                    vec![lease_spec("svc", 8000, Lifetime::Session, None)],
                )
                .unwrap();
        }
        assert!(matches!(
            ledger.replace_offers(
                "owner-overflow",
                vec![lease_spec("svc", 8000, Lifetime::Session, None)]
            ),
            Err(KernelError::Capacity(_))
        ));
        // Withdrawing an owner frees its slot cleanly.
        ledger.replace_offers("owner-0", vec![]).unwrap();
        ledger
            .replace_offers(
                "owner-overflow",
                vec![lease_spec("svc", 8000, Lifetime::Session, None)],
            )
            .unwrap();
    }
}
