use super::sync::MutexRecoverExt;
use crate::kernel::grant::{CallerContext, Fact, permit_for};
use crate::kernel::store::{FactStore, TableSnapshot};
use futures_util::{Stream, StreamExt, stream};
use koi_wire::ObservationState;
use koi_wire::OfferRow;
use koi_wire::{
    Answer, Coverage, EndpointRow, ExplainStep, Explanation, QueryOutput, QueryRequest, Source,
    StepStatus,
};
use linqr::prelude::*;
use linqr::router::{Router, SubId};
use linqr_stream::{Changes, KeyedChange, KeyedView};
use linqr_wire::{AllOrError, KeyedSelection};
use linqr_wire::{Questions, WireLimits, WireQuery, WireResponse, WireTerminal};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use thiserror::Error;
use tokio::sync::watch;

pub const QUERY_LIMITS: WireLimits = WireLimits {
    default_take: 64,
    max_take: 256,
};

#[derive(Debug, Error)]
pub enum QueryError {
    #[error("access denied for source `{0}`")]
    Forbidden(String),
    #[error("invalid query: {0}")]
    Invalid(String),
    #[error("query evaluation failed: {0}")]
    Eval(String),
}

pub type AnswerStream = Pin<Box<dyn Stream<Item = Result<Answer<Value>, QueryError>> + Send>>;
type SnapshotEval<T> =
    Arc<dyn Fn(&TableSnapshot<T>) -> Result<Answer<Value>, QueryError> + Send + Sync>;

/// Executes `linqr` & `linqr-wire` queries and watches over `FactStore`,
/// enforcing grant-sealed authorization before filtering, counting, or paging.
pub struct QueryEngine {
    ui: Mutex<BTreeMap<(Source, bool), UiCache>>,
    clock: Arc<dyn super::clock::Clock>,
    store: Arc<FactStore>,
}

macro_rules! with_table {
    ($engine:expr, $source:expr, |$table:ident| $body:block) => {
        match $source {
            Source::Services => {
                let $table = &$engine.store.services;
                $body
            }
            Source::Endpoints => {
                let $table = &$engine.store.endpoints;
                $body
            }
            Source::Evidence => {
                let $table = &$engine.store.evidence;
                $body
            }
            Source::Offers => {
                let $table = &$engine.store.offers;
                $body
            }
            Source::MdnsRecords => {
                let $table = &$engine.store.mdns_records;
                $body
            }
            Source::DnsRecords => {
                let $table = &$engine.store.dns_records;
                $body
            }
            Source::Machines => {
                let $table = &$engine.store.machines;
                $body
            }
            Source::Links => {
                let $table = &$engine.store.links;
                $body
            }
            Source::Knocks => {
                let $table = &$engine.store.knocks;
                $body
            }
            Source::UdpBindings => {
                let $table = &$engine.store.udp_bindings;
                $body
            }
            Source::Attention => {
                let $table = &$engine.store.attention;
                $body
            }
            Source::Views => {
                let $table = &$engine.store.views;
                $body
            }
        }
    };
}

impl QueryEngine {
    pub fn new(store: Arc<FactStore>) -> Self {
        Self::with_clock(store, Arc::new(super::clock::SystemClock))
    }

    pub(super) fn with_clock(store: Arc<FactStore>, clock: Arc<dyn super::clock::Clock>) -> Self {
        Self {
            store,
            clock,
            ui: Default::default(),
        }
    }

    /// Describe the same query family that the caller may execute.
    pub fn describe_source_tool(
        caller: &CallerContext,
        source: Source,
    ) -> Result<Value, QueryError> {
        if !caller.can_read(source) {
            return Err(QueryError::Forbidden(source.as_str().into()));
        }
        fn describe<T: Fact>(caller: &CallerContext) -> Value {
            super::grant::discovery_permit::<T>(caller)
                .answers(QUERY_LIMITS)
                .describe_tool(T::SOURCE.as_str())
        }
        Ok(match source {
            Source::Services => describe::<koi_wire::ServiceRow>(caller),
            Source::Endpoints => describe::<koi_wire::EndpointRow>(caller),
            Source::Evidence => describe::<koi_wire::EvidenceRow>(caller),
            Source::Offers => describe::<koi_wire::OfferRow>(caller),
            Source::MdnsRecords => describe::<koi_wire::MdnsRecordRow>(caller),
            Source::DnsRecords => describe::<koi_wire::DnsRecordRow>(caller),
            Source::Machines => describe::<koi_wire::MachineRow>(caller),
            Source::Links => describe::<koi_wire::LinkRow>(caller),
            Source::Knocks => describe::<koi_wire::KnockRow>(caller),
            Source::UdpBindings => describe::<koi_wire::UdpBindingRow>(caller),
            Source::Attention => describe::<koi_wire::AttentionRow>(caller),
            Source::Views => describe::<koi_wire::SavedViewRow>(caller),
        })
    }

    fn with_ages(&self, mut answer: Explanation) -> Explanation {
        let now = self.clock.now_ms();
        for step in &mut answer.steps {
            step.age_ms = step.last_observed_ms.map(|at| now.saturating_sub(at));
        }
        answer
    }

    /// Evaluates one `linqr-wire` question against the current warm revision.
    /// Performs zero provider or disk I/O.
    pub fn ask(
        &self,
        caller: &CallerContext,
        req: &QueryRequest,
    ) -> Result<Answer<Value>, QueryError> {
        validate_request(caller, req)?;
        with_table!(self, req.source, |table| {
            let snap = table.snapshot();
            prepare(caller, req, QUERY_LIMITS)?(&snap)
        })
    }

    /// Opens a live `linqr-stream::Changes`-deduped watch over any table.
    ///
    /// Emits the initial snapshot immediately, then only when the caller's
    /// visible `(value, coverage)` meaningfully changes. Unrelated table updates
    /// are suppressed.
    pub fn watch(
        &self,
        caller: &CallerContext,
        req: &QueryRequest,
    ) -> Result<AnswerStream, QueryError> {
        validate_request(caller, req)?;
        with_table!(self, req.source, |table| {
            Ok(stream_with_changes(
                table.subscribe(),
                prepare(caller, req, QUERY_LIMITS)?,
            ))
        })
    }

    pub(crate) fn watch_ui(
        &self,
        caller: &CallerContext,
        source: Source,
    ) -> Result<UiStream, QueryError> {
        let req = QueryRequest::rows(source);
        validate_request(caller, &req)?;
        let pond = caller == &CallerContext::pond_read_only();
        // Share only the two canonical grants. Scoped readers always have a private cache.
        let cache = if pond || caller == &CallerContext::local_operator() {
            self.ui
                .lock_or_recover()
                .entry((source, pond))
                .or_default()
                .clone()
        } else {
            UiCache::default()
        };
        with_table!(self, source, |table| {
            ui_stream(table.subscribe(), caller, req, cache)
        })
    }

    pub fn watch_probe_targets(&self) -> OfferStream {
        offer_stream(self.store.demand.probes.subscribe())
    }

    pub fn watch_published_offers(&self) -> OfferStream {
        offer_stream(self.store.demand.published.subscribe())
    }

    pub fn watch_keyed(
        &self,
        caller: &CallerContext,
        req: &QueryRequest,
    ) -> Result<KeyedStream, QueryError> {
        validate_request(caller, req)?;
        if req.output != QueryOutput::Rows {
            return Err(QueryError::Invalid("keyed watches require rows".into()));
        }
        with_table!(self, req.source, |table| {
            keyed_stream(table.subscribe(), caller, &req.query)
        })
    }

    // A selected route must never fall through to a sibling or to a display
    // name that happens to equal an endpoint ID.
    pub(crate) fn explain_selected_endpoint(
        &self,
        caller: &CallerContext,
        service_id: &str,
        endpoint_id: &str,
    ) -> Option<Explanation> {
        let _projection = self.store.projection();
        let endpoints = self.store.endpoints.snapshot();
        let ep = endpoints
            .rows
            .iter()
            .find(|ep| ep.endpoint_id == endpoint_id && ep.service_id == service_id)?;
        self.explain_endpoint(caller, ep, &endpoints.coverage)
            .map(|answer| self.with_ages(answer))
    }

    fn explain_endpoint(
        &self,
        caller: &CallerContext,
        ep: &EndpointRow,
        coverage: &Coverage,
    ) -> Option<Explanation> {
        if !caller.sees_row(Source::Endpoints, &ep.network_scope, &ep.origin, &ep.owner) {
            return None;
        }
        let services = self.store.services.snapshot();
        let parent = services.rows.iter().find(|s| {
            s.service_id == ep.service_id
                && caller.sees_row(Source::Services, &s.network_scope, &s.origin, &s.owner)
        })?;
        Some(explain_single_endpoint(
            ep,
            parent,
            &self.store.offers.snapshot().rows,
            &self.store.evidence.snapshot().rows,
            coverage,
        ))
    }

    /// Builds a plain-language causal explanation across Offer, Endpoint,
    /// Evidence, Coverage, and Readiness for an exact endpoint ID, exact service ID,
    /// or unambiguous display name.
    ///
    /// Guarantees:
    /// - Exact `endpoint_id` lookups derive their verdict, steps, target identity, and
    ///   recommended action strictly from *that* endpoint (never substituting a healthy sibling).
    /// - Exact `service_id` lookups aggregate all caller-visible endpoints of that service.
    /// - Display-name lookups matching multiple visible services return an explicit ambiguous
    ///   explanation rather than silently picking an arbitrary candidate as authoritative.
    pub fn explain(&self, caller: &CallerContext, target: &str) -> Explanation {
        self.with_ages(self.explain_snapshot(caller, target))
    }

    fn explain_snapshot(&self, caller: &CallerContext, target: &str) -> Explanation {
        let _projection = self.store.projection();
        let endpoints_snap = self.store.endpoints.snapshot();
        if let Some(ep) = endpoints_snap
            .rows
            .iter()
            .find(|ep| ep.endpoint_id == target)
            && let Some(answer) = self.explain_endpoint(caller, ep, &endpoints_snap.coverage)
        {
            return answer;
        }
        let services_snap = self.store.services.snapshot();
        let evidence_snap = self.store.evidence.snapshot();
        let offers_snap = self.store.offers.snapshot();

        // 2. Exact service_id match.
        if let Some(svc) = services_snap.rows.iter().find(|s| {
            caller.sees_row(Source::Services, &s.network_scope, &s.origin, &s.owner)
                && s.service_id == target
        }) {
            return explain_service(
                svc,
                svc.service_id.clone(),
                caller,
                &endpoints_snap.rows,
                &offers_snap.rows,
                &evidence_snap.rows,
                &services_snap.coverage,
            );
        }

        // 3. Case-insensitive display-name lookup across caller-visible services.
        let mut name_matches: Vec<&koi_wire::ServiceRow> = services_snap
            .rows
            .iter()
            .filter(|s| {
                caller.sees_row(Source::Services, &s.network_scope, &s.origin, &s.owner)
                    && s.name.eq_ignore_ascii_case(target)
            })
            .collect();

        match name_matches.len() {
            0 => not_found_explanation(target, &services_snap.coverage),
            1 => {
                let svc = name_matches[0];
                explain_service(
                    svc,
                    svc.name.clone(),
                    caller,
                    &endpoints_snap.rows,
                    &offers_snap.rows,
                    &evidence_snap.rows,
                    &services_snap.coverage,
                )
            }
            _ => {
                // Deterministic candidate ordering: operator-mapped HTTPS route first
                // (it holds routing precedence), then lexical by service_id.
                name_matches.sort_by(|a, b| {
                    let a_op = a.owner == super::grant::OPERATOR_ROUTE_OWNER;
                    let b_op = b.owner == super::grant::OPERATOR_ROUTE_OWNER;
                    b_op.cmp(&a_op)
                        .then_with(|| a.service_id.cmp(&b.service_id))
                });
                let has_operator_route = name_matches
                    .iter()
                    .any(|s| s.owner == super::grant::OPERATOR_ROUTE_OWNER);
                let mut steps = Vec::with_capacity(name_matches.len() + 1);
                steps.push(ExplainStep {
                    observation:None, last_observed_ms:None, age_ms:None,
                    layer: "disambiguation".into(),
                    status: StepStatus::Warn,
                    observer: "koi.kernel".into(),
                    detail: if has_operator_route {
                        format!(
                            "{} visible services share the display name `{target}`. An `operator-route` entry holds HTTPS routing precedence for `{target}`, but Koi will not silently treat a single candidate as the sole answer for an unqualified name.",
                            name_matches.len()
                        )
                    } else {
                        format!(
                            "{} visible services share the display name `{target}`. Pass an exact `service_id` or `endpoint_id` to inspect one specific instance.",
                            name_matches.len()
                        )
                    },
                });
                for candidate in &name_matches {
                    let status = if candidate.condition == "stale" {
                        StepStatus::Warn
                    } else if candidate.ready {
                        StepStatus::Ok
                    } else if candidate.condition == "not_responding" {
                        StepStatus::Failed
                    } else {
                        StepStatus::Waiting
                    };
                    let precedence_note = if candidate.owner == super::grant::OPERATOR_ROUTE_OWNER {
                        " [operator HTTPS route precedence]"
                    } else {
                        ""
                    };
                    steps.push(ExplainStep {
                        observation:None, last_observed_ms:None, age_ms:None,
                        layer: "candidate".into(),
                        status,
                        observer: candidate.owner.clone(),
                        detail: format!(
                            "service_id `{}` on host `{}` (origin `{}`, project `{}`, scope `{}`, primary `{}`): condition `{}` ({} endpoint(s)){}.",
                            candidate.service_id,
                            candidate.host,
                            candidate.origin,
                            candidate.project,
                            candidate.network_scope,
                            candidate.primary_url,
                            candidate.condition,
                            candidate.endpoint_count,
                            precedence_note
                        ),
                    });
                }
                let recommended = &name_matches[0].service_id;
                Explanation {
                    endpoint_ids: Vec::new(),
                    target: target.to_owned(),
                    found: true,
                    verdict: format!(
                        "Ambiguous target `{target}`: {} visible services share this name â€” specify an exact service_id or endpoint_id.",
                        name_matches.len()
                    ),
                    steps,
                    next_action: Some(format!(
                        "Re-run with an exact service_id or endpoint_id, e.g. `koi explain {recommended}`."
                    )),
                }
            }
        }
    }
}

const UI_LIMIT: usize = 1024;
pub(crate) type UiStream = Pin<Box<dyn Stream<Item = Result<Arc<str>, QueryError>> + Send>>;
type UiCache = Arc<Mutex<Option<(u64, Arc<str>)>>>;

fn ui_stream<T: Fact>(
    mut rx: watch::Receiver<Arc<TableSnapshot<T>>>,
    caller: &CallerContext,
    req: QueryRequest,
    cache: UiCache,
) -> Result<UiStream, QueryError> {
    let eval = prepare(
        caller,
        &req,
        WireLimits {
            default_take: UI_LIMIT,
            max_take: UI_LIMIT,
        },
    )?;
    let count = prepare(
        caller,
        &QueryRequest {
            output: QueryOutput::Count,
            ..req
        },
        QUERY_LIMITS,
    )?;
    let encode = move |snap: &TableSnapshot<T>| {
        let mut entry = cache.lock_or_recover();
        if let Some((rev, payload)) = &*entry
            && *rev == snap.revision
        {
            return Ok(payload.clone());
        }
        let answer = eval(snap)?;
        let total = if answer
            .value
            .as_array()
            .is_some_and(|rows| rows.len() == UI_LIMIT)
        {
            count(snap)?.value
        } else {
            Value::from(answer.value.as_array().map_or(0, Vec::len))
        };
        let payload: Arc<str> = serde_json::json!({
            "source":T::SOURCE, "answer":answer, "total_count":total,
            "truncated":total.as_u64().is_some_and(|n| n > UI_LIMIT as u64)
        })
        .to_string()
        .into();
        *entry = Some((snap.revision, payload.clone()));
        Ok(payload)
    };
    rx.mark_changed();
    Ok(Box::pin(stream::unfold(
        (rx, encode),
        |(mut rx, encode)| async move {
            rx.changed().await.ok()?;
            let snap = rx.borrow_and_update().clone();
            Some((encode(&snap), (rx, encode)))
        },
    )))
}

type OfferStream = Pin<Box<dyn Stream<Item = Vec<OfferRow>> + Send>>;
type Offers = BTreeMap<String, OfferRow>;
fn offer_stream(mut rx: watch::Receiver<Offers>) -> OfferStream {
    rx.mark_changed();
    Box::pin(stream::unfold(rx, |mut rx| async move {
        rx.changed().await.ok()?;
        let rows = rx.borrow_and_update().values().cloned().collect();
        Some((rows, rx))
    }))
}

type Edit<'a, T> = (Option<&'a T>, Option<&'a T>);

/// Watch receivers may skip revisions. Compare against the last accepted snapshot.
fn edits<'a, T: HasKey<Key = String> + PartialEq>(
    old: &'a [T],
    new: &'a [T],
) -> Result<Vec<Edit<'a, T>>, QueryError> {
    let mut previous: BTreeMap<_, _> = old.iter().map(|row| (row.key(), row)).collect();
    let mut seen = HashSet::new();
    let mut changed = Vec::new();
    for row in new {
        let key = row.key();
        let before = previous.remove(&key);
        if !seen.insert(key) {
            return Err(QueryError::Eval("duplicate table key".into()));
        }
        if before != Some(row) {
            changed.push((before, Some(row)));
        }
    }
    changed.extend(previous.into_values().map(|row| (Some(row), None)));
    Ok(changed)
}

/// Writers serialize updates to one router per table. Only matching edits
/// touch the provider channels. Failed batches leave both prior views intact.
pub(super) struct OfferDemand {
    router: Router<OfferRow>,
    probe_id: SubId,
    probes: watch::Sender<Offers>,
    published: watch::Sender<Offers>,
    retry: Mutex<Option<Vec<OfferRow>>>,
}

impl OfferDemand {
    pub(super) fn new() -> Self {
        let mut router = Router::new();
        let probe_id = router
            .subscribe(OfferRow::rule(|o| {
                o.readiness_mode == "http" || o.readiness_mode == "tcp"
            }))
            .expect("static probe rule");
        router
            .subscribe(OfferRow::rule(|o| {
                o.exposure == "lan_discoverable" || o.exposure == "mesh_https"
            }))
            .expect("static publication rule");
        Self {
            router,
            probe_id,
            probes: watch::Sender::new(Offers::new()),
            published: watch::Sender::new(Offers::new()),
            retry: Mutex::new(None),
        }
    }

    pub(super) fn publish(&self, old: &[OfferRow], new: &[OfferRow]) {
        let mut retry = self.retry.lock_or_recover();
        if self.route(retry.as_deref().unwrap_or(old), new).is_err() {
            tracing::warn!("offer routing failed, retaining prior demand");
            retry.get_or_insert_with(|| old.to_vec());
        } else {
            *retry = None;
        }
    }

    fn route(&self, old: &[OfferRow], new: &[OfferRow]) -> Result<(), QueryError> {
        let mut probes = Vec::new();
        let mut published = Vec::new();
        for (before, after) in edits(old, new)? {
            for (id, was, now) in self
                .router
                .route_pair(before, after)
                .map_err(|e| QueryError::Eval(e.to_string()))?
            {
                let changes = if id == self.probe_id {
                    &mut probes
                } else {
                    &mut published
                };
                changes.push((was, now));
            }
        }
        for (tx, changes) in [(&self.probes, probes), (&self.published, published)] {
            if changes.is_empty() {
                continue;
            }
            tx.send_modify(|rows| {
                for (was, now) in changes {
                    if let Some(row) = now {
                        rows.insert(row.key(), row.clone());
                    } else if let Some(row) = was {
                        rows.remove(&row.offer_id);
                    }
                }
            });
        }
        Ok(())
    }
}

pub type KeyedAnswer = Answer<KeyedChange<Vec<Scalar>, Value>>;
pub type KeyedStream = Pin<Box<dyn Stream<Item = Result<KeyedAnswer, QueryError>> + Send>>;

fn keyed_stream<T: Fact + HasKey<Key = String> + PartialEq>(
    mut rx: watch::Receiver<Arc<TableSnapshot<T>>>,
    caller: &CallerContext,
    query: &WireQuery,
) -> Result<KeyedStream, QueryError> {
    let selection = permit_for::<T>(caller)
        .answers(AllOrError { max_rows: 2048 })
        .allow_ordering()
        .compile(query)
        .map_err(|e| QueryError::Invalid(e.to_string()))?;
    let view = KeyedView::preserving_baseline_order(selection.max_rows());
    rx.mark_changed();
    Ok(Box::pin(stream::unfold(
        (rx, selection, view, None),
        |(mut rx, selection, mut view, mut prior)| async move {
            loop {
                rx.changed().await.ok()?;
                let snap = rx.borrow_and_update().clone();
                let result = update_view(&selection, &mut view, prior.as_deref(), &snap);
                let item = match result {
                    Ok(change) => {
                        prior = Some(snap.clone());
                        let Some(value) = change else { continue };
                        Ok(Answer {
                            value,
                            coverage: snap.coverage.clone(),
                            revision: snap.revision,
                        })
                    }
                    Err(e) => {
                        prior = None;
                        view = KeyedView::preserving_baseline_order(selection.max_rows());
                        Err(e)
                    }
                };
                return Some((item, (rx, selection, view, prior)));
            }
        },
    )))
}

fn update_view<T: Fact + HasKey<Key = String> + PartialEq>(
    selection: &KeyedSelection<T>,
    view: &mut KeyedView<Vec<Scalar>, Value>,
    prior: Option<&TableSnapshot<T>>,
    snap: &TableSnapshot<T>,
) -> Result<Option<KeyedChange<Vec<Scalar>, Value>>, QueryError> {
    // Each selection is compiled once for one table and a fixed caller grant.
    // Source and epoch stay constant within this subscription.
    const SOURCE: u64 = 0;
    const EPOCH: u64 = 0;
    // Global revisions span unrelated tables. Use a contiguous sequence
    // for the view and expose the actual revision in the outer Answer.
    let seq = view.last_revision().map_or(0, |r| r + 1);
    if let Some(old) = prior
        && old.coverage == snap.coverage
    {
        let mut batch = Vec::new();
        for (before, after) in edits(&old.rows, &snap.rows)? {
            if let Some(delta) = selection
                .change(before, after)
                .map_err(|e| QueryError::Eval(e.to_string()))?
            {
                batch.push(delta);
            }
        }
        return view
            .advance(&selection.identity(SOURCE, EPOCH), seq, batch)
            .map_err(|e| QueryError::Eval(e.to_string()));
    }
    let rows = snap
        .rows
        .as_slice()
        .ask(selection)
        .map_err(|e| QueryError::Eval(e.to_string()))?;
    view.reset(rows.snapshot(SOURCE, EPOCH, Some(seq)))
        .map(Some)
        .map_err(|e| QueryError::Eval(e.to_string()))
}

fn not_found_explanation(target: &str, coverage: &Coverage) -> Explanation {
    Explanation {
        endpoint_ids:Vec::new(),
        target: target.to_owned(),
        found: false,
        verdict: format!("No visible service or endpoint matching `{target}` is currently known."),
        steps: vec![ExplainStep {
            observation:None, last_observed_ms:None, age_ms:None,
            layer: "catalog".into(),
            status: StepStatus::Unknown,
            observer: "koi.kernel".into(),
            detail: format!(
                "Catalog coverage is {coverage:?}; `{target}` does not match any visible service or endpoint."
            ),
        }],
        next_action: Some(
            "Verify the workload is running with a Koi offer/label or inspect `koi ask services` / `koi ask endpoints`."
                .into(),
        ),
    }
}

#[derive(Default)]
struct ActionCandidates {
    stale_owner: Option<String>,
    failure: Option<String>,
    waiting: Option<String>,
    loopback_advisory: Option<String>,
}

impl ActionCandidates {
    fn resolve(self, overall_ready: bool) -> Option<String> {
        if let Some(msg) = self.stale_owner {
            Some(msg)
        } else if let Some(msg) = self.failure {
            Some(msg)
        } else if !overall_ready {
            self.waiting.or(self.loopback_advisory)
        } else {
            self.loopback_advisory
        }
    }
}

fn append_endpoint_steps(
    ep: &EndpointRow,
    offers: &[koi_wire::OfferRow],
    evidence: &[koi_wire::EvidenceRow],
    steps: &mut Vec<ExplainStep>,
    actions: &mut ActionCandidates,
) {
    let locality_status = if ep.locality == "loopback" {
        if actions.loopback_advisory.is_none() {
            actions.loopback_advisory = Some(
                "Endpoint is bound to loopback only; bind on a LAN address or expose via Koi's TLS front-door to reach it from other machines."
                    .into(),
            );
        }
        StepStatus::Warn
    } else {
        StepStatus::Ok
    };

    steps.push(ExplainStep {
        observation:Some(ObservationState::Advertised), last_observed_ms:None, age_ms:None,
        layer: "endpoint".into(),
        status: locality_status,
        observer: ep.owner.clone(),
        detail: format!(
            "Endpoint `{}` at {} (gen {}) is {} (condition: {}); local advertisement does not by itself verify remote client reachability.",
            ep.endpoint_id, ep.url, ep.generation, ep.locality, ep.condition
        ),
    });

    if ep.condition == "stale" {
        steps.push(ExplainStep {
            observation:None, last_observed_ms:None, age_ms:None,
            layer: "coverage".into(),
            status: StepStatus::Warn,
            observer: "koi.kernel".into(),
            detail: format!(
                "Provider `{}` is currently unavailable; retained endpoint `{}` is marked stale rather than verified ready or withdrawn.",
                ep.owner, ep.endpoint_id
            ),
        });
        if actions.stale_owner.is_none() {
            actions.stale_owner = Some(format!(
                "Check why provider `{}` is unavailable; endpoint `{}` remains stale until coverage recovers.",
                ep.owner, ep.endpoint_id
            ));
        }
    }

    if let Some(offer) = offers
        .iter()
        .find(|o| o.endpoint_id == ep.endpoint_id && o.generation == ep.generation)
    {
        let path_suffix = if offer.readiness_path.is_empty() {
            String::new()
        } else {
            format!(" (path `{}`)", offer.readiness_path)
        };
        steps.push(ExplainStep {
            observation: None,
            last_observed_ms: None,
            age_ms: None,
            layer: "intent".into(),
            status: StepStatus::Ok,
            observer: "koi.intent".into(),
            detail: format!(
                "Exposure `{}`, lifetime `{}`, readiness mode `{}`{}.",
                offer.exposure, offer.lifetime, offer.readiness_mode, path_suffix
            ),
        });
    }

    let mut evs: Vec<&koi_wire::EvidenceRow> = evidence
        .iter()
        .filter(|ev| ev.subject_id == ep.endpoint_id && ev.generation == ep.generation)
        .collect();
    // Present newest observation first for clear attribution when multiple observers report.
    evs.sort_by(|a, b| {
        (b.observer == ep.observer)
            .cmp(&(a.observer == ep.observer))
            .then_with(|| b.observed_at_ms.cmp(&a.observed_at_ms))
            .then_with(|| a.observer.cmp(&b.observer))
    });

    if evs.is_empty() {
        steps.push(ExplainStep {
            observation:Some(if ep.condition=="stale" {ObservationState::Stale}else{ObservationState::Untested}),last_observed_ms:None, age_ms:None,
            layer: "readiness".into(),
            status: StepStatus::Waiting,
            observer: "koi.kernel".into(),
            detail: format!(
                "No fresh readiness evidence for `{}` generation `{}` yet; advertisement alone does not establish readiness.",
                ep.endpoint_id, ep.generation
            ),
        });
        if actions.waiting.is_none() {
            actions.waiting = Some(format!(
                "Wait for a readiness probe/report for generation `{}` on {} or check the application's health endpoint.",
                ep.generation, ep.url
            ));
        }
    } else {
        for ev in &evs {
            let when = time::OffsetDateTime::from_unix_timestamp_nanos(
                i128::from(ev.observed_at_ms) * 1_000_000,
            )
            .map(|time| {
                format!(
                    "{} {:02}:{:02}:{:02} UTC",
                    time.date(),
                    time.hour(),
                    time.minute(),
                    time.second()
                )
            })
            .unwrap_or_else(|_| format!("{} ms since Unix epoch", ev.observed_at_ms));
            steps.push(ExplainStep {
                observation: Some(if ep.condition == "stale" {
                    ObservationState::Stale
                } else if ev.ok {
                    ObservationState::Responding
                } else {
                    ObservationState::NotResponding
                }),
                last_observed_ms: Some(ev.observed_at_ms),
                age_ms: None,
                layer: "readiness".into(),
                status: if ev.ok {
                    StepStatus::Ok
                } else {
                    StepStatus::Failed
                },
                observer: ev.observer.clone(),
                detail: format!("{} check on {} at {when}: {}", ev.kind, ep.url, ev.detail),
            });
        }
        if !ep.ready {
            // Prefer the deciding observer (ep.observer) if it failed, otherwise the newest failure.
            let failing = evs
                .iter()
                .find(|ev| !ev.ok && ev.observer == ep.observer)
                .or_else(|| evs.iter().find(|ev| !ev.ok));
            if let Some(ev) = failing {
                if actions.failure.is_none() {
                    actions.failure = Some(format!(
                        "Inspect why `{}` reported failure on {}: {}",
                        ev.observer, ep.url, ev.detail
                    ));
                }
            } else if actions.waiting.is_none() && ep.condition != "stale" {
                actions.waiting = Some(format!(
                    "Previous readiness evidence for generation `{}` on {} has expired; wait for a fresh check or inspect the upstream.",
                    ep.generation, ep.url
                ));
            }
        }
    }
}

fn explain_single_endpoint(
    ep: &EndpointRow,
    parent: &koi_wire::ServiceRow,
    offers: &[koi_wire::OfferRow],
    evidence: &[koi_wire::EvidenceRow],
    coverage: &Coverage,
) -> Explanation {
    let mut steps = Vec::new();
    steps.push(ExplainStep {
        observation: None,
        last_observed_ms: None,
        age_ms: None,
        layer: "origin".into(),
        status: StepStatus::Ok,
        observer: ep.owner.clone(),
        detail: format!(
            "Endpoint `{}` of service `{}` ({}, `{}`) originated from {} in scope `{}`.",
            ep.endpoint_id,
            parent.name,
            parent.kind,
            parent.service_id,
            ep.origin,
            ep.network_scope
        ),
    });

    if !matches!(coverage, Coverage::Available) && ep.condition != "stale" {
        steps.push(ExplainStep {
            observation: None,
            last_observed_ms: None,
            age_ms: None,
            layer: "coverage".into(),
            status: StepStatus::Warn,
            observer: "koi.kernel".into(),
            detail: format!("Catalog coverage is currently {coverage:?}."),
        });
    }

    let mut actions = ActionCandidates::default();
    append_endpoint_steps(ep, offers, evidence, &mut steps, &mut actions);

    let verdict = if ep.ready {
        format!("Ready at {}", ep.url)
    } else if ep.condition == "found" {
        format!("Readiness unknown at {} (found, no fresh check)", ep.url)
    } else if ep.condition == "stale" {
        format!(
            "Not ready at {} (condition: stale â€” provider coverage unavailable)",
            ep.url
        )
    } else {
        format!("Not ready at {} (condition: {})", ep.url, ep.condition)
    };

    Explanation {
        endpoint_ids: vec![ep.endpoint_id.clone()],
        target: ep.endpoint_id.clone(),
        found: true,
        verdict,
        steps,
        next_action: actions.resolve(ep.ready),
    }
}

fn explain_service(
    svc: &koi_wire::ServiceRow,
    target_label: String,
    caller: &CallerContext,
    all_endpoints: &[EndpointRow],
    offers: &[koi_wire::OfferRow],
    evidence: &[koi_wire::EvidenceRow],
    coverage: &Coverage,
) -> Explanation {
    let eps: Vec<&EndpointRow> = all_endpoints
        .iter()
        .filter(|e| {
            e.service_id == svc.service_id
                && caller.sees_row(Source::Endpoints, &e.network_scope, &e.origin, &e.owner)
        })
        .collect();

    let mut steps = Vec::new();
    steps.push(ExplainStep {
        observation: None,
        last_observed_ms: None,
        age_ms: None,
        layer: "origin".into(),
        status: StepStatus::Ok,
        observer: svc.owner.clone(),
        detail: format!(
            "Service `{}` ({}, `{}`) originated from {} in scope `{}`.",
            svc.name, svc.kind, svc.service_id, svc.origin, svc.network_scope
        ),
    });

    if !matches!(coverage, Coverage::Available) && svc.condition != "stale" {
        steps.push(ExplainStep {
            observation: None,
            last_observed_ms: None,
            age_ms: None,
            layer: "coverage".into(),
            status: StepStatus::Warn,
            observer: "koi.kernel".into(),
            detail: format!("Catalog coverage is currently {coverage:?}."),
        });
    }

    let mut actions = ActionCandidates::default();
    for ep in &eps {
        append_endpoint_steps(ep, offers, evidence, &mut steps, &mut actions);
    }

    let ready_count = eps.iter().filter(|e| e.ready).count();
    let verdict = if svc.ready {
        if eps.len() > 1 && ready_count < eps.len() {
            format!(
                "Ready at {} ({}/{} endpoints ready)",
                svc.primary_url,
                ready_count,
                eps.len()
            )
        } else {
            format!("Ready at {}", svc.primary_url)
        }
    } else if svc.condition == "found" {
        "Readiness unknown (found, no fresh check)".to_owned()
    } else if svc.condition == "stale" {
        "Not ready (condition: stale â€” provider coverage unavailable)".to_owned()
    } else {
        format!("Not ready (condition: {})", svc.condition)
    };

    Explanation {
        endpoint_ids: eps.iter().map(|ep| ep.endpoint_id.clone()).collect(),
        target: target_label,
        found: true,
        verdict,
        steps,
        next_action: actions.resolve(svc.ready),
    }
}

fn validate_request(caller: &CallerContext, req: &QueryRequest) -> Result<(), QueryError> {
    if !caller.can_read(req.source) {
        return Err(QueryError::Forbidden(req.source.as_str().into()));
    }
    if req.output != QueryOutput::Rows
        && req.query
            != (WireQuery {
                filter: req.query.filter.clone(),
                ..Default::default()
            })
    {
        return Err(QueryError::Invalid(
            "aggregate outputs accept a filter only".into(),
        ));
    }
    if req.output == QueryOutput::CountServices
        && !matches!(req.source, Source::Services | Source::Endpoints)
    {
        return Err(QueryError::Invalid(
            "count_services requires `services` or `endpoints`".into(),
        ));
    }
    Ok(())
}

fn prepare<T: Fact>(
    caller: &CallerContext,
    req: &QueryRequest,
    limits: WireLimits,
) -> Result<SnapshotEval<T>, QueryError> {
    let permit = permit_for::<T>(caller);
    let invalid = |e: linqr_wire::WireError| QueryError::Invalid(e.to_string());
    if req.output == QueryOutput::CountServices && T::SOURCE == Source::Endpoints {
        // Count all authorized identities, including those beyond the response page.
        let predicate = permit.compile(&req.query).map_err(invalid)?;
        return Ok(Arc::new(move |snap| {
            let keys = predicate
                .matching_keys(&snap.rows, &["service_id"], snap.rows.len())
                .map_err(|e| QueryError::Eval(e.to_string()))?;
            let mut ids = std::collections::HashSet::new();
            for key in keys {
                let Some(Scalar::Str(id)) = key.into_iter().next() else {
                    return Err(QueryError::Eval("invalid service identity".into()));
                };
                ids.insert(id);
            }
            Ok(Answer {
                value: Value::from(ids.len()),
                coverage: snap.coverage.clone(),
                revision: snap.revision,
            })
        }));
    }
    let mut query = req.query.clone();
    query.terminal = match req.output {
        QueryOutput::Rows => query.terminal,
        QueryOutput::Count | QueryOutput::CountServices => Some(WireTerminal::Count),
        QueryOutput::Exists => Some(WireTerminal::Exists),
    };
    let prepared = permit.answers(limits).compile(&query).map_err(invalid)?;
    Ok(Arc::new(move |snap| {
        let rows = snap.rows.as_slice();
        let response = if tracing::enabled!(target: "linqr", tracing::Level::WARN) {
            let monitor = linqr_tracing::TracingMonitor::new(T::SOURCE.as_str())
                .with_error_kinds_only(true)
                .monitor();
            rows.observe(monitor)
                .ask(&prepared)
                .map(|(response, _)| response)
        } else {
            rows.ask(&prepared)
        }
        .map_err(|e| QueryError::Eval(e.to_string()))?;
        let value = match response {
            WireResponse::Rows(rows) | WireResponse::Groups(rows) => Value::Array(rows),
            WireResponse::Page(page) => {
                serde_json::to_value(page).map_err(|e| QueryError::Eval(e.to_string()))?
            }
            WireResponse::Summary(summary) => Value::Object(summary),
            WireResponse::Count(n) => n.into(),
            WireResponse::Exists(b) => b.into(),
        };
        Ok(Answer {
            value,
            coverage: snap.coverage.clone(),
            revision: snap.revision,
        })
    }))
}

/// Wrapper for `Changes` equality: suppress notifications when `(value, coverage)`
/// is identical even if `revision` advanced due to unrelated rows.
#[derive(Clone, Debug)]
struct VisibleAnswer(Answer<Value>);

impl PartialEq for VisibleAnswer {
    fn eq(&self, other: &Self) -> bool {
        self.0.value == other.0.value && self.0.coverage == other.0.coverage
    }
}

fn stream_with_changes<T: Send + Sync + 'static>(
    mut rx: watch::Receiver<Arc<TableSnapshot<T>>>,
    eval: SnapshotEval<T>,
) -> AnswerStream {
    rx.mark_changed();
    let raw = stream::unfold((rx, eval), |(mut rx, eval)| async move {
        rx.changed().await.ok()?;
        let snap = rx.borrow_and_update().clone();
        let item = eval(&snap).map(VisibleAnswer).map_err(|e| e.to_string());
        Some((item, (rx, eval)))
    });
    Box::pin(Changes::new(raw).map(|res| res.map(|v| v.0).map_err(QueryError::Eval)))
}
