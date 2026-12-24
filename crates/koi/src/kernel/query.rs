use crate::kernel::grant::CallerContext;
use crate::kernel::store::{FactStore, Table, TableSnapshot};
use futures_util::{Stream, StreamExt, stream};
use koi_wire::ObservationState;
use koi_wire::{
    Answer, Coverage, EndpointRow, ExplainStep, Explanation, QueryOutput, QueryRequest, Source,
    StepStatus,
};
use linqr::prelude::*;
use linqr_stream::Changes;
use linqr_wire::{WireLimits, WireQuery};
use serde_json::Value;
use std::pin::Pin;
use std::sync::Arc;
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
    clock: Arc<dyn super::clock::Clock>,
    store: Arc<FactStore>,
}

impl QueryEngine {
    pub fn new(store: Arc<FactStore>) -> Self {
        Self::with_clock(store, Arc::new(super::clock::SystemClock))
    }

    pub(super) fn with_clock(store: Arc<FactStore>, clock: Arc<dyn super::clock::Clock>) -> Self {
        Self { store, clock }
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
        let sealed = seal_query(caller, req);
        match req.source {
            Source::Services => eval_snapshot(&self.store.services.snapshot(), &sealed, req.output),
            Source::Endpoints => {
                eval_endpoints_snapshot(&self.store.endpoints.snapshot(), &sealed, req.output)
            }
            Source::Evidence => eval_snapshot(&self.store.evidence.snapshot(), &sealed, req.output),
            Source::Offers => eval_snapshot(&self.store.offers.snapshot(), &sealed, req.output),
            Source::MdnsRecords => {
                eval_snapshot(&self.store.mdns_records.snapshot(), &sealed, req.output)
            }
            Source::DnsRecords => {
                eval_snapshot(&self.store.dns_records.snapshot(), &sealed, req.output)
            }
            Source::Machines => eval_snapshot(&self.store.machines.snapshot(), &sealed, req.output),
            Source::Links => eval_snapshot(&self.store.links.snapshot(), &sealed, req.output),
            Source::Knocks => eval_snapshot(&self.store.knocks.snapshot(), &sealed, req.output),
            Source::UdpBindings => {
                eval_snapshot(&self.store.udp_bindings.snapshot(), &sealed, req.output)
            }
            Source::Attention => {
                eval_snapshot(&self.store.attention.snapshot(), &sealed, req.output)
            }
            Source::Views => eval_snapshot(&self.store.views.snapshot(), &sealed, req.output),
        }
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
        let sealed = seal_query(caller, req);
        let output = req.output;
        match req.source {
            Source::Services => watch_table(&self.store.services, sealed, output),
            Source::Endpoints => watch_endpoints_table(&self.store.endpoints, sealed, output),
            Source::Evidence => watch_table(&self.store.evidence, sealed, output),
            Source::Offers => watch_table(&self.store.offers, sealed, output),
            Source::MdnsRecords => watch_table(&self.store.mdns_records, sealed, output),
            Source::DnsRecords => watch_table(&self.store.dns_records, sealed, output),
            Source::Machines => watch_table(&self.store.machines, sealed, output),
            Source::Links => watch_table(&self.store.links, sealed, output),
            Source::Knocks => watch_table(&self.store.knocks, sealed, output),
            Source::UdpBindings => watch_table(&self.store.udp_bindings, sealed, output),
            Source::Attention => watch_table(&self.store.attention, sealed, output),
            Source::Views => watch_table(&self.store.views, sealed, output),
        }
    }

    /// Standing internal typed `linqr` demand query for providers:
    /// *"Which active offers currently require host-side HTTP or TCP probing?"*
    pub fn watch_probe_targets(
        &self,
    ) -> Pin<Box<dyn Stream<Item = Vec<koi_wire::OfferRow>> + Send>> {
        let question = koi_wire::OfferRow::plan()
            .query(|o| o.readiness_mode == "http" || o.readiness_mode == "tcp")
            .all();
        self.watch_offer_demand(question)
    }

    /// Standing internal typed `linqr` demand query for mDNS & DNS providers:
    /// *"Which active offers should be published to LAN discovery or local DNS?"*
    pub fn watch_published_offers(
        &self,
    ) -> Pin<Box<dyn Stream<Item = Vec<koi_wire::OfferRow>> + Send>> {
        let question = koi_wire::OfferRow::plan()
            .query(|o| o.exposure == "lan_discoverable" || o.exposure == "mesh_https")
            .all();
        self.watch_offer_demand(question)
    }

    fn watch_offer_demand<K>(
        &self,
        question: linqr::Question<koi_wire::OfferRow, K>,
    ) -> Pin<Box<dyn Stream<Item = Vec<koi_wire::OfferRow>> + Send>>
    where
        K: Send + Sync + 'static,
        for<'s> &'s linqr::Question<koi_wire::OfferRow, K>: linqr::ExecSync<
                &'s [koi_wire::OfferRow],
                Output = Vec<&'s koi_wire::OfferRow>,
                Error = linqr::EvalError,
            >,
    {
        let mut rx = self.store.offers.subscribe();
        rx.mark_changed();
        let raw = stream::unfold((rx, question), |(mut rx, question)| async move {
            rx.changed().await.ok()?;
            let snap = rx.borrow_and_update().clone();
            let targets = snap
                .rows
                .as_slice()
                .ask(&question)
                .run()
                .map(|rows| rows.into_iter().cloned().collect::<Vec<_>>());
            Some((targets, (rx, question)))
        });
        Box::pin(successful_demand(raw))
    }

    // A selected route must never fall through to a sibling or to a display
    // name that happens to equal an endpoint ID.
    pub(crate) fn explain_selected_endpoint(
        &self,
        caller: &CallerContext,
        service_id: &str,
        endpoint_id: &str,
    ) -> Option<Explanation> {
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
                        "Ambiguous target `{target}`: {} visible services share this name — specify an exact service_id or endpoint_id.",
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

fn successful_demand<T: Clone + PartialEq, E: std::fmt::Display>(
    raw: impl Stream<Item = Result<T, E>>,
) -> impl Stream<Item = T> {
    // Drop evaluation failures before distinct-until-changed so a retry
    // cannot transiently withdraw every published or probed offer.
    let valid = raw.filter_map(|result| {
        std::future::ready(match result {
            Ok(value) => Some(Ok::<_, std::convert::Infallible>(value)),
            Err(error) => {
                tracing::warn!(%error,"retaining previous offer demand");
                None
            }
        })
    });
    Changes::new(valid).map(|result| match result {
        Ok(v) => v,
        Err(e) => match e {},
    })
}

#[tokio::test]
async fn failed_evaluation_does_not_withdraw_demand_or_duplicate_recovery() {
    let input = stream::iter([
        Err("initial"),
        Ok(vec![1]),
        Err("bad"),
        Ok(vec![1]),
        Ok(vec![]),
    ]);
    assert_eq!(
        successful_demand(input).collect::<Vec<_>>().await,
        vec![vec![1], vec![]]
    );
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
        b.observed_at_ms
            .cmp(&a.observed_at_ms)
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
            "Not ready at {} (condition: stale — provider coverage unavailable)",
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
        "Not ready (condition: stale — provider coverage unavailable)".to_owned()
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
    if req.query.cursor.is_some() {
        return Err(QueryError::Invalid(
            "cursor pagination is not supported on live tables".into(),
        ));
    }
    if req.output != QueryOutput::Rows
        && (req.query.select.is_some()
            || req.query.skip.is_some()
            || req.query.take.is_some()
            || !req.query.order_by.is_empty())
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

fn seal_query(caller: &CallerContext, req: &QueryRequest) -> WireQuery {
    let mut query = req.query.clone();
    query.filter = caller.seal_filter(req.source, query.filter.take());
    query
}

fn eval_snapshot<T: Queryable + Send + Sync + 'static>(
    snap: &TableSnapshot<T>,
    query: &WireQuery,
    output: QueryOutput,
) -> Result<Answer<Value>, QueryError> {
    let value = match output {
        QueryOutput::Rows => {
            let plan = query
                .compile_scalar_plan::<T>(None, QUERY_LIMITS)
                .map_err(|e| QueryError::Invalid(e.to_string()))?;
            let rows = plan
                .bind(snap.rows.as_slice())
                .map_err(|e| QueryError::Eval(e.to_string()))?
                .run()
                .map_err(|e| QueryError::Eval(e.to_string()))?;
            Value::Array(rows)
        }
        QueryOutput::Exists => {
            let filter = query
                .compile_filter::<T>(None)
                .map_err(|e| QueryError::Invalid(e.to_string()))?;
            let exists = filter
                .bind(snap.rows.as_slice())
                .exists()
                .run()
                .map_err(|e| QueryError::Eval(e.to_string()))?;
            Value::Bool(exists)
        }
        QueryOutput::Count | QueryOutput::CountServices => {
            let filter = query
                .compile_filter::<T>(None)
                .map_err(|e| QueryError::Invalid(e.to_string()))?;
            let count = filter
                .bind(snap.rows.as_slice())
                .count()
                .run()
                .map_err(|e| QueryError::Eval(e.to_string()))?;
            Value::from(count)
        }
    };
    Ok(Answer {
        value,
        coverage: snap.coverage.clone(),
        revision: snap.revision,
    })
}

fn eval_endpoints_snapshot(
    snap: &TableSnapshot<EndpointRow>,
    query: &WireQuery,
    output: QueryOutput,
) -> Result<Answer<Value>, QueryError> {
    if output == QueryOutput::CountServices {
        let filter = query
            .compile_filter::<EndpointRow>(None)
            .map_err(|e| QueryError::Invalid(e.to_string()))?;
        let count = filter
            .bind(&snap.rows)
            .select(|e| e.service_id)
            .distinct()
            .count()
            .run()
            .map_err(|e| QueryError::Eval(e.to_string()))?;
        return Ok(Answer {
            value: Value::from(count),
            coverage: snap.coverage.clone(),
            revision: snap.revision,
        });
    }
    eval_snapshot(snap, query, output)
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

fn watch_table<T: Queryable + Clone + PartialEq + Send + Sync + 'static>(
    table: &Table<T>,
    query: WireQuery,
    output: QueryOutput,
) -> Result<AnswerStream, QueryError> {
    // Compile once up front so invalid queries fail immediately before streaming.
    let eval: SnapshotEval<T> = match output {
        QueryOutput::Rows => {
            let plan = query
                .compile_scalar_plan::<T>(None, QUERY_LIMITS)
                .map_err(|e| QueryError::Invalid(e.to_string()))?;
            Arc::new(move |snap| {
                let rows = plan
                    .bind(snap.rows.as_slice())
                    .map_err(|e| QueryError::Eval(e.to_string()))?
                    .run()
                    .map_err(|e| QueryError::Eval(e.to_string()))?;
                Ok(Answer {
                    value: Value::Array(rows),
                    coverage: snap.coverage.clone(),
                    revision: snap.revision,
                })
            })
        }
        QueryOutput::Exists => {
            let filter = query
                .compile_filter::<T>(None)
                .map_err(|e| QueryError::Invalid(e.to_string()))?;
            Arc::new(move |snap| {
                let exists = filter
                    .bind(snap.rows.as_slice())
                    .exists()
                    .run()
                    .map_err(|e| QueryError::Eval(e.to_string()))?;
                Ok(Answer {
                    value: Value::Bool(exists),
                    coverage: snap.coverage.clone(),
                    revision: snap.revision,
                })
            })
        }
        QueryOutput::Count | QueryOutput::CountServices => {
            let filter = query
                .compile_filter::<T>(None)
                .map_err(|e| QueryError::Invalid(e.to_string()))?;
            Arc::new(move |snap| {
                let count = filter
                    .bind(snap.rows.as_slice())
                    .count()
                    .run()
                    .map_err(|e| QueryError::Eval(e.to_string()))?;
                Ok(Answer {
                    value: Value::from(count),
                    coverage: snap.coverage.clone(),
                    revision: snap.revision,
                })
            })
        }
    };

    Ok(stream_with_changes(table.subscribe(), eval))
}

fn watch_endpoints_table(
    table: &Table<EndpointRow>,
    query: WireQuery,
    output: QueryOutput,
) -> Result<AnswerStream, QueryError> {
    if output == QueryOutput::CountServices {
        let filter = query
            .compile_filter::<EndpointRow>(None)
            .map_err(|e| QueryError::Invalid(e.to_string()))?;
        let eval: SnapshotEval<EndpointRow> = Arc::new(move |snap| {
            let count = filter
                .bind(snap.rows.as_slice())
                .select(|e| e.service_id)
                .distinct()
                .count()
                .run()
                .map_err(|e| QueryError::Eval(e.to_string()))?;
            Ok(Answer {
                value: Value::from(count),
                coverage: snap.coverage.clone(),
                revision: snap.revision,
            })
        });
        return Ok(stream_with_changes(table.subscribe(), eval));
    }
    watch_table(table, query, output)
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
