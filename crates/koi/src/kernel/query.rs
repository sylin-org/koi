use crate::kernel::grant::CallerContext;
use crate::kernel::store::{FactStore, Table, TableSnapshot};
use futures_util::{Stream, StreamExt, stream};
use koi_wire::{
    Answer, EndpointRow, ExplainStep, Explanation, QueryOutput, QueryRequest, Source, StepStatus,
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
    store: Arc<FactStore>,
}

impl QueryEngine {
    pub fn new(store: Arc<FactStore>) -> Self {
        Self { store }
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
            let targets: Result<Vec<koi_wire::OfferRow>, ()> = Ok(snap
                .rows
                .as_slice()
                .ask(&question)
                .run()
                .map(|rows| rows.into_iter().cloned().collect())
                .unwrap_or_default());
            Some((targets, (rx, question)))
        });
        Box::pin(Changes::new(raw).map(|res| res.unwrap_or_default()))
    }

    /// Builds a plain-language causal explanation across Offer, Endpoint,
    /// Evidence, and Readiness for a service name, service ID, or endpoint ID.
    pub fn explain(&self, caller: &CallerContext, target: &str) -> Explanation {
        let services_snap = self.store.services.snapshot();
        let endpoints_snap = self.store.endpoints.snapshot();
        let evidence_snap = self.store.evidence.snapshot();
        let offers_snap = self.store.offers.snapshot();

        // Filter visible services under caller's scope. Match by service name,
        // exact service ID, or exact endpoint ID so every identifier returned by
        // `ask services`, `ask endpoints`, or `routes` works consistently.
        let matching_services: Vec<&koi_wire::ServiceRow> = services_snap
            .rows
            .iter()
            .filter(|s| {
                caller_sees_row(caller, &s.network_scope, &s.origin)
                    && (s.name.eq_ignore_ascii_case(target) || s.service_id == target)
            })
            .collect();

        let (svc, matched_endpoint_id) = if let Some(&first) = matching_services.first() {
            (first, None)
        } else if let Some(ep) = endpoints_snap.rows.iter().find(|e| {
            caller_sees_row(caller, &e.network_scope, &e.origin) && e.endpoint_id == target
        }) {
            let Some(parent) = services_snap.rows.iter().find(|s| {
                s.service_id == ep.service_id
                    && caller_sees_row(caller, &s.network_scope, &s.origin)
            }) else {
                return Explanation {
                    target: target.to_owned(),
                    found: false,
                    verdict: format!("No visible service named `{target}` is currently known."),
                    steps: vec![ExplainStep {
                        layer: "catalog".into(),
                        status: StepStatus::Unknown,
                        observer: "koi.kernel".into(),
                        detail: format!(
                            "Catalog coverage is {:?}; `{target}` does not match any visible service.",
                            services_snap.coverage
                        ),
                    }],
                    next_action: Some(
                        "Verify the workload is running with a Koi offer/label or inspect `koi ask services`."
                            .into(),
                    ),
                };
            };
            (parent, Some(ep.endpoint_id.clone()))
        } else {
            return Explanation {
                target: target.to_owned(),
                found: false,
                verdict: format!("No visible service named `{target}` is currently known."),
                steps: vec![ExplainStep {
                    layer: "catalog".into(),
                    status: StepStatus::Unknown,
                    observer: "koi.kernel".into(),
                    detail: format!(
                        "Catalog coverage is {:?}; `{target}` does not match any visible service or endpoint.",
                        services_snap.coverage
                    ),
                }],
                next_action: Some(
                    "Verify the workload is running with a Koi offer/label or inspect `koi ask services`."
                        .into(),
                ),
            };
        };

        let eps: Vec<&EndpointRow> = endpoints_snap
            .rows
            .iter()
            .filter(|e| {
                e.service_id == svc.service_id
                    && caller_sees_row(caller, &e.network_scope, &e.origin)
                    && matched_endpoint_id
                        .as_deref()
                        .is_none_or(|wanted| e.endpoint_id == wanted)
            })
            .collect();

        let mut steps = Vec::new();
        if matching_services.len() > 1 {
            let peers: Vec<String> = matching_services
                .iter()
                .map(|s| format!("{} on {} ({})", s.name, s.host, s.service_id))
                .collect();
            steps.push(ExplainStep {
                layer: "disambiguation".into(),
                status: StepStatus::Warn,
                observer: "koi.kernel".into(),
                detail: format!(
                    "{} visible services share the name `{target}`: {}. Explaining `{}`; pass a service_id or endpoint_id to target a specific instance.",
                    matching_services.len(),
                    peers.join(", "),
                    svc.service_id
                ),
            });
        }
        steps.push(ExplainStep {
            layer: "origin".into(),
            status: StepStatus::Ok,
            observer: svc.owner.clone(),
            detail: format!(
                "Service `{}` ({}) originated from {} in scope `{}`.",
                svc.name, svc.kind, svc.origin, svc.network_scope
            ),
        });

        let mut next_action = None;
        for ep in &eps {
            let locality_status = if ep.locality == "loopback" {
                if next_action.is_none() {
                    next_action = Some(
                        "Endpoint is bound to loopback only; bind on a LAN address or expose via Koi's TLS front-door to reach it from other machines."
                            .into(),
                    );
                }
                StepStatus::Warn
            } else {
                StepStatus::Ok
            };

            steps.push(ExplainStep {
                layer: "endpoint".into(),
                status: locality_status,
                observer: ep.owner.clone(),
                detail: format!(
                    "Binding {} (gen {}) is {} ({}).",
                    ep.url, ep.generation, ep.locality, ep.condition
                ),
            });

            if let Some(offer) = offers_snap
                .rows
                .iter()
                .find(|o| o.owner == ep.owner && o.generation == ep.generation && o.port == ep.port)
            {
                steps.push(ExplainStep {
                    layer: "intent".into(),
                    status: StepStatus::Ok,
                    observer: "koi.intent".into(),
                    detail: format!(
                        "Exposure `{}`, lifetime `{}`, readiness mode `{}`.",
                        offer.exposure, offer.lifetime, offer.readiness_mode
                    ),
                });
            }

            let evs: Vec<_> = evidence_snap
                .rows
                .iter()
                .filter(|ev| ev.subject_id == ep.endpoint_id && ev.generation == ep.generation)
                .collect();

            if evs.is_empty() {
                steps.push(ExplainStep {
                    layer: "readiness".into(),
                    status: StepStatus::Waiting,
                    observer: "koi.kernel".into(),
                    detail: format!(
                        "No fresh readiness evidence for generation `{}` yet; advertisement alone does not establish readiness.",
                        ep.generation
                    ),
                });
                if next_action.is_none() {
                    next_action = Some(
                        "Wait for a readiness probe/report for the current generation or check the application's health endpoint."
                            .into(),
                    );
                }
            } else {
                for ev in evs {
                    steps.push(ExplainStep {
                        layer: "readiness".into(),
                        status: if ev.ok {
                            StepStatus::Ok
                        } else {
                            StepStatus::Failed
                        },
                        observer: ev.observer.clone(),
                        detail: format!("{} check: {}", ev.kind, ev.detail),
                    });
                    if !ev.ok && next_action.is_none() {
                        next_action = Some(format!(
                            "Inspect why `{}` reported failure on {}: {}",
                            ev.observer, ep.url, ev.detail
                        ));
                    }
                }
            }
        }

        let verdict = if svc.ready {
            format!("Ready at {}", svc.primary_url)
        } else {
            format!("Not ready (condition: {})", svc.condition)
        };

        Explanation {
            target: svc.name.clone(),
            found: true,
            verdict,
            steps,
            next_action,
        }
    }
}

fn caller_sees_row(caller: &CallerContext, network_scope: &str, origin: &str) -> bool {
    if let Some(allowed) = &caller.network_scope
        && allowed != network_scope
    {
        return false;
    }
    !(caller.role == crate::kernel::grant::Role::PondReadOnly && origin != "mdns")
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
