pub mod activity;
pub mod clock;
pub mod grant;
pub mod intent;
pub mod query;
pub mod store;

use activity::ActivityHub;
use clock::{Clock, SystemClock};
use grant::CallerContext;
use intent::IntentLedger;
use koi_wire::{
    ActivityEvent, Answer, DaemonStatus, Explanation, OwnerCoverageUpdate, QueryRequest,
    ReadinessReport, ReplaceOffersRequest, StreamEvent,
};
use query::{AnswerStream, QueryEngine, QueryError};
use serde_json::Value;
use std::pin::Pin;
use std::sync::Arc;
use store::FactStore;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KernelError {
    #[error(transparent)]
    Query(#[from] QueryError),
    #[error("forbidden: {0}")]
    Forbidden(String),
}

/// The central reactive spine of Koi's DDD monolith.
///
/// Owns all revisioned warm facts, the universal Offer/Intent ledger, the
/// bounded activity stream, and the `linqr` query/watch/explain engine.
pub struct Kernel {
    started_at_ms: u64,
    clock: Arc<dyn Clock>,
    store: Arc<FactStore>,
    activity: Arc<ActivityHub>,
    intent: Arc<IntentLedger>,
    query: QueryEngine,
}

impl Kernel {
    pub fn new() -> Arc<Self> {
        Self::with_clock(Arc::new(SystemClock))
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Arc<Self> {
        let started_at_ms = clock.now_ms();
        let store = Arc::new(FactStore::new());
        let activity = Arc::new(ActivityHub::new());
        let intent = Arc::new(IntentLedger::new(
            Arc::clone(&store),
            Arc::clone(&activity),
            Arc::clone(&clock),
        ));
        let query = QueryEngine::new(Arc::clone(&store));
        Arc::new(Self {
            started_at_ms,
            clock,
            store,
            activity,
            intent,
            query,
        })
    }

    pub fn status(&self) -> DaemonStatus {
        DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            api_version: koi_wire::API_VERSION.to_owned(),
            revision: self.store.revision(),
            uptime_ms: self.clock.now_ms().saturating_sub(self.started_at_ms),
            attention_count: self.store.attention.snapshot().rows.len(),
            counts: self.store.counts(),
        }
    }

    pub fn ask(
        &self,
        caller: &CallerContext,
        req: &QueryRequest,
    ) -> Result<Answer<Value>, KernelError> {
        Ok(self.query.ask(caller, req)?)
    }

    pub fn watch(
        &self,
        caller: &CallerContext,
        req: &QueryRequest,
    ) -> Result<AnswerStream, KernelError> {
        Ok(self.query.watch(caller, req)?)
    }

    pub fn explain(&self, caller: &CallerContext, target: &str) -> Explanation {
        self.query.explain(caller, target)
    }

    pub fn replace_offers(
        &self,
        caller: &CallerContext,
        req: ReplaceOffersRequest,
    ) -> Result<u64, KernelError> {
        if !caller.can_mutate_owner(&req.owner) {
            return Err(KernelError::Forbidden(format!(
                "caller `{}` cannot mutate offers for owner `{}`",
                caller.principal, req.owner
            )));
        }
        Ok(self.intent.replace_offers(&req.owner, req.offers))
    }

    pub fn set_owner_coverage(
        &self,
        caller: &CallerContext,
        update: OwnerCoverageUpdate,
    ) -> Result<u64, KernelError> {
        if !caller.can_mutate_owner(&update.owner) {
            return Err(KernelError::Forbidden(format!(
                "caller `{}` cannot update coverage for owner `{}`",
                caller.principal, update.owner
            )));
        }
        Ok(self
            .intent
            .set_owner_coverage(&update.owner, update.coverage))
    }

    pub fn report_readiness(
        &self,
        caller: &CallerContext,
        report: ReadinessReport,
    ) -> Result<u64, KernelError> {
        if !caller.can_report_evidence() {
            return Err(KernelError::Forbidden(format!(
                "caller `{}` cannot report readiness evidence",
                caller.principal
            )));
        }
        Ok(self.intent.report_readiness(report))
    }

    pub fn tick(&self) -> bool {
        self.intent.tick()
    }

    pub fn watch_probe_targets(
        &self,
    ) -> Pin<Box<dyn futures_util::Stream<Item = Vec<koi_wire::OfferRow>> + Send>> {
        self.query.watch_probe_targets()
    }

    pub fn watch_published_offers(
        &self,
    ) -> Pin<Box<dyn futures_util::Stream<Item = Vec<koi_wire::OfferRow>> + Send>> {
        self.query.watch_published_offers()
    }

    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn record_activity(
        &self,
        kind: impl Into<String>,
        subject: impl Into<String>,
        summary: impl Into<String>,
    ) {
        self.activity
            .record(self.clock.now_ms(), kind, subject, summary);
    }

    pub fn subscribe_activity(
        &self,
    ) -> Pin<Box<dyn futures_util::Stream<Item = StreamEvent<ActivityEvent>> + Send>> {
        self.activity.subscribe()
    }

    pub fn recent_activity(&self) -> Vec<ActivityEvent> {
        self.activity.recent()
    }

    pub fn store(&self) -> &Arc<FactStore> {
        &self.store
    }
}
