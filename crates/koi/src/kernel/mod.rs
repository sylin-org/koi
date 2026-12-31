use crate::kernel::sync::MutexRecoverExt;
pub mod activity;
pub mod clock;
pub mod codec;
pub(crate) mod discovery;
pub mod grant;
pub mod intent;
pub(crate) mod lan;
pub(crate) mod machine;
pub use lan::{Link as LanLink, OnboardingMode};
pub mod metrics;
pub mod persist;
pub mod query;
pub mod store;
pub mod sync;
pub mod workload_tokens;

use activity::ActivityHub;
use clock::{Clock, SystemClock};
use grant::CallerContext;
use intent::IntentLedger;
use koi_wire::{
    ActivityEvent, Answer, Coverage, DaemonStatus, Explanation, OwnerCoverageUpdate, QueryRequest,
    ReadinessReport, ReplaceOffersRequest, SavedViewRow, StreamEvent,
};
use persist::{PersistError, StateDir};
use query::{AnswerStream, QueryEngine, QueryError};
use serde_json::Value;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use store::FactStore;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KernelError {
    #[error(transparent)]
    Query(#[from] QueryError),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("invalid observation: {0}")]
    InvalidObservation(String),
    #[error("capacity exceeded: {0}")]
    Capacity(String),
    #[error("persistence error: {0}")]
    Persist(#[from] PersistError),
}

/// The central reactive spine of Koi's DDD monolith.
///
/// Owns all revisioned warm facts, the universal Offer/Intent ledger, the
/// bounded activity stream, and the `linqr` query/watch/explain engine.
pub struct Kernel {
    instance_id: String,
    started_at_ms: u64,
    clock: Arc<dyn Clock>,
    store: Arc<FactStore>,
    state_dir: Mutex<Option<Arc<StateDir>>>,
    pub workload_tokens: workload_tokens::WorkloadTokens,
    activity: Arc<ActivityHub>,
    intent: Arc<IntentLedger>,
    metrics: Arc<metrics::DaemonMetrics>,
    query: QueryEngine,
    machine: std::sync::OnceLock<machine::Model>,
    lan: std::sync::OnceLock<lan::Subscription>,
    lan_refresh: Arc<tokio::sync::Notify>,
}

impl Kernel {
    pub fn new() -> Arc<Self> {
        Self::with_clock(Arc::new(SystemClock))
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Arc<Self> {
        let started_at_ms = clock.elapsed_ms();
        let store = Arc::new(FactStore::new());
        let activity = Arc::new(ActivityHub::new());
        let metrics = Arc::new(metrics::DaemonMetrics::default());
        let intent = Arc::new(IntentLedger::with_metrics(
            metrics.clone(),
            Arc::clone(&store),
            Arc::clone(&activity),
            Arc::clone(&clock),
        ));
        let query = QueryEngine::with_clock(Arc::clone(&store), Arc::clone(&clock));
        Arc::new(Self {
            instance_id: format!("{:032x}", rand::random::<u128>()),
            started_at_ms,
            clock,
            store,
            state_dir: Mutex::new(None),
            workload_tokens: Default::default(),
            activity,
            intent,
            metrics,
            query,
            machine: Default::default(),
            lan: Default::default(),
            lan_refresh: Default::default(),
        })
    }

    /// Attaches a durable `StateDir` and immediately restores any saved `linqr` views.
    pub fn attach_state_dir(&self, dir: Arc<StateDir>) -> Result<(), KernelError> {
        let mut dir_guard = self.state_dir.lock_or_recover();
        if dir_guard.is_some() || !self.store.views.snapshot().rows.is_empty() {
            return Err(KernelError::InvalidObservation(
                "cannot attach over a live view store".into(),
            ));
        }
        let views = dir.load_views()?;
        let mut ids = std::collections::BTreeSet::new();
        if views.iter().any(|v| !ids.insert(&v.view_id)) {
            return Err(PersistError::Corrupt("duplicate saved view ID".into()).into());
        }
        self.workload_tokens.attach(dir.clone())?;
        if !views.is_empty() {
            self.store.views.publish_if_changed(
                views,
                Coverage::Available,
                self.store.global_rev_counter(),
            );
        }
        *dir_guard = Some(dir);
        Ok(())
    }

    /// Persists and publishes a saved portable `linqr` view.
    ///
    /// Transactional & serialized: holds the state-directory mutation lock across
    /// candidate staging, `views.json` persistence, and table publication so concurrent
    /// saves never overwrite each other and failed writes leave state unchanged.
    pub fn put_saved_view(
        &self,
        caller: &CallerContext,
        view: SavedViewRow,
    ) -> Result<u64, KernelError> {
        if caller.role() != grant::Role::Operator {
            return Err(KernelError::Forbidden(
                "only an operator may save views".into(),
            ));
        }
        let dir_guard = self.state_dir.lock_or_recover();
        let mut views = self.store.views.snapshot().rows.clone();
        views.retain(|v| v.view_id != view.view_id);
        views.push(view);
        views.sort_by(|a, b| a.view_id.cmp(&b.view_id));
        if let Some(dir) = dir_guard.as_ref() {
            dir.replace_rows(
                persist::VIEWS_FILENAME,
                persist::VIEWS_SCHEMA_VERSION,
                &self.store.views.snapshot().rows,
                &views,
            )?;
        }
        self.store.views.publish_if_changed(
            views,
            Coverage::Available,
            self.store.global_rev_counter(),
        );
        Ok(self.store.revision())
    }

    /// Deletes a saved portable `linqr` view by ID.
    ///
    /// Transactional & serialized under the state-directory mutation lock.
    pub fn delete_saved_view(
        &self,
        caller: &CallerContext,
        view_id: &str,
    ) -> Result<u64, KernelError> {
        if caller.role() != grant::Role::Operator {
            return Err(KernelError::Forbidden(
                "only an operator may delete views".into(),
            ));
        }
        let dir_guard = self.state_dir.lock_or_recover();
        let mut views = self.store.views.snapshot().rows.clone();
        let before = views.len();
        views.retain(|v| v.view_id != view_id);
        if views.len() != before {
            if let Some(dir) = dir_guard.as_ref() {
                dir.replace_rows(
                    persist::VIEWS_FILENAME,
                    persist::VIEWS_SCHEMA_VERSION,
                    &self.store.views.snapshot().rows,
                    &views,
                )?;
            }
            self.store.views.publish_if_changed(
                views,
                Coverage::Available,
                self.store.global_rev_counter(),
            );
        }
        Ok(self.store.revision())
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn status(&self) -> DaemonStatus {
        DaemonStatus {
            key_sealing: Some(
                if self
                    .state_dir
                    .lock_or_recover()
                    .as_ref()
                    .is_some_and(|d| d.sealing_enabled())
                {
                    koi_wire::KeySealing::Sealed
                } else {
                    koi_wire::KeySealing::FilesystemOnly
                },
            ),
            instance_id: self.instance_id.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            build: Some(koi_wire::BuildInfo {
                git_revision: option_env!("KOI_GIT_REVISION").map(str::to_owned),
                modified: option_env!("KOI_BUILD_MODIFIED").map(|v| v == "true"),
                target: env!("KOI_BUILD_TARGET").to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
            }),
            api_version: koi_wire::API_VERSION.to_owned(),
            revision: self.store.revision(),
            uptime_ms: self.clock.elapsed_ms().saturating_sub(self.started_at_ms),
            attention_count: self.store.attention.snapshot().rows.len(),
            counts: self.store.counts(),
            counters: Some(self.metrics.snapshot()),
        }
    }

    /// Returns the process-local operational health counters.
    pub fn metrics(&self) -> &Arc<metrics::DaemonMetrics> {
        &self.metrics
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

    pub(crate) fn watch_ui(
        &self,
        caller: &CallerContext,
        source: koi_wire::Source,
    ) -> Result<query::UiStream, KernelError> {
        Ok(self.query.watch_ui(caller, source)?)
    }

    pub fn watch_keyed(
        &self,
        caller: &CallerContext,
        req: &QueryRequest,
    ) -> Result<query::KeyedStream, KernelError> {
        Ok(self.query.watch_keyed(caller, req)?)
    }

    pub fn explain(&self, caller: &CallerContext, target: &str) -> Explanation {
        self.query.explain(caller, target)
    }

    pub(crate) fn explain_selected_endpoint(
        &self,
        caller: &CallerContext,
        service_id: &str,
        endpoint_id: &str,
    ) -> Option<Explanation> {
        self.query
            .explain_selected_endpoint(caller, service_id, endpoint_id)
    }

    pub fn replace_offers(
        &self,
        caller: &CallerContext,
        req: ReplaceOffersRequest,
    ) -> Result<u64, KernelError> {
        self.replace_observation(caller, req, Coverage::Available)
    }
    /// Commit inventory and its completeness in the same publication turn.
    pub(crate) fn replace_observation(
        &self,
        caller: &CallerContext,
        req: ReplaceOffersRequest,
        coverage: Coverage,
    ) -> Result<u64, KernelError> {
        self.commit_observation(caller, req, coverage, None)
    }

    pub fn replace_snapshot(
        &self,
        caller: &CallerContext,
        req: koi_wire::ObservationRequest,
    ) -> Result<u64, KernelError> {
        let koi_wire::ObservationRequest {
            owner,
            writer,
            offers,
            reports,
        } = req;
        self.commit_observation(
            caller,
            ReplaceOffersRequest { owner, offers },
            Coverage::Available,
            Some((writer, reports)),
        )
    }

    fn commit_observation(
        &self,
        caller: &CallerContext,
        req: ReplaceOffersRequest,
        coverage: Coverage,
        snapshot: Option<(String, Vec<ReadinessReport>)>,
    ) -> Result<u64, KernelError> {
        if !caller.can_mutate_owner(&req.owner)
            || (caller.role() == grant::Role::Workload
                && req.offers.iter().any(|offer| {
                    caller
                        .network_scope()
                        .is_some_and(|scope| scope != offer.network_scope)
                        || offer.origin.eq_ignore_ascii_case("mdns")
                        || !offer.address.parse().is_ok_and(lan::usable_address)
                }))
        {
            return Err(KernelError::Forbidden(format!(
                "caller `{}` cannot mutate offers for owner `{}`",
                caller.principal(),
                req.owner
            )));
        }
        let operator = caller.role() == grant::Role::Operator;
        if let Some((writer, reports)) = snapshot {
            return self.intent.publish_snapshot(
                &req.owner,
                req.offers,
                operator,
                coverage,
                Some((caller, writer, reports)),
            );
        }
        if coverage == Coverage::Available {
            self.intent.publish(&req.owner, req.offers, operator)
        } else {
            self.intent
                .publish_observed(&req.owner, req.offers, operator, coverage)
        }
    }

    pub(crate) fn operator_published(&self, owner: &str) -> bool {
        self.intent.operator_published(owner)
    }

    pub fn set_owner_coverage(
        &self,
        caller: &CallerContext,
        update: OwnerCoverageUpdate,
    ) -> Result<u64, KernelError> {
        self.set_writer_coverage(caller, update, None)
    }

    pub(crate) fn set_writer_coverage(
        &self,
        caller: &CallerContext,
        update: OwnerCoverageUpdate,
        writer: Option<&str>,
    ) -> Result<u64, KernelError> {
        if !caller.can_mutate_owner(&update.owner) {
            return Err(KernelError::Forbidden(format!(
                "caller `{}` cannot update coverage for owner `{}`",
                caller.principal(),
                update.owner
            )));
        }
        self.intent
            .set_writer_coverage(&update.owner, update.coverage, writer)
    }

    pub fn report_readiness(
        &self,
        caller: &CallerContext,
        report: ReadinessReport,
    ) -> Result<u64, KernelError> {
        self.report_readiness_batch(caller, vec![report])
    }

    pub fn report_readiness_batch(
        &self,
        caller: &CallerContext,
        reports: Vec<ReadinessReport>,
    ) -> Result<u64, KernelError> {
        self.intent.report_readiness_batch(caller, reports)
    }

    pub(crate) fn set_probe_grace(&self, grace: std::time::Duration) {
        self.intent.set_probe_grace(grace);
    }
    pub fn next_expiry_ms(&self) -> Option<u64> {
        self.intent.next_expiry_ms()
    }

    pub(crate) async fn sleep_until_ms(&self, deadline: Option<u64>) {
        let Some(deadline) = deadline else {
            return std::future::pending().await;
        };
        let delay = std::time::Duration::from_millis(deadline.saturating_sub(self.elapsed_ms()));
        if delay.is_zero() {
            return;
        }
        match tokio::time::Instant::now().checked_add(delay) {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// Single consumer. Notify retains a permit across the snapshot-to-wait gap.
    pub async fn wait_for_expiry(&self) {
        let mut clock = self.clock_changes();
        loop {
            let next = self.next_expiry_ms();
            if next.is_some_and(|t| t <= self.elapsed_ms()) {
                return;
            }
            tokio::select! {
                _=self.intent.expiry_changed.notified()=>{},
                _=clock.next()=>{},
                _=self.sleep_until_ms(next)=>{},
            }
        }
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

    pub(crate) fn clock_changes(&self) -> clock::ClockChanges {
        clock::ClockChanges(self.clock.changes())
    }

    pub(crate) fn state_dir(&self) -> Option<Arc<StateDir>> {
        self.state_dir.lock_or_recover().clone()
    }
    pub(crate) fn elapsed_ms(&self) -> u64 {
        self.clock.elapsed_ms()
    }
    pub(crate) fn resumes(&self) -> clock::ClockChanges {
        clock::ClockChanges(self.clock.resumes())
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
