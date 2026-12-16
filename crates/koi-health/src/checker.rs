use std::sync::Arc;

use chrono::{DateTime, Utc};
use koi_common::status::wait_until;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::service::{run_check, ServiceCheckOutcome, ServiceStatus};
use crate::state::HealthCheckConfig;
use crate::HealthCore;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ServiceCheckState {
    pub status: ServiceStatus,
    pub last_checked: Option<DateTime<Utc>>,
    pub last_ok: Option<DateTime<Utc>>,
    pub message: Option<String>,
}

impl Default for ServiceCheckState {
    fn default() -> Self {
        Self {
            status: ServiceStatus::Unknown,
            last_checked: None,
            last_ok: None,
            message: None,
        }
    }
}

/// Versioned read ticket for one probe.
///
/// Network work happens without the Health model lock. The ticket carries both
/// the check generation and the exact state observed while scheduling so the
/// result can be accepted with compare-and-swap semantics later.
#[derive(Debug, Clone)]
pub(crate) struct ProbeTicket {
    pub check: HealthCheckConfig,
    pub generation: u64,
    pub baseline: Option<ServiceCheckState>,
}

#[derive(Debug)]
pub(crate) struct ProbeResult {
    pub ticket: ProbeTicket,
    pub outcome: ServiceCheckOutcome,
    pub completed_at: DateTime<Utc>,
}

pub(crate) async fn run_checks_loop(core: Arc<HealthCore>, cancel: CancellationToken) {
    let mut status = core.watch_status();
    loop {
        let now = Utc::now();
        let deadline = status
            .borrow_and_update()
            .services
            .iter()
            .map(|check| check.next_check_at().unwrap_or(now))
            .min();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            changed = status.changed() => if changed.is_err() { break; },
            _ = wait_until(deadline) => {
                if !run_checks_once(&core).await {
                    // A panicking probe has no completion timestamp. Avoid an
                    // immediate retry loop even if its ticket is still due.
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    }
}

pub(crate) async fn run_checks_once(core: &HealthCore) -> bool {
    let tickets = core.prepare_probe_tickets().await;
    if tickets.is_empty() {
        return true;
    }

    // Probes remain concurrent and carry no model guard across network I/O.
    // Acceptance below is one short Health-owned transaction.
    let client = core.http_client().clone();
    let mut probes = JoinSet::new();
    for ticket in tickets {
        let client = client.clone();
        probes.spawn(async move {
            let outcome = run_check(&ticket.check, &client).await;
            ProbeResult {
                ticket,
                outcome,
                completed_at: Utc::now(),
            }
        });
    }

    let expected = probes.len();
    let mut results = Vec::new();
    while let Some(joined) = probes.join_next().await {
        match joined {
            Ok(result) => results.push(result),
            Err(error) => tracing::warn!(%error, "health check probe task failed"),
        }
    }
    let complete = results.len() == expected;
    core.accept_probe_results(results).await;
    complete
}

pub(crate) fn is_due(check: &HealthCheckConfig, state: Option<&ServiceCheckState>) -> bool {
    let Some(last) = state.and_then(|state| state.last_checked) else {
        return true;
    };
    next_check_at(last, check.interval_secs) <= Utc::now()
}

pub(crate) fn next_check_at(last: DateTime<Utc>, interval_secs: u64) -> DateTime<Utc> {
    i64::try_from(interval_secs)
        .ok()
        .and_then(chrono::TimeDelta::try_seconds)
        .and_then(|interval| last.checked_add_signed(interval))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}
