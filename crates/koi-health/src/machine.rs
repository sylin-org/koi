use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use koi_common::integration::DnsProbe;

use crate::service::ServiceStatus;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct MachineHealth {
    pub hostname: String,
    pub status: ServiceStatus,
    pub last_seen: Option<DateTime<Utc>>,
    pub sources: Vec<String>,
    pub dns_resolves: Option<bool>,
}

pub fn collect_machine_health(
    mdns_snapshot: &HashMap<String, DateTime<Utc>>,
    dns: Option<&Arc<dyn DnsProbe>>,
    threshold: Duration,
    observed_utc: DateTime<Utc>,
) -> (Vec<MachineHealth>, Option<DateTime<Utc>>) {
    let mut machines = Vec::new();
    let mut deadline = None;
    let mut schedule = |at| {
        if at > observed_utc && deadline.is_none_or(|current| at < current) {
            deadline = Some(at);
        }
    };
    for (hostname, seen) in mdns_snapshot {
        let hostname = hostname.clone();
        let last_seen = Some(*seen);
        // The threshold is inclusive in whole seconds.
        let down_at = *seen + chrono::Duration::seconds(threshold.as_secs() as i64 + 1);
        schedule(down_at);
        let status = if observed_utc < down_at {
            ServiceStatus::Up
        } else {
            ServiceStatus::Down
        };

        let dns_resolves = dns.map(|probe| probe.resolve_local(&hostname).is_some());

        machines.push(MachineHealth {
            hostname,
            status,
            last_seen,
            sources: vec!["mdns".to_string()],
            dns_resolves,
        });
    }

    machines.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    (machines, deadline)
}
