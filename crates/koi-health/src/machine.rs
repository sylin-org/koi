use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use koi_common::integration::{CertmeshRosterSnapshot, DnsProbe};

use crate::service::ServiceStatus;

const CERT_EXPIRY_WARN_DAYS: i64 = 7;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct MachineHealth {
    pub hostname: String,
    pub status: ServiceStatus,
    pub last_seen: Option<DateTime<Utc>>,
    pub sources: Vec<String>,
    pub cert_expires: Option<DateTime<Utc>>,
    pub dns_resolves: Option<bool>,
    pub warnings: Vec<String>,
}

pub fn collect_machine_health(
    mdns_snapshot: &HashMap<String, DateTime<Utc>>,
    dns: Option<&Arc<dyn DnsProbe>>,
    certmesh: Option<&CertmeshRosterSnapshot>,
    threshold: Duration,
    observed_utc: DateTime<Utc>,
) -> (Vec<MachineHealth>, Option<DateTime<Utc>>) {
    let roster_members = certmesh
        .map(|snapshot| snapshot.active_members.as_slice())
        .unwrap_or_default();

    let mut hostnames: HashSet<String> =
        roster_members.iter().map(|m| m.hostname.clone()).collect();
    hostnames.extend(mdns_snapshot.keys().cloned());

    let mut machines = Vec::new();
    let mut deadline = None;
    let mut schedule = |at| {
        if at > observed_utc && deadline.is_none_or(|current| at < current) {
            deadline = Some(at);
        }
    };
    for hostname in hostnames {
        let member = roster_members.iter().find(|m| m.hostname == hostname);
        let cert_last_seen = member.and_then(|m| m.last_seen);
        let cert_expires = member.and_then(|m| m.cert_expires);

        let mut sources = Vec::new();
        let mdns_seen = mdns_snapshot.get(&hostname).copied();
        if mdns_seen.is_some() {
            sources.push("mdns".to_string());
        }
        if cert_last_seen.is_some() {
            sources.push("certmesh".to_string());
        }
        let last_seen = mdns_seen.max(cert_last_seen);

        let mut warnings = Vec::new();
        if let Some(exp) = cert_expires {
            schedule(exp - chrono::Duration::days(CERT_EXPIRY_WARN_DAYS));
            schedule(exp);
            if exp <= observed_utc {
                warnings.push("cert_expired".to_string());
            } else if exp <= observed_utc + chrono::Duration::days(CERT_EXPIRY_WARN_DAYS) {
                warnings.push("cert_expiring".to_string());
            }
        }

        let status = match last_seen {
            Some(seen) => {
                // The threshold is inclusive in whole seconds.
                let down_at = seen + chrono::Duration::seconds(threshold.as_secs() as i64 + 1);
                schedule(down_at);
                if observed_utc < down_at {
                    ServiceStatus::Up
                } else {
                    ServiceStatus::Down
                }
            }
            None => ServiceStatus::Unknown,
        };

        let dns_resolves = dns.map(|probe| probe.resolve_local(&hostname).is_some());

        machines.push(MachineHealth {
            hostname,
            status,
            last_seen,
            sources,
            cert_expires,
            dns_resolves,
            warnings,
        });
    }

    machines.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    (machines, deadline)
}
