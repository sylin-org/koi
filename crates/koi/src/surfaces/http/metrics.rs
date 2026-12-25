//! Prometheus / OpenMetrics 1.0 text exposition endpoint (`GET /metrics`).
//!
//! Exports only aggregate process-local counters and kernel fact-table counts —
//! never secrets, private keys, hostnames, or peer IP addresses.

use super::*;
use std::fmt::Write;

const OPENMETRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub(super) async fn openmetrics(State(state): State<HttpState>) -> Response {
    let status = state.kernel.status();
    let body = render_openmetrics(&status);
    (
        [
            (header::CONTENT_TYPE, OPENMETRICS_CONTENT_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// Renders a [`koi_wire::DaemonStatus`] snapshot into Prometheus / OpenMetrics text format.
pub fn render_openmetrics(status: &koi_wire::DaemonStatus) -> String {
    let mut out = String::with_capacity(1536);

    let version = escape_label(&status.version);
    let rev = escape_label(
        status
            .build
            .as_ref()
            .and_then(|b| b.git_revision.as_deref())
            .unwrap_or("unknown"),
    );
    let target = escape_label(
        status
            .build
            .as_ref()
            .map(|b| b.target.as_str())
            .unwrap_or("unknown"),
    );

    let _ = writeln!(
        out,
        "# HELP koi_build_info Build metadata for the running Koi daemon.\n\
         # TYPE koi_build_info gauge\n\
         koi_build_info{{version=\"{version}\",revision=\"{rev}\",target=\"{target}\"}} 1"
    );

    let uptime_secs = status.uptime_ms as f64 / 1000.0;
    let _ = writeln!(
        out,
        "# HELP koi_uptime_seconds Daemon process uptime in seconds.\n\
         # TYPE koi_uptime_seconds gauge\n\
         koi_uptime_seconds {uptime_secs:.3}"
    );
    let _ = writeln!(
        out,
        "# HELP koi_store_revision Current monotonic kernel store revision.\n\
         # TYPE koi_store_revision counter\n\
         koi_store_revision {}",
        status.revision
    );

    let _ = writeln!(
        out,
        "# HELP koi_table_rows Current row counts in each Koi kernel fact table.\n\
         # TYPE koi_table_rows gauge"
    );
    for (table, count) in &status.counts {
        let label = escape_label(table);
        let _ = writeln!(out, "koi_table_rows{{table=\"{label}\"}} {count}");
    }

    if let Some(counters) = &status.counters {
        write_counter(
            &mut out,
            "koi_mdns_packets_dropped_total",
            "Malformed or oversized mDNS packets dropped.",
            counters.mdns_packets_dropped,
        );
        write_counter(
            &mut out,
            "koi_dns_queries_served_total",
            "Local split-DNS queries answered successfully.",
            counters.dns_queries_served,
        );
        write_counter(
            &mut out,
            "koi_dns_queries_failed_total",
            "Local split-DNS queries that failed parsing or encoding.",
            counters.dns_queries_failed,
        );
        write_counter(
            &mut out,
            "koi_http_requests_rejected_total",
            "HTTP requests rejected by host, auth, or concurrency boundary checks.",
            counters.http_requests_rejected,
        );
        write_counter(
            &mut out,
            "koi_peer_handshakes_rejected_total",
            "Certmesh peer handshakes rejected before joining.",
            counters.peer_handshakes_rejected,
        );
        write_counter(
            &mut out,
            "koi_leases_expired_total",
            "Lease-scoped workload offers automatically expired.",
            counters.leases_expired,
        );
        let _ = writeln!(
            out,
            "# HELP koi_tls_handshakes_total TLS 1.3 front-door handshakes by key-exchange class.\n\
             # TYPE koi_tls_handshakes_total counter\n\
             koi_tls_handshakes_total{{kx=\"post_quantum\"}} {}\n\
             koi_tls_handshakes_total{{kx=\"classical\"}} {}",
            counters.tls_handshakes_pq, counters.tls_handshakes_classical
        );
    }

    out
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
    );
}

fn escape_label(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Kernel;

    #[test]
    fn renders_valid_openmetrics_with_counters_and_tables() {
        let kernel = Kernel::new();
        kernel.metrics().inc_dns_served();
        kernel.metrics().inc_mdns_dropped();
        let body = render_openmetrics(&kernel.status());
        assert!(body.contains("# TYPE koi_build_info gauge"));
        assert!(body.contains("# TYPE koi_uptime_seconds gauge"));
        assert!(body.contains("koi_table_rows{table=\"machines\"} 0"));
        assert!(body.contains("koi_dns_queries_served_total 1"));
        assert!(body.contains("koi_mdns_packets_dropped_total 1"));
    }
}
