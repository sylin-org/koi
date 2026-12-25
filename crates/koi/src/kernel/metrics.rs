//! Strictly process-local atomic operational counters (`STACK-0001` D10 compliant).

use koi_wire::DaemonCounters;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bounded, lock-free operational counters exposed additively on `/v1/status`.
#[derive(Default)]
pub struct DaemonMetrics {
    mdns_packets_dropped: AtomicU64,
    dns_queries_served: AtomicU64,
    dns_queries_failed: AtomicU64,
    http_requests_rejected: AtomicU64,
    peer_handshakes_rejected: AtomicU64,
    leases_expired: AtomicU64,
    tls_handshakes_pq: AtomicU64,
    tls_handshakes_classical: AtomicU64,
}

impl DaemonMetrics {
    pub fn inc_mdns_dropped(&self) {
        self.mdns_packets_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dns_served(&self) {
        self.dns_queries_served.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dns_failed(&self) {
        self.dns_queries_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_http_rejected(&self) {
        self.http_requests_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_handshake_rejected(&self) {
        self.peer_handshakes_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_leases_expired(&self, count: u64) {
        self.leases_expired.fetch_add(count, Ordering::Relaxed);
    }

    pub fn inc_tls_handshake(&self, post_quantum: bool) {
        if post_quantum {
            self.tls_handshakes_pq.fetch_add(1, Ordering::Relaxed);
        } else {
            self.tls_handshakes_classical
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> DaemonCounters {
        DaemonCounters {
            mdns_packets_dropped: self.mdns_packets_dropped.load(Ordering::Relaxed),
            dns_queries_served: self.dns_queries_served.load(Ordering::Relaxed),
            dns_queries_failed: self.dns_queries_failed.load(Ordering::Relaxed),
            http_requests_rejected: self.http_requests_rejected.load(Ordering::Relaxed),
            peer_handshakes_rejected: self.peer_handshakes_rejected.load(Ordering::Relaxed),
            leases_expired: self.leases_expired.load(Ordering::Relaxed),
            tls_handshakes_pq: self.tls_handshakes_pq.load(Ordering::Relaxed),
            tls_handshakes_classical: self.tls_handshakes_classical.load(Ordering::Relaxed),
        }
    }
}
