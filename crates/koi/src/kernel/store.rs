use crate::kernel::sync::MutexRecoverExt;
use koi_wire::{
    AttentionRow, Coverage, DnsRecordRow, EndpointRow, EvidenceRow, KnockRow, LinkRow, MachineRow,
    MdnsRecordRow, OfferRow, SavedViewRow, ServiceRow, Source, UdpBindingRow,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Immutable revisioned snapshot of one fact table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableSnapshot<T> {
    pub rows: Vec<T>,
    pub coverage: Coverage,
    pub revision: u64,
}

impl<T> TableSnapshot<T> {
    fn empty() -> Self {
        Self {
            rows: Vec::new(),
            coverage: Coverage::Available,
            revision: 0,
        }
    }
}

/// Domain-owned reactive table.
///
/// Only publishes a new revision when `rows` or `coverage` meaningfully change,
/// preserving the quiet-state zero-churn invariant.
pub struct Table<T> {
    on_publish: Option<PublishHook<T>>,
    writers: Mutex<()>,
    tx: watch::Sender<Arc<TableSnapshot<T>>>,
}

impl<T: Clone + PartialEq> Default for Table<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + PartialEq> Table<T> {
    pub fn new() -> Self {
        Self {
            writers: Mutex::new(()),
            on_publish: None,
            tx: watch::Sender::new(Arc::new(TableSnapshot::empty())),
        }
    }

    pub fn snapshot(&self) -> Arc<TableSnapshot<T>> {
        self.tx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<TableSnapshot<T>>> {
        self.tx.subscribe()
    }

    /// Replaces rows and coverage only if either actually changed.
    /// Returns `true` when a new revision was published.
    pub fn publish_if_changed(
        &self,
        rows: Vec<T>,
        coverage: Coverage,
        global_rev: &AtomicU64,
    ) -> bool {
        let _writer = self.writers.lock_or_recover();
        let current = self.snapshot();
        if current.rows == rows && current.coverage == coverage {
            return false;
        }
        self.publish(rows, coverage, global_rev);
        true
    }

    /// Publishes an already-verified delta without re-scanning the entire previous snapshot.
    pub(crate) fn publish_known_changed(
        &self,
        rows: Vec<T>,
        coverage: Coverage,
        global_rev: &AtomicU64,
    ) {
        let _writer = self.writers.lock_or_recover();
        self.publish(rows, coverage, global_rev);
    }

    fn publish(&self, rows: Vec<T>, coverage: Coverage, global_rev: &AtomicU64) {
        let rev = global_rev.fetch_add(1, Ordering::SeqCst) + 1;
        let next = Arc::new(TableSnapshot {
            rows,
            coverage,
            revision: rev,
        });
        let prev = self.tx.send_replace(next.clone());
        if let Some(hook) = &self.on_publish {
            hook(&prev.rows, &next.rows);
        }
    }
}

type PublishHook<T> = Box<dyn Fn(&[T], &[T]) + Send + Sync>;

/// All authoritative warm fact tables owned by the kernel.
pub struct FactStore {
    global_revision: AtomicU64,
    projection: Mutex<()>,
    attention_slices: Mutex<BTreeMap<String, Vec<AttentionRow>>>,
    pub services: Table<ServiceRow>,
    pub endpoints: Table<EndpointRow>,
    pub evidence: Table<EvidenceRow>,
    pub offers: Table<OfferRow>,
    pub(super) demand: Arc<super::query::OfferDemand>,
    pub mdns_records: Table<MdnsRecordRow>,
    pub dns_records: Table<DnsRecordRow>,
    pub machines: Table<MachineRow>,
    pub links: Table<LinkRow>,
    pub knocks: Table<KnockRow>,
    pub udp_bindings: Table<UdpBindingRow>,
    pub attention: Table<AttentionRow>,
    pub views: Table<SavedViewRow>,
}

impl Default for FactStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FactStore {
    pub fn new() -> Self {
        let demand = Arc::new(super::query::OfferDemand::new());
        let routes = demand.clone();
        Self {
            global_revision: AtomicU64::new(0),
            projection: Mutex::new(()),
            attention_slices: Mutex::new(BTreeMap::new()),
            services: Table::new(),
            endpoints: Table::new(),
            evidence: Table::new(),
            offers: Table {
                on_publish: Some(Box::new(move |old, new| routes.publish(old, new))),
                ..Table::new()
            },
            demand,
            mdns_records: Table::new(),
            dns_records: Table::new(),
            machines: Table::new(),
            links: Table::new(),
            knocks: Table::new(),
            udp_bindings: Table::new(),
            attention: Table::new(),
            views: Table::new(),
        }
    }

    /// Hold across related table publications or snapshot reads. Do not
    /// enter a provider or await while holding this guard.
    pub(crate) fn projection(&self) -> std::sync::MutexGuard<'_, ()> {
        self.projection.lock_or_recover()
    }

    pub fn revision(&self) -> u64 {
        self.global_revision.load(Ordering::SeqCst)
    }

    pub fn global_rev_counter(&self) -> &AtomicU64 {
        &self.global_revision
    }

    /// Replaces one bounded context's slice of `attention` rows and publishes
    /// the deterministic merged `AttentionRow` table without clobbering sibling
    /// domains' attention items.
    pub fn set_attention_slice(&self, source: &str, rows: Vec<AttentionRow>) -> bool {
        let mut slices = self.attention_slices.lock_or_recover();
        let merged = {
            if rows.is_empty() {
                slices.remove(source);
            } else {
                slices.insert(source.to_owned(), rows);
            }
            let mut all: Vec<AttentionRow> = slices.values().flatten().cloned().collect();
            all.sort_by(|a, b| a.attention_id.cmp(&b.attention_id));
            all
        };
        self.attention
            .publish_if_changed(merged, Coverage::Available, &self.global_revision)
    }

    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for source in Source::ALL {
            let count = match source {
                Source::Services => self.services.snapshot().rows.len(),
                Source::Endpoints => self.endpoints.snapshot().rows.len(),
                Source::Evidence => self.evidence.snapshot().rows.len(),
                Source::Offers => self.offers.snapshot().rows.len(),
                Source::MdnsRecords => self.mdns_records.snapshot().rows.len(),
                Source::DnsRecords => self.dns_records.snapshot().rows.len(),
                Source::Machines => self.machines.snapshot().rows.len(),
                Source::Links => self.links.snapshot().rows.len(),
                Source::Knocks => self.knocks.snapshot().rows.len(),
                Source::UdpBindings => self.udp_bindings.snapshot().rows.len(),
                Source::Attention => self.attention.snapshot().rows.len(),
                Source::Views => self.views.snapshot().rows.len(),
            };
            out.insert(source.as_str().to_owned(), count);
        }
        out
    }
}

#[cfg(test)]
mod concurrency {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[derive(Clone)]
    struct Slow(mpsc::Sender<()>, Arc<Mutex<mpsc::Receiver<()>>>);
    impl PartialEq for Slow {
        fn eq(&self, _: &Self) -> bool {
            self.0.send(()).unwrap();
            self.1
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            true
        }
    }

    #[test]
    fn readers_continue_during_expensive_equality() {
        let (entered, waiting) = mpsc::channel();
        let (release, paused) = mpsc::channel();
        let (done, read) = mpsc::channel();
        let table = Table::new();
        let revision = AtomicU64::new(0);
        let rows = vec![Slow(entered, Arc::new(Mutex::new(paused)))];
        table.publish_known_changed(rows.clone(), Coverage::Available, &revision);
        thread::scope(|s| {
            s.spawn(|| assert!(!table.publish_if_changed(rows, Coverage::Available, &revision)));
            waiting.recv_timeout(Duration::from_secs(2)).unwrap();
            s.spawn(|| done.send(table.snapshot().revision).unwrap());
            let result = read.recv_timeout(Duration::from_secs(1));
            release.send(()).unwrap();
            assert_eq!(result, Ok(1));
        });
    }
}
