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
        let mut changed = false;
        self.tx.send_if_modified(|slot| {
            if slot.rows == rows && slot.coverage == coverage {
                return false;
            }
            let rev = global_rev.fetch_add(1, Ordering::SeqCst) + 1;
            *slot = Arc::new(TableSnapshot {
                rows,
                coverage,
                revision: rev,
            });
            changed = true;
            true
        });
        changed
    }

    /// Publishes an already-verified delta without re-scanning the entire previous snapshot.
    pub fn publish_known_changed(&self, rows: Vec<T>, coverage: Coverage, global_rev: &AtomicU64) {
        let rev = global_rev.fetch_add(1, Ordering::SeqCst) + 1;
        self.tx.send_replace(Arc::new(TableSnapshot {
            rows,
            coverage,
            revision: rev,
        }));
    }
}

/// All authoritative warm fact tables owned by the kernel.
pub struct FactStore {
    global_revision: AtomicU64,
    attention_slices: Mutex<BTreeMap<String, Vec<AttentionRow>>>,
    pub services: Table<ServiceRow>,
    pub endpoints: Table<EndpointRow>,
    pub evidence: Table<EvidenceRow>,
    pub offers: Table<OfferRow>,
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
        Self {
            global_revision: AtomicU64::new(0),
            attention_slices: Mutex::new(BTreeMap::new()),
            services: Table::new(),
            endpoints: Table::new(),
            evidence: Table::new(),
            offers: Table::new(),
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
        let merged = {
            let mut slices = self
                .attention_slices
                .lock()
                .expect("attention slices lock poisoned");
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
