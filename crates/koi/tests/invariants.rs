#![allow(clippy::unwrap_used)]

use koi::kernel::{Kernel, clock::ManualClock, grant::CallerContext};
use koi::workloads::load_dropin_offers;
use koi_wire::{
    Coverage, Lifetime, OfferSpec, OwnerCoverageUpdate, ReadinessReport, ReplaceOffersRequest,
};
use serde_json::json;

fn offer(path: &str) -> OfferSpec {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("x.json"),
        json!({"name":"app","port":8000,"readiness_path":path}).to_string(),
    )
    .unwrap();
    load_dropin_offers(dir.path(), "host").pop().unwrap()
}
fn put(k: &Kernel, offers: Vec<OfferSpec>) {
    k.replace_offers(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: "dropin".into(),
            offers,
        },
    )
    .unwrap();
}
fn observation(k: &Kernel, observer: &str, ok: bool) -> ReadinessReport {
    let ep = &k.store().endpoints.snapshot().rows[0];
    ReadinessReport {
        endpoint_id: ep.endpoint_id.clone(),
        generation: ep.generation.clone(),
        observer: observer.into(),
        kind: "http".into(),
        ok,
        detail: String::new(),
        ttl_ms: 1000,
    }
}
fn report(k: &Kernel, r: ReadinessReport) {
    k.report_readiness(&CallerContext::local_operator(), r)
        .unwrap();
}
#[test]
fn changed_check_resets_previous_success() {
    let k = Kernel::with_clock(ManualClock::new(5000));
    put(&k, vec![offer("/old")]);
    report(&k, observation(&k, "probe", true));
    put(&k, vec![offer("/new")]);
    assert_eq!(k.store().offers.snapshot().rows[0].readiness_path, "/new");
    assert!(!k.store().endpoints.snapshot().rows[0].ready);
}
#[test]
fn removed_then_recreated_ignores_an_old_result() {
    let k = Kernel::with_clock(ManualClock::new(5000));
    let o = offer("/check");
    put(&k, vec![o.clone()]);
    let pending = observation(&k, "probe", true);
    put(&k, vec![]);
    put(&k, vec![o]);
    report(&k, pending);
    assert!(!k.store().endpoints.snapshot().rows[0].ready);
}
#[test]
fn lease_renewal_after_deadline_is_a_new_admission() {
    for tick_first in [false, true] {
        let t = ManualClock::new(5000);
        let k = Kernel::with_clock(t.clone());
        let mut o = offer("/check");
        o.lifetime = Lifetime::Lease;
        o.lease_ttl_ms = Some(10);
        put(&k, vec![o.clone()]);
        report(&k, observation(&k, "probe", true));
        t.advance_ms(11);
        if tick_first {
            k.tick();
        }
        put(&k, vec![o]);
        k.tick();
        assert!(!k.store().endpoints.snapshot().rows[0].ready);
    }
}
#[test]
fn arrival_order_breaks_same_millisecond_tie() {
    let k = Kernel::with_clock(ManualClock::new(5000));
    put(&k, vec![offer("/check")]);
    report(&k, observation(&k, "z", true));
    report(&k, observation(&k, "a", false));
    let snap = k.store().endpoints.snapshot();
    assert!(!snap.rows[0].ready);
    assert_eq!(snap.rows[0].observer, "a");
}
#[test]
fn stale_owner_degrades_table() {
    let k = Kernel::new();
    put(&k, vec![offer("/check")]);
    k.set_owner_coverage(
        &CallerContext::local_operator(),
        OwnerCoverageUpdate {
            owner: "dropin".into(),
            coverage: Coverage::Stale {
                reason: "partial".into(),
            },
        },
    )
    .unwrap();
    let snap = k.store().endpoints.snapshot();
    assert_eq!(snap.rows[0].condition, "stale");
    assert!(matches!(snap.coverage, Coverage::Stale { .. }));
}
#[test]
fn service_rejects_conflicting_metadata() {
    let k = Kernel::new();
    let mut a = offer("/check");
    a.host = "one".into();
    a.service_name = "first".into();
    let mut b = a.clone();
    b.port += 1;
    b.host = "two".into();
    b.service_name = "second".into();
    assert!(
        k.replace_offers(
            &CallerContext::local_operator(),
            ReplaceOffersRequest {
                owner: "dropin".into(),
                offers: vec![a, b]
            }
        )
        .is_err()
    );
    assert!(k.store().services.snapshot().rows.is_empty());
}
#[test]
fn ipv6_url_round_trips() {
    let k = Kernel::new();
    let mut a = offer("/check");
    a.address = "::1".into();
    put(&k, vec![a]);
    assert_eq!(
        k.store().endpoints.snapshot().rows[0].url,
        "http://[::1]:8000"
    );
}
#[test]
fn unreadable_inventory_and_complete_empty_scan_are_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    use koi::workloads::try_load_dropin_offers;
    assert!(
        try_load_dropin_offers(dir.path(), "host")
            .unwrap()
            .is_empty()
    );
    assert!(try_load_dropin_offers(&missing, "host").is_err());
}
// Use a blocking string conversion to model preemption immediately after seq allocation.
#[test]
fn activity_order_matches_publication() {
    use koi::kernel::activity::ActivityHub;
    use std::sync::{Arc, mpsc};
    struct Pause(mpsc::Sender<()>, mpsc::Receiver<()>);
    impl From<Pause> for String {
        fn from(p: Pause) -> Self {
            p.0.send(()).unwrap();
            p.1.recv().unwrap();
            "first".into()
        }
    }
    let hub = Arc::new(ActivityHub::new());
    let h = hub.clone();
    let (ready, wait) = mpsc::channel();
    let (resume, blocked) = mpsc::channel();
    let t = std::thread::spawn(move || h.record(0, Pause(ready, blocked), "", ""));
    wait.recv().unwrap();
    hub.record(0, "second", "", "");
    resume.send(()).unwrap();
    t.join().unwrap();
    assert_eq!(
        hub.recent().iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2]
    );
}
#[test]
fn stale_dns_writer_cannot_erase_acknowledged_record() {
    use koi::{kernel::persist::StateDir, network::dns::DnsZone};
    let root = tempfile::tempdir().unwrap();
    let open = || std::sync::Arc::new(StateDir::open(root.path()).unwrap());
    let a = DnsZone::new("internal", Kernel::new());
    let b = DnsZone::new("internal", Kernel::new());
    a.attach_state_dir(open()).unwrap();
    b.attach_state_dir(open()).unwrap();
    for (writer, name) in [(a, "one"), (b, "two")] {
        let result = writer.put_operator_record(&koi_wire::DnsRecordSpec {
            name: name.into(),
            rtype: "A".into(),
            value: "192.0.2.1".into(),
            ttl_secs: 30,
        });
        assert_eq!(result.is_ok(), name == "one");
    }
    let records = open().load_dns_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].name, "one.internal");
}
#[test]
fn old_goodbye_preserves_new_instance() {
    use koi::network::mdns::{MdnsCache, build_announcement_packet};
    let mut cache = MdnsCache::new();
    let k = Kernel::new();
    put(&k, vec![offer("/check")]);
    let mut a = k.store().offers.snapshot().rows[0].clone();
    a.address = "192.0.2.1".into();
    let mut b = a.clone();
    b.address = "192.0.2.2".into();
    b.port += 1;
    for (t, row) in [(1, &a), (2, &b)] {
        cache.ingest_packet("eth", &build_announcement_packet(row, 120).unwrap(), t);
    }
    assert_eq!(cache.project().1[0].port, b.port);
    cache.ingest_packet("eth", &build_announcement_packet(&a, 0).unwrap(), 3);
    assert_eq!(cache.project().1[0].port, b.port);
}
#[test]
fn failure_grace_fires_with_live_evidence() {
    let t = ManualClock::new(100_000);
    let k = Kernel::with_clock(t.clone());
    put(&k, vec![offer("/check")]);
    let mut r = observation(&k, "koi.health", false);
    r.ttl_ms = 30_000;
    report(&k, r.clone());
    t.advance_ms(11_000);
    k.tick();
    assert!(!k.store().attention.snapshot().rows.is_empty());
    report(&k, r);
    assert!(
        k.store()
            .attention
            .snapshot()
            .rows
            .iter()
            .any(|row| row.category == "readiness")
    );
}
#[test]
fn identical_final_evidence_keeps_revision() {
    let k = Kernel::with_clock(ManualClock::new(5000));
    put(&k, vec![offer("/check")]);
    let yes = observation(&k, "x", true);
    report(&k, yes.clone());
    let before = k.store().evidence.snapshot();
    k.report_readiness_batch(
        &CallerContext::local_operator(),
        vec![observation(&k, "x", false), yes],
    )
    .unwrap();
    let after = k.store().evidence.snapshot();
    assert_eq!(before.rows, after.rows);
    assert_eq!(before.coverage, after.coverage);
    assert_eq!(before.revision, after.revision);
}
#[test]
fn wall_clock_can_move_behind_a_live_observation() {
    let t = ManualClock::new(100_000);
    let k = Kernel::with_clock(t.clone());
    put(&k, vec![offer("/check")]);
    report(&k, observation(&k, "probe", true));
    t.step_wall_ms(90_000);
    k.tick();
    assert!(k.store().endpoints.snapshot().rows[0].ready);
    assert!(k.store().evidence.snapshot().rows[0].observed_at_ms > k.now_ms());
}
#[test]
fn coverage_recovery_requires_new_success() {
    let k = Kernel::with_clock(ManualClock::new(100_000));
    let o = offer("/check");
    put(&k, vec![o.clone()]);
    report(&k, observation(&k, "probe", true));
    k.set_owner_coverage(
        &CallerContext::local_operator(),
        OwnerCoverageUpdate {
            owner: "dropin".into(),
            coverage: Coverage::Unavailable {
                reason: "lost".into(),
            },
        },
    )
    .unwrap();
    assert!(!k.store().endpoints.snapshot().rows[0].ready);
    put(&k, vec![o]);
    assert!(!k.store().endpoints.snapshot().rows[0].ready);
}

#[test]
fn snapshots_are_atomic_and_only_the_live_writer_can_withdraw() {
    use koi_wire::{ObservationRequest, ReadinessMode, endpoint_id_for};
    let clock = ManualClock::new(100);
    let k = Kernel::with_clock(clock.clone());
    let caller = CallerContext::local_operator();
    let mut spec = offer("/check");
    spec.lifetime = Lifetime::Lease;
    spec.lease_ttl_ms = Some(100);
    spec.readiness = ReadinessMode::Reported;
    let report = ReadinessReport {
        endpoint_id: endpoint_id_for("app", &spec.stable_id, &spec.address, spec.port),
        generation: spec.generation.clone(),
        observer: "bridge".into(),
        kind: "reported".into(),
        ok: true,
        detail: String::new(),
        ttl_ms: 200,
    };
    let mut req = ObservationRequest {
        owner: "app".into(),
        writer: "one".into(),
        offers: vec![spec],
        reports: vec![report],
    };
    k.replace_snapshot(&caller, req.clone()).unwrap();
    let original = k.store().endpoints.snapshot();
    assert!(original.rows[0].ready);
    let mut invalid = req.clone();
    invalid.offers[0].generation = "new".into();
    assert!(k.replace_snapshot(&caller, invalid).is_err());
    assert_eq!(original.revision, k.store().endpoints.snapshot().revision);
    let mut late = req.clone();
    late.offers.clear();
    late.reports.clear();
    req.writer = "two".into();
    assert!(k.replace_snapshot(&caller, req.clone()).is_err());
    clock.advance_ms(100);
    k.replace_snapshot(&caller, req).unwrap();
    assert!(k.replace_snapshot(&caller, late).is_err());
    let current = k.store().endpoints.snapshot();
    assert_ne!(current.rows[0].generation, original.rows[0].generation);
    assert!(current.rows[0].ready);
}

#[test]
fn an_expired_failure_never_fires_and_observer_capacity_is_atomic() {
    let clock = ManualClock::new(100);
    let kernel = Kernel::with_clock(clock.clone());
    put(&kernel, vec![offer("/")]);
    report(&kernel, observation(&kernel, "koi.health", false));
    clock.advance_ms(11_000);
    kernel.tick();
    assert!(kernel.store().attention.snapshot().rows.is_empty());
    let batch = (0..65)
        .map(|n| observation(&kernel, &format!("o{n}"), true))
        .collect();
    assert!(
        kernel
            .report_readiness_batch(&CallerContext::local_operator(), batch)
            .is_err()
    );
    assert!(kernel.store().evidence.snapshot().rows.is_empty());
}
