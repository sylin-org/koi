use futures_util::StreamExt;
use koi::kernel::Kernel;
use koi::kernel::clock::ManualClock;
use koi::kernel::grant::CallerContext;
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, OfferSpec, OwnerCoverageUpdate, QueryOutput,
    QueryRequest, ReadinessMode, ReadinessReport, ReplaceOffersRequest, Source,
};
use linqr_wire::{WireFilter, WireOp, WireQuery};
use serde_json::{Value, json};
use std::time::Duration;

fn inference_offer(
    stable_id: &str,
    generation: &str,
    name: &str,
    port: u16,
    scope: &str,
    origin: &str,
) -> OfferSpec {
    OfferSpec {
        stable_id: stable_id.into(),
        generation: generation.into(),
        service_name: name.into(),
        kind: "_inference._tcp".into(),
        host: "gpu-rig".into(),
        address: "192.168.1.50".into(),
        port,
        locality: Locality::Lan,
        network_scope: scope.into(),
        scheme: "http".into(),
        project: "lab".into(),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        readiness: ReadinessMode::Http {
            path: "/health".into(),
        },
        origin: origin.into(),
    }
}

fn ready_inference_query(output: QueryOutput) -> QueryRequest {
    QueryRequest {
        source: Source::Endpoints,
        output,
        query: WireQuery {
            filter: Some(WireFilter::And {
                and: vec![
                    WireFilter::Predicate {
                        field: "kind".into(),
                        op: WireOp::Eq,
                        value: Some(Value::String("_inference._tcp".into())),
                    },
                    WireFilter::Predicate {
                        field: "ready".into(),
                        op: WireOp::Eq,
                        value: Some(Value::Bool(true)),
                    },
                ],
            }),
            ..Default::default()
        },
    }
}

async fn next_val(stream: &mut koi::kernel::query::AnswerStream) -> koi_wire::Answer<Value> {
    tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("timed out waiting for watch answer")
        .expect("stream ended unexpectedly")
        .expect("query error")
}

#[tokio::test]
async fn linqr_watch_sequences_generation_replacement_and_scope_isolation() {
    let clock = ManualClock::new(1_000);
    let kernel = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();
    let lan_reader = CallerContext::scoped_reader("agent-1", "lan");

    let mut exists_w = kernel
        .watch(&lan_reader, &ready_inference_query(QueryOutput::Exists))
        .unwrap();
    let mut count_w = kernel
        .watch(
            &lan_reader,
            &ready_inference_query(QueryOutput::CountServices),
        )
        .unwrap();

    // Initial answers: empty (Available, false / 0).
    assert_eq!(next_val(&mut exists_w).await.value, json!(false));
    assert_eq!(next_val(&mut count_w).await.value, json!(0));

    // 1. A announced on 8000, readiness unknown -> still false / 0 (no watch emission!).
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer("a", "g1", "A", 8000, "lan", "docker")],
            },
        )
        .unwrap();

    // Also add hidden provider C in `guest-vlan` AND mark it ready -> lan_reader must NOT see it!
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "other".into(),
                offers: vec![inference_offer("c", "g1", "C", 9000, "guest-vlan", "app")],
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:other:c:192.168.1.50:9000".into(),
                generation: "g1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();

    // Confirm lan_reader still sees 0 ready services (hidden scope sealed before counting).
    assert_eq!(
        kernel
            .ask(
                &lan_reader,
                &ready_inference_query(QueryOutput::CountServices)
            )
            .unwrap()
            .value,
        json!(0)
    );

    // 2. A becomes ready on 8000 -> exists flips to true, count flips to 1.
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:a:192.168.1.50:8000".into(),
                generation: "g1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    assert_eq!(next_val(&mut exists_w).await.value, json!(true));
    assert_eq!(next_val(&mut count_w).await.value, json!(1));

    // 3. Replace A on the SAME port 8000 with a NEW generation `g2` -> old evidence MUST NOT carry over!
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer("a", "g2", "A", 8000, "lan", "docker")],
            },
        )
        .unwrap();
    assert_eq!(next_val(&mut exists_w).await.value, json!(false));
    assert_eq!(next_val(&mut count_w).await.value, json!(0));

    // Late report for old generation `g1` must be ignored!
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:a:192.168.1.50:8000".into(),
                generation: "g1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "late 200".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    assert_eq!(
        kernel
            .ask(&lan_reader, &ready_inference_query(QueryOutput::Exists))
            .unwrap()
            .value,
        json!(false)
    );

    // 4. Fresh readiness for `g2` + add B ready -> count goes 1 -> 2.
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:a:192.168.1.50:8000".into(),
                generation: "g2".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    assert_eq!(next_val(&mut exists_w).await.value, json!(true));
    assert_eq!(next_val(&mut count_w).await.value, json!(1));

    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![
                    inference_offer("a", "g2", "A", 8000, "lan", "docker"),
                    inference_offer("b", "g1", "B", 8080, "lan", "docker"),
                ],
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:b:192.168.1.50:8080".into(),
                generation: "g1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    assert_eq!(next_val(&mut count_w).await.value, json!(2));

    // 5. Withdraw both -> count 0, exists false.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![],
            },
        )
        .unwrap();
    assert_eq!(next_val(&mut exists_w).await.value, json!(false));
    assert_eq!(next_val(&mut count_w).await.value, json!(0));
}

#[tokio::test]
async fn quiet_state_zero_churn_and_deadline_expiry() {
    let clock = ManualClock::new(10_000);
    let kernel = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();

    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer("a", "g1", "A", 8000, "lan", "docker")],
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:docker:a:192.168.1.50:8000".into(),
                generation: "g1".into(),
                observer: "http-probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200 OK".into(),
                ttl_ms: 30_000,
            },
        )
        .unwrap();

    let rev_before = kernel.status().revision;
    // 25 one-second ticks before TTL (30s) -> ZERO revision bumps!
    for _ in 0..25 {
        clock.advance_ms(1_000);
        assert!(!kernel.tick());
    }
    assert_eq!(kernel.status().revision, rev_before);

    // Repeating identical offer snapshot also produces ZERO revision bumps.
    let rev_same = kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer("a", "g1", "A", 8000, "lan", "docker")],
            },
        )
        .unwrap();
    assert_eq!(rev_same, rev_before);

    // Crossing the 30s TTL cleanly expires readiness on tick!
    clock.advance_ms(5_000);
    assert!(kernel.tick());
    assert!(kernel.status().revision > rev_before);
    assert_eq!(
        kernel
            .ask(&op, &ready_inference_query(QueryOutput::Exists))
            .unwrap()
            .value,
        json!(false)
    );
}

#[tokio::test]
async fn pond_grant_sealing_coverage_honesty_and_standing_probe_demand() {
    let clock = ManualClock::new(1_000);
    let kernel = Kernel::with_clock(clock);
    let op = CallerContext::local_operator();
    let pond = CallerContext::pond_read_only();

    let mut probe_demand = kernel.watch_probe_targets();
    assert_eq!(probe_demand.next().await.unwrap().len(), 0);

    // Add one Docker offer -> standing demand sees 1 HTTP-probed target.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer(
                    "a",
                    "g1",
                    "PrivateApp",
                    8000,
                    "lan",
                    "docker",
                )],
            },
        )
        .unwrap();
    let demand = probe_demand.next().await.unwrap();
    assert_eq!(demand.len(), 1);

    // Add one mDNS-originated offer -> standing demand sees 2 HTTP-probed targets.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "mdns".into(),
                offers: vec![inference_offer(
                    "p",
                    "g1",
                    "PublicLanApp",
                    8080,
                    "lan",
                    "mdns",
                )],
            },
        )
        .unwrap();
    let demand = probe_demand.next().await.unwrap();
    assert_eq!(demand.len(), 2);

    // Pond sees ONLY the mDNS-originated service, even on `Count`!
    let pond_count = kernel
        .ask(
            &pond,
            &QueryRequest {
                source: Source::Services,
                output: QueryOutput::Count,
                query: WireQuery::default(),
            },
        )
        .unwrap();
    assert_eq!(pond_count.value, json!(1));

    // Pond is forbidden from reading Offers or Attention.
    assert!(
        kernel
            .ask(&pond, &QueryRequest::rows(Source::Offers))
            .is_err()
    );
    assert!(
        kernel
            .ask(&pond, &QueryRequest::rows(Source::Attention))
            .is_err()
    );

    // Marking Docker coverage Unavailable surfaces an Attention row & stale coverage without deleting PrivateApp.
    kernel
        .set_owner_coverage(
            &op,
            OwnerCoverageUpdate {
                owner: "docker".into(),
                coverage: Coverage::Unavailable {
                    reason: "Docker Desktop restarting".into(),
                },
            },
        )
        .unwrap();

    let services = kernel
        .ask(&op, &QueryRequest::rows(Source::Services))
        .unwrap();
    assert!(matches!(services.coverage, Coverage::Stale { .. }));
    assert_eq!(services.value.as_array().unwrap().len(), 2);

    let attention = kernel
        .ask(&op, &QueryRequest::rows(Source::Attention))
        .unwrap();
    assert_eq!(attention.value.as_array().unwrap().len(), 1);
}

#[test]
fn late_generation_reports_after_current_pass_never_regress_readiness_or_revision() {
    let clock = ManualClock::new(10_000);
    let kernel = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();
    let eid = "ep:docker:app:192.168.1.50:8000";

    // Generation 1 passes.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer("app", "g1", "demo", 8000, "lan", "docker")],
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: eid.into(),
                generation: "g1".into(),
                observer: "probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    assert!(kernel.explain(&op, "demo").verdict.starts_with("Ready"));

    // Replace with generation 2 -> resets readiness, then g2 passes.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![inference_offer("app", "g2", "demo", 8000, "lan", "docker")],
            },
        )
        .unwrap();
    assert!(kernel.explain(&op, "demo").verdict.contains("Not ready"));

    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: eid.into(),
                generation: "g2".into(),
                observer: "probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "200".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    let rev_after_g2 = kernel.status().revision;
    assert!(kernel.explain(&op, "demo").verdict.starts_with("Ready"));

    // Explain by exact endpoint_id must also resolve the endpoint!
    let by_ep = kernel.explain(&op, eid);
    assert!(by_ep.found, "explain by exact endpoint_id must succeed");
    assert!(by_ep.verdict.starts_with("Ready"));

    // Late g1 success AND late g1 failure from the SAME observer must be ignored
    // without touching g2 readiness or bumping the revision.
    clock.advance_ms(50);
    for ok in [true, false] {
        kernel
            .report_readiness(
                &op,
                ReadinessReport {
                    endpoint_id: eid.into(),
                    generation: "g1".into(),
                    observer: "probe".into(),
                    kind: "http".into(),
                    ok,
                    detail: if ok { "late 200" } else { "late 500" }.into(),
                    ttl_ms: 60_000,
                },
            )
            .unwrap();
        assert_eq!(
            kernel.status().revision,
            rev_after_g2,
            "stale generation report (ok={ok}) must not bump revision"
        );
        assert!(
            kernel.explain(&op, "demo").verdict.starts_with("Ready"),
            "stale generation report (ok={ok}) must not regress readiness"
        );
    }
}
