#![allow(clippy::unwrap_used)]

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
        lease_ttl_ms: None,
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
    assert!(
        kernel
            .explain(&op, "demo")
            .verdict
            .contains("Readiness unknown")
    );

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

#[test]
fn endpoint_specific_explain_never_substitutes_healthy_sibling_and_handles_all_states() {
    let clock = ManualClock::new(10_000);
    let kernel = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();

    // One logical service (`api`, stable_id `api`) with TWO endpoints on loopback:
    // 127.0.0.1:8080 (healthy 200) and 127.0.0.1:8081 (failing 503).
    let mut ep8080 = inference_offer("api", "g1", "api", 8080, "lan", "docker");
    ep8080.address = "127.0.0.1".into();
    ep8080.locality = Locality::Loopback;
    let mut ep8081 = inference_offer("api", "g1", "api", 8081, "lan", "docker");
    ep8081.address = "127.0.0.1".into();
    ep8081.locality = Locality::Loopback;

    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![ep8080, ep8081],
            },
        )
        .unwrap();

    let eid_8080 = "ep:docker:api:127.0.0.1:8080";
    let eid_8081 = "ep:docker:api:127.0.0.1:8081";
    let sid = "svc:docker:api";

    // Before any readiness report: unknown readiness on :8081.
    let unknown_8081 = kernel.explain(&op, eid_8081);
    use koi_wire::ObservationState::*;
    assert!(unknown_8081.found);
    assert_eq!(unknown_8081.endpoint_ids, [eid_8081]);
    assert!(
        unknown_8081
            .steps
            .iter()
            .any(|s| s.observation == Some(Advertised))
    );
    assert!(
        unknown_8081
            .steps
            .iter()
            .any(|s| s.observation == Some(Untested)
                && s.last_observed_ms.is_none()
                && s.age_ms.is_none())
    );
    assert_eq!(unknown_8081.target, eid_8081);
    assert!(
        unknown_8081
            .verdict
            .contains("Readiness unknown at http://127.0.0.1:8081"),
        "unexpected verdict: {}",
        unknown_8081.verdict
    );
    assert!(
        unknown_8081
            .next_action
            .as_deref()
            .unwrap_or_default()
            .contains("readiness probe"),
        "waiting endpoint next_action should not be masked by loopback warning: {:?}",
        unknown_8081.next_action
    );

    // Report 200 on :8080 and 503 on :8081.
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: eid_8080.into(),
                generation: "g1".into(),
                observer: "koi.health".into(),
                kind: "http".into(),
                ok: true,
                detail: "HTTP 200".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: eid_8081.into(),
                generation: "g1".into(),
                observer: "koi.health".into(),
                kind: "http".into(),
                ok: false,
                detail: "HTTP 503".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();

    // 1. Exact endpoint explain for :8081 MUST say Not ready at :8081 (NEVER Ready at :8080!).
    let exp_8081 = kernel.explain(&op, eid_8081);
    assert!(exp_8081.found);
    assert_eq!(exp_8081.target, eid_8081);
    assert!(
        exp_8081
            .verdict
            .starts_with("Not ready at http://127.0.0.1:8081"),
        "got wrong verdict: {}",
        exp_8081.verdict
    );
    assert!(
        !exp_8081.verdict.contains("8080"),
        "sibling endpoint leaked into verdict: {}",
        exp_8081.verdict
    );
    assert!(
        exp_8081
            .next_action
            .as_deref()
            .unwrap_or_default()
            .contains("HTTP 503"),
        "next_action must reflect actual 503 failure, got: {:?}",
        exp_8081.next_action
    );

    // 2. Exact endpoint explain for :8080 reports Ready at :8080.
    let exp_8080 = kernel.explain(&op, eid_8080);
    assert_eq!(exp_8080.target, eid_8080);
    assert_eq!(exp_8080.verdict, "Ready at http://127.0.0.1:8080");

    // 3. Service-level explain legitimately aggregates both endpoints and shows 1/2 ready.
    let exp_svc = kernel.explain(&op, sid);
    assert_eq!(exp_svc.target, sid);
    assert!(
        exp_svc
            .verdict
            .contains("Ready at http://127.0.0.1:8080 (1/2 endpoints ready)"),
        "got: {}",
        exp_svc.verdict
    );

    // 4. Multiple observers on :8081: second observer reports healthy later -> Ready;
    //    then original observer fails even later -> Not ready again.
    clock.advance_ms(100);
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: eid_8081.into(),
                generation: "g1".into(),
                observer: "external.probe".into(),
                kind: "http".into(),
                ok: true,
                detail: "HTTP 200 recovered".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    let recovered = kernel.explain(&op, eid_8081);
    assert_eq!(recovered.verdict, "Ready at http://127.0.0.1:8081");
    let observers: Vec<&str> = recovered
        .steps
        .iter()
        .filter(|s| s.layer == "readiness")
        .map(|s| s.observer.as_str())
        .collect();
    assert_eq!(observers, vec!["external.probe", "koi.health"]);
    let observations: Vec<_> = recovered
        .steps
        .iter()
        .filter(|s| s.layer == "readiness")
        .map(|s| (s.observation, s.last_observed_ms, s.age_ms))
        .collect();
    assert_eq!(
        observations,
        [
            (Some(Responding), Some(10100), Some(0)),
            (Some(NotResponding), Some(10000), Some(100))
        ]
    );

    // 5. Provider becomes unavailable -> endpoint is stale (not ready) with coverage step.
    kernel
        .set_owner_coverage(
            &op,
            OwnerCoverageUpdate {
                owner: "docker".into(),
                coverage: Coverage::Unavailable {
                    reason: "docker socket disconnected".into(),
                },
            },
        )
        .unwrap();
    let stale = kernel.explain(&op, eid_8081);
    assert!(stale.steps.iter().any(|s| s.observation == Some(Stale)));
    assert!(stale.verdict.contains("stale"), "got: {}", stale.verdict);
    assert!(stale.steps.iter().any(|s| s.layer == "coverage"));
    assert!(
        stale
            .next_action
            .as_deref()
            .unwrap_or_default()
            .contains("docker"),
        "next_action should point to unavailable provider: {:?}",
        stale.next_action
    );

    // 6. Generation replacement invalidates prior readiness evidence.
    let mut ep8081_g2 = inference_offer("api", "api", "api", 8081, "lan", "docker");
    ep8081_g2.stable_id = "api".into();
    ep8081_g2.generation = "g2".into();
    ep8081_g2.address = "127.0.0.1".into();
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![ep8081_g2],
            },
        )
        .unwrap();
    let replaced = kernel.explain(&op, eid_8081);
    assert!(replaced.verdict.contains("Readiness unknown"));
    assert!(replaced.verdict.contains("found"));

    // 7. Caller scope & Pond visibility restrictions are preserved for exact endpoint_id.
    let other_scope = CallerContext::scoped_reader("agent", "corp");
    assert!(!kernel.explain(&other_scope, eid_8081).found);
    let pond = CallerContext::pond_read_only();
    assert!(!kernel.explain(&pond, eid_8081).found);
}

#[test]
fn ambiguous_display_name_explain_is_explicit_while_exact_ids_remain_authoritative() {
    let clock = ManualClock::new(20_000);
    let kernel = Kernel::with_clock(clock);
    let op = CallerContext::local_operator();

    // Healthy operator-mapped route named `grafana` + unhealthy Docker container named `grafana`.
    let mut op_offer = inference_offer(
        "route:grafana",
        "127.0.0.1:3000:/:true",
        "grafana",
        3000,
        "local",
        "operator-route",
    );
    op_offer.address = "127.0.0.1".into();
    op_offer.host = "grafana.lab.internal".into();
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "operator-route".into(),
                offers: vec![op_offer],
            },
        )
        .unwrap();

    let mut docker_offer = inference_offer("ctr-grafana", "g1", "grafana", 3001, "lan", "docker");
    docker_offer.address = "127.0.0.1".into();
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![docker_offer],
            },
        )
        .unwrap();

    let op_eid = "ep:operator-route:route%3Agrafana:127.0.0.1:3000";
    let docker_eid = "ep:docker:ctr-grafana:127.0.0.1:3001";

    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: op_eid.into(),
                generation: "127.0.0.1:3000:/:true".into(),
                observer: "koi.health".into(),
                kind: "http".into(),
                ok: true,
                detail: "HTTP 200".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: docker_eid.into(),
                generation: "g1".into(),
                observer: "koi.health".into(),
                kind: "http".into(),
                ok: false,
                detail: "connection refused".into(),
                ttl_ms: 60_000,
            },
        )
        .unwrap();

    // Unqualified display name MUST be explicitly ambiguous (never silently report Docker's failure or claim sole authority).
    let by_name = kernel.explain(&op, "grafana");
    assert!(by_name.found);
    assert_eq!(by_name.target, "grafana");
    assert!(
        by_name.verdict.starts_with("Ambiguous target `grafana`"),
        "expected explicit ambiguity verdict, got: {}",
        by_name.verdict
    );
    let candidate_steps: Vec<_> = by_name
        .steps
        .iter()
        .filter(|s| s.layer == "candidate")
        .collect();
    assert_eq!(candidate_steps.len(), 2);
    assert!(
        candidate_steps[0]
            .detail
            .contains("svc:operator-route:route%3Agrafana")
            && candidate_steps[0]
                .detail
                .contains("operator HTTPS route precedence"),
        "operator route should be listed first with precedence note: {:?}",
        candidate_steps[0]
    );
    assert!(
        candidate_steps[1].detail.contains("svc:docker:ctr-grafana"),
        "docker candidate must also be listed: {:?}",
        candidate_steps[1]
    );

    // Exact identity lookups return authoritative verdicts for each distinct service/endpoint.
    let exp_op = kernel.explain(&op, op_eid);
    assert_eq!(exp_op.target, op_eid);
    assert_eq!(exp_op.verdict, "Ready at http://127.0.0.1:3000");

    let exp_docker = kernel.explain(&op, docker_eid);
    assert_eq!(exp_docker.target, docker_eid);
    assert!(
        exp_docker
            .verdict
            .starts_with("Not ready at http://127.0.0.1:3001")
    );
}

#[test]
fn batched_and_individual_readiness_submissions_have_equivalent_semantics_and_no_transient_flip() {
    let clock_a = ManualClock::new(10_000);
    let clock_b = ManualClock::new(10_000);
    let k_single = Kernel::with_clock(clock_a.clone());
    let k_batch = Kernel::with_clock(clock_b.clone());
    let op = CallerContext::local_operator();

    let offers: Vec<OfferSpec> = (0..12u16)
        .map(|i| {
            inference_offer(
                &format!("svc-{i}"),
                "g2",
                &format!("svc-{i}"),
                9000 + i,
                "lan",
                "docker",
            )
        })
        .collect();
    for k in [&k_single, &k_batch] {
        k.replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: offers.clone(),
            },
        )
        .unwrap();
    }

    // Mix valid current-generation reports, stale-generation reports, unknown endpoints,
    // and multiple observers on the same endpoint.
    let mut reports = Vec::new();
    for i in 0..12u16 {
        let eid = format!("ep:docker:svc-{i}:192.168.1.50:{}", 9000 + i);
        reports.push(ReadinessReport {
            endpoint_id: eid.clone(),
            generation: "g1".into(), // stale generation -> must be rejected
            observer: "probe-a".into(),
            kind: "http".into(),
            ok: false,
            detail: "stale 500".into(),
            ttl_ms: 5_000,
        });
        reports.push(ReadinessReport {
            endpoint_id: eid.clone(),
            generation: "g2".into(),
            observer: "probe-a".into(),
            kind: "http".into(),
            ok: i % 3 != 0,
            detail: if i % 3 != 0 { "200" } else { "503" }.into(),
            ttl_ms: 5_000,
        });
        if i % 2 == 0 {
            reports.push(ReadinessReport {
                endpoint_id: eid,
                generation: "g2".into(),
                observer: "probe-b".into(),
                kind: "tcp".into(),
                ok: true,
                detail: "connected".into(),
                ttl_ms: 5_000,
            });
        }
    }
    reports.push(ReadinessReport {
        endpoint_id: "ep:docker:nonexistent:192.168.1.50:9999".into(),
        generation: "g2".into(),
        observer: "probe-a".into(),
        kind: "http".into(),
        ok: true,
        detail: "200".into(),
        ttl_ms: 5_000,
    });

    let rev_before_single = k_single.status().revision;
    let rev_before_batch = k_batch.status().revision;
    for r in &reports {
        k_single.report_readiness(&op, r.clone()).unwrap();
    }
    k_batch
        .report_readiness_batch(&op, reports.clone())
        .unwrap();
    // Batch commits in ONE publish pass (at most 1 revision bump per changed table:
    // evidence, endpoints, services = 3) vs N separate passes for individual calls.
    let single_delta = k_single.status().revision - rev_before_single;
    let batch_delta = k_batch.status().revision - rev_before_batch;
    assert!(
        batch_delta <= 3 && batch_delta < single_delta / 5,
        "expected single batched publish pass (<=3 revs), got batch={batch_delta}, single={single_delta}"
    );

    // Exact semantic equivalence across all projected tables.
    assert_eq!(
        k_single.store().services.snapshot().rows,
        k_batch.store().services.snapshot().rows
    );
    assert_eq!(
        k_single.store().endpoints.snapshot().rows,
        k_batch.store().endpoints.snapshot().rows
    );
    assert_eq!(
        k_single.store().evidence.snapshot().rows,
        k_batch.store().evidence.snapshot().rows
    );
    assert_eq!(
        k_single.store().offers.snapshot().rows,
        k_batch.store().offers.snapshot().rows
    );

    // Advance clock to exact expiry boundary and refresh via batch: must commit in ONE
    // publish pass (<= 3 table bumps, zero intermediate expired publish!).
    clock_b.advance_ms(5_000);
    let rev_before_refresh = k_batch.status().revision;
    let mut watch_rx = k_batch.store().services.subscribe();
    let _ = watch_rx.borrow_and_update();
    let refresh: Vec<ReadinessReport> = (0..12u16)
        .map(|i| ReadinessReport {
            endpoint_id: format!("ep:docker:svc-{i}:192.168.1.50:{}", 9000 + i),
            generation: "g2".into(),
            observer: "probe-a".into(),
            kind: "http".into(),
            ok: true,
            detail: "200 refreshed".into(),
            ttl_ms: 5_000,
        })
        .collect();
    k_batch.report_readiness_batch(&op, refresh).unwrap();
    let refresh_delta = k_batch.status().revision - rev_before_refresh;
    assert!(
        refresh_delta <= 3,
        "refreshing expiring evidence in a batch must publish in a single pass (<=3 revs), got {refresh_delta}"
    );
    assert!(
        k_batch
            .store()
            .services
            .snapshot()
            .rows
            .iter()
            .all(|s| s.ready),
        "all refreshed services must be ready"
    );
}

fn grant_report(owner: &str, observer: &str) -> ReadinessReport {
    ReadinessReport {
        endpoint_id: koi_wire::endpoint_id_for(owner, "demo", "192.168.1.50", 8000),
        generation: "g1".into(),
        observer: observer.into(),
        kind: "http".into(),
        ok: true,
        detail: "ok".into(),
        ttl_ms: 60000,
    }
}
fn grant_offer(owner: &str) -> ReplaceOffersRequest {
    ReplaceOffersRequest {
        owner: owner.into(),
        offers: vec![inference_offer(
            "demo", "g1", owner, 8000, "lan", "workload",
        )],
    }
}

#[test]
fn workload_prefix_grants_match_queries_aggregates_evidence_and_explain() {
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    let caller = CallerContext::workload("workload", "app", None);
    for owner in ["app", "app:child", "app/child", "apple"] {
        kernel.replace_offers(&op, grant_offer(owner)).unwrap();
        kernel
            .report_readiness(&op, grant_report(owner, "fixture"))
            .unwrap();
    }
    for source in [
        Source::Services,
        Source::Endpoints,
        Source::Offers,
        Source::Evidence,
    ] {
        let n = kernel
            .ask(
                &caller,
                &QueryRequest {
                    source,
                    output: QueryOutput::Count,
                    query: Default::default(),
                },
            )
            .unwrap()
            .value;
        assert_eq!(n, json!(3), "{source:?}");
    }
    for name in ["apple", "svc:apple:demo", "ep:apple:demo:192.168.1.50:8000"] {
        assert!(!kernel.explain(&caller, name).found);
    }
    assert!(kernel.explain(&caller, "app:child").found);
    assert!(!caller.can_mutate_owner("apple"));
    assert!(caller.can_mutate_owner("app/child"));
    assert!(!CallerContext::workload("workload", "app:", None).can_mutate_owner("app"));
    assert!(CallerContext::workload("workload", "app:", None).can_mutate_owner("app:child"));
}

#[test]
fn workload_evidence_rejects_reserved_scopes_and_observers_before_any_batch_change() {
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    let caller = CallerContext::workload("workload", "app", Some("lan".into()));
    for owner in ["app", "apple"] {
        kernel.replace_offers(&op, grant_offer(owner)).unwrap();
    }
    let rev = kernel.store().revision();
    let valid = grant_report("app", "self");
    for bad in [
        grant_report("apple", "other"),
        grant_report("missing", "other"),
        grant_report("app", "http-probe"),
        grant_report("app", "tcp-probe"),
        grant_report("app", "mdns"),
        grant_report("app", "intent-ledger"),
        grant_report("app", "koi.health"),
    ] {
        assert!(matches!(
            kernel.report_readiness_batch(&caller, vec![valid.clone(), bad]),
            Err(koi::kernel::KernelError::Forbidden(_))
        ));
        assert_eq!(kernel.store().revision(), rev);
    }
    let other = CallerContext::workload("workload", "app", Some("guest".into()));
    assert!(kernel.report_readiness(&other, valid.clone()).is_err());
    kernel.report_readiness(&caller, valid).unwrap();
}

#[tokio::test]
async fn bridge_http_cannot_publish_or_probe_reserved_host_owners() {
    use koi::surfaces::http;
    use koi_wire::client::{ClientError, KoiClient};
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    let server = http::bind_and_serve(
        "127.0.0.1:0".parse().unwrap(),
        kernel.clone(),
        CallerContext::container_bridge("bridge"),
    )
    .await
    .unwrap();
    let client = KoiClient::new(format!("http://{}", server.addr));
    for owner in [
        "operator-route",
        "mdns",
        "docker",
        "k8s:prod",
        "K8S:test",
        "koi-door",
        "podman",
        "kubernetes",
        "koi-routes",
    ] {
        kernel.replace_offers(&op, grant_offer(owner)).unwrap();
        let rev = kernel.store().revision();
        assert!(
            matches!(
                client.report_readiness(&grant_report(owner, "user")).await,
                Err(ClientError::Api { status: 403, .. })
            ),
            "{owner}"
        );
        assert!(
            matches!(
                client.replace_offers(&grant_offer(owner)).await,
                Err(ClientError::Api { status: 403, .. })
            ),
            "{owner}"
        );
        assert_eq!(kernel.store().revision(), rev);
    }
    server.shutdown().await;
}

#[test]
fn siblings_survive_duplicate_input_and_withdraw_independently() {
    let kernel = Kernel::with_clock(ManualClock::new(1000));
    let op = CallerContext::local_operator();
    let replace = |owner: &str, offers| {
        kernel.replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: owner.into(),
                offers,
            },
        )
    };
    let offer = |generation, port| inference_offer("a:b", generation, "A", port, "lan", "app");
    let conflicts = vec![offer("old", 80), offer("other", 81), offer("new", 80)];
    assert!(replace("app", conflicts).is_err());
    assert!(kernel.store().offers.snapshot().rows.is_empty());
    let payload = || vec![offer("new", 80), offer("other", 81), offer("new", 80)];
    let rev = replace("app", payload()).unwrap();
    assert_eq!(replace("app", payload()).unwrap(), rev);
    let store = kernel.store();
    let rows = store.offers.snapshot();
    assert_eq!(rows.rows.len(), 2);
    assert_ne!(rows.rows[0].offer_id, rows.rows[1].offer_id);
    assert_eq!(store.services.snapshot().rows[0].endpoint_count, 2);
    assert_eq!(store.endpoints.snapshot().rows[0].generation, "new");
    replace(
        "app:a",
        vec![inference_offer("b", "new", "B", 80, "lan", "app")],
    )
    .unwrap();
    assert_eq!(store.services.snapshot().rows.len(), 2);
    assert_eq!(store.endpoints.snapshot().rows.len(), 3);
    replace("app:a", vec![]).unwrap();
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: "ep:app:a%3Ab:192.168.1.50:80".into(),
                generation: "new".into(),
                observer: "app".into(),
                kind: "http".into(),
                ok: true,
                detail: String::new(),
                ttl_ms: 1000,
            },
        )
        .unwrap();
    assert!(store.services.snapshot().rows[0].ready);
    replace("app", vec![offer("other", 81)]).unwrap();
    assert!(store.evidence.snapshot().rows.is_empty());
    assert_eq!(store.endpoints.snapshot().rows.len(), 1);
    assert!(!store.services.snapshot().rows[0].ready);
}

fn row_query(source: Source, query: Value) -> QueryRequest {
    QueryRequest {
        source,
        output: QueryOutput::Rows,
        query: WireQuery::try_from(query).unwrap(),
    }
}

#[test]
fn permits_seal_rows_and_columns_before_analytics() {
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    for (owner, scope) in [("mdns", "lan"), ("app", "lan"), ("apple", "guest")] {
        kernel
            .replace_offers(
                &op,
                ReplaceOffersRequest {
                    owner: owner.into(),
                    offers: vec![inference_offer(
                        "demo",
                        "private-gen",
                        owner,
                        9000,
                        scope,
                        owner,
                    )],
                },
            )
            .unwrap();
    }
    let pond = CallerContext::pond_read_only();
    for (caller, count) in [
        (&op, 3),
        (&pond, 1),
        (&CallerContext::workload("worker", "app", None), 1),
        (&CallerContext::scoped_reader("agent", "lan"), 2),
    ] {
        let summary = kernel
            .ask(
                caller,
                &row_query(Source::Endpoints, json!({"aggregate":{"n":{"op":"count"}}})),
            )
            .unwrap();
        assert_eq!(summary.value, json!({"n":count}));
    }
    let rows = kernel
        .ask(&pond, &QueryRequest::rows(Source::Endpoints))
        .unwrap()
        .value;
    assert_eq!(rows[0]["observer"], "redacted");
    assert!(rows[0].get("owner").is_none());
    for query in [
        json!({"select":["generation"]}),
        json!({"filter":{"field":"observer","op":"eq","value":"secret"}}),
        json!({"order_by":[{"field":"owner"}]}),
        json!({"group_by":["owner"],"aggregate":{"n":{"op":"count"}}}),
    ] {
        assert!(
            kernel
                .ask(&pond, &row_query(Source::Endpoints, query))
                .is_err()
        );
    }
}

#[test]
fn prepared_windows_groups_distinct_and_keyset_pages() {
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    for owner in ["app", "app:worker", "apple"] {
        kernel.replace_offers(&op, grant_offer(owner)).unwrap();
    }
    let caller = CallerContext::workload("worker", "app", None);
    let ask = |q| {
        kernel
            .ask(&caller, &row_query(Source::Services, q))
            .unwrap()
            .value
    };
    assert_eq!(
        ask(json!({"group_by":["project"],"aggregate":{"n":{"op":"count"}}})),
        json!([{"project":"lab","n":2}])
    );
    assert_eq!(
        ask(json!({"distinct":true,"select":["project"]})),
        json!([{"project":"lab"}])
    );
    assert_eq!(
        ask(
            json!({"per_group":{"group_by":["project"],"order_by":[{"field":"name"}],"take":1},"select":["name"]})
        ),
        json!([{"name":"app"}])
    );
    let mut page = json!({"page":true,"order_by":[{"field":"service_id"}],"take":1});
    let first = ask(page.clone());
    assert_eq!(first["has_more"], true);
    page["cursor"] = first["next_cursor"].clone();
    let last = ask(page);
    assert_eq!(last["has_more"], false);
    assert_eq!(first["items"][0]["name"], "app:worker");
    assert_eq!(last["items"][0]["name"], "app");
}

#[test]
fn tracing_contains_lifecycle_without_row_or_denial_details() {
    // Isolate tracing's process-wide callsite cache from concurrent queries.
    const CHILD: &str = "KOI_TRACE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tracing_contains_lifecycle_without_row_or_denial_details",
                "--quiet",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
        return;
    }
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    kernel
        .replace_offers(&op, grant_offer("payload-sentinel"))
        .unwrap();
    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(log.reopen().unwrap())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        kernel
            .ask(&op, &QueryRequest::rows(Source::Services))
            .unwrap();
        assert!(
            kernel
                .ask(
                    &CallerContext::pond_read_only(),
                    &row_query(
                        Source::Services,
                        json!({"filter":{"field":"owner","op":"eq","value":"denial-sentinel"}})
                    )
                )
                .is_err()
        );
    });
    let log = std::fs::read_to_string(log.path()).unwrap();
    assert!(log.contains("linqr.finish"), "{log}");
    assert!(!log.contains("sentinel") && !log.contains("private attribution"));
}

#[tokio::test]
async fn unrelated_offer_does_not_wake_probers_or_publishers() {
    use futures_util::FutureExt;
    let k = Kernel::new();
    let op = CallerContext::local_operator();
    let mut probes = k.watch_probe_targets();
    let mut published = k.watch_published_offers();
    assert!(probes.next().await.unwrap().is_empty());
    assert!(published.next().await.unwrap().is_empty());
    let mut request = grant_offer("quiet");
    request.offers[0].exposure = ExposurePolicy::LocalOnly;
    request.offers[0].readiness = ReadinessMode::Declared;
    k.replace_offers(&op, request).unwrap();
    assert!(probes.next().now_or_never().is_none());
    assert!(published.next().now_or_never().is_none());
    k.replace_offers(&op, grant_offer("visible")).unwrap();
    assert_eq!(probes.next().await.unwrap().len(), 1);
    assert_eq!(published.next().await.unwrap().len(), 1);

    // A failed batch cannot withdraw demand or duplicate the recovery.
    let store = k.store();
    let original = store.offers.snapshot();
    let mut invalid = original.rows.clone();
    invalid.push(invalid[0].clone());
    for rows in [invalid, original.rows.clone()] {
        store
            .offers
            .publish_if_changed(rows, Coverage::Available, store.global_rev_counter());
        assert!(probes.next().now_or_never().is_none());
        assert!(published.next().now_or_never().is_none());
    }
}

#[tokio::test]
async fn keyed_watch_reconciles_coalesced_revisions_and_ignores_hidden_edits() {
    use futures_util::FutureExt;
    use linqr_stream::KeyedChange;
    let k = Kernel::new();
    let op = CallerContext::local_operator();
    let caller = CallerContext::workload("worker", "app", None);
    let mut stream = k
        .watch_keyed(
            &caller,
            &row_query(Source::Services, json!({"select":["service_id","name"]})),
        )
        .unwrap();
    assert_eq!(
        stream.next().await.unwrap().unwrap().value,
        KeyedChange::Baseline(vec![])
    );
    k.replace_offers(&op, grant_offer("apple")).unwrap();
    assert!(stream.next().now_or_never().is_none());
    for owner in ["app", "app:child"] {
        k.replace_offers(&op, grant_offer(owner)).unwrap();
    }
    let KeyedChange::Batch(batch) = stream.next().await.unwrap().unwrap().value else {
        panic!("expected batch")
    };
    assert_eq!(batch.len(), 2);
    let mut req = grant_offer("app");
    req.offers[0].generation = "new".into();
    k.replace_offers(&op, req).unwrap();
    assert!(stream.next().now_or_never().is_none());
    assert!(
        k.watch_keyed(&op, &row_query(Source::Services, json!({"take":1})))
            .is_err()
    );
}
