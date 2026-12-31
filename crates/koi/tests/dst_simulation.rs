//! Deterministic Simulation Testing (DST) suite for Koi's core invariants.
//!
//! Uses a self-contained deterministic PRNG (`xorshift64*`) and injected clocks
//! so every chaos sequence, network partition, packet reordering, and key
//! generation is 100% reproducible, fast, and zero-flake.

#![allow(clippy::unwrap_used)]

use futures_util::{FutureExt, StreamExt};
use koi::kernel::Kernel;
use koi::kernel::clock::{Clock, ManualClock};
use koi::kernel::grant::CallerContext;
use koi::kernel::query::AnswerStream;
use koi::network::mdns::{MdnsCache, build_announcement_packet};
use koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS;
use koi_roster::{
    AdmissionEvidence, ApplyOutcome, Duty, KeyPair, LinkTable, MachineKeyId, MemberEntry,
    MeshStore, RosterBody, RosterError, RosterMode, SignedRoster, SpacePin, WaitPolicy,
};
use koi_wire::{
    Answer, Coverage, EndpointRow, ExposurePolicy, Lifetime, Locality, OfferRow, OfferSpec,
    OwnerCoverageUpdate, QueryOutput, QueryRequest, ReadinessMode, ReadinessReport,
    ReplaceOffersRequest, ServiceRow, Source,
};
use linqr_wire::{WireFilter, WireOp, WireQuery};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Self-contained deterministic PRNG (`xorshift64*`).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() % (upper as u64)) as usize
    }

    fn gen_range_u64(&mut self, low: u64, high_inclusive: u64) -> u64 {
        debug_assert!(low <= high_inclusive);
        let span = high_inclusive - low + 1;
        low + (self.next_u64() % span)
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }

    fn next_seed_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, _) in out.as_chunks_mut::<8>().0.iter_mut().zip(0..4) {
            *chunk = self.next_u64().to_le_bytes();
        }
        out
    }
}

// =============================================================================
// 1. Kernel + LinqR 200-step chaos simulation
// =============================================================================

#[derive(Clone)]
struct TrackedOffer {
    spec: OfferSpec,
    stale_generations: Vec<String>,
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

fn make_offer(
    owner: &str,
    slot_idx: usize,
    gen_num: u64,
    port: u16,
    kind: &str,
    scope: &str,
    origin: &str,
) -> OfferSpec {
    OfferSpec {
        stable_id: format!("{owner}-svc-{slot_idx}"),
        generation: format!("gen-{gen_num}"),
        service_name: format!("{owner}-model-{slot_idx}"),
        kind: kind.to_owned(),
        host: format!("host-{slot_idx}"),
        address: format!("192.168.10.{}", 10 + slot_idx),
        port,
        locality: Locality::Lan,
        network_scope: scope.to_owned(),
        scheme: "http".to_owned(),
        project: "dst".to_owned(),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Http {
            path: "/health".to_owned(),
        },
        origin: origin.to_owned(),
    }
}

fn endpoint_id_for(owner: &str, spec: &OfferSpec) -> String {
    koi_wire::endpoint_id_for(owner, &spec.stable_id, &spec.address, spec.port)
}

fn drain_watch_and_verify(
    stream: &mut AnswerStream,
    previous: &mut Option<Answer<Value>>,
    kernel: &Kernel,
    caller: &CallerContext,
    req: &QueryRequest,
    label: &str,
) {
    let mut latest: Option<Answer<Value>> = None;
    // This simulation drains synchronously. Tokio can otherwise return
    // Pending solely to yield after the per-task cooperative budget runs out.
    while let Some(item) = tokio::task::unconstrained(stream.next()).now_or_never() {
        let answer = item
            .expect("watch stream ended unexpectedly")
            .expect("watch query failed");
        latest = Some(answer);
    }
    let fresh = kernel.ask(caller, req).expect("fresh ask failed");
    if previous
        .as_ref()
        .is_none_or(|old| old.value != fresh.value || old.coverage != fresh.coverage)
    {
        assert!(
            latest.is_some(),
            "{label} failed to deliver a changed answer"
        );
    }
    if let Some(emitted) = latest {
        assert_eq!(
            emitted.value, fresh.value,
            "{label} watch emission diverged from fresh kernel.ask()"
        );
        assert_eq!(
            emitted.coverage, fresh.coverage,
            "{label} watch coverage diverged from fresh kernel.ask()"
        );
    }
    *previous = Some(fresh);
}

fn assert_caller_isolation(kernel: &Kernel, pond: &CallerContext, lan_reader: &CallerContext) {
    // Pond receives the permitted projection, which excludes private attribution.
    #[derive(Debug, serde::Deserialize)]
    struct PondRow {
        origin: String,
        network_scope: String,
    }
    let pond_svcs: Vec<PondRow> = serde_json::from_value(
        kernel
            .ask(pond, &QueryRequest::rows(Source::Services))
            .expect("pond services ask")
            .value,
    )
    .expect("deserialize pond services");
    for svc in &pond_svcs {
        assert_eq!(
            svc.origin, "mdns",
            "PondReadOnly leaked non-mdns service: {svc:?}"
        );
        assert_eq!(
            svc.network_scope, "lan",
            "PondReadOnly leaked non-lan service: {svc:?}"
        );
    }

    let pond_eps: Vec<PondRow> = serde_json::from_value(
        kernel
            .ask(pond, &QueryRequest::rows(Source::Endpoints))
            .expect("pond endpoints ask")
            .value,
    )
    .expect("deserialize pond endpoints");
    for ep in &pond_eps {
        assert_eq!(
            ep.origin, "mdns",
            "PondReadOnly leaked non-mdns endpoint: {ep:?}"
        );
        assert_eq!(
            ep.network_scope, "lan",
            "PondReadOnly leaked non-lan endpoint: {ep:?}"
        );
    }

    let lan_svcs: Vec<ServiceRow> = serde_json::from_value(
        kernel
            .ask(lan_reader, &QueryRequest::rows(Source::Services))
            .expect("lan services ask")
            .value,
    )
    .expect("deserialize lan services");
    for svc in &lan_svcs {
        assert_ne!(
            svc.network_scope, "guest-vlan",
            "lan-scoped reader leaked guest-vlan service: {svc:?}"
        );
        assert_eq!(svc.network_scope, "lan");
    }

    let lan_eps: Vec<EndpointRow> = serde_json::from_value(
        kernel
            .ask(lan_reader, &QueryRequest::rows(Source::Endpoints))
            .expect("lan endpoints ask")
            .value,
    )
    .expect("deserialize lan endpoints");
    for ep in &lan_eps {
        assert_ne!(
            ep.network_scope, "guest-vlan",
            "lan-scoped reader leaked guest-vlan endpoint: {ep:?}"
        );
        assert_eq!(ep.network_scope, "lan");
    }
}

#[tokio::test]
async fn dst_kernel_linqr_200_step_chaos() {
    const CHAOS_SEED: u64 = 0xD570_0001_2026_0001;
    for seed in [CHAOS_SEED, CHAOS_SEED ^ 0x1234_abcd] {
        run_kernel_linqr_200_step_chaos(seed);
    }
}

fn run_kernel_linqr_200_step_chaos(seed: u64) {
    const TOTAL_STEPS: usize = 200;
    const PHASE_LEN: usize = 20;
    const QUIET_TICKS: usize = 10;
    const QUIET_TICK_MS: u64 = 100;

    let mut rng = Rng::new(seed);
    let clock = ManualClock::new(10_000);
    let kernel = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();
    let pond = CallerContext::pond_read_only();
    let lan_reader = CallerContext::scoped_reader("lan-agent", "lan");

    let req_exists = ready_inference_query(QueryOutput::Exists);
    let req_count = ready_inference_query(QueryOutput::CountServices);
    let req_rows = ready_inference_query(QueryOutput::Rows);

    let mut w_exists = kernel
        .watch(&lan_reader, &req_exists)
        .expect("watch exists");
    let mut w_count = kernel.watch(&lan_reader, &req_count).expect("watch count");
    let mut w_rows = kernel.watch(&lan_reader, &req_rows).expect("watch rows");

    let (mut last_exists, mut last_count, mut last_rows) = (None, None, None);
    // Drain initial watch snapshots and verify against ask().
    drain_watch_and_verify(
        &mut w_exists,
        &mut last_exists,
        &kernel,
        &lan_reader,
        &req_exists,
        "Exists",
    );
    drain_watch_and_verify(
        &mut w_count,
        &mut last_count,
        &kernel,
        &lan_reader,
        &req_count,
        "CountServices",
    );
    drain_watch_and_verify(
        &mut w_rows,
        &mut last_rows,
        &kernel,
        &lan_reader,
        &req_rows,
        "Rows",
    );

    let owners = ["docker", "mdns", "hidden-vlan"];
    let mut owner_offers: BTreeMap<&'static str, BTreeMap<usize, TrackedOffer>> = BTreeMap::new();
    let mut owner_unavailable: BTreeMap<&'static str, bool> = BTreeMap::new();
    for owner in owners {
        owner_offers.insert(owner, BTreeMap::new());
        owner_unavailable.insert(owner, false);
    }

    let mut next_gen: u64 = 1;
    let mut stale_injections_tested: usize = 0;
    let mut gen_bumps_tested: usize = 0;

    for step in 1..=TOTAL_STEPS {
        let action = rng.gen_range(100);
        let owner = owners[rng.gen_range(owners.len())];
        let (scope, origin) = match owner {
            "docker" => ("lan", "docker"),
            "mdns" => ("lan", "mdns"),
            "hidden-vlan" => ("guest-vlan", "app"),
            _ => unreachable!(),
        };

        if action < 30 {
            // Add, remove, or recreate (same-port generation bump) an offer for `owner`.
            let slot_idx = rng.gen_range(4);
            let slots = owner_offers.get_mut(owner).expect("owner map");
            let sub = rng.gen_range(3);
            if sub == 0 && slots.contains_key(&slot_idx) {
                // Remove offer.
                slots.remove(&slot_idx);
            } else {
                next_gen += 1;
                let kind = if slot_idx < 3 {
                    "_inference._tcp"
                } else {
                    "_http._tcp"
                };
                if let Some(existing) = slots.get_mut(&slot_idx) {
                    // Same-port recreation with bumped generation.
                    let old_gen = existing.spec.generation.clone();
                    let port = existing.spec.port;
                    existing.stale_generations.push(old_gen);
                    existing.spec =
                        make_offer(owner, slot_idx, next_gen, port, kind, scope, origin);
                    gen_bumps_tested += 1;
                } else {
                    let port = 8000 + (slot_idx as u16) * 10 + (rng.gen_range(5) as u16);
                    let spec = make_offer(owner, slot_idx, next_gen, port, kind, scope, origin);
                    slots.insert(
                        slot_idx,
                        TrackedOffer {
                            spec,
                            stale_generations: Vec::new(),
                        },
                    );
                }
            }

            let specs: Vec<OfferSpec> = slots.values().map(|t| t.spec.clone()).collect();
            kernel
                .replace_offers(
                    &op,
                    ReplaceOffersRequest {
                        owner: owner.to_owned(),
                        offers: specs,
                    },
                )
                .expect("replace_offers");
            *owner_unavailable.get_mut(owner).expect("avail") = false;
        } else if action < 60 {
            // Fresh readiness report for a current offer.
            let slots = owner_offers.get_mut(owner).expect("owner map");
            if !slots.is_empty() {
                let pick = rng.gen_range(slots.len());
                let tracked = slots.values_mut().nth(pick).expect("non-empty slots");
                let ok = rng.gen_range(5) != 0; // 80% ready, 20% unhealthy
                let ttl_ms = rng.gen_range_u64(3_000, 12_000);
                let ep_id = endpoint_id_for(owner, &tracked.spec);
                let gen_str = kernel
                    .store()
                    .endpoints
                    .snapshot()
                    .rows
                    .iter()
                    .find(|ep| ep.endpoint_id == ep_id)
                    .expect("active admission")
                    .generation
                    .clone();

                kernel
                    .report_readiness(
                        &op,
                        ReadinessReport {
                            endpoint_id: ep_id,
                            generation: gen_str,
                            observer: "http-probe".to_owned(),
                            kind: "http".to_owned(),
                            ok,
                            detail: if ok { "200 OK" } else { "503" }.to_owned(),
                            ttl_ms,
                        },
                    )
                    .expect("report_readiness");
            }
        } else if action < 80 {
            // Inject a stale-generation readiness report and assert it NEVER marks the
            // newer generation ready.
            let eps_before: Vec<EndpointRow> = serde_json::from_value(
                kernel
                    .ask(&op, &QueryRequest::rows(Source::Endpoints))
                    .expect("ask endpoints before stale")
                    .value,
            )
            .expect("deserialize endpoints");
            let unready_ids: BTreeSet<String> = eps_before
                .iter()
                .filter(|e| !e.ready)
                .map(|e| e.endpoint_id.clone())
                .collect();

            let mut candidates: Vec<(&'static str, &TrackedOffer, String)> = Vec::new();
            for (&ow, slots) in &owner_offers {
                for tracked in slots.values() {
                    let ep_id = endpoint_id_for(ow, &tracked.spec);
                    if unready_ids.contains(&ep_id)
                        && let Some(stale) = tracked.stale_generations.last()
                    {
                        candidates.push((ow, tracked, stale.clone()));
                    }
                }
            }
            if !candidates.is_empty() {
                let idx = rng.gen_range(candidates.len());
                let (ow, tracked, stale_gen) = candidates[idx].clone();
                let ep_id = endpoint_id_for(ow, &tracked.spec);
                let cur_gen = eps_before
                    .iter()
                    .find(|ep| ep.endpoint_id == ep_id)
                    .expect("active admission")
                    .generation
                    .clone();
                assert_ne!(cur_gen, stale_gen);
                kernel
                    .report_readiness(
                        &op,
                        ReadinessReport {
                            endpoint_id: ep_id.clone(),
                            generation: stale_gen,
                            observer: "late-probe".to_owned(),
                            kind: "http".to_owned(),
                            ok: true,
                            detail: "stale-gen-200".to_owned(),
                            ttl_ms: 10_000,
                        },
                    )
                    .expect("stale report_readiness");
                stale_injections_tested += 1;

                let eps: Vec<EndpointRow> = serde_json::from_value(
                    kernel
                        .ask(&op, &QueryRequest::rows(Source::Endpoints))
                        .expect("ask endpoints")
                        .value,
                )
                .expect("deserialize endpoints");
                let ep = eps
                    .iter()
                    .find(|e| e.endpoint_id == ep_id)
                    .expect("endpoint must still exist");
                assert_eq!(ep.generation, cur_gen);
                assert!(
                    !ep.ready,
                    "stale generation readiness report marked newer generation {cur_gen} ready on {ep_id}"
                );
            }
        } else if action < 90 {
            // Owner disconnect (Coverage::Unavailable) or reconnect (Coverage::Available).
            let is_unavail = owner_unavailable.get_mut(owner).expect("avail");
            *is_unavail = !*is_unavail;
            let coverage = if *is_unavail {
                Coverage::Unavailable {
                    reason: format!("{owner} disconnected"),
                }
            } else {
                Coverage::Available
            };
            kernel
                .set_owner_coverage(
                    &op,
                    OwnerCoverageUpdate {
                        owner: owner.to_owned(),
                        coverage,
                    },
                )
                .expect("set_owner_coverage");
        } else {
            // Advance ManualClock and run kernel.tick().
            let delta = rng.gen_range_u64(250, 2_500);
            clock.advance_ms(delta);
            let _ = kernel.tick();
        }

        // Verify all 3 live watches match fresh ask() whenever they emit.
        drain_watch_and_verify(
            &mut w_exists,
            &mut last_exists,
            &kernel,
            &lan_reader,
            &req_exists,
            "Exists",
        );
        drain_watch_and_verify(
            &mut w_count,
            &mut last_count,
            &kernel,
            &lan_reader,
            &req_count,
            "CountServices",
        );
        drain_watch_and_verify(
            &mut w_rows,
            &mut last_rows,
            &kernel,
            &lan_reader,
            &req_rows,
            "Rows",
        );

        // Verify PondReadOnly and lan-scoped isolation invariants every step.
        assert_caller_isolation(&kernel, &pond, &lan_reader);

        // End of chaos phase: settle any imminent expiries within the next quiet window,
        // then verify 10 quiet 100ms ticks produce ZERO extra FactStore revisions.
        if step % PHASE_LEN == 0 {
            let ev_rows: Vec<koi_wire::EvidenceRow> = serde_json::from_value(
                kernel
                    .ask(&op, &QueryRequest::rows(Source::Evidence))
                    .expect("ask evidence")
                    .value,
            )
            .expect("deserialize evidence");
            let now_ms = clock.now_ms();
            let mut settled = now_ms;
            loop {
                let horizon = settled + (QUIET_TICKS as u64) * QUIET_TICK_MS;
                let Some(next) = ev_rows
                    .iter()
                    .map(|e| e.expires_at_ms)
                    .filter(|&exp| exp > settled && exp <= horizon)
                    .max()
                else {
                    break;
                };
                settled = next;
            }
            if settled > now_ms {
                let max_imminent = settled;
                clock.set_ms(max_imminent);
                let _ = kernel.tick();
                drain_watch_and_verify(
                    &mut w_exists,
                    &mut last_exists,
                    &kernel,
                    &lan_reader,
                    &req_exists,
                    "Exists",
                );
                drain_watch_and_verify(
                    &mut w_count,
                    &mut last_count,
                    &kernel,
                    &lan_reader,
                    &req_count,
                    "CountServices",
                );
                drain_watch_and_verify(
                    &mut w_rows,
                    &mut last_rows,
                    &kernel,
                    &lan_reader,
                    &req_rows,
                    "Rows",
                );
            }

            let rev_before = kernel.store().revision();
            for _ in 0..QUIET_TICKS {
                clock.advance_ms(QUIET_TICK_MS);
                let changed = kernel.tick();
                assert!(
                    !changed,
                    "quiet 100ms tick before next expiry unexpectedly mutated ledger at step {step}"
                );
                assert_eq!(
                    kernel.store().revision(),
                    rev_before,
                    "quiet 100ms tick bumped FactStore revision at step {step}"
                );
                assert!(
                    tokio::task::unconstrained(w_exists.next())
                        .now_or_never()
                        .is_none(),
                    "Exists watch emitted during quiet ticks at step {step}"
                );
                assert!(
                    tokio::task::unconstrained(w_count.next())
                        .now_or_never()
                        .is_none(),
                    "CountServices watch emitted during quiet ticks at step {step}"
                );
                assert!(
                    tokio::task::unconstrained(w_rows.next())
                        .now_or_never()
                        .is_none(),
                    "Rows watch emitted during quiet ticks at step {step}"
                );
            }
        }
    }

    assert!(
        gen_bumps_tested > 0,
        "simulation must exercise same-port generation bumps"
    );
    assert!(
        stale_injections_tested > 0,
        "simulation must exercise stale-generation readiness injection"
    );
}

// =============================================================================
// 2. Certmesh 50-node ADR-048 chaos, partitions, and checkpoints
// =============================================================================

struct SimNode {
    key: KeyPair,
    name: String,
    store: MeshStore,
    links: LinkTable,
}

fn build_member_entry(
    key: &KeyPair,
    name: String,
    duties: Vec<Duty>,
    evidence: AdmissionEvidence,
    admitted_at_ms: u64,
) -> MemberEntry {
    MemberEntry {
        key_id: key.key_id(),
        public_key: key.public_key().clone(),
        name,
        duties,
        tags: Vec::new(),
        evidence,
        admitted_at_ms,
    }
}

#[test]
fn dst_certmesh_50_node_chaos_partitions_and_checkpoints() {
    const MESH_SEED: u64 = 0xC327_5050_2026_0002;
    for seed in [MESH_SEED, MESH_SEED ^ 0x1234_abcd] {
        run_certmesh_50_node_chaos_partitions_and_checkpoints(seed);
    }
}

fn run_certmesh_50_node_chaos_partitions_and_checkpoints(seed: u64) {
    const NODE_COUNT: usize = 50;
    const BASE_TIME_MS: u64 = 1_700_000_000_000;

    let mut rng = Rng::new(seed);

    let recovery_key = KeyPair::from_seed(&rng.next_seed_32()).expect("recovery key");
    let operator_key = KeyPair::from_seed(&rng.next_seed_32()).expect("operator key");

    let mut node_keys = Vec::with_capacity(NODE_COUNT);
    for _ in 0..NODE_COUNT {
        node_keys.push(KeyPair::from_seed(&rng.next_seed_32()).expect("node key"));
    }

    // Found genesis roster with 2 keepers (node-00 and node-01).
    let founder_members = vec![
        build_member_entry(
            &node_keys[0],
            "node-00".into(),
            vec![Duty::Keeper, Duty::GuestIssuer, Duty::LanNames],
            AdmissionEvidence::Recovery,
            BASE_TIME_MS,
        ),
        build_member_entry(
            &node_keys[1],
            "node-01".into(),
            vec![Duty::Keeper],
            AdmissionEvidence::Recovery,
            BASE_TIME_MS,
        ),
    ];
    let genesis_body = RosterBody {
        space_name: "dst-mesh".into(),
        suffix: "mesh.internal".into(),
        mode: RosterMode::Automatic,
        epoch: 0,
        number: 1,
        prev_hash: None,
        web_root_sha256: None,
        recovery_key_id: recovery_key.key_id(),
        recovery_public_key: recovery_key.public_key().clone(),
        operator_key_id: operator_key.key_id(),
        operator_public_key: operator_key.public_key().clone(),
        members: founder_members,
        removed_keys: Vec::new(),
        restored_keys: Vec::new(),
        stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
        signed_at_ms: BASE_TIME_MS,
    };
    let genesis = SignedRoster::sign(genesis_body, &recovery_key, None).expect("sign genesis");
    let pin = SpacePin(genesis.hash.clone());

    let mut nodes: Vec<SimNode> = node_keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| {
            let key_id = key.key_id();
            let store = if i < 2 {
                MeshStore::from_genesis(key_id.clone(), genesis.clone(), true)
                    .expect("founder from_genesis")
            } else {
                let mut s = MeshStore::asking(key_id.clone(), pin.clone(), None);
                s.apply_roster(genesis.clone())
                    .expect("joiner adopts genesis");
                s
            };
            let links = LinkTable::new(key_id, WaitPolicy::default());
            SimNode {
                key,
                name: format!("node-{i:02}"),
                store,
                links,
            }
        })
        .collect();

    // Phase A: Admit the remaining 48 members across 8 batch rosters (6 members each)
    // and gossip out-of-order across randomized subsets.
    const ADMIT_BATCH_SIZE: usize = 6;
    let mut admission_rosters = Vec::new();
    let mut prev_roster = genesis.clone();
    for (batch_idx, chunk) in nodes[2..].chunks(ADMIT_BATCH_SIZE).enumerate() {
        let mut body = prev_roster.body.clone();
        body.number += 1;
        body.prev_hash = Some(prev_roster.hash.clone());
        body.signed_at_ms = BASE_TIME_MS + ((batch_idx as u64) + 1) * 100;
        for node in chunk {
            body.members.push(build_member_entry(
                &node.key,
                node.name.clone(),
                Vec::new(),
                AdmissionEvidence::Invite,
                body.signed_at_ms,
            ));
        }
        let signed = SignedRoster::sign(body, &operator_key, None).expect("sign admission");
        prev_roster = signed.clone();
        admission_rosters.push(signed);
    }

    // Randomized partial out-of-order gossip of intermediate admission rosters.
    let mut node_indices: Vec<usize> = (0..NODE_COUNT).collect();
    for roster in &admission_rosters {
        rng.shuffle(&mut node_indices);
        for &n_idx in &node_indices[..6] {
            let _ = nodes[n_idx]
                .store
                .apply_roster(roster.clone())
                .expect("gossip intermediate roster");
        }
    }
    // Deliver a shuffled pair including the final 50-member roster to every node.
    let final_admission = admission_rosters.last().expect("final admission").clone();
    for node in &mut nodes {
        let mut bundle = vec![
            admission_rosters[rng.gen_range(admission_rosters.len())].clone(),
            final_admission.clone(),
        ];
        rng.shuffle(&mut bundle);
        for r in bundle {
            let _ = node.store.apply_roster(r).expect("converge admissions");
        }
        assert_eq!(node.store.active_members().len(), NODE_COUNT);
        assert_eq!(
            node.store.current().map(|r| &r.hash),
            Some(&final_admission.hash)
        );
    }

    // Phase B: Concurrent operator approvals at the same `(epoch, number)` with differing
    // member changes, delivered in opposite orders to the two halves of the 50 nodes.
    let mut body_a = final_admission.body.clone();
    body_a.number += 1;
    body_a.prev_hash = Some(final_admission.hash.clone());
    body_a.signed_at_ms = BASE_TIME_MS + 10_000;
    body_a.members[2].duties.push(Duty::LanNames);
    let roster_a = SignedRoster::sign(body_a, &operator_key, None).expect("sign concurrent A");

    let mut body_b = final_admission.body.clone();
    body_b.number += 1;
    body_b.prev_hash = Some(final_admission.hash.clone());
    body_b.signed_at_ms = BASE_TIME_MS + 10_500;
    body_b.members[3].duties.push(Duty::LanNames);
    let roster_b = SignedRoster::sign(body_b, &operator_key, None).expect("sign concurrent B");

    let expected_winner = if roster_a.hash < roster_b.hash {
        roster_a.clone()
    } else {
        roster_b.clone()
    };

    for (i, node) in nodes.iter_mut().enumerate() {
        let order = if i < NODE_COUNT / 2 {
            [roster_a.clone(), roster_b.clone()]
        } else {
            [roster_b.clone(), roster_a.clone()]
        };
        for r in order {
            let _ = node.store.apply_roster(r).expect("apply concurrent roster");
        }
        assert_eq!(
            node.store.current().map(|r| &r.hash),
            Some(&expected_winner.hash),
            "node {i} failed to converge to lowest-hash tie-breaker"
        );
    }

    // Phase C: Removal of 5 nodes + rogue operator re-list attempt.
    let removed_indices = [45usize, 46, 47, 48, 49];
    let removed_keys: Vec<MachineKeyId> = removed_indices
        .iter()
        .map(|&i| nodes[i].key.key_id())
        .collect();
    let removed_set: BTreeSet<MachineKeyId> = removed_keys.iter().cloned().collect();

    let mut remove_body = expected_winner.body.clone();
    remove_body.number += 1;
    remove_body.prev_hash = Some(expected_winner.hash.clone());
    remove_body.signed_at_ms = BASE_TIME_MS + 20_000;
    remove_body
        .members
        .retain(|m| !removed_set.contains(&m.key_id));
    remove_body.removed_keys = removed_keys.clone();
    let removal_roster =
        SignedRoster::sign(remove_body, &operator_key, None).expect("sign removal");

    for node in &mut nodes {
        let outcome = node
            .store
            .apply_roster(removal_roster.clone())
            .expect("apply removal");
        assert!(matches!(outcome, ApplyOutcome::Adopted { .. }));
        assert_eq!(node.store.active_members().len(), NODE_COUNT - 5);
    }

    // Rogue operator signs a higher-number roster re-listing node-49 without recovery.
    let target_relist_key = nodes[49].key.key_id();
    let mut rogue_body = removal_roster.body.clone();
    rogue_body.number += 1;
    rogue_body.prev_hash = Some(removal_roster.hash.clone());
    rogue_body.signed_at_ms = BASE_TIME_MS + 21_000;
    rogue_body.removed_keys.retain(|k| k != &target_relist_key);
    rogue_body.members.push(build_member_entry(
        &nodes[49].key,
        nodes[49].name.clone(),
        Vec::new(),
        AdmissionEvidence::Invite,
        rogue_body.signed_at_ms,
    ));
    let rogue_roster = SignedRoster::sign(rogue_body, &operator_key, None).expect("sign rogue");

    for (i, node) in nodes.iter_mut().enumerate() {
        let outcome = node
            .store
            .apply_roster(rogue_roster.clone())
            .expect("apply rogue");
        assert_eq!(
            outcome,
            ApplyOutcome::Adopted {
                newly_removed: Vec::new(),
                forgotten: Vec::new(),
                refused_listed: vec![target_relist_key.clone()],
            },
            "node {i} did not flag rogue re-listed key"
        );
        assert!(
            !node.store.is_listed(&target_relist_key),
            "node {i} wrongly re-admitted removed key"
        );
        assert!(
            node.store
                .active_members()
                .iter()
                .all(|m| m.key_id != target_relist_key),
            "node {i} active_members() still includes refused key"
        );
        assert_eq!(node.store.active_members().len(), NODE_COUNT - 5);
    }

    // Phase D: Recovery key rotation + restoring 1 wrongly removed member + sticky checkpoint.
    let new_recovery_key = KeyPair::from_seed(&rng.next_seed_32()).expect("new recovery key");
    let new_operator_key = KeyPair::from_seed(&rng.next_seed_32()).expect("new operator key");

    let mut rot_body = rogue_roster.body.clone();
    rot_body.epoch = 1;
    rot_body.number += 1;
    rot_body.prev_hash = Some(rogue_roster.hash.clone());
    rot_body.recovery_key_id = new_recovery_key.key_id();
    rot_body.recovery_public_key = new_recovery_key.public_key().clone();
    rot_body.operator_key_id = new_operator_key.key_id();
    rot_body.operator_public_key = new_operator_key.public_key().clone();
    rot_body.restored_keys = vec![target_relist_key.clone()];
    rot_body.signed_at_ms = BASE_TIME_MS + 30_000;
    let rot_roster =
        SignedRoster::sign(rot_body, &recovery_key, Some(&new_recovery_key)).expect("sign rot");

    for (i, node) in nodes.iter_mut().enumerate() {
        let outcome = node
            .store
            .apply_roster(rot_roster.clone())
            .expect("apply recovery rotation");
        assert!(matches!(outcome, ApplyOutcome::Adopted { .. }));
        assert_eq!(
            node.store.checkpoint(),
            Some(rot_roster.hash.as_str()),
            "node {i} missing sticky checkpoint"
        );
        assert!(
            node.store.is_listed(&target_relist_key),
            "node {i} failed to restore node-49 on epoch start"
        );
        assert_eq!(node.store.active_members().len(), NODE_COUNT - 4);
    }

    // Retired old recovery key signs a rival higher-number epoch roster -> MUST be rejected.
    let mut rival_body = rot_roster.body.clone();
    rival_body.epoch = 2;
    rival_body.number = 999;
    rival_body.prev_hash = Some(rot_roster.hash.clone());
    rival_body.signed_at_ms = BASE_TIME_MS + 31_000;
    let rival_roster = SignedRoster::sign(rival_body, &recovery_key, None).expect("sign rival");

    for (i, node) in nodes.iter_mut().enumerate() {
        assert_eq!(
            node.store.apply_roster(rival_roster.clone()),
            Err(RosterError::RetiredRecoveryKey),
            "node {i} failed to reject retired recovery key rival roster"
        );
    }

    // Phase E: Verify LinkTable::sync_roster on sampled active nodes matches active_members - 1.
    let sampled_active = [0usize, 1, 12, 25, 37, 49];
    for idx in sampled_active {
        let node = &mut nodes[idx];
        let active_keys = node.store.active_member_keys();
        node.links.sync_roster(&active_keys);
        assert_eq!(
            node.links.len(),
            node.store.active_members().len() - 1,
            "sampled node {idx} LinkTable length mismatch"
        );
    }
}

// =============================================================================
// 3. mDNS cache packet reorder, duplicates, and goodbye simulation
// =============================================================================

#[derive(Clone)]
struct SimMdnsService {
    offer: OfferRow,
    ttl_secs: u32,
    ingested_at_ms: u64,
    expires_at_ms: Option<u64>,
}

fn make_offer_row(slot: usize, port: u16, ip_last: u8) -> OfferRow {
    OfferRow {
        offer_id: format!("mdns::svc-{slot}"),
        endpoint_id: format!("ep:mdns:svc-{slot}:192.168.50.{ip_last}:{port}"),
        owner: "mdns".into(),
        stable_id: format!("svc-{slot}"),
        generation: format!("192.168.50.{ip_last}:{port}"),
        service_name: format!("model-{slot}"),
        kind: "_inference._tcp".into(),
        host: format!("node-{slot}"),
        address: format!("192.168.50.{ip_last}"),
        port,
        locality: "lan".into(),
        network_scope: "lan".into(),
        scheme: String::new(),
        exposure: "lan_discoverable".into(),
        lifetime: "session".into(),
        project: String::new(),
        readiness_mode: "declared".into(),
        readiness_path: String::new(),
    }
}

#[test]
fn dst_mdns_cache_packet_reorder_duplicates_and_goodbye() {
    const MDNS_SEED: u64 = 0x4D44_4E53_2026_0003;
    for seed in [MDNS_SEED, MDNS_SEED ^ 0x1234_abcd] {
        run_mdns_cache_packet_reorder_duplicates_and_goodbye(seed);
    }
}

fn run_mdns_cache_packet_reorder_duplicates_and_goodbye(seed: u64) {
    const SERVICE_SLOTS: usize = 8;
    const PACKET_STEPS: usize = 100;
    const IFACE: &str = "eth0";

    let mut rng = Rng::new(seed);
    let mut now_ms: u64 = 100_000;
    let mut cache = MdnsCache::new();

    let mut services: Vec<SimMdnsService> = (0..SERVICE_SLOTS)
        .map(|slot| SimMdnsService {
            offer: make_offer_row(slot, 9000 + slot as u16, 10 + slot as u8),
            ttl_secs: 60,
            ingested_at_ms: 0,
            expires_at_ms: None,
        })
        .collect();

    let mut dup_checks = 0usize;
    let mut goodbye_checks = 0usize;

    let mut step = 0usize;
    while step < PACKET_STEPS {
        let choice = rng.gen_range(100);
        if choice < 30 {
            // Announce or update a service (possibly new port/IP/TTL).
            let slot = rng.gen_range(SERVICE_SLOTS);
            let port = 9000 + (slot as u16) * 10 + (rng.gen_range(4) as u16);
            let ip_last = 10 + (slot as u8) * 2 + (rng.gen_range(2) as u8);
            let ttl_secs = rng.gen_range_u64(20, 120) as u32;
            let next_offer = make_offer_row(slot, port, ip_last);

            let pkt = build_announcement_packet(&next_offer, ttl_secs).expect("build pkt");
            let changed = cache.ingest_packet(IFACE, &pkt, now_ms);
            step += 1;

            let expected_expiry = now_ms + u64::from(ttl_secs) * 1000;
            let was_live_identical = services[slot].expires_at_ms == Some(expected_expiry)
                && services[slot].offer.port == port
                && services[slot].offer.address == next_offer.address
                && services[slot].ttl_secs == ttl_secs;
            assert_eq!(changed, !was_live_identical);

            services[slot].offer = next_offer;
            services[slot].ttl_secs = ttl_secs;
            services[slot].ingested_at_ms = now_ms;
            services[slot].expires_at_ms = Some(expected_expiry);
        } else if choice < 55 {
            // Duplicate identical packet at the same `now_ms` -> MUST return changed == false.
            let live: Vec<usize> = services
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.expires_at_ms.map(|_| i))
                .collect();
            if !live.is_empty() {
                let slot = live[rng.gen_range(live.len())];
                let pkt = build_announcement_packet(&services[slot].offer, services[slot].ttl_secs)
                    .expect("build dup pkt");
                if services[slot].ingested_at_ms != now_ms {
                    // Refresh at `now_ms` first, then verify immediate duplicate is zero-churn.
                    let _ = cache.ingest_packet(IFACE, &pkt, now_ms);
                    services[slot].ingested_at_ms = now_ms;
                    services[slot].expires_at_ms =
                        Some(now_ms + u64::from(services[slot].ttl_secs) * 1000);
                }
                let changed = cache.ingest_packet(IFACE, &pkt, now_ms);
                assert!(
                    !changed,
                    "duplicate identical mDNS packet at same now_ms must return changed == false"
                );
                dup_checks += 1;
                step += 1;
            }
        } else if choice < 75 {
            // Reordered batch of packets (e.g. 3 packets shuffled before ingesting).
            let mut batch = Vec::new();
            for _ in 0..3 {
                if step + batch.len() >= PACKET_STEPS {
                    break;
                }
                let slot = rng.gen_range(SERVICE_SLOTS);
                let port = 9100 + (slot as u16) * 10 + (rng.gen_range(3) as u16);
                let ip_last = 50 + (slot as u8);
                let ttl_secs = rng.gen_range_u64(30, 90) as u32;
                let offer = make_offer_row(slot, port, ip_last);
                let pkt = build_announcement_packet(&offer, ttl_secs).expect("build batch pkt");
                batch.push((slot, offer, ttl_secs, pkt));
            }
            rng.shuffle(&mut batch);
            for (slot, offer, ttl_secs, pkt) in batch {
                let _ = cache.ingest_packet(IFACE, &pkt, now_ms);
                services[slot].offer = offer;
                services[slot].ttl_secs = ttl_secs;
                services[slot].ingested_at_ms = now_ms;
                services[slot].expires_at_ms = Some(now_ms + u64::from(ttl_secs) * 1000);
                step += 1;
            }
        } else if choice < 90 {
            // TTL = 0 goodbye packet -> withdraws immediately!
            let live: Vec<usize> = services
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.expires_at_ms.map(|_| i))
                .collect();
            if !live.is_empty() {
                let slot = live[rng.gen_range(live.len())];
                let bye_pkt =
                    build_announcement_packet(&services[slot].offer, 0).expect("build goodbye pkt");
                let changed = cache.ingest_packet(IFACE, &bye_pkt, now_ms);
                assert!(
                    changed,
                    "TTL=0 goodbye for live service must return changed == true"
                );
                // Immediate duplicate goodbye -> changed == false.
                assert!(!cache.ingest_packet(IFACE, &bye_pkt, now_ms));

                services[slot].expires_at_ms = None;
                let (rows, offers) = cache.project();
                assert!(
                    rows.iter()
                        .all(|r| r.instance != services[slot].offer.service_name),
                    "goodbye service still present in MdnsRecordRow projection"
                );
                assert!(
                    offers
                        .iter()
                        .all(|o| o.service_name != services[slot].offer.service_name),
                    "goodbye service still present in OfferSpec projection"
                );
                goodbye_checks += 1;
                step += 1;
            }
        } else {
            // Advance deterministic clock and expire entries whose deadline elapsed.
            now_ms += rng.gen_range_u64(1_000, 15_000);
            let mut any_expired = false;
            for svc in &mut services {
                if let Some(exp) = svc.expires_at_ms
                    && exp <= now_ms
                {
                    svc.expires_at_ms = None;
                    any_expired = true;
                }
            }
            let expired = cache.expire(now_ms);
            assert_eq!(expired, any_expired);
        }

        // Verify projected records match the shadow model after every iteration.
        let (rows, offers) = cache.project();
        let expected_live: usize = services
            .iter()
            .filter(|s| s.expires_at_ms.is_some())
            .count();
        assert_eq!(rows.len(), expected_live);
        assert_eq!(offers.len(), expected_live);
    }

    // Ensure at least one record remains so final TTL expiry transition is verified.
    if services.iter().all(|s| s.expires_at_ms.is_none()) {
        let offer = make_offer_row(0, 9000, 10);
        let pkt = build_announcement_packet(&offer, 30).expect("build final pkt");
        assert!(cache.ingest_packet(IFACE, &pkt, now_ms));
        services[0].offer = offer;
        services[0].ttl_secs = 30;
        services[0].expires_at_ms = Some(now_ms + 30_000);
    }

    let max_expiry = services
        .iter()
        .filter_map(|s| s.expires_at_ms)
        .max()
        .expect("at least one live service before final expiry");
    now_ms = max_expiry;
    assert!(
        cache.expire(now_ms),
        "advancing now_ms to max_expiry must evict remaining records"
    );
    let (rows_after, offers_after) = cache.project();
    assert!(rows_after.is_empty());
    assert!(offers_after.is_empty());
    assert!(!cache.expire(now_ms + 1_000));

    assert!(dup_checks > 0, "must exercise duplicate packet zero-churn");
    assert!(goodbye_checks > 0, "must exercise TTL=0 goodbye packets");
}

#[test]
fn dst_workload_batch_explain_and_crash_replay() {
    use koi::kernel::persist::StateDir;
    use std::sync::Arc;
    for seed in [1234, 5678, 9012] {
        let root = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(seed);
        let boot = || {
            let k = Kernel::with_clock(clock.clone());
            k.attach_state_dir(Arc::new(StateDir::open(root.path()).unwrap()))
                .unwrap();
            k
        };
        let op = CallerContext::local_operator();
        let caller = CallerContext::workload("worker", "self", Some("lan".into()));
        let mut rng = Rng::new(seed);
        for round in 1..=4 {
            let k = boot();
            assert_eq!(k.store().views.snapshot().rows.len(), round - 1);
            assert!(k.store().offers.snapshot().rows.is_empty());
            k.put_saved_view(
                &op,
                koi_wire::SavedViewRow {
                    view_id: round.to_string(),
                    title: "simulation".into(),
                    source: "endpoints".into(),
                    spec_json: "{}".into(),
                },
            )
            .unwrap();
            let mut batch = Vec::new();
            for (index, owner) in ["self", "self:child", "selfish"].into_iter().enumerate() {
                let offer =
                    make_offer(owner, index, round as u64, 8080, "_http._tcp", "lan", "app");
                let id = endpoint_id_for(owner, &offer);
                let own = index != 2;
                let req = ReplaceOffersRequest {
                    owner: owner.into(),
                    offers: vec![offer.clone()],
                };
                if !own {
                    assert!(k.replace_offers(&caller, req.clone()).is_err());
                }
                k.replace_offers(&op, req).unwrap();
                assert_eq!(k.explain(&caller, &id).found, own);
                batch.push(ReadinessReport {
                    endpoint_id: id,
                    generation: offer.generation,
                    observer: "worker".into(),
                    kind: "tcp".into(),
                    ok: rng.next_seed_32()[0] & 1 == 0,
                    detail: "sim".into(),
                    ttl_ms: 100,
                });
            }
            let rev = k.store().revision();
            assert!(k.report_readiness_batch(&caller, batch.clone()).is_err());
            assert_eq!(k.store().revision(), rev);
            batch.pop();
            k.report_readiness_batch(&caller, batch).unwrap();
            assert_eq!(k.store().evidence.snapshot().rows.len(), 2);
            clock.advance_ms(101);
            assert!(k.tick());
            assert!(k.store().evidence.snapshot().rows.is_empty());
            // Simulate a crash with uncommitted temporary data.
            std::fs::write(root.path().join("views.json.tmp"), b"{").unwrap();
            drop(k);
        }
        assert_eq!(boot().store().views.snapshot().rows.len(), 4);
    }
}

#[test]
fn dst_sustained_probe_attention_is_once_per_outage() {
    let clock = ManualClock::new(100);
    let k = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();
    let offer = make_offer("app", 0, 1, 8080, "_http._tcp", "lan", "app");
    let replace = |spec| {
        k.replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "app".into(),
                offers: vec![spec],
            },
        )
        .expect("admit")
    };
    replace(offer.clone());
    let probe = |ok| {
        k.report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: endpoint_id_for("app", &offer),
                generation: offer.generation.clone(),
                observer: koi::kernel::grant::HEALTH_OBSERVER.into(),
                kind: "http".into(),
                ok,
                detail: String::new(),
                ttl_ms: 15_000,
            },
        )
        .expect("probe");
        assert_eq!(k.store().evidence.snapshot().rows[0].ok, ok);
        assert_eq!(k.store().endpoints.snapshot().rows[0].ready, ok);
    };
    let attention = || k.store().attention.snapshot();
    probe(false);
    clock.advance_ms(5_000);
    probe(true);
    assert!(attention().rows.is_empty());
    for round in 0..3 {
        probe(false);
        clock.advance_ms(9_999);
        probe(false);
        assert!(attention().rows.is_empty());
        clock.advance_ms(1);
        probe(false);
        let fired = attention();
        assert_eq!(fired.rows.len(), 1);
        assert_eq!(fired.rows[0].category, "readiness");
        clock.advance_ms(5_000);
        probe(false);
        assert_eq!(attention().revision, fired.revision);
        match round {
            0 => probe(true),
            1 => {
                clock.advance_ms(15_000);
                assert!(k.tick());
            }
            _ => {
                let mut next = offer.clone();
                next.generation = "replacement".into();
                replace(next);
            }
        }
        assert!(attention().rows.is_empty());
    }
}

#[tokio::test]
async fn dst_suspend_and_ntp_keep_wall_observations_and_elapsed_ttls_separate() {
    let clock = ManualClock::new(1_000);
    let k = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();
    let mut offer = make_offer("app", 0, 1, 8080, "_http._tcp", "lan", "app");
    offer.lifetime = Lifetime::Lease;
    offer.lease_ttl_ms = Some(6_000);
    let publish = || {
        k.replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "app".into(),
                offers: vec![offer.clone()],
            },
        )
        .expect("lease")
    };
    assert_eq!(k.next_expiry_ms(), None);
    let mut waiter = Box::pin(k.wait_for_expiry());
    assert!(waiter.as_mut().now_or_never().is_none());
    publish();
    assert_eq!(k.next_expiry_ms(), Some(7_000));
    assert!(waiter.as_mut().now_or_never().is_none());
    clock.advance_ms(2_000);
    publish();
    assert_eq!(k.next_expiry_ms(), Some(9_000));
    k.report_readiness(
        &op,
        ReadinessReport {
            endpoint_id: endpoint_id_for("app", &offer),
            generation: offer.generation.clone(),
            observer: "app".into(),
            kind: "tcp".into(),
            ok: true,
            detail: String::new(),
            ttl_ms: 1_000,
        },
    )
    .expect("report");

    let mut resume = clock.resumes().unwrap();
    clock.step_wall_ms(4_503_000);
    assert!(resume.has_changed().unwrap());
    resume.borrow_and_update();
    assert!(waiter.now_or_never().is_some());
    assert!(k.tick());
    assert!(k.store().offers.snapshot().rows.is_empty());
    assert!(k.store().evidence.snapshot().rows.is_empty());
    assert_eq!(k.now_ms(), 4_503_000);
    clock.step_wall_ms(4_502_500);
    assert!(!resume.has_changed().unwrap());
    publish();
    let admission = k.store().endpoints.snapshot().rows[0].generation.clone();
    assert_ne!(admission, offer.generation);
    k.report_readiness(
        &op,
        ReadinessReport {
            endpoint_id: endpoint_id_for("app", &offer),
            generation: admission,
            observer: "app".into(),
            kind: "tcp".into(),
            ok: true,
            detail: String::new(),
            ttl_ms: 1_000,
        },
    )
    .unwrap();
    let evidence = k.store().evidence.snapshot();
    assert_eq!(evidence.rows[0].observed_at_ms, 4_502_500);
    assert_eq!(evidence.rows[0].expires_at_ms, 4_503_500);
    clock.step_wall_ms(4_502_000);
    clock.advance_ms(999);
    assert!(!k.tick());
    clock.advance_ms(1);
    assert!(k.tick());
    assert!(k.store().evidence.snapshot().rows.is_empty());
    clock.advance_ms(5000);
    assert!(k.tick());
    assert_eq!(k.next_expiry_ms(), None);
}

#[tokio::test]
async fn dst_deadlines_rearm_on_renewal_and_earlier_evidence() {
    let clock = ManualClock::new(1_000);
    let k = Kernel::with_clock(clock.clone());
    let op = CallerContext::local_operator();
    let mut offer = make_offer("app", 0, 1, 8080, "_http._tcp", "lan", "app");
    offer.lifetime = Lifetime::Lease;
    offer.lease_ttl_ms = Some(6_000);
    let publish = || {
        k.replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "app".into(),
                offers: vec![offer.clone()],
            },
        )
        .expect("lease")
    };
    assert_eq!(k.next_expiry_ms(), None);
    let mut waiter = Box::pin(k.wait_for_expiry());
    assert!(waiter.as_mut().now_or_never().is_none());
    publish();
    assert_eq!(k.next_expiry_ms(), Some(7_000));
    assert!(waiter.as_mut().now_or_never().is_none());
    clock.advance_ms(2_000);
    publish();
    assert_eq!(k.next_expiry_ms(), Some(9_000));
    k.report_readiness(
        &op,
        ReadinessReport {
            endpoint_id: endpoint_id_for("app", &offer),
            generation: offer.generation.clone(),
            observer: "app".into(),
            kind: "tcp".into(),
            ok: true,
            detail: String::new(),
            ttl_ms: 1_000,
        },
    )
    .expect("report");
    assert_eq!(k.next_expiry_ms(), Some(4_000));
    assert!(waiter.as_mut().now_or_never().is_none());
    clock.advance_ms(1_000);
    assert!(waiter.now_or_never().is_some());
    assert!(k.tick());
    assert_eq!(k.next_expiry_ms(), Some(9_000));
    clock.advance_ms(5_000);
    assert!(k.tick());
    assert_eq!(k.next_expiry_ms(), None);
    let mut cache = MdnsCache::new();
    assert_eq!(cache.next_expiry(), None);
    let packet = build_announcement_packet(&make_offer_row(1, 8090, 2), 10).expect("announcement");
    assert!(cache.ingest_packet("test", &packet, 500));
    assert_eq!(cache.next_expiry(), Some(10_500));
    assert!(cache.expire(10_500));
    assert_eq!(cache.next_expiry(), None);
}
