//! Check the actual row rules used to construct the daemon's permits.
use koi::kernel::{
    Kernel,
    grant::{CallerContext, Fact},
    query::{QueryEngine, QueryError},
};
use koi_wire::{EndpointRow, OfferRow, ServiceRow, Source};
use linqr::prelude::*;
use linqr::verify::Proof;
use serde_json::json;

#[test]
fn pond_inventory_requires_lan_and_mdns() {
    let pond = CallerContext::pond_read_only();
    assert_eq!(
        ServiceRow::row_rule(&pond).implies(&ServiceRow::rule(
            |s| s.network_scope == "lan" && s.origin == "mdns"
        )),
        Proof::Proven
    );
    assert_eq!(
        EndpointRow::row_rule(&pond).implies(&EndpointRow::rule(
            |e| e.network_scope == "lan" && e.origin == "mdns"
        )),
        Proof::Proven
    );
}

#[test]
fn operator_strictly_contains_pond() {
    let pond = ServiceRow::row_rule(&CallerContext::pond_read_only());
    let operator = ServiceRow::row_rule(&CallerContext::local_operator());
    assert_eq!(pond.implies(&operator), Proof::Proven);
    let outside = operator
        .except(&pond)
        .and(|s| s.network_scope == "local" && s.origin != "mdns");
    let witness = outside
        .is_satisfiable()
        .materialize()
        .expect("decode")
        .expect("strict subset");
    assert_eq!(witness.network_scope, "local");
    assert_ne!(witness.origin, "mdns");
}

#[test]
fn workload_grant_has_namespace_boundaries() {
    let scope = OfferRow::row_rule(&CallerContext::workload("worker", "app", None));
    for owner in ["app", "app:child", "app/child"] {
        assert_eq!(
            OfferRow::rule(|o| o.owner == owner).implies(&scope),
            Proof::Proven
        );
    }
    for &owner in [
        "mdns",
        "docker",
        "podman",
        "kubernetes",
        "k8s:",
        "dropin",
        "koi-routes",
        "koi-door",
        "operator-route",
    ]
    .iter()
    .chain(["apple"].iter())
    {
        assert_eq!(
            scope.is_disjoint(&OfferRow::rule(|o| o.owner == owner)),
            Proof::Proven,
            "{owner}"
        );
        let prefix = owner.trim_end_matches(':');
        assert_eq!(
            scope.is_disjoint(&OfferRow::rule(|o| o.owner.starts_with(prefix))),
            Proof::Proven
        );
    }
}

#[test]
fn scoped_agent_is_strictly_narrower() {
    let caller = CallerContext::scoped_reader("agent", "lan");
    let lan = EndpointRow::row_rule(&caller);
    let caller = CallerContext::local_operator()
        .narrow_for_mcp(None)
        .unwrap();
    let all = EndpointRow::row_rule(&caller);
    assert_eq!(lan.implies(&all), Proof::Proven);
    assert_eq!(
        lan.is_disjoint(&EndpointRow::rule(|e| e.network_scope != "lan")),
        Proof::Proven
    );
    assert!(
        all.except(&lan)
            .is_satisfiable()
            .materialize()
            .expect("decode")
            .is_some()
    );
}

#[test]
fn mcp_discovery_preserves_the_callers_authority() {
    let kernel = Kernel::new();
    let pond = CallerContext::pond_read_only();
    assert!(matches!(
        QueryEngine::describe_source_tool(&pond, Source::Machines),
        Err(QueryError::Forbidden(_))
    ));
    for caller in [
        pond,
        CallerContext::scoped_reader("agent", "lan"),
        CallerContext::workload("worker", "app", None),
    ] {
        let response = koi::surfaces::mcp::handle_jsonrpc(
            &kernel,
            &caller,
            json!({"id":1,"method":"tools/list"}),
        )
        .expect("tools");
        let tools = response["result"]["tools"].as_array().expect("tool list");
        assert_eq!(tools.len(), 9);
        let query = tools
            .iter()
            .find(|tool| tool["name"] == "koi_query")
            .expect("query");
        let schemas = &query["_meta"]["koi/schemas"];
        for &source in Source::ALL {
            assert_eq!(
                schemas.get(source.as_str()).is_some(),
                caller.can_read(source)
            );
        }
        let endpoints = schemas["endpoints"].to_string();
        assert!(endpoints.contains("service_id"));
        if caller.role() == koi::kernel::grant::Role::PondReadOnly {
            for field in ["observer", "owner", "generation", "checked_at_ms"] {
                assert!(!endpoints.contains(field), "{field}");
            }
        }
    }
}
