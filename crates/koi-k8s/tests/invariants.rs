#![allow(clippy::unwrap_used)]
use koi_k8s::project_k8s_offers;
use serde_json::json;
#[test]
fn only_the_matching_slice_port_is_ready() {
    let svc=serde_json::from_value(json!({
        "metadata":{"name":"app","uid":"u","annotations":{"koi.sylin.org/announce":"true"}},
        "spec":{"clusterIP":"10.0.0.1","ports":[{"name":"web","port":80},{"name":"other","port":81}]}
    })).unwrap();
    let slice = serde_json::from_value(json!({
        "metadata":{"name":"s","labels":{"kubernetes.io/service-name":"app"},"resourceVersion":"1"},
        "ports":[{"name":"web","port":8000,"protocol":"TCP"}],
        "endpoints":[{"addresses":["10.0.0.2"],"conditions":{"ready":true}}]
    }))
    .unwrap();
    let (offers, reports) = project_k8s_offers("demo", &[svc], &[slice]);
    assert_eq!(offers.len(), 2);
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok);
    assert!(reports[0].endpoint_id.ends_with(":80"));
    assert_eq!(offers[1].readiness, koi_wire::ReadinessMode::Declared);
}

#[test]
fn stale_service_ownership_and_wrong_protocol_are_not_observations() {
    let service = serde_json::from_value(json!({
        "metadata":{"name":"app","uid":"current","annotations":{"koi.sylin.org/announce":"true"}},
        "spec":{"clusterIP":"10.0.0.1","ports":[{"port":80}]}
    }))
    .unwrap();
    let slices = [("old","TCP"),("current","UDP")].map(|(uid,protocol)|
        serde_json::from_value(json!({
            "metadata":{"name":"slice","labels":{"kubernetes.io/service-name":"app"},"ownerReferences":[{"kind":"Service","uid":uid}]},
            "ports":[{"port":8080,"protocol":protocol}],
            "endpoints":[{"addresses":["10.0.0.2"],"conditions":{"ready":true}}]
        })).unwrap());
    let (offers, reports) = project_k8s_offers("demo", &[service], &slices);
    assert_eq!(offers.len(), 1);
    assert!(reports.is_empty());
}
