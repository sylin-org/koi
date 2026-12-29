//! Prometheus HTTP Service Discovery (`GET /v1/sd/prometheus`).
//!
//! Emits standard Prometheus `http_sd_configs` target groups covering live
//! Koi daemons (`/metrics`) and discovered/mapped services visible to the
//! caller's `CallerContext` grant.

use super::*;
use std::collections::BTreeMap;

pub(super) async fn prometheus_sd(State(state): State<HttpState>) -> Response {
    let groups = build_prometheus_targets(&state);
    ([(header::CACHE_CONTROL, "no-store")], Json(groups)).into_response()
}

pub(crate) fn build_prometheus_targets(state: &HttpState) -> Value {
    let mut groups: Vec<Value> = Vec::new();
    let https_info = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.info())
        .unwrap_or_default();
    let suffix = https_info
        .suffix
        .clone()
        .unwrap_or_else(|| "internal".to_owned());
    let local_machine = https_info
        .machine_name
        .clone()
        .unwrap_or_else(|| "local".to_owned());

    // 1. Local daemon OpenMetrics target (for loopback / workload callers).
    if state.default_caller.role() == Role::Operator {
        let mut labels = BTreeMap::new();
        labels.insert("__metrics_path__".to_owned(), "/metrics".to_owned());
        labels.insert("__meta_koi_kind".to_owned(), "daemon".to_owned());
        labels.insert("__meta_koi_machine".to_owned(), local_machine.clone());
        labels.insert("__meta_koi_suffix".to_owned(), suffix.clone());
        labels.insert("__meta_koi_locality".to_owned(), "local".to_owned());
        groups.push(json!({
            "targets": ["127.0.0.1:5641"],
            "labels": labels,
        }));
    }

    // 2. Local and mesh HTTPS routes visible to this caller.
    let is_pond = state.default_caller.role() == Role::PondReadOnly;
    for route in &https_info.routes {
        if is_pond && route.loopback_only {
            continue;
        }
        let target = route
            .url
            .strip_prefix("https://")
            .unwrap_or(&route.url)
            .split('/')
            .next()
            .unwrap_or_default();
        if target.is_empty() {
            continue;
        }
        let mut labels = BTreeMap::new();
        labels.insert("__scheme__".to_owned(), "https".to_owned());
        labels.insert("__meta_koi_kind".to_owned(), "route".to_owned());
        labels.insert("__meta_koi_service".to_owned(), route.prefix.clone());
        labels.insert("__meta_koi_machine".to_owned(), local_machine.clone());
        labels.insert("__meta_koi_source".to_owned(), route.source.clone());
        labels.insert("__meta_koi_suffix".to_owned(), suffix.clone());
        labels.insert("__meta_koi_url".to_owned(), route.url.clone());
        groups.push(json!({
            "targets": [format!("{target}:443")],
            "labels": labels,
        }));
    }

    for mr in &https_info.mesh_routes {
        let target = mr
            .url
            .strip_prefix("https://")
            .unwrap_or(&mr.url)
            .split('/')
            .next()
            .unwrap_or_default();
        if target.is_empty() {
            continue;
        }
        let mut labels = BTreeMap::new();
        labels.insert("__scheme__".to_owned(), "https".to_owned());
        labels.insert("__meta_koi_kind".to_owned(), "mesh_route".to_owned());
        labels.insert("__meta_koi_service".to_owned(), mr.prefix.clone());
        labels.insert("__meta_koi_machine".to_owned(), mr.machine.clone());
        labels.insert("__meta_koi_suffix".to_owned(), suffix.clone());
        labels.insert("__meta_koi_url".to_owned(), mr.url.clone());
        groups.push(json!({
            "targets": [format!("{target}:443")],
            "labels": labels,
        }));
    }

    // 3. Discovered endpoints visible under the caller's grant.
    let endpoints = state.kernel.store().endpoints.snapshot();
    for ep in &endpoints.rows {
        if is_pond && ep.locality != "lan" {
            continue;
        }
        if ep.address.is_empty() || ep.port == 0 {
            continue;
        }
        let addr_host = if ep.address.contains(':') && !ep.address.starts_with('[') {
            format!("[{}]:{}", ep.address, ep.port)
        } else {
            format!("{}:{}", ep.address, ep.port)
        };
        let mut labels = BTreeMap::new();
        labels.insert("__meta_koi_kind".to_owned(), "endpoint".to_owned());
        labels.insert("__meta_koi_service".to_owned(), ep.service_name.clone());
        labels.insert("__meta_koi_service_id".to_owned(), ep.service_id.clone());
        labels.insert("__meta_koi_endpoint_id".to_owned(), ep.endpoint_id.clone());
        labels.insert("__meta_koi_source".to_owned(), ep.origin.clone());
        labels.insert("__meta_koi_protocol".to_owned(), ep.kind.clone());
        labels.insert("__meta_koi_suffix".to_owned(), suffix.clone());
        groups.push(json!({
            "targets": [addr_host],
            "labels": labels,
        }));
    }

    Value::Array(groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Kernel;

    #[test]
    fn prometheus_sd_emits_valid_http_sd_target_groups() {
        let kernel = Kernel::new();
        let (_tx, rx) = watch::channel(false);
        let state = HttpState {
            kernel,
            providers: HttpProviders::default(),
            default_caller: CallerContext::local_operator(),
            shutdown: rx,
            token_required: false,
            acme: acme::AcmeStore::new(),
            ssh_ca: ssh_ca::SshCaState::new(),
            jwt_svid: identity::JwtSvidState::new(),
        };

        let groups = build_prometheus_targets(&state);
        let arr = groups.as_array().unwrap();
        assert!(!arr.is_empty());
        assert_eq!(arr[0]["targets"][0], "127.0.0.1:5641");
        assert_eq!(arr[0]["labels"]["__metrics_path__"], "/metrics");
        assert_eq!(arr[0]["labels"]["__meta_koi_kind"], "daemon");
    }
}
