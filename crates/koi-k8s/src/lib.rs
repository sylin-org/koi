//! Thin stateless Kubernetes Service/EndpointSlice bridge speaking Koi's public Offer API.

#![forbid(unsafe_code)]

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Method, Request, header};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use koi_wire::{
    Coverage, ExposurePolicy, KoiClient, Lifetime, Locality, OfferSpec, OwnerCoverageUpdate,
    ReadinessMode, ReadinessReport, ReplaceOffersRequest,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::watch;

pub const ANNOTATION_ANNOUNCE: &str = "koi.sylin.org/announce";
pub const ANNOTATION_TYPE: &str = "koi.sylin.org/type";
pub const ANNOTATION_EXPOSURE: &str = "koi.sylin.org/exposure";
pub const ANNOTATION_SCOPE: &str = "koi.sylin.org/scope";
pub const ANNOTATION_SCHEME: &str = "koi.sylin.org/scheme";
pub const ANNOTATION_NODE_IP: &str = "koi.sylin.org/node-ip";

const LABEL_SERVICE_NAME: &str = "kubernetes.io/service-name";
const DEFAULT_NAMESPACE: &str = "default";
const DEFAULT_SERVICE_TYPE: &str = "_http._tcp";
const DEFAULT_SCOPE: &str = "lan";
const K8S_ORIGIN: &str = "kubernetes";
const K8S_OBSERVER: &str = "kubernetes";
const ENDPOINT_SLICE_KIND: &str = "endpoint_slice";
const DEFAULT_READINESS_TTL_MS: u64 = 30_000;
const DEFAULT_K8S_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors returned while polling Kubernetes or pushing state to Koi.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("Kubernetes API request failed for `{path}`: {reason}")]
    K8sRequest { path: String, reason: String },
    #[error("Kubernetes API returned HTTP {status} for `{path}`: {body}")]
    K8sStatus {
        path: String,
        status: u16,
        body: String,
    },
    #[error("failed to decode Kubernetes JSON from `{path}`: {source}")]
    K8sDecode {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("Koi client error: {0}")]
    KoiClient(#[from] koi_wire::ClientError),
}

/// Standard Kubernetes `ObjectMeta` subset used by Service and EndpointSlice resources.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sObjectMeta {
    pub name: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub uid: String,
    #[serde(rename = "resourceVersion", default)]
    pub resource_version: String,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Response payload from `GET /api/v1/services` or `/api/v1/namespaces/{ns}/services`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sServiceList {
    #[serde(default)]
    pub items: Vec<K8sService>,
}

/// Minimal Kubernetes `Service` resource model.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sService {
    pub metadata: K8sObjectMeta,
    #[serde(default)]
    pub spec: K8sServiceSpec,
    #[serde(default)]
    pub status: Option<K8sServiceStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sServiceSpec {
    #[serde(rename = "type", default)]
    pub service_type: Option<String>,
    #[serde(rename = "clusterIP", default)]
    pub cluster_ip: Option<String>,
    #[serde(default)]
    pub ports: Vec<K8sServicePort>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sServicePort {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    pub port: u16,
    #[serde(rename = "nodePort", default)]
    pub node_port: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sServiceStatus {
    #[serde(rename = "loadBalancer", default)]
    pub load_balancer: Option<K8sLoadBalancerStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sLoadBalancerStatus {
    #[serde(default)]
    pub ingress: Vec<K8sLoadBalancerIngress>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sLoadBalancerIngress {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
}

/// Response payload from `GET /apis/discovery.k8s.io/v1/endpointslices` (or namespaced).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sEndpointSliceList {
    #[serde(default)]
    pub items: Vec<K8sEndpointSlice>,
}

/// Minimal Kubernetes `EndpointSlice` (`discovery.k8s.io/v1`) model.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sEndpointSlice {
    pub metadata: K8sObjectMeta,
    #[serde(default)]
    pub endpoints: Vec<K8sEndpoint>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sEndpoint {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub conditions: K8sEndpointConditions,
}

impl K8sEndpoint {
    /// Returns `true` when the endpoint is marked ready and not terminating.
    pub fn is_ready(&self) -> bool {
        self.conditions.ready.unwrap_or(false) && !self.conditions.terminating.unwrap_or(false)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sEndpointConditions {
    #[serde(default)]
    pub ready: Option<bool>,
    #[serde(default)]
    pub serving: Option<bool>,
    #[serde(default)]
    pub terminating: Option<bool>,
}

/// Pure projector turning Kubernetes `Service` + `EndpointSlice` snapshots into
/// Koi `OfferSpec`s and attributed `ReadinessReport`s.
pub fn project_k8s_offers(
    cluster: &str,
    services: &[K8sService],
    slices: &[K8sEndpointSlice],
) -> (Vec<OfferSpec>, Vec<ReadinessReport>) {
    let mut offers = Vec::new();
    let mut reports = Vec::new();
    let owner = owner_for_cluster(cluster);

    for svc in services {
        let Some(raw_announce) = annotation_trimmed(&svc.metadata.annotations, ANNOTATION_ANNOUNCE)
        else {
            continue;
        };
        if is_falsy(raw_announce) {
            continue;
        }

        let service_name = if is_truthy(raw_announce) {
            svc.metadata.name.clone()
        } else {
            raw_announce.to_owned()
        };
        if service_name.is_empty() || svc.metadata.name.is_empty() {
            continue;
        }

        let kind = annotation_trimmed(&svc.metadata.annotations, ANNOTATION_TYPE)
            .unwrap_or(DEFAULT_SERVICE_TYPE);
        let want_udp = kind.to_ascii_lowercase().ends_with("._udp");
        let Some(selected_port) = select_service_port(&svc.spec.ports, want_udp) else {
            continue;
        };
        let Some((address, port)) = resolve_endpoint_address(svc, selected_port) else {
            continue;
        };

        let namespace = normalize_namespace(&svc.metadata.namespace);
        let stable_id = format!("k8s:{namespace}/{}", svc.metadata.name);
        let matching_slices = matching_slices_for_service(slices, namespace, &svc.metadata.name);
        let generation = compute_generation(&svc.metadata.uid, &matching_slices);

        let is_loopback = address.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        let locality = if is_loopback {
            Locality::Loopback
        } else {
            Locality::Lan
        };

        let exposure = annotation_trimmed(&svc.metadata.annotations, ANNOTATION_EXPOSURE)
            .and_then(parse_exposure_policy)
            .unwrap_or(ExposurePolicy::LanDiscoverable);
        let network_scope = annotation_trimmed(&svc.metadata.annotations, ANNOTATION_SCOPE)
            .unwrap_or(DEFAULT_SCOPE);
        let scheme = annotation_trimmed(&svc.metadata.annotations, ANNOTATION_SCHEME).unwrap_or("");

        let (ready_count, total_count) = count_slice_readiness(&matching_slices);
        let endpoint_id = koi_wire::endpoint_id_for(&owner, &stable_id, &address, port);

        tracing::trace!(service_id=%koi_wire::service_id_for(&owner,&stable_id), %endpoint_id, "projecting service port");
        offers.push(OfferSpec {
            stable_id,
            generation: generation.clone(),
            service_name,
            kind: kind.to_owned(),
            host: cluster.to_owned(),
            address,
            port,
            locality,
            network_scope: network_scope.to_owned(),
            scheme: scheme.to_owned(),
            project: namespace.to_owned(),
            exposure,
            lifetime: Lifetime::Session,
            readiness: ReadinessMode::Reported,
            origin: K8S_ORIGIN.to_owned(),
        });

        reports.push(ReadinessReport {
            endpoint_id,
            generation,
            observer: K8S_OBSERVER.to_owned(),
            kind: ENDPOINT_SLICE_KIND.to_owned(),
            ok: ready_count > 0,
            detail: format!("{ready_count}/{total_count} pods ready"),
            ttl_ms: DEFAULT_READINESS_TTL_MS,
        });
    }

    (offers, reports)
}

/// Configuration for [`K8sBridge`].
#[derive(Clone, Debug)]
pub struct K8sBridgeConfig {
    pub k8s_api_url: String,
    pub bearer_token: Option<String>,
    pub namespace: Option<String>,
    pub cluster_name: String,
    pub koi_url: String,
    pub poll_interval: Duration,
}

/// Stateless polling bridge reconciling Kubernetes Services and EndpointSlices into Koi.
#[derive(Clone)]
pub struct K8sBridge {
    config: K8sBridgeConfig,
    http: Client<HttpConnector, Empty<Bytes>>,
}

impl K8sBridge {
    pub fn new(config: K8sBridgeConfig) -> Self {
        let http = Client::builder(TokioExecutor::new()).build_http();
        Self { config, http }
    }

    pub fn config(&self) -> &K8sBridgeConfig {
        &self.config
    }

    pub fn owner(&self) -> String {
        owner_for_cluster(&self.config.cluster_name)
    }

    /// Executes one full Kubernetes poll + atomic projection into Koi.
    ///
    /// If the Kubernetes API fails or disconnects, reports `Coverage::Unavailable`
    /// to Koi so retained services remain visible as stale instead of vanishing.
    pub async fn reconcile_once(&self, client: &KoiClient) -> Result<usize, BridgeError> {
        let fetch_result = async {
            let services: K8sServiceList = self.get_k8s_json(&self.services_path()).await?;
            let slices: K8sEndpointSliceList =
                self.get_k8s_json(&self.endpointslices_path()).await?;
            Ok::<_, BridgeError>((services, slices))
        }
        .await;

        let (services, slices) = match fetch_result {
            Ok(data) => data,
            Err(err) => {
                let update = OwnerCoverageUpdate {
                    owner: self.owner(),
                    coverage: Coverage::Unavailable {
                        reason: err.to_string(),
                    },
                };
                if let Err(cov_err) = client.set_owner_coverage(&update).await {
                    tracing::warn!(
                        owner = %update.owner,
                        error = %cov_err,
                        "failed to report Kubernetes coverage unavailability to Koi"
                    );
                }
                return Err(err);
            }
        };

        let (offers, reports) =
            project_k8s_offers(&self.config.cluster_name, &services.items, &slices.items);
        let count = offers.len();

        client
            .replace_offers(&ReplaceOffersRequest {
                owner: self.owner(),
                offers,
            })
            .await?;

        if !reports.is_empty() {
            client.report_readiness_batch(&reports).await?;
        }

        Ok(count)
    }

    /// Continuously reconciles Kubernetes state into Koi until `shutdown` signals `true`.
    pub async fn run_loop(self, mut shutdown: watch::Receiver<bool>) {
        let client = KoiClient::new(&self.config.koi_url);
        let owner = self.owner();

        loop {
            if *shutdown.borrow() {
                break;
            }

            match self.reconcile_once(&client).await {
                Ok(count) => {
                    tracing::debug!(owner = %owner, offers = count, "reconciled Kubernetes offers");
                }
                Err(err) => {
                    tracing::warn!(owner = %owner, error = %err, "Kubernetes reconcile failed");
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(self.config.poll_interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    fn services_path(&self) -> String {
        match self
            .config
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|ns| !ns.is_empty())
        {
            Some(ns) => format!("/api/v1/namespaces/{ns}/services"),
            None => "/api/v1/services".to_owned(),
        }
    }

    fn endpointslices_path(&self) -> String {
        match self
            .config
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|ns| !ns.is_empty())
        {
            Some(ns) => format!("/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices"),
            None => "/apis/discovery.k8s.io/v1/endpointslices".to_owned(),
        }
    }

    async fn get_k8s_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, BridgeError> {
        let base = self.config.k8s_api_url.trim_end_matches('/');
        let url = format!("{base}{path}");
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(header::ACCEPT, "application/json");
        if let Some(token) = self
            .config
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = builder
            .body(Empty::new())
            .map_err(|e| BridgeError::K8sRequest {
                path: path.to_owned(),
                reason: e.to_string(),
            })?;

        let resp = tokio::time::timeout(DEFAULT_K8S_TIMEOUT, self.http.request(req))
            .await
            .map_err(|_| BridgeError::K8sRequest {
                path: path.to_owned(),
                reason: format!("request timed out after {}s", DEFAULT_K8S_TIMEOUT.as_secs()),
            })?
            .map_err(|e| BridgeError::K8sRequest {
                path: path.to_owned(),
                reason: e.to_string(),
            })?;

        let status = resp.status();
        let bytes = tokio::time::timeout(DEFAULT_K8S_TIMEOUT, resp.into_body().collect())
            .await
            .map_err(|_| BridgeError::K8sRequest {
                path: path.to_owned(),
                reason: format!(
                    "body read timed out after {}s",
                    DEFAULT_K8S_TIMEOUT.as_secs()
                ),
            })?
            .map_err(|e| BridgeError::K8sRequest {
                path: path.to_owned(),
                reason: e.to_string(),
            })?
            .to_bytes();

        if !status.is_success() {
            return Err(BridgeError::K8sStatus {
                path: path.to_owned(),
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }

        serde_json::from_slice(&bytes).map_err(|source| BridgeError::K8sDecode {
            path: path.to_owned(),
            source,
        })
    }
}

fn owner_for_cluster(cluster: &str) -> String {
    format!("k8s:{cluster}")
}

fn normalize_namespace(ns: &str) -> &str {
    let trimmed = ns.trim();
    if trimmed.is_empty() {
        DEFAULT_NAMESPACE
    } else {
        trimmed
    }
}

fn annotation_trimmed<'a>(annotations: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    annotations
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn is_truthy(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value == "1" || value.eq_ignore_ascii_case("yes")
}

fn is_falsy(value: &str) -> bool {
    value.eq_ignore_ascii_case("false") || value == "0" || value.eq_ignore_ascii_case("no")
}

fn parse_exposure_policy(raw: &str) -> Option<ExposurePolicy> {
    if raw.eq_ignore_ascii_case("local") || raw.eq_ignore_ascii_case("local_only") {
        Some(ExposurePolicy::LocalOnly)
    } else if raw.eq_ignore_ascii_case("lan") || raw.eq_ignore_ascii_case("lan_discoverable") {
        Some(ExposurePolicy::LanDiscoverable)
    } else if raw.eq_ignore_ascii_case("mesh") || raw.eq_ignore_ascii_case("mesh_https") {
        Some(ExposurePolicy::MeshHttps)
    } else {
        None
    }
}

fn select_service_port(ports: &[K8sServicePort], want_udp: bool) -> Option<&K8sServicePort> {
    ports.iter().find(|p| {
        if p.port == 0 {
            return false;
        }
        let is_udp = p
            .protocol
            .as_deref()
            .is_some_and(|proto| proto.eq_ignore_ascii_case("UDP"));
        is_udp == want_udp
    })
}

fn resolve_endpoint_address(svc: &K8sService, port: &K8sServicePort) -> Option<(String, u16)> {
    if let Some(ingress) = svc
        .status
        .as_ref()
        .and_then(|s| s.load_balancer.as_ref())
        .map(|lb| &lb.ingress)
    {
        for entry in ingress {
            if let Some(ip) = entry.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                return Some((ip.to_owned(), port.port));
            }
            if let Some(hostname) = entry
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some((hostname.to_owned(), port.port));
            }
        }
    }

    if let Some(node_ip) = annotation_trimmed(&svc.metadata.annotations, ANNOTATION_NODE_IP)
        && let Some(node_port) = port.node_port
        && node_port > 0
    {
        return Some((node_ip.to_owned(), node_port));
    }

    if let Some(cluster_ip) = svc
        .spec
        .cluster_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("None"))
    {
        return Some((cluster_ip.to_owned(), port.port));
    }

    None
}

fn matching_slices_for_service<'a>(
    slices: &'a [K8sEndpointSlice],
    namespace: &str,
    service_name: &str,
) -> Vec<&'a K8sEndpointSlice> {
    slices
        .iter()
        .filter(|slice| {
            normalize_namespace(&slice.metadata.namespace) == namespace
                && slice
                    .metadata
                    .labels
                    .get(LABEL_SERVICE_NAME)
                    .map(String::as_str)
                    == Some(service_name)
        })
        .collect()
}

fn compute_generation(uid: &str, slices: &[&K8sEndpointSlice]) -> String {
    if slices.is_empty() {
        return format!("{uid}:none");
    }
    if slices.len() == 1 {
        return format!("{uid}:{}", slices[0].metadata.resource_version);
    }
    let mut versions: Vec<&str> = slices
        .iter()
        .map(|s| s.metadata.resource_version.as_str())
        .collect();
    versions.sort_unstable();
    format!("{uid}:{}", versions.join(","))
}

fn count_slice_readiness(slices: &[&K8sEndpointSlice]) -> (usize, usize) {
    let mut ready = 0usize;
    let mut total = 0usize;
    for slice in slices {
        for ep in &slice.endpoints {
            total += 1;
            if ep.is_ready() {
                ready += 1;
            }
        }
    }
    (ready, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_service(name: &str, namespace: &str, uid: &str) -> K8sService {
        K8sService {
            metadata: K8sObjectMeta {
                name: name.to_owned(),
                namespace: namespace.to_owned(),
                uid: uid.to_owned(),
                resource_version: "10".to_owned(),
                annotations: BTreeMap::new(),
                labels: BTreeMap::new(),
            },
            spec: K8sServiceSpec {
                service_type: Some("ClusterIP".to_owned()),
                cluster_ip: Some("10.96.0.42".to_owned()),
                ports: vec![K8sServicePort {
                    name: Some("http".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: 8080,
                    node_port: None,
                }],
            },
            status: None,
        }
    }

    fn base_slice(
        name: &str,
        namespace: &str,
        service_name: &str,
        rv: &str,
        ready_flags: &[bool],
    ) -> K8sEndpointSlice {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_SERVICE_NAME.to_owned(), service_name.to_owned());
        K8sEndpointSlice {
            metadata: K8sObjectMeta {
                name: name.to_owned(),
                namespace: namespace.to_owned(),
                uid: format!("slice-{name}"),
                resource_version: rv.to_owned(),
                annotations: BTreeMap::new(),
                labels,
            },
            endpoints: ready_flags
                .iter()
                .enumerate()
                .map(|(i, &ready)| K8sEndpoint {
                    addresses: vec![format!("10.244.0.{}", i + 10)],
                    conditions: K8sEndpointConditions {
                        ready: Some(ready),
                        serving: Some(ready),
                        terminating: Some(false),
                    },
                })
                .collect(),
        }
    }

    #[test]
    fn skips_unannotated_and_falsy_services() {
        let unannotated = base_service("internal-db", "default", "uid-1");
        let mut falsy = base_service("disabled", "default", "uid-2");
        falsy
            .metadata
            .annotations
            .insert(ANNOTATION_ANNOUNCE.to_owned(), "false".to_owned());

        let (offers, reports) = project_k8s_offers("homelab", &[unannotated, falsy], &[]);
        assert!(offers.is_empty());
        assert!(reports.is_empty());
    }

    #[test]
    fn projects_annotations_generation_and_readiness() {
        let mut svc = base_service("jellyfin", "media", "uid-jf");
        svc.metadata
            .annotations
            .insert(ANNOTATION_ANNOUNCE.to_owned(), "true".to_owned());
        svc.metadata
            .annotations
            .insert(ANNOTATION_TYPE.to_owned(), "_http._tcp".to_owned());
        svc.metadata
            .annotations
            .insert(ANNOTATION_EXPOSURE.to_owned(), "mesh".to_owned());
        svc.metadata
            .annotations
            .insert(ANNOTATION_SCOPE.to_owned(), "mesh:home.internal".to_owned());
        svc.metadata
            .annotations
            .insert(ANNOTATION_SCHEME.to_owned(), "https".to_owned());

        let slice = base_slice("jellyfin-abc", "media", "jellyfin", "42", &[true, false]);

        let (offers, reports) = project_k8s_offers("homelab", &[svc], &[slice]);
        assert_eq!(offers.len(), 1);
        assert_eq!(reports.len(), 1);

        let offer = &offers[0];
        assert_eq!(offer.stable_id, "k8s:media/jellyfin");
        assert_eq!(offer.generation, "uid-jf:42");
        assert_eq!(offer.service_name, "jellyfin");
        assert_eq!(offer.kind, "_http._tcp");
        assert_eq!(offer.address, "10.96.0.42");
        assert_eq!(offer.port, 8080);
        assert_eq!(offer.exposure, ExposurePolicy::MeshHttps);
        assert_eq!(offer.network_scope, "mesh:home.internal");
        assert_eq!(offer.scheme, "https");
        assert_eq!(offer.origin, "kubernetes");
        assert_eq!(offer.readiness, ReadinessMode::Reported);

        let report = &reports[0];
        assert_eq!(
            report.endpoint_id,
            "ep:k8s:homelab:k8s:media/jellyfin:10.96.0.42:8080"
        );
        assert_eq!(report.generation, "uid-jf:42");
        assert_eq!(report.observer, "kubernetes");
        assert_eq!(report.kind, "endpoint_slice");
        assert!(report.ok);
        assert_eq!(report.detail, "1/2 pods ready");
        assert_eq!(report.ttl_ms, 30_000);
    }

    #[test]
    fn address_resolution_prefers_load_balancer_then_node_ip_then_cluster_ip() {
        let mut svc = base_service("api", "default", "uid-api");
        svc.metadata
            .annotations
            .insert(ANNOTATION_ANNOUNCE.to_owned(), "my-api".to_owned());
        svc.metadata
            .annotations
            .insert(ANNOTATION_NODE_IP.to_owned(), "192.168.1.50".to_owned());
        svc.spec.ports[0].node_port = Some(30080);
        svc.status = Some(K8sServiceStatus {
            load_balancer: Some(K8sLoadBalancerStatus {
                ingress: vec![K8sLoadBalancerIngress {
                    ip: Some("192.168.1.200".to_owned()),
                    hostname: None,
                }],
            }),
        });

        // 1. LoadBalancer ingress wins
        let (offers, _) = project_k8s_offers("lab", std::slice::from_ref(&svc), &[]);
        assert_eq!(offers[0].service_name, "my-api");
        assert_eq!(offers[0].address, "192.168.1.200");
        assert_eq!(offers[0].port, 8080);

        // 2. Without LoadBalancer ingress, node-ip + nodePort wins over clusterIP
        svc.status = None;
        let (offers, _) = project_k8s_offers("lab", std::slice::from_ref(&svc), &[]);
        assert_eq!(offers[0].address, "192.168.1.50");
        assert_eq!(offers[0].port, 30080);

        // 3. Headless ClusterIP without LB/node-ip is skipped
        svc.metadata.annotations.remove(ANNOTATION_NODE_IP);
        svc.spec.cluster_ip = Some("None".to_owned());
        let (offers, _) = project_k8s_offers("lab", &[svc], &[]);
        assert!(offers.is_empty());
    }
}
