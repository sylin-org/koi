//! Thin stateless Kubernetes Service/EndpointSlice bridge speaking Koi's public Offer API.

#![forbid(unsafe_code)]

use koi_wire::{
    Coverage, ExposurePolicy, KoiClient, Lifetime, Locality, ObservationRequest, OfferSpec,
    OwnerCoverageUpdate, ReadinessMode, ReadinessReport,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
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
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

pub fn readiness_ttl(interval: Duration) -> u64 {
    u64::try_from(interval.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_mul(3)
        .max(DEFAULT_READINESS_TTL_MS)
}

fn retry_delay(failures: u32, interval: Duration) -> Duration {
    if failures == 0 {
        return interval;
    }
    let delay = interval
        .saturating_mul(1 << failures.saturating_sub(1).min(8))
        .min(Duration::from_secs(300));
    delay.mul_f64(0.75 + rand::random::<f64>() * 0.25)
}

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
    #[serde(default, rename = "ownerReferences")]
    pub owner_references: Vec<K8sOwnerReference>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sOwnerReference {
    pub kind: String,
    pub uid: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sEndpointPort {
    pub name: Option<String>,
    pub protocol: Option<String>,
    pub port: Option<u16>,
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
    #[serde(default)]
    pub ports: Vec<K8sEndpointPort>,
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

    let mut index: HashMap<(&str, &str), Vec<&K8sEndpointSlice>> = HashMap::new();
    for slice in slices {
        if let Some(name) = slice.metadata.labels.get(LABEL_SERVICE_NAME) {
            index
                .entry((
                    normalize_namespace(&slice.metadata.namespace),
                    name.as_str(),
                ))
                .or_default()
                .push(slice);
        }
    }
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
        let namespace = normalize_namespace(&svc.metadata.namespace);
        let stable_id = format!("k8s:{namespace}/{}", svc.metadata.name);
        let matches = index
            .get(&(namespace, svc.metadata.name.as_str()))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let protocol = if want_udp { "UDP" } else { "TCP" };
        for selected_port in svc.spec.ports.iter().filter(|p| {
            p.port != 0
                && p.protocol
                    .as_deref()
                    .unwrap_or("TCP")
                    .eq_ignore_ascii_case(protocol)
        }) {
            let Some((address, port)) = resolve_endpoint_address(svc, selected_port) else {
                continue;
            };
            let relevant: Vec<_> = matches
                .iter()
                .copied()
                .filter(|slice| {
                    slice
                        .metadata
                        .owner_references
                        .iter()
                        .filter(|r| r.kind == "Service")
                        .all(|r| !r.uid.is_empty() && r.uid == svc.metadata.uid)
                        && slice.ports.iter().any(|p| {
                            p.port.is_some_and(|n| n != 0)
                                && p.name.as_deref().unwrap_or("")
                                    == selected_port.name.as_deref().unwrap_or("")
                                && p.protocol
                                    .as_deref()
                                    .unwrap_or("TCP")
                                    .eq_ignore_ascii_case(protocol)
                        })
                })
                .collect();
            let generation = compute_generation(&svc.metadata.uid, &relevant);
            let (ready_count, total_count) = count_slice_readiness(&relevant);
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
            let scheme =
                annotation_trimmed(&svc.metadata.annotations, ANNOTATION_SCHEME).unwrap_or("");

            let endpoint_id = koi_wire::endpoint_id_for(&owner, &stable_id, &address, port);

            tracing::trace!(service_id=%koi_wire::service_id_for(&owner,&stable_id), %endpoint_id, "projecting service port");
            offers.push(OfferSpec {
                stable_id: stable_id.clone(),
                generation: generation.clone(),
                service_name: service_name.clone(),
                kind: kind.to_owned(),
                host: cluster.to_owned(),
                address,
                port,
                locality,
                network_scope: network_scope.to_owned(),
                scheme: scheme.to_owned(),
                project: namespace.to_owned(),
                exposure,
                lifetime: Lifetime::Lease,
                lease_ttl_ms: Some(DEFAULT_READINESS_TTL_MS),
                readiness: if relevant.is_empty() {
                    ReadinessMode::Declared
                } else {
                    ReadinessMode::Reported
                },
                origin: K8S_ORIGIN.to_owned(),
            });

            // Without a matching port there is no attributable observation.
            if relevant.is_empty() {
                continue;
            }
            reports.push(ReadinessReport {
                endpoint_id,
                generation: generation.clone(),
                observer: K8S_OBSERVER.to_owned(),
                kind: ENDPOINT_SLICE_KIND.to_owned(),
                ok: ready_count > 0,
                detail: format!("{ready_count}/{total_count} pods ready"),
                ttl_ms: DEFAULT_READINESS_TTL_MS,
            });
        }
    }
    (offers, reports)
}

/// Configuration for [`K8sBridge`].
#[derive(Clone)]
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
    writer: String,
    config: K8sBridgeConfig,
    http: KoiClient,
    koi: KoiClient,
    token_file: Option<PathBuf>,
}

impl K8sBridge {
    pub fn new(config: K8sBridgeConfig) -> Self {
        let mut http = KoiClient::new(&config.k8s_api_url);
        if let Some(token) = config
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            http = http.with_token(token);
        }
        Self {
            writer: format!("{:032x}", rand::random::<u128>()),
            http,
            koi: KoiClient::new(&config.koi_url),
            config,
            token_file: None,
        }
    }

    pub fn with_k8s_ca_pem(mut self, pem: &[u8]) -> Result<Self, BridgeError> {
        self.http = self.http.with_ca_pem(pem)?;
        Ok(self)
    }

    pub fn with_koi_ca_pem(mut self, pem: &[u8]) -> Result<Self, BridgeError> {
        self.koi = self.koi.with_ca_pem(pem)?;
        Ok(self)
    }

    pub fn with_koi_token(mut self, token: String) -> Self {
        self.koi = self.koi.with_token(token);
        self
    }

    /// Re-read projected service-account credentials on every request.
    pub fn with_token_file(mut self, path: PathBuf) -> Self {
        self.token_file = Some(path);
        self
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
                if let Err(cov_err) = client
                    .set_writer_coverage(&update, Some(&self.writer))
                    .await
                {
                    tracing::warn!(
                        owner = %update.owner,
                        error = %cov_err,
                        "failed to report Kubernetes coverage unavailability to Koi"
                    );
                }
                return Err(err);
            }
        };

        let (mut offers, mut reports) =
            project_k8s_offers(&self.config.cluster_name, &services.items, &slices.items);
        let count = offers.len();
        for report in &mut reports {
            report.ttl_ms = readiness_ttl(self.config.poll_interval);
        }

        for offer in &mut offers {
            offer.lease_ttl_ms = Some(readiness_ttl(self.config.poll_interval));
        }
        if let Err(err) = client
            .replace_observation(&ObservationRequest {
                writer: self.writer.clone(),
                owner: self.owner(),
                offers,
                reports,
            })
            .await
        {
            let update = OwnerCoverageUpdate {
                owner: self.owner(),
                coverage: Coverage::Unavailable {
                    reason: "snapshot was not acknowledged".into(),
                },
            };
            if let Err(e) = client
                .set_writer_coverage(&update, Some(&self.writer))
                .await
            {
                tracing::warn!(error=%e,"could not invalidate previous Kubernetes snapshot");
            }
            return Err(err.into());
        }

        Ok(count)
    }

    /// Continuously reconciles Kubernetes state into Koi until `shutdown` signals `true`.
    pub async fn run_loop(self, mut shutdown: watch::Receiver<bool>) {
        let owner = self.owner();
        let mut failures = 0u32;
        let stopping = shutdown.wait_for(|stop| *stop);
        tokio::pin!(stopping);
        loop {
            let result = tokio::select! {
                biased;
                _=&mut stopping=>break,
                result=self.reconcile_once(&self.koi)=>result,
            };
            match result {
                Ok(count) => {
                    failures = 0;
                    tracing::debug!(%owner,offers=count,"reconciled Kubernetes offers");
                }
                Err(error) => {
                    failures = failures.saturating_add(1);
                    tracing::warn!(%owner,%error,"Kubernetes reconcile failed");
                }
            }
            tokio::select! {
                _=&mut stopping=>break,
                _=tokio::time::sleep(retry_delay(failures,self.config.poll_interval))=>{}
            }
        }

        let empty = ObservationRequest {
            writer: self.writer.clone(),
            reports: vec![],
            owner,
            offers: vec![],
        };
        match tokio::time::timeout(SHUTDOWN_TIMEOUT, self.koi.replace_observation(&empty)).await {
            Ok(Ok(revision)) => tracing::info!(revision, "withdrew Kubernetes offers on shutdown"),
            Ok(Err(error)) => tracing::warn!(%error,"could not withdraw Kubernetes offers"),
            Err(_) => tracing::warn!("Koi did not confirm withdrawal before shutdown"),
        }
    }

    fn resource_path(&self, api: &str, kind: &str) -> String {
        let Some(ns) = self
            .config
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return format!("{api}/{kind}");
        };
        let ns = koi_wire::client::percent_encode_segment(ns);
        format!("{api}/namespaces/{ns}/{kind}")
    }

    fn services_path(&self) -> String {
        self.resource_path("/api/v1", "services")
    }
    fn endpointslices_path(&self) -> String {
        self.resource_path("/apis/discovery.k8s.io/v1", "endpointslices")
    }

    async fn get_k8s_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, BridgeError> {
        let mut http = self.http.clone();
        if let Some(file) = &self.token_file {
            let raw =
                tokio::fs::read_to_string(file)
                    .await
                    .map_err(|_| BridgeError::K8sRequest {
                        path: path.into(),
                        reason: "cannot read projected token".into(),
                    })?;
            if raw.trim().is_empty() {
                return Err(BridgeError::K8sRequest {
                    path: path.into(),
                    reason: "empty projected token".into(),
                });
            }
            http = http.with_token(raw.trim());
        }
        let bytes =
            http.request_bytes("GET", path, None, None)
                .await
                .map_err(|error| match error {
                    koi_wire::ClientError::Api { status, .. } => BridgeError::K8sStatus {
                        path: path.into(),
                        status,
                        body: "response omitted".into(),
                    },
                    _ => BridgeError::K8sRequest {
                        path: path.into(),
                        reason: error.to_string(),
                    },
                })?;
        serde_json::from_slice(&bytes).map_err(|source| BridgeError::K8sDecode {
            path: path.into(),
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
            if !ep.addresses.is_empty() && ep.is_ready() {
                ready += 1;
            }
        }
    }
    (ready, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_is_namespace_scoped_for_500_services_and_all_matching_ports() {
        let mut services = Vec::new();
        let mut slices = Vec::new();
        for index in 0..500 {
            let ns = format!("ns-{index}");
            let mut svc = base_service("api", &ns, &format!("uid-{index}"));
            svc.metadata
                .annotations
                .insert(ANNOTATION_ANNOUNCE.into(), "true".into());
            svc.spec.ports.push(K8sServicePort {
                name: Some("second".into()),
                port: 8081,
                ..Default::default()
            });
            svc.spec.ports.push(K8sServicePort {
                port: 53,
                protocol: Some("UDP".into()),
                ..Default::default()
            });
            services.push(svc);
            slices.push(base_slice(
                "slice",
                &ns,
                "api",
                &index.to_string(),
                &[index % 2 == 0],
            ));
        }
        slices.reverse();
        let (offers, reports) = project_k8s_offers("scope", &services, &slices);
        assert_eq!((offers.len(), reports.len()), (1000, 1000));
        for (index, pair) in reports.as_chunks::<2>().0.iter().enumerate() {
            for (offset, report) in pair.iter().enumerate() {
                assert_eq!(report.generation, format!("uid-{index}:{index}"));
                assert_eq!(report.ok, index % 2 == 0);
                assert!(report.endpoint_id.ends_with(&format!(":{}", 8080 + offset)));
            }
        }
    }

    #[test]
    fn namespace_is_one_segment_and_long_polls_keep_evidence_alive() {
        assert_eq!(readiness_ttl(Duration::from_secs(1)), 30000);
        assert_eq!(readiness_ttl(Duration::from_secs(31)), 93000);
        assert_eq!(readiness_ttl(Duration::MAX), u64::MAX);
        let bridge = K8sBridge::new(K8sBridgeConfig {
            k8s_api_url: "http://localhost".into(),
            koi_url: "http://localhost".into(),
            poll_interval: Duration::from_secs(10),
            namespace: Some("a/b ?".into()),
            cluster_name: "c".into(),
            bearer_token: None,
        });
        assert_eq!(
            bridge.services_path(),
            "/api/v1/namespaces/a%2Fb%20%3F/services"
        );
        assert_eq!(
            bridge.endpointslices_path(),
            "/apis/discovery.k8s.io/v1/namespaces/a%2Fb%20%3F/endpointslices"
        );
        let delay = |n| retry_delay(n, Duration::from_secs(10));
        assert_eq!(delay(0), Duration::from_secs(10));
        assert!(delay(2) > delay(1));
        assert!(delay(100) < Duration::from_secs(301));
    }

    fn base_service(name: &str, namespace: &str, uid: &str) -> K8sService {
        K8sService {
            metadata: K8sObjectMeta {
                owner_references: vec![],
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
                owner_references: vec![],
                name: name.to_owned(),
                namespace: namespace.to_owned(),
                uid: format!("slice-{name}"),
                resource_version: rv.to_owned(),
                annotations: BTreeMap::new(),
                labels,
            },
            ports: ["http", "second"]
                .into_iter()
                .map(|name| K8sEndpointPort {
                    name: Some(name.into()),
                    port: Some(8000),
                    protocol: None,
                })
                .collect(),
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
            "ep:k8s%3Ahomelab:k8s%3Amedia/jellyfin:10.96.0.42:8080"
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
