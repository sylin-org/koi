use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, OfferSpec, OwnerCoverageUpdate, ReadinessMode,
    ReplaceOffersRequest,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_SERVICE_TYPE: &str = "_http._tcp";
const DEFAULT_SCOPE: &str = "lan";
const DEFAULT_ORIGIN: &str = "docker";
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INVENTORY: usize = 8 * 1024 * 1024;
const RELIST_WINDOW: Duration = Duration::from_millis(150);
const MAX_LINE_BYTES: usize = 256 * 1024;

/// Errors returned by OCI Engine API transport and decoding.
#[derive(Debug, Error)]
pub enum OciError {
    #[error("OCI publication rejected: {0}")]
    Publication(#[from] crate::kernel::KernelError),
    #[error("connection failed to {endpoint}: {source}")]
    Connect {
        endpoint: String,
        #[source]
        source: std::io::Error,
    },
    #[error("request timed out on {endpoint}")]
    Timeout { endpoint: String },
    #[error("HTTP transport error: {0}")]
    Http(#[from] hyper::Error),
    #[error("HTTP request build error: {0}")]
    InvalidRequest(#[from] hyper::http::Error),
    #[error("unexpected HTTP status {status} for `{path}`")]
    UnexpectedStatus { status: u16, path: String },
    #[error("failed to decode OCI JSON response: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("OCI event stream ended unexpectedly")]
    StreamEnded,
    #[error("OCI event line exceeded {MAX_LINE_BYTES} bytes")]
    LineTooLong,
    #[error("OCI inventory exceeded {MAX_INVENTORY} bytes")]
    InventoryTooLarge,
}

/// Port binding entry from OCI Engine `/containers/json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciPort {
    #[serde(rename = "IP", default)]
    pub ip: Option<String>,
    #[serde(rename = "PrivatePort")]
    pub private_port: u16,
    #[serde(rename = "PublicPort", default)]
    pub public_port: Option<u16>,
    #[serde(rename = "Type", default)]
    pub port_type: String,
}

/// Container summary entry from OCI Engine `/containers/json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciContainer {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Names", default)]
    pub names: Option<Vec<String>>,
    #[serde(rename = "State", default)]
    pub state: String,
    #[serde(rename = "Ports", default)]
    pub ports: Option<Vec<OciPort>>,
    #[serde(rename = "Labels", default)]
    pub labels: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciEvent {
    #[serde(rename = "Type", default)]
    event_type: Option<String>,
    #[serde(rename = "Action", default)]
    action: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

impl OciEvent {
    fn action_str(&self) -> &str {
        self.action
            .as_deref()
            .or(self.status.as_deref())
            .unwrap_or("")
    }

    fn is_container_lifecycle(&self) -> bool {
        if let Some(kind) = self.event_type.as_deref()
            && !kind.eq_ignore_ascii_case("container")
        {
            return false;
        }
        let action = self.action_str();
        matches!(action, "start" | "stop" | "die" | "destroy" | "rename")
            || action.starts_with("health_status")
    }
}

/// Parses one OCI Engine `/containers/json` entry into zero or more `OfferSpec`s.
///
/// Only `"running"` containers with a valid opt-in `koi.announce` label and at
/// least one matching published port emit offers.
pub fn parse_container_offers(
    container: &OciContainer,
    host_name: &str,
    origin: &str,
) -> Vec<OfferSpec> {
    if !container.state.eq_ignore_ascii_case("running") {
        return Vec::new();
    }
    let Some(labels) = container.labels.as_ref() else {
        return Vec::new();
    };
    let Some(raw_announce) = label_trimmed(labels, "koi.announce") else {
        return Vec::new();
    };
    if is_falsy_label(raw_announce) {
        return Vec::new();
    }

    let selected_private_port = match label_trimmed(labels, "koi.port") {
        Some(raw_port) => match raw_port.parse::<u16>() {
            Ok(port) => Some(port),
            Err(_) => return Vec::new(),
        },
        None => None,
    };
    let kind = label_trimmed(labels, "koi.type").unwrap_or(DEFAULT_SERVICE_TYPE);
    let want_udp = kind.to_ascii_lowercase().ends_with("._udp");
    let ports = select_published_ports(
        container.ports.as_deref().unwrap_or(&[]),
        selected_private_port,
        want_udp,
    );
    if ports.is_empty() {
        return Vec::new();
    }

    let container_name = resolve_container_name(container);
    let service_name = if is_truthy_label(raw_announce) {
        container_name.clone()
    } else {
        raw_announce.to_owned()
    };

    let route_mode = label_trimmed(labels, "koi.route");
    let https_disabled = label_trimmed(labels, "koi.https").is_some_and(is_falsy_label);
    let scheme = match label_trimmed(labels, "koi.scheme") {
        Some(explicit) => explicit,
        None if https_disabled
            || route_mode.is_some_and(|r| {
                r.eq_ignore_ascii_case("port") || r.eq_ignore_ascii_case("direct")
            }) =>
        {
            "direct"
        }
        None => "",
    };
    let network_scope = label_trimmed(labels, "koi.scope").unwrap_or(DEFAULT_SCOPE);
    let readiness = parse_readiness_mode(label_trimmed(labels, "koi.health"));
    let explicit_exposure = label_trimmed(labels, "koi.exposure").and_then(parse_exposure_policy);

    let project = label_trimmed(labels, "com.docker.compose.project")
        .or_else(|| label_trimmed(labels, "io.podman.compose.project"))
        .unwrap_or("");

    let compose_service = label_trimmed(labels, "com.docker.compose.service")
        .or_else(|| label_trimmed(labels, "io.podman.compose.service"));

    let base_stable_id = match compose_service {
        Some(svc) if !project.is_empty() => format!("compose:{project}/{svc}"),
        Some(svc) => format!("compose:{svc}"),
        None => container_name,
    };

    let private_ports: Vec<u16> = ports.iter().map(|(p, _)| p.private_port).collect();
    let mut offers: Vec<OfferSpec> = ports
        .iter()
        .map(|(port, public_port)| {
            let address = port
                .ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("0.0.0.0")
                .to_owned();

            let is_loopback = is_loopback_ip(&address);
            let locality = if is_loopback {
                Locality::Loopback
            } else {
                Locality::Lan
            };
            let exposure = explicit_exposure.unwrap_or(if is_loopback {
                ExposurePolicy::LocalOnly
            } else {
                ExposurePolicy::LanDiscoverable
            });

            OfferSpec {
                stable_id: base_stable_id.clone(),
                generation: container.id.clone(),
                service_name: service_name.clone(),
                kind: kind.to_owned(),
                host: host_name.to_owned(),
                address,
                port: *public_port,
                locality,
                network_scope: network_scope.to_owned(),
                scheme: scheme.to_owned(),
                project: project.to_owned(),
                exposure,
                lifetime: Lifetime::Session,
                lease_ttl_ms: None,
                readiness: readiness.clone(),
                origin: origin.to_owned(),
            }
        })
        .collect();

    apply_multi_port_stable_ids(&mut offers, &private_ports);
    offers
}

/// Filters to published ports matching `koi.port` and protocol, collapsing
/// dual-stack Docker `0.0.0.0` + `::` wildcard duplicates for the same binding.
fn select_published_ports(
    raw_ports: &[OciPort],
    filter_private: Option<u16>,
    want_udp: bool,
) -> Vec<(&OciPort, u16)> {
    let mut matching: Vec<(&OciPort, u16)> = raw_ports
        .iter()
        .filter_map(|p| {
            let public_port = p.public_port?;
            if let Some(target) = filter_private
                && p.private_port != target
            {
                return None;
            }
            let proto_matches = if want_udp {
                p.port_type.eq_ignore_ascii_case("udp")
            } else {
                p.port_type.is_empty() || p.port_type.eq_ignore_ascii_case("tcp")
            };
            proto_matches.then_some((p, public_port))
        })
        .collect();

    // Dual-stack Docker Engine emits both `0.0.0.0` and `::` for `-p 8080:80`.
    // Keep the IPv4 wildcard and drop the duplicate `::` entry for the same port pair.
    let v4_wildcards: BTreeSet<(u16, u16)> = matching
        .iter()
        .filter(|(p, _)| p.ip.as_deref().map(str::trim) == Some("0.0.0.0"))
        .map(|(p, pub_p)| (p.private_port, *pub_p))
        .collect();

    matching.retain(|(p, pub_p)| {
        let is_v6_wildcard = p.ip.as_deref().map(str::trim) == Some("::");
        !(is_v6_wildcard && v4_wildcards.contains(&(p.private_port, *pub_p)))
    });

    matching
}

/// Suffixes `stable_id` when a container emits multiple distinct offers so every
/// offer retains a unique deterministic `offer_id` in `IntentLedger`.
fn apply_multi_port_stable_ids(offers: &mut [OfferSpec], private_ports: &[u16]) {
    if offers.len() <= 1 {
        return;
    }
    let unique_private: BTreeSet<u16> = private_ports.iter().copied().collect();
    let all_private_distinct = unique_private.len() == offers.len();
    for (offer, private_port) in offers.iter_mut().zip(private_ports.iter().copied()) {
        if all_private_distinct {
            offer.stable_id = format!("{}:{private_port}", offer.stable_id);
        } else {
            offer.stable_id = format!("{}:{private_port}:{}", offer.stable_id, offer.port);
        }
    }
}

fn label_trimmed<'a>(labels: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    labels.get(key).map(|v| v.trim()).filter(|v| !v.is_empty())
}

fn is_truthy_label(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value == "1" || value.eq_ignore_ascii_case("yes")
}

fn is_falsy_label(value: &str) -> bool {
    value.eq_ignore_ascii_case("false") || value == "0" || value.eq_ignore_ascii_case("no")
}

fn resolve_container_name(container: &OciContainer) -> String {
    container
        .names
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|name| name.trim().trim_start_matches('/'))
        .find(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| container.id.chars().take(12).collect())
}

fn parse_readiness_mode(raw: Option<&str>) -> ReadinessMode {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return ReadinessMode::Declared;
    };
    if val.eq_ignore_ascii_case("declared") {
        ReadinessMode::Declared
    } else if val.eq_ignore_ascii_case("tcp") {
        ReadinessMode::Tcp
    } else if val.eq_ignore_ascii_case("docker")
        || val.eq_ignore_ascii_case("podman")
        || val.eq_ignore_ascii_case("oci")
        || val.eq_ignore_ascii_case("reported")
    {
        ReadinessMode::Reported
    } else if val.starts_with('/') {
        ReadinessMode::Http {
            path: val.to_owned(),
        }
    } else if let Some(rest) = val.strip_prefix("http:") {
        let path = if rest.starts_with('/') {
            rest.to_owned()
        } else {
            format!("/{rest}")
        };
        ReadinessMode::Http { path }
    } else {
        ReadinessMode::Http {
            path: format!("/{val}"),
        }
    }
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

fn is_loopback_ip(raw: &str) -> bool {
    raw.parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Transport endpoint for talking to a Docker or Podman OCI Engine API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OciEndpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

impl fmt::Display for OciEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "tcp://{addr}"),
            #[cfg(unix)]
            Self::Unix(path) => write!(f, "unix://{}", path.display()),
            #[cfg(windows)]
            Self::NamedPipe(pipe) => write!(f, "npipe://{pipe}"),
        }
    }
}

impl OciEndpoint {
    /// Detects standard local Docker and Podman API endpoints available on this host.
    pub fn discover_defaults() -> Vec<(String, OciEndpoint)> {
        let mut found = Vec::new();

        if let Ok(docker_host) = std::env::var("DOCKER_HOST")
            && let Some(endpoint) = parse_docker_host(&docker_host)
        {
            let origin = if docker_host.to_ascii_lowercase().contains("podman") {
                "podman"
            } else {
                "docker"
            };
            push_unique(&mut found, origin, endpoint);
        }

        #[cfg(unix)]
        {
            let docker_sock = PathBuf::from("/var/run/docker.sock");
            if docker_sock.exists() {
                push_unique(&mut found, "docker", OciEndpoint::Unix(docker_sock));
            }

            let podman_sys = PathBuf::from("/run/podman/podman.sock");
            if podman_sys.exists() {
                push_unique(&mut found, "podman", OciEndpoint::Unix(podman_sys));
            }

            let uid = rustix::process::geteuid().as_raw();
            for path in user_sockets(uid, std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)) {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                if path
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.uid() == uid && meta.file_type().is_socket())
                {
                    let owner = if path.ends_with("docker.sock") {
                        "docker"
                    } else {
                        "podman"
                    };
                    push_unique(&mut found, owner, OciEndpoint::Unix(path));
                }
            }
        }

        #[cfg(windows)]
        {
            const DOCKER_PIPE: &str = r"\\.\pipe\docker_engine";
            if std::path::Path::new(DOCKER_PIPE).exists() {
                push_unique(
                    &mut found,
                    "docker",
                    OciEndpoint::NamedPipe(DOCKER_PIPE.to_owned()),
                );
            }
            const PODMAN_PIPE: &str = r"\\.\pipe\podman-machine-default";
            if std::path::Path::new(PODMAN_PIPE).exists() {
                push_unique(
                    &mut found,
                    "podman",
                    OciEndpoint::NamedPipe(PODMAN_PIPE.to_owned()),
                );
            }
        }

        found
    }

    async fn get(&self, path: &str, timeout: Duration) -> Result<OciResponse, OciError> {
        let label = self.to_string();
        match tokio::time::timeout(timeout, self.get_inner(path)).await {
            Ok(res) => res,
            Err(_) => Err(OciError::Timeout { endpoint: label }),
        }
    }

    async fn get_inner(&self, path: &str) -> Result<OciResponse, OciError> {
        match self {
            Self::Tcp(addr) => {
                let stream =
                    TcpStream::connect(addr)
                        .await
                        .map_err(|source| OciError::Connect {
                            endpoint: self.to_string(),
                            source,
                        })?;
                send_http1_get(stream, path).await
            }
            #[cfg(unix)]
            Self::Unix(sock_path) => {
                let stream =
                    tokio::net::UnixStream::connect(sock_path)
                        .await
                        .map_err(|source| OciError::Connect {
                            endpoint: self.to_string(),
                            source,
                        })?;
                send_http1_get(stream, path).await
            }
            #[cfg(windows)]
            Self::NamedPipe(pipe_name) => {
                // Windows Docker Desktop returns ERROR_PIPE_BUSY (231) when
                // concurrent `/events` and `/containers/json` requests open the
                // named pipe simultaneously; retry briefly before failing.
                const ERROR_PIPE_BUSY: i32 = 231;
                const MAX_BUSY_RETRIES: u32 = 40;
                const BUSY_RETRY_DELAY: Duration = Duration::from_millis(25);

                let mut attempt = 0u32;
                let stream = loop {
                    match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name) {
                        Ok(s) => break s,
                        Err(err)
                            if err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                                && attempt < MAX_BUSY_RETRIES =>
                        {
                            attempt += 1;
                            tokio::time::sleep(BUSY_RETRY_DELAY).await;
                        }
                        Err(source) => {
                            return Err(OciError::Connect {
                                endpoint: self.to_string(),
                                source,
                            });
                        }
                    }
                };
                send_http1_get(stream, path).await
            }
        }
    }
}

#[cfg(unix)]
fn user_sockets(uid: u32, runtime: Option<PathBuf>) -> Vec<PathBuf> {
    if uid == 0 {
        return vec![];
    }
    let dir = runtime
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
    vec![dir.join("podman/podman.sock"), dir.join("docker.sock")]
}

#[cfg(all(unix, test))]
#[test]
fn root_never_auto_discovers_user_runtime_sockets() {
    assert!(user_sockets(0, Some(PathBuf::from("/run/user/1000"))).is_empty());
    assert!(user_sockets(0, None).is_empty());
    let paths = user_sockets(456, None);
    assert_eq!(paths.len(), 2);
    assert!(paths.iter().all(|p| p.starts_with("/run/user/456")));
}

fn push_unique(out: &mut Vec<(String, OciEndpoint)>, origin: &str, endpoint: OciEndpoint) {
    if !out.iter().any(|(_, existing)| existing == &endpoint) {
        out.push((origin.to_owned(), endpoint));
    }
}

fn parse_docker_host(raw: &str) -> Option<OciEndpoint> {
    let trimmed = raw.trim();
    if let Some(addr_str) = trimmed.strip_prefix("tcp://") {
        return addr_str.parse::<SocketAddr>().ok().map(OciEndpoint::Tcp);
    }
    #[cfg(unix)]
    if let Some(sock_path) = trimmed.strip_prefix("unix://") {
        let p = PathBuf::from(sock_path);
        if p.exists() {
            return Some(OciEndpoint::Unix(p));
        }
    }
    #[cfg(windows)]
    if let Some(pipe_rest) = trimmed.strip_prefix("npipe://") {
        let normalized = pipe_rest.replace('/', "\\");
        let pipe = if normalized.starts_with(r"\\.\pipe\") {
            normalized
        } else {
            let stripped = normalized.strip_prefix(r"\.\pipe\")?;
            format!(r"\\.\pipe\{stripped}")
        };
        return Some(OciEndpoint::NamedPipe(pipe));
    }
    None
}

struct ConnGuard(JoinHandle<()>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct OciResponse {
    body: Incoming,
    _conn: ConnGuard,
}

async fn send_http1_get<S>(stream: S, path: &str) -> Result<OciResponse, OciError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "OCI HTTP/1.1 connection closed");
        }
    });
    let conn_guard = ConnGuard(conn_task);

    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())?;

    let resp = sender.send_request(req).await?;
    let status = resp.status();
    if !status.is_success() {
        return Err(OciError::UnexpectedStatus {
            status: status.as_u16(),
            path: path.to_owned(),
        });
    }

    Ok(OciResponse {
        body: resp.into_body(),
        _conn: conn_guard,
    })
}

/// Configuration for [`OciWatcher`].
#[derive(Clone, Debug)]
pub struct OciConfig {
    pub origin: String,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub request_timeout: Duration,
}

impl Default for OciConfig {
    fn default() -> Self {
        Self {
            origin: DEFAULT_ORIGIN.to_owned(),
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Handle to a running [`OciWatcher`] background task.
pub struct OciWatcherHandle {
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl OciWatcherHandle {
    /// Signals the watcher to stop and waits for clean task termination.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for OciWatcherHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// Lossless subscribe-before-list OCI container watcher projecting into `Kernel`.
pub struct OciWatcher;

impl OciWatcher {
    /// Spawns a background reconciler for one Docker/Podman OCI Engine endpoint.
    pub fn spawn(
        owner: impl Into<String>,
        endpoint: OciEndpoint,
        host_name: impl Into<String>,
        kernel: Arc<Kernel>,
        config: OciConfig,
    ) -> OciWatcherHandle {
        let owner = owner.into();
        let host_name = host_name.into();
        let (stop_tx, stop_rx) = watch::channel(false);

        let task = tokio::spawn(run_watcher(
            owner, endpoint, host_name, kernel, config, stop_rx,
        ));

        OciWatcherHandle {
            stop_tx,
            task: Some(task),
        }
    }
}

async fn run_watcher(
    owner: String,
    endpoint: OciEndpoint,
    host_name: String,
    kernel: Arc<Kernel>,
    config: OciConfig,
    mut stop_rx: watch::Receiver<bool>,
) {
    // This in-process watcher publishes the host runtime's inventory. The
    // daemon selects the owner, never a container label or HTTP caller.
    let caller = CallerContext::local_operator();
    let mut backoff = config.initial_backoff;

    loop {
        if *stop_rx.borrow() {
            break;
        }

        let cycle = watch_cycle(
            &owner,
            &endpoint,
            &host_name,
            &kernel,
            &caller,
            &config,
            &mut backoff,
        );
        let result = tokio::select! {
            biased;
            _=stop_rx.changed()=>break,
            result=cycle=>result,
        };
        match result {
            Ok(()) => break,
            Err(err) => {
                if *stop_rx.borrow() {
                    break;
                }
                let reason = err.to_string();
                tracing::warn!(owner = %owner, endpoint = %endpoint, error = %reason, "OCI watcher disconnected; retaining inventory and marking coverage unavailable");
                if let Err(error) = kernel.set_owner_coverage(
                    &caller,
                    OwnerCoverageUpdate {
                        owner: owner.clone(),
                        coverage: Coverage::Unavailable { reason },
                    },
                ) {
                    tracing::warn!(%error,"OCI coverage update rejected")
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
        }
        backoff = backoff.saturating_mul(2).min(config.max_backoff);
    }
}

async fn watch_cycle(
    owner: &str,
    endpoint: &OciEndpoint,
    host_name: &str,
    kernel: &Arc<Kernel>,
    caller: &CallerContext,
    config: &OciConfig,
    backoff: &mut Duration,
) -> Result<(), OciError> {
    // 1. Lossless subscribe-before-list: open `/events` NDJSON stream first so
    //    no container lifecycle change occurring during `/containers/json` is missed.
    let mut events_resp = endpoint.get("/events", config.request_timeout).await?;

    // 2. Initial full inventory list & atomic projection into Kernel.
    reconcile_inventory(owner, endpoint, host_name, kernel, caller, config).await?;

    *backoff = config.initial_backoff;

    // Hold one deadline from the first change. A continuous event stream
    // cannot starve the relist by repeatedly moving its deadline.
    let mut deadline = None;
    let mut line_buf = Vec::new();
    loop {
        let next = tokio::select! {
            biased;
            _=tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)),if deadline.is_some()=>{
                deadline=None;
                reconcile_inventory(owner,endpoint,host_name,kernel,caller,config).await?;
                continue;
            }
            frame=events_resp.body.frame()=>frame,
        };
        let frame = next.ok_or(OciError::StreamEnded)??;
        if let Ok(data) = frame.into_data()
            && parse_events(&mut line_buf, &data)?
            && deadline.is_none()
        {
            deadline = Some(tokio::time::Instant::now() + RELIST_WINDOW);
        }
    }
}

fn parse_events(line_buf: &mut Vec<u8>, data: &[u8]) -> Result<bool, OciError> {
    let mut changed = false;
    for chunk in data.split_inclusive(|b| *b == b'\n') {
        let complete = chunk.strip_suffix(b"\n");
        let part = complete.unwrap_or(chunk);
        if part.len() > MAX_LINE_BYTES - line_buf.len() {
            return Err(OciError::LineTooLong);
        }
        line_buf.extend_from_slice(part);
        if complete.is_some() {
            match serde_json::from_slice::<OciEvent>(line_buf) {
                Ok(event) => changed |= event.is_container_lifecycle(),
                Err(error) if !line_buf.is_empty() => {
                    tracing::warn!(%error,"malformed OCI event, refreshing inventory");
                    changed = true;
                }
                _ => {}
            }
            line_buf.clear();
        }
    }
    Ok(changed)
}

async fn reconcile_inventory(
    owner: &str,
    endpoint: &OciEndpoint,
    host_name: &str,
    kernel: &Arc<Kernel>,
    caller: &CallerContext,
    config: &OciConfig,
) -> Result<(), OciError> {
    let resp = tokio::time::timeout(config.request_timeout, async {
        let mut resp = endpoint
            .get("/containers/json?all=false", config.request_timeout)
            .await?;
        let mut bytes = Vec::new();
        while let Some(frame) = resp.body.frame().await {
            let Ok(data) = frame?.into_data() else {
                continue;
            };
            if data.len() > MAX_INVENTORY - bytes.len() {
                return Err(OciError::InventoryTooLarge);
            }
            bytes.extend_from_slice(&data);
        }
        let containers: Vec<OciContainer> = serde_json::from_slice(&bytes)?;
        Ok::<Vec<OciContainer>, OciError>(containers)
    })
    .await
    .map_err(|_| OciError::Timeout {
        endpoint: endpoint.to_string(),
    })??;

    let offers = containers_to_offers(&resp, host_name, &config.origin);
    kernel.replace_offers(
        caller,
        ReplaceOffersRequest {
            owner: owner.to_owned(),
            offers,
        },
    )?;
    Ok(())
}

fn containers_to_offers(
    containers: &[OciContainer],
    host_name: &str,
    origin: &str,
) -> Vec<OfferSpec> {
    containers
        .iter()
        .flat_map(|c| parse_container_offers(c, host_name, origin))
        .collect()
}

#[cfg(test)]
mod tests;
