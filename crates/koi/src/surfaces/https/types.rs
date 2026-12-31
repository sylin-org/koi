use super::*;

/// Verified HTTPS route announced over mDNS or authenticated route gossip by another joined member
/// of this space. Only routes whose machine matches the signed Certmesh roster are admitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRouteRow {
    pub prefix: String,
    pub machine: String,
    pub fqdn: String,
    pub url: String,
    pub address: String,
    pub port: u16,
    /// Authoritative `service_id` of the verified `_koi-route._tcp` offer (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Authoritative `endpoint_id` of the verified `_koi-route._tcp` offer (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
}

impl MeshRouteRow {
    /// A discovery hint alone is insufficient. Match the signed roster name
    /// and the address currently proven by this member's peer transport.
    pub(crate) fn proven_by(&self, link: &koi_wire::LinkRow) -> bool {
        link.state == "joined"
            && link.address_proven
            && link.peer_name.eq_ignore_ascii_case(&self.machine)
            && link
                .address
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|peer| self.address.parse::<std::net::IpAddr>() == Ok(peer.ip()))
    }

    pub(crate) fn gossip_for(&self, key: &str, links: &[koi_wire::LinkRow]) -> bool {
        // Reconciliation always keeps both IDs for mDNS. Never rescue
        // missing or expired offers by treating them as gossip.
        self.service_id.is_none()
            && self.endpoint_id.is_none()
            && links
                .iter()
                .any(|link| link.peer_key_id == key && self.proven_by(link))
    }
}

/// Phone, tablet, and router onboarding bundle returned by `GET /v1/certmesh/onboarding-qr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingQrResponse {
    pub space_name: String,
    pub suffix: String,
    pub lan_ip: String,
    pub pond_port: u16,
    pub dns_port: u16,
    pub ios_url: String,
    pub ios_qr_svg: String,
    pub android_url: String,
    pub android_qr_svg: String,
    pub pihole_snippet: String,
    pub adguard_snippet: String,
    pub unbound_snippet: String,
}

/// Discovered LAN machine running Koi outside a space, eligible for one-click invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibleMachineRow {
    pub name: String,
    pub host: String,
    pub address: String,
    pub peer_port: u16,
    pub peer_addr: String,
}

/// Publication policy for an operator mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum PublicationMode {
    #[default]
    Auto,
    Secure,
    #[serde(rename = "as-is")]
    AsIs,
}

/// Operator request to map a local app at `upstream` under `{prefix}.<machine>.<suffix>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRouteSpec {
    #[serde(default)]
    pub mode: PublicationMode,
    /// Subdomain prefix under `<machine>.<suffix>` (e.g. `"grafana"`, `"ollama"`).
    pub prefix: String,
    /// Local upstream socket address or port number (e.g. `"127.0.0.1:3000"` or `"3000"`).
    pub upstream: String,
    /// Optional default URL path shown in clickable UI links (e.g. `"/ui"` or `""`).
    #[serde(default)]
    pub path: String,
    /// When true, only local loopback browsers on this host may reach this route.
    #[serde(default)]
    pub loopback_only: bool,
}

/// Errors returned when creating, replacing, or removing an operator HTTPS route.
#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    /// Caller supplied an invalid prefix, reserved route name, or invalid upstream address.
    #[error("{0}")]
    Invalid(String),
    /// Durable persistence of `routes.json` failed; authoritative state was left unchanged.
    #[error("failed to persist operator routes: {0}")]
    Persist(#[from] PersistError),
}

/// Active SNI TLS 1.3 ingress route served by Koi's front-door.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressRouteRow {
    pub prefix: String,
    pub fqdn: String,
    pub url: String,
    pub upstream: String,
    /// `"builtin"` (Koi itself), `"operator"` (`koi map` / `PUT /v1/routes`), or `"offer:<owner>"` (auto-projected local/Docker HTTP offer).
    pub source: String,
    pub loopback_only: bool,
    /// Authoritative kernel `service_id` backing this selected route upstream, when attributed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Authoritative kernel `endpoint_id` backing this selected route upstream, when attributed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
}

/// Configuration controlling automatic OS Web Root trust & split-DNS integration.
#[derive(Clone, Debug)]
pub struct SystemTrustConfig {
    /// When `true` and the process holds Administrator/root privileges, Koi automatically
    /// installs the space's name-constrained Web Root CA machine-wide and configures
    /// OS name resolution according to the selected policy.
    pub auto_system_trust: bool,
    pub os_dns: crate::platform::OsDns,
    /// Actual UDP and TCP port reachable via 127.0.0.1.
    pub dns_bind_port: Option<u16>,
    /// Directory where exported `koi-web-root-<suffix>.crt` files are written before OS import.
    /// An empty path selects a fresh private directory for each import.
    pub cert_dir: PathBuf,
    /// Onboarding mode (`ask`, `timed`, or `relaxed`) while this node is `Outside` a space.
    pub onboarding_mode: OnboardingMode,
    /// When `true`, advertises `_koi-door._tcp` over mDNS while `Outside` on trusted LANs.
    /// Defaults to `false` in unit tests so tests stay quiet; `koi serve` enables it.
    pub enable_door_advertisement: bool,
    /// Independent of multicast discovery. Embedded users may supply a fixed identity.
    pub watch_hostname: bool,
}

impl Default for SystemTrustConfig {
    fn default() -> Self {
        Self {
            auto_system_trust: false,
            dns_bind_port: None,
            os_dns: Default::default(),
            cert_dir: PathBuf::new(),
            onboarding_mode: OnboardingMode::default(),
            enable_door_advertisement: false,
            watch_hostname: false,
        }
    }
}

/// Public status payload served by `GET /v1/certmesh/https-info`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsInfoResponse {
    /// Local lifetime tokens for relays. A watch receiver can miss intermediate
    /// withdraw/re-add snapshots, so comparing only the final address is insufficient.
    #[serde(skip)]
    pub route_epochs: std::collections::BTreeMap<String, u128>,
    pub active: bool,
    pub listen_addr: Option<String>,
    pub space_name: Option<String>,
    pub suffix: Option<String>,
    pub machine_name: Option<String>,
    pub https_urls: Vec<String>,
    pub routes: Vec<IngressRouteRow>,
    #[serde(default)]
    pub mesh_routes: Vec<MeshRouteRow>,
    #[serde(default)]
    pub lan_ip: Option<String>,
    #[serde(default)]
    pub pond_port: Option<u16>,
    pub web_root_url: String,
    pub web_root_available: bool,
    /// This front door has no authenticated handoff to mapped applications.
    #[serde(default)]
    pub route_caller_verification: RouteCallerVerification,
    pub system_trust: SystemTrustStatus,
    pub network_posture: NetworkPosture,
    pub onboarding_mode: OnboardingMode,
}

impl Default for HttpsInfoResponse {
    fn default() -> Self {
        Self {
            route_epochs: Default::default(),
            active: false,
            listen_addr: None,
            space_name: None,
            suffix: None,
            machine_name: None,
            https_urls: Vec::new(),
            routes: Vec::new(),
            mesh_routes: Vec::new(),
            lan_ip: None,
            pond_port: None,
            web_root_url: WEB_ROOT_PATH.to_owned(),
            web_root_available: false,
            route_caller_verification: RouteCallerVerification::Unsupported,
            system_trust: SystemTrustStatus {
                is_elevated: false,
                auto_trust_enabled: false,
                web_root_installed: false,
                web_root_scope: "none".to_owned(),
                web_root_sha256: None,
                split_dns_configured: false,
                split_dns_method: "none".to_owned(),
                detail: String::new(),
            },
            network_posture: NetworkPosture {
                profile: NetworkProfile::Unknown,
                gateway_ip: None,
                gateway_mac: None,
                fingerprint: None,
                is_home_safe: false,
                reason: "Network not yet identified".to_owned(),
            },
            onboarding_mode: OnboardingMode::default(),
        }
    }
}

/// A missing field from an older daemon grants no caller assurance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCallerVerification {
    #[default]
    Unsupported,
}
