use super::*;

#[derive(Parser, Debug)]
#[command(
    name = "koi",
    version,
    long_version = concat!(env!("CARGO_PKG_VERSION"), "\nGit ", env!("KOI_SOURCE_LABEL"), "\nTarget ", env!("KOI_BUILD_TARGET")),
    about = "Local-network daemon for discovery, naming, readiness, UDP bridging, and private-space trust"
)]
pub struct Cli {
    /// Koi daemon HTTP endpoint for client commands.
    #[arg(long, env = "KOI_URL", default_value = "http://127.0.0.1:5641", value_parser=web_url)]
    pub url: String,

    /// Structured log format (`text` or `json` with automatic secret redaction).
    #[arg(long, env = "KOI_LOG_FORMAT", value_enum, default_value_t = crate::surfaces::logging::LogFormat::Text, global = true)]
    pub log_format: crate::surfaces::logging::LogFormat,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a child with a registered HTTP endpoint and local trust settings.
    Run(RunArgs),
    /// Send one HTTP request over authenticated member IPC.
    Call(CallArgs),
    /// Forward loopback connections over fresh member streams.
    Tunnel {
        target: String,
        #[arg(long,value_parser=tunnel::loopback)]
        listen: SocketAddr,
    },
    /// Export the combined system and local space trust bundle.
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
    /// Emit shell or application configuration without changing the parent process.
    Env {
        #[arg(long,value_enum,default_value_t=EnvFormat::Sh)]
        format: EnvFormat,
        #[arg(long, value_name = "SERVICE=VAR")]
        resolve: Vec<String>,
        #[arg(long)]
        svid: Option<String>,
        #[arg(long, requires = "svid")]
        aud: Option<String>,
    },
    /// Issue a machine-scoped TLS certificate via local ACME.
    Cert {
        #[command(subcommand)]
        action: CertAction,
    },
    /// Request an OpenSSH certificate.
    Ssh {
        #[command(subcommand)]
        action: SshAction,
    },
    /// Read local daemon logs, optionally following new records through rotation.
    Logs {
        #[arg(long, default_value_t = 100)]
        tail: usize,
        #[arg(long)]
        follow: bool,
        #[arg(long, env = "KOI_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Manage scoped workload credentials as the local operator.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Manage local authenticator approval. Enter codes on stdin.
    Totp {
        #[command(subcommand)]
        action: TotpAction,
    },
    /// Run the Koi daemon in the foreground.
    Serve {
        /// Loopback address to bind the management HTTP/SSE API and Night-Garden UI.
        #[arg(long, default_value = DEFAULT_HTTP_ADDR)]
        bind: SocketAddr,
        /// Optional explicit address to bind a scoped `Role::Workload` HTTP/SSE API for containers
        /// and local apps (on Linux, `docker0`/`podman0` bridges are also auto-bound on `bind`'s port).
        #[arg(long)]
        workload_bind: Option<SocketAddr>,
        /// Require a scoped bearer on workload API listeners.
        #[arg(long)]
        strict_workload_tokens: bool,
        /// TCP address for the ML-DSA-65 Certmesh peer link & door listener (use :0 for ephemeral).
        #[arg(long, default_value = "127.0.0.1:5642")]
        peer_bind: SocketAddr,
        /// Optional LAN read-only Pond listener address (e.g. 0.0.0.0:5643).
        #[arg(long)]
        pond_bind: Option<SocketAddr>,
        /// Optional TLS 1.3 HTTPS Pond front-door address (e.g. 0.0.0.0:5644 or 0.0.0.0:443).
        /// Activates automatically with a name-constrained `<machine>.<suffix>` leaf cert once Certmesh is founded.
        #[arg(long)]
        tls_bind: Option<SocketAddr>,
        /// Pin LAN discovery and publication to this OS interface. Wait if unavailable.
        #[arg(long, value_name = "NAME", value_parser = clap::builder::NonEmptyStringValueParser::new().map(String::into_boxed_str))]
        lan_interface: Option<Box<str>>,
        /// Optional bind address for Koi's cooperative local DNS server (e.g. 127.0.0.1:5354).
        #[arg(long)]
        dns_bind: Option<SocketAddr>,
        /// Local DNS zone suffix (defaults to `internal`).
        #[arg(long)]
        dns_zone: Option<String>,
        /// Optional durable state directory (for `certmesh.journal.json`, `dns_records.json`, `views.json`, and `routes.json`; omit for ephemeral mode).
        #[arg(long, env = "KOI_DATA_DIR")]
        data_dir: Option<PathBuf>,
        /// Disable the private rotating JSON log in the data directory.
        #[arg(long)]
        no_log_file: bool,
        /// Require a fresh private bearer for every Operator API request.
        #[arg(long, requires = "data_dir")]
        require_token: bool,
        /// Require an OS journal key. Windows may provision it in the current account.
        #[arg(long, requires = "data_dir", conflicts_with = "no_certmesh")]
        seal_keys: bool,
        /// Disable ambient mDNS multicast discovery and announcement.
        #[arg(long, default_value_t = false)]
        no_mdns: bool,
        /// Disable automatic Docker/Podman OCI workload discovery.
        #[arg(long, default_value_t = false)]
        no_oci: bool,
        /// Disable Certmesh private-space trust, peer link listener, and TLS front-door (ADR-049 per-user scope).
        #[arg(long, default_value_t = false)]
        no_certmesh: bool,
        /// Explicitly enable automatic machine-wide Web Root CA & split-DNS setup when elevated
        /// (defaults to enabled automatically whenever Koi runs as Administrator/root).
        #[arg(long, default_value_t = false)]
        auto_system_trust: bool,
        /// Disable automatic OS Web Root CA & split-DNS setup even when running elevated.
        #[arg(long, default_value_t = false)]
        no_auto_system_trust: bool,
        /// LAN onboarding posture while outside a space: `ask` (confirm on workstation),
        /// `timed` (15-min auto-accept window), or `relaxed` (homelab mode: always open for invites on trusted LAN).
        #[arg(long, value_enum)]
        onboarding: Option<CliOnboardingMode>,
    },
    /// Preview or apply progressive ADR-049 service installation (per-user by default, or whole-machine).
    Install {
        /// Plan or apply a whole-machine installation (adds Certmesh, TLS :443, DNS :53, and automatic machine-wide Web Root trust + split-DNS).
        #[arg(long, default_value_t = false)]
        machine: bool,
        /// Select the default per-user scope explicitly.
        #[arg(long, conflicts_with = "machine")]
        user: bool,
        /// Execute the OS installation steps instead of printing a dry-run preview.
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Homelab relaxed onboarding mode: keep the onboarding door open indefinitely while outside a space on trusted LANs.
        #[arg(long, default_value_t = false)]
        relaxed: bool,
        /// Require a rotating Operator token on this machine installation.
        #[arg(long, requires = "machine")]
        require_token: bool,
        /// Require an Operator token and OS-backed journal sealing (Windows or systemd).
        #[arg(long, requires = "machine", conflicts_with = "relaxed")]
        hardened: bool,
        /// Provision an OS-backed journal credential for a Windows or systemd machine service.
        #[arg(long, requires = "machine")]
        seal_keys: bool,
        /// Optional dedicated non-root Linux systemd service account (e.g. `koi`) with `CAP_NET_BIND_SERVICE`.
        #[arg(long, requires = "machine", value_name = "USER")]
        service_user: Option<String>,
    },
    /// Stop and remove a Koi service/task and optional OS trust/DNS entries.
    Uninstall {
        /// Remove the whole-machine installation (requires Administrator/root).
        #[arg(long, default_value_t = false)]
        machine: bool,
        /// Select the default per-user scope explicitly.
        #[arg(long, conflicts_with = "machine")]
        user: bool,
        /// Execute the removal instead of printing what would be removed.
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Optional space DNS suffix (e.g. `internal`) whose OS Web Root CA and split-DNS entries should also be removed.
        #[arg(long)]
        suffix: Option<String>,
    },
    /// Download the running daemon's name-constrained Web Root CA and install it into the OS trust store.
    TrustWebRoot {
        /// Install into the per-user trust store instead of the machine-wide root store (no admin prompt on Windows).
        #[arg(long, default_value_t = false)]
        user: bool,
    },
    /// Map a local app port/address under `https://<prefix>.<machine>.<suffix>`.
    Map {
        /// Subdomain prefix (e.g. `grafana`, `ollama`).
        prefix: String,
        /// Local port (e.g. `3000`) or socket address (e.g. `127.0.0.1:3000`).
        upstream: String,
        /// Optional default path shown in UI links (e.g. `/ui`).
        #[arg(long, default_value = "")]
        path: String,
        /// Restrict access to local loopback browsers only.
        #[arg(long, default_value_t = false)]
        loopback_only: bool,
    },
    /// Remove a mapped `https://<prefix>.<machine>.<suffix>` route.
    Unmap {
        /// Subdomain prefix to unmap.
        #[arg(value_parser=dns_label)]
        prefix: String,
    },
    /// List active `https://<prefix>.<machine>.<suffix>` SNI routes.
    Routes,
    /// Show daemon status and fact-table counts.
    Status,
    /// Run built-in local and fleet health diagnostics (trust, DNS, peers, post-quantum posture).
    Doctor {
        /// Output machine-readable JSON diagnostics.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Unified search across local/mesh HTTPS routes, containers, LAN services, and AI/MCP endpoints.
    Find {
        /// Optional case-insensitive substring filter (e.g. `grafana`, `ollama`, `mcp`).
        query: Option<String>,
        /// Narrow results to `all`, `https`, `mcp`, `ai`, or `lan`.
        #[arg(long, value_enum, default_value_t = CliFindKind::All)]
        kind: CliFindKind,
        /// Maximum number of matches to return (1–100).
        #[arg(long, default_value_t = 50)]
        limit: u64,
        /// Print structured JSON output (ideal for scripts and AI coding agents).
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect live post-quantum cryptographic posture or export a CycloneDX 1.6 CBOM.
    Posture {
        /// Output the live CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON.
        #[arg(long, default_value_t = false)]
        cbom: bool,
    },
    /// Print copy-paste MCP client configuration for connecting AI agents to Koi.
    McpConfig {
        /// Target client snippet format (`generic`, `claude`, or `cursor`).
        #[arg(long, value_enum, default_value_t = CliMcpClient::Generic)]
        client: CliMcpClient,
        /// Emit Streamable HTTP MCP config instead of `koi mcp-serve` stdio.
        #[arg(long, default_value_t = false)]
        http: bool,
    },
    /// Generate a zero-TOFU OpenSSH client config (or `@cert-authority` known_hosts line) for enrolled peers.
    SshConfig {
        /// Optional SSH login username to include in generated Host stanzas.
        #[arg(long)]
        user: Option<String>,
        /// Print only the `@cert-authority` known_hosts line for this space's OpenSSH CA.
        #[arg(long, default_value_t = false)]
        known_hosts_ca: bool,
    },
    /// Manage direct unicast Certmesh peer links (for routed VLANs, WireGuard, or Tailscale without mDNS).
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
    /// Open the local Night-Garden Web UI in your default browser (uses HTTPS automatically when trusted).
    Launch,
    /// Run a one-shot LinqR query against a fact table.
    Ask {
        /// Merge local and joined peers, reporting any incomplete answers.
        #[arg(long)]
        mesh: bool,
        #[arg(value_enum)]
        source: CliSource,
        #[arg(long, value_enum, default_value_t = CliOutput::Rows)]
        output: CliOutput,
        /// Encode results explicitly. Omit to retain coverage and revision.
        #[arg(long, value_enum)]
        format: Option<CliFormat>,
        /// LinqR clauses such as where ready = false orderby service_name take 20.
        #[arg(value_name="QUERY",num_args=0..,allow_negative_numbers=true)]
        query: Vec<String>,
    },
    /// Watch a fact table live (NDJSON diffs on meaningful change).
    Watch {
        #[arg(value_enum)]
        source: CliSource,
        #[arg(long, value_enum, default_value_t = CliOutput::Rows)]
        output: CliOutput,
        /// Encode results explicitly. Omit to retain coverage and revision.
        #[arg(long, value_enum)]
        format: Option<CliFormat>,
        /// LinqR clauses such as where ready = false orderby service_name take 20.
        #[arg(value_name="QUERY",num_args=0..,allow_negative_numbers=true)]
        query: Vec<String>,
    },
    /// Explain a service name, exact ID, HTTPS hostname or URL.
    Explain {
        target: String,
        /// Compare system DNS and test TLS and HTTP HEAD / on a selected Koi route.
        #[arg(long)]
        check: bool,
        /// Print the complete structured explanation.
        #[arg(long)]
        json: bool,
    },
    /// Upsert an operator-owned durable DNS record in Koi's local zone.
    DnsPut {
        name: String,
        rtype: String,
        value: String,
        #[arg(long, default_value_t = 60)]
        ttl: u32,
    },
    /// Subscribe to a shared host UDP socket as an NDJSON occurrence stream.
    ListenUdp {
        port: u16,
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long)]
        from: Option<String>,
    },
    /// Run the read-only + explain MCP JSON-RPC 2.0 server over stdio.
    McpServe {
        /// Optional network scope restriction (e.g. `lan`).
        #[arg(long)]
        scope: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PeerAction {
    /// Dial and authenticate a direct unicast Certmesh peer (IP or IP:PORT, default port 5642).
    Add {
        /// Peer IP or socket address (e.g. `10.8.0.5` or `10.8.0.5:5642`).
        addr: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliFindKind {
    All,
    Https,
    Mcp,
    Ai,
    Lan,
}

impl CliFindKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Https => "https",
            Self::Mcp => "mcp",
            Self::Ai => "ai",
            Self::Lan => "lan",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliMcpClient {
    Generic,
    Claude,
    Cursor,
}

impl CliMcpClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliOnboardingMode {
    Ask,
    Timed,
    Relaxed,
}

impl From<CliOnboardingMode> for OnboardingMode {
    fn from(value: CliOnboardingMode) -> Self {
        match value {
            CliOnboardingMode::Ask => OnboardingMode::Ask,
            CliOnboardingMode::Timed => OnboardingMode::Timed,
            CliOnboardingMode::Relaxed => OnboardingMode::Relaxed,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliFormat {
    Json,
    Ndjson,
    Cbor,
    CborSeq,
}

impl From<CliFormat> for linqr_codec::WireFormat {
    fn from(format: CliFormat) -> Self {
        match format {
            CliFormat::Json => Self::Json,
            CliFormat::Ndjson => Self::Ndjson,
            CliFormat::Cbor => Self::Cbor,
            CliFormat::CborSeq => Self::CborSeq,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliSource {
    Services,
    Endpoints,
    Evidence,
    Offers,
    #[value(alias = "mdns_records")]
    MdnsRecords,
    #[value(alias = "dns_records")]
    DnsRecords,
    Machines,
    Links,
    Knocks,
    #[value(alias = "udp_bindings")]
    UdpBindings,
    Attention,
    Views,
}

impl From<CliSource> for Source {
    fn from(value: CliSource) -> Self {
        match value {
            CliSource::Services => Source::Services,
            CliSource::Endpoints => Source::Endpoints,
            CliSource::Evidence => Source::Evidence,
            CliSource::Offers => Source::Offers,
            CliSource::MdnsRecords => Source::MdnsRecords,
            CliSource::DnsRecords => Source::DnsRecords,
            CliSource::Machines => Source::Machines,
            CliSource::Links => Source::Links,
            CliSource::Knocks => Source::Knocks,
            CliSource::UdpBindings => Source::UdpBindings,
            CliSource::Attention => Source::Attention,
            CliSource::Views => Source::Views,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliOutput {
    Rows,
    Exists,
    Count,
    CountServices,
}

impl From<CliOutput> for QueryOutput {
    fn from(value: CliOutput) -> Self {
        match value {
            CliOutput::Rows => QueryOutput::Rows,
            CliOutput::Exists => QueryOutput::Exists,
            CliOutput::Count => QueryOutput::Count,
            CliOutput::CountServices => QueryOutput::CountServices,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum TotpAction {
    Status,
    /// Print a private enrollment URI. Confirm it within five minutes.
    Begin,
    Confirm,
    Disable,
    /// Review a tagged JSON proposal file and enter one fresh code.
    Approve {
        file: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum TokenAction {
    /// Mint a short-lived SPIFFE JWT-SVID.
    Mint {
        workload: String,
        #[arg(long)]
        aud: String,
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        #[arg(long)]
        json: bool,
    },
    /// Print a new bearer once. Optional expiry is Unix time in milliseconds.
    CreateWorkload {
        #[arg(required_unless_present = "owner", conflicts_with = "owner")]
        owner_prefix: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long, conflicts_with = "expires_at_ms")]
        ttl: Option<u64>,
        #[arg(long)]
        network_scope: Option<String>,
        #[arg(long)]
        expires_at_ms: Option<u64>,
    },
    RevokeWorkload {
        id: String,
    },
    ListWorkloads,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum EnvFormat {
    Sh,
    Pwsh,
    Dotenv,
    Json,
}
#[derive(Debug, Subcommand)]
pub enum CaAction {
    Bundle {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}
#[derive(Debug, Subcommand)]
pub enum CertAction {
    Issue {
        name: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        short_lived: bool,
    },
}
#[derive(Debug, Subcommand)]
pub enum SshAction {
    Cert {
        #[arg(long)]
        user: String,
        #[arg(long, default_value = "8h")]
        ttl: String,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, clap::Args)]
pub struct RunArgs {
    #[arg(value_parser=dns_label)]
    pub name: String,
    #[arg(long,required_unless_present="auto_port",value_parser=clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,
    #[arg(long, conflicts_with = "port")]
    pub auto_port: bool,
    #[arg(long)]
    pub health: Option<String>,
    #[arg(long)]
    pub loopback_only: bool,
    #[arg(long)]
    pub workload_token: bool,
    #[arg(long)]
    pub no_koi_fallback: bool,
    #[arg(last=true,required=true,num_args=1..)]
    pub cmd: Vec<std::ffi::OsString>,
}

#[derive(Debug, clap::Args)]
pub struct CallArgs {
    pub target: String,
    #[arg(default_value = "/")]
    pub path: String,
    #[arg(short = 'X', long)]
    pub method: Option<String>,
    #[arg(short = 'd', long)]
    pub data: Option<String>,
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,
}
