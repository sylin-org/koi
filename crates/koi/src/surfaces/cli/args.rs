use super::*;

#[derive(Parser, Debug)]
#[command(
    name = "koi",
    version,
    long_version = concat!(env!("CARGO_PKG_VERSION"), "\nGit ", env!("KOI_SOURCE_LABEL"), "\nTarget ", env!("KOI_BUILD_TARGET")),
    about = "Run apps and connect to services on your network",
    help_template = "{about}

Usage: {usage}

Expose & Run                 run  map  unmap  routes  env
Find & Connect               find  call  tunnel  ask  watch
Diagnose                     status  doctor  explain  logs
Trust, Credentials & Service  space  recover  trust  cert  ssh  auth  mcp  peer
                             install  uninstall  serve  launch  dns  udp

Options: --url <URL>  --log-format <text|json>  -h, --help  -V, --version
Run koi <command> --help to see its options.
"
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
    /// Recover operator authority from a recovery sheet.
    Recover {
        #[arg(long)]
        words_file: PathBuf,
        /// Generate and return a new recovery sheet. Save the new words offline.
        #[arg(long)]
        rotate_recovery: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage a local Certmesh space.
    Space {
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: space::Action,
    },
    #[command(flatten)]
    Family(Family),
    #[command(flatten)]
    Legacy(Legacy),
    /// Run an app and give it a local HTTPS address.
    Run(RunArgs),
    /// Call a service on a trusted peer.
    Call(CallArgs),
    /// Forward a local port to a service on a trusted peer.
    Tunnel {
        target: String,
        #[arg(long,value_parser=tunnel::loopback)]
        listen: SocketAddr,
    },
    /// Print settings for your shell or app.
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
    /// Read local daemon logs, optionally following new records through rotation.
    Logs {
        #[arg(long, default_value_t = 100)]
        tail: usize,
        #[arg(long)]
        follow: bool,
        #[arg(long, env = "KOI_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Run the Koi daemon in the foreground.
    Serve {
        /// Loopback address for the management API and web UI.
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
        /// On-demand direct HTTP listener (default :80 then :81, or :8080 then :8081 for user services. Explicit binds never move).
        #[arg(long)]
        http_bind: Option<std::net::SocketAddrV4>,
        /// Pin LAN discovery and publication to this OS interface. Wait if unavailable.
        #[arg(long, value_name = "NAME", value_parser = clap::builder::NonEmptyStringValueParser::new().map(String::into_boxed_str))]
        lan_interface: Option<Box<str>>,
        /// Optional bind address for Koi's cooperative local DNS server (e.g. 127.0.0.1:5354).
        #[arg(long)]
        dns_bind: Option<SocketAddr>,
        /// OS name resolution policy for machine integration. Independent of the DNS listener.
        #[arg(long, value_enum, default_value = "auto")]
        os_dns: crate::platform::OsDns,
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
        /// Disable shared trust, peer connections and HTTPS.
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
    /// Install Koi as a background service.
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
        /// Limit cleanup to this suffix. Machine removal otherwise uses all durable DNS and Web Root receipts, even offline.
        #[arg(long)]
        suffix: Option<String>,
    },
    /// Map an app over LAN HTTP and available HTTPS. Pass secure to require HTTPS.
    Map {
        /// Subdomain prefix (e.g. `grafana`, `ollama`).
        prefix: String,
        /// Local port (e.g. `3000`) or socket address (e.g. `127.0.0.1:3000`).
        upstream: String,
        /// Auto proxies HTTP plus available HTTPS. Secure requires HTTPS. As-is advertises a LAN HTTP port without proxying.
        #[arg(value_enum, default_value = "auto")]
        mode: crate::surfaces::https::PublicationMode,
        /// Optional default path shown in UI links (e.g. `/ui`).
        #[arg(long, default_value = "")]
        path: String,
        /// Restrict access to local loopback browsers only.
        #[arg(long, default_value_t = false)]
        loopback_only: bool,
    },
    /// Withdraw a mapping and its advertisements.
    Unmap {
        /// Subdomain prefix to unmap.
        #[arg(value_parser=dns_label)]
        prefix: String,
    },
    /// List the HTTPS addresses for your apps.
    Routes,
    /// Check whether Koi is running and what it can see.
    Status,
    /// Check connectivity, name resolution and trust.
    Doctor {
        /// Check and repair system trust and DNS for the active space.
        #[arg(long)]
        fix: bool,
        /// Output machine-readable JSON diagnostics.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Find apps, services and devices on your network.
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
    /// Connect directly to a peer by address.
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
    /// Open the Koi web UI.
    Launch,
    /// Query a table once.
    Ask {
        /// Encode the answer as JSON.
        #[arg(long, conflicts_with = "format")]
        json: bool,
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
    /// Follow changes in a table.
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
pub enum LegacyToken {
    /// Mint a short-lived SPIFFE JWT-SVID.
    Mint(MintArgs),
    /// Print a new bearer once. Optional expiry is Unix time in milliseconds.
    CreateWorkload(CreateArgs),
    RevokeWorkload(RevokeArgs),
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
    Bundle(BundleArgs),
}
#[derive(Debug, clap::Args)]
pub struct SyncArgs {
    #[arg(value_parser=companion::cert_name)]
    pub name: String,
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,
    /// Request a certificate valid for at most one day.
    #[arg(long)]
    pub short_lived: bool,
    /// Run this shell command only after replacing the certificate.
    #[arg(long, value_name = "CMD")]
    pub reload_cmd: Option<String>,
    /// Check once and exit.
    #[arg(long)]
    pub once: bool,
}
#[derive(Debug, Subcommand)]
pub enum CertAction {
    /// Check the cryptography in use or export an inventory.
    Posture(PostureArgs),
    /// Keep a certificate and its key current, reloading the app after rotation.
    Sync(SyncArgs),
    /// Issue a TLS certificate and save its private key locally.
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
    /// Print client settings or a known_hosts entry.
    Config(SshConfigArgs),
    /// Request an OpenSSH certificate.
    Cert(SshCertArgs),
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
    /// Require HTTPS for the child application.
    #[arg(long)]
    pub secure: bool,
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

#[derive(Debug, clap::Args)]
pub struct TrustWebRootArgs {
    /// Replace only the managed Web Root for the current suffix.
    #[arg(long)]
    pub replace: bool,
    /// Verify this independently obtained SHA-256 digest of the DER root before changing trust.
    #[arg(long)]
    pub expect_sha256: Option<String>,
    /// Install into the per-user trust store instead of the machine-wide root store (no admin prompt on Windows).
    #[arg(long, default_value_t = false)]
    pub user: bool,
}

#[derive(Debug, clap::Args)]
pub struct PostureArgs {
    /// Output the live CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON.
    #[arg(long, default_value_t = false)]
    pub cbom: bool,
}

#[derive(Debug, clap::Args)]
pub struct McpConfigArgs {
    /// Target client snippet format (`generic`, `claude`, or `cursor`).
    #[arg(long, value_enum, default_value_t = CliMcpClient::Generic)]
    pub client: CliMcpClient,
    /// Emit Streamable HTTP MCP config instead of `koi mcp serve` stdio.
    #[arg(long, default_value_t = false)]
    pub http: bool,
}

#[derive(Debug, clap::Args)]
pub struct SshConfigArgs {
    /// Optional SSH login username to include in generated Host stanzas.
    #[arg(long)]
    pub user: Option<String>,
    /// Print only the `@cert-authority` known_hosts line for this space's OpenSSH CA.
    #[arg(long, default_value_t = false)]
    pub known_hosts_ca: bool,
}

#[derive(Debug, clap::Args)]
pub struct DnsPutArgs {
    pub name: String,
    #[arg(value_name = "TYPE")]
    pub rtype: String,
    pub value: String,
    #[arg(long, default_value_t = 60)]
    pub ttl: u32,
}

#[derive(Debug, clap::Args)]
pub struct ListenUdpArgs {
    pub port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: String,
    #[arg(long)]
    pub from: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct McpServeArgs {
    /// Optional network scope restriction (e.g. `lan`).
    #[arg(long)]
    pub scope: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct MintArgs {
    pub workload: String,
    #[arg(long)]
    pub aud: String,
    #[arg(long, default_value_t = 300)]
    pub ttl: u64,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct CreateArgs {
    #[arg(required_unless_present = "owner", conflicts_with = "owner")]
    pub owner_prefix: Option<String>,
    #[arg(long)]
    pub owner: Option<String>,
    #[arg(long, conflicts_with = "expires_at_ms")]
    pub ttl: Option<u64>,
    #[arg(long)]
    pub network_scope: Option<String>,
    #[arg(long)]
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, clap::Args)]
pub struct RevokeArgs {
    pub id: String,
}

#[derive(Debug, clap::Args)]
pub struct SshCertArgs {
    #[arg(long)]
    pub user: String,
    #[arg(long, default_value = "8h")]
    pub ttl: String,
    #[arg(long)]
    pub pubkey: Option<PathBuf>,
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub struct BundleArgs {
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Family {
    /// Install the space root or export a combined CA bundle.
    #[command(subcommand)]
    Trust(TrustAction),
    /// Manage TLS certificates and check security settings.
    #[command(subcommand)]
    Cert(CertAction),
    /// Request an SSH certificate or print client settings.
    #[command(subcommand)]
    Ssh(SshAction),
    /// Manage app credentials and two-factor approval.
    #[command(subcommand)]
    Auth(AuthAction),
    /// Connect an MCP client or start a server.
    #[command(subcommand)]
    Mcp(McpAction),
    /// Manage local DNS records.
    #[command(subcommand)]
    Dns(DnsAction),
    /// Receive UDP packets.
    #[command(subcommand)]
    Udp(UdpAction),
}

#[derive(Debug, Subcommand)]
pub enum TrustAction {
    /// Recompose the runtime bundle on activation of a NixOS or Guix generation.
    Refresh,
    /// Install the current space's root certificate.
    Install(TrustWebRootArgs),
    /// Export system and space roots together.
    Bundle(BundleArgs),
}

#[derive(Debug, Subcommand)]
pub enum AuthAction {
    /// Rotate the JWT-SVID signing key and retain the previous verification key.
    Rotate,
    /// Issue a short-lived identity token for an audience.
    Mint(MintArgs),
    /// Manage workload access tokens.
    #[command(subcommand)]
    Token(TokenAction),
    /// Manage two-factor approval with an authenticator.
    #[command(subcommand)]
    Totp(TotpAction),
}

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Create a workload token and print its secret once.
    Create(CreateArgs),
    /// Revoke a token by ID.
    Revoke(RevokeArgs),
    /// List workload tokens without their secrets.
    List,
}

#[derive(Debug, Subcommand)]
pub enum McpAction {
    /// Run a read-only MCP server over standard input and output.
    Serve(McpServeArgs),
    /// Print settings for an MCP client.
    Config(McpConfigArgs),
}
#[derive(Debug, Subcommand)]
pub enum DnsAction {
    /// Remove a durable operator record.
    Rm {
        name: String,
        #[arg(default_value = "A", value_name = "TYPE")]
        rtype: String,
    },
    /// Create or update a local DNS record.
    Set(DnsPutArgs),
}
#[derive(Debug, Subcommand)]
pub enum UdpAction {
    /// Print incoming packets as JSON lines.
    Listen(ListenUdpArgs),
}

#[derive(Debug, Subcommand)]
pub enum Legacy {
    #[command(hide = true)]
    TrustWebRoot(TrustWebRootArgs),
    #[command(hide = true, subcommand)]
    Ca(CaAction),
    #[command(hide = true)]
    Posture(PostureArgs),
    #[command(hide = true)]
    SshConfig(SshConfigArgs),
    #[command(hide = true, subcommand)]
    Token(LegacyToken),
    #[command(hide = true, subcommand)]
    Totp(TotpAction),
    #[command(hide = true)]
    McpConfig(McpConfigArgs),
    #[command(hide = true)]
    McpServe(McpServeArgs),
    #[command(hide = true)]
    DnsPut(DnsPutArgs),
    #[command(hide = true)]
    ListenUdp(ListenUdpArgs),
}

impl From<Legacy> for Family {
    fn from(old: Legacy) -> Self {
        match old {
            Legacy::TrustWebRoot(a) => Self::Trust(TrustAction::Install(a)),
            Legacy::Ca(CaAction::Bundle(a)) => Self::Trust(TrustAction::Bundle(a)),
            Legacy::Posture(a) => Self::Cert(CertAction::Posture(a)),
            Legacy::SshConfig(a) => Self::Ssh(SshAction::Config(a)),
            Legacy::Token(action) => Self::Auth(match action {
                LegacyToken::Mint(a) => AuthAction::Mint(a),
                LegacyToken::CreateWorkload(a) => AuthAction::Token(TokenAction::Create(a)),
                LegacyToken::RevokeWorkload(a) => AuthAction::Token(TokenAction::Revoke(a)),
                LegacyToken::ListWorkloads => AuthAction::Token(TokenAction::List),
            }),
            Legacy::Totp(a) => Self::Auth(AuthAction::Totp(a)),
            Legacy::McpConfig(a) => Self::Mcp(McpAction::Config(a)),
            Legacy::McpServe(a) => Self::Mcp(McpAction::Serve(a)),
            Legacy::DnsPut(a) => Self::Dns(DnsAction::Set(a)),
            Legacy::ListenUdp(a) => Self::Udp(UdpAction::Listen(a)),
        }
    }
}
