use clap::{ArgAction, Args, Parser, Subcommand};
use std::path::PathBuf;

/// Default HTTP API port - "KOI" on a phone keypad (K=5, O=6, I=4).
pub const DEFAULT_HTTP_PORT: u16 = 5641;

/// Windows Named Pipe name for IPC.
#[cfg(windows)]
const WINDOWS_PIPE_NAME: &str = r"\\.\pipe\koi";

/// Unix domain socket filename for IPC.
#[cfg(unix)]
const UNIX_SOCKET_FILENAME: &str = "koi.sock";

/// Unix fallback runtime directory when XDG_RUNTIME_DIR is unset (see
/// `koi_config::breadcrumb`: `/run/koi` on Linux).
#[cfg(target_os = "linux")]
const UNIX_FALLBACK_RUNTIME_DIR: &str = "/run/koi";
#[cfg(all(unix, not(target_os = "linux")))]
const UNIX_FALLBACK_RUNTIME_DIR: &str = "/var/run";

/// Validate the `--runtime` / `KOI_RUNTIME` value at parse time.
///
/// Rejects unknown backends with a helpful error instead of letting the daemon
/// silently fall back to auto-detection. The accepted set is the single source
/// of truth in `koi_runtime::RuntimeBackendKind`.
fn parse_runtime_backend(value: &str) -> Result<String, String> {
    match koi_runtime::RuntimeBackendKind::from_str_loose(value) {
        Some(_) => Ok(value.to_string()),
        None => Err(format!(
            "unknown runtime backend '{value}' (expected: {})",
            koi_runtime::RuntimeBackendKind::ACCEPTED.join(", ")
        )),
    }
}

/// Parse a boolean flag / env value leniently.
///
/// Accepts `1`/`true`/`yes`/`on` as true and `0`/`false`/`no`/`off`/`""` as
/// false (case-insensitive); anything else is an error. clap's built-in `bool`
/// parser only accepts literal `true`/`false`, so `KOI_NO_MDNS=1` (the natural
/// `=1` form) was rejected. Wiring this as the `value_parser` for every
/// `--no-*`-style flag gives foreground and service launches one strict truthy
/// vocabulary through the same Clap/config composition path.
fn parse_bool_flag(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        other => Err(format!(
            "expected a boolean (1/true/yes/on or 0/false/no/off), got '{other}'"
        )),
    }
}

#[derive(Parser, Debug)]
#[command(name = "koi", version = env!("KOI_VERSION"), about = "Local service discovery for everyone")]
pub struct Cli {
    /// Run in daemon mode (HTTP + IPC adapters)
    #[arg(long)]
    pub daemon: bool,

    /// HTTP API port
    #[arg(long, env = "KOI_PORT", default_value = "5641")]
    pub port: u16,

    /// HTTP API bind address: loopback (default), bridge, `<ip>`, or 0.0.0.0.
    /// Non-loopback exposes the daemon to other hosts/containers; mutations
    /// still require the daemon token. See `docs/reference/security-model.md`.
    #[arg(long, env = "KOI_HTTP_BIND", default_value = "loopback")]
    pub http_bind: String,

    /// IPC socket/pipe path (default: platform-specific)
    #[arg(long, env = "KOI_PIPE")]
    pub pipe: Option<PathBuf>,

    /// Log level (error, warn, info, debug, trace)
    #[arg(long, env = "KOI_LOG", default_value = "info")]
    pub log_level: String,

    /// Increase verbosity (-v = debug, -vv = trace)
    #[arg(short, long, action = ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Write logs to file (in addition to stderr)
    #[arg(long, env = "KOI_LOG_FILE", value_name = "PATH", global = true)]
    pub log_file: Option<PathBuf>,

    /// TOML configuration file (ADR-031). Defaults to the platform config
    /// path when present. Precedence: flag > env > file > default.
    #[arg(long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,

    /// Disable the HTTP adapter
    #[arg(long, env = "KOI_NO_HTTP", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_http: bool,

    /// Disable the IPC adapter
    #[arg(long, env = "KOI_NO_IPC", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_ipc: bool,

    /// Disable the mDNS capability
    #[arg(long, env = "KOI_NO_MDNS", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_mdns: bool,

    /// Disable the DNS capability
    #[arg(long, env = "KOI_NO_DNS", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_dns: bool,

    /// Disable the health capability
    #[arg(long, env = "KOI_NO_HEALTH", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_health: bool,

    /// Disable the proxy capability
    #[arg(long, env = "KOI_NO_PROXY", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_proxy: bool,

    /// Disable the UDP bridging capability
    #[arg(long, env = "KOI_NO_UDP", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_udp: bool,

    /// Disable the runtime adapter capability
    #[arg(long, env = "KOI_NO_RUNTIME", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_runtime: bool,

    /// Disable Certmesh (the signed roster). A machine given no mesh is idle
    /// and listens on nothing either way.
    #[arg(long, env = "KOI_NO_CERTMESH", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_certmesh: bool,

    /// Certmesh peer port, served once this machine is given its mesh
    #[arg(long, env = "KOI_PEER_PORT", default_value = "5642")]
    pub peer_port: u16,

    /// Certmesh peer port bind address. Members call each other on it, so
    /// it is not loopback by default.
    #[arg(long, env = "KOI_PEER_BIND", default_value = "0.0.0.0")]
    pub peer_bind: std::net::IpAddr,

    /// Certmesh local ACME port, on loopback only, served once this machine
    /// holds a usable web authority. 0 asks the OS for a port.
    #[arg(long, env = "KOI_ACME_PORT", default_value = "5643")]
    pub acme_port: u16,

    /// Certmesh guest port, on every address: ACME for appliances and the
    /// revocation list, served only while this machine holds the
    /// guest-issuer duty. The whole-machine installer opens it for private
    /// networks.
    #[arg(long, env = "KOI_GUEST_PORT", default_value = "5646")]
    pub guest_port: u16,

    /// Disable the in-process MCP HTTP transport (/v1/mcp)
    #[arg(long, env = "KOI_NO_MCP_HTTP", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_mcp_http: bool,

    /// Path to the webhook sink manifest (JSON array of {url, secret, enabled})
    #[arg(long = "webhooks", env = "KOI_WEBHOOKS", value_name = "PATH")]
    pub webhooks_manifest: Option<PathBuf>,

    /// Disable the outbound webhook fan-out entirely (ADR-028)
    #[arg(long, env = "KOI_NO_WEBHOOKS", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub no_webhooks: bool,

    /// Runtime backend to use (auto, docker, podman)
    #[arg(long, env = "KOI_RUNTIME", default_value = "auto", value_parser = parse_runtime_backend)]
    pub runtime: String,

    /// DNS port for the local resolver
    #[arg(long, env = "KOI_DNS_PORT", default_value = "53")]
    pub dns_port: u16,

    /// DNS zone suffix for local records
    #[arg(long, env = "KOI_DNS_ZONE", default_value = "internal")]
    pub dns_zone: String,

    /// Allow DNS queries from non-private addresses
    #[arg(long, env = "KOI_DNS_PUBLIC", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub dns_public: bool,

    /// Max DNS queries per second, per client IP (mirrors koi_dns DEFAULT_MAX_QPS)
    #[arg(long, env = "KOI_DNS_QPS", default_value = "200")]
    pub dns_qps: u32,

    /// Announce the HTTP server on the local network via mDNS (_http._tcp)
    #[arg(long, env = "KOI_ANNOUNCE_HTTP", action = ArgAction::SetTrue, value_parser = parse_bool_flag)]
    pub announce_http: bool,

    /// Output JSON instead of human-readable text
    #[arg(long, global = true)]
    pub json: bool,

    /// Auto-exit after N seconds (0 = run forever)
    #[arg(long, global = true, value_name = "SECONDS")]
    pub timeout: Option<u64>,

    /// Daemon endpoint for client/admin mode (e.g. "http://localhost:5641")
    #[arg(long, env = "KOI_ENDPOINT", global = true)]
    pub endpoint: Option<String>,

    /// Daemon access token for an explicit --endpoint (overrides KOI_TOKEN)
    #[arg(long, env = "KOI_TOKEN", global = true)]
    pub token: Option<String>,

    /// Force standalone mode (skip daemon detection)
    #[arg(long, global = true)]
    pub standalone: bool,

    /// Skip confirmation prompts for destructive commands
    #[arg(long, global = true)]
    pub yes: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Install Koi for this user or for the whole machine; asks which when
    /// no flag says. The whole machine, chosen without administrator rights,
    /// runs again through the system's administrator prompt
    Install {
        /// For this user (the default): starts at logon, needs no
        /// administrator, and runs no Certmesh, no DNS on port 53 and no
        /// firewall step. On Linux a systemd user service; on Windows a
        /// logon entry
        #[arg(long, conflicts_with_all = ["machine", "join"])]
        user: bool,
        /// For the whole machine: Koi's own service account, Certmesh, DNS on
        /// port 53, and the firewall step. Needs an administrator
        #[arg(long)]
        machine: bool,
        /// Install for this user, the default, without asking
        #[arg(long)]
        force: bool,
        /// Join a mesh with this join string once installed. An install that
        /// carries one is for the whole machine. `-` reads it from standard
        /// input, so an invite never shows in the process list
        #[arg(long, value_name = "JOIN_STRING")]
        join: Option<String>,
        /// Leave the firewall alone: do not open Koi's peer port for private
        /// networks (networks managed by hand). The machine then says when
        /// others cannot call it, with the step that fixes it
        #[arg(long, env = "KOI_NO_FIREWALL")]
        no_firewall: bool,
        /// Interactive operator allowed to control the installed local daemon.
        /// Defaults to the sudo/pkexec caller (Unix) or elevated user (Windows).
        #[arg(long, value_name = "USER_OR_SID")]
        operator: Option<String>,
    },
    /// Uninstall the Koi service (system, or systemd Linux user shape)
    Uninstall,
    /// Manage the TOML configuration file (ADR-031)
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Show version information
    Version,
    /// Open Koi's interface in a web browser
    Launch,
    /// Show status of all capabilities
    Status,
    /// Share the read-only Pond surface on the LAN
    Pond(PondCommand),
    /// mDNS service discovery
    Mdns(MdnsCommand),
    /// Local DNS resolver
    Dns(DnsCommand),
    /// Network health monitoring
    Health(HealthCommand),
    /// TLS-terminating reverse proxy
    Proxy(ProxyCommand),
    /// UDP datagram bridging
    Udp(UdpCommand),
    /// OS trust store — install/remove/list CA roots
    Trust(TrustCommand),
    /// Model Context Protocol server for AI agents
    Mcp(McpCommand),
    /// Manage the daemon access token (show, write to a file for containers)
    Token(TokenCommand),
    /// Certmesh: found or join a mesh, check the sheet, approve changes (provisional)
    Certmesh(CertmeshCommand),
    /// Destroy all Koi data and start fresh
    #[command(name = "factory-reset")]
    FactoryReset,
}

#[derive(Args, Debug)]
pub struct CertmeshCommand {
    #[command(subcommand)]
    pub command: CertmeshSubcommand,
}

/// Founding and approval go through the service's local authority socket,
/// which only Koi's account and administrators reach. No token approves.
#[derive(Subcommand, Debug)]
pub enum CertmeshSubcommand {
    /// Found a mesh on this computer: show the sheet once, then type back a sample
    Found {
        /// This computer's name in the roster (letters, digits, hyphens)
        #[arg(long)]
        name: Option<String>,
        /// The mesh's name, printed on the sheet
        #[arg(long, default_value = "home")]
        mesh: String,
        /// The DNS suffix of the mesh's names
        #[arg(long, default_value = "home.internal")]
        suffix: String,
        /// How long a roster stays fresh without a keeper's stamp, in hours
        #[arg(long, default_value_t = 24)]
        window_hours: u32,
        /// Found in manual mode: changes need a person behind them
        #[arg(long)]
        manual: bool,
        /// Require this security key's co-signature on every change (its
        /// OpenSSH .pub file, sk-ecdsa-sha2-nistp256@openssh.com). Untested
        /// on hardware
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Check a recovery sheet against this mesh. Signs nothing
    CheckSheet,
    /// This computer's Certmesh state, and what protects the mesh
    Status,
    /// Change the roster: preview, confirm, sign, deliver, report
    Change {
        /// Remove the member with this name (repeatable)
        #[arg(long)]
        remove: Vec<String>,
        /// Admit a machine as NAME=KEY-ID, after comparing the key id with it (repeatable)
        #[arg(long)]
        admit: Vec<String>,
        /// Give the admitted machine of this name the keeper duty (repeatable)
        #[arg(long)]
        keeper: Vec<String>,
        /// Record that a member's key was checked another way, as NAME=KEY-ID (repeatable)
        #[arg(long)]
        verify: Vec<String>,
        /// Give a listed member the keeper duty (repeatable)
        #[arg(long)]
        assign_keeper: Vec<String>,
        /// Take the keeper duty from a listed member (repeatable)
        #[arg(long)]
        release_keeper: Vec<String>,
        /// Set the mode: automatic or manual
        #[arg(long)]
        mode: Option<String>,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Approve a change prepared earlier, by its hash (an agent may prepare one)
    Approve {
        /// The prepared change's hash
        prepared: String,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Require a code from an authenticator for approvals, or end the open session
    Code {
        #[command(subcommand)]
        command: CertmeshCodeCommand,
    },
    /// Ask to join a mesh with the join string an operator gave this machine.
    /// Machine-wide Koi only, as root or an administrator. Reads the string
    /// from standard input when it is not given, so an invite never shows
    /// in the process list
    Join {
        /// The join string (koi-join-1:...)
        string: Option<String>,
        /// This machine's name in the roster (letters, digits, hyphens)
        #[arg(long)]
        name: Option<String>,
    },
    /// Open or close the join window: a roster change, approved as any other
    Window {
        #[command(subcommand)]
        command: CertmeshWindowCommand,
    },
    /// Issue a one-machine invite inside the open window, shown once in a join
    /// string. `invite all` instead opens a window for every machine on this
    /// network and prints one string for all of them; `admit` then shows
    /// each machine waiting, and one yes admits them (the weakest evidence,
    /// refused in manual mode)
    Invite {
        /// The name the invited machine will ask for, or `all`
        name: String,
        /// The address and peer port machines reach this computer at
        #[arg(long)]
        at: Option<String>,
        /// With `all`: the security key's .pub file, when the mesh requires
        /// a co-signature on the window it opens
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// A join string with no invite: admission then needs a fingerprint or a phrase
    JoinString {
        /// The address and peer port machines reach this computer at
        #[arg(long)]
        at: Option<String>,
    },
    /// Admit the waiting requests as one batch: preview each with its
    /// evidence, flag duplicate and unexpected names, confirm, sign. After
    /// `invite all`, with no evidence given, every machine shown is admitted
    Admit {
        /// Type request fingerprints at a prompt, as each joining machine's
        /// screen shows them (Koi shows them nowhere else)
        #[arg(long)]
        fingerprint: bool,
        /// A phrase from a machine's screen, as NAME=WORDS (repeatable)
        #[arg(long)]
        phrase: Vec<String>,
        /// An expected name and address, as NAME=ADDRESS, inside a
        /// name-and-address window (repeatable; the weakest evidence)
        #[arg(long)]
        expect: Vec<String>,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Remove members: preview which members take the removal at once and
    /// when the rest lapse, confirm, sign, then report who holds it
    Remove {
        /// The member's roster name (repeatable)
        #[arg(required = true)]
        names: Vec<String>,
        /// Show the preview and sign nothing
        #[arg(long)]
        preview: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Keeper duties: suggest from observed uptime, assign, release or move,
    /// each through one approval
    Duty {
        #[command(subcommand)]
        command: CertmeshDutyCommand,
    },
    /// Grants on this machine: what a member may ask it to do, recorded
    /// against that member's key. Nothing is sent to the member
    Grant {
        #[command(subcommand)]
        command: CertmeshGrantCommand,
    },
    /// Ask a member for an operation over this machine's link to it. The
    /// member answers only if it granted this machine that operation
    Ask {
        /// The member's roster name
        name: String,
        /// The operation (status)
        operation: String,
    },
    /// Everything on this machine that wants a decision. Empty means healthy
    Attention,
    /// Take the mesh back with the recovery words, on this computer or a
    /// fresh one: finds the members, shows what changed, and signs the
    /// roster that starts the next epoch. The words are typed, never passed
    Recover(CertmeshRecoverArgs),
    /// Replace the recovery words: type the old ones, get a new sheet, type
    /// back a sample. Members keep the change as their checkpoint and
    /// refuse the old words from then on
    ReplaceWords {
        /// The mesh's name, printed on the sheet
        #[arg(long, default_value = "home")]
        mesh: String,
        /// Also ask a member at this address and port (repeatable)
        #[arg(long)]
        at: Vec<String>,
    },
    /// Add or retire an operator computer, with the recovery words
    Operator {
        #[command(subcommand)]
        command: CertmeshOperatorCommand,
    },
    /// The standby holder: a second recovery-level key on this always-on
    /// machine, under a passphrase. Off by default; refused in manual mode
    Standby {
        #[command(subcommand)]
        command: CertmeshStandbyCommand,
    },
    /// Leave the mesh: delete this machine's key, pin, checkpoint, roster,
    /// kept rosters and remembered removals. Needs local administration and
    /// nothing else; the machine can then join another mesh
    Leave {
        /// Leave without asking to confirm
        #[arg(long)]
        yes: bool,
    },
    /// The web branch on this computer: its state, where it writes its
    /// certificate for another server, and the revocation list
    Web {
        #[command(subcommand)]
        command: CertmeshWebCommand,
    },
    /// Guests: appliances that cannot run Koi (a gateway, a printer), each
    /// a name, an address and a route; the guest issuer that serves them
    /// ACME; and the LAN-names duty a gateway forwards the suffix to
    Guest {
        #[command(subcommand)]
        command: CertmeshGuestCommand,
    },
    /// Replace the mesh's web root with the recovery words, on an operator
    /// computer: every member's web authority is signed again under a new
    /// root, which members install by themselves
    ReplaceWebRoot {
        /// Also ask a member at this address and port (repeatable)
        #[arg(long)]
        at: Vec<String>,
    },
    /// Linux, root only: install the web root a staged proof carries if it
    /// verifies from the pin recorded at founding, replacing the one
    /// installed before; with nothing staged, remove it. Run by the
    /// root-owned path unit koi-web-root.path (row 0.10 candidate)
    #[command(hide = true)]
    InstallWebRoot {
        /// The pin, recorded by root at founding
        #[arg(long, default_value = "/etc/koi/certmesh.pin")]
        pin: PathBuf,
        /// The proof Koi staged
        #[arg(long, default_value = "/var/lib/koi/web-root.proof")]
        staged: PathBuf,
        /// What root installed last and the roster it came from
        #[arg(long, default_value = "/etc/koi/certmesh-web-root.json")]
        record: PathBuf,
        /// Koi's DNS, where the name rule sends the mesh's names
        #[arg(long, default_value = "127.0.0.1:53")]
        dns: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum CertmeshWebCommand {
    /// The chain this computer serves from, its deadline and the mesh names
    Status,
    /// Write the certificate, its chain and key as PEM files into a folder,
    /// and run a command after each renewal (for a server Koi does not run)
    Files {
        /// The folder (Koi's account must be able to write it)
        dir: PathBuf,
        /// A command run after each new certificate, e.g. a reload
        #[arg(long)]
        reload: Option<String>,
    },
    /// Stop writing the files
    NoFiles,
    /// The mesh's revocation list, as the held roster carries it (base64 DER)
    Revocations,
}

#[derive(Subcommand, Debug)]
pub enum CertmeshGuestCommand {
    /// The guests, the guest issuer and its role name, and the LAN-names
    /// holders. Signs nothing
    List,
    /// Add a guest, or change one by name, through one approval
    Add {
        /// Its name under the mesh suffix
        name: String,
        /// The address its name resolves to, where its ACME challenges are
        /// checked
        address: String,
        /// acme (best: the appliance renews by itself), signing-request,
        /// or bundle (weakest: Koi makes the key and it crosses once)
        #[arg(long, default_value = "acme")]
        route: String,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Remove a guest: its name stops resolving, and the guest issuer's
    /// authority is narrowed and the old one revoked
    Remove {
        name: String,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Give the guest-issuer duty to a member, moving it from the one that
    /// holds it, through one approval. Guests renew against it unchanged
    Issuer {
        /// The member's roster name
        name: String,
        /// Take the duty from this member instead
        #[arg(long)]
        release: bool,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Give or take the LAN-names duty: the gateway's resolver forwards the
    /// mesh suffix to this member's address
    LanNames {
        /// The member's roster name
        name: String,
        /// Take the duty from this member instead
        #[arg(long)]
        release: bool,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// The three values to paste into an ACME guest: the directory, and a
    /// binding (key id and HMAC key) that admits one account for this
    /// guest's name, once, within an hour. Operator computer only
    Binding {
        /// The guest's name
        name: String,
    },
    /// Sign a guest's own signing request (PEM file) for its name, with
    /// the web authority's working copy. Operator computer only
    Sign {
        /// The guest's name
        name: String,
        /// The signing request, PEM
        csr: PathBuf,
        /// Write the certificate chain here (PEM); printed when absent
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// The weakest route: make a key and certificate for the guest, written
    /// to a folder as one bundle. The certificate's subject carries the
    /// bundle's label. Operator computer only
    Bundle {
        /// The guest's name
        name: String,
        /// The folder for chain.pem, key.pem and root.pem
        out: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum CertmeshWindowCommand {
    /// Open the join window: keepers hold the requests machines send
    Open {
        /// How long it stays open, in hours (at most 168)
        #[arg(long, default_value_t = 24)]
        hours: u64,
        /// The most requests a keeper holds (1 to 1024)
        #[arg(long, default_value_t = 64)]
        cap: u16,
        /// Also admit on an expected name and address, the weakest evidence.
        /// Refused in manual mode
        #[arg(long)]
        name_address: bool,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Close the join window
    Close {
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CertmeshDutyCommand {
    /// The keepers, and the other members ranked by how long their links
    /// have stayed Joined here. Signs nothing
    Suggest,
    /// Give a member the keeper duty
    Assign {
        /// The member's roster name
        name: String,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Take the keeper duty from a member
    Release {
        /// The member's roster name
        name: String,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
    /// Move the keeper duty from one member to another in one approval
    Move {
        /// The member that holds the duty
        from: String,
        /// The member that takes it
        to: String,
        /// Show the preview and sign nothing
        #[arg(long)]
        prepare_only: bool,
        /// The security key's .pub file, when the mesh requires a co-signature
        #[arg(long)]
        security_key: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CertmeshGrantCommand {
    /// Let a member ask this machine for an operation
    Add {
        /// The member's roster name
        name: String,
        /// The operation (status) (repeatable)
        #[arg(required = true)]
        operations: Vec<String>,
    },
    /// Take operations from a member, or every one when none is named
    Remove {
        /// The member's roster name
        name: String,
        /// The operation (repeatable)
        operations: Vec<String>,
    },
    /// The grants this machine made, and the operations it can grant
    List,
}

/// `koi certmesh recover`'s options.
#[derive(Args, Debug)]
pub struct CertmeshRecoverArgs {
    /// This computer's name, when the roster does not list it yet
    #[arg(long)]
    pub name: Option<String>,
    /// Show what changed since this day (YYYY-MM-DD) or time
    /// (YYYY-MM-DDTHH:MM, UTC), and offer the machines removed since
    #[arg(long)]
    pub since: Option<String>,
    /// Restore a machine recovery was shown removed, by name
    /// (repeatable)
    #[arg(long)]
    pub restore: Vec<String>,
    /// Drop a member from the roster (repeatable)
    #[arg(long)]
    pub drop: Vec<String>,
    /// Keep the operator keys the roster names, beside this computer's
    /// new one. Without it they are retired: the computer is lost or
    /// stolen
    #[arg(long)]
    pub keep_operators: bool,
    /// Also ask a member at this address and port (repeatable)
    #[arg(long)]
    pub at: Vec<String>,
    /// Recover with this machine's standby key and its passphrase, not
    /// the words
    #[arg(long)]
    pub standby: bool,
}

#[derive(Subcommand, Debug)]
pub enum CertmeshOperatorCommand {
    /// Make this computer an operator computer, with the recovery words
    Add {
        /// Its name among the operator computers
        #[arg(long)]
        name: Option<String>,
        /// Also ask a member at this address and port (repeatable)
        #[arg(long)]
        at: Vec<String>,
    },
    /// Retire an operator computer, with the recovery words
    Retire {
        /// Its name among the operator computers
        name: String,
        /// Also ask a member at this address and port (repeatable)
        #[arg(long)]
        at: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CertmeshStandbyCommand {
    /// Make this machine the standby holder, with the recovery words and a
    /// passphrase
    Enable {
        /// Also ask a member at this address and port (repeatable)
        #[arg(long)]
        at: Vec<String>,
    },
    /// Retire the standby holder, with the recovery words. Members keep it
    /// as their checkpoint
    Retire {
        /// Also ask a member at this address and port (repeatable)
        #[arg(long)]
        at: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CertmeshCodeCommand {
    /// Start requiring a code; shows the enrollment once
    Enable,
    /// End the approval session a code opened
    End,
}

#[derive(Args, Debug)]
pub struct TokenCommand {
    #[command(subcommand)]
    pub command: Option<TokenSubcommand>,
}

#[derive(Args, Debug)]
pub struct PondCommand {
    #[command(subcommand)]
    pub command: PondSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum PondSubcommand {
    /// Show Pond's desired state, listener, URL, and firewall assessment
    Status,
    /// Start sharing and print the exact URL selected by Koi
    Start,
    /// Stop sharing and close the Pond listener
    Stop,
}

#[derive(Subcommand, Debug)]
pub enum ConfigAction {
    /// Write the documented default config to the platform path (or --config)
    Init {
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Print the config file in effect (or "none")
    Show,
    /// Print the config file path this installation would use
    Path,
}

#[derive(Subcommand, Debug)]
pub enum TokenSubcommand {
    /// Print the current daemon token (refuses non-tty output unless --force)
    Show {
        /// Print even when stdout is not a TTY (e.g. piping into a file)
        #[arg(long)]
        force: bool,
    },
    /// Write the daemon token to a 0600 file for mounting into containers
    Write {
        /// Destination path (created with 0600 permissions)
        path: PathBuf,
    },
}

#[derive(Args, Debug)]
pub struct MdnsCommand {
    #[command(subcommand)]
    pub command: Option<MdnsSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum MdnsSubcommand {
    /// Discover services on the local network
    Discover {
        /// Service type (e.g. "http", "_http._tcp"). Omit to discover all types.
        service_type: Option<String>,
    },
    /// Actively query the LAN now: every mDNS client is asked to speak up
    Ping,
    /// Announce (register) a service on the local network
    Announce {
        /// Service instance name
        name: String,
        /// Service type (e.g. "http", "_http._tcp")
        service_type: String,
        /// Port number
        port: u16,
        /// Pin the A record to a specific IP (default: advertise all)
        #[arg(long)]
        ip: Option<String>,
        /// TXT record entries as KEY=VALUE pairs
        #[arg(trailing_var_arg = true)]
        txt: Vec<String>,
    },
    /// Unregister a previously registered service by its ID
    Unregister {
        /// Registration ID returned by the announce command
        id: String,
    },
    /// Resolve a specific service instance by its full name
    Resolve {
        /// Full instance name (e.g. "My Server._http._tcp.local.")
        instance: String,
    },
    /// Subscribe to lifecycle events for a service type
    Subscribe {
        /// Service type (e.g. "http", "_http._tcp")
        service_type: String,
    },
    /// Admin operations on a running daemon
    Admin(MdnsAdminCommand),
}

#[derive(Args, Debug)]
pub struct MdnsAdminCommand {
    #[command(subcommand)]
    pub command: Option<AdminSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum AdminSubcommand {
    /// Show daemon status
    Status,
    /// List all registrations
    #[command(name = "ls")]
    List,
    /// Inspect a registration by ID or prefix
    Inspect {
        /// Registration ID or prefix
        id: String,
    },
    /// Force-unregister a registration
    Unregister {
        /// Registration ID or prefix
        id: String,
    },
    /// Force-drain a registration
    Drain {
        /// Registration ID or prefix
        id: String,
    },
    /// Revive a draining registration
    Revive {
        /// Registration ID or prefix
        id: String,
    },
}

#[derive(Args, Debug)]
pub struct DnsCommand {
    #[command(subcommand)]
    pub command: Option<DnsSubcommand>,
}

#[derive(Args, Debug)]
pub struct DnsTxtCommand {
    #[command(subcommand)]
    pub command: DnsTxtSubcommand,
}

#[derive(Args, Debug)]
pub struct HealthCommand {
    #[command(subcommand)]
    pub command: Option<HealthSubcommand>,
}

#[derive(Args, Debug)]
pub struct ProxyCommand {
    #[command(subcommand)]
    pub command: Option<ProxySubcommand>,
}

#[derive(Args, Debug)]
pub struct UdpCommand {
    #[command(subcommand)]
    pub command: Option<UdpSubcommand>,
}

#[derive(Args, Debug)]
pub struct TrustCommand {
    #[command(subcommand)]
    pub command: Option<TrustSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum TrustSubcommand {
    /// Install a CA certificate (PEM) into the OS trust store
    Install {
        /// Path to a PEM-encoded CA certificate
        pem_path: PathBuf,
    },
    /// List the CA roots Koi installed
    List,
    /// Remove a Koi-installed CA root by name
    Remove {
        /// The name shown by `koi trust list`
        name: String,
    },
}

#[derive(Args, Debug)]
pub struct McpCommand {
    #[command(subcommand)]
    pub command: Option<McpSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum McpSubcommand {
    /// Serve the MCP protocol over stdio (for AI agent hosts)
    Serve,
}

#[derive(Subcommand, Debug)]
pub enum UdpSubcommand {
    /// Bind a host UDP port
    Bind {
        /// Port to bind (0 = OS-assigned)
        #[arg(long, default_value = "0")]
        port: u16,
        /// Bind address (loopback by default; a non-loopback bind needs --allow-remote)
        #[arg(long, default_value = "127.0.0.1")]
        addr: String,
        /// Lease duration in seconds
        #[arg(long, default_value = "300")]
        lease: u64,
        /// Allow binding on / sending to non-loopback addresses (LAN ingress/egress).
        /// Off by default so a binding cannot be used as an SSRF / egress relay.
        #[arg(long)]
        allow_remote: bool,
    },
    /// Unbind (close) a UDP binding
    Unbind {
        /// Binding ID returned by bind
        id: String,
    },
    /// Send a datagram through a binding
    Send {
        /// Binding ID
        id: String,
        /// Destination address (host:port)
        #[arg(long)]
        dest: String,
        /// Payload (will be base64 encoded)
        payload: String,
    },
    /// Show active bindings
    Status,
    /// Renew a binding's lease
    Heartbeat {
        /// Binding ID
        id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum DnsSubcommand {
    /// Start the DNS resolver
    Serve,
    /// Stop the DNS resolver
    Stop,
    /// Show DNS resolver status
    Status,
    /// Lookup a name through the resolver
    Lookup {
        /// Name to query
        name: String,
        /// Record type (A, AAAA, ANY)
        #[arg(long, default_value = "A")]
        record_type: String,
    },
    /// Add a static DNS entry
    Add {
        /// Name to resolve
        name: String,
        /// IP address to return
        ip: String,
        /// Optional TTL override
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Remove a static DNS entry
    Remove {
        /// Name to remove
        name: String,
    },
    /// Manage ephemeral TXT values for integrations such as ACME dns-01
    Txt(DnsTxtCommand),
    /// List all resolvable names
    List,
}

#[derive(Subcommand, Debug)]
pub enum DnsTxtSubcommand {
    /// Publish one ephemeral TXT value
    Set {
        /// In-zone TXT owner name
        name: String,
        /// Exact TXT value to publish
        value: String,
    },
    /// Remove one exact ephemeral TXT value
    Clear {
        /// In-zone TXT owner name
        name: String,
        /// Exact TXT value to remove
        value: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum HealthSubcommand {
    /// Show current health status
    Status,
    /// Live terminal watch view
    Watch {
        /// Refresh interval in seconds
        #[arg(long, default_value = "2")]
        interval: u64,
    },
    /// Add a service health check
    Add {
        /// Check name
        name: String,
        /// HTTP URL to check
        #[arg(long)]
        http: Option<String>,
        /// TCP host:port to check
        #[arg(long)]
        tcp: Option<String>,
        /// Check interval in seconds
        #[arg(long, default_value = "30")]
        interval: u64,
        /// Timeout in seconds
        #[arg(long, default_value = "5")]
        timeout: u64,
    },
    /// Remove a service health check
    Remove {
        /// Check name
        name: String,
    },
    /// Show health transition log
    Log,
}

#[derive(Subcommand, Debug)]
pub enum ProxySubcommand {
    /// Add or update a proxy entry
    Add {
        /// Proxy name (also used for cert path lookup)
        name: String,
        /// TLS listen port
        #[arg(long)]
        listen: u16,
        /// Backend TCP endpoint (host:port, or a URL whose host:port is used)
        #[arg(long)]
        backend: String,
        /// Allow a non-loopback backend destination
        #[arg(long)]
        backend_remote: bool,
    },
    /// Remove a proxy entry
    Remove {
        /// Proxy name
        name: String,
    },
    /// Show proxy status
    Status,
    /// List configured proxies
    List,
}

/// Resolved configuration used at runtime.
pub struct Config {
    pub http_port: u16,
    pub pipe_path: PathBuf,
    pub no_http: bool,
    pub no_ipc: bool,
    pub no_mdns: bool,
    pub no_dns: bool,
    pub no_health: bool,
    pub no_proxy: bool,
    pub no_udp: bool,
    pub no_runtime: bool,
    pub no_certmesh: bool,
    /// Certmesh peer port and its bind address.
    pub peer_port: u16,
    pub peer_bind: std::net::IpAddr,
    /// Certmesh local ACME port (loopback).
    pub acme_port: u16,
    /// Certmesh guest port (every address, guest issuer only).
    pub guest_port: u16,
    pub no_mcp_http: bool,
    /// Path to the webhook sink manifest (ADR-028); `None` = fan-out off.
    pub webhooks_manifest: Option<PathBuf>,
    pub no_webhooks: bool,
    pub runtime: String,
    pub announce_http: bool,
    pub dns_port: u16,
    pub dns_zone: String,
    pub dns_public: bool,
    pub dns_qps: u32,
    /// HTTP bind mode: loopback (default), bridge, `<ip>`, or 0.0.0.0.
    pub http_bind: String,
    /// Machine-scoped data root, resolved once at the daemon composition root
    /// and injected into the domain cores (no ambient re-resolution).
    pub data_dir: PathBuf,
    /// Config path selected by launch precedence, whether or not the default
    /// file currently exists.
    pub config_path: PathBuf,
}

impl Config {
    pub fn from_cli(cli: &Cli) -> Self {
        let pipe_path = cli.pipe.clone().unwrap_or_else(default_pipe_path);
        let config_path = cli
            .config
            .clone()
            .unwrap_or_else(crate::config_file::default_path);
        // Composition root: resolve the data dir once (honours KOI_DATA_DIR)
        // and thread it everywhere instead of re-resolving ad hoc.
        #[allow(clippy::disallowed_methods)]
        let data_dir = koi_common::paths::koi_data_dir();
        Self {
            data_dir,
            config_path,
            http_port: cli.port,
            pipe_path,
            http_bind: cli.http_bind.clone(),
            no_http: cli.no_http,
            no_ipc: cli.no_ipc,
            no_mdns: cli.no_mdns,
            no_dns: cli.no_dns,
            no_health: cli.no_health,
            no_proxy: cli.no_proxy,
            no_udp: cli.no_udp,
            no_runtime: cli.no_runtime,
            no_certmesh: cli.no_certmesh,
            peer_port: cli.peer_port,
            peer_bind: cli.peer_bind,
            acme_port: cli.acme_port,
            guest_port: cli.guest_port,
            no_mcp_http: cli.no_mcp_http,
            webhooks_manifest: cli.webhooks_manifest.clone(),
            no_webhooks: cli.no_webhooks,
            runtime: cli.runtime.clone(),
            announce_http: cli.announce_http,
            dns_port: cli.dns_port,
            dns_zone: cli.dns_zone.clone(),
            dns_public: cli.dns_public,
            dns_qps: cli.dns_qps,
        }
    }

    /// Returns an error if the named capability is disabled.
    pub fn require_capability(&self, name: &str) -> anyhow::Result<()> {
        let disabled = match name {
            "mdns" => self.no_mdns,
            "dns" => self.no_dns,
            "health" => self.no_health,
            "proxy" => self.no_proxy,
            "udp" => self.no_udp,
            "runtime" => self.no_runtime,
            "certmesh" => self.no_certmesh,
            "mcp-http" => self.no_mcp_http,
            _ => false,
        };
        if disabled {
            anyhow::bail!(
                "The '{name}' capability is disabled. \
                 Remove --no-{name} or unset KOI_NO_{} to enable it.",
                name.to_uppercase().replace('-', "_")
            );
        }
        Ok(())
    }

    /// The Certmesh peer port's socket address.
    pub fn peer_listen(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::new(self.peer_bind, self.peer_port)
    }

    /// The Certmesh local ACME endpoint's socket address: loopback only.
    pub fn guest_listen(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, self.guest_port))
    }

    pub fn acme_listen(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, self.acme_port))
    }

    pub fn dns_config(&self) -> koi_dns::DnsConfig {
        koi_dns::DnsConfig {
            port: self.dns_port,
            zone: self.dns_zone.clone(),
            allow_public_clients: self.dns_public,
            max_qps: self.dns_qps,
            ..Default::default()
        }
    }

    /// Resolve the webhook sink list for the serving stack (ADR-028).
    ///
    /// Disabled by `--no-webhooks`/`KOI_NO_WEBHOOKS` or an absent manifest. An
    /// explicitly selected manifest is configuration truth: unreadable or
    /// malformed content fails startup instead of silently running a different
    /// topology with fan-out disabled.
    pub fn webhook_sinks(&self) -> anyhow::Result<Vec<koi_compose::webhook::WebhookSink>> {
        if self.no_webhooks {
            tracing::info!("Webhook fan-out disabled by configuration (--no-webhooks)");
            return Ok(Vec::new());
        }
        let Some(path) = self.webhooks_manifest.as_deref() else {
            return Ok(Vec::new());
        };
        koi_compose::webhook::parse_sinks_file(path).map_err(|error| {
            anyhow::anyhow!("invalid webhook manifest {}: {error}", path.display())
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        #[allow(clippy::disallowed_methods)]
        let data_dir = koi_common::paths::koi_data_dir();
        Self {
            data_dir,
            config_path: crate::config_file::default_path(),
            http_port: DEFAULT_HTTP_PORT,
            pipe_path: default_pipe_path(),
            http_bind: "loopback".to_string(),
            no_http: false,
            no_ipc: false,
            no_mdns: false,
            no_dns: false,
            no_health: false,
            no_proxy: false,
            no_udp: false,
            no_runtime: false,
            no_certmesh: false,
            peer_port: 5642,
            peer_bind: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            acme_port: 5643,
            guest_port: 5646,
            no_mcp_http: false,
            webhooks_manifest: None,
            no_webhooks: false,
            runtime: "auto".to_string(),
            announce_http: false,
            dns_port: 53,
            dns_zone: "internal".to_string(),
            dns_public: false,
            dns_qps: 200,
        }
    }
}

impl Config {
    /// Build the config from the process launch line + config file — the
    /// path the Windows service takes, where no operator CLI session exists.
    ///
    /// SCM launches the installed binary with its binPath arguments (typically
    /// `koi.exe --daemon`), so parsing the process's own argv through the same
    /// `Cli` keeps one precedence — CLI > env > file > default — across the
    /// foreground daemon and the service. Without this, a config.toml key was
    /// silently ignored in service mode (measured 2026-08-28: `http_bind =
    /// "0.0.0.0"` for LAN access bound loopback-only). A present but malformed
    /// launch argument, environment value, or config file fails service startup;
    /// it is never replaced with a different set of defaults.
    #[cfg(windows)]
    pub fn from_service_launch() -> Result<Self, String> {
        Self::from_launch_args(std::env::args_os())
    }

    /// Resolve the full precedence chain (CLI > env > file > default) from an
    /// explicit argv. Shared by [`Config::from_service_launch`]; exposed for
    /// tests, which pin an isolated config file via `--config`.
    #[cfg(windows)]
    pub fn from_launch_args<I, T>(argv: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let matches = <Cli as clap::CommandFactory>::command()
            .try_get_matches_from(argv)
            .map_err(|e| e.to_string())?;
        let cli: Cli =
            clap::FromArgMatches::from_arg_matches(&matches).map_err(|e| e.to_string())?;
        let path = crate::config_file::discover(cli.config.as_deref())?;
        let mut config = Config::from_cli(&cli);
        if let Some(path) = &path {
            if let Some(file) = crate::config_file::load(path)? {
                crate::config_file::apply(&file, &matches, &mut config);
            }
        }
        Ok(config)
    }
}

// ── Default paths ────────────────────────────────────────────────────

fn default_pipe_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(WINDOWS_PIPE_NAME)
    }
    #[cfg(unix)]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            PathBuf::from(runtime_dir).join(UNIX_SOCKET_FILENAME)
        } else {
            PathBuf::from(UNIX_FALLBACK_RUNTIME_DIR).join(UNIX_SOCKET_FILENAME)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from(UNIX_SOCKET_FILENAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Config::require_capability tests ─────────────────────────────

    #[test]
    fn require_capability_fails_when_mdns_disabled() {
        let config = Config {
            no_mdns: true,
            ..Config::default()
        };
        let result = config.require_capability("mdns");
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("mdns"),
            "error message should mention 'mdns': {msg}"
        );
        assert!(
            msg.contains("disabled"),
            "error message should mention 'disabled': {msg}"
        );
    }

    #[test]
    fn require_capability_fails_when_dns_disabled() {
        let config = Config {
            no_dns: true,
            ..Config::default()
        };
        let result = config.require_capability("dns");
        assert!(result.is_err());
    }

    #[test]
    fn require_capability_fails_when_health_disabled() {
        let config = Config {
            no_health: true,
            ..Config::default()
        };
        let result = config.require_capability("health");
        assert!(result.is_err());
    }

    #[test]
    fn require_capability_fails_when_proxy_disabled() {
        let config = Config {
            no_proxy: true,
            ..Config::default()
        };
        let result = config.require_capability("proxy");
        assert!(result.is_err());
    }

    #[test]
    fn require_capability_unknown_name_passes() {
        let config = Config::default();
        assert!(config.require_capability("unknown").is_ok());
    }

    // ── Config::default tests ────────────────────────────────────────

    #[test]
    fn dns_config_propagates_qps() {
        let config = Config {
            dns_qps: 42,
            ..Config::default()
        };
        assert_eq!(config.dns_config().max_qps, 42);
    }

    #[test]
    fn default_http_port_is_5641() {
        assert_eq!(DEFAULT_HTTP_PORT, 5641);
    }

    // ── CLI parsing tests ───────────────────────────────────────────

    #[test]
    fn parse_pond_commands() {
        for (name, expected) in [("status", "status"), ("start", "start"), ("stop", "stop")] {
            let cli = Cli::try_parse_from(["koi", "pond", name]).unwrap();
            let Some(Command::Pond(PondCommand { command })) = cli.command else {
                panic!("expected Pond command for {name}");
            };
            let actual = match command {
                PondSubcommand::Status => "status",
                PondSubcommand::Start => "start",
                PondSubcommand::Stop => "stop",
            };
            assert_eq!(actual, expected);
        }
    }

    // ── mDNS CLI parsing tests ──────────────────────────────────────

    #[test]
    fn parse_mdns_discover_no_type() {
        let cli = Cli::try_parse_from(["koi", "mdns", "discover"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command: Some(MdnsSubcommand::Discover { service_type }),
            })) => {
                assert!(service_type.is_none());
            }
            other => panic!("Expected Mdns Discover, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_discover_with_type() {
        let cli = Cli::try_parse_from(["koi", "mdns", "discover", "_http._tcp"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command: Some(MdnsSubcommand::Discover { service_type }),
            })) => {
                assert_eq!(service_type.as_deref(), Some("_http._tcp"));
            }
            other => panic!("Expected Mdns Discover, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_announce_all_args() {
        let cli = Cli::try_parse_from([
            "koi",
            "mdns",
            "announce",
            "My App",
            "_http._tcp",
            "8080",
            "--ip",
            "10.0.0.1",
            "version=1.0",
            "env=prod",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Announce {
                        name,
                        service_type,
                        port,
                        ip,
                        txt,
                    }),
            })) => {
                assert_eq!(name, "My App");
                assert_eq!(service_type, "_http._tcp");
                assert_eq!(port, 8080);
                assert_eq!(ip.as_deref(), Some("10.0.0.1"));
                assert_eq!(txt, vec!["version=1.0", "env=prod"]);
            }
            other => panic!("Expected Mdns Announce, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_announce_minimal() {
        let cli =
            Cli::try_parse_from(["koi", "mdns", "announce", "Svc", "_ssh._tcp", "22"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Announce {
                        name,
                        service_type,
                        port,
                        ip,
                        txt,
                    }),
            })) => {
                assert_eq!(name, "Svc");
                assert_eq!(service_type, "_ssh._tcp");
                assert_eq!(port, 22);
                assert!(ip.is_none());
                assert!(txt.is_empty());
            }
            other => panic!("Expected Mdns Announce, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_unregister() {
        let cli = Cli::try_parse_from(["koi", "mdns", "unregister", "abc12345"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command: Some(MdnsSubcommand::Unregister { id }),
            })) => {
                assert_eq!(id, "abc12345");
            }
            other => panic!("Expected Mdns Unregister, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_resolve() {
        let cli =
            Cli::try_parse_from(["koi", "mdns", "resolve", "My Server._http._tcp.local."]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command: Some(MdnsSubcommand::Resolve { instance }),
            })) => {
                assert_eq!(instance, "My Server._http._tcp.local.");
            }
            other => panic!("Expected Mdns Resolve, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_subscribe() {
        let cli = Cli::try_parse_from(["koi", "mdns", "subscribe", "_http._tcp"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command: Some(MdnsSubcommand::Subscribe { service_type }),
            })) => {
                assert_eq!(service_type, "_http._tcp");
            }
            other => panic!("Expected Mdns Subscribe, got: {other:?}"),
        }
    }

    // ── Admin subcommand parsing ────────────────────────────────────

    #[test]
    fn parse_mdns_admin_status() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin", "status"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Admin(MdnsAdminCommand {
                        command: Some(AdminSubcommand::Status),
                    })),
            })) => {}
            other => panic!("Expected Admin Status, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_admin_ls() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin", "ls"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Admin(MdnsAdminCommand {
                        command: Some(AdminSubcommand::List),
                    })),
            })) => {}
            other => panic!("Expected Admin List, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_admin_inspect() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin", "inspect", "a1b2c3"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Admin(MdnsAdminCommand {
                        command: Some(AdminSubcommand::Inspect { id }),
                    })),
            })) => {
                assert_eq!(id, "a1b2c3");
            }
            other => panic!("Expected Admin Inspect, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_admin_unregister() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin", "unregister", "xyz"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Admin(MdnsAdminCommand {
                        command: Some(AdminSubcommand::Unregister { id }),
                    })),
            })) => {
                assert_eq!(id, "xyz");
            }
            other => panic!("Expected Admin Unregister, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_admin_drain() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin", "drain", "abc"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Admin(MdnsAdminCommand {
                        command: Some(AdminSubcommand::Drain { id }),
                    })),
            })) => {
                assert_eq!(id, "abc");
            }
            other => panic!("Expected Admin Drain, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_admin_revive() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin", "revive", "def"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command:
                    Some(MdnsSubcommand::Admin(MdnsAdminCommand {
                        command: Some(AdminSubcommand::Revive { id }),
                    })),
            })) => {
                assert_eq!(id, "def");
            }
            other => panic!("Expected Admin Revive, got: {other:?}"),
        }
    }

    // ── Global flags with mDNS ──────────────────────────────────────

    #[test]
    fn parse_mdns_with_timeout() {
        let cli = Cli::try_parse_from(["koi", "--timeout", "30", "mdns", "discover"]).unwrap();
        assert_eq!(cli.timeout, Some(30));
    }

    #[test]
    fn parse_mdns_with_json_flag() {
        let cli =
            Cli::try_parse_from(["koi", "--json", "mdns", "subscribe", "_http._tcp"]).unwrap();
        assert!(cli.json);
    }

    #[test]
    fn parse_mdns_with_verbose() {
        let cli = Cli::try_parse_from(["koi", "-vv", "mdns", "discover"]).unwrap();
        assert_eq!(cli.verbose, 2);
    }

    // ── Top-level commands ──────────────────────────────────────────

    #[test]
    fn parse_daemon_flag() {
        let cli = Cli::try_parse_from(["koi", "--daemon"]).unwrap();
        assert!(cli.daemon);
    }

    #[test]
    fn parse_no_subcommand() {
        let cli = Cli::try_parse_from(["koi"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn parse_mdns_no_subcommand() {
        let cli = Cli::try_parse_from(["koi", "mdns"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand { command: None })) => {}
            other => panic!("Expected Mdns without subcommand, got: {other:?}"),
        }
    }

    #[test]
    fn parse_mdns_admin_no_subcommand() {
        let cli = Cli::try_parse_from(["koi", "mdns", "admin"]).unwrap();
        match cli.command {
            Some(Command::Mdns(MdnsCommand {
                command: Some(MdnsSubcommand::Admin(MdnsAdminCommand { command: None })),
            })) => {}
            other => panic!("Expected Mdns admin without subcommand, got: {other:?}"),
        }
    }

    #[test]
    fn parse_version_subcommand() {
        let cli = Cli::try_parse_from(["koi", "version"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Version)));
    }

    #[test]
    fn parse_status_subcommand() {
        let cli = Cli::try_parse_from(["koi", "status"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Status)));
    }

    /// Plan Phase 4: an install that carries a join string is for the whole
    /// machine, so `--user` with `--join` is refused before anything runs.
    #[test]
    fn an_install_for_the_user_cannot_carry_a_join_string() {
        assert!(Cli::try_parse_from(["koi", "install", "--user", "--join", "x"]).is_err());
        assert!(Cli::try_parse_from(["koi", "install", "--user", "--machine"]).is_err());
    }

    #[test]
    fn parse_standalone_flag() {
        let cli = Cli::try_parse_from(["koi", "--standalone", "mdns", "discover"]).unwrap();
        assert!(cli.standalone);
    }

    // ── require_capability edge cases ───────────────────────────────

    #[test]
    fn require_capability_error_message_includes_env_var_hint() {
        let config = Config {
            no_mdns: true,
            ..Config::default()
        };
        let msg = config.require_capability("mdns").unwrap_err().to_string();
        assert!(
            msg.contains("KOI_NO_MDNS"),
            "error should mention env var: {msg}"
        );
    }

    #[test]
    fn config_default_pipe_path_is_not_empty() {
        let config = Config::default();
        assert!(
            config.pipe_path.components().count() > 0,
            "pipe path should not be empty"
        );
    }

    #[test]
    fn test_msrv_drift_guard() {
        use std::path::PathBuf;
        let cargo_toml_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("Cargo.toml");
        let cargo_contents =
            std::fs::read_to_string(&cargo_toml_path).expect("failed to read Cargo.toml");
        let rust_version = cargo_contents
            .lines()
            .find_map(|line| {
                let trimmed = line.trim();
                if trimmed.starts_with("rust-version") {
                    let parts: Vec<&str> = trimmed.split('=').collect();
                    if parts.len() == 2 {
                        let ver = parts[1]
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'')
                            .to_string();
                        return Some(ver);
                    }
                }
                None
            })
            .expect("Could not find rust-version in Cargo.toml");

        let readme_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("README.md");
        let readme_contents =
            std::fs::read_to_string(&readme_path).expect("failed to read README.md");
        let readme_version = readme_contents
            .lines()
            .find_map(|line| {
                if line.contains("requires [Rust](https://rustup.rs/)") {
                    let prefix = "requires [Rust](https://rustup.rs/) ";
                    if let Some(idx) = line.find(prefix) {
                        let start = idx + prefix.len();
                        let rest = &line[start..];
                        let ver = rest.split_whitespace().next().unwrap_or("");
                        return Some(ver.to_string());
                    }
                }
                None
            })
            .expect("Could not find Rust MSRV reference in README.md");

        assert_eq!(
            rust_version, readme_version,
            "MSRV in Cargo.toml ({}) does not match README.md ({})",
            rust_version, readme_version
        );
    }

    // ── Boolean flag / env parsing (parse_bool_flag) ────────────────
    //
    // parse_bool_flag is the single source of truth used by Clap for both
    // foreground and Windows-service launch composition. Testing it directly
    // avoids mutating process-global `KOI_NO_*` variables in parallel tests.

    #[test]
    fn parse_bool_flag_accepts_truthy_set() {
        for v in [
            "1", "true", "TRUE", "True", "yes", "YES", "on", "ON", " on ",
        ] {
            assert_eq!(parse_bool_flag(v), Ok(true), "{v:?} should be true");
        }
    }

    #[test]
    fn parse_bool_flag_accepts_falsy_set() {
        for v in ["0", "false", "FALSE", "no", "NO", "off", "OFF", "", "  "] {
            assert_eq!(parse_bool_flag(v), Ok(false), "{v:?} should be false");
        }
    }

    #[test]
    fn parse_bool_flag_rejects_garbage() {
        assert!(parse_bool_flag("banana").is_err());
        assert!(parse_bool_flag("2").is_err());
        assert!(parse_bool_flag("truthy").is_err());
    }

    // ── Service launch config (from_launch_args) ─────────────────────
    //
    // The Windows service used to build env-only config, so a config.toml
    // key (http_bind = "0.0.0.0" for LAN access) was silently ignored in
    // service mode while the foreground daemon honored it. These tests pin
    // the precedence the service path now shares with the daemon. The
    // config file is pinned via `--config` so machine state never leaks in;
    // env precedence is covered by clap's own source tracking (tests must
    // not mutate process-global env vars).

    #[cfg(windows)]
    fn write_launch_config(name: &str, body: &str) -> std::path::PathBuf {
        let dir = koi_common::test::ensure_data_dir("koi-service-launch-tests");
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write config fixture");
        path
    }

    #[cfg(windows)]
    #[test]
    fn service_launch_applies_config_file() {
        let path = write_launch_config("bind.toml", "version = 1\nhttp_bind = \"0.0.0.0\"\n");
        let config = Config::from_launch_args([
            "koi".to_string(),
            "--daemon".to_string(),
            "--config".to_string(),
            path.display().to_string(),
        ])
        .expect("launch args parse");
        assert_eq!(config.http_bind, "0.0.0.0");
    }

    #[cfg(windows)]
    #[test]
    fn service_launch_cli_flag_beats_file() {
        let path = write_launch_config("port.toml", "version = 1\nport = 6001\n");
        let config = Config::from_launch_args([
            "koi".to_string(),
            "--daemon".to_string(),
            "--config".to_string(),
            path.display().to_string(),
            "--port".to_string(),
            "5649".to_string(),
        ])
        .expect("launch args parse");
        assert_eq!(config.http_port, 5649, "CLI flag outranks the file");
    }

    #[cfg(windows)]
    #[test]
    fn service_launch_refuses_bad_argv() {
        let err = Config::from_launch_args(["koi".to_string(), "--no-such-flag".to_string()]);
        assert!(
            err.is_err(),
            "bad argv must be refused, not silently defaulted"
        );
    }

    #[cfg(windows)]
    #[test]
    fn service_launch_refuses_a_present_malformed_config() {
        let path = write_launch_config("malformed.toml", "this is not = valid TOML [");
        let result = Config::from_launch_args([
            "koi".to_string(),
            "--daemon".to_string(),
            "--config".to_string(),
            path.display().to_string(),
        ]);
        assert!(
            result.is_err(),
            "a malformed configured source must not be replaced with defaults"
        );
    }

    #[test]
    fn no_capability_flag_form_still_works() {
        // The flag form stays a pure presence flag (SetTrue, no value): `--no-http`
        // must parse without an argument and not consume the following subcommand.
        let cli = Cli::try_parse_from(["koi", "--no-http", "mdns", "discover"]).unwrap();
        assert!(cli.no_http);
        assert!(!cli.no_ipc);
        assert!(matches!(cli.command, Some(Command::Mdns(_))));
    }

    #[test]
    fn resolved_config_carries_explicit_or_platform_path() {
        let cli = Cli::try_parse_from(["koi", "--config", "chosen.toml"]).unwrap();
        assert_eq!(
            Config::from_cli(&cli).config_path,
            PathBuf::from("chosen.toml")
        );

        let cli = Cli::try_parse_from(["koi"]).unwrap();
        assert_eq!(
            Config::from_cli(&cli).config_path,
            crate::config_file::default_path()
        );
    }

    #[test]
    fn require_capability_passes_when_enabled() {
        let config = Config::default();
        assert!(config.require_capability("mdns").is_ok());
        assert!(config.require_capability("dns").is_ok());
        assert!(config.require_capability("health").is_ok());
        assert!(config.require_capability("proxy").is_ok());
    }

    #[test]
    fn config_default_values() {
        let config = Config::default();
        assert_eq!(config.http_port, DEFAULT_HTTP_PORT);
        assert!(!config.no_http);
        assert!(!config.no_ipc);
        assert!(!config.no_mdns);
        assert!(!config.no_dns);
        assert!(!config.no_health);
        assert!(!config.no_proxy);
        assert_eq!(config.dns_port, 53);
        assert_eq!(config.dns_zone, "internal");
        assert!(!config.dns_public);
        assert_eq!(config.dns_qps, 200);
    }

    #[test]
    fn parse_global_json_flag() {
        let cli = Cli::try_parse_from(["koi", "--json", "status"]).unwrap();
        assert!(cli.json);
    }

    #[test]
    fn parse_global_endpoint_flag() {
        let cli =
            Cli::try_parse_from(["koi", "--endpoint", "http://localhost:5641", "status"]).unwrap();
        assert_eq!(cli.endpoint.as_deref(), Some("http://localhost:5641"));
    }

    #[test]
    fn require_capability_dns_disabled_mdns_works() {
        let config = Config {
            no_dns: true,
            ..Config::default()
        };
        assert!(config.require_capability("mdns").is_ok());
        assert!(config.require_capability("dns").is_err());
    }

    #[test]
    fn capability_flags_default_off() {
        let cli = Cli::try_parse_from(["koi"]).unwrap();
        let cfg = Config::from_cli(&cli);
        assert!(!cfg.no_http);
        assert!(!cfg.no_mdns);
        assert!(!cfg.no_mcp_http);
        assert!(!cfg.announce_http);
        assert!(!cfg.dns_public);
    }
}
