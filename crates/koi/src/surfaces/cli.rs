mod check;
use super::normalize_loopback;
use crate::certmesh::CertmeshNode;
use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use crate::kernel::persist::StateDir;
use crate::network::NetworkRuntime;
use crate::platform::install::InstallScope;
use crate::platform::network_posture::OnboardingMode;
use crate::platform::{
    self, TrustScope, apply_install, apply_uninstall, current_adapter, is_process_elevated,
};
use crate::surfaces::http::{self, HttpProviders};
use crate::surfaces::https::{
    HttpsInfoResponse, HttpsPondHandle, IngressRouteSpec, SystemTrustConfig,
};
use crate::workloads::{OciConfig, OciEndpoint, OciWatcher};
use clap::builder::TypedValueParser;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use koi_wire::{
    DEFAULT_HTTP_ADDR, DnsRecordSpec, KoiClient, QueryOutput, QueryRequest, Source,
    UdpListenRequest,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the Koi daemon in the foreground.
    Serve {
        /// Loopback address to bind the management HTTP/SSE API and Night-Garden UI.
        #[arg(long, default_value = DEFAULT_HTTP_ADDR)]
        bind: SocketAddr,
        /// Optional explicit address to bind a scoped `Role::Workload` HTTP/SSE API for containers
        /// and local apps (on Linux, `docker0`/`podman0` bridges are also auto-bound on `bind`'s port).
        #[arg(long)]
        workload_bind: Option<SocketAddr>,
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
        /// Require a fresh private bearer for every Operator API request.
        #[arg(long, requires = "data_dir")]
        require_token: bool,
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
        /// Execute the OS installation steps instead of printing a dry-run preview.
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Homelab relaxed onboarding mode: keep the onboarding door open indefinitely while outside a space on trusted LANs.
        #[arg(long, default_value_t = false)]
        relaxed: bool,
    },
    /// Stop and remove a Koi service/task and optional OS trust/DNS entries.
    Uninstall {
        /// Remove the whole-machine installation (requires Administrator/root).
        #[arg(long, default_value_t = false)]
        machine: bool,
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
    /// Open the local Night-Garden Web UI in your default browser (uses HTTPS automatically when trusted).
    Launch,
    /// Run a one-shot LinqR query against a fact table.
    Ask {
        #[arg(value_enum)]
        source: CliSource,
        #[arg(long, value_enum, default_value_t = CliOutput::Rows)]
        output: CliOutput,
    },
    /// Watch a fact table live (NDJSON diffs on meaningful change).
    Watch {
        #[arg(value_enum)]
        source: CliSource,
        #[arg(long, value_enum, default_value_t = CliOutput::Rows)]
        output: CliOutput,
    },
    /// Explain a service name, exact ID, HTTPS hostname or URL.
    Explain {
        target: String,
        /// Compare system DNS and test TLS and HTTP HEAD / on a selected Koi route.
        #[arg(long)]
        check: bool,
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
pub enum CliSource {
    Services,
    Endpoints,
    Evidence,
    Offers,
    MdnsRecords,
    DnsRecords,
    Machines,
    Links,
    Knocks,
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

pub async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command.unwrap_or(Command::Status) {
        Command::Serve {
            bind,
            workload_bind,
            peer_bind,
            pond_bind,
            tls_bind,
            lan_interface,
            dns_bind,
            dns_zone,
            data_dir,
            require_token,
            no_mdns,
            no_oci,
            no_certmesh,
            auto_system_trust,
            no_auto_system_trust,
            onboarding,
        } => {
            if !bind.ip().is_loopback() {
                return Err("management listener requires loopback".into());
            }
            if bind.port() != 0 {
                // Pre-flight bind check before opening StateDir, mDNS, or Certmesh:
                // if another Koi daemon already owns `bind`, open it cleanly in interactive
                // sessions (ADR-049) or report a clear diagnostic when headless.
                if let Err(err) = tokio::net::TcpListener::bind(bind).await {
                    if err.kind() == std::io::ErrorKind::AddrInUse {
                        return handle_already_running_on_bind(bind, err).await;
                    }
                    return Err(err.into());
                }
            }

            let elevated = is_process_elevated();
            // ADR-049: Certmesh runs ONLY when Koi executes elevated / as a whole-machine service.
            let certmesh_enabled = !no_certmesh && elevated;

            let kernel = Kernel::new();
            let host_name = crate::platform::detect_local_hostname();

            let cert_dir = data_dir
                .as_ref()
                .map(|root| root.join("certs"))
                .unwrap_or_default();
            let state_dir = match data_dir {
                Some(path) => {
                    let dir = Arc::new(StateDir::open(path)?);
                    kernel.attach_state_dir(Arc::clone(&dir))?;
                    Some(dir)
                }
                None => None,
            };

            kernel.configure_lan(lan_interface.map(String::from), tls_bind);
            let network =
                NetworkRuntime::start(Arc::clone(&kernel), dns_bind, dns_zone, !no_mdns).await;
            if let Some(dir) = &state_dir {
                network.dns_zone.attach_state_dir(Arc::clone(dir))?;
            }
            let certmesh_node = if !certmesh_enabled {
                None
            } else {
                let (name, kernel, dir) = (host_name.clone(), kernel.clone(), state_dir.clone());
                Some(
                    tokio::task::spawn_blocking(move || {
                        CertmeshNode::start(peer_bind, name, kernel, dir)
                    })
                    .await??,
                )
            };

            let mut oci_watchers = Vec::new();
            if !no_oci {
                for (owner, endpoint) in OciEndpoint::discover_defaults() {
                    oci_watchers.push(OciWatcher::spawn(
                        owner,
                        endpoint,
                        host_name.clone(),
                        Arc::clone(&kernel),
                        OciConfig::default(),
                    ));
                }
            }

            let https_pond = if !certmesh_enabled {
                None
            } else {
                let h = HttpsPondHandle::new();
                if let Some(dir) = &state_dir {
                    h.attach_state_dir(Arc::clone(dir))?;
                }
                Some(h)
            };
            let providers = HttpProviders {
                dns_zone: Some(Arc::clone(&network.dns_zone)),
                udp: Some(Arc::clone(&network.udp)),
                certmesh: None,
                certmesh_node: certmesh_node.clone(),
                https_pond: https_pond.clone(),
            };
            let mut server = http::bind_operator(
                bind,
                Arc::clone(&kernel),
                providers.clone(),
                if require_token {
                    Some(
                        state_dir
                            .clone()
                            .ok_or("--require-token needs --data-dir")?,
                    )
                } else {
                    None
                },
            )
            .await?;
            let adapter = current_adapter();
            println!("Koi listening on http://{}/ui", server.addr);
            println!(
                "  Platform adapter: {} — {}",
                adapter.id(),
                adapter.summary()
            );
            if let Some(cm) = &certmesh_node {
                println!("  Certmesh ML-DSA-65 peer port on {}", cm.peer_addr());
            } else if no_certmesh {
                println!("  Certmesh disabled (--no-certmesh, ADR-049 per-user scope)");
            } else {
                println!(
                    "  Certmesh disabled (ADR-049: requires whole-machine service â€” run `koi install --machine --apply` as Administrator/root)"
                );
            }

            let explicit_workload_server = if let Some(addr) = workload_bind {
                let ws = http::bind_and_serve_with_providers(
                    addr,
                    Arc::clone(&kernel),
                    providers.clone(),
                    CallerContext::container_bridge("workload-listener"),
                )
                .await?;
                println!("  Workload API (Role::Workload) on http://{}", ws.addr);
                Some(ws)
            } else {
                None
            };

            let (bridge_shutdown_tx, bridge_shutdown_rx) = tokio::sync::watch::channel(false);
            let bridge_task = if !no_oci && !server.addr.ip().is_unspecified() {
                Some(spawn_container_bridge_coordinator(
                    server.addr,
                    workload_bind,
                    Arc::clone(&kernel),
                    providers.clone(),
                    bridge_shutdown_rx,
                ))
            } else {
                None
            };

            let pond_server = if !certmesh_enabled {
                None
            } else {
                match (pond_bind, tls_bind) {
                    (Some(addr), _) => {
                        let pond = http::bind_and_serve_with_providers(
                            addr,
                            Arc::clone(&kernel),
                            providers,
                            CallerContext::pond_read_only(),
                        )
                        .await?;
                        println!("  Pond read-only LAN view on http://{}/ui", pond.addr);
                        Some(pond)
                    }
                    (None, Some(_)) => {
                        // Internal loopback-only Pond upstream for the TLS 1.3 front-door.
                        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
                        let pond = http::bind_and_serve_with_providers(
                            loopback,
                            Arc::clone(&kernel),
                            providers,
                            CallerContext::pond_read_only(),
                        )
                        .await?;
                        Some(pond)
                    }
                    (None, None) => None,
                }
            };

            let operator_addr = Some(normalize_loopback(server.addr));
            let upstream_pond_addr = pond_server.as_ref().map(|p| p.addr);
            let effective_auto_trust = if no_auto_system_trust || no_certmesh {
                false
            } else {
                auto_system_trust || is_process_elevated()
            };
            let dns_bind_port = network.dns_server.as_ref().map(|d| d.udp_addr.port());
            let onboarding_mode = onboarding.map(OnboardingMode::from).unwrap_or_default();
            if let (Some(hp), Some(cm)) = (&https_pond, &certmesh_node) {
                if tls_bind.is_some() && elevated {
                    hp.enable_member_routing(std::path::PathBuf::from("/var/run"));
                }
                hp.arm_with_trust(
                    tls_bind,
                    operator_addr,
                    upstream_pond_addr,
                    Arc::clone(cm),
                    Arc::clone(&network.dns_zone),
                    Arc::clone(&kernel),
                    SystemTrustConfig {
                        auto_system_trust: effective_auto_trust,
                        dns_bind_port,
                        cert_dir,
                        onboarding_mode,
                        enable_door_advertisement: !no_mdns,
                    },
                );
                if let Some(addr) = tls_bind {
                    println!(
                        "  TLS 1.3 SNI front-door armed on {addr} (serves https://koi.<machine>.<suffix>/ui + mapped apps when Certmesh is active)"
                    );
                }
                if effective_auto_trust && is_process_elevated() {
                    println!(
                        "  Elevated whole-machine trust active: Web Root CA (machine-wide) & OS split-DNS will install automatically"
                    );
                }
            }

            if let Some(dns) = &network.dns_server {
                println!(
                    "  local DNS zone `{}` on UDP {} / TCP {}",
                    dns.zone.zone_name(),
                    dns.udp_addr,
                    dns.tcp_addr
                );
            }

            let tick_kernel = Arc::clone(&kernel);
            let tick_task = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    tick_kernel.tick();
                }
            });

            wait_for_shutdown().await?;
            server.begin_shutdown();
            tick_task.abort();
            let _ = bridge_shutdown_tx.send(true);
            if let Some(task) = bridge_task {
                let _ = task.await;
            }
            if let Some(ws) = explicit_workload_server {
                ws.shutdown().await;
            }
            if let Some(hp) = https_pond {
                hp.shutdown().await;
            }
            if let Some(pond) = pond_server {
                pond.shutdown().await;
            }
            server.shutdown().await;
            if let Some(cm) = certmesh_node {
                cm.shutdown().await;
            }
            for watcher in oci_watchers {
                watcher.shutdown().await;
            }
            network.shutdown().await;
        }
        Command::Install {
            machine,
            apply,
            relaxed,
        } => {
            let scope = if machine {
                InstallScope::Machine
            } else {
                InstallScope::User
            };
            let adapter = current_adapter();
            let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("koi"));
            if apply {
                let report = apply_install(adapter, scope, &exe_path, relaxed)?;
                println!(
                    "Koi installed ({:?} on {:?} via `{}`) â€” service `{}`",
                    report.scope, report.os, report.adapter_id, report.service_name
                );
                println!("  Adapter:  {}", adapter.summary());
                println!("  Binary:   {}", report.installed_binary);
                println!("  Data dir: {}", report.data_dir);
                for step in &report.steps {
                    println!("  [OK] {step}");
                }
            } else {
                let plan = adapter.plan_install(scope, relaxed);
                println!("Koi install plan ({:?} on {:?})", plan.scope, plan.os);
                println!(
                    "  Adapter:          {} ({})",
                    plan.adapter_id,
                    adapter.summary()
                );
                println!("  Service:          {}", plan.service_name);
                println!("  Binary:           {}", plan.binary_path);
                println!("  Data dir:         {}", plan.data_dir);
                println!("  Certmesh enabled: {}", plan.certmesh_enabled);
                println!("  Elevation needed: {}", plan.requires_elevation);
                for note in &plan.notes {
                    println!("  Note: {note}");
                }
                println!(
                    "\n--- Service definition preview ---\n{}",
                    plan.unit_or_task_preview
                );
                println!(
                    "\nPass `--apply` to execute this installation (e.g. `koi install{} --apply`).",
                    if machine { " --machine" } else { "" }
                );
            }
        }
        Command::Uninstall {
            machine,
            apply,
            suffix,
        } => {
            let scope = if machine {
                InstallScope::Machine
            } else {
                InstallScope::User
            };
            if !apply {
                println!(
                    "Dry-run uninstall ({scope:?}): pass `--apply` to stop/remove the service{}.",
                    suffix
                        .as_ref()
                        .map(|s| format!(" and clean OS Web Root CA + split-DNS for `.{s}`"))
                        .unwrap_or_default()
                );
            } else {
                let steps = apply_uninstall(current_adapter(), scope, suffix.as_deref())?;
                println!("Koi uninstalled ({scope:?}):");
                for step in steps {
                    println!("  [OK] {step}");
                }
            }
        }
        Command::TrustWebRoot { user } => {
            let scope = if user {
                TrustScope::User
            } else {
                TrustScope::Machine
            };
            let info_bytes = fetch_local_http_get(&cli.url, "/v1/certmesh/https-info").await?;
            let info: HttpsInfoResponse = serde_json::from_slice(&info_bytes)?;
            let suffix = info
                .suffix
                .ok_or("no active Certmesh space founded on daemon")?;
            let pem_bytes = fetch_local_http_get(&cli.url, "/v1/certmesh/web-root").await?;
            let pem = String::from_utf8(pem_bytes)?;
            let cert_dir = tempfile::tempdir()?;
            let sha = platform::install_web_root_ca(
                current_adapter(),
                scope,
                &suffix,
                &pem,
                cert_dir.path(),
            )?;
            println!(
                "Installed name-constrained Web Root CA ({}) for *.{suffix} (sha256: {}â€¦)",
                scope.as_str(),
                &sha[..16.min(sha.len())]
            );
        }
        Command::Map {
            prefix,
            upstream,
            path,
            loopback_only,
        } => {
            let spec = IngressRouteSpec {
                prefix,
                upstream,
                path,
                loopback_only,
            };
            let body = serde_json::to_vec(&spec)?;
            let resp = fetch_local_http(&cli.url, "PUT", "/v1/routes", Some(body)).await?;
            let val: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Unmap { prefix } => {
            let path = format!("/v1/routes/{prefix}");
            let resp = fetch_local_http(&cli.url, "DELETE", &path, None).await?;
            let val: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Routes => {
            let resp = fetch_local_http_get(&cli.url, "/v1/routes").await?;
            let val: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Status => {
            let client = operator_client(&cli.url)?;
            let status = client.status().await?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::Launch => {
            let fallback = format!("{}/ui", cli.url.trim_end_matches('/'));
            let target = match fetch_local_http_get(&cli.url, "/v1/certmesh/https-info").await {
                Ok(bytes) => serde_json::from_slice::<HttpsInfoResponse>(&bytes)
                    .ok()
                    .and_then(|info| resolve_trusted_https_ui_url(&info))
                    .unwrap_or(fallback),
                Err(_) => fallback,
            };
            println!("Opening {target}");
            open_in_browser(&target)?;
        }
        Command::Ask { source, output } => {
            let client = operator_client(&cli.url)?;
            let req = QueryRequest {
                source: source.into(),
                output: output.into(),
                query: Default::default(),
            };
            let answer = client.ask(&req).await?;
            println!("{}", serde_json::to_string_pretty(&answer)?);
        }
        Command::Watch { source, output } => {
            let client = operator_client(&cli.url)?;
            let req = QueryRequest {
                source: source.into(),
                output: output.into(),
                query: Default::default(),
            };
            let mut stream = client.watch(&req).await?;
            while let Some(item) = stream.next().await {
                let answer = item?;
                println!("{}", serde_json::to_string(&answer)?);
            }
        }
        Command::Explain { target, check } => {
            let target = super::explain::target(&target)?;
            let client = operator_client(&cli.url)?;
            let explanation =
                tokio::time::timeout(Duration::from_secs(5), client.explain(target)).await??;
            if check && !explanation.found {
                println!("{target} — No cached route explanation from this daemon.");
            } else {
                println!("{} — {}", explanation.target, explanation.verdict);
                for step in &explanation.steps {
                    println!(
                        "  [{:?}] {}: {} (by {})",
                        step.status, step.layer, step.detail, step.observer
                    );
                }
                if let Some(next) = &explanation.next_action {
                    println!("  Next: {next}");
                }
            }
            if check {
                check::run(&cli.url, target).await?;
            }
        }
        Command::DnsPut {
            name,
            rtype,
            value,
            ttl,
        } => {
            let client = operator_client(&cli.url)?;
            let rev = client
                .put_dns_record(&DnsRecordSpec {
                    name,
                    rtype,
                    value,
                    ttl_secs: ttl,
                })
                .await?;
            println!("ok (revision {rev})");
        }
        Command::ListenUdp { port, bind, from } => {
            let client = operator_client(&cli.url)?;
            let mut stream = client
                .listen_udp(&UdpListenRequest {
                    bind_addr: bind,
                    port,
                    from,
                })
                .await?;
            while let Some(item) = stream.next().await {
                let ev = item?;
                println!("{}", serde_json::to_string(&ev)?);
            }
        }
        Command::McpServe { scope } => {
            serve_mcp_stdio_proxy(&cli.url, scope.as_deref()).await?;
        }
    }
    Ok(())
}

async fn wait_for_shutdown() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

async fn handle_already_running_on_bind(
    bind: SocketAddr,
    bind_err: std::io::Error,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::IsTerminal as _;

    let probe_addr = normalize_loopback(bind);
    let base_url = format!("http://{probe_addr}");
    let client = operator_client(&base_url)?;
    let status = tokio::time::timeout(Duration::from_millis(1500), client.status()).await;
    match status {
        Ok(Ok(daemon)) => {
            let target_url = match tokio::time::timeout(
                Duration::from_millis(1500),
                fetch_local_http_get(&base_url, "/v1/certmesh/https-info"),
            )
            .await
            {
                Ok(Ok(bytes)) => serde_json::from_slice::<HttpsInfoResponse>(&bytes)
                    .ok()
                    .and_then(|info| resolve_trusted_https_ui_url(&info))
                    .unwrap_or_else(|| format!("{base_url}/ui")),
                _ => format!("{base_url}/ui"),
            };

            if std::io::stdout().is_terminal() {
                println!(
                    "Koi {} is already running on {base_url} â€” opening {target_url}",
                    daemon.version
                );
                let _ = open_in_browser(&target_url);
                Ok(())
            } else {
                Err(format!(
                    "Koi {} is already running on {base_url} (UI: {target_url})",
                    daemon.version
                )
                .into())
            }
        }
        _ => {
            Err(format!("address {bind} is already in use by another process ({bind_err})").into())
        }
    }
}

fn resolve_trusted_https_ui_url(info: &HttpsInfoResponse) -> Option<String> {
    if !info.active
        || !info.system_trust.web_root_installed
        || !info.system_trust.split_dns_configured
    {
        return None;
    }
    info.routes
        .iter()
        .find(|r| r.prefix == "koi")
        .map(|r| r.url.clone())
        .or_else(|| info.https_urls.first().cloned())
}

fn dns_label(name: &str) -> Result<String, &'static str> {
    if name.is_empty()
        || name.len() > 63
        || name.starts_with('-')
        || name.ends_with('-')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("expected a DNS label");
    }
    Ok(name.to_ascii_lowercase())
}

fn web_url(url: &str) -> Result<String, &'static str> {
    const INVALID: &str = "expected an HTTP(S) URL without credentials or shell metacharacters";
    let mut bytes = url.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            for _ in 0..2 {
                if !bytes.next().is_some_and(|c| c.is_ascii_hexdigit()) {
                    return Err(INVALID);
                }
            }
        } else if !(b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$()*+,=".contains(&b)) {
            return Err(INVALID);
        }
    }
    let uri = url.parse::<hyper::Uri>().map_err(|_| INVALID)?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err(INVALID);
    }
    let auth = uri.authority().ok_or(INVALID)?;
    let host = auth.host();
    if auth.as_str().contains('@')
        || auth.as_str().len() != host.len() + auth.port().map_or(0, |p| p.as_str().len() + 1)
    {
        return Err(INVALID);
    }
    if host.starts_with('[') {
        host.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
            .ok_or(INVALID)?;
    } else if host.len() > 253 || host.split('.').any(|part| dns_label(part).is_err()) {
        return Err(INVALID);
    }
    Ok(url.to_owned())
}

fn open_in_browser(url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let url = web_url(url)?;
    #[cfg(target_os = "windows")]
    let status = {
        let root = PathBuf::from(std::env::var_os("SystemRoot").ok_or("missing SystemRoot")?);
        if !root.is_absolute() {
            return Err("invalid SystemRoot".into());
        }
        std::process::Command::new(root.join("System32").join("rundll32.exe"))
            .arg("url.dll,FileProtocolHandler")
            .arg(&url)
            .status()?
    };
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(&url).status()?;
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open").arg(&url).status()?;

    if !status.success() {
        return Err(format!("failed to open browser for {url} (exit {status})").into());
    }
    Ok(())
}

async fn serve_mcp_stdio_proxy(
    base_url: &str,
    scope: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let base_url = base_url.to_owned();
    let scope = scope.map(str::to_owned);
    let handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::{BufRead, Write};

        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        let mut line = String::new();
        let headers: Vec<(&str, &str)> = scope
            .as_deref()
            .map(|s| vec![("x-koi-scope", s)])
            .unwrap_or_default();

        loop {
            line.clear();
            let bytes = reader.read_line(&mut line)?;
            if bytes == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: serde_json::Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    let err_resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": serde_json::Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {err}") }
                    });
                    writeln!(writer, "{err_resp}")?;
                    writer.flush()?;
                    continue;
                }
            };
            let req_id = parsed.get("id").cloned();
            let is_notification = req_id.is_none()
                || parsed.get("method").and_then(serde_json::Value::as_str)
                    == Some("notifications/initialized");

            let resp = handle.block_on(fetch_local_http_with_headers(
                &base_url,
                "POST",
                "/v1/mcp",
                Some(trimmed.as_bytes().to_vec()),
                &headers,
            ));

            match resp {
                Ok(resp_bytes) => {
                    if !is_notification && !resp_bytes.is_empty() {
                        writer.write_all(&resp_bytes)?;
                        if !resp_bytes.ends_with(b"\n") {
                            writer.write_all(b"\n")?;
                        }
                        writer.flush()?;
                    }
                }
                Err(err) => {
                    if let Some(id) = req_id {
                        let err_resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32000,
                                "message": format!("Koi daemon at {base_url} is unavailable: {err}")
                            }
                        });
                        writeln!(writer, "{err_resp}")?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    })
    .await??;
    Ok(())
}

async fn fetch_local_http_get(
    base_url: &str,
    path: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    fetch_local_http(base_url, "GET", path, None).await
}

async fn fetch_local_http(
    base_url: &str,
    method: &str,
    path: &str,
    json_body: Option<Vec<u8>>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    fetch_local_http_with_headers(base_url, method, path, json_body, &[]).await
}

fn local_token(url: &str) -> std::io::Result<Option<String>> {
    match std::env::var_os("KOI_DATA_DIR") {
        Some(dir) => http::read_local(std::path::Path::new(&dir), url),
        None => Ok(None),
    }
}

fn operator_client(url: &str) -> std::io::Result<KoiClient> {
    let client = KoiClient::new(url);
    Ok(match local_token(url)? {
        Some(secret) => client.with_token(secret),
        None => client,
    })
}

async fn fetch_local_http_with_headers(
    base_url: &str,
    method: &str,
    path: &str,
    json_body: Option<Vec<u8>>,
    extra_headers: &[(&str, &str)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper_util::rt::TokioIo;

    let stripped = base_url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .ok_or("CLI URL must start with http://")?;
    let stream = tokio::net::TcpStream::connect(stripped).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", stripped);
    if let Some(token) = local_token(base_url)? {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let body_bytes = match json_body {
        Some(b) => {
            builder = builder.header("content-type", "application/json");
            Bytes::from(b)
        }
        None => Bytes::new(),
    };
    let req = builder.body(Full::new(body_bytes))?;
    let resp = sender.send_request(req).await?;
    if !resp.status().is_success() {
        let err_bytes = resp.into_body().collect().await?.to_bytes();
        let err_text = String::from_utf8_lossy(&err_bytes);
        return Err(format!("{method} {path} failed: {err_text}").into());
    }
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok(bytes.to_vec())
}

/// Automatically binds scoped `Role::Workload` HTTP/SSE listeners on local Linux container
/// bridge interfaces (`docker0`, `podman0`, `cni-podman0`) at `operator_addr.port()`, so
/// bridge-mode containers can use `http://host.docker.internal:5641` identically across
/// Windows, macOS, and Linux without LAN exposure or Operator privileges.
fn spawn_container_bridge_coordinator(
    operator_addr: SocketAddr,
    explicit_workload_bind: Option<SocketAddr>,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut active: std::collections::BTreeMap<SocketAddr, http::BoundServer> =
            std::collections::BTreeMap::new();
        let port = operator_addr.port();

        loop {
            let discovered = current_adapter().discover_container_bridges();
            let mut desired: std::collections::BTreeMap<SocketAddr, String> =
                std::collections::BTreeMap::new();
            for (iface, ipv4) in discovered {
                let addr = SocketAddr::new(std::net::IpAddr::V4(ipv4), port);
                if addr == operator_addr || explicit_workload_bind == Some(addr) {
                    continue;
                }
                desired.insert(addr, iface);
            }

            // Shut down listeners whose bridge interface disappeared.
            let stale: Vec<SocketAddr> = active
                .keys()
                .copied()
                .filter(|a| !desired.contains_key(a))
                .collect();
            for addr in stale {
                if let Some(srv) = active.remove(&addr) {
                    srv.shutdown().await;
                }
            }

            // Bind newly discovered container bridge interfaces.
            for (addr, iface) in desired {
                if active.contains_key(&addr) {
                    continue;
                }
                let caller = CallerContext::container_bridge(format!("container-bridge:{iface}"));
                match http::bind_and_serve_with_providers(
                    addr,
                    Arc::clone(&kernel),
                    providers.clone(),
                    caller,
                )
                .await
                {
                    Ok(srv) => {
                        let bound = srv.addr;
                        let iface_fw = iface.clone();
                        match tokio::task::spawn_blocking(move || {
                            current_adapter().ensure_container_bridge_firewall_rule(&iface_fw, port)
                        })
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                tracing::warn!(%error,%iface,"bridge firewall rule not applied")
                            }
                            Err(error) => {
                                tracing::warn!(%error,%iface,"bridge firewall worker failed")
                            }
                        }
                        println!(
                            "  Container bridge (Role::Workload) live on http://{bound} ({iface})"
                        );
                        kernel.record_activity(
                            "workload.bridge_ready",
                            iface,
                            format!("Scoped Role::Workload API listening on http://{bound}"),
                        );
                        active.insert(addr, srv);
                    }
                    Err(err) => {
                        tracing::debug!(%addr, %iface, error = %err, "container bridge bind skipped");
                    }
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
            }
        }

        for (_, srv) in active {
            srv.shutdown().await;
        }
    })
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    #[test]
    fn unmap_requires_a_single_dns_label() {
        for prefix in [
            "ok/other",
            "%2F",
            "../a",
            "a?b",
            "a.b",
            "-bad",
            "bad-",
            "bad space",
        ] {
            assert!(
                Cli::try_parse_from(["koi", "unmap", prefix]).is_err(),
                "{prefix}"
            );
        }
        assert!(Cli::try_parse_from(["koi", "unmap", "foo-1"]).is_ok());
    }

    #[test]
    fn launch_accepts_web_urls_without_shell_or_authority_ambiguity() {
        for url in [
            "javascript:alert(1)",
            "http://host/& calc",
            "https://host/| whoami",
            "https://host/%COMSPEC%",
            "http://host/a b",
            "http://host/'",
            "http://host/\"",
            "http://host/a;b",
            "http://host/<>",
            "http://host/^",
            "http://host/&x",
            "http://host/\n",
            "https://user@host/",
            "https://host:bad/",
            "https://host/%a",
            "http://host/\\share",
            "http://host/\u{60}",
        ] {
            assert!(
                Cli::try_parse_from(["koi", "--url", url, "launch"]).is_err(),
                "{url}"
            );
        }
        for url in [
            "http://127.0.0.1:5641",
            "https://koi.machine.internal/a%20b",
            "http://[::1]:5641/",
        ] {
            assert!(Cli::try_parse_from(["koi", "--url", url, "launch"]).is_ok());
        }
    }
}
