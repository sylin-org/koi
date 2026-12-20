use crate::certmesh::CertmeshNode;
use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use crate::kernel::persist::StateDir;
use crate::network::NetworkRuntime;
use crate::platform::install::{InstallScope, TargetOs, plan_install};
use crate::surfaces::http::{self, HttpProviders};
use crate::surfaces::https::HttpsPondHandle;
use crate::surfaces::mcp;
use crate::workloads::{OciConfig, OciEndpoint, OciWatcher};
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
    about = "Local-network daemon for discovery, naming, readiness, UDP bridging, and private-space trust"
)]
pub struct Cli {
    /// Koi daemon HTTP endpoint for client commands.
    #[arg(long, env = "KOI_URL", default_value = "http://127.0.0.1:5641")]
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
        /// Optional bind address for Koi's cooperative local DNS server (e.g. 127.0.0.1:5354).
        #[arg(long)]
        dns_bind: Option<SocketAddr>,
        /// Local DNS zone suffix (defaults to `koi.internal`).
        #[arg(long)]
        dns_zone: Option<String>,
        /// Optional durable state directory (for DNS records, saved views, and Certmesh journal).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Disable ambient mDNS multicast discovery and announcement.
        #[arg(long, default_value_t = false)]
        no_mdns: bool,
        /// Disable automatic Docker/Podman OCI workload discovery.
        #[arg(long, default_value_t = false)]
        no_oci: bool,
    },
    /// Preview progressive ADR-049 service installation (per-user by default, or whole-machine).
    Install {
        /// Plan a whole-machine installation (adds Certmesh, port-53 DNS, and elevated root step).
        #[arg(long, default_value_t = false)]
        machine: bool,
    },
    /// Show daemon status and fact-table counts.
    Status,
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
    /// Explain the causal state of a service, endpoint, or machine.
    Explain { target: String },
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
            peer_bind,
            pond_bind,
            tls_bind,
            dns_bind,
            dns_zone,
            data_dir,
            no_mdns,
            no_oci,
        } => {
            let kernel = Kernel::new();
            let host_name = std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "local-host".into());

            let state_dir = match data_dir {
                Some(path) => {
                    let dir = Arc::new(StateDir::open(path)?);
                    kernel.attach_state_dir(Arc::clone(&dir))?;
                    Some(dir)
                }
                None => None,
            };

            let network =
                NetworkRuntime::start(Arc::clone(&kernel), dns_bind, dns_zone, !no_mdns).await;
            if let Some(dir) = &state_dir {
                network.dns_zone.attach_state_dir(Arc::clone(dir))?;
            }
            let certmesh_node = CertmeshNode::start(
                peer_bind,
                host_name.clone(),
                Arc::clone(&kernel),
                state_dir.clone(),
            )?;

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

            let https_pond = HttpsPondHandle::new();
            let providers = HttpProviders {
                dns_zone: Some(Arc::clone(&network.dns_zone)),
                udp: Some(Arc::clone(&network.udp)),
                certmesh: None,
                certmesh_node: Some(Arc::clone(&certmesh_node)),
                https_pond: Some(Arc::clone(&https_pond)),
            };
            let server = http::bind_and_serve_with_providers(
                bind,
                Arc::clone(&kernel),
                providers.clone(),
                CallerContext::local_operator(),
            )
            .await?;
            println!("Koi listening on http://{}/ui", server.addr);
            println!("  Certmesh ML-DSA-65 peer port on {}", certmesh_node.peer_addr());

            let pond_server = match (pond_bind, tls_bind) {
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
            };

            let upstream_pond_addr = pond_server.as_ref().map(|p| normalize_loopback(p.addr));
            https_pond.arm(
                tls_bind,
                upstream_pond_addr,
                Arc::clone(&certmesh_node),
                Arc::clone(&network.dns_zone),
                Arc::clone(&kernel),
            );
            if let Some(addr) = tls_bind {
                println!(
                    "  TLS 1.3 Pond front-door armed on {addr} (serves https://koi.<machine>.<suffix>/koi/ui when Certmesh is active)"
                );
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

            tokio::signal::ctrl_c().await?;
            tick_task.abort();
            https_pond.shutdown().await;
            if let Some(pond) = pond_server {
                pond.shutdown().await;
            }
            server.shutdown().await;
            certmesh_node.shutdown().await;
            for watcher in oci_watchers {
                watcher.shutdown().await;
            }
            network.shutdown().await;
        }
        Command::Install { machine } => {
            let scope = if machine {
                InstallScope::Machine
            } else {
                InstallScope::User
            };
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "koi".into());
            let plan = plan_install(scope, TargetOs::current(), &exe);
            println!("Koi install plan ({:?} on {:?})", plan.scope, plan.os);
            println!("  Service:          {}", plan.service_name);
            println!("  Binary:           {}", plan.binary_path);
            println!("  Data dir:         {}", plan.data_dir);
            println!("  Certmesh enabled: {}", plan.certmesh_enabled);
            println!("  Elevation needed: {}", plan.requires_elevation);
            for note in &plan.notes {
                println!("  Note: {note}");
            }
            println!("\n--- Service definition preview ---\n{}", plan.unit_or_task_preview);
        }
        Command::Status => {
            let client = KoiClient::new(cli.url);
            let status = client.status().await?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::Ask { source, output } => {
            let client = KoiClient::new(cli.url);
            let req = QueryRequest {
                source: source.into(),
                output: output.into(),
                query: Default::default(),
            };
            let answer = client.ask(&req).await?;
            println!("{}", serde_json::to_string_pretty(&answer)?);
        }
        Command::Watch { source, output } => {
            let client = KoiClient::new(cli.url);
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
        Command::Explain { target } => {
            let client = KoiClient::new(cli.url);
            let explanation = client.explain(&target).await?;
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
        Command::DnsPut {
            name,
            rtype,
            value,
            ttl,
        } => {
            let client = KoiClient::new(cli.url);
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
            let client = KoiClient::new(cli.url);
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
            let kernel = Kernel::new();
            let caller = match scope {
                Some(s) => CallerContext::scoped_reader("mcp-stdio", s),
                None => CallerContext {
                    principal: "mcp-stdio".into(),
                    role: crate::kernel::grant::Role::AgentRead,
                    network_scope: None,
                    allowed_owner_prefix: None,
                },
            };
            mcp::serve_stdio(kernel, caller).await?;
        }
    }
    Ok(())
}

fn normalize_loopback(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => {
            SocketAddr::from(([127, 0, 0, 1], addr.port()))
        }
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, addr.port()))
        }
        _ => addr,
    }
}
