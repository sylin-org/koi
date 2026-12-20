use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use crate::surfaces::http;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use koi_wire::{DEFAULT_HTTP_ADDR, KoiClient, QueryOutput, QueryRequest, Source};
use std::net::SocketAddr;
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
        /// Loopback address to bind the management HTTP/SSE API.
        #[arg(long, default_value = DEFAULT_HTTP_ADDR)]
        bind: SocketAddr,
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
        Command::Serve { bind } => {
            let kernel = Kernel::new();
            let server =
                http::bind_and_serve(bind, kernel.clone(), CallerContext::local_operator()).await?;
            println!("Koi listening on http://{}", server.addr);

            let tick_kernel = kernel.clone();
            let tick_task = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    tick_kernel.tick();
                }
            });

            tokio::signal::ctrl_c().await?;
            tick_task.abort();
            server.shutdown().await;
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
    }
    Ok(())
}
