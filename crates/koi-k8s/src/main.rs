#![forbid(unsafe_code)]

use clap::Parser;
use koi_k8s::{K8sBridge, K8sBridgeConfig};
use std::time::Duration;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "koi-k8s",
    about = "Thin stateless Kubernetes Service/EndpointSlice bridge for Koi"
)]
struct Args {
    /// Kubernetes API base URL (e.g. `kubectl proxy` or cluster endpoint)
    #[arg(long, env = "KOI_K8S_URL", default_value = "http://127.0.0.1:8001")]
    k8s_url: String,

    /// Koi daemon HTTP API base URL
    #[arg(long, env = "KOI_URL", default_value = "http://127.0.0.1:5641")]
    koi_url: String,

    /// Optional Kubernetes Bearer token
    #[arg(long, env = "KOI_K8S_TOKEN")]
    token: Option<String>,

    /// Optional Kubernetes namespace to watch (defaults to all namespaces)
    #[arg(long, env = "KOI_K8S_NAMESPACE")]
    namespace: Option<String>,

    /// Logical cluster name used in Koi owner (`k8s:<cluster>`) and host fields
    #[arg(long, env = "KOI_K8S_CLUSTER", default_value = "homelab")]
    cluster: String,

    /// Reconciliation polling interval in seconds
    #[arg(long, env = "KOI_K8S_INTERVAL_SECS", default_value_t = 5)]
    interval_secs: u64,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let interval_secs = args.interval_secs.max(1);
    let config = K8sBridgeConfig {
        k8s_api_url: args.k8s_url,
        bearer_token: args.token,
        namespace: args.namespace,
        cluster_name: args.cluster,
        koi_url: args.koi_url,
        poll_interval: Duration::from_secs(interval_secs),
    };

    let bridge = K8sBridge::new(config);
    tracing::info!(
        owner = %bridge.owner(),
        k8s_url = %bridge.config().k8s_api_url,
        koi_url = %bridge.config().koi_url,
        interval_secs,
        "starting koi-k8s bridge"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("shutdown signal received");
            let _ = shutdown_tx.send(true);
        }
    });

    bridge.run_loop(shutdown_rx).await;
}
