#![forbid(unsafe_code)]

mod config;
use clap::Parser;
use koi_k8s::{K8sBridge, K8sBridgeConfig};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "koi-k8s",
    version,
    about = "Thin stateless Kubernetes Service/EndpointSlice bridge for Koi"
)]
struct Args {
    /// Kubernetes API base URL (e.g. `kubectl proxy` or cluster endpoint)
    #[arg(long, env = "KOI_K8S_URL")]
    k8s_url: Option<String>,

    /// Trusted kubeconfig with a bearer-token current context.
    #[arg(long, env = "KUBECONFIG")]
    kubeconfig: Option<PathBuf>,

    /// Kubernetes PEM roots for an explicit HTTPS API.
    #[arg(long, env = "KOI_K8S_CA")]
    k8s_ca: Option<PathBuf>,

    /// PEM trust bundle for an HTTPS Koi daemon.
    #[arg(long, env = "KOI_CA")]
    koi_ca: Option<PathBuf>,

    /// Operator credential for Koi only.
    #[arg(long, env = "KOI_TOKEN", hide_env_values = true)]
    koi_token: Option<String>,

    /// Koi daemon HTTP API base URL
    #[arg(long, env = "KOI_URL", default_value = "http://127.0.0.1:5641")]
    koi_url: String,

    /// Optional Kubernetes Bearer token
    #[arg(long, env = "KOI_K8S_TOKEN", hide_env_values = true)]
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
async fn main() -> config::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let interval_secs = args.interval_secs.max(1);
    // Never attach implicit pod or kubeconfig credentials to a URL override.
    let conn = if let Some(url) = args.k8s_url {
        config::Connection {
            url,
            ca: args.k8s_ca.map(std::fs::read).transpose()?,
            token: args.token,
            ..Default::default()
        }
    } else if args.token.is_some() || args.k8s_ca.is_some() {
        return Err("set --k8s-url explicitly with --token or --k8s-ca".into());
    } else if let Some(file) = args.kubeconfig {
        config::from_file(&file)?
    } else if let Ok(host) = std::env::var("KUBERNETES_SERVICE_HOST") {
        let port = std::env::var("KUBERNETES_SERVICE_PORT_HTTPS")
            .unwrap_or_else(|_| "443".into())
            .parse()?;
        config::in_cluster(
            Path::new("/var/run/secrets/kubernetes.io/serviceaccount"),
            &host,
            port,
        )?
    } else {
        config::Connection {
            url: "http://127.0.0.1:8001".into(),
            ..Default::default()
        }
    };
    config::validate(
        &conn.url,
        conn.ca.is_some(),
        conn.token.is_some() || conn.token_file.is_some(),
    )?;
    config::validate(
        &args.koi_url,
        args.koi_ca.is_some(),
        args.koi_token.is_some(),
    )?;
    let config = K8sBridgeConfig {
        k8s_api_url: conn.url,
        bearer_token: conn.token,
        namespace: args.namespace.or(conn.namespace),
        cluster_name: args.cluster,
        koi_url: args.koi_url,
        poll_interval: Duration::from_secs(interval_secs),
    };

    let mut bridge = K8sBridge::new(config);
    if let Some(ca) = conn.ca {
        bridge = bridge.with_k8s_ca_pem(&ca)?;
    }
    if let Some(file) = conn.token_file {
        bridge = bridge.with_token_file(file);
    }
    if let Some(ca) = args.koi_ca {
        bridge = bridge.with_koi_ca_pem(&std::fs::read(ca)?)?;
    }
    if let Some(token) = args.koi_token {
        bridge = bridge.with_koi_token(token);
    }
    tracing::info!(
        owner = %bridge.owner(),
        k8s_url = %bridge.config().k8s_api_url,
        koi_url = %bridge.config().koi_url,
        interval_secs,
        "starting koi-k8s bridge"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::spawn(async move {
        #[cfg(unix)]
        tokio::select! {
            _=terminate.recv()=>{},
            _=tokio::signal::ctrl_c()=>{},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutdown signal received");
        let _ = shutdown_tx.send(true);
    });
    bridge.run_loop(shutdown_rx).await;
    Ok(())
}
