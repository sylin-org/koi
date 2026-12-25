use clap::Parser;
use koi::surfaces::cli::{self, Cli};

#[tokio::main]
async fn main() {
    koi::platform::harden_process_memory();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Cli::parse();
    if let Err(err) = cli::run(args).await {
        eprintln!("koi: {err}");
        std::process::exit(1);
    }
}
