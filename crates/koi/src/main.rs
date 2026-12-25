use clap::Parser;
use koi::surfaces::cli::{self, Cli};

#[tokio::main]
async fn main() {
    koi::platform::harden_process_memory();
    let args = Cli::parse();
    koi::surfaces::logging::init_tracing(args.log_format);
    if let Err(err) = cli::run(args).await {
        eprintln!("koi: {err}");
        std::process::exit(1);
    }
}
