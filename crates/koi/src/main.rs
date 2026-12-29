use clap::Parser;
use koi::surfaces::cli::{self, Cli};

const MAIN_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() {
    koi::platform::harden_process_memory();
    let exit_code = std::thread::Builder::new()
        .name("koi-main".into())
        .stack_size(MAIN_STACK_BYTES)
        .spawn(|| {
            // Command construction also needs the larger stack on Windows debug builds.
            let args = Cli::parse();
            koi::surfaces::logging::init_tracing(args.log_format);
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(MAIN_STACK_BYTES)
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("koi: failed to start runtime: {err}");
                    return 1;
                }
            };
            if let Err(err) = runtime.block_on(Box::pin(cli::run(args))) {
                eprintln!("koi: {err}");
                return 1;
            }
            0
        })
        .map(|handle| handle.join().unwrap_or(1))
        .unwrap_or_else(|err| {
            eprintln!("koi: failed to start main thread: {err}");
            1
        });
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
