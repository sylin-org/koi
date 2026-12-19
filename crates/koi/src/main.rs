mod admin;
#[cfg(test)]
mod build_version;
pub(crate) mod cli;
mod client;
mod commands;
mod config_file;
mod daemon;
mod dispatch;
mod format;
mod help;
mod infra;
mod platform;
mod welcome;

use std::time::Duration;

use clap::{CommandFactory, FromArgMatches};

use cli::{Cli, Command, Config};
use dispatch::run;
use infra::{extract_help_query, init_logging};

/// Maximum time to wait for orderly shutdown before forcing exit.
pub(crate) const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);

/// Brief pause after cancellation to let in-flight requests complete.
pub(crate) const SHUTDOWN_DRAIN: Duration = Duration::from_millis(500);

/// Hand this binary's build identity (computed by build.rs) to every surface
/// that reports a version. First thing in main, so even the Windows service
/// path reports the right build.
fn record_build_identity() {
    let commit = env!("KOI_BUILD_COMMIT");
    koi_common::build::set(koi_common::build::BuildInfo {
        version: env!("KOI_VERSION").to_string(),
        commit: (!commit.is_empty()).then(|| commit.to_string()),
        dirty: env!("KOI_BUILD_DIRTY") == "true",
        built_at: Some(env!("KOI_BUILT_AT").to_string()),
    });
}

fn main() -> anyhow::Result<()> {
    record_build_identity();

    // ── Windows Service dispatch ────────────────────────────────────
    // Must happen before anything else - the SCM expects the service
    // process to connect to the dispatcher almost immediately.
    #[cfg(windows)]
    {
        // The system step's command line names it; only an administrator
        // can change that line. Checked first: the dispatcher of a service
        // that runs its own process ignores the name it is given, so Koi's
        // service entry must never answer for the step.
        if std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new(platform::windows_system::ENTRY))
        {
            return platform::windows_system::run();
        }
        if platform::windows::try_run_as_service() {
            return Ok(());
        }
    }

    // ── Help query syntax: koi dns add? ─────────────────────────────
    // Intercept before Clap so we can handle "command?" without Clap
    // treating the `?` as an unknown subcommand.
    {
        let raw_args: Vec<String> = std::env::args().skip(1).collect();
        if let Some(cmd_name) = extract_help_query(&raw_args) {
            if let Some(meta) = help::get(&cmd_name) {
                if let Err(e) = help::print_command_detail(meta) {
                    eprintln!("Error: {e}");
                }
            } else {
                eprintln!("Unknown command: {cmd_name}");
                eprintln!("Run koi to see available commands.");
                std::process::exit(1);
            }
            return Ok(());
        }
    }

    // ── Two-phase parse: config-file precedence needs arg sources ──
    // An install run again through the UAC prompt takes its pipe first.
    #[cfg(windows)]
    let args = platform::elevate::adopt_relay(std::env::args_os().collect())?;
    #[cfg(not(windows))]
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let matches = Cli::command().get_matches_from(args);
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };

    // Config inspection resolves its own explicit > active daemon > invocation
    // default precedence. Do this before loading the invoking user's config so
    // an unrelated stale/invalid file cannot hide the installed service fact,
    // and `config init --config <new path>` can create its target.
    if let Some(Command::Config { action }) = &cli.command {
        return config_file::run_action(action, cli.config.as_deref());
    }

    // An interrupted Windows installer may have replaced the config substrate
    // before it was interrupted. Recover its durable transaction from the
    // CLI/environment-selected data root before parsing that possibly invalid
    // file; the regular install path checks again after config precedence is
    // applied for non-default/custom data roots.
    // Only an elevated run can recover; one without rights is carried
    // through the UAC prompt below, and recovers there.
    #[cfg(windows)]
    if matches!(&cli.command, Some(Command::Install { user: false, .. }))
        && platform::elevate::is_elevated()
    {
        let bootstrap_config = Config::from_cli(&cli);
        platform::windows::recover_install_before_config(&bootstrap_config.data_dir)?;
    }

    let config_file_path =
        config_file::discover(cli.config.as_deref()).map_err(|e| anyhow::anyhow!(e))?;

    let mut config = Config::from_cli(&cli);
    if let Some(path) = &config_file_path {
        if let Some(file) = config_file::load(path).map_err(|e| anyhow::anyhow!(e))? {
            config_file::apply(&file, &matches, &mut config);
            tracing::info!(
                path = %path.display(),
                "configuration file applied (CLI > env > file > default)"
            );
        }
    }

    // Initialize logging
    let level = match cli.verbose {
        0 => cli.log_level.as_str(),
        1 => "debug",
        _ => "trace",
    };
    let env_filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    // Hold the non-blocking guards for the lifetime of main so logs flush on exit.
    let _log_guards = init_logging(env_filter, cli.log_file.as_deref())?;

    // ── Trivially synchronous subcommands ────────────────────────────
    if let Some(command) = &cli.command {
        match command {
            Command::Install {
                user,
                machine,
                force,
                join,
                no_firewall,
                operator,
            } => {
                // An invite read from standard input never shows in the
                // process list.
                let join = match join.as_deref() {
                    Some("-") => {
                        let mut line = zeroize::Zeroizing::new(String::new());
                        std::io::stdin().read_line(&mut line)?;
                        Some(zeroize::Zeroizing::new(line.trim().to_owned()))
                    }
                    other => other.map(|s| zeroize::Zeroizing::new(s.to_owned())),
                };
                let scope =
                    platform::install_scope::resolve(*user, *machine, join.is_some(), *force)?;
                let for_user = scope == platform::install_scope::Scope::User;
                // The whole machine, chosen without administrator rights:
                // run again through the system's prompt, not an error.
                if !for_user && !platform::elevate::is_elevated() {
                    return platform::elevate::carry(join.as_deref().map(|j| j.as_str()));
                }
                let firewall = !*no_firewall;
                {
                    #[cfg(windows)]
                    {
                        platform::windows::install(
                            for_user,
                            operator.as_deref(),
                            &config.data_dir,
                            firewall,
                        )?;
                    }
                    #[cfg(target_os = "linux")]
                    {
                        platform::unix::install(for_user, operator.as_deref(), &config.data_dir)?;
                        // Install may shift the whole port run and write it
                        // where the service reads it: open that peer port.
                        let peer_port = if for_user {
                            config.peer_port
                        } else {
                            platform::install_scope::linux::written_peer_port(std::path::Path::new(
                                platform::install_scope::linux::SERVICE_CONFIG,
                            ))
                            .unwrap_or(config.peer_port)
                        };
                        let ports = platform::install_scope::ports_for(
                            peer_port,
                            config.guest_port,
                            (!config.no_dns).then(|| config.dns_config().port),
                        );
                        if !for_user && firewall {
                            platform::install_scope::linux::open(&ports)?;
                        } else if !for_user {
                            println!(
                                "  Firewall: left alone (--no-firewall). If the peer port {} \
                                 is closed, other members cannot call this machine, and its \
                                 status says so; appliances need the guest port {} and DNS",
                                peer_port, config.guest_port
                            );
                        }
                    }
                    #[cfg(target_os = "macos")]
                    {
                        let _ = firewall;
                        platform::macos::install(for_user, operator.as_deref(), &config.data_dir)?;
                    }
                    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                    {
                        let _ = (for_user, firewall);
                        anyhow::bail!("Service install is not supported on this platform.")
                    }
                }
                if let Some(join) = join {
                    let rt = tokio::runtime::Runtime::new()?;
                    return rt.block_on(commands::certmesh::join_after_install(
                        &join,
                        &config.data_dir,
                        cli.json,
                    ));
                }
                return Ok(());
            }
            Command::Uninstall => {
                return {
                    #[cfg(windows)]
                    {
                        platform::windows::uninstall()
                    }
                    #[cfg(target_os = "linux")]
                    {
                        platform::unix::uninstall(&config.data_dir)
                            .and_then(|()| platform::install_scope::linux::close())
                    }
                    #[cfg(target_os = "macos")]
                    {
                        platform::macos::uninstall(&config.data_dir)
                    }
                    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                    {
                        anyhow::bail!("Service uninstall is not supported on this platform.")
                    }
                };
            }
            Command::Version => {
                let build = koi_common::build::info();
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "version": build.version,
                            "commit": build.commit,
                            "dirty": build.dirty,
                            "built_at": build.built_at,
                            "platform": std::env::consts::OS,
                        })
                    );
                } else {
                    println!("koi {}", build.version);
                    println!("{}", build.details());
                }
                return Ok(());
            }
            Command::Launch => {
                let port = cli.port;
                let url = format!("http://localhost:{port}/ui");
                println!("Opening Koi at {url}");
                if let Err(e) = open::that(&url) {
                    eprintln!("Failed to open browser: {e}");
                    eprintln!("Open manually: {url}");
                }
                return Ok(());
            }
            Command::FactoryReset => {
                return commands::factory_reset::run(cli.json, cli.yes, &config.data_dir);
            }
            _ => {} // All other commands go through the runtime
        }
    }

    // ── Everything runs in the runtime ────────────────────────────────
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(run(cli, config))
}
