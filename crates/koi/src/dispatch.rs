//! CLI command dispatch — the async entry point. Routes each subcommand to its handler in
//! `commands::*`, then falls through to `daemon::daemon_mode`. Moved from main.rs (P07 step 6b).

use crate::cli::{
    Cli, Command, Config, DnsSubcommand, DnsTxtSubcommand, HealthSubcommand, McpSubcommand,
    MdnsSubcommand, PondSubcommand, ProxySubcommand, TrustSubcommand, UdpSubcommand,
};
use crate::commands::status::try_daemon_status;
use crate::daemon::daemon_mode;
use crate::infra::print_top_level_help;
use crate::{commands, format, help};

// ── Async entry point ────────────────────────────────────────────────

pub(crate) async fn run(cli: Cli, config: Config) -> anyhow::Result<()> {
    if let Some(command) = &cli.command {
        return match command {
            // `koi config …` is handled synchronously in main before the
            // runtime exists; unreachable here, but keep the match exhaustive.
            Command::Config { .. } => {
                anyhow::bail!("config subcommand is handled in main")
            }
            Command::Status => commands::status::status(&cli),
            Command::Pond(pond_cmd) => match &pond_cmd.command {
                PondSubcommand::Status => commands::pond::status(&cli),
                PondSubcommand::Start => commands::pond::start(&cli),
                PondSubcommand::Stop => commands::pond::stop(&cli),
            },
            Command::Mdns(mdns_cmd) => {
                config.require_capability("mdns")?;
                match &mdns_cmd.command {
                    None => {
                        help::print_category_catalog(help::KoiCategory::Discovery, None)?;
                        Ok(())
                    }
                    Some(MdnsSubcommand::Admin(admin_cmd)) => match &admin_cmd.command {
                        Some(admin) => commands::mdns::admin(admin, &cli),
                        None => {
                            help::print_category_catalog(
                                help::KoiCategory::Discovery,
                                Some(help::KoiScope::Admin),
                            )?;
                            Ok(())
                        }
                    },
                    Some(MdnsSubcommand::Discover { service_type }) => {
                        let mode = commands::detect_mode(&cli)?;
                        commands::mdns::discover(
                            service_type.as_deref(),
                            cli.json,
                            cli.timeout,
                            mode,
                        )
                        .await
                    }
                    Some(MdnsSubcommand::Ping) => commands::mdns::ping(&cli, cli.json).await,
                    Some(MdnsSubcommand::Announce {
                        name,
                        service_type,
                        port,
                        ip,
                        txt,
                    }) => {
                        let mode = commands::detect_mode(&cli)?;
                        commands::mdns::announce(
                            name,
                            service_type,
                            *port,
                            ip.as_deref(),
                            txt,
                            cli.json,
                            cli.timeout,
                            mode,
                        )
                        .await
                    }
                    Some(MdnsSubcommand::Unregister { id }) => {
                        let mode = commands::detect_mode(&cli)?;
                        commands::mdns::unregister(id, cli.json, mode).await
                    }
                    Some(MdnsSubcommand::Resolve { instance }) => {
                        let mode = commands::detect_mode(&cli)?;
                        commands::mdns::resolve(instance, cli.json, mode).await
                    }
                    Some(MdnsSubcommand::Subscribe { service_type }) => {
                        let mode = commands::detect_mode(&cli)?;
                        commands::mdns::subscribe(service_type, cli.json, cli.timeout, mode).await
                    }
                }
            }
            Command::Dns(dns_cmd) => {
                config.require_capability("dns")?;
                let mode = commands::detect_mode(&cli)?;
                match &dns_cmd.command {
                    None => {
                        help::print_category_catalog(help::KoiCategory::Dns, None)?;
                        Ok(())
                    }
                    Some(DnsSubcommand::Serve) => commands::dns::serve(&config, mode).await,
                    Some(DnsSubcommand::Stop) => commands::dns::stop(mode).await,
                    Some(DnsSubcommand::Status) => {
                        commands::dns::status(&config, mode, cli.json).await
                    }
                    Some(DnsSubcommand::Lookup { name, record_type }) => {
                        commands::dns::lookup(name, record_type, mode, cli.json, &config).await
                    }
                    Some(DnsSubcommand::Add { name, ip, ttl }) => {
                        commands::dns::add(name, ip, *ttl, mode, cli.json, &config).await
                    }
                    Some(DnsSubcommand::Remove { name }) => {
                        commands::dns::remove(name, mode, cli.json, &config).await
                    }
                    Some(DnsSubcommand::Txt(txt)) => match &txt.command {
                        DnsTxtSubcommand::Set { name, value } => {
                            commands::dns::txt_set(name, value, mode, cli.json)
                        }
                        DnsTxtSubcommand::Clear { name, value } => {
                            commands::dns::txt_clear(name, value, mode, cli.json)
                        }
                    },
                    Some(DnsSubcommand::List) => commands::dns::list(mode, cli.json, &config).await,
                }
            }
            Command::Health(health_cmd) => {
                config.require_capability("health")?;
                let mode = commands::detect_mode(&cli)?;
                match &health_cmd.command {
                    None => {
                        help::print_category_catalog(help::KoiCategory::Health, None)?;
                        Ok(())
                    }
                    Some(HealthSubcommand::Status) => {
                        commands::health::status(&config, mode, cli.json).await
                    }
                    Some(HealthSubcommand::Watch { interval }) => {
                        commands::health::watch(&config, mode, *interval).await
                    }
                    Some(HealthSubcommand::Add {
                        name,
                        http,
                        tcp,
                        interval,
                        timeout,
                    }) => {
                        commands::health::add(
                            name,
                            http.as_deref(),
                            tcp.as_deref(),
                            *interval,
                            *timeout,
                            mode,
                            cli.json,
                            &config,
                        )
                        .await
                    }
                    Some(HealthSubcommand::Remove { name }) => {
                        commands::health::remove(name, mode, cli.json, &config).await
                    }
                    Some(HealthSubcommand::Log) => {
                        commands::health::log(&config, mode, cli.json).await
                    }
                }
            }
            Command::Proxy(proxy_cmd) => {
                config.require_capability("proxy")?;
                let mode = commands::detect_mode(&cli)?;
                match &proxy_cmd.command {
                    None => {
                        help::print_category_catalog(help::KoiCategory::Proxy, None)?;
                        Ok(())
                    }
                    Some(ProxySubcommand::Add {
                        name,
                        listen,
                        backend,
                        backend_remote,
                    }) => {
                        commands::proxy::add(
                            name,
                            *listen,
                            backend,
                            *backend_remote,
                            mode,
                            cli.json,
                            &config,
                        )
                        .await
                    }
                    Some(ProxySubcommand::Remove { name }) => {
                        commands::proxy::remove(name, mode, cli.json, &config).await
                    }
                    Some(ProxySubcommand::Status) => {
                        commands::proxy::status(mode, cli.json, &config).await
                    }
                    Some(ProxySubcommand::List) => {
                        commands::proxy::list(mode, cli.json, &config).await
                    }
                }
            }
            Command::Udp(udp_cmd) => {
                config.require_capability("udp")?;
                let mode = commands::detect_mode(&cli)?;
                match &udp_cmd.command {
                    None => {
                        help::print_category_catalog(help::KoiCategory::Udp, None)?;
                        Ok(())
                    }
                    Some(UdpSubcommand::Bind {
                        port,
                        addr,
                        lease,
                        allow_remote,
                    }) => {
                        commands::udp::bind(*port, addr, *lease, *allow_remote, mode, cli.json)
                            .await
                    }
                    Some(UdpSubcommand::Unbind { id }) => {
                        commands::udp::unbind(id, mode, cli.json).await
                    }
                    Some(UdpSubcommand::Send { id, dest, payload }) => {
                        commands::udp::send(id, dest, payload, mode, cli.json).await
                    }
                    Some(UdpSubcommand::Status) => commands::udp::status(mode, cli.json).await,
                    Some(UdpSubcommand::Heartbeat { id }) => {
                        commands::udp::heartbeat(id, mode, cli.json).await
                    }
                }
            }
            Command::Trust(trust_cmd) => {
                match &trust_cmd.command {
                    None => {
                        help::print_category_catalog(help::KoiCategory::TrustStore, None)?;
                        Ok(())
                    }
                    Some(command) => {
                        // Trust's durable state and the native platform store have
                        // exactly one owner. A live/explicit daemon is authoritative;
                        // direct access is possible only through explicit standalone.
                        let mode = commands::detect_mode(&cli)?;
                        match command {
                            TrustSubcommand::Install { pem_path } => {
                                commands::trust::install(pem_path, cli.json, &config.data_dir, mode)
                                    .await
                            }
                            TrustSubcommand::List => {
                                commands::trust::list(cli.json, &config.data_dir, mode).await
                            }
                            TrustSubcommand::Remove { name } => {
                                commands::trust::remove(name, cli.json, &config.data_dir, mode)
                                    .await
                            }
                        }
                    }
                }
            }
            Command::Mcp(mcp_cmd) => match &mcp_cmd.command {
                None => {
                    help::print_category_catalog(help::KoiCategory::Mcp, None)?;
                    Ok(())
                }
                Some(McpSubcommand::Serve) => commands::mcp::serve(&cli).await,
            },
            Command::Token(token_cmd) => commands::token::run(token_cmd, cli.json),
            Command::Certmesh(certmesh_cmd) => {
                config.require_capability("certmesh")?;
                // Boxed: its future is large.
                Box::pin(commands::certmesh::run(
                    &certmesh_cmd.command,
                    &config.data_dir,
                    cli.json,
                ))
                .await
            }
            // Install, Uninstall, Version, Launch, FactoryReset handled before runtime
            Command::Install { .. }
            | Command::Uninstall
            | Command::Version
            | Command::Launch
            | Command::FactoryReset => Ok(()),
        };
    }

    // ── No subcommand provided ─────────────────────────────────────

    // Explicit daemon request: start services
    if cli.daemon {
        return daemon_mode(config).await;
    }

    // Started from its file (no terminal of its own, ADR-049): open the Koi
    // already running, or run as this user.
    #[cfg(windows)]
    if crate::platform::windows::started_from_its_file() {
        if try_daemon_status(&cli)?.is_some() {
            let url = format!("http://localhost:{}/ui", cli.port);
            if open::that(&url).is_err() {
                eprintln!("Koi is running. Open {url}");
            }
            return Ok(());
        }
        return daemon_mode(config).await;
    }

    // Show daemon status if a healthy daemon is reachable; otherwise, on the
    // first-run path (no daemon, interactive), point the user at the three
    // getting-started steps before the full catalog.
    if let Some(status_json) = try_daemon_status(&cli)? {
        let human = format::unified_status(&status_json)?;
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&status_json)?);
        } else {
            print!("{human}");
        }
    } else if !cli.json {
        println!("{}", format::first_run_hint());
    }

    // Always show available commands/help for discoverability
    let api_endpoint = cli.endpoint.clone().unwrap_or_else(|| {
        koi_client::local_daemon_access()
            .map(|access| access.endpoint)
            .unwrap_or_else(|_| "http://localhost:5641".to_string())
    });
    print_top_level_help(&api_endpoint);
    Ok(())
}
