//! Daemon mode — constructs the daemon via koi-compose (`build_cores`), spawns the serving
//! stack via koi-serve (`serve`), writes the breadcrumb, and runs the ordered shutdown.
//! Moved from main.rs (P07 step 6b).

use anyhow::Context as _;
use tokio_util::sync::CancellationToken;

use crate::cli::Config;
use crate::infra::{resolve_http_bind_ip, shutdown_signal, startup_diagnostics};
use crate::platform;

// ── Daemon mode ──────────────────────────────────────────────────────

pub(crate) async fn daemon_mode(config: Config) -> anyhow::Result<()> {
    koi_config::dirs::prepare_data_root(&config.data_dir, koi_crypto::private::LOCAL)
        .context("preparing the configured daemon data root")?;
    let host = koi_compose::host::HostIdentity::observe()
        .context("observing the machine identity for this Koi composition")?;

    // Resolve the HTTP bind address up front so startup logs and the breadcrumb
    // agree with what the adapter actually binds. Only meaningful when HTTP is on.
    let http_bind_ip = if config.no_http {
        None
    } else {
        Some(resolve_http_bind_ip(&config.http_bind)?)
    };
    startup_diagnostics(&config, http_bind_ip, &host);

    let webhook_sinks = config.webhook_sinks()?;

    // Generate a Daemon Access Token (DAT) for authenticating mutation requests
    let dat_token = crate::infra::mint_dat();

    let local_operator = platform::daemon_local_operator(&config.data_dir)?;

    let cancel = CancellationToken::new();
    let started_at = std::time::Instant::now();

    // ── Build all domain cores + bridges + domain background tasks ──
    // The construction graph and the orchestrator live in
    // koi-compose so the Windows service constructs the identical daemon (P07).
    let cores = koi_compose::cores::build_cores(
        &koi_compose::cores::CoreSpec {
            no_mdns: config.no_mdns,
            no_dns: config.no_dns,
            no_health: config.no_health,
            no_proxy: config.no_proxy,
            no_udp: config.no_udp,
            no_runtime: config.no_runtime,
            no_certmesh: config.no_certmesh,
            peer_listen: config.peer_listen(),
            acme_listen: config.acme_listen(),
            guest_listen: config.guest_listen(),
            account: koi_crypto::private::process_account(),
            data_dir: Some(config.data_dir.clone()),
            dns_config: config.dns_config(),
            runtime: config.runtime.clone(),
            http_port: config.http_port,
            runtime_scope: std::env::var("KOI_SCOPE").ok().filter(|s| !s.is_empty()),
            // Linux's machine service: the root step's answer to each
            // stage. A Koi run by hand starts no Certmesh, so asks nothing.
            #[cfg(target_os = "linux")]
            system_step: Some(crate::commands::certmesh::root_step_answer),
            #[cfg(not(target_os = "linux"))]
            system_step: None,
        },
        &host,
        &cancel,
    )
    .await
    .context("constructing Koi domain graph")?;

    // ── Serving stack (shared verbatim with the Windows service via koi-serve) ──
    // Dashboard + event forwarder, the mDNS browser, the HTTP adapter, the IPC adapter,
    // and the _http/_mcp self-announce — one call so the two boot paths
    // cannot drift. The daemon always serves the dashboard.
    let serving = match koi_serve::serve(
        &cores,
        started_at,
        koi_serve::ServeConfig {
            host: host.clone(),
            bind_ip: http_bind_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            http_port: config.http_port,
            no_http: config.no_http,
            no_ipc: config.no_ipc,
            no_mcp_http: config.no_mcp_http,
            pipe_path: config.pipe_path.clone(),
            local_operator,
            data_root: config.data_dir.clone(),
            config_path: config.config_path.clone(),
            dns_zone: config.dns_zone.clone(),
            announce_http: config.announce_http,
            mode: "daemon",
            dat_token: dat_token.clone(),
            webhooks: webhook_sinks,
        },
        &cancel,
    )
    .await
    {
        Ok(ready) => ready,
        Err(error) => {
            koi_compose::cores::ordered_shutdown(
                &cancel,
                &cores,
                crate::SHUTDOWN_TIMEOUT,
                crate::SHUTDOWN_DRAIN,
            )
            .await;
            return Err(error.context("starting Koi serving stack"));
        }
    };

    // A breadcrumb is a publication of an acquired resource, never a startup intention.
    if let Some(endpoint) = &serving.local_endpoint {
        if let Err(error) = koi_config::breadcrumb::write_breadcrumb(
            endpoint,
            &dat_token,
            koi_crypto::private::LOCAL,
        ) {
            koi_compose::cores::ordered_shutdown(
                &cancel,
                &cores,
                crate::SHUTDOWN_TIMEOUT,
                crate::SHUTDOWN_DRAIN,
            )
            .await;
            return Err(error).context("publishing the local daemon ownership breadcrumb");
        }
    }

    if let Err(error) = platform::register_service() {
        koi_compose::cores::ordered_shutdown(
            &cancel,
            &cores,
            crate::SHUTDOWN_TIMEOUT,
            crate::SHUTDOWN_DRAIN,
        )
        .await;
        if serving.local_endpoint.is_some() {
            koi_config::breadcrumb::delete_breadcrumb()
                .context("rolling back the local daemon ownership breadcrumb")?;
        }
        return Err(error).context("publishing daemon readiness to the service manager");
    }

    tracing::info!("Ready.");

    // ── L0 welcome (ADR-031): exactly three lines, once per data root ──
    {
        let zone = &config.dns_zone;
        let lan_name = format!("{}.{zone}", host.hostname());
        let dashboard = serving.local_endpoint.as_ref().map_or_else(
            || "disabled (--no-http)".to_string(),
            |endpoint| format!("{endpoint}/ui"),
        );
        let next = "koi status";
        crate::welcome::emit_once(&config.data_dir, &lan_name, &dashboard, next);
    }

    // Wait for shutdown signal
    shutdown_signal(cancel.clone()).await;
    tracing::info!("Shutting down...");

    // Ordered shutdown with hard timeout (shared with the Windows service via koi-compose).
    koi_compose::cores::ordered_shutdown(
        &cancel,
        &cores,
        crate::SHUTDOWN_TIMEOUT,
        crate::SHUTDOWN_DRAIN,
    )
    .await;

    koi_config::breadcrumb::delete_breadcrumb()
        .context("removing the local daemon ownership breadcrumb")?;

    Ok(())
}
