mod approval;
mod args;
mod cert_sync;
mod companion;
mod env;
mod space;
pub use args::*;
mod bridge;
mod doctor;
mod federated;
mod find;
mod run;
mod serve;
mod ssh_config;
pub mod tunnel;
use bridge::spawn_container_bridge_coordinator;
mod mcp_proxy;
use super::normalize_loopback;
use crate::certmesh::CertmeshNode;
use crate::kernel::Kernel;
use crate::kernel::grant::CallerContext;
use crate::kernel::persist::StateDir;
use crate::network::NetworkRuntime;
use crate::platform::install::InstallScope;
use crate::platform::network_posture::OnboardingMode;
use crate::platform::{
    self, TrustScope, apply_install, apply_uninstall, current_adapter, is_process_elevated,
};
use crate::surfaces::http::{self, HttpProviders};
use crate::surfaces::https::{
    HttpsInfoResponse, HttpsPondHandle, IngressRouteSpec, SystemTrustConfig,
};
use crate::workloads::{OciConfig, OciEndpoint, OciWatcher};
use clap::builder::TypedValueParser;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use koi_wire::{
    DEFAULT_HTTP_ADDR, DnsRecordSpec, KoiClient, QueryOutput, QueryRequest, Source,
    UdpListenRequest,
};
use mcp_proxy::serve_mcp_stdio_proxy;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command.unwrap_or(Command::Status) {
        Command::Family(action) => Box::pin(run_family(&cli.url, action)).await?,
        Command::Legacy(old) => Box::pin(run_family(&cli.url, old.into())).await?,
        Command::Run(options) => {
            let code = Box::pin(run::execute(&cli.url, options)).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Command::Call(options) => Box::pin(tunnel::call(&cli.url, options)).await?,
        Command::Tunnel { target, listen } => {
            Box::pin(tunnel::listen(&cli.url, &target, listen)).await?
        }
        Command::Logs {
            tail,
            follow,
            data_dir,
        } => {
            let dir = data_dir
                .or_else(log_directory)
                .ok_or("no daemon log found, specify --data-dir")?;
            crate::surfaces::logging::logs(&dir, tail, follow).await?;
        }
        Command::Env {
            format,
            resolve,
            svid,
            aud,
        } => Box::pin(env::emit(&cli.url, format, resolve, svid, aud)).await?,
        cmd @ Command::Serve { .. } => Box::pin(serve::run(cmd)).await?,
        Command::Install {
            machine,
            user: _,
            apply,
            relaxed,
            seal_keys,
            require_token,
            hardened,
            service_user,
        } => {
            let scope = if machine {
                InstallScope::Machine
            } else {
                InstallScope::User
            };
            let adapter = current_adapter();
            if adapter.id() == "linux-guix"
                && (apply || !machine || require_token || hardened || seal_keys || relaxed)
            {
                return Err(platform::linux::GUIX_INSTALL.into());
            }
            let mut plan = adapter.plan_install(scope, relaxed);
            let exe_path = std::env::current_exe()?;
            if machine
                && adapter.id() == "linux-default"
                && exe_path == std::path::Path::new("/usr/bin/koi")
            {
                plan.notes.push("Package-managed executable. Restart koi.service after package upgrades. Uninstall the service before removing the package.".into());
            }
            if machine && adapter.id() == "linux-default" {
                platform::linux::check_package_owner(&exe_path)?;
            }
            #[cfg(target_os = "linux")]
            if machine
                && matches!(adapter.id(), "linux-default" | "linux-immutable")
                && !std::path::Path::new("/run/systemd/system").is_dir()
                && apply
            {
                return Err(
                    "systemd is unavailable. Use the native service configuration for this host."
                        .into(),
                );
            }
            let seal_keys = seal_keys || hardened;
            let require_token = require_token
                || hardened
                || (machine
                    && is_process_elevated()
                    && platform::profile::enabled(std::path::Path::new(&plan.data_dir))?);
            if require_token {
                platform::profile::preview(&mut plan)?;
            }
            if seal_keys {
                plan.notes
                    .push(platform::seal::install_note(adapter.id())?.into());
                if plan.os == platform::install::TargetOs::Linux {
                    plan.unit_or_task_preview =
                        platform::linux::sealed_unit(&plan.unit_or_task_preview, &plan.data_dir);
                }
            }
            if let Some(svc_user) = service_user.as_deref() {
                if plan.os != platform::install::TargetOs::Linux {
                    return Err(
                        "`--service-user` is currently supported on Linux systemd machine installs"
                            .into(),
                    );
                }
                plan.unit_or_task_preview = platform::linux::unprivileged_service_unit(
                    &plan.unit_or_task_preview,
                    svc_user,
                )?;
                plan.notes.push(format!(
                    "Unprivileged systemd unit runs as `{svc_user}` with CAP_NET_BIND_SERVICE and `--no-auto-system-trust`. Create the system user (`useradd --system --no-create-home --shell /usr/sbin/nologin {svc_user}`), chown `{}` to `{svc_user}:{svc_user}`, and run `sudo koi trust-web-root` once after founding/joining a space.",
                    plan.data_dir
                ));
                if apply {
                    return Err(
                        "Preview the unprivileged `--service-user` unit above, create the dedicated system account, and install the rendered unit to `/etc/systemd/system/koi.service`."
                            .into(),
                    );
                }
            }
            if apply {
                if seal_keys || require_token {
                    if !machine || !is_process_elevated() {
                        return Err(
                            "protected installation requires an elevated machine install".into(),
                        );
                    }
                    #[cfg(windows)]
                    platform::windows::protect_machine_state()?;
                    #[cfg(target_os = "linux")]
                    platform::linux::prepare_machine_state(std::path::Path::new(&plan.data_dir))?;
                    let dir = StateDir::open(&plan.data_dir)?;
                    if seal_keys {
                        platform::seal::provision(dir.root(), || {
                            CertmeshNode::check_unsealed(&dir)
                        })?;
                    }
                    if require_token {
                        platform::profile::persist(dir.root())?;
                    }
                }
                let report = apply_install(adapter, scope, &exe_path, relaxed)?;
                println!(
                    "Koi installed ({:?} on {:?} via `{}`) — service `{}`",
                    report.scope, report.os, report.adapter_id, report.service_name
                );
                println!("  Adapter:  {}", adapter.summary());
                println!("  Binary:   {}", report.installed_binary);
                println!("  Data dir: {}", report.data_dir);
                if require_token {
                    println!(
                        "  Operator token required. Use an elevated CLI with KOI_DATA_DIR set to the data directory. Review optional authenticator enrollment in the security guide."
                    );
                }
                for step in &report.steps {
                    println!("  [OK] {step}");
                }
            } else {
                println!("Koi install plan ({:?} on {:?})", plan.scope, plan.os);
                println!(
                    "  Adapter:          {} ({})",
                    plan.adapter_id,
                    adapter.summary()
                );
                println!("  Service:          {}", plan.service_name);
                println!("  Binary:           {}", plan.binary_path);
                println!("  Data dir:         {}", plan.data_dir);
                println!("  Certmesh enabled: {}", plan.certmesh_enabled);
                println!("  Elevation needed: {}", plan.requires_elevation);
                for note in &plan.notes {
                    println!("  Note: {note}");
                }
                println!(
                    "\n--- Service definition preview ---\n{}",
                    plan.unit_or_task_preview
                );
                println!(
                    "\nPass `--apply` to execute this installation (e.g. `koi install{}{}{}{} --apply`).",
                    if machine { " --machine" } else { "" },
                    if seal_keys { " --seal-keys" } else { "" },
                    if require_token {
                        " --require-token"
                    } else {
                        ""
                    },
                    if relaxed { " --relaxed" } else { "" }
                );
            }
        }
        Command::Uninstall {
            machine,
            user: _,
            apply,
            suffix,
        } => {
            let scope = if machine {
                InstallScope::Machine
            } else {
                InstallScope::User
            };
            if current_adapter().id() == "linux-guix" {
                return Err("Remove the koi package and Shepherd service from the Guix operating-system configuration and reconfigure. Keep the state directory for recovery.".into());
            }
            let suffix = if machine && suffix.is_none() {
                fetch_local_http_get(&cli.url, "/v1/certmesh/https-info")
                    .await
                    .ok()
                    .and_then(|b| serde_json::from_slice::<HttpsInfoResponse>(&b).ok())
                    .and_then(|i| i.suffix)
                    .or_else(|| {
                        eprintln!(
                            "No active suffix reported. For offline trust cleanup specify --suffix."
                        );
                        None
                    })
            } else {
                suffix
            };
            if !apply {
                println!(
                    "Dry-run uninstall ({scope:?}): pass `--apply` to stop/remove the service{}.",
                    suffix
                        .as_ref()
                        .map(|s| format!(" and clean OS Web Root CA + split-DNS for `.{s}`"))
                        .unwrap_or_default()
                );
            } else {
                let steps = apply_uninstall(current_adapter(), scope, suffix.as_deref())?;
                println!("Koi uninstalled ({scope:?}):");
                for step in steps {
                    println!("  [OK] {step}");
                }
            }
        }
        Command::Map {
            prefix,
            upstream,
            path,
            loopback_only,
        } => {
            let spec = IngressRouteSpec {
                prefix,
                upstream,
                path,
                loopback_only,
            };
            let body = serde_json::to_vec(&spec)?;
            let resp = fetch_local_http(&cli.url, "PUT", "/v1/routes", Some(body)).await?;
            let val: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Unmap { prefix } => {
            let path = format!("/v1/routes/{prefix}");
            let resp = fetch_local_http(&cli.url, "DELETE", &path, None).await?;
            let val: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Routes => {
            let resp = fetch_local_http_get(&cli.url, "/v1/routes").await?;
            let val: serde_json::Value = serde_json::from_slice(&resp)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Status => {
            let client = operator_client(&cli.url)?;
            let status = client.status().await?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::Doctor { json, fix } => {
            doctor::run(&cli.url, json, fix).await?;
        }
        Command::Find {
            query,
            kind,
            limit,
            json,
        } => {
            find::run_find(
                &cli.url,
                query.as_deref(),
                kind.as_str(),
                limit.clamp(1, 100),
                json,
            )
            .await?;
        }
        Command::Peer { action } => match action {
            PeerAction::Add { addr } => {
                let sock: SocketAddr = if let Ok(s) = addr.parse::<SocketAddr>() {
                    s
                } else if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
                    SocketAddr::new(ip, 5642)
                } else {
                    return Err(format!(
                        "invalid peer address `{addr}` (expected IP or IP:PORT, e.g. `10.8.0.5:5642`)"
                    )
                    .into());
                };
                let body = serde_json::to_vec(&serde_json::json!({ "peer_addr": sock }))?;
                let resp =
                    fetch_local_http(&cli.url, "POST", "/v1/certmesh/sync", Some(body)).await?;
                let val: serde_json::Value = serde_json::from_slice(&resp)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        },
        Command::Launch => {
            let fallback = format!("{}/ui", cli.url.trim_end_matches('/'));
            let target = match fetch_local_http_get(&cli.url, "/v1/certmesh/https-info").await {
                Ok(bytes) => serde_json::from_slice::<HttpsInfoResponse>(&bytes)
                    .ok()
                    .and_then(|info| resolve_trusted_https_ui_url(&info))
                    .unwrap_or(fallback),
                Err(_) => fallback,
            };
            println!("Opening {target}");
            open_in_browser(&target)?;
        }
        Command::Recover {
            words_file,
            rotate_recovery,
            json,
        } => {
            Box::pin(space::run(
                operator_client(&cli.url)?,
                space::Action::Recover {
                    words_file,
                    rotate_recovery,
                },
                json,
            ))
            .await?
        }
        Command::Space { json, action } => {
            Box::pin(space::run(operator_client(&cli.url)?, action, json)).await?
        }
        Command::Ask {
            json,
            mesh,
            source,
            output,
            format,
            query,
        } => {
            let format = if json { Some(CliFormat::Json) } else { format };
            let req = shell_request(source, output, &query)?;
            if mesh {
                return Box::pin(federated::ask(&cli.url, req, format)).await;
            }
            let answer = operator_client(&cli.url)?.ask(&req).await?;
            print_answer(&req, answer, format, false)?;
        }
        Command::Watch {
            source,
            output,
            format,
            query,
        } => {
            if matches!(format, Some(CliFormat::Json | CliFormat::Cbor)) {
                return Err("watch requires a sequence format (ndjson or cbor-seq)".into());
            }
            let req = shell_request(source, output, &query)?;
            let client = operator_client(&cli.url)?;
            let mut stream = client.watch(&req).await?;
            while let Some(item) = stream.next().await {
                print_answer(&req, item?, format, true)?;
            }
        }
        Command::Explain {
            target,
            check,
            json,
        } => {
            let target = super::explain::target(&target)?;
            let client = operator_client(&cli.url)?;
            let explanation = if check {
                if !cli
                    .url
                    .trim_end_matches('/')
                    .strip_prefix("http://")
                    .and_then(|addr| addr.parse::<std::net::SocketAddr>().ok())
                    .is_some_and(|addr| addr.ip().is_loopback())
                {
                    return Err("--check requires a local Koi daemon at a loopback IP.".into());
                }
                let authority = target.split_once("://").map_or_else(
                    || target.to_owned(),
                    |(_, host)| {
                        if host.contains(':') {
                            host.to_owned()
                        } else {
                            format!("{host}:443")
                        }
                    },
                );
                client.check_route(&authority).await?
            } else {
                tokio::time::timeout(Duration::from_secs(5), client.explain(target)).await??
            };
            if json {
                println!("{}", serde_json::to_string(&explanation)?);
            } else {
                println!("{} — {}", explanation.target, explanation.verdict);
                for step in &explanation.steps {
                    let state = step
                        .observation
                        .map(|v| format!(" {}", v.as_str()))
                        .unwrap_or_default();
                    let age = step
                        .last_observed_ms
                        .zip(step.age_ms)
                        .map(|(at, age)| format!(" at {at} ms, {age} ms ago"))
                        .unwrap_or_default();
                    println!(
                        "  [{:?}{state}] {}: {} (by {}{age})",
                        step.status, step.layer, step.detail, step.observer
                    );
                }
                if let Some(next) = &explanation.next_action {
                    println!("  Next: {next}");
                }
            }
            if check
                && explanation.steps.iter().any(|s| {
                    s.observer == "koi.check"
                        && s.layer != "readiness"
                        && s.status == koi_wire::StepStatus::Failed
                })
            {
                return Err("Route diagnostic failed.".into());
            }
        }
    }
    Ok(())
}

async fn run_family(url: &str, action: Family) -> companion::Result<()> {
    match action {
        Family::Trust(TrustAction::Refresh) => platform::linux::bundle::activate()?,
        Family::Trust(TrustAction::Bundle(BundleArgs { out })) => {
            Box::pin(companion::bundle(url, out)).await?
        }
        Family::Auth(action) => Box::pin(companion::auth(url, action)).await?,
        Family::Cert(CertAction::Sync(args)) => Box::pin(cert_sync::run(url, args)).await?,
        Family::Cert(CertAction::Issue {
            name,
            out,
            short_lived,
        }) => Box::pin(companion::issue(url, &name, &out, short_lived)).await?,
        Family::Ssh(SshAction::Cert(action)) => Box::pin(companion::ssh(url, action)).await?,
        Family::Trust(TrustAction::Install(TrustWebRootArgs {
            user,
            replace,
            expect_sha256,
        })) => {
            let scope = if user {
                TrustScope::User
            } else {
                TrustScope::Machine
            };
            if http::local_endpoint(url).is_none() {
                return Err("trust installation requires a numeric loopback daemon URL".into());
            }
            let info_bytes = fetch_local_http_get(url, "/v1/certmesh/https-info").await?;
            let info: HttpsInfoResponse = serde_json::from_slice(&info_bytes)?;
            let suffix = info
                .suffix
                .ok_or("no active Certmesh space founded on daemon")?;
            let pem_bytes = fetch_local_http_get(url, "/v1/certmesh/web-root").await?;
            let pem = String::from_utf8(pem_bytes)?;
            if !crate::web_pki::managed_root(&pem) || !crate::web_pki::root_valid(&pem) {
                return Err("not a valid Koi Web Root".into());
            }
            let der = crate::web_pki::certificate(&pem).ok_or("invalid root certificate")?;
            let pin = crate::web_pki::sha256_hex(&der);
            if expect_sha256.is_some_and(|expected| !pin.eq_ignore_ascii_case(&expected)) {
                return Err("Web Root fingerprint mismatch. Trust store unchanged".into());
            }
            if !user && !is_process_elevated() {
                return Err("machine-wide trust installation requires Administrator/root".into());
            }
            #[cfg(windows)]
            platform::windows::install_root(
                scope,
                &platform::DnsSuffix::new(&suffix)?,
                &pem,
                replace,
            )?;
            #[cfg(not(windows))]
            {
                let cert_dir = tempfile::tempdir()?;
                if replace {
                    platform::remove_web_root_ca(current_adapter(), scope, &suffix)?;
                }
                platform::install_web_root_ca(
                    current_adapter(),
                    scope,
                    &suffix,
                    &pem,
                    cert_dir.path(),
                )?;
            }
            println!(
                "Installed Web Root CA ({}) for *.{suffix} (DER SHA-256 {pin})",
                scope.as_str()
            );
        }
        Family::Cert(CertAction::Posture(PostureArgs { cbom })) => {
            find::run_posture(url, cbom).await?;
        }
        Family::Mcp(McpAction::Config(McpConfigArgs { client, http })) => {
            print!("{}", find::render_mcp_config(url, client.as_str(), http));
        }
        Family::Ssh(SshAction::Config(SshConfigArgs {
            user,
            known_hosts_ca,
        })) => {
            ssh_config::run(url, user.as_deref(), known_hosts_ca).await?;
        }
        Family::Dns(DnsAction::Rm { name, rtype }) => {
            let reply = companion::api(
                &operator_client(url)?,
                "DELETE",
                "/v1/dns/records",
                Some(serde_json::json!({"name":name,"rtype":rtype})),
            )
            .await?;
            println!("ok (revision {})", reply["revision"]);
        }
        Family::Dns(DnsAction::Set(DnsPutArgs {
            name,
            rtype,
            value,
            ttl,
        })) => {
            let client = operator_client(url)?;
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
        Family::Udp(UdpAction::Listen(ListenUdpArgs { port, bind, from })) => {
            let client = operator_client(url)?;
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
        Family::Mcp(McpAction::Serve(McpServeArgs { scope })) => {
            serve_mcp_stdio_proxy(url, scope.as_deref()).await?;
        }
    }
    Ok(())
}

fn shell_request(
    source: CliSource,
    output: CliOutput,
    tokens: &[String],
) -> Result<QueryRequest, String> {
    let source = source.into();
    let query = crate::kernel::codec::parse_shell_query(source, tokens, "operator", 0).map_err(
        |error| {
            if let Some(span) = error.span() {
                format!("{error} (query bytes {}..{})", span.start, span.end)
            } else {
                error.to_string()
            }
        },
    )?;
    Ok(QueryRequest {
        source,
        output: output.into(),
        query,
    })
}

fn print_answer(
    req: &QueryRequest,
    answer: koi_wire::Answer<serde_json::Value>,
    format: Option<CliFormat>,
    watch: bool,
) -> std::io::Result<()> {
    use linqr_codec::WireFraming;
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Some(format) = format {
        let framing = if watch {
            WireFraming::TaggedAnswer
        } else {
            WireFraming::BareRows
        };
        crate::kernel::codec::write_answer(req, answer.value, format.into(), framing, &mut out)?;
    } else {
        if watch {
            serde_json::to_writer(&mut out, &answer)?;
        } else {
            serde_json::to_writer_pretty(&mut out, &answer)?;
        }
        writeln!(out)?;
    }
    out.flush()
}

fn resolve_trusted_https_ui_url(info: &HttpsInfoResponse) -> Option<String> {
    if !info.active
        || !info.system_trust.web_root_installed
        || !info.system_trust.split_dns_configured
    {
        return None;
    }
    info.routes
        .iter()
        .find(|r| r.prefix == "koi")
        .map(|r| r.url.clone())
        .or_else(|| info.https_urls.first().cloned())
}

fn dns_label(name: &str) -> Result<String, &'static str> {
    if name.is_empty()
        || name.len() > 63
        || name.starts_with('-')
        || name.ends_with('-')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("expected a DNS label");
    }
    Ok(name.to_ascii_lowercase())
}

fn web_url(url: &str) -> Result<String, &'static str> {
    const INVALID: &str = "expected an HTTP(S) URL without credentials or shell metacharacters";
    let mut bytes = url.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            for _ in 0..2 {
                if !bytes.next().is_some_and(|c| c.is_ascii_hexdigit()) {
                    return Err(INVALID);
                }
            }
        } else if !(b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$()*+,=".contains(&b)) {
            return Err(INVALID);
        }
    }
    let uri = url.parse::<hyper::Uri>().map_err(|_| INVALID)?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err(INVALID);
    }
    let auth = uri.authority().ok_or(INVALID)?;
    let host = auth.host();
    if auth.as_str().contains('@')
        || auth.as_str().len() != host.len() + auth.port().map_or(0, |p| p.as_str().len() + 1)
    {
        return Err(INVALID);
    }
    if host.starts_with('[') {
        host.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
            .ok_or(INVALID)?;
    } else if host.len() > 253 || host.split('.').any(|part| dns_label(part).is_err()) {
        return Err(INVALID);
    }
    Ok(url.to_owned())
}

fn open_in_browser(url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let url = web_url(url)?;
    #[cfg(target_os = "windows")]
    let status = {
        let root = PathBuf::from(std::env::var_os("SystemRoot").ok_or("missing SystemRoot")?);
        if !root.is_absolute() {
            return Err("invalid SystemRoot".into());
        }
        std::process::Command::new(root.join("System32").join("rundll32.exe"))
            .arg("url.dll,FileProtocolHandler")
            .arg(&url)
            .status()?
    };
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(&url).status()?;
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open").arg(&url).status()?;

    if !status.success() {
        return Err(format!("failed to open browser for {url} (exit {status})").into());
    }
    Ok(())
}

async fn fetch_local_http_get(
    base_url: &str,
    path: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    fetch_local_http(base_url, "GET", path, None).await
}

async fn fetch_local_http(
    base_url: &str,
    method: &str,
    path: &str,
    json_body: Option<Vec<u8>>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(operator_client(base_url)?
        .request_bytes(method, path, json_body, None)
        .await?)
}

fn log_directory() -> Option<PathBuf> {
    let adapter = current_adapter();
    [InstallScope::Machine, InstallScope::User]
        .into_iter()
        .filter_map(|scope| {
            let plan = adapter.plan_install(scope, false);
            let dir = PathBuf::from(plan.data_dir);
            let dir = if let Ok(rest) = dir.strip_prefix("~") {
                PathBuf::from(std::env::var_os("HOME")?).join(rest)
            } else if let Ok(rest) = dir.strip_prefix("%LOCALAPPDATA%") {
                PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(rest)
            } else {
                dir
            };
            let modified = dir.join("koi.log").metadata().ok()?.modified().ok()?;
            Some((modified, dir))
        })
        .max_by_key(|(modified, _)| *modified)
        .map(|(_, dir)| dir)
}

fn local_token(url: &str) -> std::io::Result<Option<String>> {
    match std::env::var_os("KOI_DATA_DIR") {
        Some(dir) => http::read_local(std::path::Path::new(&dir), url),
        None => Ok(None),
    }
}

fn operator_client(url: &str) -> std::io::Result<KoiClient> {
    let client = KoiClient::new(url);
    Ok(match local_token(url)? {
        Some(secret) => client.with_token(secret),
        None => client,
    })
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    #[test]
    fn protected_install_flags_require_a_machine_and_hardened_refuses_relaxed() {
        for flag in ["--hardened", "--seal-keys", "--require-token"] {
            assert!(Cli::try_parse_from(["koi", "install", flag]).is_err());
            assert!(Cli::try_parse_from(["koi", "install", "--machine", flag]).is_ok());
        }
        assert!(
            Cli::try_parse_from(["koi", "install", "--machine", "--hardened", "--relaxed"])
                .is_err()
        );
    }

    #[test]
    fn install_and_uninstall_allow_only_one_explicit_scope() {
        use clap::Parser;
        for action in ["install", "uninstall"] {
            assert!(Cli::try_parse_from(["koi", action, "--user"]).is_ok());
            assert!(Cli::try_parse_from(["koi", action, "--machine", "--user"]).is_err());
        }
    }

    #[test]
    fn unmap_requires_a_single_dns_label() {
        for prefix in [
            "ok/other",
            "%2F",
            "../a",
            "a?b",
            "a.b",
            "-bad",
            "bad-",
            "bad space",
        ] {
            assert!(
                Cli::try_parse_from(["koi", "unmap", prefix]).is_err(),
                "{prefix}"
            );
        }
        assert!(Cli::try_parse_from(["koi", "unmap", "foo-1"]).is_ok());
    }

    #[test]
    fn launch_accepts_web_urls_without_shell_or_authority_ambiguity() {
        for url in [
            "javascript:alert(1)",
            "http://host/& calc",
            "https://host/| whoami",
            "https://host/%COMSPEC%",
            "http://host/a b",
            "http://host/'",
            "http://host/\"",
            "http://host/a;b",
            "http://host/<>",
            "http://host/^",
            "http://host/&x",
            "http://host/\n",
            "https://user@host/",
            "https://host:bad/",
            "https://host/%a",
            "http://host/\\share",
            "http://host/\u{60}",
        ] {
            assert!(
                Cli::try_parse_from(["koi", "--url", url, "launch"]).is_err(),
                "{url}"
            );
        }
        for url in [
            "http://127.0.0.1:5641",
            "https://koi.machine.internal/a%20b",
            "http://[::1]:5641/",
        ] {
            assert!(Cli::try_parse_from(["koi", "--url", url, "launch"]).is_ok());
        }
    }
}
