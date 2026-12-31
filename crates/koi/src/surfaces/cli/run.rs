//! Session-scoped publication for an unmodified local child.
use super::{companion::Result, *};
use crate::kernel::persist::atomic_write_bytes;
use koi_wire::{
    DaemonLifecycle, ExposurePolicy, Lifetime, Locality, ObservationRequest, OfferSpec,
    ReadinessMode,
};
use tokio::{
    process::Command as ChildCommand,
    time::{sleep, timeout},
};

struct Grant {
    id: String,
    dir: tempfile::TempDir,
}
impl Grant {
    fn path(&self) -> PathBuf {
        self.dir.path().join("token.key")
    }
    async fn create(client: &KoiClient, owner: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let response = companion::issue_grant(client, owner, None, None).await?;
        let grant = Self {
            id: response["id"]
                .as_str()
                .ok_or("missing workload token id")?
                .into(),
            dir,
        };
        let token = response["token"].as_str().ok_or("missing workload token")?;
        if let Err(e) = atomic_write_bytes(&grant.path(), token.as_bytes()) {
            let _ = companion::revoke(client, &grant.id).await;
            return Err(e.into());
        }
        Ok(grant)
    }
}

fn offer(opts: &RunArgs, port: u16, machine: &str) -> ObservationRequest {
    let scope = if opts.loopback_only {
        "loopback"
    } else {
        "lan"
    };
    ObservationRequest {
        writer: format!("{:032x}", rand::random::<u128>()),
        reports: vec![],
        owner: opts.name.clone(),
        offers: vec![OfferSpec {
            stable_id: opts.name.clone(),
            generation: format!("{:032x}", rand::random::<u128>()),
            service_name: opts.name.clone(),
            kind: "_http._tcp".into(),
            host: machine.into(),
            address: "127.0.0.1".into(),
            port,
            locality: Locality::Loopback,
            network_scope: scope.into(),
            scheme: "http".into(),
            project: String::new(),
            exposure: if opts.loopback_only {
                ExposurePolicy::LocalOnly
            } else {
                ExposurePolicy::LanDiscoverable
            },
            lifetime: Lifetime::Lease,
            lease_ttl_ms: Some(30_000),
            readiness: opts
                .health
                .clone()
                .map_or(ReadinessMode::Declared, |path| ReadinessMode::Http { path }),
            origin: if opts.secure { "app" } else { "koi-run-http" }.into(),
        }],
    }
}

// Refresh the local operator bearer on every reconnect. The daemon rotates
// it before announcing a new lifecycle instance.
async fn replay(url: &str, publication: &ObservationRequest) {
    let mut delay = Duration::from_millis(100);
    loop {
        if let Ok(client) = companion::local(url)
            && let Ok(mut stream) = client.watch_lifecycle().await
        {
            loop {
                tokio::select! {
                    event=stream.next()=>if !matches!(event, Some(Ok(DaemonLifecycle::Ready{..}))) {break;},
                    _=sleep(Duration::from_secs(10))=>{},
                }
                if client.replace_observation(publication).await.is_err() {
                    break;
                }
                delay = Duration::from_millis(100);
            }
        }
        sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(5));
    }
}

pub(super) async fn interrupt() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {out=tokio::signal::ctrl_c()=>out,_=term.recv()=>Ok(())}
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

async fn wait_child(command: &mut ChildCommand) -> Result<i32> {
    let mut child = command.kill_on_drop(true).spawn()?;
    let status = tokio::select! {
        status=child.wait()=>status?,
        signal=interrupt()=>{
            signal?;
            #[cfg(unix)]
            if let Some(pid)=child.id().and_then(|id|rustix::process::Pid::from_raw(id as i32)){
                let _=rustix::process::kill_process(pid,rustix::process::Signal::TERM);
            }
            match timeout(Duration::from_secs(3),child.wait()).await{
                Ok(status)=>status?,
                Err(_)=>{child.start_kill()?;child.wait().await?}
            }
        }
    };
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return Ok(128 + signal);
    }
    Ok(status.code().unwrap_or(1))
}

pub(super) async fn execute(url: &str, opts: RunArgs) -> Result<i32> {
    if opts.name == "koi"
        || opts.name == "dropin"
        || !CallerContext::container_bridge("run").can_mutate_owner(&opts.name)
    {
        return Err("reserved service owner".into());
    }
    if opts
        .health
        .as_ref()
        .is_some_and(|s| !s.starts_with('/') || s.contains(['\r', '\n']))
    {
        return Err("expected an absolute health path".into());
    }
    let client = companion::local(url)?;
    let port = match opts.port {
        Some(p) => p,
        None => std::net::TcpListener::bind(("127.0.0.1", 0))?
            .local_addr()?
            .port(),
    };
    let mut child = ChildCommand::new(&opts.cmd[0]);
    child
        .args(&opts.cmd[1..])
        .env("PORT", port.to_string())
        .env("HOST", "127.0.0.1")
        .env("KOI_URL", url)
        .env("KOI_SERVICE_NAME", &opts.name)
        .env_remove("KOI_TOKEN_FILE")
        .env_remove("KOI_DATA_DIR")
        .env_remove("KOI_TOKEN")
        .env_remove("KOI_PUBLIC_URL");
    let online = match timeout(Duration::from_secs(3), client.status()).await {
        Ok(Ok(_)) => true,
        Ok(Err(koi_wire::ClientError::Transport(_))) | Err(_) => false,
        Ok(Err(error)) => return Err(error.into()),
    };
    let mut grant = None;
    let machine;
    if online {
        let vars = env::environment(url, &client).await?;
        machine = vars["KOI_MACHINE"].clone();
        child.envs(&vars);
        let public = if vars.contains_key("KOI_CA_BUNDLE") {
            let info = companion::api(&client, "GET", "/v1/certmesh/https-info", None).await?;
            let port = info["listen_addr"]
                .as_str()
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .map(|a| a.port())
                .filter(|p| *p != 443)
                .map(|p| format!(":{p}"))
                .unwrap_or_default();
            format!(
                "https://{}.{machine}.{}{port}",
                opts.name, vars["KOI_SUFFIX"]
            )
        } else {
            format!("http://127.0.0.1:{port}")
        };
        child.env("KOI_PUBLIC_URL", public);
        if opts.workload_token {
            let issued = Grant::create(&client, &opts.name).await?;
            child.env("KOI_TOKEN_FILE", issued.path());
            grant = Some(issued);
        }
    } else if opts.no_koi_fallback {
        return Err("Koi is offline and fallback is disabled".into());
    } else {
        eprintln!("Koi is offline, starting the child without companion services");
        return wait_child(&mut child).await;
    }
    let mut publication = offer(&opts, port, &machine);
    let result = match client.replace_observation(&publication).await {
        Ok(_) => {
            let result = tokio::select! {
                biased;
                result=wait_child(&mut child)=>result,
                _=replay(url,&publication)=>Err("lifecycle monitor stopped".into()),
            };
            publication.offers.clear();
            if let Ok(current) = companion::local(url)
                && !matches!(
                    timeout(
                        Duration::from_secs(3),
                        current.replace_observation(&publication)
                    )
                    .await,
                    Ok(Ok(_))
                )
            {
                eprintln!("Koi could not confirm offer withdrawal");
            }
            result
        }
        Err(error) => Err(error.into()),
    };
    if let Some(grant) = grant {
        let id = grant.id;
        drop(grant.dir);
        if let Ok(current) = companion::local(url)
            && !matches!(
                timeout(Duration::from_secs(3), companion::revoke(&current, &id)).await,
                Ok(Ok(_))
            )
        {
            eprintln!("Koi could not confirm token revocation");
        }
    }
    result
}
