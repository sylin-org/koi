//! One explicit v1 endpoint or a bounded collection of viewers. Separate names,
//! listeners and application channels keep old route handlers off this path.
use crate::certmesh::{CertmeshNode, MachineKeyId, route::Side};
use crate::network::route_tls::{self, EXPORTER, PROTOCOL};
use koi_roster::crypto::{ML_DSA_65_SIGNATURE_LEN, hex_encode};
use koi_wire::sanitize_dns_label;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, client::TlsStream};

mod browser;
mod registry;
pub use registry::ViewerStatus;
pub(crate) use registry::{ViewerRegistry, validate_entries};
#[cfg(target_os = "linux")]
mod channel;
#[cfg(all(target_os = "linux", test))]
mod multi_tests;
#[cfg(all(target_os = "linux", test))]
mod tests;

const DEADLINE: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(100);
const MANIFEST_INTERVAL: Duration = Duration::from_millis(400);
const LIMIT: usize = 32;

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    prefix: String,
    listen: SocketAddr,
    endpoint: Endpoint,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
enum Endpoint {
    Viewer {
        target: String,
        target_id: String,
        address: SocketAddr,
        access_sha256: String,
    },
    #[cfg(target_os = "linux")]
    Target {
        socket: PathBuf,
        consumer_uid: u32,
        local_uid: Option<u32>,
    },
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn label(value: &str) -> bool {
    !value.is_empty() && value == sanitize_dns_label(value)
}
fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Config {
    fn valid(&self) -> bool {
        self.version == 1
            && label(&self.prefix)
            && self.listen.port() != 0
            && match &self.endpoint {
                Endpoint::Viewer {
                    target,
                    target_id,
                    address,
                    access_sha256,
                } => {
                    label(target)
                        && digest(target_id)
                        && digest(access_sha256)
                        && self.listen.ip() == std::net::Ipv4Addr::LOCALHOST
                        && address.port() != 0
                        && !address.ip().is_unspecified()
                        && !address.ip().is_multicast()
                }
                #[cfg(target_os = "linux")]
                Endpoint::Target { socket, .. } => socket.is_absolute(),
            }
    }

    async fn load(path: &Path) -> Option<Self> {
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || Self::read(&path))
            .await
            .ok()?
    }

    fn read(path: &Path) -> Option<Self> {
        use std::io::Read;
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 8192 {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            #[cfg(all(test, target_os = "linux"))]
            let owner = std::fs::metadata("/proc/self").ok()?.uid();
            #[cfg(not(all(test, target_os = "linux")))]
            let owner = 0;
            if meta.uid() != owner || meta.mode() & 0o022 != 0 {
                return None;
            }
            for dir in path.ancestors().skip(1) {
                let d = std::fs::symlink_metadata(dir).ok()?;
                if !d.is_dir()
                    || (d.uid() != 0 && d.uid() != owner)
                    || (d.mode() & 0o022 != 0 && d.mode() & 0o1000 == 0)
                {
                    return None;
                }
            }
        }
        let mut bytes = Vec::new();
        let file = std::fs::File::open(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata().ok()?;
            if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                return None;
            }
        }
        file.take(8193).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 8192 {
            return None;
        }
        let cfg: Self = serde_json::from_slice(&bytes).ok()?;
        cfg.valid().then_some(cfg)
    }
}

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct Status {
    pub mode: &'static str,
    pub version: u8,
    pub state: &'static str,
    pub reason: Option<&'static str>,
    pub generation: Option<String>,
    pub fqdn: Option<String>,
    pub browser_url: Option<String>,
}

impl Status {
    fn unavailable(reason: &'static str) -> Self {
        Self {
            mode: "verified-v1",
            version: 1,
            state: "unavailable",
            reason: Some(reason),
            generation: None,
            fqdn: None,
            browser_url: None,
        }
    }
}

/// A handle owns the supervisor. Dropping it closes all listeners and sessions.
pub struct ProtectedRoute {
    status: watch::Receiver<Status>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ProtectedRoute {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ProtectedRoute {
    pub fn start(path: PathBuf, node: Arc<CertmeshNode>) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (tx, status) = watch::channel(Status::unavailable("starting"));
        let task = tokio::spawn(async move {
            loop {
                let reason = match Config::load(&path).await {
                    Some(config) => {
                        run(Some(&path), config, node.clone(), |s| {
                            tx.send_replace(s);
                        })
                        .await
                    }
                    None => "configuration_unavailable",
                };
                let unavailable = Status::unavailable(reason);
                tx.send_if_modified(|old| {
                    if *old == unavailable {
                        return false;
                    }
                    *old = unavailable;
                    true
                });
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        Ok(Self { status, task })
    }

    pub fn status(&self) -> Status {
        if self.task.is_finished() {
            return Status::unavailable("supervisor_stopped");
        }
        self.status.borrow().clone()
    }
    pub(crate) fn subscribe(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }
}

struct Route {
    node: Arc<CertmeshNode>,
    config: Config,
    hash: String,
    generation: [u8; 16],
    name: String,
    acceptor: TlsAcceptor,
    viewer: Option<browser::Viewer>,
}

impl Route {
    fn prepare(config: Config, node: Arc<CertmeshNode>) -> Result<Self, &'static str> {
        let (hash, machine, suffix) = node.route_identity().ok_or("stale_roster")?;
        if !label(&machine) {
            return Err("invalid_name");
        }
        let prefix = &config.prefix;
        let (name, local_name, viewer, protocol) = match &config.endpoint {
            Endpoint::Viewer {
                target,
                target_id,
                address,
                access_sha256,
            } => {
                let name = format!("{prefix}.protected.{target}.{suffix}");
                let id = MachineKeyId(target_id.clone());
                node.route_binding(Side::Viewer, &id, &name)
                    .map_err(|_| "target_unavailable")?;
                let local_name = format!("{prefix}.{target}.via.{machine}.{suffix}");
                let root = node.web_root_pem().ok_or("certificate_unavailable")?;
                let viewer = browser::Viewer {
                    id,
                    addr: *address,
                    access: access_sha256.clone(),
                    authority: if config.listen.port() == 443 {
                        local_name.clone()
                    } else {
                        format!("{local_name}:{}", config.listen.port())
                    },
                    connector: route_tls::connector(&root)
                        .map_err(|_| "certificate_unavailable")?,
                };
                (name, local_name, Some(viewer), &b"http/1.1"[..])
            }
            #[cfg(target_os = "linux")]
            Endpoint::Target { .. } => {
                let name = format!("{prefix}.protected.{machine}.{suffix}");
                (name.clone(), name, None, PROTOCOL)
            }
        };
        let leaf = node
            .issue_member_leaf(&machine, &[local_name], 2)
            .map_err(|_| "certificate_unavailable")?;
        let acceptor = route_tls::acceptor(&leaf.full_chain_pem, &leaf.key_pem, protocol)
            .map_err(|_| "certificate_unavailable")?;
        Ok(Self {
            config,
            node,
            hash,
            name,
            generation: rand::random(),
            acceptor,
            viewer,
        })
    }

    fn current(&self) -> io::Result<()> {
        if self.node.route_current(&self.hash) {
            Ok(())
        } else {
            Err(denied())
        }
    }

    async fn dial(&self, viewer: &browser::Viewer) -> io::Result<TlsStream<TcpStream>> {
        self.current()?;
        let binding = self
            .node
            .route_binding(Side::Viewer, &viewer.id, &self.name)?;
        let socket = TcpStream::connect(viewer.addr).await?;
        socket.set_nodelay(true)?;
        let mut tls = viewer
            .connector
            .connect(
                ServerName::try_from(self.name.clone()).map_err(|_| denied())?,
                socket,
            )
            .await?;
        let conn = tls.get_ref().1;
        if conn.alpn_protocol() != Some(PROTOCOL) {
            return Err(denied());
        }
        let cb = conn
            .export_keying_material([0; 32], EXPORTER, Some(&[]))
            .map_err(|_| denied())?;
        tls.write_all(self.node.local_key_id().0.as_bytes()).await?;
        let mut generation = [0; 16];
        tls.read_exact(&mut generation).await?;
        let mut proof = [0; ML_DSA_65_SIGNATURE_LEN];
        tls.read_exact(&mut proof).await?;
        binding.verify(&self.node, &cb, &generation, &proof)?;
        tls.write_all(binding.sign(&self.node, &cb, &generation)?.as_bytes())
            .await?;
        if tls.read_u8().await? != 1 {
            return Err(denied());
        }
        self.current()?;
        Ok(tls)
    }

    async fn serve(self: Arc<Self>, socket: TcpStream) -> io::Result<()> {
        self.current()?;
        socket.set_nodelay(true)?;
        let tls = timeout(DEADLINE, self.acceptor.accept(socket)).await??;
        if let Some(ref viewer) = self.viewer {
            if !tls
                .get_ref()
                .0
                .peer_addr()?
                .ip()
                .to_canonical()
                .is_loopback()
                || tls.get_ref().1.server_name() != viewer.authority.split(':').next()
            {
                return Err(denied());
            }
            return browser::serve(self, tls).await;
        }
        #[cfg(target_os = "linux")]
        return channel::member(&self, tls).await;
        #[cfg(not(target_os = "linux"))]
        Err(denied())
    }
}

// Keep the same read in flight across roster ticks and accepts. A stalled
// filesystem must neither defer revocation nor keep a stale route open.
async fn manifest_changed(path: &Path, active: &Config) {
    loop {
        tokio::time::sleep(MANIFEST_INTERVAL).await;
        match timeout(MANIFEST_INTERVAL, Config::load(path)).await {
            Ok(Some(config)) if &config == active => {}
            _ => return,
        }
    }
}

async fn run(
    path: Option<&Path>,
    config: Config,
    node: Arc<CertmeshNode>,
    publish: impl FnOnce(Status),
) -> &'static str {
    // Collection workers only run a registry-approved snapshot. A worker
    // must never independently adopt a new manifest and bypass reservations.
    let limit = if path.is_some() {
        LIMIT
    } else {
        registry::SESSION_LIMIT
    };
    let route = match Route::prepare(config, node) {
        Ok(r) => Arc::new(r),
        Err(reason) => return reason,
    };
    let Ok(listener) = TcpListener::bind(route.config.listen).await else {
        return "bind_failed";
    };
    let mut sessions = JoinSet::new();
    #[cfg(target_os = "linux")]
    let local = match channel::local_listener(&route) {
        Ok(local) => local,
        Err(_) => return "bind_failed",
    };
    let status = Status {
        mode: "verified-v1",
        version: 1,
        state: if route.viewer.is_some() {
            "listening"
        } else {
            "active"
        },
        reason: None,
        generation: Some(hex_encode(&route.generation)),
        fqdn: Some(route.name.clone()),
        browser_url: route
            .viewer
            .as_ref()
            .map(|v| format!("https://{}/", v.authority)),
    };
    #[cfg(target_os = "linux")]
    let mut probe = if route.viewer.is_none() {
        match timeout(DEADLINE, channel::open(&route, "probe")).await {
            Ok(Ok(socket)) => Some(socket),
            _ => return "channel_unavailable",
        }
    } else {
        None
    };
    if let Some(path) = path
        && Config::load(path).await.as_ref() != Some(&route.config)
    {
        return "reloading";
    }
    if route.current().is_err() {
        return "reloading";
    }
    publish(status);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let reload = timeout(Duration::from_secs(86400), async {
        match path {
            Some(p) => manifest_changed(p, &route.config).await,
            None => std::future::pending::<()>().await,
        }
    });
    tokio::pin!(reload);
    loop {
        tokio::select! {
            biased;
            _ = async {
                #[cfg(target_os="linux")]
                if let Some(socket)=&mut probe {
                    let _=socket.read_u8().await;
                    return;
                }
                std::future::pending::<()>().await
            } => return "channel_unavailable",
            _=tick.tick()=>{
                if route.current().is_err() {return "stale_roster"}
            }
            _ = &mut reload => return "reloading",
            Some(_)=sessions.join_next(),if !sessions.is_empty()=>{}
            result=listener.accept(),if sessions.len()<limit=>{
                let Ok((socket,_))=result else {return "listener_unavailable"};
                sessions.spawn(route.clone().serve(socket));
            }
            result=local_accept(
                #[cfg(target_os="linux")]
                &local
            ),if sessions.len()<limit=>{
                #[cfg(target_os="linux")]
                if let Ok(socket)=result {
                    sessions.spawn(channel::local(route.clone(),socket));
                }
                #[cfg(not(target_os="linux"))]
                let _=result;
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn local_accept(
    listener: &Option<tokio::net::UnixListener>,
) -> io::Result<tokio::net::UnixStream> {
    match listener {
        Some(l) => Ok(l.accept().await?.0),
        None => std::future::pending().await,
    }
}
#[cfg(not(target_os = "linux"))]
async fn local_accept() -> io::Result<()> {
    std::future::pending().await
}
