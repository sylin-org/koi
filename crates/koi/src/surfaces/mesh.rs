//! Automatic machine-to-machine calls. The local application supplies a name
//! and the key ID it selected from the roster, never an address or caller role.
//! Both directions share the normal HTTPS port but never the HTTP upstream.
use crate::certmesh::{CertmeshNode, MachineKeyId, route::Side};
use crate::network::tls_front::{MeshHandler, ServerStream};
use crate::surfaces::https::HttpsInfoResponse;
use koi_wire::member::{MAX_LINE_BYTES, Preface, valid_key_id, valid_name};
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
mod admission;
mod lifecycle;
mod proof;
mod relay;
use lifecycle::{Session, Stage};

#[cfg(unix)]
#[path = "mesh/unix.rs"]
mod ipc;
#[cfg(windows)]
#[path = "mesh/windows.rs"]
mod ipc;

const DEADLINE: Duration = Duration::from_secs(5);

const SESSIONS: usize = 128;
const PENDING: usize = 64;

#[cfg(test)]
mod tests;

pub(crate) struct Router {
    node: Arc<CertmeshNode>,
    info: watch::Receiver<HttpsInfoResponse>,
    local: ipc::Local,
    incoming: Semaphore,
    outgoing: Semaphore,
}

pub(crate) struct Listener(tokio::task::JoinHandle<()>);
impl Drop for Listener {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Router {
    pub(crate) fn new(
        node: Arc<CertmeshNode>,
        info: watch::Receiver<HttpsInfoResponse>,
        directory: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            node,
            info,
            local: ipc::Local::new(directory),
            incoming: Semaphore::new(SESSIONS),
            outgoing: Semaphore::new(SESSIONS),
        })
    }

    pub(crate) fn listen(self: &Arc<Self>) -> io::Result<Listener> {
        let mut listener = self.local.bind()?;
        let router = self.clone();
        Ok(Listener(tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    result = listener.accept() => match result {
                        Ok((client, registration)) if tasks.len() < SESSIONS + PENDING => {
                            let router = router.clone();
                            tasks.spawn(async move {
                                let mut session = Session::default();
                                let result = router.client(client, registration, &mut session).await;
                                session.report("ipc", &result);
                            });
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(%err, "Koi member IPC accept failed");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            }
        })))
    }

    fn epoch(&self, name: &str) -> Option<u128> {
        self.info.borrow().route_epochs.get(name).copied()
    }

    fn destination(&self, name: &str) -> io::Result<SocketAddr> {
        let info = self.info.borrow();
        if !info.active {
            return Err(denied());
        }
        let hint = info
            .mesh_routes
            .iter()
            .find(|r| r.fqdn == name)
            .ok_or_else(denied)?;
        let addr = SocketAddr::new(hint.address.parse().map_err(|_| denied())?, hint.port);
        if addr.port() == 0 || !crate::kernel::lan::usable_endpoint(addr.ip()) {
            return Err(denied());
        }
        Ok(addr)
    }

    fn service(&self, name: &str) -> io::Result<crate::surfaces::https::IngressRouteRow> {
        let info = self.info.borrow();
        if !info.active {
            return Err(denied());
        }
        info.routes
            .iter()
            .find(|r| {
                r.fqdn == name
                    && !r.loopback_only
                    && r.prefix != "koi"
                    && name.split('.').next() == Some(&r.prefix)
            })
            .cloned()
            .ok_or_else(denied)
    }

    async fn client(
        &self,
        mut client: ipc::Client,
        registration: bool,
        session: &mut Session,
    ) -> io::Result<()> {
        let line = timeout(DEADLINE, read_line(&mut client)).await??;
        if registration {
            session.stage = Stage::Registration;
            #[cfg(windows)]
            if let Some(Preface::Accept { service }) = Preface::parse(&line) {
                return self.local.register(service, client).await;
            }
            return Err(denied());
        }
        session.stage = Stage::Route;
        let (name, id) = parse_connect(&line)?;
        let _slot = self.outgoing.try_acquire().map_err(|_| denied())?;
        let hash = self.node.route_hash().ok_or_else(denied)?;
        let binding = self.node.mesh_binding(Side::Caller, &id, name)?;
        let epoch = self.epoch(name);
        let addr = self.destination(name)?;
        let mut tls = session.dial(&self.node, binding, name, addr).await?;
        session.stage = Stage::Revalidate;
        let authorized = || {
            self.epoch(name) == epoch
                && self.node.route_current(&hash)
                && self.destination(name).ok() == Some(addr)
        };
        if !authorized() {
            return Err(denied());
        }
        session.stage = Stage::Ready;
        admission::ready(&mut client, &line).await?;
        session.stage = Stage::Relay;
        relay::guarded(self, &hash, authorized, None, &mut client, &mut tls).await
    }

    async fn member(&self, mut tls: ServerStream, session: &mut Session) -> io::Result<()> {
        session.stage = Stage::Route;
        let _slot = self.incoming.try_acquire().map_err(|_| denied())?;
        let name = tls.get_ref().1.server_name().ok_or_else(denied)?.to_owned();
        if !valid_name(&name) {
            return Err(denied());
        }
        let hash = self.node.route_hash().ok_or_else(denied)?;
        let epoch = self.epoch(&name);
        let route = self.service(&name)?;
        let current = || {
            self.epoch(&name) == epoch
                && self.node.route_current(&hash)
                && self.service(&name).as_ref().ok() == Some(&route)
        };
        let (mut app, lease) = session
            .accept(self, &mut tls, &name, &route.prefix, &current)
            .await?;
        session.stage = Stage::Relay;
        relay::guarded(self, &hash, current, Some(lease), &mut tls, &mut app).await
    }
}

impl MeshHandler for Router {
    fn accept(
        self: Arc<Self>,
        stream: ServerStream,
    ) -> futures_util::future::BoxFuture<'static, ()> {
        Box::pin(async move {
            let mut session = Session::default();
            let result = self.member(stream, &mut session).await;
            session.report("incoming", &result);
        })
    }
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn parse_connect(line: &str) -> io::Result<(&str, MachineKeyId)> {
    match Preface::parse(line) {
        Some(Preface::Connect { name, target }) => Ok((name, MachineKeyId(target.into()))),
        _ => Err(denied()),
    }
}
async fn read_line(s: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<String> {
    let mut line = String::new();
    for _ in 0..MAX_LINE_BYTES {
        let b = s.read_u8().await?;
        if b == b'\n' {
            line.push('\n');
            return Ok(line);
        }
        if !(32..=126).contains(&b) {
            break;
        }
        line.push(char::from(b));
    }
    Err(denied())
}
