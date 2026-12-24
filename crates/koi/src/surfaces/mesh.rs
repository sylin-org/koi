//! Automatic machine-to-machine calls. The local application supplies a name
//! and the key ID it selected from the roster, never an address or caller role.
//! Both directions share the normal HTTPS port but never the HTTP upstream.
use crate::certmesh::{CertmeshNode, MachineKeyId, route::Side};
use crate::network::tls_front::{MeshHandler, ServerStream};
use crate::surfaces::https::HttpsInfoResponse;
use koi_wire::sanitize_dns_label;
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
mod proof;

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
                                    Some(_) = tasks.join_next(), if !tasks.is_empty()=>{}
                                    result = listener.accept() => match result {
                                        Ok(client) if tasks.len() < SESSIONS + PENDING => {
                                            let router = router.clone();
                                            tasks.spawn(async move {
                 if let Err(error)=router.client(client).await{tracing::debug!(%error,"member IPC client closed");}
                });
                                        }
                                        Ok(_)=>{}
                                        Err(err)=>{
                                            tracing::warn!(%err,"Koi member IPC accept failed");
                                            tokio::time::sleep(Duration::from_secs(1)).await;
                                        }
                                    }
                                }
            }
        })))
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

    async fn client(&self, mut client: ipc::Client) -> io::Result<()> {
        let line = timeout(DEADLINE, read_line(&mut client)).await??;
        #[cfg(windows)]
        if let Some(prefix) = line
            .strip_prefix("KOI/2 accept ")
            .and_then(|s| s.strip_suffix('\n'))
        {
            if !service_label(prefix) {
                return Err(denied());
            }
            return self.local.register(prefix, client).await;
        }
        let (name, id) = parse_connect(&line)?;
        let _slot = self.outgoing.try_acquire().map_err(|_| denied())?;
        let hash = self.node.route_hash().ok_or_else(denied)?;
        let binding = self.node.mesh_binding(Side::Caller, &id, name)?;
        let addr = self.destination(name)?;
        let mut tls = timeout(DEADLINE, proof::dial(&self.node, binding, name, addr)).await??;
        let authorized =
            || self.node.route_current(&hash) && self.destination(name).ok() == Some(addr);
        if !authorized() {
            return Err(denied());
        }
        timeout(
            DEADLINE,
            client.write_all(format!("READY {line}").as_bytes()),
        )
        .await??;
        guarded(
            self,
            &hash,
            authorized,
            None,
            proof::relay(&mut client, &mut tls),
        )
        .await
    }

    async fn member(&self, mut tls: ServerStream) -> io::Result<()> {
        let _slot = self.incoming.try_acquire().map_err(|_| denied())?;
        let name = tls.get_ref().1.server_name().ok_or_else(denied)?.to_owned();
        if !valid_name(&name) {
            return Err(denied());
        }
        let hash = self.node.route_hash().ok_or_else(denied)?;
        let route = self.service(&name)?;
        let current =
            || self.node.route_current(&hash) && self.service(&name).as_ref().ok() == Some(&route);
        let (mut app, lease) = timeout(DEADLINE, async {
            let peer = proof::accept(&mut tls, &self.node, &name).await?;
            if !current() {
                return Err(denied());
            }
            let (mut app, lease) = self.local.open(&route.prefix).await?;
            let line = format!(
                "KOI/2 member {name} {} {}\n",
                peer.0,
                self.node.local_key_id().0
            );
            app.write_all(line.as_bytes()).await?;
            if read_line(&mut app).await? != format!("READY {line}") || !current() || !lease.valid()
            {
                return Err(denied());
            }
            tls.write_u8(1).await?;
            Ok((app, lease))
        })
        .await??;
        guarded(
            self,
            &hash,
            current,
            Some(lease),
            proof::relay(&mut tls, &mut app),
        )
        .await
    }
}

impl MeshHandler for Router {
    fn accept(
        self: Arc<Self>,
        stream: ServerStream,
    ) -> futures_util::future::BoxFuture<'static, ()> {
        Box::pin(async move {
            if let Err(err) = self.member(stream).await {
                tracing::debug!(%err,"member route closed")
            }
        })
    }
}

async fn guarded(
    router: &Router,
    hash: &str,
    current: impl Fn() -> bool,
    lease: Option<ipc::Lease>,
    relay: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let mut routes = router.info.clone();
    let revoked = router.node.route_revoked(hash);
    let withdrawn = async {
        #[cfg(unix)]
        if let Some(lease) = lease {
            let mut timer = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_millis(500),
                Duration::from_secs(1),
            );
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                if !lease.valid() {
                    return;
                }
            }
        }
        #[cfg(windows)]
        let _ = lease;
        std::future::pending::<()>().await
    };
    tokio::pin!(relay, revoked, withdrawn);
    loop {
        routes.borrow_and_update();
        if !current() {
            return Err(denied());
        }
        tokio::select! {
           biased;
           _=&mut revoked=>return Err(denied()),
           _=&mut withdrawn=>return Err(denied()),
           changed=routes.changed()=>if changed.is_err(){return Err(denied())},
           result=&mut relay=>return result,
        }
    }
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn label(value: &str) -> bool {
    !value.is_empty() && value == sanitize_dns_label(value)
}
fn valid_key_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn service_label(s: &str) -> bool {
    s != "koi"
        && s.len() <= 63
        && label(s)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
fn valid_name(s: &str) -> bool {
    let Some((prefix, rest)) = s.split_once('.') else {
        return false;
    };
    s.len() <= 253 && service_label(prefix) && rest.contains('.') && rest.split('.').all(label)
}
fn parse_connect(line: &str) -> io::Result<(&str, MachineKeyId)> {
    let (name, id) = line
        .strip_prefix("KOI/2 connect ")
        .and_then(|s| s.strip_suffix('\n'))
        .and_then(|s| s.split_once(' '))
        .ok_or_else(denied)?;
    if !valid_name(name) || !valid_key_id(id) {
        return Err(denied());
    }
    Ok((name, MachineKeyId(id.to_string())))
}
async fn read_line(s: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<String> {
    let mut line = String::new();
    for _ in 0..416 {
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
