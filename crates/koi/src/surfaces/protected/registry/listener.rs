//! Only parse ClientHello on the shared port. The selected worker owns TLS
//! and HTTP for the entire connection, including keep-alive and streaming.
use super::*;
use std::sync::{Mutex, Weak};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio_rustls::{LazyConfigAcceptor, StartHandshake};

#[derive(Clone)]
struct Budgets {
    hello: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
}
impl Budgets {
    fn new() -> Self {
        Self {
            hello: Arc::new(Semaphore::new(128)),
            sessions: Arc::new(Semaphore::new(128)),
        }
    }
}

struct Job {
    start: StartHandshake<TcpStream>,
    _global: OwnedSemaphorePermit,
    _local: OwnedSemaphorePermit,
}
struct Destination {
    tx: mpsc::Sender<Job>,
    slots: Arc<Semaphore>,
}
type Table = Mutex<HashMap<String, Destination>>;
type Dispatch = Weak<Table>;

// Workers lease their port only after checking the current roster. The
// final lease closes the listener, even if its manifest stays configured.
pub(super) struct Ports {
    live: tokio::sync::Mutex<HashMap<SocketAddr, Weak<Port>>>,
    budgets: Budgets,
}

impl Ports {
    pub(super) fn new() -> Self {
        Self {
            live: Default::default(),
            budgets: Budgets::new(),
        }
    }
    pub(super) async fn prune(&self) {
        self.live
            .lock()
            .await
            .retain(|_, port| port.strong_count() > 0);
    }
    async fn lease(&self, addr: SocketAddr) -> io::Result<Arc<Port>> {
        let mut ports = self.live.lock().await;
        if let Some(port) = ports.get(&addr).and_then(Weak::upgrade)
            && !port.task.is_finished()
        {
            return Ok(port);
        }
        let port = Arc::new(Port::bind(addr, self.budgets.clone()).await?);
        ports.insert(addr, Arc::downgrade(&port));
        Ok(port)
    }
}

struct Port {
    dispatch: Dispatch,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Port {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Port {
    async fn bind(addr: SocketAddr, budgets: Budgets) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let routes = Arc::new(Table::default());
        let dispatch = Arc::downgrade(&routes);
        let task = tokio::spawn(async move {
            let mut pending = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    Some(_) = pending.join_next(), if !pending.is_empty() => {}
                    result = listener.accept() => {
                        let Ok((socket, peer)) = result else {break};
                        if !peer.ip().to_canonical().is_loopback() {continue;}
                        let Ok(permit) = budgets.hello.clone().try_acquire_owned() else {continue};
                        let table = Arc::downgrade(&routes);
                        let sessions = budgets.sessions.clone();
                        pending.spawn(async move {
                            let _permit = permit;
                            let _ = timeout(DEADLINE,dispatch_hello(socket, table, sessions)).await;
                        });
                    }
                }
            }
        });
        Ok(Self { dispatch, task })
    }
}

async fn dispatch_hello(
    socket: TcpStream,
    table: Dispatch,
    sessions: Arc<Semaphore>,
) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let start = LazyConfigAcceptor::new(Default::default(), socket).await?;
    let hello = start.client_hello();
    let host = hello.server_name().ok_or_else(denied)?;
    let table = table.upgrade().ok_or_else(denied)?;
    let routes = table.lock().expect("viewer dispatch");
    let dest = routes.get(host).ok_or_else(denied)?;
    // Never queue behind an overloaded sibling or transfer to another SNI.
    let local = dest
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| denied())?;
    let global = sessions.try_acquire_owned().map_err(|_| denied())?;
    dest.tx
        .try_send(Job {
            start,
            _local: local,
            _global: global,
        })
        .map_err(|_| denied())
}

struct Registration(Dispatch, String);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(table) = self.0.upgrade() {
            table.lock().expect("viewer dispatch").remove(&self.1);
        }
    }
}

pub(super) async fn run(
    ports: Arc<Ports>,
    config: Config,
    node: Arc<CertmeshNode>,
    publish: impl FnOnce(Status),
) -> &'static str {
    let route = match Route::prepare(config, node) {
        Ok(route) => Arc::new(route),
        Err(reason) => return reason,
    };
    let Some(viewer) = &route.viewer else {
        return "configuration_unavailable";
    };
    let Ok(port) = ports.lease(route.config.listen).await else {
        return "bind_failed";
    };
    let dispatch = port.dispatch.clone();
    let host = viewer.authority.split(':').next().unwrap().to_owned();
    let (tx, mut rx) = mpsc::channel(SESSION_LIMIT);
    {
        let Some(table) = dispatch.upgrade() else {
            return "listener_unavailable";
        };
        let mut routes = table.lock().expect("viewer dispatch");
        if routes.contains_key(&host) {
            return "conflict";
        }
        routes.insert(
            host.clone(),
            Destination {
                tx,
                slots: Arc::new(Semaphore::new(SESSION_LIMIT)),
            },
        );
    }
    let _registration = Registration(dispatch, host);
    if route.current().is_err() {
        return "stale_roster";
    }
    publish(route.status());
    let mut sessions = JoinSet::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let renewal = tokio::time::sleep(Duration::from_secs(86400));
    tokio::pin!(renewal);
    loop {
        tokio::select! {
            biased;
            _ = tick.tick() => if route.current().is_err() {return "stale_roster"},
            _ = &mut renewal => return "reloading",
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            job = rx.recv() => {
                let Some(Job{start,_local,_global}) = job else {return "listener_unavailable"};
                let route = route.clone();
                sessions.spawn(async move {
                    let _permits = (_local, _global);
                    route.current()?;
                    let tls = timeout(DEADLINE, start.into_stream(route.acceptor.config().clone())).await??;
                    route.serve_tls(tls).await
                });
            }
        }
    }
}
