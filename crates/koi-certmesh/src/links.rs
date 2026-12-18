//! The peer layer of ADR-048 section 14: one link for each listed key and
//! one door for every connection that is not yet a link.
//!
//! The table holds one entry per key the roster lists. An entry holds the
//! link's state (the pure rules of `link.rs`) and the one connection that
//! state names: a call in progress or the Joined connection. Dropping a
//! connection's handle ends its task and closes it, so when a link moves on,
//! or the roster stops listing its key, nothing is left behind. The only
//! other state is the catching-up asks in flight, and each names the link
//! and connection it went to.

pub mod asking;
pub mod door;
mod joined;
pub mod talk;

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    net::TcpStream,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector, TlsStream,
    rustls::{ClientConfig, ServerConfig},
};

use crate::{
    document::{Hash, KeyId},
    join::{self, Desk, Waiting},
    keycheck::{self, Identity, KeyCheck},
    link::{Action, ConnId, Ctx, Event, LONGEST_WAIT_MS, Link, Refusal, State, Tried},
    messages::{MAX_CALL, MAX_STAMPS, Message, Summary, What},
    request,
    trust::Trust,
};
use door::{DOOR_TIME, Door, unless_gave_way};
use talk::{ALPN, End, Side, Tls};

/// Plan, named limits.
pub const PRESENCE: Duration = Duration::from_secs(15);
pub const SILENCE: Duration = Duration::from_secs(45);
pub const ANSWER_DEADLINE: Duration = Duration::from_secs(5);
pub const IN_FLIGHT: usize = 4;
pub const READ_RATE: u32 = 256;
/// How long a TCP connect, and then the TLS handshake, may each take before
/// a call counts as unanswered (plan, named limits: handshake). Below the
/// door's time, so a slow handshake cannot hold a door place for its whole
/// time; the door's time bounds the whole opening.
pub const HANDSHAKE: Duration = Duration::from_secs(3);
const _: () = assert!(2 * HANDSHAKE.as_secs() < DOOR_TIME.as_secs());

/// Wall-clock milliseconds, for freshness and the join window.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Answers a member's operation: the caller's key and the call's JSON.
pub type CallHandler = Arc<
    dyn Fn(KeyId, Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<u8>> + Send>>
        + Send
        + Sync,
>;

/// Reads the rosters this machine keeps, newest first, within the bound
/// of one `kept` message. Blocking: it runs on a blocking thread.
pub type KeptReader = Arc<dyn Fn() -> Vec<(u64, Vec<u8>)> + Send + Sync>;

/// A task that ends when its handle is dropped.
struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the Joined connection's writer is given to send.
enum Out {
    Message(Message),
    /// The answer to an ask: what this machine holds when it is written.
    Answer(What),
}

type Pending = Arc<Mutex<BTreeMap<u32, (oneshot::Sender<Vec<u8>>, OwnedSemaphorePermit)>>>;

/// The Joined connection a link owns.
struct Joined {
    _task: Task,
    out: mpsc::Sender<Out>,
    /// What the peer last said it holds.
    heard: Option<Summary>,
    /// What the peer last said of its own last call to this machine: true
    /// if it got an answer or the peer never called (presence).
    answered: Option<bool>,
    /// Operations this machine sent that wait for an answer. Each holds one
    /// of the link's places for operations in flight.
    pending: Pending,
    calls: Arc<Semaphore>,
    /// The keys this machine asked the peer for addresses of.
    asked: Option<Vec<KeyId>>,
}

enum Conn {
    Call(#[allow(dead_code)] Task),
    Joined(Joined),
}

/// One link: its state and the one connection it names.
struct Entry {
    link: Link,
    conn: Option<(ConnId, Conn)>,
    /// The last address this link was Joined at, as the journal keeps it.
    proven: Option<SocketAddr>,
    /// When the roster came to list the key, on this machine's clock.
    since_ms: u64,
}

/// A catching-up ask in flight.
#[derive(Clone, Copy)]
struct Asked {
    key: KeyId,
    conn: ConnId,
    deadline_ms: u64,
}

/// An address with no key: called by the link rules until it shows one.
struct Guess {
    link: Link,
    task: Option<Task>,
}

#[derive(Default)]
struct Table {
    links: BTreeMap<KeyId, Entry>,
    guesses: BTreeMap<SocketAddr, Guess>,
    asking: BTreeMap<What, Asked>,
    /// The link last asked for addresses, so the next ask goes to another.
    address_turn: Option<KeyId>,
}

/// A link as status and the tests read it.
#[derive(Clone, Debug)]
pub struct LinkView {
    pub state: State,
    pub address: Option<SocketAddr>,
    pub proven: bool,
    pub joined_for: Option<Duration>,
    /// How long the roster has listed the key, as this machine knows it.
    pub listed_for: Duration,
    pub refusal: Option<Refusal>,
    pub does_not_hold: bool,
    /// The last call got no answer and the wait is at its longest: the key
    /// has been out of reach for about a minute.
    pub unreachable: bool,
    /// The last call got no answer.
    pub no_answer: bool,
    /// P9, this side: the link last joined on the peer's call after this
    /// machine's own call to that address got no answer. The peer cannot be
    /// called from here. This side says so in its presence, as `answered`
    /// false.
    pub one_way: bool,
    /// P9, the other side: what the peer last said in its presence, while
    /// Joined. False means the peer's own last call to this machine got no
    /// answer: this machine cannot be called from there.
    pub peer_answered: Option<bool>,
    /// The roster hash the peer last said it holds, while Joined.
    pub holds: Option<Hash>,
}

pub struct Links {
    pub trust: Arc<Trust>,
    me: KeyId,
    port: AtomicU16,
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    clock: Clock,
    started: Instant,
    door: Door,
    handler: OnceLock<CallHandler>,
    /// Reads the rosters this machine keeps, for the holder of a
    /// recovery-level key (`crate::kept`).
    kept: OnceLock<KeptReader>,
    /// The requests this machine holds as a keeper while a window runs.
    desk: Desk,
    table: Mutex<Table>,
    /// Wakes the owner of the timers. Its own handle, so the owner holds the
    /// links only while it works.
    wake: Arc<Notify>,
    next_conn: AtomicU64,
    next_call: AtomicU32,
    /// The proven address of each listed key, for the journal.
    addresses: watch::Sender<BTreeMap<KeyId, SocketAddr>>,
    /// Each link's state and refusal, for what status computes from them.
    states: watch::Sender<BTreeMap<KeyId, (State, Option<Refusal>)>>,
    me_weak: Weak<Self>,
}

/// The random part of a wait, from 0 to 1. A failing source gives 0.5:
/// waits still grow, only less spread.
fn jitter() -> f64 {
    let mut r = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut r).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(r)) / f64::from(u32::MAX)
}

/// The handshake configurations: a key is proved, whichever key it is.
/// Which key decides what the conversation says, not whether it happens.
pub fn configs(identity: &Identity) -> crate::Result<(ServerConfig, ClientConfig)> {
    let anyone = KeyCheck::new(Arc::new(|_: &KeyId| true));
    let mut server = keycheck::server_config(identity, anyone.clone())?;
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = keycheck::client_config(identity, anyone)?;
    client.alpn_protocols = vec![ALPN.to_vec()];
    Ok((server, client))
}

/// Connects and completes a handshake within `HANDSHAKE` each.
pub async fn connect(
    client: &Arc<ClientConfig>,
    to: SocketAddr,
) -> io::Result<(KeyId, tokio_rustls::client::TlsStream<TcpStream>)> {
    let tcp = timeout(HANDSHAKE, TcpStream::connect(to))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let tls = timeout(
        HANDSHAKE,
        TlsConnector::from(client.clone()).connect(keycheck::server_name(), tcp),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let key = keycheck::peer_key(tls.get_ref().1)
        .ok_or_else(|| io::Error::other("no machine key"))?
        .id();
    Ok((key, tls))
}

impl Links {
    pub fn new(identity: &Identity, trust: Arc<Trust>, clock: Clock) -> crate::Result<Arc<Self>> {
        let (server, client) = configs(identity)?;
        let links = Arc::new_cyclic(|me_weak| Self {
            trust,
            me: identity.key.id(),
            port: AtomicU16::new(0),
            server: Arc::new(server),
            client: Arc::new(client),
            clock,
            started: Instant::now(),
            door: Door::default(),
            handler: OnceLock::new(),
            kept: OnceLock::new(),
            desk: Desk::default(),
            table: Mutex::default(),
            wake: Arc::default(),
            next_conn: AtomicU64::new(1),
            next_call: AtomicU32::new(1),
            addresses: watch::channel(BTreeMap::new()).0,
            states: watch::channel(BTreeMap::new()).0,
            me_weak: me_weak.clone(),
        });
        let weak = Arc::downgrade(&links);
        links.trust.on_change(Arc::new(move || {
            if let Some(l) = weak.upgrade() {
                l.sync();
            }
        }));
        links.sync();
        tokio::spawn(Self::run(Arc::downgrade(&links)));
        Ok(links)
    }

    pub fn me(&self) -> KeyId {
        self.me
    }

    /// The peer port this machine listens on, stated in every opening.
    pub fn set_listen_port(&self, port: u16) {
        self.port.store(port, Ordering::Relaxed);
    }

    pub fn set_kept(&self, kept: KeptReader) {
        let _ = self.kept.set(kept);
    }

    pub fn set_handler(&self, handler: CallHandler) {
        let _ = self.handler.set(handler);
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Milliseconds on the link timers' own clock.
    fn tick(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn arc(&self) -> Arc<Self> {
        self.me_weak.upgrade().expect("links in use")
    }

    fn ctx(&self, key: Option<KeyId>) -> Ctx {
        Ctx {
            now_ms: self.tick(),
            lower: key.is_none_or(|k| self.me < k),
            jitter: jitter(),
            fresh: self.next_conn.fetch_add(1, Ordering::Relaxed),
        }
    }

    // ---- what other parts read -------------------------------------------

    /// The keys whose link is Joined: the answer to which peers are verified.
    pub fn verified(&self) -> BTreeSet<KeyId> {
        let t = self.table.lock().expect("links");
        t.links
            .iter()
            .filter(|(_, e)| e.link.state == State::Joined)
            .map(|(k, _)| *k)
            .collect()
    }

    /// The roster each Joined peer last said it holds.
    pub fn holds(&self) -> BTreeMap<KeyId, Hash> {
        self.links()
            .into_iter()
            .filter_map(|(k, l)| Some((k, l.holds?)))
            .collect()
    }

    pub fn links(&self) -> BTreeMap<KeyId, LinkView> {
        let now = self.tick();
        let t = self.table.lock().expect("links");
        t.links
            .iter()
            .map(|(k, e)| {
                let l = &e.link;
                let (holds, peer_answered) = match &e.conn {
                    Some((_, Conn::Joined(j))) => (j.heard.as_ref().map(|h| h.roster), j.answered),
                    _ => (None, None),
                };
                let view = LinkView {
                    state: l.state,
                    address: l.address.map(|a| a.at),
                    proven: l.address.is_some_and(|a| a.proven),
                    joined_for: l
                        .joined_ms
                        .map(|j| Duration::from_millis(now.saturating_sub(j))),
                    listed_for: Duration::from_millis(now.saturating_sub(e.since_ms)),
                    refusal: l.refusal,
                    // P5: Joined again after its last join ended early, and
                    // not yet Joined for as long as its wait has grown to. A
                    // link that holds that long, or whose peer stopped and no
                    // longer answers, does not say so.
                    does_not_hold: l.does_not_hold()
                        && l.state == State::Joined
                        && l.joined_ms
                            .is_some_and(|j| now.saturating_sub(j) < l.wait_ms),
                    unreachable: l.tried == Some(Tried::NoAnswer) && l.wait_ms >= LONGEST_WAIT_MS,
                    no_answer: l.tried == Some(Tried::NoAnswer),
                    one_way: l.one_way,
                    peer_answered,
                    holds,
                };
                (*k, view)
            })
            .collect()
    }

    /// The proven address of each listed key, and every change to it.
    pub fn addresses(&self) -> watch::Receiver<BTreeMap<KeyId, SocketAddr>> {
        self.addresses.subscribe()
    }

    /// Each link's state and refusal, and every change to them.
    pub fn changes(&self) -> watch::Receiver<BTreeMap<KeyId, (State, Option<Refusal>)>> {
        self.states.subscribe()
    }

    /// What the table and the door hold: links, keyless guesses, asks in
    /// flight, and the door's places (strangers, known addresses).
    #[cfg(test)]
    pub(crate) fn census(&self) -> (usize, usize, usize, (usize, usize)) {
        let t = self.table.lock().expect("links");
        (
            t.links.len(),
            t.guesses.len(),
            t.asking.len(),
            self.door.count(),
        )
    }

    /// Ends every link's connection and call, as a stopping daemon does.
    /// Each connection task holds the links, so this is what lets them go.
    pub fn stop(&self) {
        let taken = std::mem::take(&mut *self.table.lock().expect("links"));
        drop(taken);
    }

    // ---- what other parts tell -------------------------------------------

    /// An address for a key: a guess, from the journal, discovery, a join
    /// string or a held request. Only a link that joins proves it, and none
    /// is passed on before then. `proven` marks one the journal kept, which
    /// stays the journal's address until a link proves another.
    pub fn tell(&self, key: KeyId, at: SocketAddr, proven: bool) {
        let mut t = self.table.lock().expect("links");
        if let Some(e) = t.links.get_mut(&key)
            && proven
            && e.proven.is_none()
        {
            e.proven = Some(at);
        }
        self.apply(&mut t, key, Event::Told(at));
        drop(t);
        self.publish();
        self.wake.notify_one();
    }

    /// An address with no key, such as one named in the settings. It is
    /// called until it shows a key, and then told to that key's link.
    pub fn guess(&self, at: SocketAddr) {
        let mut t = self.table.lock().expect("links");
        if t.guesses.contains_key(&at) {
            return;
        }
        let link = Link::new()
            .step(Event::Told(at), &self.ctx(None))
            .link
            .expect("kept");
        t.guesses.insert(at, Guess { link, task: None });
        drop(t);
        self.wake.notify_one();
    }

    // ---- the table -------------------------------------------------------

    /// Follows the roster: a link for each listed key and no other, and no
    /// Joined link with a key this machine no longer accepts.
    fn sync(&self) {
        let view = self.trust.view();
        let now = self.tick();
        let mut t = self.table.lock().expect("links");
        let gone: Vec<KeyId> = t
            .links
            .keys()
            .filter(|k| !view.listed.contains(*k))
            .copied()
            .collect();
        for k in gone {
            self.apply(&mut t, k, Event::Unlisted);
        }
        let new: Vec<KeyId> = view
            .listed
            .iter()
            .filter(|k| **k != self.me && !t.links.contains_key(*k))
            .copied()
            .collect();
        let added = !new.is_empty();
        let window = self
            .trust
            .held()
            .current()
            .roster
            .join
            .map(|w| w.deadline_ms);
        let waiting = if added {
            self.desk.list(window)
        } else {
            Vec::new()
        };
        for k in new {
            t.links.insert(
                k,
                Entry {
                    link: Link::new(),
                    conn: None,
                    proven: None,
                    since_ms: now,
                },
            );
            // A machine whose request this keeper held is now listed: the
            // address the request came from is a guess for its link.
            if let Some(w) = waiting
                .iter()
                .find(|w| w.request.request.key.id() == k && w.port != 0)
            {
                self.apply(&mut t, k, Event::Told(SocketAddr::new(w.from, w.port)));
            }
        }
        // A newly listed key has no address: a Joined link is asked for it
        // (ADR-048 section 14, addresses).
        if added {
            self.ask_addresses(&mut t, None);
        }
        let refused: Vec<KeyId> = t
            .links
            .iter()
            .filter(|(k, e)| e.link.state == State::Joined && !view.accepts(k))
            .map(|(k, _)| *k)
            .collect();
        for k in refused {
            self.apply(&mut t, k, Event::StopAccepting);
        }
        self.catch_up(&mut t);
        drop(t);
        self.publish();
        self.wake.notify_one();
    }

    /// Steps one link and carries out what the rules say.
    fn apply(&self, t: &mut Table, key: KeyId, event: Event) {
        let Some(entry) = t.links.get_mut(&key) else {
            return;
        };
        let stepped = entry.link.step(event, &self.ctx(Some(key)));
        for action in &stepped.actions {
            match *action {
                Action::Close(c) => {
                    if entry.conn.as_ref().is_some_and(|(id, _)| *id == c) {
                        entry.conn = None;
                    }
                }
                Action::Call { conn, to } => {
                    let links = self.arc();
                    let task = tokio::spawn(async move { links.call_link(key, conn, to).await });
                    entry.conn = Some((conn, Conn::Call(Task(task))));
                }
            }
        }
        let Some(link) = stepped.link else {
            t.links.remove(&key);
            t.asking.retain(|_, a| a.key != key);
            return;
        };
        entry.link = link;
        // The link names at most one connection and owns only that one. A
        // conversation that just became the link hands its stream over
        // after this step.
        if entry.conn.as_ref().map(|(id, _)| *id) != link.conn
            && !matches!(event, Event::Became { .. })
        {
            entry.conn = None;
        }
        if let Some(at) = link.proven() {
            entry.proven = Some(at);
        }
        t.asking.retain(|_, a| {
            a.key != key || (Some(a.conn) == link.conn && link.state == State::Joined)
        });
        if matches!(event, Event::NoAnswer { .. }) && link.tried == Some(Tried::NoAnswer) {
            self.ask_addresses(t, None);
        }
    }

    /// A conversation with `key` became a link on connection `conn`.
    fn became(&self, key: KeyId, conn: ConnId, at: SocketAddr, called: bool, tls: Box<Tls>) {
        let mut t = self.table.lock().expect("links");
        self.apply(&mut t, key, Event::Became { conn, at, called });
        let Some(entry) = t.links.get_mut(&key) else {
            return;
        };
        if entry.link.state != State::Joined || entry.link.conn != Some(conn) {
            if entry.conn.as_ref().map(|(id, _)| *id) != entry.link.conn {
                entry.conn = None;
            }
            return;
        }
        let (out, rx) = mpsc::channel(16);
        let pending: Pending = Arc::default();
        let task = {
            let links = self.arc();
            let pending = pending.clone();
            tokio::spawn(async move {
                let end = joined::run(&links, key, conn, *tls, rx, pending).await;
                links.event(key, end);
            })
        };
        entry.conn = Some((
            conn,
            Conn::Joined(Joined {
                _task: Task(task),
                out,
                heard: None,
                pending,
                calls: Arc::new(Semaphore::new(IN_FLIGHT)),
                asked: None,
                answered: None,
            }),
        ));
        self.ask_addresses(&mut t, Some(key));
        drop(t);
        self.publish();
        self.wake.notify_one();
    }

    fn event(&self, key: KeyId, event: Event) {
        let mut t = self.table.lock().expect("links");
        self.apply(&mut t, key, event);
        self.catch_up(&mut t);
        drop(t);
        self.publish();
        self.wake.notify_one();
    }

    /// Publishes what the journal and status read, when it changed.
    fn publish(&self) {
        let (addresses, states) = {
            let t = self.table.lock().expect("links");
            let addresses: BTreeMap<KeyId, SocketAddr> = t
                .links
                .iter()
                .filter_map(|(k, e)| e.proven.map(|a| (*k, a)))
                .collect();
            let states: BTreeMap<KeyId, (State, Option<Refusal>)> = t
                .links
                .iter()
                .map(|(k, e)| (*k, (e.link.state, e.link.refusal)))
                .collect();
            (addresses, states)
        };
        self.addresses.send_if_modified(|a| {
            let changed = *a != addresses;
            *a = addresses;
            changed
        });
        self.states.send_if_modified(|s| {
            let changed = *s != states;
            *s = states;
            changed
        });
    }

    // ---- catching up -------------------------------------------------------

    /// Asks for one roster and one set of stamps at a time, each from the
    /// link Joined longest among those ahead.
    fn catch_up(&self, t: &mut Table) {
        let ours = self.trust.summary();
        for what in [What::Roster, What::Stamps] {
            if t.asking.contains_key(&what) {
                continue;
            }
            let best = t
                .links
                .iter()
                .filter_map(|(k, e)| match (&e.conn, e.link.joined_ms) {
                    (Some((id, Conn::Joined(j))), Some(since)) => {
                        let h = j.heard.as_ref()?;
                        let ahead = match what {
                            What::Roster => {
                                h.rank() > ours.rank() && !self.trust.not_followed(&h.roster)
                            }
                            What::Stamps => ours.stamps_behind(h),
                        };
                        ahead.then_some((since, *k, *id))
                    }
                    _ => None,
                })
                .min();
            let Some((_, key, conn)) = best else {
                continue;
            };
            let Some((_, Conn::Joined(j))) = &t.links[&key].conn else {
                continue;
            };
            if j.out.try_send(Out::Message(Message::Ask(what))).is_ok() {
                t.asking.insert(
                    what,
                    Asked {
                        key,
                        conn,
                        deadline_ms: self.tick() + ANSWER_DEADLINE.as_millis() as u64,
                    },
                );
            }
        }
    }

    /// If `key`'s connection `conn` was asked for `what`, stops the ask's
    /// deadline and returns what the peer last said it holds. The ask stays
    /// on the list until its answer is taken: while a roster is being
    /// verified, nothing asks for it again.
    fn answered(&self, key: KeyId, conn: ConnId, what: What) -> Option<Summary> {
        let mut t = self.table.lock().expect("links");
        let asked = t.asking.get_mut(&what)?;
        if asked.key != key || asked.conn != conn {
            return None;
        }
        asked.deadline_ms = u64::MAX;
        match &t.links.get(&key)?.conn {
            Some((_, Conn::Joined(j))) => j.heard.clone(),
            _ => None,
        }
    }

    /// Takes the answered ask off the list and runs the next asks.
    fn after_answer(&self, key: KeyId, conn: ConnId, what: What) {
        let mut t = self.table.lock().expect("links");
        if t.asking
            .get(&what)
            .is_some_and(|a| a.key == key && a.conn == conn)
        {
            t.asking.remove(&what);
        }
        self.catch_up(&mut t);
        drop(t);
        self.wake.notify_one();
    }

    fn heard(&self, key: KeyId, conn: ConnId, summary: Summary, answered: bool) {
        let mut t = self.table.lock().expect("links");
        if let Some(Entry {
            conn: Some((id, Conn::Joined(j))),
            ..
        }) = t.links.get_mut(&key)
            && *id == conn
        {
            j.heard = Some(summary);
            j.answered = Some(answered);
        }
        self.catch_up(&mut t);
    }

    /// What this side says in its presence on `key`'s link: whether its own
    /// last call to that peer got an answer. The last call that counts is
    /// the one to the address the link now holds, so false is exactly the
    /// link's `one_way`; a call to an address the peer has left says
    /// nothing. True if this machine never called.
    fn own_answered(&self, key: &KeyId) -> bool {
        let t = self.table.lock().expect("links");
        !t.links.get(key).is_some_and(|e| e.link.one_way)
    }

    // ---- addresses ---------------------------------------------------------

    /// Asks a Joined link for the keys that have no address or whose last
    /// call got no answer: `on` when it just joined, else the next in turn.
    fn ask_addresses(&self, t: &mut Table, on: Option<KeyId>) {
        let need: Vec<KeyId> = t
            .links
            .iter()
            .filter(|(_, e)| {
                e.link.state != State::Joined
                    && (e.link.address.is_none() || e.link.tried == Some(Tried::NoAnswer))
            })
            .map(|(k, _)| *k)
            .collect();
        if need.is_empty() {
            return;
        }
        let free = |e: &Entry| matches!(&e.conn, Some((_, Conn::Joined(j))) if j.asked.is_none());
        let pick = match on {
            Some(k) => t.links.get(&k).is_some_and(free).then_some(k),
            None => {
                let after = t.address_turn;
                let joined: Vec<KeyId> = t
                    .links
                    .iter()
                    .filter(|(_, e)| free(e))
                    .map(|(k, _)| *k)
                    .collect();
                joined
                    .iter()
                    .find(|k| after.is_none_or(|a| **k > a))
                    .or(joined.first())
                    .copied()
            }
        };
        let Some(pick) = pick else {
            return;
        };
        let keys: Vec<KeyId> = need.into_iter().filter(|k| *k != pick).collect();
        if keys.is_empty() {
            return;
        }
        t.address_turn = Some(pick);
        if let Some(Entry {
            conn: Some((_, Conn::Joined(j))),
            ..
        }) = t.links.get_mut(&pick)
            && j.out
                .try_send(Out::Message(Message::AskAddresses(keys.clone())))
                .is_ok()
        {
            j.asked = Some(keys);
        }
    }

    /// The proven addresses of the keys asked for, as far as this machine
    /// proved them.
    fn proven_of(&self, keys: &[KeyId]) -> Vec<(KeyId, SocketAddr)> {
        let t = self.table.lock().expect("links");
        keys.iter()
            .filter_map(|k| Some((*k, t.links.get(k)?.link.proven()?)))
            .collect()
    }

    /// An answer to an address ask. False when it was not asked for, or
    /// names a key that was not asked about.
    fn take_addresses(&self, key: KeyId, conn: ConnId, list: Vec<(KeyId, SocketAddr)>) -> bool {
        let mut t = self.table.lock().expect("links");
        let asked = match t.links.get_mut(&key) {
            Some(Entry {
                conn: Some((id, Conn::Joined(j))),
                ..
            }) if *id == conn => j.asked.take(),
            _ => None,
        };
        let Some(asked) = asked else {
            return false;
        };
        if list.iter().any(|(k, _)| !asked.contains(k)) {
            return false;
        }
        for (k, at) in list {
            self.apply(&mut t, k, Event::Told(at));
        }
        drop(t);
        self.wake.notify_one();
        true
    }

    // ---- operations --------------------------------------------------------

    /// Asks a Joined member for an operation. At most `IN_FLIGHT` wait for an
    /// answer on one link; the rest are held back here.
    pub async fn call(&self, peer: KeyId, body: Vec<u8>) -> io::Result<Vec<u8>> {
        if body.len() > MAX_CALL {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "call too large",
            ));
        }
        let (out, calls, pending) = {
            let t = self.table.lock().expect("links");
            match t.links.get(&peer).and_then(|e| e.conn.as_ref()) {
                Some((_, Conn::Joined(j))) => (j.out.clone(), j.calls.clone(), j.pending.clone()),
                _ => return Err(io::ErrorKind::NotConnected.into()),
            }
        };
        let gone = || io::Error::from(io::ErrorKind::ConnectionAborted);
        let late = || io::Error::from(io::ErrorKind::TimedOut);
        let permit = timeout(ANSWER_DEADLINE, calls.acquire_owned())
            .await
            .map_err(|_| late())?
            .map_err(|_| gone())?;
        let id = self.next_call.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        pending.lock().expect("pending").insert(id, (tx, permit));
        drop(pending);
        out.send(Out::Message(Message::Call(id, body)))
            .await
            .map_err(|_| gone())?;
        timeout(ANSWER_DEADLINE, rx)
            .await
            .map_err(|_| late())?
            .map_err(|_| gone())
    }

    // ---- connections -------------------------------------------------------

    /// Serves one inbound connection at the door.
    pub async fn serve(self: &Arc<Self>, tcp: TcpStream) {
        let Ok(source) = tcp.peer_addr() else {
            return;
        };
        let known = {
            let t = self.table.lock().expect("links");
            t.links
                .values()
                .any(|e| e.link.address.is_some_and(|a| a.at.ip() == source.ip()))
        };
        let Some(place) = self.door.enter(source.ip(), known) else {
            return;
        };
        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let work = async {
            let tls = TlsAcceptor::from(self.server.clone()).accept(tcp).await?;
            let key = keycheck::peer_key(tls.get_ref().1)
                .ok_or_else(|| io::Error::other("no machine key"))?
                .id();
            let end = talk::converse(&**self, TlsStream::from(tls), key, false, source).await?;
            Ok::<_, io::Error>((key, end))
        };
        let Some(Ok(Ok((key, end)))) =
            unless_gave_way(&place.gave_way, timeout(DOOR_TIME, work)).await
        else {
            return;
        };
        drop(place);
        match end {
            End::Link { tls, port } => {
                self.became(key, conn, SocketAddr::new(source.ip(), port), false, tls)
            }
            End::Refused(refusal) => self.event(
                key,
                Event::KnockRefused {
                    conn,
                    called: false,
                    refusal,
                },
            ),
        }
    }

    /// The call a link's rules started: connect, prove keys, open.
    async fn call_link(self: Arc<Self>, key: KeyId, conn: ConnId, to: SocketAddr) {
        let work = async {
            let (found, tls) = connect(&self.client, to).await?;
            // A call that reaches a different key counts as no answer.
            if found != key {
                return Err(io::Error::other("another key answered"));
            }
            talk::converse(&*self, TlsStream::from(tls), key, true, to).await
        };
        let event = match timeout(DOOR_TIME, work).await {
            Ok(Ok(End::Link { tls, .. })) => return self.became(key, conn, to, true, tls),
            Ok(Ok(End::Refused(refusal))) => Event::KnockRefused {
                conn,
                called: true,
                refusal,
            },
            _ => Event::NoAnswer { conn },
        };
        self.event(key, event);
    }

    /// The requests this machine holds as a keeper.
    pub fn desk(&self) -> &Desk {
        &self.desk
    }

    /// Holds a join request read on a keeper while its window runs, then
    /// checks that the newcomer's own peer port answers with its key.
    fn hold_request(&self, key: &KeyId, from: SocketAddr, frame: &[u8]) {
        let now = self.now();
        let held = self.trust.held();
        let Some(window) = join::window(&held, &self.me, now) else {
            // Outside a window the request is not parsed (J4).
            return;
        };
        if held.lists(key) {
            return;
        }
        let Ok(verified) = request::verify_request(&held.pin, frame) else {
            return;
        };
        if verified.request.key.id() != *key {
            return;
        }
        let first = self.desk.hold(
            window,
            Waiting {
                request: verified,
                from: from.ip(),
                port: from.port(),
                answers: false,
                received_ms: now,
            },
        );
        if first == Some(true) && from.port() != 0 {
            let Some(links) = self.me_weak.upgrade() else {
                return;
            };
            let key = *key;
            tokio::spawn(async move {
                let answers = links.probe(from).await.is_ok_and(|k| k == key);
                links.desk.mark_answers(&key, answers);
            });
        }
    }

    /// Completes a handshake with whatever answers at `to` and returns the
    /// key it proved. Says nothing.
    pub async fn probe(&self, to: SocketAddr) -> io::Result<KeyId> {
        let (key, mut tls) = connect(&self.client, to).await?;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
        Ok(key)
    }

    /// Calls a keyless address once, and tells its key's link.
    async fn try_guess(self: Arc<Self>, at: SocketAddr, conn: ConnId) {
        let found = self.probe(at).await;
        let mut t = self.table.lock().expect("links");
        match t.guesses.get(&at) {
            Some(g) if g.link.conn == Some(conn) => {}
            _ => return,
        }
        match found {
            Ok(key) if key == self.me => {
                t.guesses.remove(&at);
            }
            Ok(key) if t.links.contains_key(&key) => {
                t.guesses.remove(&at);
                self.apply(&mut t, key, Event::Told(at));
            }
            _ => {
                let ctx = self.ctx(None);
                let g = t.guesses.get_mut(&at).expect("checked");
                g.link = g
                    .link
                    .step(Event::NoAnswer { conn }, &ctx)
                    .link
                    .expect("kept");
                // This task ends here; dropping its own handle is harmless.
                g.task = None;
            }
        }
        drop(t);
        self.wake.notify_one();
    }

    /// The owner of every timer: calls that are due, and asks past their
    /// deadline. Ends when the links are dropped.
    async fn run(weak: Weak<Self>) {
        loop {
            let Some(links) = weak.upgrade() else {
                return;
            };
            let notify = links.wake.clone();
            let wake = notify.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            let next = links.turn();
            drop(links);
            let wait = Duration::from_millis(next.clamp(10, 1_000));
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = wake => {}
            }
        }
    }

    /// One turn of the owner. Returns the milliseconds to the next due time.
    fn turn(&self) -> u64 {
        let now = self.tick();
        let mut t = self.table.lock().expect("links");
        let late: Vec<Asked> = t
            .asking
            .values()
            .filter(|a| a.deadline_ms <= now)
            .copied()
            .collect();
        for a in late {
            // A peer that does not answer in time breaks a rule (P2).
            t.asking.retain(|_, x| x.key != a.key || x.conn != a.conn);
            self.apply(&mut t, a.key, Event::Broke { conn: a.conn });
        }
        let due: Vec<KeyId> = t
            .links
            .iter()
            .filter(|(_, e)| e.link.call_due().is_some_and(|d| d <= now))
            .map(|(k, _)| *k)
            .collect();
        for k in due {
            self.apply(&mut t, k, Event::TimeToCall);
        }
        let guesses: Vec<SocketAddr> = t
            .guesses
            .iter()
            .filter(|(_, g)| g.link.call_due().is_some_and(|d| d <= now))
            .map(|(a, _)| *a)
            .collect();
        for at in guesses {
            let ctx = self.ctx(None);
            let g = t.guesses.get_mut(&at).expect("listed");
            let stepped = g.link.step(Event::TimeToCall, &ctx);
            g.link = stepped.link.expect("kept");
            if !stepped.actions.is_empty() {
                let links = self.arc();
                g.task = Some(Task(tokio::spawn(links.try_guess(at, ctx.fresh))));
            }
        }
        self.catch_up(&mut t);
        let next = t
            .links
            .values()
            .filter_map(|e| e.link.call_due())
            .chain(t.guesses.values().filter_map(|g| g.link.call_due()))
            .chain(t.asking.values().map(|a| a.deadline_ms))
            .min();
        drop(t);
        self.publish();
        next.map_or(1_000, |n| n.saturating_sub(now))
    }
}

impl Side for Links {
    fn pin(&self) -> Option<Hash> {
        Some(self.trust.view().pin)
    }

    fn port(&self) -> u16 {
        self.port.load(Ordering::Relaxed)
    }

    fn accepts(&self, key: &KeyId) -> bool {
        let now = self.tick();
        self.trust.view().accepts(key)
            && self
                .table
                .lock()
                .expect("links")
                .links
                .get(key)
                .is_some_and(|e| e.link.accepts_now(now))
    }

    fn evidence(&self, key: &KeyId, _called: bool) -> Vec<Message> {
        // A roster is shown only to a machine it lists.
        let Some((proof, stamps)) = self.trust.proof_for(key) else {
            return Vec::new();
        };
        vec![
            Message::Proof(proof.iter().map(|f| f.to_vec()).collect()),
            Message::Stamps(stamps.iter().take(MAX_STAMPS).map(|s| s.to_vec()).collect()),
        ]
    }

    async fn take_proof(&self, _key: &KeyId, frames: Vec<Vec<u8>>) {
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let _ = self.trust.offer(&refs, self.now()).await;
    }

    fn take_stamps(&self, stamps: Vec<Vec<u8>>) {
        for s in stamps {
            let _ = self.trust.stamp(&s, self.now());
        }
    }

    /// The door reads a request only on a keeper while a join window runs
    /// (ADR-048 section 14). Outside one it is not parsed (J4).
    fn take_request(&self, key: &KeyId, from: SocketAddr, frame: Vec<u8>) {
        self.hold_request(key, from, &frame);
    }

    fn recovery(&self) -> Option<crate::recovery::Showing> {
        let held = self.trust.held();
        let kept = self.kept.get().cloned();
        Some(crate::recovery::Showing {
            me: self.me,
            keys: held
                .current()
                .roster
                .authority
                .recovery
                .iter()
                .filter_map(|k| {
                    let evidence = crate::recovery::evidence_for(&held, &k.key)?;
                    Some((k.key.clone(), evidence))
                })
                .collect(),
            proof: held.proof.frames().iter().map(|f| f.to_vec()).collect(),
            refuses: held.refused(),
            kept: Box::new(move || kept.map(|k| k()).unwrap_or_default()),
        })
    }
}

#[cfg(test)]
mod tests;
