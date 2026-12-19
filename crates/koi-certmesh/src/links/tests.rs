//! The peer layer with real loopback TLS between machines in one process.
//! A raw peer, written here from the message table, plays a member that
//! breaks the rules.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use aws_lc_rs::signature::PqdsaKeyPair;
use tokio::{io::AsyncWriteExt, net::TcpListener};

use super::*;
use crate::{
    chain::Held,
    document::{self as doc, Request, Role},
    messages::{Part, VERSIONS, encode, read},
    testkit::*,
};

fn identity(key: &PqdsaKeyPair) -> Identity {
    Identity::from_pkcs8(key.to_pkcs8v1().unwrap().as_ref()).unwrap()
}

fn clock(now: &Arc<AtomicU64>) -> Clock {
    let now = now.clone();
    Arc::new(move || now.load(Ordering::SeqCst))
}

fn now0() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(T0 + 10))
}

struct Machine {
    links: Arc<Links>,
    address: SocketAddr,
    key: KeyId,
    accepting: tokio::task::JoinHandle<()>,
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.accepting.abort();
        self.links.stop();
    }
}

/// A machine holding `proof` (genesis first), listening on loopback.
async fn machine(
    mesh: &Mesh,
    key: &PqdsaKeyPair,
    proof: &[&[u8]],
    now: &Arc<AtomicU64>,
) -> Machine {
    let mut held = Held::found(mesh.pin, &mesh.genesis).unwrap();
    if proof.len() > 1 {
        held.offer(proof).unwrap();
    }
    let trust = Arc::new(Trust::new(held, now.load(Ordering::SeqCst)));
    machine_trusting(trust, key, now).await
}

async fn machine_trusting(trust: Arc<Trust>, key: &PqdsaKeyPair, now: &Arc<AtomicU64>) -> Machine {
    let links = Links::new(&identity(key), trust, clock(now)).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    links.set_listen_port(address.port());
    let serving = Arc::downgrade(&links);
    let accepting = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Some(l) = serving.upgrade() else { return };
            tokio::spawn(async move { l.serve(tcp).await });
        }
    });
    Machine {
        key: links.me(),
        links,
        address,
        accepting,
    }
}

fn introduce(from: &Machine, to: &Machine) {
    from.links.tell(to.key, to.address, false);
}

async fn until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    start.elapsed()
}

fn state(m: &Machine, of: &KeyId) -> Option<State> {
    m.links.links().get(of).map(|l| l.state)
}

/// Roster 1: machines 0 to 2.
fn three(mesh: &Mesh) -> Vec<u8> {
    mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    )
}

// ---- a raw peer ---------------------------------------------------------

/// Presence from a raw peer that never called: it says its calls are
/// answered.
fn holds(summary: Summary) -> Message {
    Message::Holds {
        summary,
        answered: true,
    }
}

/// A raw peer that opened a conversation saying it accepts.
struct Raw {
    tls: Tls,
}

impl Raw {
    async fn join(key: &PqdsaKeyPair, to: SocketAddr) -> Self {
        Self::open(key, to, VERSIONS.to_vec()).await
    }

    async fn open(key: &PqdsaKeyPair, to: SocketAddr, versions: Vec<u16>) -> Self {
        let (_, client) = configs(&identity(key)).unwrap();
        let (_, tls) = connect(&Arc::new(client), to).await.unwrap();
        let mut raw = Self {
            tls: TlsStream::from(tls),
        };
        raw.send(&Message::Open {
            port: 0,
            accepts: true,
            versions,
        })
        .await;
        raw
    }

    async fn send(&mut self, m: &Message) {
        self.tls.write_all(&encode(m)).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    async fn next(&mut self, part: Part) -> Option<Message> {
        read(&mut self.tls, part, None).await.ok().flatten()
    }

    /// Reads until the connection ends; returns how long that took.
    async fn until_closed(&mut self, limit: Duration) -> Duration {
        let start = Instant::now();
        loop {
            match tokio::time::timeout(limit, self.next(Part::Link)).await {
                Ok(Some(_)) => {}
                Ok(None) => return start.elapsed(),
                Err(_) => panic!("still open after {limit:?}"),
            }
        }
    }
}

// ---- the tests ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listed_machines_join_and_a_key_the_roster_does_not_list_is_shown_nothing() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    // Machine 3 holds the first roster, which lists only machine 0.
    let d = machine(&mesh, &mesh.machines[3], &[&mesh.genesis], &now).await;
    introduce(&b, &a);
    introduce(&d, &a);
    until("A and B joined", Duration::from_secs(3), || {
        a.links.verified().contains(&b.key) && b.links.verified().contains(&a.key)
    })
    .await;
    until("D refused by A", Duration::from_secs(3), || {
        state(&d, &a.key) == Some(State::Refused)
    })
    .await;
    assert_eq!(d.links.links()[&a.key].refusal, Some(Refusal::ByPeer));
    // A has no link for D and showed it nothing.
    assert!(!a.links.links().contains_key(&d.key));
    assert_eq!(d.links.trust.view().number, 0);
    // D showed A its roster, which lists A; a lower roster changes nothing.
    assert_eq!(a.links.trust.view().number, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_reaches_every_joined_member_within_a_second_and_never_the_removed() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    let c = machine(&mesh, &mesh.machines[2], &[&mesh.genesis, &all], &now).await;
    introduce(&b, &a);
    introduce(&c, &a);
    introduce(&c, &b);
    until("all joined", Duration::from_secs(5), || {
        [&a, &b, &c].iter().all(|m| m.links.verified().len() == 2)
    })
    .await;
    let removes = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1]),
        vec![c.key],
        &mesh.operators[0],
    );
    let held_by_c = c.links.trust.view().roster;
    let start = Instant::now();
    a.links
        .trust
        .offer(&[&mesh.genesis, &removes], now.load(Ordering::SeqCst))
        .await
        .unwrap();
    until("B adopts and drops C", Duration::from_secs(1), || {
        b.links.trust.view().number == 2 && !b.links.verified().contains(&c.key)
    })
    .await;
    assert!(!a.links.verified().contains(&c.key));
    println!(
        "a removal reached B over its link in {} us",
        start.elapsed().as_micros()
    );
    // The links for C are gone, connection and all.
    assert!(!a.links.links().contains_key(&c.key));
    assert!(!b.links.links().contains_key(&c.key));
    assert!(a.links.verified().contains(&b.key) && b.links.verified().contains(&a.key));
    // C calls again and is shown nothing. Under load its next call can
    // come later than the usual few seconds, so wait for it, within a bound.
    until(
        "C calls again and is refused",
        Duration::from_secs(15),
        || state(&c, &a.key) == Some(State::Refused),
    )
    .await;
    assert_eq!(c.links.trust.view().roster, held_by_c);
    assert!(c.links.verified().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_behind_catches_up_over_its_link() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let four = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1, 2, 3]),
        vec![],
        &mesh.operators[0],
    );
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &four], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    introduce(&b, &a);
    let took = until("B holds roster 2", Duration::from_secs(3), || {
        b.links.trust.view().number == 2
    })
    .await;
    println!("B caught up in {} ms", took.as_millis());
    // Machine 3 is listed now, so B has a link for it.
    assert!(b.links.links().contains_key(&id(&mesh.machines[3])));
    until("B heard A's roster", Duration::from_secs(1), || {
        b.links.holds().get(&a.key) == Some(&a.links.trust.view().roster)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_member_comes_up_to_date_at_its_own_first_call() {
    let mesh = Mesh::new();
    // Two days after the roster was signed: past its window without a stamp.
    let now = Arc::new(AtomicU64::new(T0 + 2 * 24 * 3600 * 1000));
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    // A is the keeper and stamps the roster now.
    let roster = a.links.trust.held().current().roster.clone();
    let s = stamp(
        mesh.pin,
        &all,
        &roster,
        now.load(Ordering::SeqCst),
        &mesh.machines[0],
    );
    a.links.trust.stamp(&s, now.load(Ordering::SeqCst)).unwrap();
    assert!(a.links.trust.view().freshness.accepts());
    assert!(!b.links.trust.view().freshness.accepts());
    introduce(&b, &a);
    until("B fresh and joined", Duration::from_secs(3), || {
        b.links.trust.view().freshness.accepts() && b.links.verified().contains(&a.key)
    })
    .await;
    // B came up to date in the knock of its own call: A knew no address
    // for B until B called, and then the one B stated.
    assert_eq!(
        a.links.links()[&b.key].address.map(|x| x.port()),
        Some(b.address.port())
    );
}

/// A connection from another loopback source than the member's.
async fn from(last: u8, to: SocketAddr) -> Option<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, last], 0).into()).ok()?;
    socket.connect(to).await.ok()
}

// macOS answers only 127.0.0.1 on loopback, so strangers from other loopback
// sources cannot be made there; Certmesh does not run on macOS.
#[cfg(not(target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_at_a_known_address_joins_while_strangers_keep_the_door_full() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    // A knows B's address but not its port, so A's own calls to B go
    // unanswered: B gets in only through A's door, at an address A knows.
    let closed = TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    a.links.tell(b.key, closed, true);
    // Strangers from other sources open connections and say nothing, as
    // fast as they can.
    let opened = Arc::new(AtomicU64::new(0));
    let mut flood = Vec::new();
    for last in 2..12u8 {
        let (opened, to) = (opened.clone(), a.address);
        flood.push(tokio::spawn(async move {
            let mut held = std::collections::VecDeque::new();
            loop {
                if let Some(tcp) = from(last, to).await {
                    held.push_back(tcp);
                    if held.len() > 64 {
                        held.pop_front();
                    }
                    opened.fetch_add(1, Ordering::Relaxed);
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    // The flood renews strangers as the door times them out, so the count
    // is waited for, never read at one instant (found by CI at the wrap-up:
    // 21 of 24).
    until("the door is full", Duration::from_secs(5), || {
        a.links.door.count().0 == door::DOOR_PLACES - door::DOOR_KEPT
    })
    .await;
    let before = opened.load(Ordering::Relaxed);
    let start = Instant::now();
    introduce(&b, &a);
    until("B joined under the flood", Duration::from_secs(3), || {
        a.links.verified().contains(&b.key)
    })
    .await;
    let rate = (opened.load(Ordering::Relaxed) - before) as f64 / start.elapsed().as_secs_f64();
    println!(
        "a member at a known address joined after {} ms, the flood opening {rate:.0} connections a second",
        start.elapsed().as_millis()
    );
    // A roster change crosses the Joined link within the one-second line
    // while the flood goes on.
    let next = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    let target = doc::roster_hash(doc::Envelope::split(&next).unwrap().body);
    until("the door is still full", Duration::from_secs(5), || {
        a.links.door.count().0 == door::DOOR_PLACES - door::DOOR_KEPT
    })
    .await;
    a.links
        .trust
        .offer(&[&mesh.genesis, &next], now.load(Ordering::SeqCst))
        .await
        .unwrap();
    let crossed = until("the change crossed", Duration::from_secs(1), || {
        b.links.trust.summary().roster == target
    })
    .await;
    println!(
        "under the same flood, a roster change reached the Joined member {} µs after A adopted it",
        crossed.as_micros()
    );
    for f in flood {
        f.abort();
    }
}

/// What happens to a call from an address no link knows while strangers
/// keep the door full: it is a stranger, and takes the oldest stranger's
/// place. Recorded, not required: whether it holds the place long enough
/// to finish its opening depends on how fast the flood opens connections.
#[cfg(not(target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_at_an_unknown_address_competes_with_strangers_for_a_place() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    // A knows an address for B that is not B's source (127.0.0.1), and no
    // other link has one: B's calls come from an unknown address.
    a.links.tell(b.key, "127.0.0.77:9".parse().unwrap(), true);
    let opened = Arc::new(AtomicU64::new(0));
    let mut flood = Vec::new();
    for last in 2..12u8 {
        let (opened, to) = (opened.clone(), a.address);
        flood.push(tokio::spawn(async move {
            let mut held = std::collections::VecDeque::new();
            loop {
                if let Some(tcp) = from(last, to).await {
                    held.push_back(tcp);
                    if held.len() > 64 {
                        held.pop_front();
                    }
                    opened.fetch_add(1, Ordering::Relaxed);
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    until("the door is full", Duration::from_secs(5), || {
        a.links.door.count().0 == door::DOOR_PLACES - door::DOOR_KEPT
    })
    .await;
    let (_, kept) = a.links.door.count();
    let before = opened.load(Ordering::Relaxed);
    let start = Instant::now();
    introduce(&b, &a);
    let limit = Duration::from_secs(10);
    while !a.links.verified().contains(&b.key) && start.elapsed() < limit {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let joined = a.links.verified().contains(&b.key);
    let rate = (opened.load(Ordering::Relaxed) - before) as f64 / start.elapsed().as_secs_f64();
    println!(
        "a member at an unknown address under a flood of {rate:.0} connections a second: {} \
         (kept places in use before: {kept})",
        if joined {
            format!("joined after {} ms", start.elapsed().as_millis())
        } else {
            format!("not joined within {} s", limit.as_secs())
        }
    );
    // Strangers never held more than their share.
    assert!(a.links.door.count().0 <= door::DOOR_PLACES - door::DOOR_KEPT);
    for f in flood {
        f.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_the_link_does_not_expect_closes_it_and_the_key_waits() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let mut raw = Raw::join(&mesh.machines[1], a.address).await;
    assert!(matches!(
        raw.next(Part::Opening).await,
        Some(Message::Open { accepts: true, .. })
    ));
    until("joined", Duration::from_secs(2), || {
        state(&a, &id(&mesh.machines[1])) == Some(State::Joined)
    })
    .await;
    // A decision belongs to a knock, not to a link.
    raw.send(&Message::Decide(true)).await;
    raw.until_closed(Duration::from_secs(2)).await;
    until("refused", Duration::from_secs(1), || {
        state(&a, &id(&mesh.machines[1])) == Some(State::Refused)
    })
    .await;
    // Not accepted again until the wait has passed.
    let mut again = Raw::join(&mesh.machines[1], a.address).await;
    assert!(matches!(
        again.next(Part::Opening).await,
        Some(Message::Open { accepts: false, .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_the_numbers_do_not_justify_closes_the_link() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let mut raw = Raw::join(&mesh.machines[1], a.address).await;
    raw.next(Part::Opening).await;
    // The raw peer says it holds what A holds, then asks for A's roster.
    raw.send(&holds(a.links.trust.summary())).await;
    raw.send(&Message::Ask(What::Roster)).await;
    raw.until_closed(Duration::from_secs(2)).await;
    until("refused", Duration::from_secs(1), || {
        state(&a, &id(&mesh.machines[1])) == Some(State::Refused)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_justified_ask_is_answered_once_for_each_change() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let mut raw = Raw::join(&mesh.machines[1], a.address).await;
    raw.next(Part::Opening).await;
    let mut behind = a.links.trust.summary();
    behind.number = 0;
    raw.send(&holds(behind)).await;
    // A says what it holds when the link joins.
    loop {
        if let Some(Message::Holds { .. }) = raw.next(Part::Link).await {
            break;
        }
    }
    raw.send(&Message::Ask(What::Roster)).await;
    loop {
        match raw.next(Part::Link).await {
            Some(Message::Proof(frames)) => {
                assert_eq!(frames.len(), 2);
                break;
            }
            Some(_) => {}
            None => panic!("closed before answering"),
        }
    }
    // The same ask again, with nothing changed on either side.
    raw.send(&Message::Ask(What::Roster)).await;
    raw.until_closed(Duration::from_secs(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operations_past_the_bound_close_the_link_and_the_calling_end_holds_back() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    let slow: CallHandler = Arc::new(|_, body| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            body
        })
    });
    a.links.set_handler(slow);
    introduce(&b, &a);
    until("joined", Duration::from_secs(3), || {
        b.links.verified().contains(&a.key)
    })
    .await;
    // Ten calls at once: B holds back all but four, and every one is
    // answered without A closing the link.
    let start = Instant::now();
    let calls: Vec<_> = (0..10u8)
        .map(|i| {
            let l = b.links.clone();
            let k = a.key;
            tokio::spawn(async move { l.call(k, vec![i]).await })
        })
        .collect();
    for (i, c) in calls.into_iter().enumerate() {
        assert_eq!(c.await.unwrap().unwrap(), vec![i as u8]);
    }
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(900),
        "at most four in flight: {took:?}"
    );
    assert!(b.links.verified().contains(&a.key));
    // A raw peer that sends a fifth before any answer breaks the rule.
    let mut raw = Raw::join(&mesh.machines[2], a.address).await;
    raw.next(Part::Opening).await;
    for id in 0..=IN_FLIGHT as u32 {
        raw.send(&Message::Call(id, b"{}".to_vec())).await;
    }
    raw.until_closed(Duration::from_secs(2)).await;
    until("refused", Duration::from_secs(1), || {
        state(&a, &id(&mesh.machines[2])) == Some(State::Refused)
    })
    .await;
}

/// Defect B of the earlier peer side: a member that kept saying what it
/// holds stopped the ask's timer from firing. P2: the link is closed at
/// the answer deadline, however often the peer speaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_says_it_is_ahead_and_never_delivers_is_closed_at_the_deadline() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let mut raw = Raw::join(&mesh.machines[1], a.address).await;
    raw.next(Part::Opening).await;
    let mut ahead = a.links.trust.summary();
    ahead.number += 5;
    ahead.roster = [9; 32];
    let start = Instant::now();
    let asked = Arc::new(AtomicBool::new(false));
    let closed = {
        let asked = asked.clone();
        async move {
            // Says it is ahead every 100 ms and never answers.
            loop {
                raw.send(&holds(ahead.clone())).await;
                if let Ok(next) =
                    tokio::time::timeout(Duration::from_millis(100), raw.next(Part::Link)).await
                {
                    match next {
                        Some(Message::Ask(What::Roster)) => asked.store(true, Ordering::SeqCst),
                        Some(_) => {}
                        None => return,
                    }
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(8), closed)
        .await
        .expect("closed within the deadline");
    let took = start.elapsed();
    println!(
        "closed {} ms after it first said it was ahead",
        took.as_millis()
    );
    assert!(asked.load(Ordering::SeqCst));
    assert!(took >= ANSWER_DEADLINE && took < ANSWER_DEADLINE + Duration::from_secs(2));
    until("refused", Duration::from_secs(1), || {
        state(&a, &id(&mesh.machines[1])) == Some(State::Refused)
    })
    .await;
    assert!(a.links.table.lock().unwrap().asking.is_empty());
}

/// A Joined link's first message is what this side holds, even when it
/// must ask at once. Found by the daemon test that kills a member while a
/// roster crosses: the member came back behind, read its peer's summary,
/// and its ask went out before its own summary did. The peer, which had
/// heard nothing yet, found the ask unjustified and closed the link, and
/// the member waited out the penalty (9 to 36 s) before it joined again.
/// Here a raw peer says it is ahead before it reads anything, 100 times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_s_first_message_is_what_this_side_holds_even_when_it_must_ask_at_once() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let peer = id(&mesh.machines[1]);
    let mut ahead = a.links.trust.summary();
    ahead.number += 5;
    ahead.roster = [9; 32];
    let mut first = std::collections::BTreeMap::<&str, u32>::new();
    for _ in 0..100 {
        let mut raw = Raw::join(&mesh.machines[1], a.address).await;
        raw.send(&holds(ahead.clone())).await;
        raw.next(Part::Opening).await;
        // What came before the first summary, if anything.
        loop {
            let kind = match raw.next(Part::Link).await {
                Some(Message::Holds { .. }) => break,
                Some(Message::Ask(_)) => "ask",
                Some(Message::AskAddresses(_)) => "addresses",
                Some(_) => "other",
                None => "closed",
            };
            *first.entry(kind).or_default() += 1;
            if kind == "closed" {
                break;
            }
        }
        drop(raw);
        until("the link ended", Duration::from_secs(3), || {
            state(&a, &peer) != Some(State::Joined)
        })
        .await;
    }
    assert!(first.is_empty(), "sent before the first summary: {first:?}");
}

/// An ask stays on the list until its answer is taken. Found by the same
/// daemon test: an answer took the ask off the list before the roster was
/// saved and adopted, so another link's summary arriving meanwhile asked
/// the same peer again on the same basis, and the peer closed the link for
/// a repeated ask. Here A saves through a saver that takes 300 ms, as a
/// slow disk would. P joined first and answers A's ask; Q keeps saying it
/// is ahead while A saves. P must be asked once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_stays_asked_until_its_answer_is_taken() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let next = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    let held = |proof: &[&[u8]]| {
        let mut h = Held::found(mesh.pin, &mesh.genesis).unwrap();
        h.offer(proof).unwrap();
        h
    };
    let slow: crate::trust::Saver = Arc::new(|_| {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(())
        })
    });
    let trust = Arc::new(Trust::saving(
        held(&[&mesh.genesis, &all]),
        now.load(Ordering::SeqCst),
        Some(slow),
    ));
    let a = machine_trusting(trust, &mesh.machines[0], &now).await;
    let ahead = Trust::new(held(&[&mesh.genesis, &next]), now.load(Ordering::SeqCst));
    let (summary, (proof, _)) = ahead.shown();
    let mut p = Raw::join(&mesh.machines[1], a.address).await;
    p.send(&holds(summary.clone())).await;
    p.next(Part::Opening).await;
    let mut asks = 0;
    loop {
        match p.next(Part::Link).await {
            Some(Message::Ask(What::Roster)) => {
                asks += 1;
                if asks == 1 {
                    // Q joins and keeps saying it is ahead while A saves.
                    let q_key = mesh.machines[2].to_pkcs8v1().unwrap();
                    let (q_summary, q_address) = (summary.clone(), a.address);
                    tokio::spawn(async move {
                        let q_key = PqdsaKeyPair::from_pkcs8(
                            &aws_lc_rs::signature::ML_DSA_65_SIGNING,
                            q_key.as_ref(),
                        )
                        .unwrap();
                        let mut q = Raw::join(&q_key, q_address).await;
                        for _ in 0..200 {
                            q.send(&holds(q_summary.clone())).await;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    });
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    p.send(&Message::Proof(proof.iter().map(|f| f.to_vec()).collect()))
                        .await;
                }
            }
            Some(Message::Holds { summary: s, .. }) if s.roster == summary.roster => break,
            Some(_) => {}
            None => panic!("A closed P's link after {asks} asks"),
        }
    }
    assert_eq!(asks, 1, "P was asked again while A took its answer");
}

/// A proof is taken only if it is the roster the peer said it holds. A
/// peer that promises one roster and delivers another, even a valid one,
/// breaks a rule: the link closes and the roster is not adopted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_that_is_not_the_promised_roster_closes_the_link_and_is_not_taken() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let next = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let before = a.links.trust.summary();
    let mut promised = before.clone();
    promised.number += 5;
    promised.roster = [9; 32];
    let mut p = Raw::join(&mesh.machines[1], a.address).await;
    p.send(&holds(promised)).await;
    p.next(Part::Opening).await;
    loop {
        match p.next(Part::Link).await {
            Some(Message::Ask(What::Roster)) => break,
            Some(_) => {}
            None => panic!("closed before asking"),
        }
    }
    p.send(&Message::Proof(vec![mesh.genesis.clone(), next.clone()]))
        .await;
    p.until_closed(Duration::from_secs(3)).await;
    until("refused", Duration::from_secs(1), || {
        state(&a, &id(&mesh.machines[1])) == Some(State::Refused)
    })
    .await;
    assert_eq!(
        a.links.trust.summary(),
        before,
        "the other roster was taken"
    );
}

/// A Joined link reads at most `READ_RATE` messages a second from its peer.
/// A raw peer sends four times that many address asks at once; the answers
/// arrive at the rate the link reads them, and all of them arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_reads_at_most_its_rate_and_still_reads_everything() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let mut p = Raw::join(&mesh.machines[1], a.address).await;
    p.send(&holds(a.links.trust.summary())).await;
    p.next(Part::Opening).await;
    let sent = 4 * READ_RATE as usize;
    let mut burst = Vec::new();
    for _ in 0..sent {
        burst.extend_from_slice(&encode(&Message::AskAddresses(vec![])));
    }
    let start = Instant::now();
    p.tls.write_all(&burst).await.unwrap();
    p.tls.flush().await.unwrap();
    let (mut answers, mut in_first_second) = (0usize, 0usize);
    while answers < sent {
        match tokio::time::timeout(Duration::from_secs(6), p.next(Part::Link)).await {
            Ok(Some(Message::Addresses(_))) => {
                answers += 1;
                if start.elapsed() < Duration::from_secs(1) {
                    in_first_second += 1;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("closed after {answers} answers"),
            Err(_) => panic!("{answers} of {sent} answers after 6 s"),
        }
    }
    println!(
        "{sent} asks sent at once: {in_first_second} answered in the first second, all in {} ms",
        start.elapsed().as_millis()
    );
    // At most two reading windows fit in the first second.
    assert!(
        in_first_second <= 2 * READ_RATE as usize,
        "{in_first_second}"
    );
}

/// Defect A of the earlier peer side: a dial task ended mid-session left
/// the session count, the link and the holds behind. Here a call in
/// progress and a Joined connection each belong to their link, and a
/// roster change that deletes the links ends both and leaves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_deleted_mid_conversation_leaves_nothing_behind() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    introduce(&a, &b);
    until("joined", Duration::from_secs(3), || {
        a.links.verified().contains(&b.key)
    })
    .await;
    // A silent listener for machine 2: it takes the connection and never
    // finishes the handshake, so A's call stays in progress.
    let silent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let at = silent.local_addr().unwrap();
    let c = id(&mesh.machines[2]);
    a.links.tell(c, at, false);
    let (mut held, _) = tokio::time::timeout(Duration::from_secs(3), silent.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        &a.links.table.lock().unwrap().links[&c].conn,
        Some((_, Conn::Call(_)))
    ));
    // A roster that lists neither B nor machine 2.
    let alone = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0]),
        vec![],
        &mesh.operators[0],
    );
    a.links
        .trust
        .offer(&[&mesh.genesis, &alone], now.load(Ordering::SeqCst))
        .await
        .unwrap();
    {
        let t = a.links.table.lock().unwrap();
        assert!(t.links.is_empty() && t.asking.is_empty());
    }
    assert!(a.links.verified().is_empty() && a.links.holds().is_empty());
    // The call's connection was closed.
    let mut buf = [0u8; 4096];
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tokio::io::AsyncReadExt::read(&mut held, &mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the call's connection is still open");
    // B's side of the Joined connection ended too.
    until("B's link ended", Duration::from_secs(3), || {
        !b.links.verified().contains(&a.key)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_cross_and_a_peer_that_kept_an_old_connection_settle_on_one() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    // Both learn the other's address at once.
    introduce(&a, &b);
    introduce(&b, &a);
    let took = until("joined both ways", Duration::from_secs(5), || {
        a.links.verified().contains(&b.key) && b.links.verified().contains(&a.key)
    })
    .await;
    println!("calls at once settled in {} ms", took.as_millis());
    // It stays settled: no connection replaced another.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(a.links.verified().contains(&b.key) && b.links.verified().contains(&a.key));
    assert!(!a.links.links()[&b.key].does_not_hold);
    assert!(!b.links.links()[&a.key].does_not_hold);

    // Machine 2 held a link to A and went silent without closing it, as a
    // machine that lost power. Started again, it calls A, and A keeps the
    // newer connection.
    let c = id(&mesh.machines[2]);
    let mut old = Raw::join(&mesh.machines[2], a.address).await;
    old.next(Part::Opening).await;
    until("old joined", Duration::from_secs(2), || {
        state(&a, &c) == Some(State::Joined)
    })
    .await;
    let restarted = machine(&mesh, &mesh.machines[2], &[&mesh.genesis, &all], &now).await;
    introduce(&restarted, &a);
    let took = until(
        "the restarted machine joined",
        Duration::from_secs(3),
        || restarted.links.verified().contains(&a.key),
    )
    .await;
    println!("a restart settled in {} ms", took.as_millis());
    old.until_closed(Duration::from_secs(2)).await;
    assert!(a.links.verified().contains(&c));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_machines_with_one_key_replace_each_other_and_the_link_does_not_hold() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b1 = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    let b2 = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    introduce(&b1, &a);
    introduce(&b2, &a);
    until(
        "A says B's link does not hold",
        Duration::from_secs(10),
        || a.links.links()[&b1.key].does_not_hold,
    )
    .await;
}

/// Gate 2, the window: a member that cannot reach a keeper accepts the
/// machines its roster lists until its window ends. Then it closes its
/// Joined links and refuses their calls. A fresh stamp ends that, and the
/// links join again with no step by anyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_the_window_closes_joined_links_and_a_stamp_rejoins_them() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    let roster = doc::Roster::parse(doc::Envelope::split(&all).unwrap().body).unwrap();
    let stamped = |at: u64| stamp(mesh.pin, &all, &roster, at, &mesh.machines[0]);
    let t = now.load(Ordering::SeqCst);
    a.links.trust.stamp(&stamped(t), t).unwrap();
    introduce(&b, &a);
    until("joined", Duration::from_secs(3), || {
        a.links.verified().contains(&b.key)
    })
    .await;
    // A's clock passes the end of its window.
    let window = u64::from(roster.authority.stamp_window_s) * 1000;
    let late = t + window + 1;
    now.store(late, Ordering::SeqCst);
    a.links.trust.recheck(late);
    assert!(!a.links.trust.view().freshness.accepts());
    let closed = until("A closed the link", Duration::from_secs(1), || {
        state(&a, &b.key) == Some(State::Refused)
    })
    .await;
    // B calls again and is refused while A's window stays ended.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!a.links.verified().contains(&b.key));
    assert!(!b.links.verified().contains(&a.key));
    // A fresh stamp: the links join again at the next call from either
    // side. Each refused call doubled B's wait, so that call can be up to the
    // longest wait and its random part away (dev's CI on Ubuntu took more
    // than 10 s; idle, 4 runs in 40 took 5 to 6 s, before and after the
    // held-address rule alike).
    a.links.trust.stamp(&stamped(late), late).unwrap();
    let longest = Duration::from_millis(crate::link::LONGEST_WAIT_MS * 3 / 2);
    let rejoined = until("joined again", longest, || {
        a.links.verified().contains(&b.key) && b.links.verified().contains(&a.key)
    })
    .await;
    println!(
        "window end: A closed the link in {} ms; joined again {} ms after the stamp",
        closed.as_millis(),
        rejoined.as_millis()
    );
}

/// P3: a member gives a false address for another member. A asks B for
/// the address of D, which it has none for, and B names a place D is not.
/// One call goes there, and then the link waits longer. A Joined link takes
/// no told address at all. D joins as soon as it reaches A itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_false_address_costs_one_call_and_disturbs_no_joined_link() {
    let mesh = Mesh::new();
    let now = now0();
    let four = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1, 2, 3]),
        vec![],
        &mesh.operators[0],
    );
    let proof: [&[u8]; 2] = [&mesh.genesis, &four];
    let a = machine(&mesh, &mesh.machines[0], &proof, &now).await;
    let c = machine(&mesh, &mesh.machines[2], &proof, &now).await;
    let d = machine(&mesh, &mesh.machines[3], &proof, &now).await;
    introduce(&c, &a);
    until("C joined A", Duration::from_secs(3), || {
        a.links.verified().contains(&c.key)
    })
    .await;
    // The place B names: it takes connections and counts them.
    let trap = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let false_at = trap.local_addr().unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = {
        let calls = calls.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = trap.accept().await.unwrap();
                calls.fetch_add(1, Ordering::SeqCst);
                drop(tcp);
            }
        })
    };
    // B, a listed member, joins A and answers every address ask falsely.
    let mut b = Raw::join(&mesh.machines[1], a.address).await;
    b.next(Part::Opening).await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let lying = {
        let asked = asked.clone();
        tokio::spawn(async move {
            while let Some(m) = b.next(Part::Link).await {
                if let Message::AskAddresses(keys) = m {
                    asked.lock().unwrap().push(keys.clone());
                    let list = keys.iter().map(|k| (*k, false_at)).collect();
                    b.send(&Message::Addresses(list)).await;
                }
            }
        })
    };
    until(
        "one call to the false address",
        Duration::from_secs(5),
        || calls.load(Ordering::SeqCst) >= 1,
    )
    .await;
    assert!(asked.lock().unwrap()[0].contains(&d.key));
    assert!(!asked.lock().unwrap().concat().contains(&c.key));
    // The wait has grown: no second call within the next second.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(a.links.links()[&d.key].no_answer);
    // Told a false address directly, a Joined link ignores it.
    a.links.tell(c.key, false_at, false);
    assert_eq!(a.links.links()[&c.key].state, State::Joined);
    assert_eq!(a.links.links()[&c.key].address, Some(c.address));
    // D reaches A itself, and the link joins at once.
    introduce(&d, &a);
    let joined = until("D joined A", Duration::from_secs(3), || {
        a.links.verified().contains(&d.key)
    })
    .await;
    println!(
        "a false address: {} call before D reached A; D joined {} ms after it was told A's address",
        calls.load(Ordering::SeqCst),
        joined.as_millis()
    );
    counting.abort();
    lying.abort();
}

/// P9: a member whose peer port takes no calls joins through the links it
/// makes itself. A member whose own call to it got no answer says so, and
/// its presence tells the member that cannot be called.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_no_one_can_call_joins_by_calling_and_the_others_say_so() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let x = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    // X's peer port takes no calls.
    x.accepting.abort();
    until("X's port closed", Duration::from_secs(5), || {
        std::net::TcpStream::connect_timeout(&x.address, Duration::from_millis(200)).is_err()
    })
    .await;
    // A calls X first and gets no answer.
    introduce(&a, &x);
    until("A's call got no answer", Duration::from_secs(10), || {
        a.links.links()[&x.key].no_answer
    })
    .await;
    assert!(!a.links.links()[&x.key].one_way);
    // X calls A, and the link joins on X's call.
    introduce(&x, &a);
    until("joined on X's call", Duration::from_secs(5), || {
        a.links.verified().contains(&x.key)
    })
    .await;
    assert!(a.links.links()[&x.key].one_way, "A does not say it");
    assert!(!x.links.links()[&a.key].one_way);
    // Presence carries it: A says its own last call to X got no answer, so
    // X knows it cannot be called from A. A heard X's calls answered.
    until("X heard A's presence", Duration::from_secs(5), || {
        x.links.links()[&a.key].peer_answered == Some(false)
    })
    .await;
    until("A heard X's presence", Duration::from_secs(5), || {
        a.links.links()[&x.key].peer_answered == Some(true)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_learns_only_addresses_a_link_proved() {
    let mesh = Mesh::new();
    let now = now0();
    let four = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1, 2, 3]),
        vec![],
        &mesh.operators[0],
    );
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &four], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &four], &now).await;
    let c = machine(&mesh, &mesh.machines[2], &[&mesh.genesis, &four], &now).await;
    // A was told an address for machine 3 that nobody proved.
    let d = id(&mesh.machines[3]);
    let guessed: SocketAddr = "127.0.0.1:9".parse().unwrap();
    a.links.tell(d, guessed, false);
    introduce(&c, &a);
    until("C joined A", Duration::from_secs(3), || {
        a.links.verified().contains(&c.key)
    })
    .await;
    // B knows only A. It asks A for the others' addresses and reaches C.
    introduce(&b, &a);
    until("B reached C", Duration::from_secs(5), || {
        b.links.verified().contains(&c.key)
    })
    .await;
    // A passed on C's proven address and not its guess for machine 3.
    assert_eq!(b.links.links()[&d].address, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_with_no_version_in_common_refuse_each_other_and_say_why() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let mut raw = Raw::open(&mesh.machines[1], a.address, vec![9]).await;
    raw.next(Part::Opening).await;
    until("A refused", Duration::from_secs(2), || {
        a.links
            .links()
            .get(&id(&mesh.machines[1]))
            .is_some_and(|l| l.refusal == Some(Refusal::NoCommonVersion))
    })
    .await;
}

/// An asker the roster lists is shown the roster in the knock, so a machine
/// given a hand-built roster and only its pin comes up from its first call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_asker_is_shown_the_roster_that_lists_it() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let asker = asking::Asker::new(&identity(&mesh.machines[2])).unwrap();
    let (proof, _) = asker.call(a.address, mesh.pin, 0, None).await.unwrap();
    assert_eq!(proof.len(), 2);
    assert_eq!(hash_of(proof.last().unwrap()), hash_of(&all));
}

/// R2: a removed machine connects to a member that saw the removal and to
/// one that did not. The first refuses at once and shows it nothing. The
/// second accepts it until its window ends, and refuses it then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a_removed_machine_is_refused_at_once_by_a_member_that_saw_it_and_at_the_window_s_end_by_one_that_did_not()
 {
    let mesh = Mesh::new();
    let all = three(&mesh);
    let removes = mesh.successor(
        &mesh.genesis,
        &all,
        2,
        mesh.members(&[0, 1]),
        vec![id(&mesh.machines[2])],
        &mesh.operators[0],
    );
    let (now_a, now_b, now_c) = (now0(), now0(), now0());
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &removes], &now_a).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now_b).await;
    let c = machine(&mesh, &mesh.machines[2], &[&mesh.genesis, &all], &now_c).await;
    introduce(&c, &a);
    introduce(&c, &b);
    until("A refused C", Duration::from_secs(3), || {
        c.links.links()[&a.key].refusal == Some(Refusal::ByPeer)
    })
    .await;
    assert!(!a.links.links().contains_key(&c.key));
    assert_eq!(c.links.trust.view().number, 1, "A showed C nothing");
    until("B accepts C", Duration::from_secs(3), || {
        b.links.verified().contains(&c.key)
    })
    .await;
    // B's window ends with no keeper stamp: it closes C's link and refuses
    // its calls from then on.
    let roster = doc::Roster::parse(doc::Envelope::split(&all).unwrap().body).unwrap();
    let late = roster.head.signed_at_ms + u64::from(roster.authority.stamp_window_s) * 1000 + 1;
    now_b.store(late, Ordering::SeqCst);
    b.links.trust.recheck(late);
    until("B refuses C", Duration::from_secs(2), || {
        !b.links.verified().contains(&c.key)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!b.links.verified().contains(&c.key));
    assert!(!c.links.verified().contains(&b.key));
}

/// R12: strangers that send malformed or oversized input are dropped at the
/// door within its capacity, and the Joined links are not affected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_malformed_and_oversized_input_from_strangers_is_dropped_at_the_door() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let b = machine(&mesh, &mesh.machines[1], &[&mesh.genesis, &all], &now).await;
    introduce(&b, &a);
    until("joined", Duration::from_secs(3), || {
        a.links.verified().contains(&b.key)
    })
    .await;
    let closed = |mut s: Box<dyn tokio::io::AsyncRead + Unpin + Send>| async move {
        let mut buf = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    };
    // Bytes that are not TLS.
    let mut garbage = TcpStream::connect(a.address).await.unwrap();
    garbage
        .write_all(&[0x16, 0x03, 0x01, 0xff, 0xff, 1, 2, 3])
        .await
        .unwrap();
    garbage.write_all(&[0u8; 70_000]).await.unwrap();
    assert!(closed(Box::new(garbage)).await, "garbage was not dropped");
    // A stranger's key, an opening, then a proof whose length is past its
    // row.
    let stranger = seeded(0x77);
    let mut raw = Raw::open(&stranger, a.address, VERSIONS.to_vec()).await;
    let mut oversized = vec![1u8];
    oversized.extend_from_slice(&u32::MAX.to_be_bytes());
    raw.tls.write_all(&oversized).await.unwrap();
    raw.tls.flush().await.unwrap();
    assert!(closed(Box::new(raw.tls)).await, "oversized was not dropped");
    // A stranger's malformed opening.
    let mut raw = Raw::open(&stranger, a.address, vec![]).await;
    raw.tls
        .write_all(&[12, 0, 0, 0, 4, 0, 0, 9, 0])
        .await
        .unwrap();
    raw.tls.flush().await.unwrap();
    assert!(closed(Box::new(raw.tls)).await, "malformed was not dropped");
    // Nothing is left at the door, A made no link for the stranger, and the
    // Joined link is untouched.
    until("the door is empty", Duration::from_secs(3), || {
        a.links.door.count() == (0, 0)
    })
    .await;
    assert!(!a.links.links().contains_key(&id(&stranger)));
    assert!(a.links.verified().contains(&b.key) && b.links.verified().contains(&a.key));
    assert!(!a.links.links()[&b.key].does_not_hold);
}

/// J4 and the waiting list (Gate 4): with the window closed a keeper does
/// not parse a request and shows the asker nothing. Inside a window it
/// holds the request, but only one signed for the key the handshake
/// proved, and still shows the unlisted asker nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn j4_a_keeper_reads_a_request_only_inside_its_window_and_shows_an_asker_nothing() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let a = machine(&mesh, &mesh.machines[0], &[&mesh.genesis, &all], &now).await;
    let newcomer = seeded(0x51);
    let asker = asking::Asker::new(&identity(&newcomer)).unwrap();
    let request = crate::request::signed_request(
        &Request {
            pin: mesh.pin,
            key: public(&newcomer),
            name: "new".into(),
            created_at_ms: T0,
            role: Role::Member,
            web_key: None,
        },
        &newcomer,
        None,
    )
    .unwrap();
    let deadline = T0 + 3600 * 1000;
    let held = |m: &Machine| m.links.desk().list(Some(deadline)).len();
    // No window: the request is not read, and the asker is shown nothing.
    let shown = asker
        .call(a.address, mesh.pin, 0, Some(&request))
        .await
        .unwrap();
    assert!(shown.0.is_empty() && shown.1.is_empty());
    assert_eq!(held(&a), 0);
    // A window opens: the keeper holds the request.
    let anchor = doc::Roster::parse(doc::Envelope::split(&mesh.genesis).unwrap().body).unwrap();
    let mut r = roster(
        linked_head(
            anchor.head.epoch,
            2,
            T0 + 2,
            mesh.pin,
            hash_of(&all),
            hash_of(&mesh.genesis),
        ),
        anchor.authority.clone(),
        mesh.members(&[0, 1, 2]),
        vec![],
    );
    r.join = Some(doc::JoinWindow {
        deadline_ms: deadline,
        cap: 4,
        name_address: false,
    });
    let window = sign(&r, &mesh.operators[0]);
    a.links
        .trust
        .offer(&[&mesh.genesis, &window], now.load(Ordering::SeqCst))
        .await
        .unwrap();
    // A request signed for another key than the one the handshake proved
    // is not held.
    let impostor = asking::Asker::new(&identity(&seeded(0x52))).unwrap();
    impostor
        .call(a.address, mesh.pin, 0, Some(&request))
        .await
        .unwrap();
    assert_eq!(held(&a), 0, "a request for another key was held");
    let shown = asker
        .call(a.address, mesh.pin, 0, Some(&request))
        .await
        .unwrap();
    assert!(shown.0.is_empty(), "an unlisted asker is shown nothing");
    assert_eq!(held(&a), 1);
}

/// What `m`'s attention list holds now, by kind.
fn attention_of(m: &Machine, now: &Arc<AtomicU64>) -> Vec<String> {
    crate::attention::of(m.key, &m.links, None, now.load(Ordering::SeqCst))
        .into_iter()
        .map(|a| a.kind)
        .collect()
}

/// A machine holding `proof` whose peer port listens at `at`.
async fn machine_at(
    mesh: &Mesh,
    key: &PqdsaKeyPair,
    proof: &[&[u8]],
    now: &Arc<AtomicU64>,
    at: SocketAddr,
) -> Machine {
    let mut held = Held::found(mesh.pin, &mesh.genesis).unwrap();
    held.offer(proof).unwrap();
    let links = Links::new(
        &identity(key),
        Arc::new(Trust::new(held, now.load(Ordering::SeqCst))),
        clock(now),
    )
    .unwrap();
    let listener = TcpListener::bind(at).await.unwrap();
    links.set_listen_port(at.port());
    let serving = Arc::downgrade(&links);
    let accepting = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Some(l) = serving.upgrade() else { return };
            tokio::spawn(async move { l.serve(tcp).await });
        }
    });
    Machine {
        key: links.me(),
        links,
        address: at,
        accepting,
    }
}

/// Gate 5, the attention list shows the link conditions, each when caused
/// and gone when fixed: two members with no protocol version in common
/// (P8), a member no one can call (P9) and two machines presenting one key
/// (P5). P9 clears at this machine's next own call that is answered, which
/// a Joined link makes only once its connection ends: opening the port
/// alone does not end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate5_p5_p8_p9_appear_in_the_attention_list_and_clear_when_fixed() {
    let mesh = Mesh::new();
    let now = now0();
    let all = three(&mesh);
    let proof: [&[u8]; 2] = [&mesh.genesis, &all];
    let has = |m: &Machine, kind: &str| attention_of(m, &now).iter().any(|k| k == kind);

    // P8: a member that speaks only another version.
    let a = machine(&mesh, &mesh.machines[0], &proof, &now).await;
    let mut raw = Raw::open(&mesh.machines[1], a.address, vec![9]).await;
    raw.next(Part::Opening).await;
    until("P8 shows", Duration::from_secs(3), || has(&a, "version")).await;
    drop(raw);
    let b = machine(&mesh, &mesh.machines[1], &proof, &now).await;
    introduce(&b, &a);
    until("P8 clears", Duration::from_secs(5), || {
        a.links.verified().contains(&b.key) && !has(&a, "version")
    })
    .await;
    drop((a, b));

    // P9: X's peer port is closed to calls.
    let a = machine(&mesh, &mesh.machines[0], &proof, &now).await;
    let x = machine(&mesh, &mesh.machines[2], &proof, &now).await;
    let at = x.address;
    x.accepting.abort();
    until("X's port closed", Duration::from_secs(5), || {
        std::net::TcpStream::connect_timeout(&at, Duration::from_millis(200)).is_err()
    })
    .await;
    introduce(&a, &x);
    until("A's call got no answer", Duration::from_secs(10), || {
        a.links.links()[&x.key].no_answer
    })
    .await;
    introduce(&x, &a);
    until("P9 shows on both", Duration::from_secs(10), || {
        has(&a, "cannot-call") && has(&x, "uncallable")
    })
    .await;
    // Fixed: X runs again with its port open, and A's next call is answered.
    drop(x);
    let x = machine_at(&mesh, &mesh.machines[2], &proof, &now, at).await;
    until("P9 clears on both", Duration::from_secs(20), || {
        a.links.verified().contains(&x.key)
            && x.links.links()[&a.key].peer_answered == Some(true)
            && !has(&a, "cannot-call")
            && !has(&x, "uncallable")
    })
    .await;
    drop((a, x));

    // P5: two machines present one key, then one of them stops.
    let a = machine(&mesh, &mesh.machines[0], &proof, &now).await;
    let b1 = machine(&mesh, &mesh.machines[1], &proof, &now).await;
    let b2 = machine(&mesh, &mesh.machines[1], &proof, &now).await;
    introduce(&b1, &a);
    introduce(&b2, &a);
    until("P5 shows", Duration::from_secs(10), || {
        has(&a, "link-does-not-hold")
    })
    .await;
    drop(b2);
    let cleared = until("P5 clears", Duration::from_secs(45), || {
        !has(&a, "link-does-not-hold") && a.links.verified().contains(&b1.key)
    })
    .await;
    println!(
        "P5 cleared {} ms after the second machine stopped",
        cleared.as_millis()
    );
}
