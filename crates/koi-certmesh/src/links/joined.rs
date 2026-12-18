//! What a Joined link carries (ADR-048 section 14): presence, catching up,
//! addresses when asked, and operations bounded in flight. One task per
//! connection, owned by its link: a writer and a reader on the two halves
//! of the stream, and the operations it is answering. Aborting the task
//! ends all of them and closes the connection.

use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncWriteExt, split},
    sync::mpsc,
    time::{Instant, MissedTickBehavior, interval_at, sleep, timeout},
};

use super::{IN_FLIGHT, Links, Out, PRESENCE, Pending, READ_RATE, SILENCE, talk::Tls};
use crate::{
    document::{Envelope, KeyId, roster_hash},
    link::{ConnId, Event},
    messages::{MAX_ANSWER, MAX_STAMPS, Message, Part, Summary, What, encode, read},
};

/// Runs a Joined connection until it ends. Returns the link event its end
/// is: the connection ended, or the peer broke a rule.
pub(super) async fn run(
    links: &Arc<Links>,
    key: KeyId,
    conn: ConnId,
    tls: Tls,
    mut rx: mpsc::Receiver<Out>,
    pending: Pending,
) -> Event {
    let out = {
        let t = links.table.lock().expect("links");
        match t.links.get(&key).and_then(|e| e.conn.as_ref()) {
            Some((id, super::Conn::Joined(j))) if *id == conn => j.out.clone(),
            // The link moved on before this task started.
            _ => return Event::Ended { conn },
        }
    };
    let (mut r, mut w) = split(tls);
    // What this side last told the peer it holds.
    let sent: Mutex<Option<Summary>> = Mutex::new(None);
    // Whether this side's own last call to the peer got an answer. It is
    // set when the link joins and holds for the whole connection.
    let answered = links.own_answered(&key);
    let holds = |summary: Summary| Message::Holds { summary, answered };
    let writer = async {
        let mut summaries = links.trust.summaries();
        // Nothing is told to a key the held roster has stopped listing: the
        // link is closed once the change reaches it, and until then this
        // side writes nothing more.
        let removed = || io::Error::other("the roster no longer lists the peer");
        // The link opens with what this side holds, before anything already
        // queued for it: the peer judges an ask by the summary it last
        // heard, and before this it has heard none.
        summaries.borrow_and_update();
        let first = links.trust.summary_for(&key).ok_or_else(removed)?;
        *sent.lock().expect("sent") = Some(first.clone());
        write(&mut w, &holds(first)).await?;
        let mut tick = interval_at(Instant::now() + PRESENCE, PRESENCE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            // In this order, for the same reason: a changed summary goes out
            // before an ask that rests on it.
            let message = tokio::select! {
                biased;
                _ = tick.tick() => holds(links.trust.summary_for(&key).ok_or_else(removed)?),
                changed = summaries.changed() => {
                    changed.map_err(|_| io::Error::other("trust dropped"))?;
                    summaries.borrow_and_update();
                    let now = links.trust.summary_for(&key).ok_or_else(removed)?;
                    if sent.lock().expect("sent").as_ref() == Some(&now) {
                        continue;
                    }
                    holds(now)
                }
                next = rx.recv() => match next {
                    None => return Ok::<(), io::Error>(()),
                    Some(Out::Message(m)) => m,
                    Some(Out::Answer(what)) => {
                        // The answer is what this machine holds now. If that
                        // changed since the peer was last told, it is told
                        // first, so the answer matches the latest summary.
                        let (now, (proof, stamps)) =
                            links.trust.shown_to(&key).ok_or_else(removed)?;
                        if sent.lock().expect("sent").as_ref() != Some(&now) {
                            write(&mut w, &holds(now.clone())).await?;
                            *sent.lock().expect("sent") = Some(now);
                        }
                        match what {
                            What::Roster => Message::Proof(proof.iter().map(|f| f.to_vec()).collect()),
                            What::Stamps => Message::Stamps(
                                stamps.iter().take(MAX_STAMPS).map(|s| s.to_vec()).collect(),
                            ),
                        }
                    }
                },
            };
            if let Message::Holds { summary, .. } = &message {
                *sent.lock().expect("sent") = Some(summary.clone());
            }
            write(&mut w, &message).await?;
        }
    };
    let reader = async {
        let pin = links.trust.view().pin;
        let broke = Event::Broke { conn };
        let ended = Event::Ended { conn };
        let mut heard: Option<Summary> = None;
        // What each kind of ask was last answered on: an ask is answered
        // once for each change on either side.
        let mut answered: BTreeMap<What, (Option<Summary>, Option<Summary>)> = BTreeMap::new();
        let answering = Arc::new(AtomicUsize::new(0));
        let mut serving = tokio::task::JoinSet::new();
        let mut second = Instant::now();
        let mut count = 0u32;
        loop {
            let message = match timeout(SILENCE, read(&mut r, Part::Link, Some(&pin))).await {
                // A link that hears nothing for the named time ends.
                Err(_) | Ok(Ok(None)) => return ended,
                Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => return broke,
                Ok(Err(_)) => return ended,
                Ok(Ok(Some(m))) => m,
            };
            // A bounded reading rate: past it, this side stops reading.
            count += 1;
            if second.elapsed() >= Duration::from_secs(1) {
                second = Instant::now();
                count = 1;
            } else if count > READ_RATE {
                sleep(Duration::from_secs(1).saturating_sub(second.elapsed())).await;
                second = Instant::now();
                count = 1;
            }
            match message {
                Message::Holds { summary, answered } => {
                    heard = Some(summary.clone());
                    links.heard(key, conn, summary, answered);
                }
                Message::Ask(what) => {
                    let told = sent.lock().expect("sent").clone();
                    let justified = match (&told, &heard) {
                        (Some(o), Some(h)) => match what {
                            What::Roster => o.rank() > h.rank(),
                            // A new roster here since the peer asked also
                            // justifies it: the answer is that roster's.
                            What::Stamps => h.stamps_behind(o) || o.rank() > h.rank(),
                        },
                        _ => false,
                    };
                    let basis = (told, heard.clone());
                    if !justified || answered.get(&what) == Some(&basis) {
                        return broke;
                    }
                    answered.insert(what, basis);
                    if out.send(Out::Answer(what)).await.is_err() {
                        return ended;
                    }
                }
                Message::Proof(frames) => {
                    let Some(promised) = links.answered(key, conn, What::Roster) else {
                        return broke;
                    };
                    let last = frames
                        .last()
                        .and_then(|f| Envelope::split(f).ok())
                        .map(|e| roster_hash(e.body));
                    if last != Some(promised.roster) {
                        return broke;
                    }
                    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
                    let offered = links.trust.offer(&refs, links.now()).await;
                    // A roster that verified and that this machine will not
                    // follow is remembered, not held against the peer.
                    if offered.is_err() && !links.trust.not_followed(&promised.roster) {
                        return broke;
                    }
                    links.after_answer(key, conn, What::Roster);
                }
                Message::Stamps(stamps) => {
                    let Some(promised) = links.answered(key, conn, What::Stamps) else {
                        return broke;
                    };
                    if links.trust.summary().roster == promised.roster {
                        for s in &stamps {
                            if links.trust.stamp(s, links.now()).is_err() {
                                return broke;
                            }
                        }
                        if links.trust.summary().stamps_behind(&promised) {
                            return broke;
                        }
                    }
                    links.after_answer(key, conn, What::Stamps);
                }
                Message::AskAddresses(keys) => {
                    let list = links.proven_of(&keys);
                    if out
                        .send(Out::Message(Message::Addresses(list)))
                        .await
                        .is_err()
                    {
                        return ended;
                    }
                }
                Message::Addresses(list) => {
                    if !links.take_addresses(key, conn, list) {
                        return broke;
                    }
                }
                Message::Call(id, body) => {
                    if answering.load(Ordering::SeqCst) >= IN_FLIGHT {
                        return broke;
                    }
                    answering.fetch_add(1, Ordering::SeqCst);
                    while serving.try_join_next().is_some() {}
                    let handler = links.handler.get().cloned();
                    let out = out.clone();
                    let answering = answering.clone();
                    serving.spawn(async move {
                        // The place is given back even if the handler
                        // panics; otherwise each panic would use one up.
                        let place = Place(answering);
                        let mut answer = match handler {
                            Some(h) => h(key, body).await,
                            None => br#"{"error":"This machine takes no operations"}"#.to_vec(),
                        };
                        if answer.len() > MAX_ANSWER {
                            answer = br#"{"error":"The answer is too large"}"#.to_vec();
                        }
                        // Freed before the answer leaves, so the caller can
                        // never see the answer while the place is taken.
                        drop(place);
                        let _ = out.send(Out::Message(Message::Answer(id, answer))).await;
                    });
                }
                Message::Answer(id, body) => {
                    let Some((tx, _place)) = pending.lock().expect("pending").remove(&id) else {
                        return broke;
                    };
                    let _ = tx.send(body);
                }
                _ => return broke,
            }
        }
    };
    tokio::select! {
        end = reader => end,
        _ = writer => Event::Ended { conn },
    }
}

/// Writes one message, within the time a silent peer is given.
async fn write<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, m: &Message) -> io::Result<()> {
    timeout(SILENCE, async {
        w.write_all(&encode(m)).await?;
        w.flush().await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// One answering place, given back when dropped: when the answer is ready,
/// or when the handler's task unwinds.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
