//! The link table (docs/reference/certmesh-links.md) read from the page and
//! checked cell by cell, the penalty regression, and two copies of the rules
//! joined back to back.

use std::{
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    net::SocketAddr,
};

use super::*;

const TABLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/reference/certmesh-links.md"
));

/// The table's cells, by event row and state column.
fn table() -> BTreeMap<(String, String), String> {
    let mut lines = TABLE
        .lines()
        .skip_while(|l| !l.starts_with("| Event | No address |"));
    let header: Vec<String> = cells_of(lines.next().expect("the table's header"));
    let mut out = BTreeMap::new();
    for line in lines.skip(1).take_while(|l| l.starts_with('|')) {
        let row = cells_of(line);
        for (state, text) in header.iter().zip(&row).skip(1) {
            out.insert((row[0].clone(), state.clone()), text.clone());
        }
    }
    out
}

fn cells_of(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|c| c.trim().to_owned())
        .collect()
}

/// The page's text for one cell must be the text its test checks.
fn cell(event: &str, state: &str, text: &str) {
    let table = table();
    let found = table.get(&(event.to_owned(), state.to_owned()));
    assert_eq!(
        found.map(String::as_str),
        Some(text),
        "the reference table's cell ({event}, {state}) is not what its test checks"
    );
}

/// The table, cell by cell: each entry is the page's text for one cell and
/// what `Link::step` must do there. One test runs them all against the page.
macro_rules! cells {
    ($($name:ident: $event:literal, $state:literal, $text:literal => $body:block)*) => {
        const CELLS: &[(&str, &str, &str, fn())] = &[$(($event, $state, $text, {
            fn $name() $body
            $name
        })),*];
    };
}

const A: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
    7447,
);
const B: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
    7447,
);
const S: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9)),
    7447,
);

fn at(now_ms: u64) -> Ctx {
    Ctx {
        now_ms,
        lower: true,
        jitter: 0.0,
        fresh: 99,
    }
}

fn step(link: &Link, event: Event, now_ms: u64) -> Stepped {
    link.step(event, &at(now_ms))
}

fn after(link: &Link, event: Event, now_ms: u64) -> Link {
    step(link, event, now_ms).link.expect("not deleted")
}

/// A link in each state, the way the rules reach it.
fn calling() -> Link {
    after(&Link::new(), Event::Told(A), 0)
}

/// Calling, with its call on connection 1 in progress.
fn dialing() -> Link {
    let s = step(&calling(), Event::TimeToCall, 0);
    assert_eq!(s.actions, vec![Action::Call { conn: 99, to: A }]);
    let mut l = s.link.expect("a link");
    l.conn = Some(1);
    l
}

/// Joined at 0 on connection 5.
fn joined() -> Link {
    after(
        &calling(),
        Event::Became {
            conn: 5,
            at: A,
            called: false,
        },
        0,
    )
}

/// Refused after its own call was refused: wait 2 s, due at 2 s.
fn refused() -> Link {
    after(
        &dialing(),
        Event::KnockRefused {
            conn: 1,
            called: true,
            refusal: Refusal::ByPeer,
        },
        0,
    )
}

/// Refused with no address, after a knock the peer made.
fn refused_unaddressed() -> Link {
    after(
        &Link::new(),
        Event::KnockRefused {
            conn: 3,
            called: false,
            refusal: Refusal::ByPeer,
        },
        0,
    )
}

fn unchanged(link: &Link, event: Event) {
    let s = step(link, event, 10_000);
    assert_eq!(s.link.as_ref(), Some(link), "{event:?} changed the link");
    assert!(s.actions.is_empty(), "{event:?} did something");
}

const ENDED_ELSEWHERE: Event = Event::Ended { conn: 42 };

cells! {
    cell_told_an_address_in_no_address: "Told an address", "No address", "Take it; Calling" => {
        let l = after(&Link::new(), Event::Told(A), 500);
        assert_eq!(l.state, State::Calling);
        assert_eq!(l.address, Some(Address { at: A, proven: false }));
        assert_eq!(l.tried, None);
        // The first delay: at once for the lower key, the shortest wait
        // for the other.
        assert_eq!(l.due_ms, 500);
        let higher = Link::new().step(Event::Told(A), &Ctx { lower: false, ..at(500) });
        assert_eq!(higher.link.expect("a link").due_ms, 500 + SHORTEST_WAIT_MS);
        assert!(step(&Link::new(), Event::Told(A), 500).actions.is_empty());
    }
    cell_told_an_address_in_calling: "Told an address", "Calling", "Take it if the last call got no answer" => {
        // Never called yet, or a call in progress: kept.
        unchanged(&calling(), Event::Told(B));
        unchanged(&dialing(), Event::Told(B));
        let no_answer = after(&dialing(), Event::NoAnswer { conn: 1 }, 0);
        // Told the address it holds: the unanswered call stands (reading 7).
        unchanged(&no_answer, Event::Told(no_answer.address.expect("an address").at));
        let l = after(&no_answer, Event::Told(B), 100);
        assert_eq!(l.address, Some(Address { at: B, proven: false }));
        assert_eq!(l.tried, None);
        assert_eq!(l.due_ms, no_answer.due_ms, "taking an address does not call sooner");
        // A second guess is not taken before the first was tried.
        unchanged(&l, Event::Told(S));
    }
    cell_told_an_address_in_joined: "Told an address", "Joined", "Ignore" => {
        unchanged(&joined(), Event::Told(B));
    }
    cell_told_an_address_in_refused: "Told an address", "Refused", "Take it if the link has no address or the last call got no answer" => {
        let l = after(&refused_unaddressed(), Event::Told(B), 0);
        assert_eq!(l.address, Some(Address { at: B, proven: false }));
        // Refused, last call refused: kept.
        unchanged(&refused(), Event::Told(B));
        let mut no_answer = refused();
        no_answer.tried = Some(Tried::NoAnswer);
        if let Some(held) = no_answer.address {
            unchanged(&no_answer, Event::Told(held.at));
        }
        let l = after(&no_answer, Event::Told(B), 0);
        assert_eq!(l.address.map(|a| a.at), Some(B));
        assert_eq!(l.state, State::Refused);
    }
    cell_time_to_call_in_no_address: "Time to call", "No address", "Nothing" => {
        unchanged(&Link::new(), Event::TimeToCall);
        assert_eq!(Link::new().call_due(), None);
    }
    cell_time_to_call_in_calling: "Time to call", "Calling", "Call" => {
        let l = calling();
        assert_eq!(l.call_due(), Some(0));
        let s = step(&l, Event::TimeToCall, 0);
        assert_eq!(s.actions, vec![Action::Call { conn: 99, to: A }]);
        let l = s.link.expect("a link");
        assert_eq!(l.conn, Some(99));
        assert_eq!(l.call_due(), None, "no second call while one is in progress");
        unchanged(&l, Event::TimeToCall);
        // Not before the wait ends.
        let waiting = after(&dialing(), Event::NoAnswer { conn: 1 }, 0);
        assert!(step(&waiting, Event::TimeToCall, waiting.due_ms - 1).actions.is_empty());
        assert_eq!(step(&waiting, Event::TimeToCall, waiting.due_ms).actions.len(), 1);
    }
    cell_time_to_call_in_joined: "Time to call", "Joined", "Nothing" => {
        unchanged(&joined(), Event::TimeToCall);
        assert_eq!(joined().call_due(), None);
    }
    cell_time_to_call_in_refused: "Time to call", "Refused", "Call, if the link has an address; a wait after a broken rule ends" => {
        let l = refused();
        let s = step(&l, Event::TimeToCall, l.due_ms);
        assert_eq!(s.actions, vec![Action::Call { conn: 99, to: A }]);
        unchanged(&refused_unaddressed(), Event::TimeToCall);
        assert_eq!(refused_unaddressed().call_due(), None);
        // After a broken rule: the wait's end clears the penalty, and only
        // its end. Before it, the time to call changes nothing.
        let broke = after(&joined(), Event::Broke { conn: 5 }, 5_000);
        assert!(broke.penalty);
        let early = step(&broke, Event::TimeToCall, broke.due_ms - 1);
        assert_eq!(early.link.as_ref(), Some(&broke));
        assert!(early.actions.is_empty());
        let ended = after(&broke, Event::TimeToCall, broke.due_ms);
        assert!(!ended.penalty);
        assert!(ended.accepts_now(broke.due_ms));
        // With no address the penalty still ends, though nothing is called.
        let mut lost = broke;
        lost.address = None;
        let s = step(&lost, Event::TimeToCall, lost.due_ms);
        assert!(s.actions.is_empty());
        assert!(!s.link.expect("a link").penalty);
    }
    cell_becomes_a_link_in_no_address: "A conversation, in either direction, becomes a link", "No address", "Joined" => {
        let s = step(&Link::new(), Event::Became { conn: 7, at: S, called: false }, 300);
        assert!(s.actions.is_empty());
        let l = s.link.expect("a link");
        assert_eq!(l.state, State::Joined);
        assert_eq!(l.conn, Some(7));
        assert_eq!(l.address, Some(Address { at: S, proven: true }));
        assert_eq!(l.joined_ms, Some(300));
    }
    cell_becomes_a_link_in_calling: "A conversation, in either direction, becomes a link", "Calling", "Joined; close a call in progress on another connection" => {
        // The peer's conversation joins first: this machine's call closes.
        let s = step(&dialing(), Event::Became { conn: 7, at: S, called: false }, 10);
        assert_eq!(s.actions, vec![Action::Close(1)]);
        let l = s.link.expect("a link");
        assert_eq!((l.state, l.conn), (State::Joined, Some(7)));
        assert_eq!(l.proven(), Some(S));
        // This machine's own call joins: nothing to close.
        let s = step(&dialing(), Event::Became { conn: 1, at: A, called: true }, 10);
        assert!(s.actions.is_empty());
        assert_eq!(s.link.expect("a link").conn, Some(1));
    }
    cell_becomes_a_link_in_joined: "A conversation, in either direction, becomes a link", "Joined", "Joined on the new connection; close the old at once" => {
        let s = step(&joined(), Event::Became { conn: 7, at: S, called: false }, 5_000);
        assert_eq!(s.actions, vec![Action::Close(5)]);
        let l = s.link.expect("a link");
        assert_eq!((l.state, l.conn, l.joined_ms), (State::Joined, Some(7), Some(5_000)));
        assert_eq!(l.wait_ms, SHORTEST_WAIT_MS, "the old link held for its wait");
        // An old link that did not hold for one wait: the wait grows.
        let l = after(&joined(), Event::Became { conn: 7, at: S, called: false }, 10);
        assert_eq!(l.wait_ms, 2 * SHORTEST_WAIT_MS);
        assert!(l.does_not_hold());
        // The link's own connection is not a new one.
        unchanged(&joined(), Event::Became { conn: 5, at: A, called: false });
    }
    cell_becomes_a_link_in_refused: "A conversation, in either direction, becomes a link", "Refused", "Joined; close a call in progress on another connection" => {
        let mut l = refused();
        l.conn = Some(4);
        l.penalty = true;
        let s = step(&l, Event::Became { conn: 7, at: S, called: false }, 10);
        assert_eq!(s.actions, vec![Action::Close(4)]);
        let l = s.link.expect("a link");
        assert_eq!(l.state, State::Joined);
        assert!(l.accepts_now(10), "a joined link is accepted again");
        assert_eq!(l.refusal, None);
    }
    cell_no_answer_in_no_address: "A call gets no answer", "No address", "Nothing" => {
        unchanged(&Link::new(), Event::NoAnswer { conn: 1 });
    }
    cell_no_answer_in_calling: "A call gets no answer", "Calling", "Wait longer" => {
        let l = after(&dialing(), Event::NoAnswer { conn: 1 }, 100);
        assert_eq!(l.state, State::Calling);
        assert_eq!(l.conn, None);
        assert_eq!(l.tried, Some(Tried::NoAnswer));
        assert_eq!(l.wait_ms, 2 * SHORTEST_WAIT_MS);
        assert_eq!(l.due_ms, 100 + 2 * SHORTEST_WAIT_MS);
        assert_eq!(l.growth, Some(Growth::NoAnswer));
        // The random part is up to half the wait.
        let r = dialing().step(Event::NoAnswer { conn: 1 }, &Ctx { jitter: 1.0, ..at(100) });
        assert_eq!(r.link.expect("a link").due_ms, 100 + 3 * SHORTEST_WAIT_MS);
        // Another connection's end is not this call's.
        unchanged(&dialing(), Event::NoAnswer { conn: 2 });
        // Up to the longest.
        let mut l = dialing();
        for _ in 0..10 {
            l = after(&l, Event::NoAnswer { conn: 1 }, 0);
            l.conn = Some(1);
        }
        assert_eq!(l.wait_ms, LONGEST_WAIT_MS);
    }
    cell_no_answer_in_joined: "A call gets no answer", "Joined", "Nothing" => {
        unchanged(&joined(), Event::NoAnswer { conn: 5 });
        unchanged(&joined(), Event::NoAnswer { conn: 1 });
    }
    cell_no_answer_in_refused: "A call gets no answer", "Refused", "Wait longer" => {
        let mut l = refused();
        l.conn = Some(4);
        let l = after(&l, Event::NoAnswer { conn: 4 }, 100);
        assert_eq!(l.state, State::Refused);
        assert_eq!((l.conn, l.tried), (None, Some(Tried::NoAnswer)));
        assert_eq!(l.wait_ms, 4 * SHORTEST_WAIT_MS);
        assert_eq!(l.due_ms, 100 + 4 * SHORTEST_WAIT_MS);
    }
    cell_knock_refused_in_no_address: "A knock, in either direction, ends with one side refusing", "No address", "Refused" => {
        let l = refused_unaddressed();
        assert_eq!(l.state, State::Refused);
        assert_eq!(l.refusal, Some(Refusal::ByPeer));
        assert_eq!(l.wait_ms, SHORTEST_WAIT_MS);
    }
    cell_knock_refused_in_calling: "A knock, in either direction, ends with one side refusing", "Calling", "Refused; wait longer, if this machine called" => {
        let l = refused();
        assert_eq!(l.state, State::Refused);
        assert_eq!((l.conn, l.tried), (None, Some(Tried::Refused)));
        assert_eq!((l.wait_ms, l.due_ms), (2 * SHORTEST_WAIT_MS, 2 * SHORTEST_WAIT_MS));
        // A knock the peer made, while this machine's call is in progress:
        // the call goes on and the wait does not grow.
        let l = after(
            &dialing(),
            Event::KnockRefused { conn: 8, called: false, refusal: Refusal::ByThis },
            0,
        );
        assert_eq!((l.state, l.conn, l.wait_ms), (State::Refused, Some(1), SHORTEST_WAIT_MS));
        assert_eq!(l.refusal, Some(Refusal::ByThis));
    }
    cell_knock_refused_in_joined: "A knock, in either direction, ends with one side refusing", "Joined", "Close the connection; Refused" => {
        let s = step(&joined(), Event::KnockRefused { conn: 8, called: false, refusal: Refusal::ByPeer }, 5_000);
        assert_eq!(s.actions, vec![Action::Close(5)]);
        let l = s.link.expect("a link");
        assert_eq!((l.state, l.conn), (State::Refused, None));
        assert_eq!(l.wait_ms, SHORTEST_WAIT_MS, "the old link held");
    }
    cell_knock_refused_in_refused: "A knock, in either direction, ends with one side refusing", "Refused", "Wait longer, if this machine called" => {
        let mut l = refused();
        l.conn = Some(4);
        let after_call = after(&l, Event::KnockRefused { conn: 4, called: true, refusal: Refusal::NoCommonVersion }, 0);
        assert_eq!((after_call.conn, after_call.wait_ms), (None, 4 * SHORTEST_WAIT_MS));
        assert_eq!(after_call.refusal, Some(Refusal::NoCommonVersion));
        unchanged(&l, Event::KnockRefused { conn: 8, called: false, refusal: Refusal::ByPeer });
    }
    cell_stops_accepting_in_no_address: "This machine stops accepting the key", "No address", "Nothing" => {
        unchanged(&Link::new(), Event::StopAccepting);
    }
    cell_stops_accepting_in_calling: "This machine stops accepting the key", "Calling", "Nothing" => {
        unchanged(&dialing(), Event::StopAccepting);
    }
    cell_stops_accepting_in_joined: "This machine stops accepting the key", "Joined", "Close the connection; Refused" => {
        let s = step(&joined(), Event::StopAccepting, 5_000);
        assert_eq!(s.actions, vec![Action::Close(5)]);
        let l = s.link.expect("a link");
        assert_eq!((l.state, l.refusal), (State::Refused, Some(Refusal::ByThis)));
        assert!(l.accepts_now(5_000), "no penalty: the key is not at fault");
    }
    cell_stops_accepting_in_refused: "This machine stops accepting the key", "Refused", "Nothing" => {
        unchanged(&refused(), Event::StopAccepting);
    }
    cell_connection_ends_in_no_address: "The connection ends", "No address", "Nothing" => {
        unchanged(&Link::new(), ENDED_ELSEWHERE);
    }
    cell_connection_ends_in_calling: "The connection ends", "Calling", "Nothing" => {
        unchanged(&dialing(), ENDED_ELSEWHERE);
        // A call reports how it ended; a connection end is not one.
        unchanged(&dialing(), Event::Ended { conn: 1 });
    }
    cell_connection_ends_in_joined: "The connection ends", "Joined", "Calling" => {
        let l = after(&joined(), Event::Ended { conn: 5 }, 5_000);
        assert_eq!((l.state, l.conn), (State::Calling, None));
        assert_eq!(l.address, Some(Address { at: A, proven: true }));
        assert_eq!(l.due_ms, 5_000, "the lower key calls at once");
        let higher = joined().step(Event::Ended { conn: 5 }, &Ctx { lower: false, ..at(5_000) });
        assert_eq!(higher.link.expect("a link").due_ms, 5_000 + SHORTEST_WAIT_MS);
        // Ended before it held for one wait: the wait grows and is waited.
        let l = after(&joined(), Event::Ended { conn: 5 }, 10);
        assert_eq!((l.wait_ms, l.due_ms), (2 * SHORTEST_WAIT_MS, 10 + 2 * SHORTEST_WAIT_MS));
        unchanged(&joined(), ENDED_ELSEWHERE);
    }
    cell_connection_ends_in_refused: "The connection ends", "Refused", "Nothing" => {
        unchanged(&refused(), ENDED_ELSEWHERE);
    }
    cell_breaks_a_rule_in_no_address: "The peer breaks a rule or does not answer in time", "No address", "Nothing" => {
        unchanged(&Link::new(), Event::Broke { conn: 5 });
    }
    cell_breaks_a_rule_in_calling: "The peer breaks a rule or does not answer in time", "Calling", "Nothing" => {
        unchanged(&dialing(), Event::Broke { conn: 1 });
    }
    cell_breaks_a_rule_in_joined: "The peer breaks a rule or does not answer in time", "Joined", "Close the connection; Refused; wait longer; not accepted until this wait ends" => {
        let s = step(&joined(), Event::Broke { conn: 5 }, 5_000);
        assert_eq!(s.actions, vec![Action::Close(5)]);
        let l = s.link.expect("a link");
        assert_eq!((l.state, l.refusal), (State::Refused, Some(Refusal::ByThis)));
        assert_eq!(l.growth, Some(Growth::BrokeRule));
        // It held, so its wait returned to the shortest, then grew.
        assert_eq!((l.wait_ms, l.due_ms), (2 * SHORTEST_WAIT_MS, 5_000 + 2 * SHORTEST_WAIT_MS));
        assert!(!l.accepts_now(l.due_ms - 1));
        assert!(l.accepts_now(l.due_ms));
        // Early as well: it grows for each cause.
        let early = after(&joined(), Event::Broke { conn: 5 }, 10);
        assert_eq!(early.wait_ms, 4 * SHORTEST_WAIT_MS);
        unchanged(&joined(), Event::Broke { conn: 1 });
        // Beyond the first wait: this machine's own call at the wait's end
        // gets no answer, and the wait that follows does not refuse the key.
        // Before the fix, that call's wait moved `due_ms` with the penalty
        // still set, and the key stayed refused for a second wait.
        let calling = step(&l, Event::TimeToCall, l.due_ms);
        assert_eq!(calling.actions, vec![Action::Call { conn: 99, to: A }]);
        let unanswered = after(
            &calling.link.expect("a link"),
            Event::NoAnswer { conn: 99 },
            l.due_ms + 10,
        );
        assert!(unanswered.due_ms > l.due_ms + 10, "the wait grew");
        assert!(unanswered.accepts_now(l.due_ms + 10));
        assert!(unanswered.accepts_now(unanswered.due_ms - 1));
    }
    cell_breaks_a_rule_in_refused: "The peer breaks a rule or does not answer in time", "Refused", "Nothing" => {
        unchanged(&refused(), Event::Broke { conn: 1 });
    }
    cell_unlisted_in_no_address: "The roster stops listing the key", "No address", "Deleted" => {
        assert_eq!(step(&Link::new(), Event::Unlisted, 0), Stepped { link: None, actions: vec![] });
    }
    cell_unlisted_in_calling: "The roster stops listing the key", "Calling", "Deleted" => {
        assert_eq!(
            step(&dialing(), Event::Unlisted, 0),
            Stepped { link: None, actions: vec![Action::Close(1)] }
        );
    }
    cell_unlisted_in_joined: "The roster stops listing the key", "Joined", "Deleted" => {
        assert_eq!(
            step(&joined(), Event::Unlisted, 0),
            Stepped { link: None, actions: vec![Action::Close(5)] }
        );
    }
    cell_unlisted_in_refused: "The roster stops listing the key", "Refused", "Deleted" => {
        assert_eq!(step(&refused(), Event::Unlisted, 0), Stepped { link: None, actions: vec![] });
    }
}

/// Every cell of the reference table, read from the page, holds for
/// `Link::step`: the page's text is the text checked, and no cell is left
/// out or added.
#[test]
fn every_cell_of_the_reference_table_holds() {
    let table = table();
    assert_eq!(table.len(), 36, "four states and nine events");
    let checked: BTreeSet<(String, String)> = CELLS
        .iter()
        .map(|(e, s, _, _)| ((*e).to_owned(), (*s).to_owned()))
        .collect();
    let published: BTreeSet<(String, String)> = table.keys().cloned().collect();
    assert_eq!(checked, published);
    assert_eq!(CELLS.len(), 36);
    for (event, state, text, holds) in CELLS {
        cell(event, state, text);
        holds();
    }
}

/// The penalty ends with its own wait (the review's defect). In the cell
/// of a broken rule in Joined: the link is closed for a broken rule, this
/// machine's own call at the wait's end gets no answer, and then the peer's
/// call is accepted: `accepts_now` is true and the conversation joins.
#[test]
fn a_broken_rule_s_wait_ends_and_after_no_answer_the_peer_s_call_is_accepted() {
    cell(
        "The peer breaks a rule or does not answer in time",
        "Joined",
        "Close the connection; Refused; wait longer; not accepted until this wait ends",
    );
    let broke = after(&joined(), Event::Broke { conn: 5 }, 5_000);
    assert!(
        !broke.accepts_now(broke.due_ms - 1),
        "refused during its wait"
    );
    let s = step(&broke, Event::TimeToCall, broke.due_ms);
    assert_eq!(s.actions, vec![Action::Call { conn: 99, to: A }]);
    let unanswered = after(
        &s.link.expect("a link"),
        Event::NoAnswer { conn: 99 },
        broke.due_ms + 100,
    );
    assert_eq!(unanswered.state, State::Refused);
    let now = broke.due_ms + 200;
    assert!(now < unanswered.due_ms, "inside the new wait");
    assert!(unanswered.accepts_now(now), "the peer's call is accepted");
    let s = step(
        &unanswered,
        Event::Became {
            conn: 7,
            at: A,
            called: false,
        },
        now,
    );
    assert!(s.actions.is_empty());
    let l = s.link.expect("a link");
    assert_eq!((l.state, l.conn), (State::Joined, Some(7)));
}

// ------------------------------------------------ two links back to back

/// SplitMix64, as the chain model uses.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Recorded in the evidence ledger with the case count.
pub(crate) const SETTLE_SEED: u64 = 0x4c49_4e4b_5345_5454;
pub(crate) const SETTLE_CASES: usize = 400;
/// Disruptions end here; the two ends must have settled by `SETTLE_BY`.
const CHAOS_MS: u64 = 120_000;
const SETTLE_BY: u64 = CHAOS_MS + 10 * LONGEST_WAIT_MS;
/// The longest a dead connection goes unnoticed: the presence limit.
const NOTICE_MS: u64 = 45_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Net {
    /// The conversation on `conn` reached the far end's opening.
    Reached {
        conn: ConnId,
    },
    /// `end` learns that the conversation on `conn` became a link.
    Opened {
        end: usize,
        conn: ConnId,
    },
    /// `end` learns that `conn` is gone.
    Gone {
        end: usize,
        conn: ConnId,
    },
    Event {
        end: usize,
        event: EventKey,
    },
    Tick,
}

/// The events the generator injects, in a form that sorts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EventKey {
    Told,
    Restart,
    Cut,
}

struct World {
    links: [Link; 2],
    /// Open connections: who called, and which ends have opened it.
    conns: BTreeMap<ConnId, (usize, [bool; 2])>,
    queue: BinaryHeap<std::cmp::Reverse<(u64, u64, Net)>>,
    seq: u64,
    next_conn: ConnId,
    rng: Rng,
    /// The second end refuses the first: no conversation becomes a link.
    refuses: bool,
    now: u64,
    /// Conversations that became a link at an end whose link already had
    /// another connection: crossed calls and replaced connections.
    crossed: u64,
}

impl World {
    fn at(&mut self, t: u64, n: Net) {
        self.seq += 1;
        self.queue.push(std::cmp::Reverse((t, self.seq, n)));
    }

    fn latency(&mut self) -> u64 {
        1 + self.rng.below(50)
    }

    fn apply(&mut self, end: usize, event: Event) {
        let ctx = Ctx {
            now_ms: self.now,
            lower: end == 0,
            jitter: self.rng.unit(),
            fresh: self.next_conn,
        };
        let stepped = self.links[end].step(event, &ctx);
        self.links[end] = stepped.link.expect("the key stays listed");
        for action in stepped.actions {
            match action {
                Action::Call { conn, .. } => {
                    self.next_conn += 1;
                    self.conns.insert(conn, (end, [false, false]));
                    let t = self.now + self.latency();
                    self.at(t, Net::Reached { conn });
                }
                Action::Close(conn) => self.close(conn, Some(end)),
            }
        }
    }

    /// `conn` ends. The end that closed it knows at once; the other learns
    /// after a latency, or much later when the closing end died.
    fn close(&mut self, conn: ConnId, by: Option<usize>) {
        if self.conns.remove(&conn).is_none() {
            return;
        }
        for end in 0..2 {
            let t = if Some(end) == by {
                continue;
            } else if by.is_none() {
                self.now + self.rng.below(NOTICE_MS)
            } else {
                self.now + self.latency()
            };
            self.at(t, Net::Gone { end, conn });
        }
    }

    fn gone(&mut self, end: usize, conn: ConnId) {
        let link = self.links[end];
        if link.conn != Some(conn) {
            return;
        }
        let event = if link.state == State::Joined {
            Event::Ended { conn }
        } else {
            Event::NoAnswer { conn }
        };
        self.apply(end, event);
    }

    fn run(&mut self, until: u64) {
        while let Some(std::cmp::Reverse((t, _, n))) = self.queue.peek().copied() {
            if t > until {
                break;
            }
            self.queue.pop();
            self.now = t;
            match n {
                Net::Reached { conn } => {
                    let Some((caller, _)) = self.conns.get(&conn).copied() else {
                        continue;
                    };
                    let callee = 1 - caller;
                    if self.refuses {
                        // A knock that one side refuses ends the call.
                        self.conns.remove(&conn);
                        let refusal = Refusal::ByPeer;
                        self.apply(
                            callee,
                            Event::KnockRefused {
                                conn,
                                called: false,
                                refusal,
                            },
                        );
                        let t = self.now + self.latency();
                        self.at(t, Net::Gone { end: caller, conn });
                        continue;
                    }
                    // Both openings cross; each end learns in its own time.
                    let (a, b) = (self.latency(), self.latency());
                    self.at(self.now + a, Net::Opened { end: callee, conn });
                    self.at(self.now + a + b, Net::Opened { end: caller, conn });
                }
                Net::Opened { end, conn } => {
                    let Some((caller, opened)) = self.conns.get_mut(&conn) else {
                        continue;
                    };
                    opened[end] = true;
                    let called = *caller == end;
                    let at = if end == 0 { B } else { A };
                    if self.links[end].conn.is_some_and(|c| c != conn) {
                        self.crossed += 1;
                    }
                    self.apply(end, Event::Became { conn, at, called });
                }
                Net::Gone { end, conn } => {
                    if self.refuses && self.links[end].conn == Some(conn) {
                        let refusal = Refusal::ByPeer;
                        self.apply(
                            end,
                            Event::KnockRefused {
                                conn,
                                called: true,
                                refusal,
                            },
                        );
                    } else {
                        self.gone(end, conn);
                    }
                }
                Net::Event { end, event } => match event {
                    EventKey::Told => {
                        let to = if end == 0 { B } else { A };
                        self.apply(end, Event::Told(to));
                    }
                    EventKey::Restart => {
                        // The process dies: its connections end unnoticed
                        // by the other end for a while, and it comes back
                        // with its saved address as a guess.
                        let mine: Vec<ConnId> = self.conns.keys().copied().collect();
                        for c in mine {
                            self.close(c, None);
                        }
                        self.links[end] = Link::new();
                        let to = if end == 0 { B } else { A };
                        self.apply(end, Event::Told(to));
                    }
                    EventKey::Cut => {
                        if let Some(c) = self.links[end].conn {
                            self.close(c, None);
                        }
                    }
                },
                Net::Tick => {}
            }
            for end in 0..2 {
                if let Some(due) = self.links[end].call_due() {
                    if due <= self.now {
                        self.apply(end, Event::TimeToCall);
                    } else {
                        self.at(due, Net::Tick);
                    }
                }
            }
        }
        self.now = until;
    }
}

fn settle(seed: u64, refuses: bool) -> (bool, World) {
    let mut w = World {
        links: [Link::new(), Link::new()],
        conns: BTreeMap::new(),
        queue: BinaryHeap::new(),
        seq: 0,
        next_conn: 1,
        rng: Rng(seed),
        refuses,
        now: 0,
        crossed: 0,
    };
    // Both ends learn each other's address, in either order.
    for end in 0..2 {
        let t = w.rng.below(2_000);
        w.at(
            t,
            Net::Event {
                end,
                event: EventKey::Told,
            },
        );
    }
    let disruptions = w.rng.below(12);
    for _ in 0..disruptions {
        let t = w.rng.below(CHAOS_MS);
        let end = w.rng.below(2) as usize;
        let event = match w.rng.below(3) {
            0 => EventKey::Told,
            1 => EventKey::Restart,
            _ => EventKey::Cut,
        };
        w.at(t, Net::Event { end, event });
    }
    w.run(SETTLE_BY);
    let [a, b] = w.links;
    let settled = if refuses {
        a.state != State::Joined && b.state != State::Joined
    } else {
        a.state == State::Joined
            && b.state == State::Joined
            && a.conn == b.conn
            && a.conn.is_some_and(|c| w.conns.contains_key(&c))
            // and no other connection is left open.
            && w.conns.len() == 1
    };
    (settled, w)
}

#[test]
fn two_links_back_to_back_always_settle() {
    let mut rng = Rng(SETTLE_SEED);
    let mut crossed = 0;
    for case in 0..SETTLE_CASES {
        let seed = rng.next();
        let refuses = case % 8 == 7;
        let (settled, w) = settle(seed, refuses);
        assert!(
            settled,
            "case {case} (seed {seed:#x}, refusing {refuses}) did not settle: {:?} / {:?}, open {:?}",
            w.links[0], w.links[1], w.conns
        );
        crossed += w.crossed;
    }
    // The generator must reach the case the rule for crossed calls is for.
    assert!(crossed > 0);
    eprintln!(
        "links: {SETTLE_CASES} cases, seed {SETTLE_SEED:#x}, all settled; \
         {crossed} conversations joined over another connection"
    );
}

/// P9, kept for status: a link that joins on the peer's call after this
/// machine's own call to the same address got no answer says so until a
/// call of its own joins. A peer whose call proves another address moved,
/// and says nothing. It changes no cell.
#[test]
fn a_link_joined_only_by_the_peer_s_call_after_no_answer_says_so() {
    let unanswered = after(&dialing(), Event::NoAnswer { conn: 1 }, 10);
    let theirs_from = |l: &Link, conn, now, at| {
        after(
            l,
            Event::Became {
                conn,
                at,
                called: false,
            },
            now,
        )
    };
    let theirs = |l: &Link, conn, now| theirs_from(l, conn, now, A);
    // Found by the duties test: a keeper restarted on a new port. The call
    // to its old address got no answer, then it called in from the new one.
    assert!(!theirs_from(&unanswered, 7, 20, S).one_way);
    let one_way = theirs(&unanswered, 7, 20);
    assert!(one_way.one_way);
    // It stays so across the peer's later calls.
    let again = after(&one_way, Event::Ended { conn: 7 }, 30);
    assert!(again.one_way && theirs(&again, 8, 40).one_way);
    // A call of this machine's that joins clears it.
    let mine = after(
        &again,
        Event::Became {
            conn: 9,
            at: A,
            called: true,
        },
        50,
    );
    assert!(!mine.one_way);
    // A peer's call with no unanswered call before it says nothing.
    assert!(!theirs(&calling(), 7, 20).one_way);
}
