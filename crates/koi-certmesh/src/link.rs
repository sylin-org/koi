//! The link rules of ADR-048 section 14: one function from a link's state
//! and an event to its new state and what to do.
//!
//! A machine keeps one link for each other key its roster lists. A link has
//! a state, one address, one wait and at most one connection. Like the
//! Phase 1 library this module has no network, clock or disk of its own:
//! the caller passes the time, the random part of a wait and the connection
//! a call would use. The table, with the exact condition of every cell, is
//! `docs/reference/certmesh-links.md`, and the tests read it.

use std::net::SocketAddr;

/// The wait starts here, doubles, and stops at the longest (plan, named
/// limits: link wait).
pub const SHORTEST_WAIT_MS: u64 = 1_000;
pub const LONGEST_WAIT_MS: u64 = 30_000;

/// One connection, named by the machine that holds it.
pub type ConnId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    NoAddress,
    Calling,
    Joined,
    Refused,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            Self::NoAddress => "no-address",
            Self::Calling => "calling",
            Self::Joined => "joined",
            Self::Refused => "refused",
        }
    }
}

/// Where the link calls. Proven once a link joined there; anything told is
/// a guess, and so is every saved address after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub at: SocketAddr,
    pub proven: bool,
}

/// How the link's last call ended. `None` while a call is in progress and
/// after a new address is taken, until a call to it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tried {
    NoAnswer,
    Refused,
}

/// Who refused, when a knock ended with a refusal. Kept for status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peer refuses this machine.
    ByPeer,
    /// This machine refuses the peer.
    ByThis,
    /// The two share no protocol version.
    NoCommonVersion,
}

/// Why the wait last grew, while it is longer than the shortest. Kept for
/// status: a link whose joins keep ending early does not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Growth {
    NoAnswer,
    Refused,
    EndedEarly,
    BrokeRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub state: State,
    pub address: Option<Address>,
    pub tried: Option<Tried>,
    /// The wait, and when it ends: the next call, and for a link closed for
    /// a broken rule, the time the key is accepted again.
    pub wait_ms: u64,
    pub due_ms: u64,
    /// Closed for a broken rule: the key is not accepted until `due_ms`.
    /// It ends with the wait it was set with, at the time to call that
    /// ends that wait; a later wait does not carry it.
    pub penalty: bool,
    pub joined_ms: Option<u64>,
    /// The link's one connection: the joined one, or a call in progress.
    pub conn: Option<ConnId>,
    pub growth: Option<Growth>,
    pub refusal: Option<Refusal>,
    /// Kept for status (P9): the link last joined on the peer's call while
    /// this machine's own last call had got no answer, and no call of this
    /// machine's has joined since. Changes no rule.
    pub one_way: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// An address for the key: from a join string, discovery, a saved guess
    /// or another member.
    Told(SocketAddr),
    /// The wait has passed and no call is in progress.
    TimeToCall,
    /// A conversation on `conn` became a link. `at` is the address it
    /// proves; `called` says this machine made it.
    Became {
        conn: ConnId,
        at: SocketAddr,
        called: bool,
    },
    /// This machine's call on `conn` got no answer, or reached another key.
    NoAnswer { conn: ConnId },
    /// A knock on `conn` ended with one side refusing.
    KnockRefused {
        conn: ConnId,
        called: bool,
        refusal: Refusal,
    },
    /// This machine stopped accepting the key: its roster is not fresh.
    StopAccepting,
    /// The link's connection `conn` ended.
    Ended { conn: ConnId },
    /// The peer broke a rule, or did not answer in time, on `conn`.
    Broke { conn: ConnId },
    /// The roster stopped listing the key.
    Unlisted,
}

/// What the caller does after a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Start a call to `to` on a new connection `conn`.
    Call { conn: ConnId, to: SocketAddr },
    /// End connection `conn`.
    Close(ConnId),
}

/// What a step needs from outside: the time, whether this machine's key
/// sorts below the peer's, the random part of a wait (0 to 1), and the
/// connection a call started now would use.
#[derive(Clone, Copy, Debug)]
pub struct Ctx {
    pub now_ms: u64,
    pub lower: bool,
    pub jitter: f64,
    pub fresh: ConnId,
}

/// A step's result: the link, or `None` when it is deleted, and what to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stepped {
    pub link: Option<Link>,
    pub actions: Vec<Action>,
}

impl Default for Link {
    fn default() -> Self {
        Self::new()
    }
}

impl Link {
    /// A link for a key the roster lists, with no address yet.
    pub fn new() -> Self {
        Self {
            state: State::NoAddress,
            address: None,
            tried: None,
            wait_ms: SHORTEST_WAIT_MS,
            due_ms: 0,
            penalty: false,
            joined_ms: None,
            conn: None,
            growth: None,
            refusal: None,
            one_way: false,
        }
    }

    /// When "time to call" is next due: in Calling or Refused, with an
    /// address and no call in progress.
    pub fn call_due(&self) -> Option<u64> {
        let calls = matches!(self.state, State::Calling | State::Refused);
        (calls && self.address.is_some() && self.conn.is_none()).then_some(self.due_ms)
    }

    /// Whether this machine may accept the key now, as far as the link is
    /// concerned: not while the wait after a broken rule runs.
    pub fn accepts_now(&self, now_ms: u64) -> bool {
        !(self.penalty && now_ms < self.due_ms)
    }

    /// The address to pass on when a member asks: only one proven here.
    pub fn proven(&self) -> Option<SocketAddr> {
        self.address.filter(|a| a.proven).map(|a| a.at)
    }

    /// Whether the link's joins keep ending before they hold.
    pub fn does_not_hold(&self) -> bool {
        self.growth == Some(Growth::EndedEarly)
    }

    /// The link's rules (docs/reference/certmesh-links.md).
    pub fn step(&self, event: Event, ctx: &Ctx) -> Stepped {
        let mut next = *self;
        let mut actions = Vec::new();
        let mine = |c: ConnId| self.conn == Some(c);
        use State::*;
        match (self.state, event) {
            (_, Event::Unlisted) => {
                actions.extend(self.conn.map(Action::Close));
                return Stepped {
                    link: None,
                    actions,
                };
            }
            (NoAddress, Event::Told(at)) => {
                next.take(at);
                next.state = Calling;
                next.first_delay(ctx);
            }
            (Calling | Refused, Event::Told(at)) => {
                // The address the link holds is not taken again: its last
                // call's answer stays, which is P9's evidence (found at the
                // wrap-up: a member told it again said its unanswered call
                // was answered).
                let held = self.address.map(|a| a.at) == Some(at);
                if self.address.is_none() || (self.tried == Some(Tried::NoAnswer) && !held) {
                    next.take(at);
                }
            }
            (Calling | Refused, Event::TimeToCall) => {
                // The wait after a broken rule has ended: the key is
                // accepted again, whatever the call that follows meets.
                if ctx.now_ms >= self.due_ms {
                    next.penalty = false;
                }
                if let (Some(a), None, true) = (self.address, self.conn, ctx.now_ms >= self.due_ms)
                {
                    next.conn = Some(ctx.fresh);
                    next.tried = None;
                    actions.push(Action::Call {
                        conn: ctx.fresh,
                        to: a.at,
                    });
                }
            }
            (NoAddress | Calling | Refused, Event::Became { conn, at, called }) => {
                if let Some(old) = self.conn.filter(|c| *c != conn) {
                    actions.push(Action::Close(old));
                }
                next.join(conn, at, called, ctx);
            }
            (Joined, Event::Became { conn, .. }) if mine(conn) => {}
            (Joined, Event::Became { conn, at, called }) => {
                if let Some(old) = self.conn.filter(|c| *c != conn) {
                    actions.push(Action::Close(old));
                }
                next.end(ctx);
                next.join(conn, at, called, ctx);
            }
            (Calling | Refused, Event::NoAnswer { conn }) if mine(conn) => {
                next.conn = None;
                next.tried = Some(Tried::NoAnswer);
                next.wait_longer(Growth::NoAnswer, ctx);
            }
            (NoAddress, Event::KnockRefused { refusal, .. }) => {
                next.refuse(refusal, ctx);
            }
            (
                Calling,
                Event::KnockRefused {
                    conn,
                    called,
                    refusal,
                },
            ) => {
                next.refuse(refusal, ctx);
                if called && mine(conn) {
                    next.conn = None;
                    next.tried = Some(Tried::Refused);
                    next.wait_longer(Growth::Refused, ctx);
                }
            }
            (
                Refused,
                Event::KnockRefused {
                    conn,
                    called,
                    refusal,
                },
            ) => {
                if called && mine(conn) {
                    next.refusal = Some(refusal);
                    next.conn = None;
                    next.tried = Some(Tried::Refused);
                    next.wait_longer(Growth::Refused, ctx);
                }
            }
            (Joined, Event::KnockRefused { refusal, .. }) => {
                actions.extend(self.conn.map(Action::Close));
                next.end(ctx);
                next.refuse(refusal, ctx);
            }
            (Joined, Event::StopAccepting) => {
                actions.extend(self.conn.map(Action::Close));
                next.end(ctx);
                next.refuse(Refusal::ByThis, ctx);
            }
            (Joined, Event::Ended { conn }) if mine(conn) => {
                next.end(ctx);
                next.state = Calling;
                next.first_delay(ctx);
            }
            (Joined, Event::Broke { conn }) if mine(conn) => {
                actions.push(Action::Close(conn));
                next.end(ctx);
                next.refuse(Refusal::ByThis, ctx);
                next.wait_longer(Growth::BrokeRule, ctx);
                next.penalty = true;
            }
            _ => {}
        }
        Stepped {
            link: Some(next),
            actions,
        }
    }

    /// Take a told address as a guess.
    fn take(&mut self, at: SocketAddr) {
        self.address = Some(Address { at, proven: false });
        self.tried = None;
    }

    /// The next call after the shortest wait: at once for the end with the
    /// lower key, after the shortest wait for the other. After a wait that
    /// grew: the wait and its random part.
    fn first_delay(&mut self, ctx: &Ctx) {
        self.due_ms = if self.wait_ms > SHORTEST_WAIT_MS {
            ctx.now_ms + self.wait_ms + random_part(self.wait_ms, ctx)
        } else if ctx.lower {
            ctx.now_ms
        } else {
            ctx.now_ms + SHORTEST_WAIT_MS
        };
    }

    fn wait_longer(&mut self, why: Growth, ctx: &Ctx) {
        self.wait_ms = (self.wait_ms * 2).min(LONGEST_WAIT_MS);
        self.growth = Some(why);
        self.due_ms = ctx.now_ms + self.wait_ms + random_part(self.wait_ms, ctx);
    }

    fn join(&mut self, conn: ConnId, at: SocketAddr, called: bool, ctx: &Ctx) {
        // The peer's call after this machine's own got no answer says the
        // peer cannot be called only if that call went to the address this
        // join proves: a peer that came back on a new port is not one.
        let same = self.address.map(|a| a.at) == Some(at);
        self.one_way = !called && same && (self.one_way || self.tried == Some(Tried::NoAnswer));
        self.state = State::Joined;
        self.conn = Some(conn);
        self.address = Some(Address { at, proven: true });
        self.tried = None;
        self.penalty = false;
        self.refusal = None;
        self.joined_ms = Some(ctx.now_ms);
    }

    /// A joined link ends: the wait returns to the shortest if the link
    /// stayed joined for as long as the wait had reached, and grows if not.
    fn end(&mut self, ctx: &Ctx) {
        let held = ctx
            .now_ms
            .saturating_sub(self.joined_ms.unwrap_or(ctx.now_ms));
        if held >= self.wait_ms {
            self.wait_ms = SHORTEST_WAIT_MS;
            self.growth = None;
        } else {
            self.wait_ms = (self.wait_ms * 2).min(LONGEST_WAIT_MS);
            self.growth = Some(Growth::EndedEarly);
        }
        self.joined_ms = None;
        self.conn = None;
    }

    fn refuse(&mut self, refusal: Refusal, ctx: &Ctx) {
        self.state = State::Refused;
        self.refusal = Some(refusal);
        self.due_ms = ctx.now_ms + self.wait_ms + random_part(self.wait_ms, ctx);
    }
}

/// Up to half the wait.
fn random_part(wait_ms: u64, ctx: &Ctx) -> u64 {
    (wait_ms as f64 * ctx.jitter.clamp(0.0, 1.0) / 2.0) as u64
}

#[cfg(test)]
mod tests;
