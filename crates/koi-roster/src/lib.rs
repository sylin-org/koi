//! Pure sans-I/O ADR-048 Certmesh core.
//!
//! Zero Tokio, zero sockets, zero filesystem access. All state transitions are
//! pure functions of `(State, Event, Now)` so protocol rules, 250-peer meshes,
//! partitions, and recovery races can be tested deterministically and fuzzed
//! independently of any runtime.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Stable identifier for a Certmesh space (hash of Roster #1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SpacePin(pub String);

/// Stable identifier for a member's ML-DSA-65 machine key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MachineKeyId(pub String);

/// One connection generation handle owned by a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnId(pub u64);

/// Address hint or proven peer address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerAddress(pub String);

/// The four states of an ADR-048 §14 peer link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    NoAddress,
    Calling,
    Joined,
    Refused,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoAddress => "no_address",
            Self::Calling => "calling",
            Self::Joined => "joined",
            Self::Refused => "refused",
        }
    }
}

/// The nine events of the ADR-048 §14 link state table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    /// Told a candidate address (from join string, mDNS tag, settings, or peer).
    ToldAddress(PeerAddress),
    /// The link's wait timer fired.
    TimeToCall,
    /// A conversation in either direction completed opening as a link.
    BecameLink { conn: ConnId, address: PeerAddress },
    /// An outbound call received no answer (or reached the wrong key).
    CallNoAnswer,
    /// A knock in either direction ended with one side refusing.
    KnockRefused { we_called: bool },
    /// Local machine stopped accepting this peer key (e.g., stale roster / removed).
    StoppedAccepting,
    /// Active connection closed cleanly or dropped.
    ConnectionEnded { conn: ConnId },
    /// Active peer broke a protocol rule or missed its answer deadline.
    RuleBroken { conn: ConnId },
    /// Roster no longer lists this key.
    Unlisted,
}

/// Side effects emitted by the pure link state machine for the I/O shell to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkEffect {
    Dial(PeerAddress),
    Close(ConnId),
    DeleteLink,
}

/// Backoff bounds for a link's sole timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitPolicy {
    pub min_wait: Duration,
    pub max_wait: Duration,
}

impl Default for WaitPolicy {
    fn default() -> Self {
        Self {
            min_wait: Duration::from_secs(1),
            max_wait: Duration::from_secs(60),
        }
    }
}

/// Pure ADR-048 §14 per-peer link state machine.
///
/// One `LinkMachine` exists per listed remote key in the current roster, and
/// for no other key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkMachine {
    pub peer_key: MachineKeyId,
    pub state: LinkState,
    pub address: Option<PeerAddress>,
    pub address_proven: bool,
    pub last_call_no_answer: bool,
    pub connection: Option<ConnId>,
    pub wait: Duration,
    policy: WaitPolicy,
}

impl LinkMachine {
    pub fn new(peer_key: MachineKeyId, policy: WaitPolicy) -> Self {
        Self {
            peer_key,
            state: LinkState::NoAddress,
            address: None,
            address_proven: false,
            last_call_no_answer: false,
            connection: None,
            wait: policy.min_wait,
            policy,
        }
    }

    /// Applies one of the 9 ADR-048 §14 events and returns the exact effects.
    pub fn apply(&mut self, event: LinkEvent) -> Vec<LinkEffect> {
        let mut effects = Vec::new();
        match event {
            LinkEvent::ToldAddress(addr) => match self.state {
                LinkState::NoAddress => {
                    self.address = Some(addr);
                    self.address_proven = false;
                    self.last_call_no_answer = false;
                    self.state = LinkState::Calling;
                }
                LinkState::Calling | LinkState::Refused => {
                    if self.last_call_no_answer {
                        self.address = Some(addr);
                        self.address_proven = false;
                        self.last_call_no_answer = false;
                    }
                }
                LinkState::Joined => {}
            },
            LinkEvent::TimeToCall => match self.state {
                LinkState::Calling | LinkState::Refused => {
                    if let Some(addr) = self.address.clone() {
                        effects.push(LinkEffect::Dial(addr));
                    }
                }
                LinkState::NoAddress | LinkState::Joined => {}
            },
            LinkEvent::BecameLink { conn, address } => {
                if let Some(old) = self.connection.replace(conn)
                    && old != conn
                {
                    effects.push(LinkEffect::Close(old));
                }
                self.address = Some(address);
                self.address_proven = true;
                self.last_call_no_answer = false;
                self.state = LinkState::Joined;
            }
            LinkEvent::CallNoAnswer => match self.state {
                LinkState::Calling | LinkState::Refused => {
                    self.last_call_no_answer = true;
                    self.grow_wait();
                }
                LinkState::NoAddress | LinkState::Joined => {}
            },
            LinkEvent::KnockRefused { we_called } => match self.state {
                LinkState::NoAddress | LinkState::Calling => {
                    self.state = LinkState::Refused;
                    if we_called {
                        self.grow_wait();
                    }
                }
                LinkState::Joined => {
                    if let Some(old) = self.connection.take() {
                        effects.push(LinkEffect::Close(old));
                    }
                    self.state = LinkState::Refused;
                }
                LinkState::Refused => {
                    if we_called {
                        self.grow_wait();
                    }
                }
            },
            LinkEvent::StoppedAccepting => {
                if self.state == LinkState::Joined {
                    if let Some(old) = self.connection.take() {
                        effects.push(LinkEffect::Close(old));
                    }
                    self.state = LinkState::Refused;
                }
            }
            LinkEvent::ConnectionEnded { conn } => {
                if self.state == LinkState::Joined && self.connection == Some(conn) {
                    self.connection = None;
                    self.state = LinkState::Calling;
                }
            }
            LinkEvent::RuleBroken { conn } => {
                if self.state == LinkState::Joined && self.connection == Some(conn) {
                    self.connection = None;
                    effects.push(LinkEffect::Close(conn));
                    self.state = LinkState::Refused;
                    self.grow_wait();
                }
            }
            LinkEvent::Unlisted => {
                if let Some(old) = self.connection.take() {
                    effects.push(LinkEffect::Close(old));
                }
                effects.push(LinkEffect::DeleteLink);
            }
        }
        effects
    }

    /// Resets wait once a link has stayed `Joined` for at least its current wait.
    pub fn note_stable_joined(&mut self) {
        if self.state == LinkState::Joined {
            self.wait = self.policy.min_wait;
        }
    }

    fn grow_wait(&mut self) {
        let doubled = self.wait.saturating_mul(2);
        self.wait = doubled.min(self.policy.max_wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> LinkMachine {
        LinkMachine::new(MachineKeyId("peer-a".into()), WaitPolicy::default())
    }

    #[test]
    fn adr048_link_table_transitions() {
        let mut m = machine();
        assert_eq!(m.state, LinkState::NoAddress);

        // ToldAddress from NoAddress -> Calling
        assert!(m.apply(LinkEvent::ToldAddress(PeerAddress("10.0.0.2:5642".into()))).is_empty());
        assert_eq!(m.state, LinkState::Calling);
        assert!(!m.address_proven);

        // TimeToCall dials current address
        assert_eq!(
            m.apply(LinkEvent::TimeToCall),
            vec![LinkEffect::Dial(PeerAddress("10.0.0.2:5642".into()))]
        );

        // CallNoAnswer grows wait and enables address replacement
        m.apply(LinkEvent::CallNoAnswer);
        assert_eq!(m.wait, Duration::from_secs(2));
        m.apply(LinkEvent::ToldAddress(PeerAddress("10.0.0.9:5642".into())));
        assert_eq!(m.address, Some(PeerAddress("10.0.0.9:5642".into())));

        // BecameLink promotes to Joined with proven address
        assert!(
            m.apply(LinkEvent::BecameLink {
                conn: ConnId(1),
                address: PeerAddress("10.0.0.9:5642".into()),
            })
            .is_empty()
        );
        assert_eq!(m.state, LinkState::Joined);
        assert!(m.address_proven);

        // Second BecameLink replaces old connection immediately
        assert_eq!(
            m.apply(LinkEvent::BecameLink {
                conn: ConnId(2),
                address: PeerAddress("10.0.0.9:5642".into()),
            }),
            vec![LinkEffect::Close(ConnId(1))]
        );
        assert_eq!(m.connection, Some(ConnId(2)));

        // Stale ConnectionEnded for conn 1 is ignored
        assert!(m.apply(LinkEvent::ConnectionEnded { conn: ConnId(1) }).is_empty());
        assert_eq!(m.state, LinkState::Joined);

        // Active RuleBroken closes connection, refuses, and grows wait
        assert_eq!(
            m.apply(LinkEvent::RuleBroken { conn: ConnId(2) }),
            vec![LinkEffect::Close(ConnId(2))]
        );
        assert_eq!(m.state, LinkState::Refused);
        assert_eq!(m.wait, Duration::from_secs(4));

        // Unlisted emits DeleteLink
        assert_eq!(m.apply(LinkEvent::Unlisted), vec![LinkEffect::DeleteLink]);
    }
}
