//! A machine's state (ADR-048 section 14), computed each time something
//! asks from what the machine holds, its clock and its links. Nothing
//! stores it, so no transition can be missed and a restart has nothing to
//! repair.

/// The four states. Operator, keeper and the other duties are not states:
/// a duty is a line in the roster and the key that matches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineState {
    /// It holds no pin. Nothing on the peer port.
    Outside,
    /// It holds a pin and no roster. It calls the addresses it was given,
    /// with its request, until it is shown a roster that lists it.
    Asking,
    /// Its roster is not fresh or does not list it, or none of its links is
    /// Joined and at least one listed machine refuses it.
    CutOff,
    Member,
}

impl MachineState {
    pub fn word(self) -> &'static str {
        match self {
            Self::Outside => "outside",
            Self::Asking => "asking",
            Self::CutOff => "cut-off",
            Self::Member => "member",
        }
    }
}

/// What the state is computed from.
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    pub pinned: bool,
    pub holds_roster: bool,
    /// The held roster lists this machine, and it was never seen removed.
    pub listed: bool,
    /// The roster is fresh, or names no keeper. When not, why.
    pub fresh: Result<(), &'static str>,
    /// Links to the other listed keys: how many, how many are Joined, how
    /// many are Refused because the peer refuses this machine, and how many
    /// because the two share no protocol version.
    pub links: usize,
    pub joined: usize,
    pub refusing: usize,
    pub no_common_version: usize,
    /// Joined links whose peer says its own last call to this machine got
    /// no answer (P9): this machine cannot be called from there. A state
    /// reason only; it changes no state.
    pub uncallable: usize,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            pinned: false,
            holds_roster: false,
            listed: false,
            fresh: Ok(()),
            links: 0,
            joined: 0,
            refusing: 0,
            no_common_version: 0,
            uncallable: 0,
        }
    }
}

/// The state, with its reason in plain words.
pub fn state(seen: &Seen) -> (MachineState, String) {
    if !seen.pinned {
        return (
            MachineState::Outside,
            "No pin: this machine has not been given its mesh".into(),
        );
    }
    if !seen.holds_roster {
        return (
            MachineState::Asking,
            "Asking to join: this machine holds the pin and no roster yet".into(),
        );
    }
    if let Err(why) = seen.fresh {
        return (MachineState::CutOff, why.into());
    }
    if !seen.listed {
        return (
            MachineState::CutOff,
            "The roster this machine holds does not list it, or lists a key it saw removed".into(),
        );
    }
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    if seen.joined == 0 && seen.refusing > 0 {
        let mut reason = format!(
            "Reached {}, and {} this machine",
            plural(seen.refusing, "member", "members"),
            if seen.refusing == 1 {
                "it refuses".to_owned()
            } else {
                format!("all {} refuse", seen.refusing)
            }
        );
        if seen.no_common_version > 0 {
            reason.push_str(&format!(
                ". {} no protocol version with it",
                plural(seen.no_common_version, "member shares", "members share")
            ));
        }
        return (MachineState::CutOff, reason);
    }
    let mut reason = if seen.links == 0 {
        "A member, and the only machine the roster lists".to_owned()
    } else if seen.joined == 0 {
        format!(
            "A member, but alone: none of the other {} can be reached. It stays a member \
             until its window ends",
            plural(seen.links, "member", "members")
        )
    } else {
        format!(
            "A member, joined with {} of the other {}",
            seen.joined,
            plural(seen.links, "member", "members")
        )
    };
    if seen.uncallable > 0 {
        reason.push_str(&format!(
            ". {} this machine: it keeps its links by calling. If a firewall \
             closes this machine's peer port to calls from the local network, open it",
            plural(seen.uncallable, "member cannot call", "members cannot call")
        ));
    }
    (MachineState::Member, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member() -> Seen {
        Seen {
            pinned: true,
            holds_roster: true,
            listed: true,
            links: 3,
            joined: 2,
            ..Seen::default()
        }
    }

    #[test]
    fn each_state_holds_exactly_when_its_condition_does() {
        assert_eq!(state(&Seen::default()).0, MachineState::Outside);
        let asking = Seen {
            pinned: true,
            ..Seen::default()
        };
        assert_eq!(state(&asking).0, MachineState::Asking);
        assert_eq!(
            state(&member()),
            (
                MachineState::Member,
                "A member, joined with 2 of the other 3 members".into()
            )
        );
        let stale = Seen {
            fresh: Err("Stale"),
            ..member()
        };
        assert_eq!(state(&stale), (MachineState::CutOff, "Stale".into()));
        let unlisted = Seen {
            listed: false,
            ..member()
        };
        assert_eq!(state(&unlisted).0, MachineState::CutOff);
    }

    #[test]
    fn a_removed_machine_says_how_many_refuse_it() {
        let removed = Seen {
            joined: 0,
            refusing: 3,
            ..member()
        };
        assert_eq!(
            state(&removed),
            (
                MachineState::CutOff,
                "Reached 3 members, and all 3 refuse this machine".into()
            )
        );
        let one = Seen {
            joined: 0,
            refusing: 1,
            no_common_version: 1,
            ..member()
        };
        assert_eq!(
            state(&one).1,
            "Reached 1 member, and it refuses this machine. 1 member shares no protocol version with it"
        );
        // One link that joins ends it, whatever the others say.
        let one_joined = Seen {
            joined: 1,
            refusing: 2,
            ..member()
        };
        assert_eq!(state(&one_joined).0, MachineState::Member);
    }

    #[test]
    fn a_machine_that_reaches_nobody_is_alone_and_still_a_member() {
        let alone = Seen {
            joined: 0,
            ..member()
        };
        let (s, why) = state(&alone);
        assert_eq!(s, MachineState::Member);
        assert!(why.contains("alone"), "{why}");
        let only = Seen {
            links: 0,
            joined: 0,
            ..member()
        };
        assert_eq!(state(&only).0, MachineState::Member);
    }

    /// P9: a member whose links say the peers' calls to it fail says that
    /// it cannot be called, and the step that fixes it. It stays a member.
    #[test]
    fn a_member_that_cannot_be_called_says_so_and_how_to_fix_it() {
        let closed = Seen {
            uncallable: 2,
            ..member()
        };
        let (s, why) = state(&closed);
        assert_eq!(s, MachineState::Member);
        assert_eq!(
            why,
            "A member, joined with 2 of the other 3 members. 2 members cannot call this \
             machine: it keeps its links by calling. If a firewall closes this machine's peer \
             port to calls from the local network, open it"
        );
        assert!(!state(&member()).1.contains("cannot call"));
    }
}
