//! The attention list (ADR-048 section 7, plan Phase 5): everything on this
//! machine that wants a decision, in one place. Empty means healthy. Each
//! item is computed, when asked, from what the machine holds and from its
//! links, so it clears as soon as its cause does and nothing stores it.
//!
//! Also here: the keepers' suggestion from observed uptime, which is how
//! long each link has stayed Joined, as this machine has seen it. Koi only
//! suggests; a duty changes with an approved roster and nothing else.
//!
//! Items the ADR lists that later phases build have no source yet: the web
//! deadline (Phase 7). A
//! recovery sheet that was never checked cannot happen on mainline: founding
//! completes only with the type-back.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    chain::Freshness,
    document::{self as doc, Duties, Envelope, Evidence, KeyId, Stamp},
    link::{Refusal, State},
    links::{LinkView, Links},
};

/// A keeper that this machine is not joined to, and whose newest stamp here
/// is older than this share of the window, has gone quiet. Keepers stamp
/// every quarter window, so two missed stamps.
const QUIET_FRACTION: u64 = 2;
/// A machine is suggested for the keeper duty when its link has stayed
/// Joined for at least this share, in percent, of the time the roster has
/// listed it here.
pub const SUGGEST_SHARE: u8 = 90;

/// One thing that wants a decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AttentionItem {
    /// `waiting`, `keepers`, `quiet-keeper`, `stale`, `clock`, `refused-by`,
    /// `removed-listed`, `weakest`, `link-does-not-hold`, `cannot-call`,
    /// `uncallable`, `version`, `removal-limit`, `retired-recovery`,
    /// `lacks-checkpoint`, `save`, `web-deadline`, `web-key-waiting`,
    /// `keeper-renews-nothing`, `guest-issuer-waiting` or, on the
    /// operator's computer, `code-missing`.
    pub kind: String,
    pub text: String,
}

pub(crate) fn item(kind: &str, text: String) -> AttentionItem {
    AttentionItem {
        kind: kind.into(),
        text,
    }
}

/// A member that could hold the keeper duty, by how long its link has stayed
/// Joined here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Suggestion {
    pub name: String,
    pub key: String,
    /// How long its link has stayed Joined now, 0 when it is not Joined.
    pub joined_for_ms: u64,
    /// How long the roster has listed it, as this machine knows it.
    pub listed_for_ms: u64,
    /// The first as a share of the second, in percent.
    pub share: u8,
}

/// The members without the keeper duty, most connected first. A machine
/// knows only its own links, so on another member the order can differ.
pub fn suggest(links: &Links) -> Vec<Suggestion> {
    let held = links.trust.held();
    let roster = &held.current().roster;
    let mut out: Vec<Suggestion> = links
        .links()
        .into_iter()
        .filter_map(|(k, l)| {
            let m = roster.member(&k)?;
            if m.duties.has(Duties::KEEPER) || held.removed.contains(&k) {
                return None;
            }
            let joined = l.joined_for.unwrap_or_default().as_millis() as u64;
            let listed = (l.listed_for.as_millis() as u64).max(1);
            Some(Suggestion {
                name: m.name.clone(),
                key: doc::hex(&k),
                joined_for_ms: joined,
                listed_for_ms: listed,
                share: (joined.min(listed) * 100 / listed) as u8,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (b.share, b.joined_for_ms)
            .cmp(&(a.share, a.joined_for_ms))
            .then(a.name.cmp(&b.name))
    });
    out
}

/// The newest stamp each keeper gave for the held roster, as held here.
fn newest_stamps(links: &Links) -> BTreeMap<KeyId, u64> {
    let mut newest = BTreeMap::new();
    for s in links.trust.stamps() {
        if let Ok(e) = Envelope::split(&s)
            && let Ok(stamp) = Stamp::parse(e.body)
        {
            let t = newest.entry(stamp.keeper.id()).or_insert(0);
            *t = (*t).max(stamp.stamped_at_ms);
        }
    }
    newest
}

/// The Joined members that last said they hold a roster outside this
/// machine's chain from its checkpoint on: they lack the checkpoint (ADR-048
/// section 7). None while the checkpoint is the pin.
pub fn lacks_checkpoint(
    held: &crate::chain::Held,
    links: &BTreeMap<KeyId, LinkView>,
) -> Vec<KeyId> {
    if held.checkpoint == held.pin {
        return Vec::new();
    }
    let starters = &held.proof.starters;
    let Some(from) = starters.iter().position(|s| s.hash == held.checkpoint) else {
        return Vec::new();
    };
    let ours: Vec<doc::Hash> = starters[from..]
        .iter()
        .map(|s| s.hash)
        .chain([held.current().hash])
        .collect();
    links
        .iter()
        .filter(|(_, l)| l.state == State::Joined && l.holds.is_some_and(|h| !ours.contains(&h)))
        .map(|(k, _)| *k)
        .collect()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The list for the machine `me`, from what it holds and its links.
/// `save_failed` is why the last save of an adopted state failed.
pub fn of(me: KeyId, links: &Links, save_failed: Option<&str>, now_ms: u64) -> Vec<AttentionItem> {
    let mut items = Vec::new();
    let held = links.trust.held();
    let view = links.trust.view();
    let roster = &held.current().roster;
    let all: BTreeMap<KeyId, LinkView> = links.links();
    let name = |k: &KeyId| {
        roster
            .member(k)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| doc::hex(k))
    };

    // Requests a keeper holds in the open window.
    let window = roster.join.filter(|w| w.deadline_ms > now_ms);
    let waiting = links.desk().list(window.map(|w| w.deadline_ms)).len();
    if waiting > 0 {
        items.push(item(
            "waiting",
            format!(
                "{} waiting to join: preview and admit them with koi certmesh admit, or let the \
                 window close",
                plural(waiting, "machine is", "machines are")
            ),
        ));
    }

    // Keepers: fewer than two, and any that went quiet.
    let keepers: Vec<KeyId> = roster
        .members
        .iter()
        .filter(|m| m.duties.has(Duties::KEEPER) && !held.removed.contains(&m.key))
        .map(|m| m.key)
        .collect();
    if keepers.len() < 2 {
        let mut text = match keepers.first() {
            None => "The mesh has no keeper: rosters are held to no freshness window, so a \
                     removal reaches a machine only when it connects"
                .to_owned(),
            Some(k) => format!(
                "The mesh has one keeper, {}: if it is lost, peers stop accepting each other \
                 when the window ends. Give a second machine the duty",
                name(k)
            ),
        };
        match suggest(links)
            .into_iter()
            .find(|s| s.share >= SUGGEST_SHARE)
        {
            Some(s) => text.push_str(&format!(
                ". Suggested: {} (connected {}% of the time it has been listed here): koi \
                 certmesh duty assign {}",
                s.name, s.share, s.name
            )),
            None => text.push_str(". No member has stayed connected long enough to suggest one"),
        }
        items.push(item("keepers", text));
    }
    let newest = newest_stamps(links);
    let window_ms = u64::from(roster.authority.stamp_window_s) * 1000;
    for k in keepers.iter().filter(|k| **k != me) {
        let link = all.get(k);
        let joined = link.is_some_and(|l| l.state == State::Joined);
        let last = newest.get(k).copied().unwrap_or(roster.head.signed_at_ms);
        let stamp_old = now_ms.saturating_sub(last) > window_ms / QUIET_FRACTION;
        let unreachable = link.is_some_and(|l| l.unreachable);
        if !joined && (stamp_old || unreachable) {
            items.push(item(
                "quiet-keeper",
                format!(
                    "Keeper {} has gone quiet: this machine cannot reach it{}. If it is lost, \
                     move its duty to another machine with koi certmesh duty move",
                    name(k),
                    if stamp_old {
                        ", and its newest stamp here is old"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }

    match view.freshness {
        // No keeper at all is the "keepers" item above.
        Freshness::Fresh { .. } | Freshness::Unbounded => {}
        Freshness::ClockRefused(reason) => items.push(item("clock", reason.into())),
        Freshness::Stale { .. } => items.push(item(
            "stale",
            format!(
                "{} Peers stop accepting each other until a keeper stamps the roster or a newer \
                 roster arrives. If no keeper is running, approve a roster that gives the duty to \
                 a machine that is",
                view.freshness.reason()
            ),
        )),
    }

    // Listed keys this machine refuses (R8), and how members were admitted.
    for k in held.refused() {
        items.push(item(
            "removed-listed",
            format!(
                "{} is listed, but this machine saw its key removed: it stays refused here",
                name(&k)
            ),
        ));
    }
    for m in &roster.members {
        if m.evidence == Evidence::NameAddress {
            items.push(item(
                "weakest",
                format!(
                    "{} was admitted on its name and address only, the weakest evidence: verify \
                     its key with koi certmesh change --verify",
                    m.name
                ),
            ));
        }
    }

    // What the links say.
    let mut uncallable = Vec::new();
    for (k, l) in &all {
        if l.does_not_hold {
            items.push(item(
                "link-does-not-hold",
                format!(
                    "The link to {} does not hold: it keeps ending soon after it joins. Two \
                     machines may be presenting the same key",
                    name(k)
                ),
            ));
        }
        if l.state == State::Joined && l.one_way {
            items.push(item(
                "cannot-call",
                format!(
                    "{} cannot be called from this machine: it stays joined only by calling here. \
                     Its peer port may be closed to calls from outside",
                    name(k)
                ),
            ));
        }
        if l.state == State::Joined && l.peer_answered == Some(false) {
            uncallable.push(name(k));
        }
        if l.refusal == Some(Refusal::NoCommonVersion) {
            items.push(item(
                "version",
                format!(
                    "{} speaks no protocol version this machine speaks: update one of them",
                    name(k)
                ),
            ));
        } else if l.state == State::Refused && l.refusal == Some(Refusal::ByPeer) {
            items.push(item(
                "refused-by",
                format!("{} refuses this machine", name(k)),
            ));
        }
    }
    if !uncallable.is_empty() {
        items.push(item(
            "uncallable",
            format!(
                "This machine cannot be called from {} ({}): it stays a member by calling them. \
                 Open its peer port to calls from the local network",
                plural(uncallable.len(), "member", "members"),
                uncallable.join(", ")
            ),
        ));
    }

    let refusals = links.trust.refusals();
    if refusals.contains_key("retired-recovery") {
        items.push(item(
            "retired-recovery",
            "A roster was offered under a recovery-level key this mesh retired, and this machine \
             refused it. Whoever holds that key may be trying to take the mesh"
                .into(),
        ));
    }
    if refusals.contains_key("removal-limit") {
        items.push(item(
            "removal-limit",
            format!(
                "This machine remembers {} removals and refused a roster that would take it past \
                 {}. A roster signed with the recovery words that restates fewer removals clears \
                 this",
                held.removed.len(),
                crate::chain::MAX_REMEMBERED
            ),
        ));
    }
    let lacking = lacks_checkpoint(&held, &all);
    if !lacking.is_empty() {
        let names: Vec<String> = lacking.iter().map(name).collect();
        items.push(item(
            "lacks-checkpoint",
            format!(
                "{} {} a roster from before a recovery-level key was replaced or retired here:                  {} the checkpoint and would still follow the retired key. Deliver the newest                  roster to {}",
                names.join(", "),
                if names.len() == 1 { "holds" } else { "hold" },
                if names.len() == 1 { "it lacks" } else { "they lack" },
                if names.len() == 1 { "it" } else { "them" },
            ),
        ));
    }
    if let Some(why) = save_failed {
        items.push(item(
            "save",
            format!("A newer roster was not adopted because saving it failed: {why}"),
        ));
    }
    items
}

/// `YYYY-MM-DD HH:MM UTC` from milliseconds since 1970.
pub fn utc_minute(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let minutes = ms / 60_000 % (24 * 60);
    // Days to a civil date (H. Hinnant's algorithm, proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minutes / 60,
        minutes % 60
    )
}
