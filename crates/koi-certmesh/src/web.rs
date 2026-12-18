//! The web branch for members (ADR-048 section 5, plan Phase 7).
//!
//! It depends on the roster and never the reverse: nothing here admits a
//! machine or changes who may approve, and a fault here leaves machine
//! trust alone.
//!
//! - The roster's authority carries the installed root and the
//!   suffix-limited authority, whose key the words derive. Founding makes
//!   both ([`pki::found`]); the root's key is destroyed there.
//! - Each member's entry carries its machine web authority, signed at the
//!   approval that admits it over the web key its request named, and signed
//!   again by an approval after its threshold ([`at_approval`]).
//! - With a keeper and in automatic mode, each keeper's entry carries its
//!   renewal authority, over a renewal key the keeper made, and a keeper
//!   signs a member's machine authority again after its threshold, only for
//!   a key the roster lists and only for that member's names
//!   ([`keeper_signs`]).
//! - In manual mode, or with no keeper, there is no renewal authority, and
//!   machine authorities last a year.
//! - The revocation list, signed by the suffix authority at an approval,
//!   names each removed machine's authority and each withdrawn renewal
//!   authority.
//!
//! - Phase 8: the guest issuer's entry carries its guest authority, limited
//!   to the role name `acme.<suffix>` and the ACME guests' names, over a key
//!   the issuer made, signed at an approval and renewed by keepers like a
//!   machine authority ([`guests`]). Every member answers guests' names
//!   with their roster address and the role name with the issuer's.
//!
//! `branch` is the member's side in the daemon: its keys, its chain, the
//! certificates it issues itself and where they go.

pub mod branch;
pub mod guests;
pub mod pki;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use serde_json::{Value, json};

use crate::{
    Result,
    document::{Duties, KeyId, Member, Mode, Role, Roster},
};
pub use pki::Point;

const DAY: u64 = 86_400;
const fn days(n: u64) -> Duration {
    Duration::from_secs(n * DAY)
}

/// A machine web authority with a keeper (plan, named limits).
pub const MACHINE_AUTHORITY: Duration = days(90);
/// A keeper signs a member's machine authority again after this.
pub const KEEPER_RESIGNS_AFTER: Duration = days(45);
/// In manual mode or with no keeper: how long a machine authority lasts.
pub const MANUAL_MACHINE_AUTHORITY: Duration = days(365);
/// In manual mode or with no keeper: any approval after this signs it again.
pub const MANUAL_RESIGNS_AFTER: Duration = days(182);
/// A keeper's renewal authority: the web deadline with a keeper.
pub const RENEWAL_AUTHORITY: Duration = days(730);
/// Any approval after this signs a renewal authority again.
pub const RENEWAL_RESIGNS_AFTER: Duration = days(365);
/// How far ahead of the web deadline every member warns.
pub const DEADLINE_WARNING: Duration = days(60);
/// The certificates a machine issues itself (ADR-027's values).
pub const CERTIFICATE: Duration = days(7);
/// A machine issues itself a new certificate below this much left.
pub const CERTIFICATE_RENEW_BELOW: Duration = days(3);
/// The revocation list's next update, and how long a revoked serial stays
/// listed: longer than any authority it can name lasts.
pub const REVOCATION_NEXT_UPDATE: Duration = RENEWAL_AUTHORITY;
pub const REVOCATION_KEEP: Duration = days(800);

fn ms(d: Duration) -> u64 {
    d.as_millis() as u64
}

/// The lifetimes the mesh uses now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Keepers renew machine authorities: automatic mode with a keeper.
    pub keepers_renew: bool,
    pub authority: Duration,
    pub resign_after: Duration,
}

pub fn plan(roster: &Roster) -> Plan {
    let keepers_renew = roster.mode == Mode::Automatic && roster.keepers().next().is_some();
    if keepers_renew {
        Plan {
            keepers_renew,
            authority: MACHINE_AUTHORITY,
            resign_after: KEEPER_RESIGNS_AFTER,
        }
    } else {
        Plan {
            keepers_renew,
            authority: MANUAL_MACHINE_AUTHORITY,
            resign_after: MANUAL_RESIGNS_AFTER,
        }
    }
}

/// A member's host name under the mesh suffix.
pub fn host(name: &str, suffix: &str) -> String {
    format!("{name}.{suffix}")
}

/// The names a member's certificates carry: its host name and the services
/// beneath it.
pub fn names(member: &Member, suffix: &str) -> Vec<String> {
    let h = host(&member.name, suffix);
    vec![h.clone(), format!("*.{h}")]
}

/// Whether `asked` is one of `member`'s names.
fn gives(member: &Member, suffix: &str, asked: &str) -> bool {
    let h = host(&member.name, suffix);
    let asked = asked.trim_end_matches('.').to_ascii_lowercase();
    asked == h || asked.strip_suffix(&h).is_some_and(|p| p.ends_with('.'))
}

/// What an approval signing the web branch needs: the suffix authority's
/// working copy, the web keys newly admitted machines named, the renewal
/// keys keepers gave, and the time.
pub struct ApprovalWeb<'a> {
    pub suffix_key: &'a [u8],
    pub web_keys: &'a BTreeMap<KeyId, Point>,
    pub renewal_keys: &'a BTreeMap<KeyId, Point>,
    /// The guest key the guest issuer gave (Phase 8).
    pub guest_keys: &'a BTreeMap<KeyId, Point>,
    /// Keys revoked authorities named that the signer knows beyond the two
    /// rosters (`pki::Burned`): the approval burns those, and every key an
    /// authority either roster carries and the revocation list names.
    pub burned: &'a pki::Burned,
    pub now_ms: u64,
}

/// The serials the roster's revocation list names.
/// A day as status shows it: the UTC date of `ms`.
pub fn day(ms: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp((ms / 1000) as i64)
        .map(|t| t.date().to_string())
        .unwrap_or_else(|_| format!("{ms} ms"))
}

pub fn revoked(roster: &Roster) -> BTreeSet<Vec<u8>> {
    match (&roster.revocations, &roster.authority.web) {
        (Some(list), Some(web)) => pki::revoked_serials(list, &web.authority)
            .unwrap_or_default()
            .into_iter()
            .collect(),
        _ => BTreeSet::new(),
    }
}

/// Applies the web branch to `next`, the roster an approval is about to
/// sign on top of `base`: machine authorities for members admitted with a
/// web key, restored or past their threshold; renewal authorities for
/// keepers in automatic mode; and the revocation list for every authority
/// a removal or a released duty ends. Returns what it changed, for the
/// preview. A mesh whose roster carries no web root is left alone.
///
/// Phase 6's recovery roster is built on the same rules: it calls this with
/// the suffix authority's key the words derive. A restored machine's old
/// authority stays on the list, and since browsers distrust by key, its
/// entry is left with no authority until the machine's new web key is
/// signed, by a keeper or by an approval that asks the machine for it.
pub fn at_approval(
    base: &Roster,
    next: &mut Roster,
    given: &ApprovalWeb<'_>,
) -> Result<Vec<Value>> {
    let Some(web) = next.authority.web.clone() else {
        return Ok(Vec::new());
    };
    // Lookups below search members by key.
    next.normalize();
    let suffix = next.authority.suffix.clone();
    let now = given.now_ms;
    let plan = plan(next);
    let mut listed: BTreeSet<Vec<u8>> = revoked(base);
    listed.extend(revoked(next));
    let mut burned = given.burned.clone();
    burned.extend(pki::Burned::of(
        &listed,
        base.members
            .iter()
            .chain(&next.members)
            .flat_map(|m| [&m.web, &m.renewal, &m.guest])
            .flatten()
            .map(Vec::as_slice),
    ));
    let mut revoke = Vec::new();
    let mut changes = Vec::new();
    // Review H5, "revoke the issuer": a keeper signs authorities the roster
    // never carries, so a removal cannot name them. When this roster
    // removes a member or drops a guest, every keeper's renewal authority
    // is revoked and signed again only over the keeper's new renewal key.
    // The same key would not do: Schannel links a child to its issuer by
    // key identifier, so an old child would chain to the new certificate,
    // and Chromium distrusts by key, so distrusting the old certificate
    // would refuse the new one. A keeper that gave no new key gets no
    // authority until an approval signs one. Every other machine authority
    // and the guest issuer's are signed again here, so no member waits on a
    // keeper. No authority is signed over a burned key (`pki::Burned`): each
    // block below picks an unburned key or waits for one.
    let removal = plan.keepers_renew
        && (base.members.iter().any(|m| next.member(&m.key).is_none())
            || base
                .guests
                .iter()
                .any(|g| !next.guests.iter().any(|n| n.name == g.name)));
    if removal {
        changes.push(json!({"web": "keeper-authorities-revoked",
            "reason": "a removal ends everything keepers signed before it"}));
    }
    for gone in base
        .members
        .iter()
        .filter(|m| next.member(&m.key).is_none())
    {
        for der in gone
            .web
            .iter()
            .chain(gone.renewal.iter())
            .chain(gone.guest.iter())
        {
            revoke.extend(burned.revoke(der));
        }
        changes.push(json!({"web": "revoke", "name": gone.name}));
    }
    let restored: BTreeSet<KeyId> = next.restored.iter().copied().collect();
    for m in &mut next.members {
        // A keeper's renewal authority.
        let wants = plan.keepers_renew && m.duties.has(Duties::KEEPER) && m.role == Role::Member;
        if !wants {
            if let Some(old) = m.renewal.take() {
                revoke.extend(burned.revoke(&old));
                changes.push(json!({"web": "renewal-withdrawn", "name": m.name}));
            }
        } else {
            let old = m.renewal.as_deref().and_then(|d| pki::Info::read(d).ok());
            if removal && let Some(der) = m.renewal.as_deref() {
                revoke.extend(burned.revoke(der));
            }
            let old_burned = old
                .as_ref()
                .and_then(|i| i.point)
                .is_some_and(|p| burned.holds(&p));
            let point = unburned(&burned, given.renewal_keys.get(&m.key), &old);
            let due = match &old {
                None => true,
                Some(i) => {
                    old_burned
                        || now >= i.not_before_ms + ms(RENEWAL_RESIGNS_AFTER)
                        || point.is_some() && point != i.point
                }
            };
            match (due, point) {
                (true, Some(point)) => {
                    m.renewal = Some(pki::renewal_authority(
                        &burned,
                        &web.authority,
                        given.suffix_key,
                        &point,
                        &m.name,
                        &suffix,
                        now,
                        RENEWAL_AUTHORITY,
                    )?);
                    changes.push(json!({"web": "renewal-authority", "name": m.name}));
                }
                (true, None) if old_burned => {
                    m.renewal = None;
                    changes.push(json!({"web": "renewal-key-missing", "name": m.name,
                        "reason": "the keeper gave no new renewal key: it renews nothing until \
                                   an approval signs one"}));
                }
                (true, None) => changes.push(json!({"web": "renewal-key-missing", "name": m.name,
                    "reason": "the keeper gave no renewal key; the next approval tries again"})),
                _ => {}
            }
        }
        // The machine authority.
        let old = m.web.as_deref().and_then(|d| pki::Info::read(d).ok());
        // A restored machine's key, like any key a revoked authority names,
        // is distrusted by key where the platform allows it: the machine
        // makes a new web key, and only that one is signed. Until it is
        // given, the entry carries no authority (a keeper or the next
        // approval signs the new key).
        let old_burned = restored.contains(&m.key)
            || old
                .as_ref()
                .and_then(|i| i.point)
                .is_some_and(|p| burned.holds(&p));
        if old_burned {
            let old_point = old.as_ref().and_then(|i| i.point);
            match given
                .web_keys
                .get(&m.key)
                .copied()
                .filter(|p| Some(*p) != old_point && !burned.holds(p))
            {
                Some(point) => {
                    m.web = Some(pki::machine_authority(
                        &burned,
                        &web.authority,
                        given.suffix_key,
                        &point,
                        &m.name,
                        &suffix,
                        m.role == Role::ClientOnly,
                        now,
                        plan.authority,
                    )?);
                    changes.push(json!({"web": "machine-authority", "name": m.name,
                        "days": plan.authority.as_secs() / DAY}));
                }
                None => {
                    m.web = None;
                    changes.push(json!({"web": "machine-authority-waiting", "name": m.name,
                        "reason": WAITING_NEW_KEY}));
                }
            }
            continue;
        }
        let point = unburned(&burned, given.web_keys.get(&m.key), &old);
        let due = match &old {
            None => true,
            Some(i) => {
                removal
                    || now >= i.not_before_ms + ms(plan.resign_after)
                    || given
                        .web_keys
                        .get(&m.key)
                        .is_some_and(|p| Some(*p) != i.point)
            }
        };
        if let (true, Some(point)) = (due, point) {
            m.web = Some(pki::machine_authority(
                &burned,
                &web.authority,
                given.suffix_key,
                &point,
                &m.name,
                &suffix,
                m.role == Role::ClientOnly,
                now,
                plan.authority,
            )?);
            changes.push(json!({"web": "machine-authority", "name": m.name,
                "days": plan.authority.as_secs() / DAY}));
        }
    }
    // Phase 8: the guest issuer's authority, over the guest key it gave,
    // limited to the role name and the ACME guests' names. One the duty
    // left, or one that names a guest no longer listed, is withdrawn and
    // revoked (W7).
    let wanted = guests::guest_names(next);
    for m in &mut next.members {
        let holds = m.duties.has(Duties::GUEST_ISSUER) && m.role == Role::Member;
        if !holds {
            if let Some(old) = m.guest.take() {
                revoke.extend(burned.revoke(&old));
                changes.push(json!({"web": "guest-authority-withdrawn", "name": m.name}));
            }
            continue;
        }
        let old = m.guest.as_deref().and_then(|d| pki::Info::read(d).ok());
        let narrowed = old
            .as_ref()
            .is_some_and(|i| i.permitted.iter().any(|p| !wanted.contains(p)));
        // A narrowed authority is revoked, and so its key is burned: the
        // narrower one is signed only over the issuer's new guest key.
        if narrowed && let Some(der) = m.guest.as_deref() {
            revoke.extend(burned.revoke(der));
        }
        let old_burned = old
            .as_ref()
            .and_then(|i| i.point)
            .is_some_and(|p| burned.holds(&p));
        let point = unburned(&burned, given.guest_keys.get(&m.key), &old);
        let due = match &old {
            None => true,
            Some(i) => {
                removal
                    || old_burned
                    || now >= i.not_before_ms + ms(plan.resign_after)
                    || {
                        let mut had = i.permitted.clone();
                        had.sort();
                        had != wanted
                    }
                    || point.is_some() && point != i.point
            }
        };
        if !due {
            continue;
        }
        match point {
            Some(point) => {
                m.guest = Some(pki::guest_authority(
                    &burned,
                    &web.authority,
                    given.suffix_key,
                    &point,
                    &m.name,
                    &suffix,
                    &wanted,
                    now,
                    plan.authority,
                )?);
                changes.push(json!({"web": "guest-authority", "name": m.name,
                    "names": wanted, "days": plan.authority.as_secs() / DAY}));
            }
            None if old_burned => {
                m.guest = None;
                changes.push(json!({"web": "guest-key-missing", "name": m.name,
                    "reason": "the guest issuer gave no new guest key: guests get no new \
                               certificates from it until an approval signs one"}));
            }
            None => {
                changes.push(json!({"web": "guest-key-missing", "name": m.name,
                    "reason": "the guest issuer gave no guest key; the next approval tries again"}));
            }
        }
    }
    if !revoke.is_empty() || next.revocations.is_none() {
        next.revocations = Some(pki::revocations(
            &web.authority,
            given.suffix_key,
            next.revocations.as_deref(),
            &revoke,
            now,
            REVOCATION_KEEP,
            REVOCATION_NEXT_UPDATE,
        )?);
    }
    Ok(changes)
}

/// The key an authority is signed over: the one given, else the old
/// authority's, whichever is not burned.
fn unburned(burned: &pki::Burned, given: Option<&Point>, old: &Option<pki::Info>) -> Option<Point> {
    given.copied().filter(|p| !burned.holds(p)).or_else(|| {
        old.as_ref()
            .and_then(|i| i.point)
            .filter(|p| !burned.holds(p))
    })
}

/// Why a restored machine's entry carries no machine authority yet.
pub const WAITING_NEW_KEY: &str = "its old web key is distrusted: the machine makes a new one, \
     which a keeper or the next approval signs";

/// Why a keeper refuses to sign.
pub const NOT_LISTED: &str = "the roster does not list that key";
pub const NOT_ITS_NAME: &str = "the roster does not give that member that name";

/// A keeper signs a member's machine authority, from its own renewal
/// authority, for `caller`'s web key `point`, only when the current roster
/// lists `caller` and gives it every name in `asked`. The roster is the
/// keeper's current one; `me` is the keeper's key and `renewal_pkcs8` its
/// renewal key.
#[allow(clippy::too_many_arguments)]
pub fn keeper_signs(
    roster: &Roster,
    me: &KeyId,
    renewal_pkcs8: &[u8],
    caller: &KeyId,
    point: &Point,
    asked: &[String],
    now_ms: u64,
    burned: &pki::Burned,
) -> std::result::Result<Vec<u8>, String> {
    roster
        .authority
        .web
        .as_ref()
        .ok_or("this mesh has no web branch")?;
    if !plan(roster).keepers_renew {
        return Err("no keeper renews in this mesh: an approval does".into());
    }
    let keeper = roster
        .member(me)
        .filter(|m| m.duties.has(Duties::KEEPER))
        .ok_or("this machine is not a keeper")?;
    let renewal = keeper
        .renewal
        .as_deref()
        .ok_or("this keeper holds no renewal authority yet")?;
    let info = pki::Info::read(renewal).map_err(|e| e.to_string())?;
    if info.point != pki::point_of(renewal_pkcs8).ok() {
        return Err("this keeper's renewal key is not the one its authority names".into());
    }
    if now_ms >= info.not_after_ms {
        return Err("this keeper's renewal authority has expired".into());
    }
    let member = roster.member(caller).ok_or(NOT_LISTED)?;
    let suffix = &roster.authority.suffix;
    if let Some(name) = asked.iter().find(|a| !gives(member, suffix, a)) {
        return Err(format!("{NOT_ITS_NAME}: {name}"));
    }
    if !listed_key(member.web.as_deref(), point) {
        return Err(NOT_ITS_KEY.into());
    }
    // Never past the renewal authority's own end.
    let left = Duration::from_millis(info.not_after_ms.saturating_sub(now_ms));
    pki::machine_authority(
        burned,
        renewal,
        renewal_pkcs8,
        point,
        &member.name,
        suffix,
        member.role == Role::ClientOnly,
        now_ms,
        MACHINE_AUTHORITY.min(left),
    )
    .map_err(|e| e.to_string())
}

/// A keeper signs the guest issuer's authority again, from its own renewal
/// authority, for `caller`'s guest key `point`: only when the current
/// roster gives `caller` the guest-issuer duty, and only for the names the
/// roster gives the duty (its role name and the ACME guests').
pub fn keeper_signs_guest(
    roster: &Roster,
    me: &KeyId,
    renewal_pkcs8: &[u8],
    caller: &KeyId,
    point: &Point,
    now_ms: u64,
    burned: &pki::Burned,
) -> std::result::Result<Vec<u8>, String> {
    if !plan(roster).keepers_renew {
        return Err("no keeper renews in this mesh: an approval does".into());
    }
    let keeper = roster
        .member(me)
        .filter(|m| m.duties.has(Duties::KEEPER))
        .ok_or("this machine is not a keeper")?;
    let renewal = keeper
        .renewal
        .as_deref()
        .ok_or("this keeper holds no renewal authority yet")?;
    let info = pki::Info::read(renewal).map_err(|e| e.to_string())?;
    if info.point != pki::point_of(renewal_pkcs8).ok() {
        return Err("this keeper's renewal key is not the one its authority names".into());
    }
    if now_ms >= info.not_after_ms {
        return Err("this keeper's renewal authority has expired".into());
    }
    let holder = guests::issuer(roster)
        .filter(|m| &m.key == caller)
        .ok_or("the roster does not give that key the guest-issuer duty")?;
    if !listed_key(holder.guest.as_deref(), point) {
        return Err(NOT_ITS_KEY.into());
    }
    let left = Duration::from_millis(info.not_after_ms.saturating_sub(now_ms));
    pki::guest_authority(
        burned,
        renewal,
        renewal_pkcs8,
        point,
        &holder.name,
        &roster.authority.suffix,
        &guests::guest_names(roster),
        now_ms,
        MACHINE_AUTHORITY.min(left),
    )
    .map_err(|e| e.to_string())
}

/// Why a keeper refuses a key the roster does not list for the caller.
pub const NOT_ITS_KEY: &str = "the roster lists another key for that machine";

/// Whether a keeper may sign `point` for an entry whose authority is
/// `listed` (review H5): only the key that authority names, so every
/// authority for a machine is over the one key a removal revokes. An entry
/// with no authority waits for its new key (a restored machine's), which a
/// keeper may sign.
fn listed_key(listed: Option<&[u8]>, point: &Point) -> bool {
    match listed {
        None => true,
        Some(der) => pki::Info::read(der).is_ok_and(|i| i.point.as_ref() == Some(point)),
    }
}

/// When the guest issuer `me` can issue from `chain` now: the time it ends.
/// `None` when `me` does not hold the duty, the chain names another key,
/// lacks the role name, is not under the suffix authority (directly or
/// through a renewal authority a listed keeper holds now), is revoked, or
/// has not started or has ended.
pub fn guest_usable(
    roster: &Roster,
    me: &KeyId,
    point: &Point,
    chain: &Chain,
    now_ms: u64,
) -> Option<u64> {
    let web = roster.authority.web.as_ref()?;
    guests::issuer(roster).filter(|m| &m.key == me)?;
    let a = pki::Info::read(&chain.authority).ok()?;
    let suffix = pki::Info::read(&web.authority).ok()?;
    let root = pki::Info::read(&web.root).ok()?;
    let revoked = revoked(roster);
    if a.point != Some(*point)
        || !a
            .permitted
            .contains(&guests::role_host(&roster.authority.suffix))
        || revoked.contains(&a.serial)
    {
        return None;
    }
    let mut end = a
        .not_after_ms
        .min(suffix.not_after_ms)
        .min(root.not_after_ms);
    let mut start = a.not_before_ms;
    match &chain.renewal {
        None => {
            if !pki::Info::signed_by(&chain.authority, &web.authority) {
                return None;
            }
        }
        Some(renewal) => {
            let held_now = roster
                .keepers()
                .any(|k| k.renewal.as_deref() == Some(renewal.as_slice()));
            let r = pki::Info::read(renewal).ok()?;
            if !held_now
                || revoked.contains(&r.serial)
                || !pki::Info::signed_by(&chain.authority, renewal)
                || !pki::Info::signed_by(renewal, &web.authority)
            {
                return None;
            }
            end = end.min(r.not_after_ms);
            start = start.max(r.not_before_ms);
        }
    }
    (now_ms >= start && now_ms < end).then_some(end)
}

/// Whether the guest issuer should ask a keeper for its authority again:
/// keepers renew in this mesh, and the chain it issues from is missing,
/// past the keeper threshold, or lacks a name the roster now gives.
pub fn wants_guest_renewal(roster: &Roster, current: Option<&Chain>, now_ms: u64) -> bool {
    if !plan(roster).keepers_renew {
        return false;
    }
    let Some(chain) = current else { return true };
    pki::Info::read(&chain.authority)
        .map(|a| {
            now_ms >= a.not_before_ms + ms(KEEPER_RESIGNS_AFTER)
                || guests::guest_names(roster)
                    .iter()
                    .any(|n| !a.permitted.contains(n))
        })
        .unwrap_or(true)
}

/// A machine authority and, when a keeper signed it, the keeper's renewal
/// authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub authority: Vec<u8>,
    pub renewal: Option<Vec<u8>>,
}

/// When `chain` can serve `me` now: the time it ends, which is the web
/// deadline (the earliest end along the chain, the suffix authority and the
/// root included). `None` when it names another key or other names, is not
/// signed through the roster's suffix authority, passes through a renewal
/// authority no listed keeper holds now, is on the revocation list, or has
/// not started or has ended.
pub fn usable(
    roster: &Roster,
    me: &KeyId,
    point: &Point,
    chain: &Chain,
    now_ms: u64,
) -> Option<u64> {
    let web = roster.authority.web.as_ref()?;
    let member = roster.member(me)?;
    let a = pki::Info::read(&chain.authority).ok()?;
    let suffix = pki::Info::read(&web.authority).ok()?;
    let root = pki::Info::read(&web.root).ok()?;
    let revoked = revoked(roster);
    if a.point != Some(*point)
        || a.permitted != [host(&member.name, &roster.authority.suffix)]
        || revoked.contains(&a.serial)
    {
        return None;
    }
    let mut end = a
        .not_after_ms
        .min(suffix.not_after_ms)
        .min(root.not_after_ms);
    let mut start = a.not_before_ms;
    match &chain.renewal {
        None => {
            if !pki::Info::signed_by(&chain.authority, &web.authority) {
                return None;
            }
        }
        Some(renewal) => {
            let held_now = roster
                .keepers()
                .any(|k| k.renewal.as_deref() == Some(renewal.as_slice()));
            let r = pki::Info::read(renewal).ok()?;
            if !held_now
                || revoked.contains(&r.serial)
                || !pki::Info::signed_by(&chain.authority, renewal)
                || !pki::Info::signed_by(renewal, &web.authority)
            {
                return None;
            }
            end = end.min(r.not_after_ms);
            start = start.max(r.not_before_ms);
        }
    }
    (now_ms >= start && now_ms < end).then_some(end)
}

/// The best chain among `candidates`: the usable one that lasts longest.
pub fn best<'c>(
    roster: &Roster,
    me: &KeyId,
    point: &Point,
    candidates: &'c [Chain],
    now_ms: u64,
) -> Option<(&'c Chain, u64)> {
    candidates
        .iter()
        .filter_map(|c| usable(roster, me, point, c, now_ms).map(|end| (c, end)))
        .max_by_key(|(_, end)| *end)
}

/// Whether a member should ask a keeper for a new machine authority: the
/// mesh is one where keepers renew, and the chain it serves from is missing
/// or past the keeper threshold.
pub fn wants_renewal(roster: &Roster, current: Option<&Chain>, now_ms: u64) -> bool {
    if !plan(roster).keepers_renew {
        return false;
    }
    let Some(chain) = current else { return true };
    pki::Info::read(&chain.authority)
        .map(|a| now_ms >= a.not_before_ms + ms(KEEPER_RESIGNS_AFTER))
        .unwrap_or(true)
}

/// What a member says about its web deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deadline {
    /// Well ahead.
    Clear,
    /// Within the warning's lead time.
    Warning,
    /// Passed, or no chain is usable: HTTPS fails closed.
    Passed,
}

pub fn deadline(end_ms: Option<u64>, now_ms: u64) -> Deadline {
    match end_ms {
        Some(end) if now_ms < end.saturating_sub(ms(DEADLINE_WARNING)) => Deadline::Clear,
        Some(end) if now_ms < end => Deadline::Warning,
        _ => Deadline::Passed,
    }
}

/// The names every member answers locally: each verified member that serves
/// (client-only members serve nothing), with the addresses its link holds;
/// each guest, at the address the roster gives it; and the guest issuer's
/// role name, at the issuer's verified address. `verified` includes this
/// machine with its own address when it has one.
pub fn mesh_names(
    roster: &Roster,
    verified: &BTreeMap<KeyId, Vec<std::net::IpAddr>>,
) -> Vec<(String, Vec<std::net::IpAddr>)> {
    if roster.authority.web.is_none() {
        return Vec::new();
    }
    let suffix = &roster.authority.suffix;
    let mut names: Vec<(String, Vec<std::net::IpAddr>)> = roster
        .members
        .iter()
        .filter(|m| m.role == Role::Member)
        .filter_map(|m| {
            let at = verified.get(&m.key).filter(|a| !a.is_empty())?;
            Some((host(&m.name, suffix), at.clone()))
        })
        .collect();
    names.extend(
        roster
            .guests
            .iter()
            .map(|g| (host(&g.name, suffix), vec![g.address])),
    );
    if let Some(at) = guests::issuer(roster)
        .and_then(|m| verified.get(&m.key))
        .filter(|a| !a.is_empty())
    {
        names.push((guests::role_host(suffix), at.clone()));
    }
    names
}

/// Founding's web part, in the command line that holds the words: the
/// root and the suffix authority over the key the words derive, the
/// founding computer's machine authority over the web key its service
/// named, and an empty revocation list. Returns the suffix authority's key
/// for the service to keep as the operator's working copy.
pub fn found_first(
    roster: &mut Roster,
    secret: &crate::words::Secret,
    founder_web_key: Option<Point>,
    founder_renewal_key: Option<Point>,
    now_ms: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let suffix_key = pki::pkcs8_of(&secret.web_authority_key()?)?;
    let (root, authority) = pki::found(&roster.authority.suffix, &suffix_key, now_ms)?;
    roster.authority.web = Some(crate::document::WebRoot { root, authority });
    let keys: BTreeMap<KeyId, Point> = match (founder_web_key, roster.members.first()) {
        (Some(p), Some(m)) => [(m.key, p)].into_iter().collect(),
        _ => BTreeMap::new(),
    };
    let renewal: BTreeMap<KeyId, Point> = match (founder_renewal_key, roster.members.first()) {
        (Some(p), Some(m)) => [(m.key, p)].into_iter().collect(),
        _ => BTreeMap::new(),
    };
    let base = roster.clone();
    at_approval(
        &base,
        roster,
        &ApprovalWeb {
            suffix_key: &suffix_key,
            web_keys: &keys,
            renewal_keys: &renewal,
            guest_keys: &BTreeMap::new(),
            burned: &pki::Burned::default(),
            now_ms,
        },
    )?;
    Ok(suffix_key)
}

/// The web-root generation whose suffix authority `roster` carries: the
/// first generation whose key the words derive matches it.
pub fn generation_of(roster: &Roster, secret: &crate::words::Secret) -> Option<u8> {
    let web = roster.authority.web.as_ref()?;
    let point = pki::Info::read(&web.authority).ok()?.point?;
    (0..=u8::MAX).find(|g| {
        secret
            .web_authority_key_at(*g)
            .ok()
            .and_then(|k| pki::pkcs8_of(&k).ok())
            .and_then(|k| pki::point_of(&k).ok())
            == Some(point)
    })
}

/// Replacement of the web root, signed with the words (ADR-048 section 8,
/// L2): `next` is the roster that starts the new epoch. It gets a new root
/// and a suffix authority over the next generation's key, and every member's
/// machine authority signed again under it, over the same keys. A keeper's
/// renewal authority is not: the next approval signs its new renewal key
/// (review H5). Members install the new root and drop the old one by
/// themselves when they adopt it. Returns the new suffix key for
/// the operator's working copy.
pub fn replace_root(
    next: &mut Roster,
    secret: &crate::words::Secret,
    now_ms: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let suffix_key = suffix_key(next, secret, true)?;
    replace_root_with(next, &suffix_key, &BTreeMap::new(), now_ms)?;
    Ok(suffix_key)
}

/// The suffix authority's key the words derive for `roster`: the one it
/// carries, or with `next`, the next generation's, for a new root.
pub fn suffix_key(
    roster: &Roster,
    secret: &crate::words::Secret,
    next: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let generation = generation_of(roster, secret)
        .ok_or("These words do not derive this mesh's web authority")?;
    let generation = if next {
        generation
            .checked_add(1)
            .ok_or("No web-root generation is left")?
    } else {
        generation
    };
    pki::pkcs8_of(&secret.web_authority_key_at(generation)?)
}

/// The web branch of a roster the words sign (recovery, replacing the
/// words): the suffix authority's key, and whether the web root is
/// replaced. Words that derive the authority `roster` carries keep it
/// unless `replace`; with `replace` the root moves to their next
/// generation. Words that do not derive it (the words were replaced since
/// the root was made) replace it with their first generation.
pub fn words_web(
    roster: &Roster,
    secret: &crate::words::Secret,
    replace: bool,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, bool)> {
    match generation_of(roster, secret) {
        Some(_) => Ok((suffix_key(roster, secret, replace)?, replace)),
        None => Ok((pki::pkcs8_of(&secret.web_authority_key_at(0)?)?, true)),
    }
}

/// Whether `key` (PKCS#8) is the suffix authority's key `roster` carries:
/// an operator computer signs web authorities only with the current one.
pub fn is_current_key(roster: &Roster, key: &[u8]) -> bool {
    let carried = roster
        .authority
        .web
        .as_ref()
        .and_then(|w| pki::Info::read(&w.authority).ok()?.point);
    carried.is_some() && carried == pki::point_of(key).ok()
}

/// [`replace_root`] over a suffix authority key already derived, with web
/// keys for machines `next` lists without an authority yet (a computer
/// recovering).
pub fn replace_root_with(
    next: &mut Roster,
    suffix_key: &[u8],
    added: &BTreeMap<KeyId, Point>,
    now_ms: u64,
) -> Result<Vec<Value>> {
    // The keys burned under the old root stay burned under the new one.
    let burned = pki::Burned::of(
        &revoked(next),
        next.members
            .iter()
            .flat_map(|m| [&m.web, &m.renewal, &m.guest])
            .flatten()
            .map(Vec::as_slice),
    );
    let (root, authority) = pki::found(&next.authority.suffix, suffix_key, now_ms)?;
    next.authority.web = Some(crate::document::WebRoot { root, authority });
    // The old list was signed by the old authority; the new one starts empty.
    next.revocations = None;
    let mut web_keys = added.clone();
    let renewal_keys = BTreeMap::new();
    let mut guest_keys = BTreeMap::new();
    for m in &mut next.members {
        if let Some(p) = m.guest.take().and_then(|d| pki::Info::read(&d).ok()?.point) {
            guest_keys.insert(m.key, p);
        }
        if let Some(p) = m.web.take().and_then(|d| pki::Info::read(&d).ok()?.point) {
            web_keys.insert(m.key, p);
        }
        // A keeper's renewal key is not carried over: under the new root its
        // old children would chain to the new certificate by key identifier
        // (review H5). The next approval signs each keeper's new key.
        m.renewal = None;
    }
    let base = next.clone();
    at_approval(
        &base,
        next,
        &ApprovalWeb {
            suffix_key,
            web_keys: &web_keys,
            renewal_keys: &renewal_keys,
            guest_keys: &guest_keys,
            burned: &burned,
            now_ms,
        },
    )
}

/// The signed roster that replaces the web root, from the proof this
/// computer holds (its epoch starters, then the current roster): it starts
/// the next epoch on the current roster, signed by the recovery key the
/// same words derive. Returns the frame and the new suffix authority's key.
pub fn replacement(
    frames: &[Vec<u8>],
    secret: &crate::words::Secret,
    now_ms: u64,
) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> {
    use crate::document::{self as doc, Envelope, Head, Link};
    let parse = |f: &Vec<u8>| -> Result<(Roster, doc::Hash)> {
        let body = Envelope::split(f)?.body;
        Ok((Roster::parse(body)?, doc::roster_hash(body)))
    };
    let (current, current_hash) = parse(frames.last().ok_or("This computer holds no roster")?)?;
    let mut anchor = None;
    for f in frames {
        let (r, h) = parse(f)?;
        if r.head.epoch == current.head.epoch {
            anchor = Some((r, h));
            break;
        }
    }
    let (anchor, anchor_hash) = anchor.ok_or("The proof holds no start of this epoch")?;
    let pin = anchor.head.link.map_or(anchor_hash, |l| l.pin);
    let recovery = secret.recovery_key()?;
    let public =
        doc::PublicKey::from_slice(aws_lc_rs::signature::KeyPair::public_key(&recovery).as_ref())?;
    if current.authority.recovery.first().map(|k| &k.key) != Some(&public) {
        return Err("These words are not this mesh's recovery key".into());
    }
    let mut next = current.clone();
    next.head = Head {
        epoch: current.head.epoch + 1,
        // Above the anchor's number and within the step format 3.5 allows.
        number: (current.head.number + 1).min(anchor.head.number + crate::chain::MAX_NUMBER_STEP),
        signed_at_ms: now_ms.max(current.head.signed_at_ms + 1),
        link: Some(Link {
            pin,
            previous: current_hash,
            anchor: anchor_hash,
        }),
    };
    next.restored = Vec::new();
    let key = replace_root(&mut next, secret, now_ms)?;
    next.normalize();
    Roster::parse(&next.encode())?;
    Ok((doc::signed_roster(&next, &recovery, Vec::new())?, key))
}

/// The most authorities a root step reads from a staged file.
pub const MAX_SEEN: usize = 2048;

/// Which of the authorities a member saw the root step may refuse, read
/// against the verified roster only (ADR-048 section 5, distrust on
/// removal): an authority under the roster's suffix authority, directly or
/// through one renewal authority, whose serial (or its renewal authority's)
/// the verified revocation list names, or that limits itself to a name no
/// listed member holds. A certificate that is not under this mesh's suffix
/// authority is never refused here, so Koi's account cannot make the root
/// step distrust anything else.
pub fn distrusted(roster: &Roster, seen: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let Some(web) = &roster.authority.web else {
        return Vec::new();
    };
    let revoked = revoked(roster);
    let suffix = &roster.authority.suffix;
    let hosts: BTreeSet<String> = roster
        .members
        .iter()
        .map(|m| host(&m.name, suffix))
        .collect();
    let listed_renewal: BTreeSet<&[u8]> = roster
        .members
        .iter()
        .filter_map(|m| m.renewal.as_deref())
        .collect();
    let bad_renewal = |der: &[u8]| -> bool {
        let Ok(info) = pki::Info::read(der) else {
            return false;
        };
        revoked.contains(&info.serial)
            || (!listed_renewal.contains(der) && info.permitted.iter().any(|p| p == suffix))
    };
    let mut out: Vec<Vec<u8>> = Vec::new();
    for der in seen.iter().take(MAX_SEEN) {
        let Ok(info) = pki::Info::read(der) else {
            continue;
        };
        let direct = pki::Info::signed_by(der, &web.authority);
        let through: Option<&Vec<u8>> = if direct {
            None
        } else {
            seen.iter()
                .take(MAX_SEEN)
                .chain(roster.members.iter().filter_map(|m| m.renewal.as_ref()))
                .find(|r| pki::Info::signed_by(r, &web.authority) && pki::Info::signed_by(der, r))
        };
        if !direct && through.is_none() {
            continue;
        }
        let is_renewal = info.permitted.iter().any(|p| p == suffix);
        let refused = revoked.contains(&info.serial)
            || through.is_some_and(|r| bad_renewal(r))
            || if is_renewal {
                bad_renewal(der)
            } else {
                !info.permitted.iter().any(|p| hosts.contains(p))
            };
        if refused && !out.contains(der) {
            out.push(der.clone());
        }
    }
    out
}
