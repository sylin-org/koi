//! Introducing a machine (ADR-048 section 4, plan Phase 4): the join
//! window, a keeper's waiting list, and the review that turns the waiting
//! list and the operator's evidence into one batch. The review is a pure
//! function, so its rules are tested on their own.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, Mutex},
};

use crate::{
    chain::Held,
    document::{Duties, Evidence, Hash, JoinWindow, KeyId, Mode},
    request::{Invite, Verified},
    words,
};

pub use crate::join_string::JoinString;

/// Plan, named limits: join window. A window lasts 24 hours unless the
/// operator says otherwise, and at most 7 days: long enough for a rollout,
/// and it closes by itself.
pub const DEFAULT_WINDOW_MS: u64 = 24 * 3600 * 1000;
pub const MAX_WINDOW_MS: u64 = 7 * 24 * 3600 * 1000;
/// The format's limit on waiting requests (format page, `join-cap`).
pub const MAX_CAP: u16 = 1024;
/// The cap a window gets unless the operator says otherwise.
pub const DEFAULT_CAP: u16 = 64;
/// Phrases typed in one batch. Each costs one slow derivation, and a batch
/// is one sitting.
pub const MAX_PHRASES: usize = 32;

/// The window this machine takes requests in: the held roster opens one,
/// it has not ended, and the roster lists this machine as a keeper.
pub fn window(held: &Held, me: &KeyId, now_ms: u64) -> Option<JoinWindow> {
    let roster = &held.current().roster;
    let w = roster.join?;
    let keeper = roster
        .member(me)
        .is_some_and(|m| m.duties.has(Duties::KEEPER))
        && !held.removed.contains(me);
    (keeper && now_ms < w.deadline_ms).then_some(w)
}

/// A request a keeper holds, with what it saw of the asker.
#[derive(Clone, Debug)]
pub struct Waiting {
    pub request: Verified,
    /// The address the request came from.
    pub from: IpAddr,
    /// The peer port the asker stated: with `from`, where it can be called.
    pub port: u16,
    /// The newcomer's peer port answered a handshake with the request's key.
    pub answers: bool,
    pub received_ms: u64,
}

/// A keeper's waiting list for the open window. It lives in memory only:
/// a newcomer repeats its request with every call, so a restart loses
/// nothing that is not sent again.
#[derive(Default)]
pub struct Desk {
    waiting: Mutex<BTreeMap<KeyId, Waiting>>,
    /// The deadline of the window the list belongs to: a new window starts
    /// a new list.
    window: Mutex<Option<u64>>,
}

impl Desk {
    /// Holds a request. `None` if refused: a new key past the cap.
    /// Otherwise whether its port still needs checking. The same request
    /// sent again keeps what was seen of it; a different request with the
    /// same key replaces it.
    pub fn hold(&self, window: JoinWindow, mut waiting: Waiting) -> Option<bool> {
        let mut w = self.window.lock().expect("window");
        let mut list = self.waiting.lock().expect("waiting");
        if *w != Some(window.deadline_ms) {
            list.clear();
            *w = Some(window.deadline_ms);
        }
        let key = waiting.request.request.key.id();
        match list.get(&key) {
            Some(old) if old.request.hash == waiting.request.hash && old.from == waiting.from => {
                waiting.answers = old.answers;
                waiting.received_ms = old.received_ms;
            }
            None if list.len() >= usize::from(window.cap) => return None,
            // New, or a different request: its port is not checked yet.
            _ => waiting.answers = false,
        }
        let probe = !waiting.answers;
        list.insert(key, waiting);
        Some(probe)
    }

    pub fn mark_answers(&self, key: &KeyId, answers: bool) {
        if let Some(w) = self.waiting.lock().expect("waiting").get_mut(key) {
            w.answers = answers;
        }
    }

    /// The waiting requests of the window `deadline_ms` ends, or none if
    /// the list belongs to another window.
    pub fn list(&self, deadline_ms: Option<u64>) -> Vec<Waiting> {
        if *self.window.lock().expect("window") != deadline_ms || deadline_ms.is_none() {
            return Vec::new();
        }
        self.waiting
            .lock()
            .expect("waiting")
            .values()
            .cloned()
            .collect()
    }

    pub fn drop_listed(&self, listed: &BTreeSet<KeyId>) {
        self.waiting
            .lock()
            .expect("waiting")
            .retain(|k, _| !listed.contains(k));
    }
}

/// An invite the operator computer issued: its MAC key and the name it was
/// issued for. The secret itself is not kept in memory beyond this.
#[derive(Clone)]
pub struct Issued {
    pub invite: Arc<Invite>,
    pub name: String,
    pub used: bool,
    /// The deadline of the join window it was issued in. It admits only in
    /// that window and before that deadline.
    pub window_deadline_ms: Option<u64>,
}

/// What the operator gives for one batch, beyond the issued invites.
#[derive(Default, Clone, Debug)]
pub struct Given {
    /// Request fingerprints pasted from the tool that ran the installer.
    pub fingerprints: BTreeSet<String>,
    /// Phrases typed from machines' screens, each for one machine name.
    /// A phrase is compared only with the request that asks for that name,
    /// so one guess is one try against one request.
    pub phrases: BTreeMap<String, String>,
    /// Names and addresses expected inside a name-and-address window.
    pub expected: BTreeSet<(String, IpAddr)>,
    /// `invite all`: inside a name-and-address window, every request the
    /// preview shows is expected at the address it came from. The operator's
    /// look at the preview is the evidence.
    pub everyone: bool,
    /// When the batch is prepared.
    pub now_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: KeyId,
    pub name: String,
    pub from: IpAddr,
    pub answers: bool,
    pub fingerprint: String,
    /// The evidence that admits it, or why it is held back.
    pub verdict: std::result::Result<Evidence, String>,
}

pub fn normalize_phrase(p: &str) -> String {
    p.split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Decides each waiting request. Nothing is admitted unseen: a request
/// with no evidence, a name asked for twice, an invite used twice, used
/// before, or presented under another name are all held back, and so is
/// a name or key the roster already has. A mesh in manual mode admits
/// nothing on name and address.
pub fn review(
    waiting: &[Waiting],
    issued: &[Issued],
    given: &Given,
    window: Option<JoinWindow>,
    held: &Held,
) -> Vec<Entry> {
    let roster = &held.current().roster;
    let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_invite: BTreeMap<Hash, usize> = BTreeMap::new();
    for w in waiting {
        *by_name.entry(w.request.request.name.as_str()).or_default() += 1;
        if let Some(t) = &w.request.tag {
            *by_invite.entry(t.id).or_default() += 1;
        }
    }
    let phrases: BTreeMap<&str, String> = given
        .phrases
        .iter()
        .map(|(n, p)| (n.as_str(), normalize_phrase(p)))
        .collect();
    waiting
        .iter()
        .map(|w| {
            let r = &w.request.request;
            let key = r.key.id();
            let fingerprint = words::fingerprint(&w.request.body);
            let verdict = (|| {
                if held.removed.contains(&key) {
                    return Err("this key was removed and cannot come back".to_owned());
                }
                if roster.member(&key).is_some() {
                    return Err("this key is already a member".to_owned());
                }
                if roster.members.iter().any(|m| m.name == r.name) {
                    return Err(format!("{} is already a member's name", r.name));
                }
                // Held back here, so the roster's own name check never
                // refuses the whole change for one request.
                if r.name == crate::document::GUEST_ISSUER_ROLE {
                    return Err(format!("{} is the guest issuer's name", r.name));
                }
                if roster.guests.iter().any(|g| g.name == r.name) {
                    return Err(format!("{} is already a guest's name", r.name));
                }
                if by_name[r.name.as_str()] > 1 {
                    return Err(format!("two requests ask for the name {}", r.name));
                }
                if let Some(t) = &w.request.tag {
                    if by_invite[&t.id] > 1 {
                        return Err("two requests carry one invite".to_owned());
                    }
                    if let Some(i) = issued.iter().find(|i| i.invite.id == t.id) {
                        if !i.invite.vouches(&w.request) {
                            return Err("the invite's tag does not match this request".to_owned());
                        }
                        if i.used {
                            return Err("this invite was already used".to_owned());
                        }
                        let live = i.window_deadline_ms.is_some_and(|d| {
                            window.is_some_and(|w| w.deadline_ms == d) && given.now_ms < d
                        });
                        if !live {
                            return Err(
                                "the invite's join window has closed; issue a new one".to_owned()
                            );
                        }
                        if i.name != r.name {
                            return Err(format!(
                                "the invite was issued for {}, the request names {}",
                                i.name, r.name
                            ));
                        }
                        return Ok(Evidence::Invite);
                    }
                }
                if given.fingerprints.contains(&fingerprint) {
                    return Ok(Evidence::Fingerprint);
                }
                if let Some(phrase) = phrases.get(r.name.as_str()) {
                    if *phrase == words::phrase(&w.request.body).join(" ") {
                        return Ok(Evidence::Phrase);
                    }
                    return Err(format!(
                        "the phrase given for {} does not match this request",
                        r.name
                    ));
                }
                if window.is_some_and(|w| w.name_address)
                    && (given.everyone || given.expected.contains(&(r.name.clone(), w.from)))
                {
                    if roster.mode == Mode::Manual {
                        return Err(
                            "this mesh is in manual mode: it does not admit on name and address"
                                .to_owned(),
                        );
                    }
                    return Ok(Evidence::NameAddress);
                }
                Err("no evidence: unexpected".to_owned())
            })();
            Entry {
                key,
                name: r.name.clone(),
                from: w.from,
                answers: w.answers,
                fingerprint,
                verdict,
            }
        })
        .collect()
}

/// Names a phrase was given for that no waiting request asks for: the
/// operator typed a phrase that admits nothing.
pub fn unmatched_phrases(waiting: &[Waiting], given: &Given) -> Vec<String> {
    given
        .phrases
        .keys()
        .filter(|n| !waiting.iter().any(|w| &w.request.request.name == *n))
        .cloned()
        .collect()
}

pub fn evidence_word(e: Evidence) -> &'static str {
    match e {
        Evidence::Recovery => "recovery",
        Evidence::Invite => "invite",
        Evidence::Fingerprint => "fingerprint",
        Evidence::Phrase => "phrase",
        Evidence::NameAddress => "name and address (weakest)",
    }
}

#[cfg(test)]
mod tests;
