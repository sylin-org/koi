//! A machine on the peer port (ADR-048 section 14, plan Phase 2): its
//! machine key, its journal, its links and door, the keeper stamps it makes
//! on a schedule, the freshness timers, and the answers status and
//! applications read. The daemon wiring, the settings it reads, mDNS and
//! the HTTP surface come with brief B2; this module takes its settings and
//! its clock from the caller.

use std::{
    collections::BTreeSet,
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
    time::sleep,
};

use crate::{
    Result,
    chain::{Freshness, Held, Outcome},
    document::{self as doc, DocType, Duties, Hash, KeyId, Request, Role, Stamp},
    join::JoinString,
    journal::{Journal, Saved},
    keycheck::Identity,
    link::{self, Ctx, Event, Link},
    links::{CallHandler, Clock, LinkView, Links, asking::Asker},
    machine::{self, MachineState},
    trust::Trust,
};

/// The machine key's file in the state folder. It never leaves this file
/// and this process; no interface returns it.
pub(crate) const KEY_FILE: &str = "roster-machine-key.p8";

/// Freshness is asked again at least this often, so a clock change is
/// noticed without waiting for the window's end (plan, named limits: clock
/// tolerance; the tolerance itself is `chain::CLOCK_TOLERANCE_MS`).
pub const RECHECK: Duration = Duration::from_secs(30);
/// A keeper stamps at this fraction of the window (plan, named limits:
/// keeper stamp interval, a quarter of the window, so one missed stamp is
/// harmless), and never more often than the floor.
pub const STAMP_FRACTION: u32 = 4;
pub const STAMP_FLOOR: Duration = Duration::from_secs(60);
/// A failed accept pauses the accept loop rather than spinning on it.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// Join-string addresses kept while asking; the newest stay.
pub const MAX_JOIN_HINTS: usize = 16;

/// What the caller gives a machine: the peer port's address, addresses to
/// call that have no key yet, and the pin given at install.
#[derive(Clone, Debug)]
pub struct Settings {
    pub listen: SocketAddr,
    pub hints: Vec<SocketAddr>,
    pub pin: Option<Hash>,
}

/// Milliseconds since 1970 by this machine's clock.
pub fn wall_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    })
}

/// A peer that passes the three checks now: its handshake proved the key,
/// the roster lists it and it was never seen removed, the roster is fresh,
/// and its link is Joined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: KeyId,
    pub name: String,
    pub keeper: bool,
}

/// What this machine holds and its state, computed when asked.
#[derive(Clone, Debug)]
pub struct Status {
    pub key: KeyId,
    pub pin: Option<Hash>,
    pub roster: Option<Hash>,
    pub epoch: Option<u64>,
    pub number: Option<u64>,
    /// `None` until a roster is held.
    pub freshness: Option<Freshness>,
    /// The freshness answer in words, or why there is none.
    pub reason: String,
    pub listed: usize,
    pub removed: usize,
    pub checkpoint: Option<Hash>,
    pub keeper: bool,
    pub listener: SocketAddr,
    pub state: MachineState,
    pub state_reason: String,
    pub verified: Vec<Peer>,
    /// Why the last save of an adopted state failed, until one succeeds.
    pub save_failed: Option<String>,
    /// While this machine asks to join: what the operator may be asked to
    /// check.
    pub joining: Option<Joining>,
}

/// What a machine that asks to join shows its operator: the phrase and
/// the fingerprint of its request, and whether an invite tags it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joining {
    pub name: String,
    pub phrase: String,
    pub fingerprint: String,
    pub invite: bool,
    /// The addresses it asks at.
    pub asking: Vec<String>,
}

/// Loads the machine key, or makes one and writes it privately.
fn machine_key(dir: &Path) -> Result<(Identity, PqdsaKeyPair)> {
    let path = dir.join(KEY_FILE);
    let pkcs8 = match fs::read(&path) {
        Ok(bytes) => {
            koi_crypto::private::check_private(&[&path])?;
            zeroize::Zeroizing::new(bytes)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let (_, pkcs8) = Identity::generate()?;
            koi_crypto::private::write_private(&path, &pkcs8)?;
            pkcs8
        }
        Err(e) => return Err(e.into()),
    };
    let signer = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pkcs8)
        .map_err(|_| "Invalid machine key file")?;
    Ok((Identity::from_pkcs8(&pkcs8)?, signer))
}

/// This machine's key id, making the key if there is none yet, without
/// opening the machine: founding names the machine before it has a mesh.
pub(crate) fn machine_id(dir: &Path) -> Result<KeyId> {
    koi_crypto::private::private_state_folder(dir)?;
    let (identity, _) = machine_key(dir)?;
    Ok(identity.key.id())
}

/// Deletes what a machine holds in `dir`: its machine key, its journal (the
/// pin, the checkpoint, the roster, the remembered removals, a pending
/// request) and its kept rosters. Returns what it deleted. For leaving,
/// with the machine stopped.
pub(crate) fn forget(dir: &Path) -> Vec<String> {
    let mut gone = Vec::new();
    for f in [KEY_FILE, crate::journal::FILE, crate::journal::LOCK] {
        if fs::remove_file(dir.join(f)).is_ok() {
            gone.push(f.to_owned());
        }
    }
    if fs::remove_dir_all(dir.join(crate::kept::FOLDER)).is_ok() {
        gone.push(crate::kept::FOLDER.to_owned());
    }
    gone
}

fn parse_hash(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

pub struct Node {
    /// The state folder.
    dir: PathBuf,
    identity: Identity,
    signer: PqdsaKeyPair,
    me: KeyId,
    pin: Mutex<Option<Hash>>,
    journal: Journal,
    /// The journal has one writer at a time.
    writing: tokio::sync::Mutex<()>,
    /// One first offer at a time starts the links.
    first_offer: tokio::sync::Mutex<()>,
    saved: Mutex<Saved>,
    listener: Mutex<Option<TcpListener>>,
    address: SocketAddr,
    /// Addresses the settings name: called until they show a key.
    configured: Vec<SocketAddr>,
    /// One link per listed key, once a roster is held.
    links: watch::Sender<Option<Arc<Links>>>,
    /// Calls and answers while asking.
    asker: Asker,
    clock: Clock,
    save_failed: Mutex<Option<String>>,
    /// The roster this machine last stamped as a keeper, and when.
    last_stamp: Mutex<Option<(Hash, u64)>>,
    /// The verified peers, for applications that follow the list.
    verified: watch::Sender<Vec<Peer>>,
    /// Wakes the asking task when a join string gives new addresses.
    asking_changed: Notify,
    /// The joining answer, computed once per request: the phrase is slow.
    joining: Mutex<Option<Joining>>,
    stopping: Notify,
    me_weak: Weak<Self>,
    /// The web branch (Phase 7), set by the runtime once the machine opens:
    /// its key goes into this machine's request, and keepers' web calls
    /// are answered by it.
    web: std::sync::OnceLock<Arc<crate::web::branch::Branch>>,
}

impl Node {
    /// Opens the machine in its state folder: the machine key, the journal,
    /// and the peer port, bound but not yet served.
    pub async fn open(dir: PathBuf, settings: Settings, clock: Clock) -> Result<Arc<Self>> {
        // The state folder holds the machine key. On Windows a new one is
        // built private before it takes its name.
        koi_crypto::private::private_state_folder(&dir)?;
        let (journal, saved) = Journal::open(&dir)?;
        let (identity, signer) = machine_key(&dir)?;
        let me = identity.key.id();
        let stored_pin = saved
            .pin
            .as_deref()
            .map(|p| parse_hash(p).ok_or("Invalid saved pin"))
            .transpose()?;
        let pin = match (stored_pin, settings.pin) {
            (Some(a), Some(b)) if a != b => {
                return Err(
                    "A different pin is already held; a machine belongs to one mesh".into(),
                );
            }
            (a, b) => a.or(b),
        };
        for a in saved.peers.values() {
            a.parse::<SocketAddr>()
                .map_err(|_| "Invalid saved address")?;
        }
        let listener = TcpListener::bind(settings.listen).await?;
        let address = listener.local_addr()?;
        let asker = Asker::new(&identity)?;
        let node = Arc::new_cyclic(|me_weak| Self {
            dir: dir.clone(),
            identity,
            signer,
            me,
            pin: Mutex::new(pin),
            journal,
            writing: tokio::sync::Mutex::new(()),
            first_offer: tokio::sync::Mutex::new(()),
            saved: Mutex::new(saved.clone()),
            listener: Mutex::new(Some(listener)),
            address,
            configured: settings.hints,
            links: watch::channel(None).0,
            asker,
            clock,
            save_failed: Mutex::new(None),
            last_stamp: Mutex::new(None),
            verified: watch::channel(Vec::new()).0,
            asking_changed: Notify::new(),
            joining: Mutex::new(None),
            stopping: Notify::new(),
            me_weak: me_weak.clone(),
            web: std::sync::OnceLock::new(),
        });
        if let (Some(pin), false) = (pin, saved.proof.is_empty()) {
            node.restore(pin, &saved)?;
        }
        node.persist().await?;
        Ok(node)
    }

    /// How many rosters this machine keeps, and the oldest and newest
    /// adoption times.
    pub fn kept_summary(&self) -> (usize, Option<u64>, Option<u64>) {
        let saved = self.saved.lock().expect("saved");
        let times = saved.kept.iter().map(|e| e.adopted_ms);
        (saved.kept.len(), times.clone().min(), times.max())
    }

    /// Milliseconds since 1970 by this machine's clock.
    pub(crate) fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Gives this machine its web branch, once.
    pub fn set_web(&self, web: Arc<crate::web::branch::Branch>) {
        let _ = self.web.set(web);
    }

    pub fn web(&self) -> Option<&Arc<crate::web::branch::Branch>> {
        self.web.get()
    }

    pub fn key(&self) -> KeyId {
        self.me
    }

    /// The peer port's address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The links, once a roster is held.
    pub fn links(&self) -> Option<Arc<Links>> {
        self.links.borrow().clone()
    }

    /// Takes back exactly what was saved (format 3.8): the proof verifies
    /// from the pin, the checkpoint and remembered removals are taken as
    /// they were, and the saved stamps are checked again.
    fn restore(&self, pin: Hash, saved: &Saved) -> Result<()> {
        let frames: Vec<Vec<u8>> = saved
            .proof
            .iter()
            .map(|f| STANDARD.decode(f))
            .collect::<std::result::Result<_, _>>()?;
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let checkpoint = match &saved.checkpoint {
            Some(c) => parse_hash(c).ok_or("Invalid saved checkpoint")?,
            None => pin,
        };
        let removed = saved
            .removed
            .iter()
            .map(|r| parse_hash(r).ok_or("Invalid saved removal"))
            .collect::<std::result::Result<_, _>>()?;
        let held = Held::restore(pin, &refs, checkpoint, removed)?;
        let trust = Arc::new(Trust::saving(held, self.now(), Some(self.saver())));
        for s in &saved.stamps {
            let _ = trust.stamp(&STANDARD.decode(s)?, self.now());
        }
        self.start(trust)
    }

    fn start(&self, trust: Arc<Trust>) -> Result<()> {
        let links = Links::new(&self.identity, trust, self.clock.clone())?;
        links.set_listen_port(self.address.port());
        // Each address the journal kept is a guess for its link.
        let saved_peers = self.saved.lock().expect("saved").peers.clone();
        for (k, a) in saved_peers {
            if let (Some(k), Ok(a)) = (parse_hash(&k), a.parse()) {
                links.tell(k, a, true);
            }
        }
        for a in self.keyless() {
            links.guess(a);
        }
        links.set_handler(self.operations());
        let node = self.me_weak.clone();
        links.set_kept(Arc::new(move || {
            node.upgrade().map_or_else(Vec::new, |n| {
                let entries = n.saved.lock().expect("saved").kept.clone();
                crate::kept::read(&n.dir, &entries)
            })
        }));
        self.links.send_replace(Some(links));
        Ok(())
    }

    /// The settings' and the join string's addresses, other than this
    /// machine's own. While asking, this machine calls them; a member calls
    /// each until it shows a key.
    fn keyless(&self) -> Vec<SocketAddr> {
        let mut all = self.configured.clone();
        all.extend(
            self.saved
                .lock()
                .expect("saved")
                .join_hints
                .iter()
                .filter_map(|h| h.parse::<SocketAddr>().ok()),
        );
        let mut seen = BTreeSet::new();
        all.into_iter()
            .filter(|a| *a != self.address && seen.insert(*a))
            .collect()
    }

    /// The saver every adoption goes through: the state an offer leads to is
    /// written before it is acted on (format 3.8, step 5).
    fn saver(&self) -> crate::trust::Saver {
        let node = self.me_weak.clone();
        Arc::new(move |held: Held| {
            let node = node.clone();
            Box::pin(async move {
                let Some(node) = node.upgrade() else {
                    return Err("The machine is stopping".into());
                };
                node.save_held(&held).await
            })
        })
    }

    /// Writes `held` as the saved state. A failure is kept for status until
    /// a save succeeds.
    async fn save_held(&self, held: &Held) -> Result<()> {
        let _turn = self.writing.lock().await;
        let mut next = self.saved.lock().expect("saved").clone();
        next.pin = Some(doc::hex(&held.pin));
        next.proof = held
            .proof
            .frames()
            .iter()
            .map(|f| STANDARD.encode(f))
            .collect();
        next.checkpoint = Some(doc::hex(&held.checkpoint));
        next.removed = held.removed.iter().map(|k| doc::hex(k)).collect();
        next.stamps = Vec::new();
        let kept = self.keep(held, &mut next).await;
        let result = self.journal.commit(&next).await;
        *self.save_failed.lock().expect("save") = result.as_ref().err().map(|e| e.to_string());
        result?;
        if kept {
            let (dir, entries) = (self.dir.clone(), next.kept.clone());
            let _ = tokio::task::spawn_blocking(move || crate::kept::prune(&dir, &entries)).await;
        }
        *self.saved.lock().expect("saved") = next;
        Ok(())
    }

    /// Keeps the roster `held` adopts (`crate::kept`): its frame is written
    /// before the list that names it, and the list chooses what stays.
    /// A roster that cannot be written is not kept; adoption goes on.
    async fn keep(&self, held: &Held, next: &mut Saved) -> bool {
        let current = held.current();
        let hash = doc::hex(&current.hash);
        if next.kept.iter().any(|e| e.hash == hash) {
            return false;
        }
        let (dir, h, frame) = (self.dir.clone(), current.hash, current.bytes.clone());
        let written = tokio::task::spawn_blocking(move || crate::kept::write(&dir, &h, &frame))
            .await
            .is_ok_and(|r| r.is_ok());
        if !written {
            return false;
        }
        let now = self.now();
        next.kept.push(crate::kept::Entry {
            hash,
            adopted_ms: now,
        });
        next.kept = crate::kept::select(&next.kept, now);
        true
    }

    /// Offers a proof (the first frame is the pinned first roster) and
    /// stamps. Safe from anyone: a roster is accepted on its signatures
    /// alone.
    pub async fn offer(&self, frames: &[Vec<u8>], stamps: &[Vec<u8>]) -> Result<Outcome> {
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let outcome = match self.links() {
            Some(links) => links.trust.offer(&refs, self.now()).await?,
            None => {
                // Checking for links and starting them is one step: two
                // first offers must not start two sets of links.
                let _turn = self.first_offer.lock().await;
                if let Some(links) = self.links() {
                    links.trust.offer(&refs, self.now()).await?
                } else {
                    let pin = (*self.pin.lock().expect("pin"))
                        .ok_or("No pin: this machine has not been given its mesh")?;
                    let first = refs.first().ok_or("An empty proof")?;
                    // A join string's checkpoint: every roster followed
                    // from here passes through it (ADR-048 section 4).
                    let checkpoint = self
                        .saved
                        .lock()
                        .expect("saved")
                        .join_checkpoint
                        .as_deref()
                        .and_then(parse_hash);
                    let found = Held::joining(pin, first, checkpoint)?;
                    let (held, outcome) = if refs.len() > 1 {
                        let judged = found.judge(&refs)?;
                        (judged.next, judged.outcome)
                    } else {
                        let none = Outcome::Adopted {
                            removed: vec![],
                            forgotten: vec![],
                            refused: vec![],
                        };
                        (found, none)
                    };
                    self.save_held(&held).await?;
                    self.start(Arc::new(Trust::saving(
                        held,
                        self.now(),
                        Some(self.saver()),
                    )))?;
                    outcome
                }
            }
        };
        if let Some(links) = self.links() {
            for s in stamps {
                let _ = links.trust.stamp(s, self.now());
            }
        }
        self.persist().await?;
        Ok(outcome)
    }

    /// Writes the held state when it changed: the roster, the checkpoint,
    /// every remembered removal, the kept stamps and the proven addresses.
    pub(crate) async fn persist(&self) -> Result<()> {
        let _turn = self.writing.lock().await;
        let next = match self.links() {
            Some(links) => {
                let held = links.trust.held();
                Saved {
                    pin: Some(doc::hex(&held.pin)),
                    proof: held
                        .proof
                        .frames()
                        .iter()
                        .map(|f| STANDARD.encode(f))
                        .collect(),
                    checkpoint: Some(doc::hex(&held.checkpoint)),
                    removed: held.removed.iter().map(|k| doc::hex(k)).collect(),
                    stamps: links
                        .trust
                        .stamps()
                        .iter()
                        .map(|s| STANDARD.encode(s))
                        .collect(),
                    peers: links
                        .addresses()
                        .borrow()
                        .iter()
                        .map(|(k, a)| (doc::hex(k), a.to_string()))
                        .collect(),
                    code_required: self.code_required(),
                    ..self.join_state(Some(&links))
                }
            }
            None => Saved {
                pin: self.pin.lock().expect("pin").map(|p| doc::hex(&p)),
                code_required: self.code_required(),
                ..self.join_state(None)
            },
        };
        if *self.saved.lock().expect("saved") == next {
            return Ok(());
        }
        self.journal.commit(&next).await?;
        *self.saved.lock().expect("saved") = next;
        Ok(())
    }

    /// The join fields to save: the request and its addresses until a
    /// roster lists this machine, and the checkpoint until a roster is held.
    fn join_state(&self, links: Option<&Links>) -> Saved {
        let saved = self.saved.lock().expect("saved");
        let listed = links.is_some_and(|l| l.trust.view().listed.contains(&self.me));
        Saved {
            request: saved.request.clone().filter(|_| !listed),
            join_hints: if listed {
                Vec::new()
            } else {
                saved.join_hints.clone()
            },
            join_checkpoint: saved.join_checkpoint.clone().filter(|_| links.is_none()),
            grants: saved.grants.clone(),
            kept: saved.kept.clone(),
            ..Saved::default()
        }
    }

    /// Asks to join with a join string (ADR-048 section 4): signs a request
    /// as `name` with this machine's key, tagged by the string's invite when
    /// it carries one, keeps it, and calls the string's addresses with it.
    /// The invite secret tags the request and is dropped; only the signed
    /// request is kept. Refused once a roster is held, or for another
    /// mesh's pin.
    pub async fn join(&self, string: &JoinString, name: &str) -> Result<Joining> {
        if self.links().is_some() {
            return Err("This machine already holds a roster".into());
        }
        {
            let mut pin = self.pin.lock().expect("pin");
            match *pin {
                Some(p) if p != string.pin => {
                    return Err(
                        "This machine was given another mesh's pin; a machine belongs to one \
                         mesh"
                            .into(),
                    );
                }
                _ => *pin = Some(string.pin),
            }
        }
        let body = Request {
            pin: string.pin,
            key: self.identity.key.clone(),
            name: name.into(),
            created_at_ms: self.now(),
            role: Role::Member,
            web_key: self.web.get().map(|w| w.point()),
        };
        // Every rule of the format, before anything is signed.
        Request::parse(&body.encode()).map_err(|_| format!("{name} is not a valid name"))?;
        let invite = string
            .invite
            .map(|s| crate::request::Invite::from_secret(&s));
        let frame = crate::request::signed_request(&body, &self.signer, invite.as_ref())?;
        drop(invite);
        {
            let _turn = self.writing.lock().await;
            let mut next = self.saved.lock().expect("saved").clone();
            next.pin = Some(doc::hex(&string.pin));
            next.request = Some(STANDARD.encode(&frame));
            next.join_checkpoint = string.checkpoint.map(|c| doc::hex(&c));
            for h in &string.hints {
                let h = h.to_string();
                if !next.join_hints.contains(&h) {
                    next.join_hints.push(h);
                }
            }
            let over = next.join_hints.len().saturating_sub(MAX_JOIN_HINTS);
            next.join_hints.drain(..over);
            self.journal.commit(&next).await?;
            *self.saved.lock().expect("saved") = next;
        }
        *self.joining.lock().expect("joining") = None;
        self.asking_changed.notify_one();
        self.joining_info()
            .ok_or_else(|| "The request was not kept".into())
    }

    /// While a request is kept: what the operator may be asked to check.
    pub fn joining_info(&self) -> Option<Joining> {
        let (frame, hints) = {
            let saved = self.saved.lock().expect("saved");
            (saved.request.clone()?, saved.join_hints.clone())
        };
        let mut cached = self.joining.lock().expect("joining");
        if let Some(j) = &*cached {
            return Some(j.clone());
        }
        let frame = STANDARD.decode(frame).ok()?;
        let envelope = doc::Envelope::split(&frame).ok()?;
        let request = Request::parse(envelope.body).ok()?;
        let info = Joining {
            name: request.name,
            phrase: crate::words::phrase(envelope.body).join(" "),
            fingerprint: crate::words::fingerprint(envelope.body),
            invite: envelope.attestations.len() > 1,
            asking: hints,
        };
        *cached = Some(info.clone());
        Some(info)
    }

    /// Whether approvals on this machine need an authenticator code.
    pub(crate) fn code_required(&self) -> bool {
        self.saved.lock().expect("saved").code_required
    }

    /// Records in the journal that approvals need a code.
    pub(crate) async fn require_code(&self) -> Result<()> {
        let _turn = self.writing.lock().await;
        let mut next = self.saved.lock().expect("saved").clone();
        next.code_required = true;
        self.journal.commit(&next).await?;
        *self.saved.lock().expect("saved") = next;
        Ok(())
    }

    /// An address with no key yet, given while running: called with the link
    /// rules until it shows a key. Before a roster is held only the
    /// addresses given at open are asked.
    pub fn hint(&self, at: SocketAddr) -> bool {
        match self.links() {
            Some(links) if at != self.address => {
                links.guess(at);
                true
            }
            _ => false,
        }
    }

    /// The instance name this machine advertises its peer port under today
    /// (`mdns_tag`), while the roster it holds lists it.
    pub fn advertisement(&self) -> Option<String> {
        let links = self.links()?;
        let view = links.trust.view();
        view.listed
            .contains(&self.me)
            .then(|| crate::mdns_tag::tag(&view.pin, &self.me, crate::mdns_tag::day(self.now())))
    }

    /// What the local network advertises under the member service type:
    /// instance names and the addresses they resolve to. Each name that is
    /// the tag of a listed key is told to that key's link as a guess, and
    /// the rest are ignored. Returns how many were told.
    pub fn heard(&self, found: &[(String, SocketAddr)]) -> usize {
        let Some(links) = self.links() else {
            return 0;
        };
        let view = links.trust.view();
        let others = view.listed.iter().filter(|k| **k != self.me);
        let matcher = crate::mdns_tag::Matcher::new(&view.pin, others, self.now());
        let mut told = 0;
        for (instance, at) in found {
            if *at == self.address {
                continue;
            }
            if let Some(key) = matcher.key(instance) {
                links.tell(key, *at, false);
                told += 1;
            }
        }
        told
    }

    /// The peers whose link is Joined: the answer applications get.
    pub fn verified(&self) -> Vec<Peer> {
        let Some(links) = self.links() else {
            return Vec::new();
        };
        let held = links.trust.held();
        let roster = &held.current().roster;
        links
            .verified()
            .into_iter()
            .filter_map(|k| roster.member(&k))
            .map(|m| Peer {
                key: m.key,
                name: m.name.clone(),
                keeper: m.duties.has(Duties::KEEPER),
            })
            .collect()
    }

    /// The verified peers and every change to them, so an application
    /// follows a removal without asking again.
    pub fn follow(&self) -> watch::Receiver<Vec<Peer>> {
        self.verified.subscribe()
    }

    fn publish(&self) {
        let now = self.verified();
        self.verified.send_if_modified(|v| {
            let changed = *v != now;
            *v = now;
            changed
        });
    }

    pub fn status(&self) -> Status {
        let pin = *self.pin.lock().expect("pin");
        let links = self.links();
        let (state, state_reason) = machine::state(&self.seen(links.as_deref()));
        let mut status = Status {
            key: self.me,
            pin,
            roster: None,
            epoch: None,
            number: None,
            freshness: None,
            reason: if pin.is_some() {
                "Pinned; no roster held yet".into()
            } else {
                "No pin: this machine has not been given its mesh".into()
            },
            listed: 0,
            removed: 0,
            checkpoint: None,
            keeper: false,
            listener: self.address,
            state,
            state_reason,
            verified: self.verified(),
            save_failed: self.save_failed.lock().expect("save").clone(),
            joining: None,
        };
        let listed = links
            .as_ref()
            .is_some_and(|l| l.trust.view().listed.contains(&self.me));
        if !listed {
            status.joining = self.joining_info();
        }
        let Some(links) = links else {
            return status;
        };
        let view = links.trust.view();
        let held = links.trust.held();
        status.pin = Some(view.pin);
        status.roster = Some(view.roster);
        status.epoch = Some(view.epoch);
        status.number = Some(view.number);
        status.freshness = Some(view.freshness);
        status.reason = view.freshness.reason().into();
        status.listed = view.listed.len();
        status.removed = held.removed.len();
        status.checkpoint = Some(held.checkpoint);
        status.keeper = self.is_keeper(&links.trust);
        status
    }

    /// What the machine's state is computed from: what it holds, its clock
    /// and its links.
    fn seen(&self, links: Option<&Links>) -> machine::Seen {
        let pinned = self.pin.lock().expect("pin").is_some();
        let Some(links) = links else {
            return machine::Seen {
                pinned,
                ..Default::default()
            };
        };
        let view = links.trust.view();
        let all = links.links();
        let count = |f: &dyn Fn(&LinkView) -> bool| all.values().filter(|l| f(l)).count();
        machine::Seen {
            pinned: true,
            holds_roster: true,
            listed: view.listed.contains(&self.me),
            fresh: if view.freshness.accepts() {
                Ok(())
            } else {
                Err(view.freshness.reason())
            },
            links: all.len(),
            joined: count(&|l| l.state == link::State::Joined),
            refusing: count(&|l| {
                l.state == link::State::Refused && l.refusal == Some(link::Refusal::ByPeer)
            }),
            no_common_version: count(&|l| l.refusal == Some(link::Refusal::NoCommonVersion)),
            uncallable: count(&|l| {
                l.state == link::State::Joined && l.peer_answered == Some(false)
            }),
        }
    }

    fn is_keeper(&self, trust: &Trust) -> bool {
        trust.view().listed.contains(&self.me)
            && trust
                .held()
                .current()
                .roster
                .member(&self.me)
                .is_some_and(|m| m.duties.has(Duties::KEEPER))
    }

    /// A stamp for the held roster now, if this machine is one of its
    /// keepers.
    fn stamp_now(&self, trust: &Trust) -> Result<bool> {
        if !self.is_keeper(trust) {
            return Ok(false);
        }
        let held = trust.held();
        let current = held.current();
        let now = self.now();
        let body = Stamp {
            pin: held.pin,
            roster: current.hash,
            epoch: current.roster.head.epoch,
            number: current.roster.head.number,
            stamped_at_ms: now,
            keeper: self.identity.key.clone(),
        }
        .encode();
        let signature = doc::sign(DocType::Stamp, &body, &self.signer)?;
        trust.stamp(&doc::frame(DocType::Stamp, &body, vec![signature]), now)?;
        Ok(true)
    }

    /// One turn of the owner: a keeper's stamp when one is due, freshness
    /// asked again at this clock, the state saved when it changed, and the
    /// verified list published. Returns how long until the next turn is
    /// due.
    pub async fn turn(&self) -> Duration {
        let Some(links) = self.links() else {
            self.publish();
            return RECHECK;
        };
        let now = self.now();
        // Freshness first: a clock change, or the window's end, takes
        // effect before anything reads it.
        links.trust.recheck(now);
        let view = links.trust.view();
        let held = links.trust.held();
        let window = Duration::from_secs(u64::from(held.current().roster.authority.stamp_window_s));
        let interval = (window / STAMP_FRACTION).max(STAMP_FLOOR);
        let due = match *self.last_stamp.lock().expect("stamp") {
            Some((roster, at)) => {
                roster != view.roster || now.saturating_sub(at) >= interval.as_millis() as u64
            }
            None => true,
        };
        if due && self.stamp_now(&links.trust).unwrap_or(false) {
            *self.last_stamp.lock().expect("stamp") = Some((view.roster, now));
        }
        let _ = self.persist().await;
        self.publish();
        let view = links.trust.view();
        view.deadline_ms()
            .map(|d| Duration::from_millis(d.saturating_sub(now)))
            .unwrap_or(RECHECK)
            .min(RECHECK)
            .min(interval)
    }

    /// While asking: calls one address on a link's wait, and offers
    /// whatever roster it is shown. Ends once this machine holds a roster:
    /// its links call from then on. The call carries the join request, when
    /// one is kept, every time, so a keeper's restart loses nothing.
    async fn ask_loop(self: Arc<Self>, address: SocketAddr) {
        let started = tokio::time::Instant::now();
        let mut next_conn = 0;
        let mut ctx = || {
            next_conn += 1;
            let mut r = [0u8; 4];
            let jitter = if aws_lc_rs::rand::fill(&mut r).is_ok() {
                f64::from(u32::from_le_bytes(r)) / f64::from(u32::MAX)
            } else {
                0.5
            };
            Ctx {
                now_ms: started.elapsed().as_millis() as u64,
                lower: true,
                jitter,
                fresh: next_conn,
            }
        };
        let mut call = Link::new()
            .step(Event::Told(address), &ctx())
            .link
            .expect("kept");
        loop {
            let Some(pin) = *self.pin.lock().expect("pin") else {
                return;
            };
            if self.links().is_some() {
                return;
            }
            let now = started.elapsed().as_millis() as u64;
            sleep(Duration::from_millis(call.due_ms.saturating_sub(now))).await;
            call = call.step(Event::TimeToCall, &ctx()).link.expect("kept");
            let Some(conn) = call.conn else {
                continue;
            };
            let request = self
                .saved
                .lock()
                .expect("saved")
                .request
                .as_ref()
                .and_then(|r| STANDARD.decode(r).ok());
            let event = match self
                .asker
                .call(address, pin, self.address.port(), request.as_deref())
                .await
            {
                Ok((proof, stamps)) if !proof.is_empty() => {
                    if self.offer(&proof, &stamps).await.is_ok() {
                        return;
                    }
                    Event::KnockRefused {
                        conn,
                        called: true,
                        refusal: link::Refusal::ByThis,
                    }
                }
                Ok(_) => Event::KnockRefused {
                    conn,
                    called: true,
                    refusal: link::Refusal::ByPeer,
                },
                Err(_) => Event::NoAnswer { conn },
            };
            call = call.step(event, &ctx()).link.expect("kept");
        }
    }

    /// Ends `run`, and with it every link's connection. When `run` returns,
    /// the state folder is free for another machine: the journal is closed,
    /// whatever task still holds this one.
    pub fn stop(&self) {
        self.stopping.notify_one();
    }

    /// Serves the peer port until `stop`: the links once a roster is held,
    /// the asker until then, and the owner's turns.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let listener = self
            .listener
            .lock()
            .expect("listener")
            .take()
            .ok_or("The peer port is served already")?;
        let accepting = {
            let node = self.clone();
            async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        sleep(ACCEPT_PAUSE).await;
                        continue;
                    };
                    let links = node.links();
                    let pin = *node.pin.lock().expect("pin");
                    if let Some(links) = links {
                        tokio::spawn(async move { links.serve(tcp).await });
                    } else if let Some(pin) = pin {
                        // A conversation answered while asking shows
                        // nothing and takes the roster it is shown.
                        let node = node.clone();
                        tokio::spawn(async move {
                            let port = node.address.port();
                            if let Some((proof, stamps)) = node.asker.serve(tcp, pin, port).await {
                                let _ = node.offer(&proof, &stamps).await;
                            }
                        });
                    }
                }
            }
        };
        let asking = {
            let node = self.clone();
            async move {
                // One loop per keyless address, and one more for each
                // address a join string gives later, until a roster is held.
                let mut asked = BTreeSet::new();
                let mut tasks = tokio::task::JoinSet::new();
                loop {
                    let changed = node.asking_changed.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    if node.links().is_some() {
                        break;
                    }
                    for address in node.keyless() {
                        if asked.insert(address) {
                            tasks.spawn(node.clone().ask_loop(address));
                        }
                    }
                    tokio::select! {
                        () = changed => {}
                        Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    }
                }
                while tasks.join_next().await.is_some() {}
                std::future::pending::<()>().await
            }
        };
        let owning = async {
            let mut started = self.links.subscribe();
            // Kept across turns and marked seen before the turn reads, so a
            // change during a turn wakes the next one.
            let mut watched = None;
            loop {
                started.borrow_and_update();
                if let Some(l) = self.links()
                    && watched
                        .as_ref()
                        .is_none_or(|(w, _, _, _): &(Arc<Links>, _, _, _)| !Arc::ptr_eq(w, &l))
                {
                    watched = Some((l.clone(), l.trust.subscribe(), l.changes(), l.addresses()));
                }
                if let Some((_, view, states, addresses)) = &mut watched {
                    view.borrow_and_update();
                    states.borrow_and_update();
                    addresses.borrow_and_update();
                }
                let wait = self.turn().await;
                let Some((_, view, states, addresses)) = &mut watched else {
                    let _ = started.changed().await;
                    continue;
                };
                tokio::select! {
                    _ = sleep(wait) => {}
                    _ = view.changed() => {}
                    _ = states.changed() => {}
                    _ = addresses.changed() => {}
                    _ = started.changed() => {}
                }
            }
        };
        tokio::select! {
            () = accepting => {}
            () = asking => {}
            () = owning => {}
            () = self.stopping.notified() => {}
        }
        if let Some(links) = self.links() {
            links.stop();
        }
        // A save in progress ends first; then the folder's lock goes.
        let _turn = self.writing.lock().await;
        self.journal.close().await;
        Ok(())
    }
}

mod operations;

#[cfg(test)]
mod tests;
