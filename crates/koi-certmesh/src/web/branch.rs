//! A member's web branch in the daemon (plan Phase 7): its web key, the
//! chain it serves from, the certificates it issues itself and the places
//! they go, the names it answers, and what it asks the root step to trust.
//!
//! Everything here follows the roster the machine holds. It is looked at on
//! every observation of the runtime, and it acts only on what changed.
//!
//! - The web key is made here and never leaves the machine; a request
//!   names its public point, and a keeper or an approval certifies it. A
//!   key that a revoked authority names (a restored machine's) is replaced
//!   here by itself: browsers distrust by key, so only a new key serves
//!   again, once a keeper or the next approval signs it.
//! - A keeper's renewal key and the guest issuer's guest key rotate
//!   (`Rotating`): the next key is made when an approval asks for one, kept
//!   private beside the current one, and switched to when a roster gives an
//!   authority over it. No authority is signed over a key a revoked
//!   authority named (`pki::Burned`), so a removal, or a narrowed guest
//!   authority, ends with new keys (review H5).
//! - The chain is the best usable one among the roster's own entry and the
//!   last one a keeper signed (`super::best`). A member past the keeper
//!   threshold asks a keeper on its link, at most once a minute.
//! - Certificates are issued here from that chain and go to Koi's listener
//!   (the TLS identity port), to a folder with a reload hook, and to the
//!   local ACME endpoint.
//! - The proof of the current roster is staged for the root step, which
//!   installs the web root, the browsers' policies and the name rule
//!   (Linux), and distrusts authorities that are revoked, or that name a
//!   machine the roster no longer lists. The staged file also carries the
//!   authorities this machine has seen, for that.
//! - Phase 8: on the member holding the guest-issuer duty, the guest key
//!   (made when an approval first asks for it), the chain its guest
//!   authority serves from, the certificate for its role name that the
//!   guest listener serves, its bindings and the accounts bound here. Any
//!   member gives its guest key when asked, so the approval that moves the
//!   duty signs the new holder's authority at once.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use koi_common::integration::{TlsIdentityMaterial, TlsIdentitySnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::{Chain, Deadline, Point, pki};
use crate::{
    Result,
    document::{self as doc, KeyId, Role, Roster},
    links::Clock,
};

const KEY_FILE: &str = "key";
const RENEWAL_KEY_FILE: &str = "renewal.key";
/// The renewal key an approval signs next (review H5).
const RENEWAL_NEXT_FILE: &str = "renewal-next.key";
/// The guest key an approval signs next (review H5).
const GUEST_NEXT_FILE: &str = "guest-next.key";
const CHAIN_FILE: &str = "chain.json";
const FILES_FILE: &str = "files.json";
const SEEN_FILE: &str = "seen.json";
/// What this machine distrusts, under which web root (review M5).
const DISTRUSTED_FILE: &str = "distrusted.json";
/// Why the web key was replaced, kept until a new authority serves.
const REPLACED_FILE: &str = "replaced.json";
const GUEST_KEY_FILE: &str = "guest.key";
const GUEST_CHAIN_FILE: &str = "guest-chain.json";
const GUEST_ACCOUNTS_FILE: &str = "guest-accounts.json";
/// How often a member asks a keeper again after no answer.
const ASK_AGAIN_MS: u64 = 60_000;
/// How often a member asks another for the chain it serves, for distrust.
const CHAIN_AGAIN_MS: u64 = 6 * 3600 * 1000;
/// The most authority certificates remembered for distrust.
pub const MAX_SEEN: usize = super::MAX_SEEN;
/// How many authorities a keeper signs for one caller in
/// `RENEW_WINDOW_MS` (review H4). A member renews about once a month; this
/// leaves room for a restarted or re-keyed one and stops a flood.
const RENEW_PER_WINDOW: u32 = 4;
const RENEW_WINDOW_MS: u64 = 3600 * 1000;

/// Where certificates go as files, and the command run after they change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Files {
    pub dir: String,
    #[serde(default)]
    pub reload: Option<String>,
}

/// The web branch on this machine, for status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct WebStatus {
    /// The mesh has a web branch.
    pub enabled: bool,
    pub suffix: Option<String>,
    /// This machine's host name under the suffix.
    pub host: Option<String>,
    pub role: Option<String>,
    /// Where the chain it serves from was signed: `approval` or `keeper`.
    pub chain: Option<String>,
    pub authority_until_ms: Option<u64>,
    /// The web deadline: the earliest end along the chain.
    pub deadline_ms: Option<u64>,
    /// `clear`, `warning` or `passed`.
    pub deadline: String,
    pub certificate_until_ms: Option<u64>,
    /// Keepers renew machine authorities here (automatic mode with a keeper).
    pub keepers_renew: bool,
    /// This machine is a keeper holding a renewal authority.
    pub renews: bool,
    /// Keepers that hold no renewal authority, so renew nothing until an
    /// approval signs their new renewal key (review H5).
    pub keepers_waiting: Vec<String>,
    /// The guest issuer, when it holds no guest authority: guests get no
    /// new certificates until an approval signs its new guest key.
    pub guest_issuer_waiting: Option<String>,
    pub files: Option<Files>,
    /// Why this machine's web identity waits, when it does: its old web key
    /// was distrusted and the new one is not signed yet.
    pub waiting: Option<String>,
    /// The names this machine answers locally.
    pub names: Vec<String>,
    pub note: Option<String>,
    /// Phase 8. This machine holds the guest-issuer duty.
    #[serde(default)]
    pub guest_issuer: bool,
    /// The ACME directory guests use, while this machine issues to them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_directory: Option<String>,
    /// Where the chain the guest authority serves from was signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_chain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_authority_until_ms: Option<u64>,
    /// Accounts bound here that no roster records yet: the next approval
    /// records them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_accounts_unrecorded: Vec<String>,
    /// This machine holds the LAN-names duty: a gateway's resolver forwards
    /// the suffix to it.
    #[serde(default)]
    pub lan_names: bool,
    /// What the machine-wide step said when it last ran (Windows: the
    /// Local System service `koi-system`, row 0.10 option B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_step: Option<SystemStep>,
}

/// What the machine-wide step said when it last ran: whether it did all it
/// had to, when, and in its own words.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SystemStep {
    pub ok: bool,
    pub at_ms: u64,
    pub said: String,
}

/// What the guest listener serves: the role name's certificate and chain,
/// and its key.
#[derive(Clone, PartialEq, Eq)]
pub struct GuestTls {
    /// The role name, `acme.<suffix>`.
    pub role: String,
    pub chain_pem: String,
    pub key_pem: Zeroizing<String>,
}

/// The names every member answers locally, and where they point.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshNames {
    pub suffix: Option<String>,
    pub names: Vec<(String, Vec<std::net::IpAddr>)>,
}

#[derive(Default, Serialize, Deserialize)]
struct SavedChain {
    authority: String,
    renewal: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct SavedDistrust {
    root: String,
    list: Vec<String>,
}

/// What this machine issues from now, for the local ACME endpoint: the
/// chain it serves from, the suffix authority above it, its host name and
/// when the chain ends.
struct Serving {
    chain: Chain,
    suffix_authority: Vec<u8>,
    host: String,
    end_ms: u64,
}

struct WebKey {
    pkcs8: Zeroizing<Vec<u8>>,
    point: Point,
}

struct Leaf {
    chain: Chain,
    der: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
    until_ms: u64,
}

#[derive(Default)]
struct Inner {
    /// The last chain a keeper signed for this machine.
    issued: Option<Chain>,
    leaf: Option<Leaf>,
    serving: Option<Serving>,
    files: Option<Files>,
    /// The leaf last written to files.
    written: Option<Vec<u8>>,
    staged: Option<Vec<u8>>,
    last_ask_ms: u64,
    asked_chain: BTreeMap<KeyId, u64>,
    /// Authority certificates seen, by DER, for distrust: the roster's and
    /// those other members serve. Not what this keeper issues (review M5).
    seen: BTreeSet<Vec<u8>>,
    /// Review M5: what this machine distrusts, under the web root
    /// `refused_root`. A union: an authority leaves it only by expiring,
    /// or when the web root changes or this machine leaves, never because
    /// `seen` forgot it.
    refused: BTreeSet<Vec<u8>>,
    refused_root: Option<Vec<u8>>,
    /// Whether `refused`, read from disk, was checked against a roster.
    refused_checked: bool,
    /// Why the web key was replaced, until a new authority serves.
    replaced: Option<String>,
    status: WebStatus,
    revision: u64,
    /// Phase 8, the guest issuer: the roster last looked at, the last guest
    /// chain a keeper signed, what it issues from, its role certificate, its
    /// bindings and accounts.
    roster: Option<Arc<Roster>>,
    me: Option<KeyId>,
    guest_issued: Option<Chain>,
    guest_serving: Option<Serving>,
    guest_leaf: Option<Leaf>,
    last_guest_ask_ms: u64,
    desk: super::guests::Desk,
    guest_port: Option<u16>,
    /// Per caller, the start of its renewal window and how many this
    /// keeper signed in it. Only listed members are kept.
    renewed: BTreeMap<KeyId, (u64, u32)>,
    /// What the machine-wide step said last; kept apart from `status`,
    /// which every step rebuilds.
    system_step: Option<SystemStep>,
}

pub struct Branch {
    dir: PathBuf,
    /// The staged proof the root step reads (the machine service).
    stage: Option<PathBuf>,
    /// Counts each change to the staged proof, written or removed, for a
    /// platform where Koi asks the root step to run (Windows).
    stage_changes: watch::Sender<u64>,
    clock: Clock,
    /// The web key, replaced when a revoked authority names it.
    key: Mutex<WebKey>,
    /// A keeper's renewal key and the guest issuer's guest key.
    renewal: Rotating,
    guest: Rotating,
    inner: Mutex<Inner>,
    guest_identity: watch::Sender<Option<Arc<GuestTls>>>,
    identity: watch::Sender<Arc<TlsIdentitySnapshot>>,
    names: watch::Sender<Arc<MeshNames>>,
    root: watch::Sender<Option<Vec<u8>>>,
    /// The authorities to refuse system-wide (`super::distrusted`), for a
    /// platform where the service applies them itself.
    distrusted: watch::Sender<Arc<Vec<Vec<u8>>>>,
}

fn read_private(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if !path.exists() {
        return Ok(None);
    }
    koi_crypto::private::check_private(&[path])?;
    Ok(Some(Zeroizing::new(std::fs::read(path)?)))
}

/// A key an approval certifies, with the one it signs next (review H5): a
/// keeper's renewal key and the guest issuer's guest key. The next key is
/// made once, kept private like the current one and given on every ask
/// until a roster gives an authority over it; then it is the current one
/// and the old one is gone. Each lock is taken alone (review H4).
struct Rotating {
    what: &'static str,
    current_file: PathBuf,
    next_file: PathBuf,
    current: Mutex<Option<Zeroizing<Vec<u8>>>>,
    next: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl Rotating {
    fn open(dir: &Path, what: &'static str, current: &str, next: &str) -> Result<Rotating> {
        let (current_file, next_file) = (dir.join(current), dir.join(next));
        let held = read_private(&current_file)?;
        let mut pending = read_private(&next_file)?;
        if pending.is_some() && pending.as_deref() == held.as_deref() {
            // A switch cut short: the next key is the current one already.
            std::fs::remove_file(&next_file)?;
            pending = None;
        }
        Ok(Rotating {
            what,
            current_file,
            next_file,
            current: Mutex::new(held),
            next: Mutex::new(pending),
        })
    }

    /// A copy of the current key.
    fn current(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.current.lock().expect("key").clone()
    }

    /// The current key's point, made the first time.
    fn current_point(&self) -> Result<Point> {
        let mut held = self.current.lock().expect("key");
        if held.is_none() {
            let k = pki::generate_key()?;
            koi_crypto::private::write_private(&self.current_file, &k)?;
            *held = Some(k);
        }
        pki::point_of(held.as_ref().expect("made"))
    }

    /// The next key's point: made once, then given again on every ask.
    fn next_point(&self) -> Result<Point> {
        let mut next = self.next.lock().expect("next key");
        if next.is_none() {
            let k = pki::generate_key()?;
            koi_crypto::private::write_private(&self.next_file, &k)?;
            *next = Some(k);
        }
        pki::point_of(next.as_ref().expect("made"))
    }

    /// Makes the next key the current one once `listed`, the authority the
    /// roster gives this machine, names it. Says why when it could not.
    fn switch(&self, listed: Option<&[u8]>) -> Option<String> {
        let named = listed.and_then(|d| pki::Info::read(d).ok()?.point)?;
        let next = self.next.lock().expect("next key").clone()?;
        if pki::point_of(&next).ok() != Some(named) {
            return None;
        }
        if let Err(e) = koi_crypto::private::write_private(&self.current_file, &next) {
            return Some(format!("The new {} key was not kept: {e}", self.what));
        }
        *self.current.lock().expect("key") = Some(next);
        let _ = std::fs::remove_file(&self.next_file);
        *self.next.lock().expect("next key") = None;
        tracing::info!(
            key = self.what,
            "Certmesh key switched: the roster signed the new one"
        );
        None
    }

    /// Forgets both keys, on disk too.
    fn clear(&self) {
        *self.current.lock().expect("key") = None;
        *self.next.lock().expect("next key") = None;
        for f in [&self.current_file, &self.next_file] {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// Adds one cause to the status note, after any already said.
fn add_note(note: &mut Option<String>, text: String) {
    *note = Some(match note.take() {
        Some(said) => format!("{said}. {text}"),
        None => text,
    });
}

fn json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

impl Branch {
    /// Opens the web branch in `dir` (made private), making the web key the
    /// first time. `stage` is where the root step reads the staged proof.
    pub fn open(dir: PathBuf, stage: Option<PathBuf>, clock: Clock) -> Result<Arc<Branch>> {
        koi_crypto::private::private_folder(&dir)?;
        let key = match read_private(&dir.join(KEY_FILE))? {
            Some(k) => k,
            None => {
                let k = pki::generate_key()?;
                koi_crypto::private::write_private(&dir.join(KEY_FILE), &k)?;
                k
            }
        };
        let point = pki::point_of(&key)?;
        let renewal = Rotating::open(&dir, "renewal", RENEWAL_KEY_FILE, RENEWAL_NEXT_FILE)?;
        let issued = json_file::<SavedChain>(&dir.join(CHAIN_FILE)).and_then(|s| {
            Some(Chain {
                authority: STANDARD.decode(s.authority).ok()?,
                renewal: match s.renewal {
                    Some(r) => Some(STANDARD.decode(r).ok()?),
                    None => None,
                },
            })
        });
        let seen: Vec<String> = json_file(&dir.join(SEEN_FILE)).unwrap_or_default();
        let refused = json_file::<SavedDistrust>(&dir.join(DISTRUSTED_FILE)).and_then(|s| {
            let list: Option<BTreeSet<Vec<u8>>> =
                s.list.iter().map(|d| STANDARD.decode(d).ok()).collect();
            Some((STANDARD.decode(s.root).ok()?, list?))
        });
        let (refused_root, refused) = match refused {
            Some((root, list)) => (Some(root), list),
            None => (None, BTreeSet::new()),
        };
        let guest = Rotating::open(&dir, "guest", GUEST_KEY_FILE, GUEST_NEXT_FILE)?;
        let guest_issued = json_file::<SavedChain>(&dir.join(GUEST_CHAIN_FILE)).and_then(|s| {
            Some(Chain {
                authority: STANDARD.decode(s.authority).ok()?,
                renewal: match s.renewal {
                    Some(r) => Some(STANDARD.decode(r).ok()?),
                    None => None,
                },
            })
        });
        let mut desk = super::guests::Desk::default();
        let bound: BTreeMap<String, String> =
            json_file(&dir.join(GUEST_ACCOUNTS_FILE)).unwrap_or_default();
        for (name, hex) in bound {
            if let Some(p) = hex_bytes(&hex).and_then(|b| b.try_into().ok()) {
                desk.accounts.insert(name, p);
            }
        }
        let inner = Inner {
            guest_issued,
            desk,
            issued,
            files: json_file(&dir.join(FILES_FILE)),
            seen: seen
                .into_iter()
                .filter_map(|s| STANDARD.decode(s).ok())
                .collect(),
            replaced: json_file(&dir.join(REPLACED_FILE)),
            refused,
            refused_root,
            ..Inner::default()
        };
        Ok(Arc::new(Branch {
            dir,
            stage,
            clock,
            key: Mutex::new(WebKey { pkcs8: key, point }),
            renewal,
            guest,
            inner: Mutex::new(inner),
            guest_identity: watch::channel(None).0,
            identity: watch::channel(Arc::new(TlsIdentitySnapshot::default())).0,
            names: watch::channel(Arc::new(MeshNames::default())).0,
            root: watch::channel(None).0,
            distrusted: watch::channel(Arc::new(Vec::new())).0,
            stage_changes: watch::channel(0).0,
        }))
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// This machine's web key's public point, for its request.
    pub fn point(&self) -> Point {
        self.key.lock().expect("key").point
    }

    /// Replaces the web key when an authority on the revocation list names
    /// it: one this machine has seen, its roster entry or the chain a
    /// keeper signed. Browsers distrust a revoked authority by its key, so
    /// a restored machine is served again only under a new one. The chains
    /// over the old key are dropped. A failure is returned, for the status.
    fn replace_if_burned(&self, inner: &mut Inner, roster: &Roster, me: &KeyId) -> Option<String> {
        let point = self.point();
        let revoked = super::revoked(roster);
        if revoked.is_empty() {
            return None;
        }
        let entry = roster.member(me).and_then(|m| m.web.clone());
        let burned = inner
            .seen
            .iter()
            .chain(entry.iter())
            .chain(inner.issued.iter().map(|c| &c.authority))
            .filter_map(|d| pki::Info::read(d).ok())
            .any(|i| i.point == Some(point) && revoked.contains(&i.serial));
        if !burned {
            return None;
        }
        let made = pki::generate_key().and_then(|k| {
            koi_crypto::private::write_private(&self.dir.join(KEY_FILE), &k)?;
            let point = pki::point_of(&k)?;
            Ok(WebKey { pkcs8: k, point })
        });
        match made {
            Ok(k) => {
                *self.key.lock().expect("key") = k;
                inner.issued = None;
                inner.leaf = None;
                inner.serving = None;
                let _ = std::fs::remove_file(self.dir.join(CHAIN_FILE));
                let why = "This machine's old web key is distrusted (an authority over it was \
                           revoked when it was removed), so it made a new one"
                    .to_owned();
                let _ = std::fs::write(
                    self.dir.join(REPLACED_FILE),
                    serde_json::to_vec(&why).unwrap_or_default(),
                );
                inner.replaced = Some(why);
                tracing::info!("Certmesh web key replaced: a revoked authority named the old one");
                None
            }
            Err(e) => Some(format!("The web key was not replaced: {e}")),
        }
    }

    /// A copy of this keeper's renewal key. The lock is held only to copy
    /// it, and nothing else is locked while it is held, so the renewal key
    /// and `inner` are never taken in two orders (review H4).
    fn renewal_key(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.renewal.current()
    }

    /// Takes one of `caller`'s authorities for this window, or refuses when
    /// it has had its share (review H4). A signature that is then refused
    /// gives it back (`uncount_renewal`): only what is signed counts.
    fn count_renewal(&self, roster: &Roster, caller: &KeyId) -> std::result::Result<(), String> {
        let now = self.now();
        let mut inner = self.inner.lock().expect("web");
        inner.renewed.retain(|k, _| roster.member(k).is_some());
        let (start, n) = inner.renewed.entry(*caller).or_insert((now, 0));
        if now.saturating_sub(*start) >= RENEW_WINDOW_MS {
            (*start, *n) = (now, 0);
        }
        if *n >= RENEW_PER_WINDOW {
            return Err("this keeper renewed that machine too often; ask again later".into());
        }
        *n += 1;
        Ok(())
    }

    /// Gives back what `count_renewal` took when nothing was signed. A
    /// member that asks while its keeper cannot sign yet, as while a new
    /// web root's renewal authorities are signed, keeps its share (found at
    /// the wrap-up: four such asks refused it for an hour).
    fn uncount_renewal(&self, caller: &KeyId) {
        let mut inner = self.inner.lock().expect("web");
        if let Some((_, n)) = inner.renewed.get_mut(caller) {
            *n = n.saturating_sub(1);
        }
    }

    /// The public point of the renewal key an approval signs next (review
    /// H5).
    pub fn next_renewal_point(&self) -> Result<Point> {
        self.renewal.next_point()
    }

    /// The public point of the guest key an approval signs next (review H5).
    pub fn next_guest_point(&self) -> Result<Point> {
        self.guest.next_point()
    }

    /// The keys no authority is signed over again (`pki::Burned`), from the
    /// roster's revocation list and every authority this machine has seen.
    pub fn burned_keys(&self, roster: &Roster) -> pki::Burned {
        Self::burned_in(&self.inner.lock().expect("web"), roster)
    }

    fn burned_in(inner: &Inner, roster: &Roster) -> pki::Burned {
        pki::Burned::of(
            &super::revoked(roster),
            roster
                .members
                .iter()
                .flat_map(|m| [&m.web, &m.renewal, &m.guest])
                .flatten()
                .chain(&inner.seen)
                .chain(inner.issued.iter().map(|c| &c.authority))
                .chain(inner.guest_issued.iter().map(|c| &c.authority))
                .map(Vec::as_slice),
        )
    }

    /// This machine's guest key's public point, made the first time an
    /// approval asks for it (Phase 8).
    pub fn guest_point(&self) -> Result<Point> {
        self.guest.current_point()
    }

    /// The role certificate the guest listener serves, while this machine
    /// issues to guests.
    pub fn watch_guest_identity(&self) -> watch::Receiver<Option<Arc<GuestTls>>> {
        self.guest_identity.subscribe()
    }

    /// The port the guest listener bound, for the directory address a
    /// binding carries.
    pub fn set_guest_port(&self, port: u16) {
        self.inner.lock().expect("web").guest_port = Some(port);
    }

    fn guest_directory(inner: &Inner, roster: &Roster) -> Option<String> {
        let port = inner.guest_port?;
        Some(format!(
            "https://{}:{port}/acme/directory",
            super::guests::role_host(&roster.authority.suffix)
        ))
    }

    fn save_guest_accounts(&self, desk: &super::guests::Desk) {
        let map: BTreeMap<&String, String> = desk
            .accounts
            .iter()
            .map(|(n, p)| (n, doc::hex(p)))
            .collect();
        let _ = std::fs::write(
            self.dir.join(GUEST_ACCOUNTS_FILE),
            serde_json::to_vec(&map).unwrap_or_default(),
        );
    }

    /// One look at the guest issuer's side: whether this machine holds the
    /// duty, the chain its guest authority serves from, and the role
    /// certificate. Returns the keeper to ask for the guest authority again,
    /// when one is due.
    pub fn guest_step(
        &self,
        roster: &Roster,
        me: &KeyId,
        keepers_joined: &[KeyId],
    ) -> Option<KeyId> {
        use super::guests;
        let now = self.now();
        let mut inner = self.inner.lock().expect("web");
        inner.roster = Some(Arc::new(roster.clone()));
        inner.me = Some(*me);
        let before = inner.desk.accounts.len();
        inner.desk.settle(roster);
        if inner.desk.accounts.len() != before {
            self.save_guest_accounts(&inner.desk);
        }
        let holder = roster
            .member(me)
            .is_some_and(|m| m.duties.has(doc::Duties::GUEST_ISSUER) && m.role == Role::Member);
        inner.status.lan_names = roster
            .member(me)
            .is_some_and(|m| m.duties.has(doc::Duties::LAN_NAMES));
        inner.status.guest_issuer = holder;
        inner.status.guest_accounts_unrecorded = inner.desk.accounts.keys().cloned().collect();
        if holder
            && let Some(failed) = roster
                .member(me)
                .and_then(|m| self.guest.switch(m.guest.as_deref()))
        {
            add_note(&mut inner.status.note, failed);
        }
        let (Some(web), true) = (roster.authority.web.clone(), holder) else {
            inner.guest_serving = None;
            inner.guest_leaf = None;
            inner.status.guest_directory = None;
            inner.status.guest_chain = None;
            inner.status.guest_authority_until_ms = None;
            drop(inner);
            self.guest_identity.send_if_modified(|g| g.take().is_some());
            return None;
        };
        let Some(pkcs8) = self.guest.current() else {
            add_note(
                &mut inner.status.note,
                "This machine holds the guest-issuer duty but no guest key yet: the next \
                 approval asks for it"
                    .into(),
            );
            return None;
        };
        let Ok(point) = pki::point_of(&pkcs8) else {
            return None;
        };
        let mut candidates = Vec::new();
        if let Some(a) = roster.member(me).and_then(|m| m.guest.clone()) {
            candidates.push(Chain {
                authority: a,
                renewal: None,
            });
        }
        if let Some(c) = &inner.guest_issued {
            candidates.push(c.clone());
        }
        let picked = candidates
            .iter()
            .filter_map(|c| super::guest_usable(roster, me, &point, c, now).map(|e| (c, e)))
            .max_by_key(|(_, e)| *e)
            .map(|(c, e)| (c.clone(), e));
        let mut ask = None;
        if super::wants_guest_renewal(roster, picked.as_ref().map(|(c, _)| c), now)
            && now >= inner.last_guest_ask_ms + ASK_AGAIN_MS
            && !keepers_joined.is_empty()
        {
            inner.last_guest_ask_ms = now;
            ask = Some(keepers_joined[(now / ASK_AGAIN_MS) as usize % keepers_joined.len()]);
        }
        inner.status.guest_directory = Self::guest_directory(&inner, roster);
        let Some((chain, end)) = picked else {
            inner.guest_serving = None;
            inner.guest_leaf = None;
            inner.status.guest_chain = None;
            inner.status.guest_authority_until_ms = None;
            add_note(
                &mut inner.status.note,
                "No usable guest authority: guests cannot renew here until an approval or a \
                 keeper signs one"
                    .into(),
            );
            drop(inner);
            self.guest_identity.send_if_modified(|g| g.take().is_some());
            return ask;
        };
        let role = guests::role_host(&roster.authority.suffix);
        inner.status.guest_chain = Some(
            if chain.renewal.is_some() {
                "keeper"
            } else {
                "approval"
            }
            .into(),
        );
        inner.status.guest_authority_until_ms = pki::Info::read(&chain.authority)
            .ok()
            .map(|i| i.not_after_ms);
        inner.guest_serving = Some(Serving {
            chain: chain.clone(),
            suffix_authority: web.authority.clone(),
            host: role.clone(),
            end_ms: end,
        });
        let fresh = inner.guest_leaf.as_ref().is_some_and(|l| {
            l.chain == chain
                && now
                    < l.until_ms
                        .saturating_sub(super::ms(super::CERTIFICATE_RENEW_BELOW))
                && now < end
        });
        if !fresh {
            let lifetime =
                super::CERTIFICATE.min(std::time::Duration::from_millis(end.saturating_sub(now)));
            match pki::certificate(
                &chain.authority,
                &pkcs8,
                std::slice::from_ref(&role),
                false,
                now,
                lifetime,
            ) {
                Ok((der, key)) => {
                    inner.guest_leaf = Some(Leaf {
                        chain: chain.clone(),
                        der,
                        key,
                        until_ms: now + lifetime.as_millis() as u64,
                    });
                }
                Err(e) => add_note(&mut inner.status.note, format!("No role certificate: {e}")),
            }
        }
        let tls = inner.guest_leaf.as_ref().map(|l| {
            let mut chain_pem = pki::pem("CERTIFICATE", &l.der);
            chain_pem.push_str(&pki::pem("CERTIFICATE", &l.chain.authority));
            if let Some(r) = &l.chain.renewal {
                chain_pem.push_str(&pki::pem("CERTIFICATE", r));
            }
            chain_pem.push_str(&pki::pem("CERTIFICATE", &web.authority));
            Arc::new(GuestTls {
                role: role.clone(),
                chain_pem,
                key_pem: Zeroizing::new(pki::pem("PRIVATE KEY", &l.key)),
            })
        });
        drop(inner);
        self.guest_identity.send_if_modified(|g| {
            let changed = g.as_deref() != tls.as_deref();
            if changed {
                g.clone_from(&tls);
            }
            changed
        });
        ask
    }

    /// Takes a keeper's answer to `web-guest-renew`: kept only when it is
    /// usable for this machine's guest key under `roster`.
    pub fn take_guest_renewed(&self, roster: &Roster, me: &KeyId, answer: &Value) -> Result<()> {
        let field = |k: &str| {
            answer
                .get(k)
                .and_then(Value::as_str)
                .and_then(|s| STANDARD.decode(s).ok())
        };
        let chain = Chain {
            authority: field("authority").ok_or("The keeper sent no authority")?,
            renewal: Some(field("renewal").ok_or("The keeper sent no renewal authority")?),
        };
        let point = self.guest_point()?;
        if super::guest_usable(roster, me, &point, &chain, self.now()).is_none() {
            return Err("The keeper's guest authority does not serve this machine".into());
        }
        let saved = SavedChain {
            authority: STANDARD.encode(&chain.authority),
            renewal: chain.renewal.as_ref().map(|r| STANDARD.encode(r)),
        };
        std::fs::write(self.dir.join(GUEST_CHAIN_FILE), serde_json::to_vec(&saved)?)?;
        self.inner.lock().expect("web").guest_issued = Some(chain);
        Ok(())
    }

    /// For the guest ACME endpoint: whether it can issue now.
    pub fn guest_ready(&self) -> bool {
        let inner = self.inner.lock().expect("web");
        inner
            .guest_serving
            .as_ref()
            .is_some_and(|s| self.now() < s.end_ms)
    }

    /// The names `account_id` may hold: its own guest's name only.
    pub fn guest_authorize(
        &self,
        account_id: &str,
        names: &[String],
    ) -> std::result::Result<Vec<String>, String> {
        let inner = self.inner.lock().expect("web");
        let roster = inner.roster.clone().ok_or("this machine holds no roster")?;
        super::guests::authorize(&inner.desk, &roster, account_id, names)
    }

    /// The account key whose id is `account_id`: one the roster records for
    /// a guest, or one bound here.
    pub fn guest_account(&self, account_id: &str) -> Option<Point> {
        let inner = self.inner.lock().expect("web");
        let roster = inner.roster.clone()?;
        inner.desk.account(&roster, account_id)
    }

    /// Redeems a binding for the account `point`: spent at once, and the
    /// account tied to its guest until a roster records it.
    pub fn guest_bind(
        &self,
        kid: &str,
        point: Point,
        mac_ok: &dyn Fn(&[u8]) -> bool,
    ) -> std::result::Result<String, String> {
        let now = self.now();
        let mut inner = self.inner.lock().expect("web");
        let roster = inner.roster.clone().ok_or("this machine holds no roster")?;
        let me = inner.me.ok_or("this machine holds no roster")?;
        if super::guests::issuer(&roster).map(|m| m.key) != Some(me) {
            return Err("this machine does not hold the guest-issuer duty".into());
        }
        let name = inner.desk.redeem(kid, point, mac_ok, now)?;
        self.save_guest_accounts(&inner.desk);
        tracing::info!(guest = %name, "Certmesh guest account bound; the next approval records it");
        Ok(name)
    }

    /// A guest's address, as the roster gives it, for a name under the
    /// suffix: where a challenge is checked.
    pub fn guest_address(&self, name: &str) -> Option<std::net::IpAddr> {
        let inner = self.inner.lock().expect("web");
        let roster = inner.roster.as_ref()?;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        roster
            .guests
            .iter()
            .find(|g| super::host(&g.name, &roster.authority.suffix) == name)
            .map(|g| g.address)
    }

    /// The revocation list the roster carries, for the guest listener.
    pub fn guest_revocations(&self) -> Option<Vec<u8>> {
        let inner = self.inner.lock().expect("web");
        inner.roster.as_ref()?.revocations.clone()
    }

    /// For the guest ACME endpoint: a certificate for a guest's own name,
    /// over the key of the request (DER), from the guest authority. Returns
    /// the chain as PEM, leaf first. It lasts [`super::guests::POLICY`]'s
    /// certificate lifetime, never past the chain's end.
    pub fn guest_issue(&self, names: &[String], request_der: &[u8]) -> Result<String> {
        let now = self.now();
        let inner = self.inner.lock().expect("web");
        let s = inner
            .guest_serving
            .as_ref()
            .filter(|s| now < s.end_ms)
            .ok_or("No usable guest authority: this machine issues to no guest now")?;
        let permitted = pki::Info::read(&s.chain.authority)?.permitted;
        if names.is_empty() || !names.iter().all(|n| permitted.contains(n) && *n != s.host) {
            return Err("A name is not a guest's this authority permits".into());
        }
        let lifetime = super::guests::POLICY
            .certificate
            .min(std::time::Duration::from_millis(
                s.end_ms.saturating_sub(now),
            ));
        let pkcs8 = self.guest.current().ok_or("No guest key")?;
        let der = pki::certificate_for_request(
            &s.chain.authority,
            &pkcs8,
            names,
            request_der,
            now,
            lifetime,
        )?;
        let mut out = pki::pem("CERTIFICATE", &der);
        out.push_str(&pki::pem("CERTIFICATE", &s.chain.authority));
        if let Some(r) = &s.chain.renewal {
            out.push_str(&pki::pem("CERTIFICATE", r));
        }
        out.push_str(&pki::pem("CERTIFICATE", &s.suffix_authority));
        Ok(out)
    }

    pub fn watch_identity(&self) -> watch::Receiver<Arc<TlsIdentitySnapshot>> {
        self.identity.subscribe()
    }

    pub fn watch_names(&self) -> watch::Receiver<Arc<MeshNames>> {
        self.names.subscribe()
    }

    /// The web root this machine trusts now, for a platform where the
    /// service installs it itself.
    pub fn watch_root(&self) -> watch::Receiver<Option<Vec<u8>>> {
        self.root.subscribe()
    }

    /// The authorities this machine refuses now, as the root step's are
    /// worked out, for a platform where the service applies them itself.
    pub fn watch_distrusted(&self) -> watch::Receiver<Arc<Vec<Vec<u8>>>> {
        self.distrusted.subscribe()
    }

    /// Counts each change to the staged proof: the root step has something
    /// new to read after each.
    pub fn watch_staged(&self) -> watch::Receiver<u64> {
        self.stage_changes.subscribe()
    }

    /// Keeps what the machine-wide step said last, for status.
    pub fn set_system_step(&self, said: Option<SystemStep>) {
        self.inner.lock().expect("web").system_step = said;
    }

    pub fn status(&self) -> WebStatus {
        let inner = self.inner.lock().expect("web");
        let mut status = inner.status.clone();
        status.system_step = inner.system_step.clone();
        status
    }

    /// Where certificates go as files, and the command run after each
    /// change; `None` stops writing them. Files already written stay.
    pub fn set_files(&self, files: Option<Files>) -> Result<WebStatus> {
        if let Some(f) = &files
            && (f.dir.trim().is_empty() || !Path::new(&f.dir).is_absolute())
        {
            return Err("Name the folder by its full path".into());
        }
        let path = self.dir.join(FILES_FILE);
        match &files {
            Some(f) => std::fs::write(&path, serde_json::to_vec(f)?)?,
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
        let mut inner = self.inner.lock().expect("web");
        inner.files = files.clone();
        inner.written = None;
        inner.status.files = files;
        Ok(inner.status.clone())
    }

    /// A keeper's answer to a member's call (`web-renew`,
    /// `web-renewal-key`) or any member's (`web-chain`). Membership, not a
    /// grant, decides: these are duties, not operations on this machine.
    pub fn answer(
        &self,
        roster: &Roster,
        me: &KeyId,
        caller: &KeyId,
        call: &Value,
    ) -> std::result::Result<Value, String> {
        if roster.member(caller).is_none() {
            return Err(super::NOT_LISTED.into());
        }
        match call.get("op").and_then(Value::as_str) {
            // The public point of the renewal key the next approval signs.
            // Any listed machine answers: an approval that makes a member a
            // keeper asks it first, while its roster does not list it as
            // one yet (found at the wrap-up: a keeper assigned by `duty
            // assign` renewed nothing until a second approval).
            Some("web-renewal-key") => {
                roster.member(me).ok_or("this machine is not listed")?;
                let p = self.next_renewal_point().map_err(|e| e.to_string())?;
                Ok(json!({"key": doc::hex(&p)}))
            }
            Some("web-renew") => {
                let point = call
                    .get("key")
                    .and_then(Value::as_str)
                    .and_then(|h| hex_bytes(h)?.try_into().ok())
                    .ok_or("name the web key")?;
                let asked: Vec<String> = call
                    .get("names")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .take(16)
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                let key = self
                    .renewal_key()
                    .ok_or("this keeper holds no renewal key")?;
                self.count_renewal(roster, caller)?;
                let burned = self.burned_keys(roster);
                let der = super::keeper_signs(
                    roster,
                    me,
                    &key,
                    caller,
                    &point,
                    &asked,
                    self.now(),
                    &burned,
                )
                .inspect_err(|_| self.uncount_renewal(caller))?;
                let renewal = roster
                    .member(me)
                    .and_then(|m| m.renewal.clone())
                    .expect("keeper_signs checked it");
                // Review M5: not remembered in `seen`, which a caller
                // renewing on and on would otherwise fill. Distrusting
                // this keeper's revoked renewal authority refuses it.
                Ok(
                    json!({"authority": STANDARD.encode(&der), "renewal": STANDARD.encode(&renewal)}),
                )
            }
            Some("web-key") => {
                roster.member(me).ok_or("this machine is not listed")?;
                let mut inner = self.inner.lock().expect("web");
                if let Some(failed) = self.replace_if_burned(&mut inner, roster, me) {
                    add_note(&mut inner.status.note, failed);
                }
                drop(inner);
                Ok(json!({"key": doc::hex(&self.point())}))
            }
            Some("web-guest-key") => {
                roster.member(me).ok_or("this machine is not listed")?;
                let p = self.next_guest_point().map_err(|e| e.to_string())?;
                Ok(json!({"key": doc::hex(&p)}))
            }
            Some("web-guest-binding") => {
                let now = self.now();
                let (name, request) = super::guests::check_binding_request(roster, me, call, now)?;
                let mut inner = self.inner.lock().expect("web");
                // A binding is useless without the address to use it at:
                // none until the guest listener is up.
                let directory = Self::guest_directory(&inner, roster)
                    .ok_or("this machine does not serve guests yet; ask again in a moment")?;
                let released = inner.desk.release(&name, request, now)?;
                let directory = Some(directory);
                tracing::info!(guest = %name, "Certmesh guest binding released");
                Ok(json!({
                    "name": name,
                    "kid": released.kid,
                    "hmac": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&*released.mac),
                    "until_ms": released.until_ms,
                    "directory": directory,
                    "revocations": directory.as_ref().map(|d| d.replace("/acme/directory", "/revocations.crl")),
                }))
            }
            Some("web-guest-accounts") => {
                let inner = self.inner.lock().expect("web");
                let accounts: BTreeMap<&String, String> = inner
                    .desk
                    .accounts
                    .iter()
                    .map(|(n, p)| (n, doc::hex(p)))
                    .collect();
                Ok(json!({"accounts": accounts}))
            }
            Some("web-guest-renew") => {
                let point = call
                    .get("key")
                    .and_then(Value::as_str)
                    .and_then(|h| hex_bytes(h)?.try_into().ok())
                    .ok_or("name the guest key")?;
                let key = self
                    .renewal_key()
                    .ok_or("this keeper holds no renewal key")?;
                self.count_renewal(roster, caller)?;
                let burned = self.burned_keys(roster);
                let der = super::keeper_signs_guest(
                    roster,
                    me,
                    &key,
                    caller,
                    &point,
                    self.now(),
                    &burned,
                )
                .inspect_err(|_| self.uncount_renewal(caller))?;
                let renewal = roster
                    .member(me)
                    .and_then(|m| m.renewal.clone())
                    .expect("keeper_signs_guest checked it");
                Ok(
                    json!({"authority": STANDARD.encode(&der), "renewal": STANDARD.encode(&renewal)}),
                )
            }
            Some("web-chain") => {
                let inner = self.inner.lock().expect("web");
                let chain = inner.leaf.as_ref().map(|l| &l.chain);
                Ok(json!({
                    "authority": chain.map(|c| STANDARD.encode(&c.authority)),
                    "renewal": chain.and_then(|c| c.renewal.as_ref()).map(|r| STANDARD.encode(r)),
                }))
            }
            _ => Err("no such web call".into()),
        }
    }

    /// Takes a keeper's answer to `web-renew`: kept only when it is usable
    /// for this machine under `roster`.
    pub fn take_renewed(&self, roster: &Roster, me: &KeyId, answer: &Value) -> Result<()> {
        let field = |k: &str| {
            answer
                .get(k)
                .and_then(Value::as_str)
                .and_then(|s| STANDARD.decode(s).ok())
        };
        let chain = Chain {
            authority: field("authority").ok_or("The keeper sent no authority")?,
            renewal: Some(field("renewal").ok_or("The keeper sent no renewal authority")?),
        };
        if super::usable(roster, me, &self.point(), &chain, self.now()).is_none() {
            return Err("The keeper's authority does not serve this machine".into());
        }
        let saved = SavedChain {
            authority: STANDARD.encode(&chain.authority),
            renewal: chain.renewal.as_ref().map(|r| STANDARD.encode(r)),
        };
        std::fs::write(self.dir.join(CHAIN_FILE), serde_json::to_vec(&saved)?)?;
        let mut inner = self.inner.lock().expect("web");
        inner.issued = Some(chain);
        Ok(())
    }

    /// Takes another member's answer to `web-chain`: its authorities are
    /// remembered, so the root step can distrust them if it is removed.
    pub fn take_chain(&self, roster: &Roster, answer: &Value) {
        let Some(web) = &roster.authority.web else {
            return;
        };
        let field = |k: &str| {
            answer
                .get(k)
                .and_then(Value::as_str)
                .and_then(|s| STANDARD.decode(s).ok())
        };
        let mut inner = self.inner.lock().expect("web");
        if let Some(a) = field("authority") {
            let through = field("renewal");
            let parent = through.as_deref().unwrap_or(&web.authority);
            if pki::Info::signed_by(&a, parent)
                && through
                    .as_deref()
                    .is_none_or(|r| pki::Info::signed_by(r, &web.authority))
            {
                inner.seen.insert(a);
                if let Some(r) = through {
                    inner.seen.insert(r);
                }
            }
        }
    }

    /// Which verified member to ask for the chain it serves now, at most
    /// one per look and each at most every six hours.
    pub fn chain_to_ask(&self, verified: &[KeyId]) -> Option<KeyId> {
        let now = self.now();
        let mut inner = self.inner.lock().expect("web");
        let k = verified
            .iter()
            .find(|k| {
                inner
                    .asked_chain
                    .get(*k)
                    .is_none_or(|t| now >= t + CHAIN_AGAIN_MS)
            })
            .copied()?;
        inner.asked_chain.insert(k, now);
        Some(k)
    }

    /// One look at the roster this machine holds. Returns the keeper to
    /// ask for a new machine authority, when one is due.
    pub fn step(
        &self,
        roster: &Roster,
        me: &KeyId,
        proof: &[Vec<u8>],
        verified: &BTreeMap<KeyId, Vec<std::net::IpAddr>>,
        keepers_joined: &[KeyId],
    ) -> Option<KeyId> {
        let now = self.now();
        let Some(web) = roster.authority.web.clone() else {
            self.off();
            return None;
        };
        let suffix = roster.authority.suffix.clone();
        let member = roster.member(me).cloned();
        let mut inner = self.inner.lock().expect("web");
        // Remember every authority the roster carries, for distrust later.
        let before = inner.seen.len();
        let listed: BTreeSet<&Vec<u8>> = roster
            .members
            .iter()
            .flat_map(|m| m.web.iter().chain(m.renewal.iter()).chain(m.guest.iter()))
            .collect();
        for der in &listed {
            inner.seen.insert((*der).clone());
        }
        // Review M5: what is refused now joins the union before `seen` is
        // trimmed, and the trim never forgets what this roster lists, so
        // a removal that drops it from the roster still finds it.
        let seen: Vec<Vec<u8>> = inner.seen.iter().cloned().collect();
        let refused_now = super::distrusted(roster, &seen);
        if settle_refused(&mut inner, roster, &web.root, refused_now, now) {
            let saved = SavedDistrust {
                root: STANDARD.encode(&web.root),
                list: inner.refused.iter().map(|d| STANDARD.encode(d)).collect(),
            };
            if let Err(e) = stage_file(
                &self.dir.join(DISTRUSTED_FILE),
                &serde_json::to_vec(&saved).unwrap_or_default(),
            ) {
                tracing::warn!(error = %e, "Certmesh distrust not saved");
            }
        }
        if inner.seen.len() > MAX_SEEN {
            inner
                .seen
                .retain(|d| pki::Info::read(d).is_ok_and(|i| i.not_after_ms > now));
            let unlisted: Vec<Vec<u8>> = inner
                .seen
                .iter()
                .filter(|d| !listed.contains(d))
                .take(inner.seen.len().saturating_sub(MAX_SEEN))
                .cloned()
                .collect();
            for d in unlisted {
                inner.seen.remove(&d);
            }
        }
        drop(listed);
        if inner.seen.len() != before {
            let list: Vec<String> = inner.seen.iter().map(|d| STANDARD.encode(d)).collect();
            let _ = std::fs::write(
                self.dir.join(SEEN_FILE),
                serde_json::to_vec(&list).unwrap_or_default(),
            );
        }
        // Every step rebuilds the note: each part is said while its cause
        // holds, then dropped. The guest step, which runs after this one,
        // adds its own.
        let mut note = None;
        // Stage the proof for the root step, with what may be distrusted.
        if let Some(stage) = &self.stage {
            let staged = serde_json::to_vec(&json!({
                "proof": proof.iter().map(|f| STANDARD.encode(f)).collect::<Vec<_>>(),
                "seen": inner.seen.iter().map(|d| STANDARD.encode(d)).collect::<Vec<_>>(),
            }))
            .unwrap_or_default();
            if inner.staged.as_ref() != Some(&staged) {
                match stage_file(stage, &staged) {
                    Ok(()) => {
                        inner.staged = Some(staged);
                        self.stage_changes.send_modify(|n| *n += 1);
                    }
                    Err(e) => note = Some(format!("The proof was not staged: {e}")),
                }
            }
        }
        self.root.send_if_modified(|r| {
            let changed = r.as_ref() != Some(&web.root);
            if changed {
                *r = Some(web.root.clone());
            }
            changed
        });
        let distrusted: Vec<Vec<u8>> = inner.refused.iter().cloned().collect();
        self.distrusted.send_if_modified(|d| {
            let changed = **d != distrusted;
            if changed {
                *d = Arc::new(distrusted);
            }
            changed
        });
        let names = MeshNames {
            suffix: Some(suffix.clone()),
            names: super::mesh_names(roster, verified),
        };
        self.names.send_if_modified(|n| {
            let changed = **n != names;
            if changed {
                *n = Arc::new(names.clone());
            }
            changed
        });
        let plan = super::plan(roster);
        let mut status = WebStatus {
            enabled: true,
            suffix: Some(suffix.clone()),
            keepers_renew: plan.keepers_renew,
            files: inner.files.clone(),
            names: names.names.iter().map(|(n, _)| n.clone()).collect(),
            note,
            // The guest issuer's side is looked at by `guest_step`.
            guest_issuer: inner.status.guest_issuer,
            guest_directory: inner.status.guest_directory.clone(),
            guest_chain: inner.status.guest_chain.clone(),
            guest_authority_until_ms: inner.status.guest_authority_until_ms,
            guest_accounts_unrecorded: inner.status.guest_accounts_unrecorded.clone(),
            lan_names: inner.status.lan_names,
            ..WebStatus::default()
        };
        let Some(member) = member else {
            status.deadline = "passed".into();
            add_note(&mut status.note, "This machine is not listed".into());
            inner.status = status;
            drop(inner);
            self.withdraw();
            return None;
        };
        if let Some(failed) = self.replace_if_burned(&mut inner, roster, me) {
            add_note(&mut status.note, failed);
        }
        if let Some(failed) = self.renewal.switch(member.renewal.as_deref()) {
            add_note(&mut status.note, failed);
        }
        status.guest_issuer_waiting = roster
            .members
            .iter()
            .find(|m| {
                m.duties.has(doc::Duties::GUEST_ISSUER)
                    && m.role == Role::Member
                    && m.guest.is_none()
            })
            .map(|m| m.name.clone());
        if plan.keepers_renew {
            status.keepers_waiting = roster
                .members
                .iter()
                .filter(|m| {
                    m.duties.has(doc::Duties::KEEPER)
                        && m.role == Role::Member
                        && m.renewal.is_none()
                })
                .map(|m| m.name.clone())
                .collect();
        }
        let point = self.point();
        status.host = Some(super::host(&member.name, &suffix));
        status.role = Some(
            match member.role {
                Role::Member => "member",
                Role::ClientOnly => "client-only",
            }
            .into(),
        );
        status.renews = member.renewal.is_some()
            && self.renewal_key().and_then(|k| pki::point_of(&k).ok())
                == member
                    .renewal
                    .as_deref()
                    .and_then(|d| pki::Info::read(d).ok()?.point);
        // The chain: the roster's entry, the keeper-signed one, or one this
        // machine signs itself when it is a keeper.
        let mut candidates = Vec::new();
        if let Some(a) = &member.web {
            candidates.push(Chain {
                authority: a.clone(),
                renewal: None,
            });
        }
        if let Some(c) = &inner.issued {
            candidates.push(c.clone());
        }
        let picked =
            super::best(roster, me, &point, &candidates, now).map(|(c, end)| (c.clone(), end));
        let mut ask = None;
        let due = super::wants_renewal(roster, picked.as_ref().map(|(c, _)| c), now);
        if due && status.renews {
            // A keeper renews itself.
            if let Some(key) = self.renewal_key() {
                let names: Vec<String> = Vec::new();
                let burned = Self::burned_in(&inner, roster);
                if let Ok(der) =
                    super::keeper_signs(roster, me, &key, me, &point, &names, now, &burned)
                {
                    let chain = Chain {
                        authority: der,
                        renewal: member.renewal.clone(),
                    };
                    let saved = SavedChain {
                        authority: STANDARD.encode(&chain.authority),
                        renewal: chain.renewal.as_ref().map(|r| STANDARD.encode(r)),
                    };
                    if std::fs::write(
                        self.dir.join(CHAIN_FILE),
                        serde_json::to_vec(&saved).unwrap_or_default(),
                    )
                    .is_ok()
                    {
                        inner.issued = Some(chain);
                    }
                }
            }
        } else if due && now >= inner.last_ask_ms + ASK_AGAIN_MS {
            let others: Vec<&KeyId> = keepers_joined.iter().filter(|k| *k != me).collect();
            if !others.is_empty() {
                inner.last_ask_ms = now;
                ask = Some(*others[(now / ASK_AGAIN_MS) as usize % others.len()]);
            }
        }
        if let Some(c) = &inner.issued
            && !candidates.contains(c)
        {
            candidates.push(c.clone());
        }
        let picked =
            super::best(roster, me, &point, &candidates, now).map(|(c, end)| (c.clone(), end));
        status.deadline = match super::deadline(picked.as_ref().map(|(_, e)| *e), now) {
            Deadline::Clear => "clear",
            Deadline::Warning => "warning",
            Deadline::Passed => "passed",
        }
        .into();
        let Some((chain, end)) = picked else {
            add_note(
                &mut status.note,
                "No usable machine web authority: HTTPS to this machine fails closed until an \
                 approval or a keeper signs one"
                    .into(),
            );
            if let Some(why) = &inner.replaced {
                status.waiting = Some(format!(
                    "{why}. It waits for {} to sign the new key; HTTPS to this machine fails \
                     closed until then",
                    if plan.keepers_renew {
                        "a keeper"
                    } else {
                        "the next approval (this mesh has no keeper that renews)"
                    }
                ));
            }
            inner.status = status;
            drop(inner);
            self.withdraw();
            return ask;
        };
        if inner.replaced.take().is_some() {
            let _ = std::fs::remove_file(self.dir.join(REPLACED_FILE));
        }
        status.chain = Some(
            if chain.renewal.is_some() {
                "keeper"
            } else {
                "approval"
            }
            .into(),
        );
        status.authority_until_ms = pki::Info::read(&chain.authority)
            .ok()
            .map(|i| i.not_after_ms);
        status.deadline_ms = Some(end);
        inner.serving = (member.role == Role::Member).then(|| Serving {
            chain: chain.clone(),
            suffix_authority: web.authority.clone(),
            host: super::host(&member.name, &suffix),
            end_ms: end,
        });
        // This machine's own certificate.
        let renew_at = |l: &Leaf| {
            l.until_ms
                .saturating_sub(super::ms(super::CERTIFICATE_RENEW_BELOW))
        };
        let fresh = inner
            .leaf
            .as_ref()
            .is_some_and(|l| l.chain == chain && now < renew_at(l) && now < end);
        if !fresh {
            let lifetime =
                super::CERTIFICATE.min(std::time::Duration::from_millis(end.saturating_sub(now)));
            let pkcs8 = self.key.lock().expect("key").pkcs8.clone();
            match pki::certificate(
                &chain.authority,
                &pkcs8,
                &super::names(&member, &suffix),
                member.role == Role::ClientOnly,
                now,
                lifetime,
            ) {
                Ok((der, key)) => {
                    inner.leaf = Some(Leaf {
                        chain: chain.clone(),
                        der,
                        key,
                        until_ms: now + lifetime.as_millis() as u64,
                    });
                    inner.revision += 1;
                }
                Err(e) => add_note(&mut status.note, format!("No certificate was issued: {e}")),
            }
        }
        status.certificate_until_ms = inner.leaf.as_ref().map(|l| l.until_ms);
        let leaf_pems = inner.leaf.as_ref().map(|l| {
            let mut chain_pem = pki::pem("CERTIFICATE", &l.chain.authority);
            if let Some(r) = &l.chain.renewal {
                chain_pem.push_str(&pki::pem("CERTIFICATE", r));
            }
            chain_pem.push_str(&pki::pem("CERTIFICATE", &web.authority));
            (
                pki::pem("CERTIFICATE", &l.der),
                chain_pem,
                Zeroizing::new(pki::pem("PRIVATE KEY", &l.key)),
                l.der.clone(),
            )
        });
        let revision = inner.revision;
        // Files with the reload hook.
        if let (Some(files), Some((cert, chain_pem, key, der))) = (&inner.files, &leaf_pems)
            && inner.written.as_ref() != Some(der)
        {
            match write_files(
                files,
                cert,
                chain_pem,
                key,
                &pki::pem("CERTIFICATE", &web.root),
            ) {
                Ok(()) => inner.written = Some(der.clone()),
                Err(e) => add_note(&mut status.note, format!("The files were not written: {e}")),
            }
        }
        inner.status = status;
        drop(inner);
        // Koi's listener: the identity port. Client-only machines serve nothing.
        if let Some((cert, chain_pem, key, _)) = leaf_pems.filter(|_| member.role == Role::Member) {
            let material = TlsIdentityMaterial {
                hostname: super::host(&member.name, &suffix),
                certificate_chain_pem: format!("{cert}{chain_pem}").into(),
                private_key_pem: key.as_str().into(),
                trust_anchor_pem: pki::pem("CERTIFICATE", &web.root).into(),
            };
            self.identity.send_if_modified(|s| {
                let changed = s.material.as_ref() != Some(&material);
                if changed {
                    *s = Arc::new(TlsIdentitySnapshot {
                        revision,
                        material: Some(material.clone()),
                    });
                }
                changed
            });
        }
        let _ = &member;
        ask
    }

    /// The branch's private folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The names the local ACME endpoint issues for (this machine's host
    /// name and the names beneath it), when it can issue now.
    pub fn acme_host(&self) -> Option<String> {
        let inner = self.inner.lock().expect("web");
        let s = inner.serving.as_ref()?;
        (self.now() < s.end_ms).then(|| s.host.clone())
    }

    /// For the local ACME endpoint: a certificate for `names`, each this
    /// machine's host name or a name beneath it, over the key of the
    /// request (DER). Returns the chain as PEM, leaf first. It lasts as
    /// long as the certificates this machine serves itself, never past
    /// the chain's end.
    pub fn acme_issue(&self, names: &[String], request_der: &[u8]) -> Result<String> {
        let now = self.now();
        let inner = self.inner.lock().expect("web");
        let s = inner
            .serving
            .as_ref()
            .filter(|s| now < s.end_ms)
            .ok_or("No usable machine web authority: this machine issues nothing now")?;
        if names.is_empty() || !names.iter().all(|n| is_beneath(n, &s.host)) {
            return Err("A name is not this machine's".into());
        }
        let lifetime = super::CERTIFICATE.min(std::time::Duration::from_millis(
            s.end_ms.saturating_sub(now),
        ));
        let pkcs8 = self.key.lock().expect("key").pkcs8.clone();
        let der = pki::certificate_for_request(
            &s.chain.authority,
            &pkcs8,
            names,
            request_der,
            now,
            lifetime,
        )?;
        let mut out = pki::pem("CERTIFICATE", &der);
        out.push_str(&pki::pem("CERTIFICATE", &s.chain.authority));
        if let Some(r) = &s.chain.renewal {
            out.push_str(&pki::pem("CERTIFICATE", r));
        }
        out.push_str(&pki::pem("CERTIFICATE", &s.suffix_authority));
        Ok(out)
    }

    /// No usable chain: nothing is served with a mesh certificate.
    fn withdraw(&self) {
        self.inner.lock().expect("web").serving = None;
        self.identity.send_if_modified(|s| {
            let changed = s.material.is_some();
            if changed {
                *s = Arc::new(TlsIdentitySnapshot {
                    revision: s.revision + 1,
                    material: None,
                });
            }
            changed
        });
    }

    /// The mesh has no web branch, or this machine left it.
    fn off(&self) {
        self.withdraw();
        self.names.send_if_modified(|n| {
            let changed = n.suffix.is_some() || !n.names.is_empty();
            *n = Arc::new(MeshNames::default());
            changed
        });
        self.root.send_if_modified(|r| r.take().is_some());
        self.distrusted.send_if_modified(|d| {
            let changed = !d.is_empty();
            *d = Arc::new(Vec::new());
            changed
        });
        let mut inner = self.inner.lock().expect("web");
        inner.status = WebStatus {
            deadline: "passed".into(),
            ..WebStatus::default()
        };
        inner.refused.clear();
        inner.refused_root = None;
        inner.refused_checked = true;
        let _ = std::fs::remove_file(self.dir.join(DISTRUSTED_FILE));
    }

    /// Leaving (Phase 6's `leave` calls this): the staged proof is
    /// removed, so the root step removes the web root, the browsers'
    /// policies and the name rule, and nothing is served or answered. The
    /// keys and chains go with the state folder.
    pub fn leave(&self) -> Result<()> {
        self.off();
        if let Some(stage) = &self.stage {
            match std::fs::remove_file(stage) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            self.stage_changes.send_modify(|n| *n += 1);
        }
        let mut inner = self.inner.lock().expect("web");
        inner.staged = None;
        inner.leaf = None;
        inner.issued = None;
        inner.replaced = None;
        inner.guest_issued = None;
        inner.guest_serving = None;
        inner.guest_leaf = None;
        inner.desk = super::guests::Desk::default();
        drop(inner);
        self.renewal.clear();
        self.guest.clear();
        self.guest_identity.send_replace(None);
        for f in [
            CHAIN_FILE,
            SEEN_FILE,
            DISTRUSTED_FILE,
            REPLACED_FILE,
            GUEST_CHAIN_FILE,
            GUEST_ACCOUNTS_FILE,
        ] {
            let _ = std::fs::remove_file(self.dir.join(f));
        }
        // The web key leaves with the mesh: certificates over it stay valid
        // until they expire, so it is replaced rather than kept on disk for
        // a later join.
        let k = pki::generate_key()?;
        koi_crypto::private::write_private(&self.dir.join(KEY_FILE), &k)?;
        let point = pki::point_of(&k)?;
        *self.key.lock().expect("key") = WebKey { pkcs8: k, point };
        Ok(())
    }

    /// The revocation list the roster carries, served to devices that do
    /// not run Koi.
    pub fn revocations(roster: &Roster) -> Option<Vec<u8>> {
        roster.revocations.clone()
    }
}

/// `name` is `host`, or one name beneath it (`*.host` included).
fn is_beneath(name: &str, host: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name == host
        || name
            .strip_suffix(host)
            .and_then(|p| p.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

fn hex_bytes(h: &str) -> Option<Vec<u8>> {
    // ASCII first: a byte index into a multi-byte character panics.
    (h.is_ascii() && h.len().is_multiple_of(2) && h.len() <= 2 * doc::POINT)
        .then(|| {
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok())
                .collect()
        })
        .flatten()
}

#[cfg(test)]
#[test]
fn a_key_with_a_multi_byte_character_is_refused_not_a_panic() {
    // The long fuzz run's crash: a web-renew key of U+4461 then "4".
    assert_eq!(hex_bytes("\u{4461}4"), None);
    assert_eq!(
        hex_bytes(&"ab".repeat(doc::POINT)).map(|b| b.len()),
        Some(doc::POINT)
    );
}

/// Writes the staged file the way the root step reads it: a regular file,
/// replaced whole.
/// Review M5: adds what `roster` refuses now to what this machine
/// distrusts, drops what expired, and starts over under a new web root.
/// What was read from disk is first kept only while it is under this
/// mesh's suffix authority, as [`super::distrusted`] admits it, so the
/// file can name nothing else. Returns whether the union changed.
fn settle_refused(
    inner: &mut Inner,
    roster: &Roster,
    root: &[u8],
    refused_now: Vec<Vec<u8>>,
    now: u64,
) -> bool {
    let mut changed = false;
    if inner.refused_root.as_deref() != Some(root) {
        inner.refused.clear();
        inner.refused_root = Some(root.to_vec());
        inner.refused_checked = true;
        changed = true;
    }
    if !inner.refused_checked {
        let renewals: Vec<Vec<u8>> = inner.refused.iter().chain(&inner.seen).cloned().collect();
        let n = inner.refused.len();
        inner
            .refused
            .retain(|d| super::under_suffix(roster, d, &renewals));
        inner.refused_checked = true;
        changed |= inner.refused.len() != n;
    }
    let n = inner.refused.len();
    inner
        .refused
        .retain(|d| pki::Info::read(d).is_ok_and(|i| i.not_after_ms > now));
    changed |= inner.refused.len() != n;
    for d in refused_now {
        changed |= inner.refused.insert(d);
    }
    changed
}

fn stage_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("staging");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn write_files(files: &Files, cert: &str, chain: &str, key: &str, root: &str) -> Result<()> {
    let dir = Path::new(&files.dir);
    std::fs::create_dir_all(dir)?;
    // Review: each file through persist's stage, a new file under a name
    // no one can guess (never through a link planted at a known one), then
    // renamed over it.
    let put = |name: &str, body: &str| -> std::io::Result<()> {
        koi_common::persist::write_bytes_atomic_with_options(
            &dir.join(name),
            body.as_bytes(),
            koi_common::persist::AtomicWriteOptions::new().with_unix_mode(0o644),
        )
        .map(drop)
    };
    // The key through the one private writer: private before a byte of it
    // is written. On Windows the folder's inherited list applied before, so
    // under ProgramData every local user could read it.
    koi_crypto::private::write_private(&dir.join("key.pem"), key.as_bytes())?;
    put("cert.pem", cert)?;
    put("chain.pem", chain)?;
    put("fullchain.pem", &format!("{cert}{chain}"))?;
    put("root.pem", root)?;
    if let Some(cmd) = files.reload.as_deref().filter(|c| !c.trim().is_empty()) {
        let cmd = cmd.to_owned();
        std::thread::spawn(move || {
            #[cfg(unix)]
            let ran = std::process::Command::new("sh")
                .arg("-c")
                .arg(&cmd)
                .status();
            #[cfg(not(unix))]
            let ran = std::process::Command::new("cmd")
                .arg("/C")
                .arg(&cmd)
                .status();
            match ran {
                Ok(s) if s.success() => tracing::info!("Certmesh web files reload hook ran"),
                Ok(s) => tracing::warn!(status = %s, "Certmesh web files reload hook failed"),
                Err(e) => tracing::warn!(%e, "Certmesh web files reload hook did not start"),
            }
        });
    }
    Ok(())
}

/// The key file another local account could read on Windows (found by
/// reading `write_files`; the inherited list was all it had).
#[cfg(test)]
#[test]
fn the_files_key_is_private_to_koi() {
    let dir = std::env::temp_dir().join(format!("koi-web-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let files = Files {
        dir: dir.display().to_string(),
        reload: None,
    };
    write_files(&files, "cert", "chain", "test key, not a key", "root").expect("write");
    koi_crypto::private::check_private(&[&dir.join("key.pem")]).expect("key.pem is private");
    assert_eq!(
        std::fs::read_to_string(dir.join("fullchain.pem")).unwrap(),
        "certchain"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
