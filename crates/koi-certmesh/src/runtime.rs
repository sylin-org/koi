//! Certmesh in the daemon (plan Phase 2, brief B2): the one owner of this
//! machine's [`Node`], the status and events the daemon publishes, the
//! advertisement it asks Koi's mDNS to hold and what that mDNS hears.
//!
//! The machine is idle until it is given its mesh. At start it opens its
//! machine only when its journal holds a pin; otherwise nothing listens on
//! the peer port. A mesh is founded here (Phase 3, `operator`) through the
//! local authority socket (`crate::authority`), which is also the only place
//! a change is approved. A machine joins with a join string, also through
//! the local authority (Phase 4). The provisional local surface in
//! [`crate::http`] still gives a daemon a pin and a roster the way Gate 2
//! did: the Gate 2 daemon tests build their rosters by hand and need it.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use koi_common::integration::{MdnsAdvertisement, MdnsAdvertiser, MdnsSnapshot};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, watch},
    task::JoinHandle,
};
use zeroize::Zeroizing;

use crate::{
    Result,
    attention::{AttentionItem, Suggestion},
    chain::{Freshness, Outcome},
    document::{self as doc, Hash},
    journal::Journal,
    link::{Refusal, State},
    links::Clock,
    machine::MachineState,
    mdns_tag,
    node::{self, Node, Settings},
};

mod operator;
mod recovering;
pub use operator::{
    Admit, AdmitWaiting, ChangeRequest, DutyChange, Expect, GuestChange, Protection, RoleChange,
    Verify, WindowChange,
};
pub use recovering::{RecoveryKeyStatus, RecoveryStatus};

/// How often status, the advertisement and what mDNS heard are looked at
/// again when nothing else woke the observer: presence bits and the UTC day
/// change without an event of their own.
const LOOK_AGAIN: Duration = Duration::from_secs(2);

/// What the daemon says about this machine's Certmesh. Provisional: it is
/// replaced when Phase 3 brings founding and joining.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CertmeshStatus {
    /// `outside`, `asking`, `cut-off` or `member`.
    pub state: String,
    /// The state's reason in plain words.
    pub state_reason: String,
    /// This machine's key id (hex), once it was given its mesh. The key
    /// itself never leaves the machine.
    pub key: Option<String>,
    pub pin: Option<String>,
    /// The held roster's hash, epoch and number.
    pub roster: Option<String>,
    pub epoch: Option<u64>,
    pub number: Option<u64>,
    /// `fresh`, `unbounded`, `stale` or `clock-refused`.
    pub freshness: Option<String>,
    pub freshness_reason: Option<String>,
    pub listed: usize,
    pub removed: usize,
    pub keeper: bool,
    /// The peer port's address, while the machine runs.
    pub listener: Option<String>,
    /// The instance name advertised over mDNS today, while listed.
    pub advertised: Option<String>,
    /// Why the last save of an adopted state failed, until one succeeds.
    pub save_failed: Option<String>,
    pub links: Vec<LinkStatus>,
    pub verified: Vec<PeerStatus>,
    /// Phase 3. The account the Koi service runs as (D1), which holds the
    /// local authority and opens the operator key.
    pub account: String,
    /// What a flaw in Koi would reach when its account is the system's
    /// (Local System, root: row 0.10's fallback), in plain words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<String>,
    /// Whether this machine holds an operator key and can approve.
    pub operator_key: bool,
    /// Whether approvals here need a code from an authenticator.
    pub code_required: bool,
    /// `automatic` or `manual`, as the held roster carries it.
    pub mode: Option<String>,
    /// The security key that must co-sign every change, by its FIDO
    /// application, when the mesh names one. Untested on hardware.
    pub cosigner: Option<String>,
    /// What protects the mesh and what can take it over, in plain words.
    pub protection: Protection,
    /// Phase 4. The join window the held roster opens, while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowStatus>,
    /// The requests this keeper holds in the open window, read-only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting: Vec<WaitingStatus>,
    /// While this machine asks to join: what its operator may check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joining: Option<JoiningStatus>,
    /// Phase 5. Everything here that wants a decision. Empty means healthy.
    #[serde(default)]
    pub attention: Vec<AttentionItem>,
    /// Phase 7. The web branch on this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<crate::web::branch::WebStatus>,
}

/// The keepers the held roster names, and the members suggested for the
/// duty from how long their links have stayed Joined here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DutiesStatus {
    pub keepers: Vec<KeeperStatus>,
    /// Members without the duty, most connected first. A suggestion only:
    /// a duty changes with an approved roster and nothing else.
    pub suggestions: Vec<Suggestion>,
}

/// One keeper, as this machine sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KeeperStatus {
    pub name: String,
    pub key: String,
    /// This machine is the keeper.
    pub this_machine: bool,
    /// Its link is Joined now.
    pub joined: bool,
    pub joined_for_ms: Option<u64>,
}

/// A join window, as the held roster carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct WindowStatus {
    pub deadline_ms: u64,
    /// The most requests a keeper holds in it.
    pub cap: u16,
    /// Whether it admits on name and address, the weakest evidence.
    pub name_address: bool,
}

/// One request a keeper holds, and what it saw of the asker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct WaitingStatus {
    pub name: String,
    pub key: String,
    /// The address the request came from.
    pub from: String,
    /// Whether the newcomer's own peer port answered with the request's key.
    pub port_answers: bool,
    /// The request fingerprint, as the installer's tool shows it.
    pub fingerprint: String,
    /// Whether an invite tags the request.
    pub invite: bool,
    pub received_ms: u64,
}

/// What a machine that asks to join shows its operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct JoiningStatus {
    pub name: String,
    /// The four words an operator may type instead of a fingerprint.
    pub phrase: String,
    pub fingerprint: String,
    pub invite: bool,
    /// The addresses it asks at.
    pub asking: Vec<String>,
}

/// What a Koi that is not the machine-wide service says about Certmesh, in
/// its status, on `/v1/certmesh/status` and on the UI screen.
pub const NEEDS_MACHINE_INSTALL: &str = "Certmesh runs only in Koi installed for the whole \
    machine. To use it here, run `koi install` as an administrator.";

/// What Certmesh says on a system outside the support matrix (Windows and
/// Linux), where no Koi account starts it.
pub const NOT_SUPPORTED_HERE: &str = "Certmesh is not supported on this platform yet: it runs \
    on Windows and Linux.";

/// Why Certmesh is held back in this Koi.
fn held_back_reason() -> &'static str {
    if cfg!(any(windows, target_os = "linux")) {
        NEEDS_MACHINE_INSTALL
    } else {
        NOT_SUPPORTED_HERE
    }
}

impl CertmeshStatus {
    fn held_back(account: String) -> Self {
        Self {
            state: MachineState::Outside.word().into(),
            state_reason: held_back_reason().into(),
            account,
            protection: Protection {
                protects: vec![held_back_reason().into()],
                can_take_over: Vec::new(),
            },
            ..Self::default()
        }
    }

    fn idle() -> Self {
        Self {
            state: MachineState::Outside.word().into(),
            state_reason: "Not a member: this machine has not been given a mesh".into(),
            protection: Protection::outside(),
            ..Self::default()
        }
    }

    pub fn is_member(&self) -> bool {
        self.state == MachineState::Member.word()
    }
}

/// One link to a listed key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LinkStatus {
    pub key: String,
    /// The name the roster gives the key.
    pub name: Option<String>,
    /// `idle`, `calling`, `joined` or `refused`, as the link table names them.
    pub state: String,
    /// `by-peer`, `by-this` or `no-common-version` while refused.
    pub refusal: Option<String>,
    pub address: Option<String>,
    pub proven: bool,
    /// Presence: the link is Joined and hears the peer, and the roster hash
    /// the peer last said it holds.
    pub present: bool,
    pub peer_holds: Option<String>,
    /// This side's `answered` bit: whether its own last call to the peer
    /// got an answer (P9). False means the peer cannot be called from here.
    pub answered: bool,
    /// The peer's `answered` bit, while Joined. False means this machine
    /// cannot be called from there.
    pub peer_answered: Option<bool>,
    pub no_answer: bool,
    pub unreachable: bool,
    pub joined_for_ms: Option<u64>,
}

/// A verified peer: its link is Joined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PeerStatus {
    pub key: String,
    pub name: String,
    pub keeper: bool,
}

/// Events the daemon forwards to `/v1/events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertmeshEvent {
    /// The verified peers changed: a link joined or ended, or a roster
    /// change removed a peer. Carries the whole new set.
    PeersChanged { peers: Vec<PeerStatus> },
}

/// What an offer did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OfferAnswer {
    /// `adopted` or `ignored`.
    pub outcome: String,
    pub roster: Option<String>,
    pub number: Option<u64>,
    pub removed: Vec<String>,
}

fn freshness_word(f: Freshness) -> &'static str {
    match f {
        Freshness::Fresh { .. } => "fresh",
        Freshness::Unbounded => "unbounded",
        Freshness::Stale { .. } => "stale",
        Freshness::ClockRefused(_) => "clock-refused",
    }
}

fn refusal_word(r: Refusal) -> &'static str {
    match r {
        Refusal::ByPeer => "by-peer",
        Refusal::ByThis => "by-this",
        Refusal::NoCommonVersion => "no-common-version",
    }
}

fn state_word(s: State) -> &'static str {
    s.word()
}

pub(crate) fn parse_pin(s: &str) -> Result<Hash> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("A pin is 64 hex digits".into());
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| "A pin is 64 hex digits")?;
        out[i] = u8::from_str_radix(text, 16).map_err(|_| "A pin is 64 hex digits")?;
    }
    Ok(out)
}

/// The machine's status as the daemon reports it.
fn status_of(node: &Node) -> CertmeshStatus {
    let s = node.status();
    let names: BTreeMap<_, _> = node
        .links()
        .map(|l| {
            l.trust
                .held()
                .current()
                .roster
                .members
                .iter()
                .map(|m| (m.key, m.name.clone()))
                .collect()
        })
        .unwrap_or_default();
    let links = node
        .links()
        .map(|l| {
            l.links()
                .into_iter()
                .map(|(k, v)| LinkStatus {
                    key: doc::hex(&k),
                    name: names.get(&k).cloned(),
                    state: state_word(v.state).into(),
                    refusal: v.refusal.map(|r| refusal_word(r).into()),
                    address: v.address.map(|a| a.to_string()),
                    proven: v.proven,
                    present: v.state == State::Joined && v.holds.is_some(),
                    peer_holds: v.holds.map(|h| doc::hex(&h)),
                    answered: !v.one_way,
                    peer_answered: v.peer_answered,
                    no_answer: v.no_answer,
                    unreachable: v.unreachable,
                    joined_for_ms: v.joined_for.map(|d| d.as_millis() as u64),
                })
                .collect()
        })
        .unwrap_or_default();
    CertmeshStatus {
        state: s.state.word().into(),
        state_reason: s.state_reason,
        key: Some(doc::hex(&s.key)),
        pin: s.pin.map(|p| doc::hex(&p)),
        roster: s.roster.map(|r| doc::hex(&r)),
        epoch: s.epoch,
        number: s.number,
        freshness: s.freshness.map(|f| freshness_word(f).into()),
        freshness_reason: Some(s.reason),
        listed: s.listed,
        removed: s.removed,
        keeper: s.keeper,
        listener: Some(s.listener.to_string()),
        advertised: node.advertisement(),
        save_failed: s.save_failed,
        links,
        verified: peers_of(&s.verified),
        account: String::new(),
        reach: None,
        operator_key: false,
        code_required: node.code_required(),
        mode: node
            .links()
            .map(|l| match l.trust.held().current().roster.mode {
                doc::Mode::Automatic => "automatic".to_owned(),
                doc::Mode::Manual => "manual".to_owned(),
            }),
        window: node.links().and_then(|l| {
            l.trust
                .held()
                .current()
                .roster
                .join
                .filter(|w| w.deadline_ms > node.now())
                .map(|w| WindowStatus {
                    deadline_ms: w.deadline_ms,
                    cap: w.cap,
                    name_address: w.name_address,
                })
        }),
        waiting: node
            .links()
            .map(|l| {
                let deadline = l.trust.held().current().roster.join.map(|w| w.deadline_ms);
                l.desk()
                    .list(deadline)
                    .into_iter()
                    .map(|w| WaitingStatus {
                        name: w.request.request.name.clone(),
                        key: doc::hex(&w.request.request.key.id()),
                        from: w.from.to_string(),
                        port_answers: w.answers,
                        fingerprint: crate::words::fingerprint(&w.request.body),
                        invite: w.request.tag.is_some(),
                        received_ms: w.received_ms,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        joining: s.joining.as_ref().map(|j| JoiningStatus {
            name: j.name.clone(),
            phrase: j.phrase.clone(),
            fingerprint: j.fingerprint.clone(),
            invite: j.invite,
            asking: j.asking.clone(),
        }),
        cosigner: node.links().and_then(|l| {
            l.trust.held().proof.starters.last().and_then(|a| {
                a.roster
                    .authority
                    .cosigner
                    .as_ref()
                    .map(|c| c.application.clone())
            })
        }),
        protection: Protection::default(),
        attention: node.attention(),
        web: None,
    }
}

fn peers_of(peers: &[node::Peer]) -> Vec<PeerStatus> {
    peers
        .iter()
        .map(|p| PeerStatus {
            key: doc::hex(&p.key),
            name: p.name.clone(),
            keeper: p.keeper,
        })
        .collect()
}

/// A running machine and the task serving its peer port.
struct Running {
    node: Arc<Node>,
    task: JoinHandle<()>,
}

pub struct CertmeshRuntime {
    /// Not the machine-wide service (ADR-048 D1): no state folder, no
    /// machine key, no peer port, no local authority, no advertisement.
    held_back: bool,
    dir: PathBuf,
    /// Where sealed secrets are written, one file per label
    /// (`koi_crypto::private::seal_as`).
    sealed: PathBuf,
    /// Secrets made in this run, held until the service restarts and the
    /// operating system opens them from `sealed` instead. On Linux the
    /// operator's command line seals them as root.
    made: Mutex<BTreeMap<&'static str, Zeroizing<Vec<u8>>>>,
    listen: SocketAddr,
    /// The account this service runs as, read once.
    account: String,
    approvals: Mutex<operator::Approvals>,
    /// Changes through the local authority wait for one another here;
    /// reads do not.
    changing: Mutex<()>,
    authority: Mutex<Option<crate::authority::Authority>>,
    /// Why the local authority did not open, when it did not. Certmesh runs
    /// on; founding and approval wait, and status says why.
    authority_fault: Mutex<Option<String>>,
    clock: Clock,
    /// One opening at a time.
    opening: tokio::sync::Mutex<()>,
    running: Mutex<Option<Running>>,
    node: watch::Sender<Option<Arc<Node>>>,
    status: watch::Sender<Arc<CertmeshStatus>>,
    events: broadcast::Sender<CertmeshEvent>,
    advert: watch::Sender<Option<Arc<MdnsAdvertisement>>>,
    mdns: Option<Arc<dyn MdnsSnapshot>>,
    observer: Mutex<Option<JoinHandle<()>>>,
    /// Phase 7: the web branch, made with the runtime (not when held back).
    web: Option<Arc<crate::web::branch::Branch>>,
}

impl CertmeshRuntime {
    /// Opens Certmesh in its state folder `dir`, with sealed secrets in
    /// `sealed`. The machine starts now when the folder holds a pin, and
    /// stays idle otherwise. `listen` is the peer port's address. `mdns` is
    /// Koi's own mDNS discovery, when it runs. The local authority socket
    /// opens at `authority` (`koi_crypto::private::authority_socket`); if it
    /// cannot, Certmesh runs on and status says founding and approval wait.
    pub async fn open(
        dir: PathBuf,
        sealed: PathBuf,
        authority: PathBuf,
        listen: SocketAddr,
        mdns: Option<Arc<dyn MdnsSnapshot>>,
    ) -> Result<Arc<Self>> {
        koi_crypto::private::private_state_folder(&dir)?;
        koi_crypto::private::private_folder(&sealed)?;
        let clock = node::wall_clock();
        let web =
            crate::web::branch::Branch::open(dir.join("web"), web_stage(&dir), clock.clone())?;
        let runtime = Arc::new(Self {
            held_back: false,
            dir,
            sealed,
            made: Mutex::new(BTreeMap::new()),
            listen,
            account: koi_crypto::private::account(),
            approvals: Mutex::new(operator::Approvals::default()),
            changing: Mutex::new(()),
            authority: Mutex::new(None),
            authority_fault: Mutex::new(None),
            clock,
            opening: tokio::sync::Mutex::new(()),
            running: Mutex::new(None),
            node: watch::channel(None).0,
            status: watch::channel(Arc::new(CertmeshStatus::idle())).0,
            events: broadcast::channel(64).0,
            advert: watch::channel(None).0,
            mdns,
            observer: Mutex::new(None),
            web: Some(web),
        });
        if Journal::holds_pin(&runtime.dir)? {
            runtime.start(None, Vec::new()).await?;
        }
        match crate::authority::Authority::open(
            &authority,
            operator::handler(Arc::downgrade(&runtime), tokio::runtime::Handle::current()),
        ) {
            Ok(authority) => *runtime.authority.lock().expect("authority") = Some(authority),
            Err(error) => {
                tracing::error!(%error, "Certmesh local authority did not open");
                *runtime.authority_fault.lock().expect("authority") = Some(error.to_string());
            }
        }
        let task = tokio::spawn(observe(Arc::downgrade(&runtime)));
        *runtime.observer.lock().expect("observer") = Some(task);
        runtime.refresh(&mut Observed::default());
        Ok(runtime)
    }

    /// Certmesh in a Koi that is not the machine-wide service: it touches
    /// nothing on disk or on the network, and its status says that Certmesh
    /// needs Koi installed for the whole machine, or, outside Windows and
    /// Linux, that this platform is not supported yet.
    pub fn held_back() -> Arc<Self> {
        let account = koi_crypto::private::account();
        Arc::new(Self {
            held_back: true,
            dir: PathBuf::new(),
            sealed: PathBuf::new(),
            made: Mutex::new(BTreeMap::new()),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            status: watch::channel(Arc::new(CertmeshStatus::held_back(account.clone()))).0,
            account,
            approvals: Mutex::new(operator::Approvals::default()),
            changing: Mutex::new(()),
            authority: Mutex::new(None),
            authority_fault: Mutex::new(None),
            clock: node::wall_clock(),
            opening: tokio::sync::Mutex::new(()),
            running: Mutex::new(None),
            node: watch::channel(None).0,
            events: broadcast::channel(1).0,
            advert: watch::channel(None).0,
            mdns: None,
            observer: Mutex::new(None),
            web: None,
        })
    }

    fn current(&self) -> Option<Arc<Node>> {
        self.node.borrow().clone()
    }

    async fn start(&self, pin: Option<Hash>, hints: Vec<SocketAddr>) -> Result<Arc<Node>> {
        let node = self.open_node(pin, hints).await?;
        self.serve(node.clone());
        Ok(node)
    }

    /// Opens the machine and binds its peer port, without serving it yet.
    async fn open_node(&self, pin: Option<Hash>, hints: Vec<SocketAddr>) -> Result<Arc<Node>> {
        if self.held_back {
            return Err(held_back_reason().into());
        }
        let node = Node::open(
            self.dir.clone(),
            Settings {
                listen: self.listen,
                hints,
                pin,
            },
            self.clock.clone(),
        )
        .await?;
        if let Some(web) = &self.web {
            node.set_web(web.clone());
        }
        Ok(node)
    }

    /// The web branch, for the composition's ports (Koi's listener, local
    /// names, the trust store) and for leaving.
    pub fn web(&self) -> Option<&Arc<crate::web::branch::Branch>> {
        self.web.as_ref()
    }

    /// The revocation list the held roster carries (DER).
    pub fn web_revocations(&self) -> Option<Vec<u8>> {
        let node = self.current()?;
        let links = node.links()?;
        let roster = links.trust.held().current().roster.clone();
        crate::web::branch::Branch::revocations(&roster)
    }

    /// One look at the web branch, and the calls it wants made: a keeper
    /// asked for a new machine authority, and a member asked for the chain
    /// it serves.
    fn web_step(&self, node: &Arc<Node>) {
        let (Some(web), Some(links)) = (&self.web, node.links()) else {
            return;
        };
        let held = links.trust.held();
        let roster = held.current().roster.clone();
        let proof: Vec<Vec<u8>> = held.proof.frames().iter().map(|f| f.to_vec()).collect();
        drop(held);
        let me = node.key();
        let views = links.links();
        let mut verified: BTreeMap<doc::KeyId, Vec<std::net::IpAddr>> = links
            .verified()
            .into_iter()
            .filter_map(|k| Some((k, vec![views.get(&k)?.address?.ip()])))
            .collect();
        // This machine's own address, for the names it answers about
        // itself (the guest issuer's role name, Phase 8). Choosing it sends
        // nothing.
        if let Ok(own) = operator::reachable(node.address(), None) {
            verified.entry(me).or_insert_with(|| vec![own.ip()]);
        }
        let keepers: Vec<doc::KeyId> = roster
            .keepers()
            .map(|m| m.key)
            .filter(|k| views.get(k).is_some_and(|v| v.state == State::Joined))
            .collect();
        let ask = web.step(&roster, &me, &proof, &verified, &keepers);
        // A guest issuer that is itself a keeper renews its own guest
        // authority first.
        let guest_keepers: Vec<doc::KeyId> = roster
            .member(&me)
            .filter(|m| m.duties.has(doc::Duties::KEEPER) && m.renewal.is_some())
            .map(|_| me)
            .into_iter()
            .chain(keepers.iter().copied())
            .take(
                if roster
                    .member(&me)
                    .is_some_and(|m| m.duties.has(doc::Duties::KEEPER) && m.renewal.is_some())
                {
                    1
                } else {
                    usize::MAX
                },
            )
            .collect();
        let ask_guest = web.guest_step(&roster, &me, &guest_keepers);
        let others: Vec<doc::KeyId> = verified.keys().copied().filter(|k| *k != me).collect();
        let chain_of = web.chain_to_ask(&others);
        let guest_call = ask_guest.and_then(|k| {
            let point = web.guest_point().ok()?;
            Some((
                k,
                serde_json::json!({"op": "web-guest-renew", "key": doc::hex(&point)}),
            ))
        });
        for (peer, call) in ask
            .map(|k| {
                (
                    k,
                    serde_json::json!({"op": "web-renew", "key": doc::hex(&web.point())}),
                )
            })
            .into_iter()
            .chain(guest_call)
            .chain(chain_of.map(|k| (k, serde_json::json!({"op": "web-chain"}))))
        {
            let (web, links, roster) = (web.clone(), links.clone(), roster.clone());
            tokio::spawn(async move {
                if peer == me && call["op"] == "web-guest-renew" {
                    // A keeper that is also the guest issuer signs for itself.
                    let answer = web.answer(&roster, &me, &me, &call);
                    match answer.map_err(|e| e.to_string()).and_then(|a| {
                        web.take_guest_renewed(&roster, &me, &a)
                            .map_err(|e| e.to_string())
                    }) {
                        Ok(()) => tracing::info!("Certmesh guest authority renewed by this keeper"),
                        Err(error) => {
                            tracing::warn!(%error, "Certmesh guest authority not renewed")
                        }
                    }
                    return;
                }
                let renew = call["op"] == "web-renew";
                let guest_renew = call["op"] == "web-guest-renew";
                let answer = match links
                    .call(peer, serde_json::to_vec(&call).unwrap_or_default())
                    .await
                {
                    Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes).ok(),
                    Err(error) => {
                        tracing::debug!(%error, "Certmesh web call got no answer");
                        None
                    }
                };
                let Some(answer) = answer else { return };
                let Some(value) = answer.get("answer") else {
                    tracing::info!(refused = %answer["error"], "Certmesh web call refused");
                    return;
                };
                if guest_renew {
                    match web.take_guest_renewed(&roster, &me, value) {
                        Ok(()) => tracing::info!("Certmesh guest authority renewed by a keeper"),
                        Err(error) => {
                            tracing::warn!(%error, "Certmesh keeper's guest authority refused")
                        }
                    }
                } else if renew {
                    match web.take_renewed(&roster, &me, value) {
                        Ok(()) => {
                            tracing::info!("Certmesh machine web authority renewed by a keeper")
                        }
                        Err(error) => tracing::warn!(%error, "Certmesh keeper's authority refused"),
                    }
                } else {
                    web.take_chain(&roster, value);
                }
            });
        }
    }

    /// Serves an opened machine's peer port and makes it the current one.
    fn serve(&self, node: Arc<Node>) {
        let serving = node.clone();
        let task = tokio::spawn(async move {
            if let Err(error) = serving.run().await {
                tracing::warn!(%error, "Certmesh peer port stopped");
            }
        });
        tracing::info!(listener = %node.address(), "Certmesh machine running");
        *self.running.lock().expect("running") = Some(Running {
            node: node.clone(),
            task,
        });
        self.node.send_replace(Some(node));
    }

    /// Gives this machine the pin of its mesh and addresses to call that
    /// have no key yet, for the hand-built daemon tests and lab kits;
    /// machines join with `join`. Reached only from local administration on
    /// the local authority socket (`pin`): a machine given a pin follows that
    /// mesh, so no token may give one. The first time opens the machine and
    /// its peer port; later the same pin only adds addresses, and another pin
    /// is refused.
    pub async fn give_pin(&self, pin: &str, hints: &[String]) -> Result<CertmeshStatus> {
        let pin = parse_pin(pin)?;
        let hints = hints
            .iter()
            .map(|h| {
                h.parse::<SocketAddr>()
                    .map_err(|_| format!("Not an address and port: {h}"))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let _turn = self.opening.lock().await;
        let node = match self.current() {
            Some(node) => {
                if node.status().pin != Some(pin) {
                    return Err(
                        "A different pin is already held; a machine belongs to one mesh".into(),
                    );
                }
                for h in hints {
                    node.hint(h);
                }
                node
            }
            None => self.start(Some(pin), hints).await?,
        };
        Ok(status_of(&node))
    }

    /// Offers a hand-built proof, the pinned first roster first, and stamps,
    /// in base64, for the hand-built daemon tests. A roster is accepted on
    /// its signatures alone. Reached only from local administration on the
    /// local authority socket (`offer`).
    pub async fn offer(&self, proof: &[String], stamps: &[String]) -> Result<OfferAnswer> {
        let node = self
            .current()
            .ok_or("Not a member: give this machine its pin first")?;
        let decode = |list: &[String]| -> Result<Vec<Vec<u8>>> {
            list.iter()
                .map(|f| STANDARD.decode(f.trim()).map_err(Into::into))
                .collect()
        };
        let outcome = node.offer(&decode(proof)?, &decode(stamps)?).await?;
        let s = node.status();
        Ok(match outcome {
            Outcome::Adopted { removed, .. } => OfferAnswer {
                outcome: "adopted".into(),
                roster: s.roster.map(|r| doc::hex(&r)),
                number: s.number,
                removed: removed.iter().map(|k| doc::hex(k)).collect(),
            },
            Outcome::Ignored => OfferAnswer {
                outcome: "ignored".into(),
                roster: s.roster.map(|r| doc::hex(&r)),
                number: s.number,
                removed: Vec::new(),
            },
        })
    }

    /// The machine's status now, computed when asked.
    pub fn status(&self) -> CertmeshStatus {
        let mut status = match self.current() {
            Some(node) => status_of(&node),
            None => CertmeshStatus::idle(),
        };
        self.describe(&mut status);
        status
    }

    /// The attention list now, as status carries it.
    pub fn attention(&self) -> Vec<AttentionItem> {
        self.status().attention
    }

    /// The keepers and the suggestions for the duty.
    pub fn duties(&self) -> DutiesStatus {
        let Some(node) = self.current() else {
            return DutiesStatus::default();
        };
        let Some(links) = node.links() else {
            return DutiesStatus::default();
        };
        let held = links.trust.held();
        let views = links.links();
        let me = node.key();
        let keepers = held
            .current()
            .roster
            .members
            .iter()
            .filter(|m| m.duties.has(doc::Duties::KEEPER))
            .map(|m| {
                let view = views.get(&m.key);
                KeeperStatus {
                    name: m.name.clone(),
                    key: doc::hex(&m.key),
                    this_machine: m.key == me,
                    joined: view.is_some_and(|v| v.state == State::Joined),
                    joined_for_ms: view
                        .and_then(|v| v.joined_for)
                        .map(|d| d.as_millis() as u64),
                }
            })
            .collect();
        DutiesStatus {
            keepers,
            suggestions: crate::attention::suggest(&links),
        }
    }

    /// The grants this machine made to members.
    pub fn grants(&self) -> Vec<crate::grants::Grant> {
        self.current().map(|n| n.grants()).unwrap_or_default()
    }

    /// The verified peers now: the Joined links.
    pub fn verified(&self) -> Vec<PeerStatus> {
        self.current()
            .map(|n| peers_of(&n.verified()))
            .unwrap_or_default()
    }

    /// The status the observer last published, and every change to it.
    pub fn watch_status(&self) -> watch::Receiver<Arc<CertmeshStatus>> {
        self.status.subscribe()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CertmeshEvent> {
        self.events.subscribe()
    }

    /// Stops the machine: its links and peer port end, and the
    /// advertisement is withdrawn. What it holds stays saved.
    pub async fn shutdown(&self) {
        if let Some(task) = self.observer.lock().expect("observer").take() {
            task.abort();
        }
        drop(self.authority.lock().expect("authority").take());
        self.advert.send_replace(None);
        let running = self.running.lock().expect("running").take();
        if let Some(Running { node, task }) = running {
            node.stop();
            let _ = task.await;
        }
        self.node.send_replace(None);
    }

    /// One look: status, events, the advertisement and what mDNS heard.
    fn refresh(&self, seen: &mut Observed) {
        let node = self.current();
        if let Some(n) = &node {
            self.web_step(n);
        }
        let status = Arc::new({
            let mut status = match &node {
                Some(n) => status_of(n),
                None => CertmeshStatus::idle(),
            };
            self.describe(&mut status);
            status
        });
        if seen.peers.as_ref() != Some(&status.verified) {
            if seen.peers.is_some() || !status.verified.is_empty() {
                let _ = self.events.send(CertmeshEvent::PeersChanged {
                    peers: status.verified.clone(),
                });
            }
            seen.peers = Some(status.verified.clone());
        }
        let wish = node.as_ref().and_then(|n| {
            n.advertisement().map(|instance| {
                Arc::new(MdnsAdvertisement {
                    instance,
                    service_type: mdns_tag::SERVICE_TYPE.into(),
                    port: n.address().port(),
                    txt: Default::default(),
                })
            })
        });
        self.advert.send_if_modified(|current| {
            let changed = *current != wish;
            if changed {
                current.clone_from(&wish);
            }
            changed
        });
        if let (Some(node), Some(mdns)) = (&node, &self.mdns) {
            let snapshot = mdns.snapshot();
            let key = (
                snapshot.revision,
                status.roster.clone(),
                mdns_tag::day((self.clock)()),
            );
            if seen.heard.as_ref() != Some(&key) {
                let found: Vec<(String, SocketAddr)> = snapshot
                    .records
                    .iter()
                    .filter(|r| {
                        r.service_type
                            .trim_end_matches('.')
                            .trim_end_matches(".local")
                            == mdns_tag::SERVICE_TYPE
                    })
                    .filter_map(|r| {
                        let ip = r.ip.as_deref()?.parse().ok()?;
                        Some((r.name.clone(), SocketAddr::new(ip, r.port?)))
                    })
                    .collect();
                let told = node.heard(&found);
                if told > 0 {
                    tracing::debug!(told, "Certmesh addresses heard over mDNS");
                }
                seen.heard = Some(key);
            }
        }
        self.status.send_if_modified(|current| {
            let changed = **current != *status;
            if changed {
                *current = status.clone();
            }
            changed
        });
    }
}

impl MdnsAdvertiser for CertmeshRuntime {
    fn watch_advertisement(&self) -> watch::Receiver<Option<Arc<MdnsAdvertisement>>> {
        self.advert.subscribe()
    }
}

#[derive(Default)]
struct Observed {
    peers: Option<Vec<PeerStatus>>,
    heard: Option<(u64, Option<String>, u32)>,
}

/// Looks again whenever the machine, its verified peers or mDNS discovery
/// change, and at least every [`LOOK_AGAIN`].
async fn observe(runtime: Weak<CertmeshRuntime>) {
    let mut seen = Observed::default();
    let (mut nodes, mut discovery) = match runtime.upgrade() {
        Some(r) => (
            r.node.subscribe(),
            r.mdns.as_ref().map(|m| m.watch_snapshot()),
        ),
        None => return,
    };
    loop {
        let follow = nodes.borrow_and_update().as_ref().map(|n| n.follow());
        {
            let Some(r) = runtime.upgrade() else { return };
            r.refresh(&mut seen);
        }
        let mut follow = follow;
        tokio::select! {
            changed = nodes.changed() => if changed.is_err() { return },
            _ = async {
                match follow.as_mut() {
                    Some(f) => { let _ = f.changed().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                match discovery.as_mut() {
                    Some(d) => { if d.changed().await.is_err() { std::future::pending::<()>().await } }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = tokio::time::sleep(LOOK_AGAIN) => {}
        }
    }
}

/// Where the web branch stages the proof for the root step: beside the
/// data folder that holds `state/certmesh` (`/var/lib/koi/web-root.proof`
/// for the machine service on Linux). Windows installs the web root from
/// the service itself, through the trust domain.
fn web_stage(dir: &std::path::Path) -> Option<PathBuf> {
    if cfg!(unix) {
        dir.parent()
            .and_then(std::path::Path::parent)
            .map(|p| p.join("web-root.proof"))
    } else {
        None
    }
}
