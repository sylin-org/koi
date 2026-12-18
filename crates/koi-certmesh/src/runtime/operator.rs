//! Founding and the one approval path in the service (plan Phase 3):
//! preview, confirm, sign with the operator key, deliver, report.
//!
//! Preparing is open to the operator on the local authority socket and to
//! agents over HTTP and MCP, each in a table of its own so an agent cannot
//! push the operator's preview out. Founding, approving and every other
//! change are only on the local authority socket (`crate::authority`), and
//! only for a peer the system names local administration: root on Linux,
//! an elevated administrator (or Koi's account) on Windows. Any account may
//! read there. No bearer token authorizes a change.
//!
//! The operator key and the code's secret are sealed by the operating
//! system (`koi_crypto::private`). On Windows the service seals them. On
//! Linux the answer that made one carries it to the command line, which is
//! root, and which seals it with the host key and gives the sealed bytes
//! back (`sealed`); systemd opens it for the service at its next start.
//!
//! Three confirmations: the prompt (the authority request carries
//! `confirmed`, which the command line sets only after the operator types
//! yes), a code from an authenticator when the machine requires one
//! (`crate::code`), and the security key's co-signature when the mesh's
//! authority names a co-signer. The co-signature is untested on hardware
//! (row 0.4), and status says so.
//!
//! Phase 4 adds joining: the join window is a change like any other, an
//! invite is issued for one machine name inside the open window, a machine
//! asks with a join string, and the waiting requests are admitted as one
//! batch through the same path, each with the evidence that admits it.
//!
//! Phase 5: a removal's preview says which members will stop accepting the
//! machine at once and when the rest lapse, and its report says which
//! members hold the new roster, read only from what each Joined link last
//! said it holds. Duties move through the same path. Grants are made on the
//! destination, by its local administration, and an operation is asked
//! over this machine's own link (`node::operations`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, SocketAddr},
    sync::Weak,
};

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;
use crate::{
    authority::Handler,
    code::{self, CodeState},
    document::{
        Attestation, AttestationKind, DocType, Duties, Evidence, Head, KeyId, Link, Member, Mode,
        Role, Roster,
    },
};
use koi_crypto::private::Peer;

/// The operator key's label: its file in the sealed folder.
pub const OPERATOR_KEY: &str = koi_crypto::private::OPERATOR_KEY_LABEL;
/// The secrets the service keeps sealed.
/// The operator's working copy of the suffix-limited web authority's key
/// (ADR-048 section 5), which the words derive. Sealed beside the operator
/// key.
pub const WEB_AUTHORITY_KEY: &str = "koi-certmesh-web-authority-key-v1";

pub(super) const SEALED_LABELS: [&str; 3] = [OPERATOR_KEY, code::SEAL_LABEL, WEB_AUTHORITY_KEY];
/// What an account that is not local administration is told when it asks
/// for a change.
pub const CHANGE_NEEDS_ADMINISTRATION: &str = "This account may not change the mesh: only local \
    administration may. On Linux that is root: run the command with sudo. On Windows, run it \
    from an elevated (administrator) prompt";
/// The code's tries, delay, last step and named steps, kept across
/// restarts.
pub const CODE_STATE_FILE: &str = "roster-code-state.json";
/// Previews kept in each table; the oldest goes first.
const MAX_PREPARED: usize = 16;
/// How long an approval waits for connected members to hold the new roster
/// before it reports.
const DELIVERY_WAIT: Duration = Duration::from_secs(2);

/// What protects the mesh and what can take it over, in plain words.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Protection {
    pub protects: Vec<String>,
    pub can_take_over: Vec<String>,
}

impl Protection {
    pub(super) fn outside() -> Self {
        Self {
            protects: vec!["This computer is not in a mesh yet.".into()],
            can_take_over: Vec::new(),
        }
    }
}

/// A change to prepare. Nothing here reaches the roster's authority: who
/// may approve, the recovery keys and the co-signer are copied unchanged
/// from the epoch's first roster (R9). Unknown fields are refused.
#[derive(Clone, Debug, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequest {
    /// Members to remove, by name.
    #[serde(default)]
    pub remove: Vec<String>,
    /// Machines to admit by key id, compared with the machine beforehand.
    #[serde(default)]
    pub admit: Vec<Admit>,
    /// Members whose key was checked another way.
    #[serde(default)]
    pub verify: Vec<Verify>,
    /// Keeper duties to give or take.
    #[serde(default)]
    pub duties: Vec<DutyChange>,
    /// `automatic` or `manual`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Opens or closes the join window.
    #[serde(default)]
    pub window: Option<WindowChange>,
    /// Admits the requests this computer holds in the open window, each on
    /// the evidence given here or an invite it issued.
    #[serde(default)]
    pub admit_waiting: Option<AdmitWaiting>,
    /// Phase 8. Guests to add, or to change by name.
    #[serde(default)]
    pub guests: Vec<GuestChange>,
    /// Guests to remove, by name.
    #[serde(default)]
    pub remove_guests: Vec<String>,
    /// The guest-issuer and LAN-names duties to give or take.
    #[serde(default)]
    pub roles: Vec<RoleChange>,
}

/// A guest: an appliance that cannot run Koi (ADR-048 section 5).
#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GuestChange {
    /// Its name under the mesh suffix (letters, digits, hyphens).
    pub name: String,
    /// The address its certificate's name resolves to, and where its ACME
    /// challenges are checked.
    pub address: String,
    /// `acme`, `signing-request` or `bundle` (the weakest: the key crosses
    /// once).
    pub route: String,
}

/// The guest-issuer or LAN-names duty, given to or taken from a member.
/// One member holds the guest-issuer duty: giving it moves it.
#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleChange {
    pub name: String,
    /// `guest-issuer` or `lan-names`.
    pub duty: String,
    pub give: bool,
}

/// Opens or closes the join window (plan, named limits: join window).
#[derive(Clone, Debug, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowChange {
    /// `open` or `close`.
    pub action: String,
    /// How long it stays open, in minutes: 24 hours unless given, at most
    /// 7 days.
    #[serde(default)]
    pub minutes: Option<u64>,
    /// The most requests a keeper holds: 64 unless given, at most 1,024.
    #[serde(default)]
    pub cap: Option<u16>,
    /// Admission on name and address, the weakest evidence. Off unless
    /// asked, and refused in manual mode.
    #[serde(default)]
    pub name_address: bool,
}

/// The operator's evidence for one batch.
#[derive(Clone, Debug, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdmitWaiting {
    /// Request fingerprints the operator typed at `koi certmesh admit`, from
    /// the joining machines' screens. Refused from an agent (review M1).
    #[serde(default)]
    pub fingerprints: Vec<String>,
    /// Phrases typed from machines' screens, each `NAME=WORDS`.
    #[serde(default)]
    pub phrases: Vec<String>,
    /// Names and addresses expected inside a name-and-address window.
    #[serde(default)]
    pub expect: Vec<Expect>,
    /// `invite all`: inside a name-and-address window, admit every request
    /// the preview shows on its name and the address it came from. Ignored
    /// in any other window; refused in manual mode.
    #[serde(default)]
    pub everyone: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub name: String,
    pub address: String,
}

/// The invites this operator computer issued, in its private state folder.
/// Each admits one machine name inside the window it was issued in.
pub(super) const INVITES_FILE: &str = "roster-invites.json";

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Invites(Vec<StoredInvite>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredInvite {
    secret: String,
    name: String,
    used: bool,
    window_deadline_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Admit {
    pub name: String,
    /// The machine's key id, 64 hex digits.
    pub key: String,
    #[serde(default)]
    pub keeper: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Verify {
    pub name: String,
    pub key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DutyChange {
    pub name: String,
    pub keeper: bool,
}

pub(super) struct Prepared {
    seq: u64,
    base: Hash,
    body: Vec<u8>,
    preview: Value,
    /// The invites this change admits with, spent once it is signed.
    invites: Vec<Hash>,
}

/// How a guest's signing passed `guest_gate`.
enum GuestGate {
    Approved,
    Confirmed,
}

#[derive(Default)]
pub(super) struct Approvals {
    prepared: BTreeMap<String, Prepared>,
    prepared_by_agents: BTreeMap<String, Prepared>,
    next_seq: u64,
    /// The end of the session a code opened.
    session_until_ms: u64,
    /// Guests the last approval added, each until the end of one session:
    /// their signing needs no second confirm or code (review).
    guests_approved: BTreeMap<String, u64>,
    /// The operator key made at `found-prepare`, until the first roster
    /// arrives. It never leaves this process unsealed.
    pending_operator: Option<Zeroizing<Vec<u8>>>,
    /// Phase 6. The operator key made at `recover-prepare`, until the
    /// roster the words signed names it.
    pub(super) pending_recovery: Option<Zeroizing<Vec<u8>>>,
}

/// Adds a prepared change, dropping the oldest past `MAX_PREPARED`.
fn keep(table: &mut BTreeMap<String, Prepared>, hash: String, prepared: Prepared) {
    if table.len() >= MAX_PREPARED
        && let Some(oldest) = table
            .iter()
            .min_by_key(|(_, p)| p.seq)
            .map(|(k, _)| k.clone())
    {
        table.remove(&oldest);
    }
    table.insert(hash, prepared);
}

fn key_id(s: &str) -> Result<KeyId> {
    parse_pin(s).map_err(|_| format!("Not a key id: {s}").into())
}

fn mode_word(m: Mode) -> &'static str {
    match m {
        Mode::Automatic => "automatic",
        Mode::Manual => "manual",
    }
}

/// The local authority's handler: one request, one answer, run on the
/// authority's thread.
pub(super) fn handler(runtime: Weak<CertmeshRuntime>, handle: tokio::runtime::Handle) -> Handler {
    Arc::new(move |request: Value, peer: Peer| {
        let Some(runtime) = runtime.upgrade() else {
            return json!({"error": "Certmesh is stopping"});
        };
        runtime
            .command(&handle, &request, peer)
            .unwrap_or_else(|e| json!({"error": e.to_string()}))
    })
}

/// The requests any account may make: they read, and sign nothing.
const READS: [&str; 11] = [
    "guests",
    "web",
    "web-revocations",
    "status",
    "recovery",
    "first-roster",
    "proof",
    "preview",
    "attention",
    "duties",
    "grants",
];

/// The address other machines reach this one at, for a join string: the
/// peer port's own address, or, when it listens on every address, the one
/// the system would send from to a LAN. Choosing it sends nothing.
pub(super) fn reachable(listen: SocketAddr, at: Option<&str>) -> Result<SocketAddr> {
    if let Some(at) = at {
        return at
            .parse()
            .map_err(|_| "--at must be an address and port".into());
    }
    if !listen.ip().is_unspecified() {
        return Ok(listen);
    }
    let probe = std::net::UdpSocket::bind(("0.0.0.0", 0))
        .and_then(|s| s.connect(("192.0.2.1", 9)).map(|()| s))
        .and_then(|s| s.local_addr());
    match probe {
        Ok(a) if !a.ip().is_unspecified() && !a.ip().is_loopback() => {
            Ok(SocketAddr::new(a.ip(), listen.port()))
        }
        _ => Err(
            "This computer listens on every address: pass --at with the address and port other \
             machines reach"
                .into(),
        ),
    }
}

impl CertmeshRuntime {
    fn command(
        &self,
        handle: &tokio::runtime::Handle,
        request: &Value,
        peer: Peer,
    ) -> Result<Value> {
        let op = request.get("op").and_then(Value::as_str).unwrap_or("");
        let reads = READS.contains(&op);
        if peer != Peer::Administrator && !reads {
            return Err(CHANGE_NEEDS_ADMINISTRATION.into());
        }
        // Changes wait for one another; reads never wait behind them.
        let _turn = (!reads).then(|| self.changing.lock().expect("changing"));
        match op {
            "status" => Ok(serde_json::to_value(self.status())?),
            "first-roster" => self.first_roster_frame(),
            "proof" => {
                let node = self.current().ok_or("This computer holds no roster")?;
                let frames: Vec<String> = node
                    .links()
                    .ok_or("This computer holds no roster")?
                    .trust
                    .held()
                    .proof
                    .frames()
                    .iter()
                    .map(|f| STANDARD.encode(&f[..]))
                    .collect();
                Ok(json!({"proof": frames}))
            }
            "found-prepare" => self.found_prepare(),
            "found" => handle.block_on(self.found(request)),
            "prepare" => {
                let change: ChangeRequest =
                    serde_json::from_value(request.get("change").cloned().unwrap_or_default())
                        .map_err(|e| format!("Not a change: {e}"))?;
                let renewal = handle.block_on(self.renewal_keys(&change, false));
                let web = handle.block_on(self.waiting_web_keys());
                let (guest_keys, accounts) = handle.block_on(self.guest_gather(&change));
                self.prepare_with(&change, false, &renewal, &web, &guest_keys, &accounts)
            }
            "guests" => self.guests_read(),
            "guest-binding" | "guest-sign" | "guest-bundle" => {
                let name = request
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("Name the guest")?;
                let gate = self.guest_gate(name, request)?;
                let answer = if op == "guest-binding" {
                    handle.block_on(self.guest_binding(name))?
                } else {
                    self.guest_certificate(op, request)?
                };
                self.guest_gate_spent(name, gate);
                Ok(answer)
            }
            "web" => Ok(json!({"web": self.web.as_ref().map(|w| w.status())})),
            "web-revocations" => Ok(json!({
                "revocations": self.web_revocations().map(|d| STANDARD.encode(d)),
            })),
            "web-files" => {
                let web = self.web.as_ref().ok_or("This Koi has no web branch")?;
                let files = request.get("dir").and_then(Value::as_str).map(|dir| {
                    crate::web::branch::Files {
                        dir: dir.into(),
                        reload: request
                            .get("reload")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    }
                });
                let status = web.set_files(files)?;
                if let Some(node) = self.current() {
                    self.web_step(&node);
                }
                Ok(json!({"web": status}))
            }
            // A machine given a pin follows that mesh, so the pin is a
            // change for local administration, never for a token. With
            // `offer`, the hand-built Gate 2 daemon tests and the LAN kits
            // use it; machines join with `join`.
            "pin" => {
                let pin = request.get("pin").and_then(Value::as_str).ok_or("No pin")?;
                let hints: Vec<String> = request
                    .get("hints")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                Ok(serde_json::to_value(
                    handle.block_on(self.give_pin(pin, &hints))?,
                )?)
            }
            "offer" => {
                let list = |field: &str| -> Vec<String> {
                    request
                        .get(field)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                };
                Ok(serde_json::to_value(
                    handle.block_on(self.offer(&list("proof"), &list("stamps")))?,
                )?)
            }
            "preview" => {
                let id = request
                    .get("prepared")
                    .and_then(Value::as_str)
                    .ok_or("Name the prepared change")?;
                let approvals = self.approvals.lock().expect("approvals");
                approvals
                    .prepared
                    .get(id)
                    .or_else(|| approvals.prepared_by_agents.get(id))
                    .map(|p| p.preview.clone())
                    .ok_or_else(|| "No such prepared change. Prepare it again".into())
            }
            "approve" => handle.block_on(self.approve(request)),
            "code-enable" => handle.block_on(self.enable_code()),
            "code-end" => {
                self.approvals.lock().expect("approvals").session_until_ms = 0;
                Ok(json!({"session": "ended"}))
            }
            "sealed" => self.take_sealed(request),
            "join" => handle.block_on(
                self.join(
                    request
                        .get("string")
                        .and_then(Value::as_str)
                        .ok_or("No join string")?,
                    request
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or("Name this machine")?,
                ),
            ),
            "join-string" => self.join_string(request.get("at").and_then(Value::as_str)),
            "attention" => Ok(json!({"attention": self.attention()})),
            "duties" => Ok(serde_json::to_value(self.duties())?),
            "grants" => {
                Ok(json!({"grants": self.grants(), "operations": crate::grants::OPERATIONS}))
            }
            "grant" | "ungrant" | "ask" => {
                let node = self.current().ok_or("This computer holds no roster")?;
                let name = request
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("Name the member")?;
                let operations: Vec<String> = request
                    .get("operations")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                match op {
                    "grant" => Ok(serde_json::to_value(
                        handle.block_on(node.grant(name, &operations))?,
                    )?),
                    "ungrant" => handle.block_on(node.ungrant(name, &operations)),
                    _ => {
                        let asked = request
                            .get("operation")
                            .and_then(Value::as_str)
                            .ok_or("Name the operation")?;
                        handle.block_on(node.ask(name, asked))
                    }
                }
            }
            "recovery" => Ok(serde_json::to_value(self.recovery_status())?),
            "recover-prepare" => {
                let mut answer = self.recover_prepare(request)?;
                // A command that replaces the web root asks for the keys the
                // new root signs: members' waiting web keys and every
                // keeper's new renewal key, given on the links as for an
                // approval (found at the wrap-up).
                if request.get("web_gather").and_then(Value::as_bool) == Some(true) {
                    let hexed = |keys: BTreeMap<KeyId, crate::web::Point>| {
                        keys.iter()
                            .map(|(k, p)| (doc::hex(k), json!(doc::hex(p))))
                            .collect::<serde_json::Map<_, _>>()
                    };
                    let web = handle.block_on(self.waiting_web_keys());
                    let renewal =
                        handle.block_on(self.renewal_keys(&ChangeRequest::default(), true));
                    answer["web_keys"] = Value::Object(hexed(web));
                    answer["renewal_keys"] = Value::Object(hexed(renewal));
                }
                Ok(answer)
            }
            "recover-attempt" => self.recover_attempt(request),
            "recover-apply" => handle.block_on(self.recover_apply(request)),
            "standby-keep" => self.standby_keep(request),
            "standby-key" => self.standby_key(),
            "standby-forget" => self.standby_forget(),
            "leave" => handle.block_on(self.leave()),
            "invite" => self.invite(
                request
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("Name the machine the invite is for")?,
                request.get("at").and_then(Value::as_str),
            ),
            _ => Err("Unknown request".into()),
        }
    }

    /// Keeps a secret made in this run. On Windows it is sealed and written
    /// now. On Linux it is held in memory, and the answer to give the
    /// command line, which seals it as root, is returned.
    pub(super) fn keep_secret(
        &self,
        label: &'static str,
        plain: Zeroizing<Vec<u8>>,
    ) -> Result<Option<Value>> {
        if koi_crypto::private::SEALED_BY_SERVICE {
            let sealed = koi_crypto::private::seal_as(label, &plain)?;
            koi_crypto::private::write_private(&self.sealed.join(label), &sealed)?;
            self.made.lock().expect("made").insert(label, plain);
            return Ok(None);
        }
        let carried = json!({"label": label, "secret": STANDARD.encode(&plain[..])});
        self.made.lock().expect("made").insert(label, plain);
        Ok(Some(carried))
    }

    /// Whether a secret is held or sealed here.
    pub(super) fn has_secret(&self, label: &str) -> bool {
        self.made.lock().expect("made").contains_key(label)
            || koi_crypto::private::is_sealed(&self.sealed, label)
    }

    /// A secret made in this run, or the one the operating system opens.
    fn open_secret(&self, label: &str) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(plain) = self.made.lock().expect("made").get(label) {
            return Ok(plain.clone());
        }
        Ok(koi_crypto::private::open_sealed(&self.sealed, label)?)
    }

    /// Forgets a secret this run made, sealed or not.
    pub(super) fn forget_secret(&self, label: &str) {
        self.made.lock().expect("made").remove(label);
        let _ = fs::remove_file(self.sealed.join(label));
    }

    /// The sealed bytes the command line made for a secret this run made:
    /// written to the sealed folder, where systemd opens it at the next
    /// start (Linux).
    fn take_sealed(&self, request: &Value) -> Result<Value> {
        let label = request
            .get("label")
            .and_then(Value::as_str)
            .ok_or("Name the label")?;
        let label = SEALED_LABELS
            .into_iter()
            .find(|l| *l == label)
            .ok_or("Not a label Koi seals")?;
        if !self.made.lock().expect("made").contains_key(label) {
            return Err("No secret of that label was made in this run".into());
        }
        let sealed = STANDARD.decode(
            request
                .get("sealed")
                .and_then(Value::as_str)
                .ok_or("No sealed bytes")?,
        )?;
        koi_crypto::private::write_private(&self.sealed.join(label), &sealed)?;
        Ok(json!({"sealed": label}))
    }

    /// The pinned first roster, for the sheet check, which runs in the
    /// command line and signs nothing.
    fn first_roster_frame(&self) -> Result<Value> {
        let node = self.current().ok_or("This computer holds no roster")?;
        let links = node.links().ok_or("This computer holds no roster")?;
        let held = links.trust.held();
        let first = held.proof.starters.first().expect("genesis");
        Ok(json!({"first": STANDARD.encode(&first.bytes[..])}))
    }

    /// Makes the operator key and shows its public half and this machine's
    /// key id. The first roster the command line signs must name both.
    fn found_prepare(&self) -> Result<Value> {
        if self.current().is_some() || self.has_secret(OPERATOR_KEY) {
            return Err("This computer already belongs to a mesh".into());
        }
        let me = node::machine_id(&self.dir)?;
        let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| "Could not make an operator key")?;
        let pkcs8 = Zeroizing::new(
            pair.to_pkcs8v1()
                .map_err(|_| "Could not encode the operator key")?
                .as_ref()
                .to_vec(),
        );
        let public = doc::hex(pair.public_key().as_ref());
        self.approvals.lock().expect("approvals").pending_operator = Some(pkcs8);
        let web_key = self.web.as_ref().map(|w| doc::hex(&w.point()));
        let renewal_key = self
            .web
            .as_ref()
            .and_then(|w| w.next_renewal_point().ok())
            .map(|p| doc::hex(&p));
        Ok(
            json!({"operator_key": public, "machine": doc::hex(&me), "web_key": web_key,
            "renewal_key": renewal_key}),
        )
    }

    /// Takes the first roster: it must verify from its own hash, name the
    /// operator key `found-prepare` made as its one operator and list this
    /// machine as a keeper. Then the key is kept (sealed here on Windows,
    /// carried to the command line to seal on Linux) and the machine starts
    /// on the roster.
    async fn found(&self, request: &Value) -> Result<Value> {
        let frame = STANDARD.decode(
            request
                .get("genesis")
                .and_then(Value::as_str)
                .ok_or("No first roster")?,
        )?;
        let _turn = self.opening.lock().await;
        if self.current().is_some() {
            return Err("This computer already belongs to a mesh".into());
        }
        let pending = self
            .approvals
            .lock()
            .expect("approvals")
            .pending_operator
            .take()
            .ok_or("No founding is in progress on this computer")?;
        let pin = doc::roster_hash(doc::Envelope::split(&frame)?.body);
        // The recovery key's signature and every rule of the format.
        let held = crate::chain::Held::found(pin, &frame)?;
        let roster = &held.current().roster;
        let operator = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pending)
            .map_err(|_| "Invalid operator key")?;
        let me = node::machine_id(&self.dir)?;
        let names_it = roster.authority.operators.len() == 1
            && &roster.authority.operators[0].key.0[..] == operator.public_key().as_ref();
        let lists_me = roster
            .member(&me)
            .is_some_and(|m| m.duties.has(Duties::KEEPER));
        if !names_it || !lists_me {
            return Err(
                "The first roster must name this computer's operator key and list it as a keeper"
                    .into(),
            );
        }
        // The suffix authority's working copy, which the command line
        // derived from the words: kept only when it is the key of the
        // authority the first roster carries.
        let web_key = match request.get("web_authority_key").and_then(Value::as_str) {
            Some(b64) => {
                let key = Zeroizing::new(STANDARD.decode(b64)?);
                let carried = roster
                    .authority
                    .web
                    .as_ref()
                    .and_then(|w| crate::web::pki::Info::read(&w.authority).ok()?.point);
                if carried.is_none() || carried != crate::web::pki::point_of(&key).ok() {
                    return Err(
                        "The web authority key is not the one the first roster carries".into(),
                    );
                }
                Some(key)
            }
            None => None,
        };
        let seal = self.keep_secret(OPERATOR_KEY, pending)?;
        let web_seal = match web_key {
            Some(key) => self.keep_secret(WEB_AUTHORITY_KEY, key)?,
            None => None,
        };
        let node = match self.start(Some(pin), Vec::new()).await {
            Ok(node) => node,
            Err(e) => {
                self.forget_secret(OPERATOR_KEY);
                return Err(e);
            }
        };
        node.offer(&[frame], &[]).await?;
        tracing::info!(pin = %doc::hex(&pin), "Certmesh mesh founded");
        let mut answer =
            json!({"founded": true, "pin": doc::hex(&pin), "mode": mode_word(roster.mode)});
        let seals: Vec<Value> = seal.into_iter().chain(web_seal).collect();
        if !seals.is_empty() {
            answer["seal"] = json!(seals);
        }
        Ok(answer)
    }

    /// For an agent over HTTP or MCP: the preview, signed by nothing. An
    /// agent gives no fingerprint: one is evidence only when the operator
    /// types it at `koi certmesh admit`, from the joining machine's own
    /// screen (review M1).
    pub fn prepare_by_agent(&self, change: &ChangeRequest) -> Result<Value> {
        if change
            .admit_waiting
            .as_ref()
            .is_some_and(|a| !a.fingerprints.is_empty())
        {
            return Err(
                "A fingerprint counts only when the operator types it at koi certmesh \
                        admit, from the joining machine's screen: an agent cannot give one. \
                        Nothing was prepared"
                    .into(),
            );
        }
        self.prepare(change, true)
    }

    /// The next roster with the asked change, and a preview of it.
    fn prepare(&self, change: &ChangeRequest, by_agent: bool) -> Result<Value> {
        self.prepare_with(
            change,
            by_agent,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
    }

    /// Asks a member over its link (or this machine's own branch) for a web
    /// call's answer, waiting at most the delivery wait.
    async fn web_call(&self, node: &Node, key: KeyId, call: Value) -> Option<Value> {
        let web = self.web.as_ref()?;
        let links = node.links()?;
        if key == node.key() {
            let roster = links.trust.held().current().roster.clone();
            return web.answer(&roster, &key, &key, &call).ok();
        }
        let bytes = serde_json::to_vec(&call).unwrap_or_default();
        let answered = tokio::time::timeout(DELIVERY_WAIT, links.call(key, bytes)).await;
        let value: Value = serde_json::from_slice(&answered.ok()?.ok()?).ok()?;
        value.get("answer").cloned()
    }

    /// Phase 8. The guest key of the member that holds the guest-issuer duty
    /// after this change, when its entry needs a guest authority, and the
    /// accounts bound on the current holder that no roster records yet.
    /// A holder that does not answer gives none; the preview says so.
    async fn guest_gather(
        &self,
        change: &ChangeRequest,
    ) -> (
        BTreeMap<KeyId, crate::web::Point>,
        BTreeMap<String, crate::web::Point>,
    ) {
        let mut keys = BTreeMap::new();
        let mut accounts = BTreeMap::new();
        let Some(node) = self.current() else {
            return (keys, accounts);
        };
        let Some(links) = node.links() else {
            return (keys, accounts);
        };
        let roster = links.trust.held().current().roster.clone();
        if roster.authority.web.is_none() {
            return (keys, accounts);
        }
        let hex_point = |v: &Value| -> Option<crate::web::Point> {
            let h = v.as_str()?;
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
                .collect::<Option<Vec<u8>>>()?
                .try_into()
                .ok()
        };
        let current = crate::web::guests::issuer(&roster).cloned();
        if let Some(holder) = &current
            && let Some(answer) = self
                .web_call(&node, holder.key, json!({"op": "web-guest-accounts"}))
                .await
            && let Some(map) = answer["accounts"].as_object()
        {
            for (name, hex) in map {
                if let Some(p) = hex_point(hex) {
                    accounts.insert(name.clone(), p);
                }
            }
        }
        let given = change
            .roles
            .iter()
            .rev()
            .find(|r| r.duty == "guest-issuer" && r.give)
            .and_then(|r| roster.members.iter().find(|m| m.name == r.name));
        let taken = change.roles.iter().any(|r| {
            r.duty == "guest-issuer"
                && !r.give
                && Some(&r.name) == current.as_ref().map(|c| &c.name)
        });
        let next = match given {
            Some(m) => Some(m.clone()),
            None if taken => None,
            None => current,
        };
        // A change to the guests can narrow the issuer's authority, which
        // burns its key, and a revoked entry's key is burned already: ask for
        // the next key then too (review H5).
        let touches = !change.guests.is_empty() || !change.remove_guests.is_empty();
        let revoked = crate::web::revoked(&roster);
        let burned = |m: &Member| {
            m.guest
                .as_deref()
                .and_then(|d| crate::web::pki::Info::read(d).ok())
                .is_some_and(|i| revoked.contains(&i.serial))
        };
        if let Some(holder) =
            next.filter(|m| m.guest.is_none() || given.is_some() || touches || burned(m))
            && let Some(answer) = self
                .web_call(&node, holder.key, json!({"op": "web-guest-key"}))
                .await
            && let Some(p) = hex_point(&answer["key"])
        {
            keys.insert(holder.key, p);
        }
        (keys, accounts)
    }

    /// Phase 8, a read any account may make: the guests the held roster
    /// lists with their routes (the bundle's labelled), the guest issuer
    /// and its role name, and the LAN-names holders, whose addresses a
    /// gateway's resolver forwards the suffix to.
    pub fn guests_read(&self) -> Result<Value> {
        let node = self.current().ok_or("This computer holds no roster")?;
        let links = node.links().ok_or("This computer holds no roster")?;
        let roster = links.trust.held().current().roster.clone();
        let suffix = roster.authority.suffix.clone();
        let views = links.links();
        let me = node.key();
        let address = |k: &KeyId| -> Option<String> {
            if *k == me {
                return reachable(node.address(), None)
                    .ok()
                    .map(|a| a.ip().to_string());
            }
            views.get(k)?.address.map(|a| a.ip().to_string())
        };
        let guests: Vec<Value> = roster
            .guests
            .iter()
            .map(|g| {
                json!({
                    "name": g.name,
                    "host": crate::web::host(&g.name, &suffix),
                    "address": g.address.to_string(),
                    "route": crate::web::guests::route_word(g.route),
                    "account": g.account.as_ref().map(crate::web::guests::thumbprint),
                })
            })
            .collect();
        let issuer = crate::web::guests::issuer(&roster).map(|m| {
            json!({"name": m.name, "role": crate::web::guests::role_host(&suffix),
                "address": address(&m.key), "authority": m.guest.is_some()})
        });
        let lan: Vec<Value> = roster
            .members
            .iter()
            .filter(|m| m.duties.has(Duties::LAN_NAMES))
            .map(|m| json!({"name": m.name, "address": address(&m.key)}))
            .collect();
        Ok(json!({
            "suffix": suffix,
            "guests": guests,
            "guest_issuer": issuer,
            "lan_names": lan,
            "forward": format!(
                "Forward {suffix} on the gateway's resolver to the LAN-names holders' addresses, \
                 port 53"
            ),
        }))
    }

    /// Review: signing for a guest passes the gate an approval passes. The
    /// operator confirmed it, and, when this computer requires a code, a
    /// session a code opened is live. The approval that added the guest
    /// opened that gate for its name for one session, so its binding
    /// follows the approval with no second code.
    fn guest_gate(&self, name: &str, request: &Value) -> Result<GuestGate> {
        let node = self.current().ok_or("This computer holds no roster")?;
        let now = (self.clock)();
        let mut approvals = self.approvals.lock().expect("approvals");
        approvals.guests_approved.retain(|_, until| *until > now);
        if approvals.guests_approved.contains_key(name) {
            return Ok(GuestGate::Approved);
        }
        if request.get("confirmed").and_then(Value::as_bool) != Some(true) {
            return Err(format!("Signing for {name} was not confirmed. Nothing was signed").into());
        }
        if node.code_required() && now >= approvals.session_until_ms {
            let code = request
                .get("code")
                .and_then(Value::as_str)
                .ok_or("A code from the authenticator is required")?;
            self.open_session(&mut approvals, code)?;
        }
        Ok(GuestGate::Confirmed)
    }

    /// What signed for a guest spends: the approval's allowance for its
    /// name, or the code session, as a batch does.
    fn guest_gate_spent(&self, name: &str, gate: GuestGate) {
        let mut approvals = self.approvals.lock().expect("approvals");
        match gate {
            GuestGate::Approved => {
                approvals.guests_approved.remove(name);
            }
            GuestGate::Confirmed => approvals.session_until_ms = 0,
        }
    }

    /// Phase 8. A binding for the ACME guest `name`: a request signed with
    /// this computer's operator key goes to the guest issuer over its link,
    /// which releases a new binding once. Shown once; nothing here keeps it.
    async fn guest_binding(&self, name: &str) -> Result<Value> {
        if !self.has_secret(OPERATOR_KEY) {
            return Err(
                "This computer holds no operator key; only an operator computer asks for a binding"
                    .into(),
            );
        }
        let node = self.current().ok_or("This computer holds no roster")?;
        let links = node.links().ok_or("This computer holds no roster")?;
        let roster = links.trust.held().current().roster.clone();
        let issuer = crate::web::guests::issuer(&roster)
            .ok_or("No member holds the guest-issuer duty: give it with `koi certmesh guest issuer NAME`")?
            .clone();
        let call = {
            let pkcs8 = self.open_secret(OPERATOR_KEY)?;
            let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pkcs8)
                .map_err(|_| "Invalid operator key")?;
            crate::web::guests::binding_request(&key, &issuer.key, name, (self.clock)())?
        };
        let answer = if issuer.key == node.key() {
            let web = self.web.as_ref().ok_or("This Koi has no web branch")?;
            web.answer(&roster, &issuer.key, &issuer.key, &call)?
        } else {
            let bytes = serde_json::to_vec(&call)?;
            let answered = tokio::time::timeout(DELIVERY_WAIT * 3, links.call(issuer.key, bytes))
                .await
                .map_err(|_| format!("{} did not answer in time", issuer.name))?
                .map_err(|e| format!("{} is not reachable now: {e}", issuer.name))?;
            let value: Value = serde_json::from_slice(&answered)?;
            if let Some(e) = value.get("error").and_then(Value::as_str) {
                return Err(format!("{} refused: {e}", issuer.name).into());
            }
            value.get("answer").cloned().unwrap_or(Value::Null)
        };
        Ok(json!({
            "guest": name,
            "issuer": issuer.name,
            "directory": answer["directory"],
            "eab_kid": answer["kid"],
            "eab_hmac_key": answer["hmac"],
            "until_ms": answer["until_ms"],
            "revocations": answer["revocations"],
            "root": roster
                .authority
                .web
                .as_ref()
                .map(|w| crate::web::pki::pem("CERTIFICATE", &w.root)),
            "note": "Shown once. Import the root into the appliance, then paste the directory, \
                     the key id and the HMAC key into the appliance's ACME client; the binding \
                     admits one account, for this guest's name only, until it expires",
        }))
    }

    /// Phase 8. A certificate for a guest on the signing-request route (its
    /// request signed here) or the bundle route (a key made here, labelled
    /// as the weakest route), from the suffix authority's working copy.
    fn guest_certificate(&self, op: &str, request: &Value) -> Result<Value> {
        use crate::web::{guests, pki};
        let name = request
            .get("name")
            .and_then(Value::as_str)
            .ok_or("Name the guest")?;
        let node = self.current().ok_or("This computer holds no roster")?;
        let links = node.links().ok_or("This computer holds no roster")?;
        let roster = links.trust.held().current().roster.clone();
        let web = roster
            .authority
            .web
            .clone()
            .ok_or("This mesh has no web branch")?;
        let guest = roster
            .guests
            .iter()
            .find(|g| g.name == name)
            .ok_or_else(|| format!("The roster lists no guest named {name}"))?;
        let want = if op == "guest-sign" {
            doc::GuestRoute::SigningRequest
        } else {
            doc::GuestRoute::Bundle
        };
        if guest.route != want {
            return Err(format!(
                "{name}'s route is {}, not {}",
                guests::route_word(guest.route),
                guests::route_word(want)
            )
            .into());
        }
        let suffix_key = self.open_secret(WEB_AUTHORITY_KEY).map_err(|_| {
            "This computer holds no working copy of the web authority's key: sign guests on the              operator computer"
        })?;
        if !crate::web::is_current_key(&roster, &suffix_key) {
            return Err("This computer's web authority key is not the current one".into());
        }
        let now = (self.clock)();
        let end = pki::Info::read(&web.authority)?.not_after_ms;
        let lifetime = guests::MANUAL_CERTIFICATE
            .min(std::time::Duration::from_millis(end.saturating_sub(now)));
        let names = vec![crate::web::host(name, &roster.authority.suffix)];
        let csr = match request.get("csr").and_then(Value::as_str) {
            Some(text) if op == "guest-sign" => Some(pem_or_base64(text)?),
            _ if op == "guest-sign" => return Err("Give the signing request".into()),
            _ => None,
        };
        let (der, key) = pki::guest_certificate(
            &web.authority,
            &suffix_key,
            &names,
            csr.as_deref(),
            now,
            lifetime,
        )?;
        let chain = format!(
            "{}{}",
            pki::pem("CERTIFICATE", &der),
            pki::pem("CERTIFICATE", &web.authority)
        );
        Ok(json!({
            "guest": name,
            "route": guests::route_word(guest.route),
            "label": (op == "guest-bundle").then_some(pki::BUNDLE_LABEL),
            "until_ms": now + lifetime.as_millis() as u64,
            "certificate": pki::pem("CERTIFICATE", &der),
            "chain": chain,
            "root": pki::pem("CERTIFICATE", &web.root),
            "key": key.map(|k| pki::pem("PRIVATE KEY", &k)),
        }))
    }

    /// The renewal keys of the keepers this change leaves in an automatic
    /// mesh whose renewal authority is missing, or of `every` keeper (a new
    /// web root): asked on each keeper's link (a keeper makes its key the
    /// first time), this machine's own made here. A keeper that does not
    /// answer gets none this time; the preview says so.
    async fn renewal_keys(
        &self,
        change: &ChangeRequest,
        every: bool,
    ) -> BTreeMap<KeyId, crate::web::Point> {
        let mut keys = BTreeMap::new();
        let (Some(node), Some(web)) = (self.current(), self.web.as_ref()) else {
            return keys;
        };
        let Some(links) = node.links() else {
            return keys;
        };
        let roster = links.trust.held().current().roster.clone();
        if roster.authority.web.is_none() {
            return keys;
        }
        let me = node.key();
        // A removal asks every keeper for a new key, and so does an entry a
        // roster revoked: such an authority is never signed again over its
        // key (review H5).
        let removes = !change.remove.is_empty() || !change.remove_guests.is_empty();
        let revoked = crate::web::revoked(&roster);
        let assigned: BTreeSet<&str> = change
            .duties
            .iter()
            .filter(|d| d.keeper)
            .map(|d| d.name.as_str())
            .collect();
        for m in &roster.members {
            let keeper = (m.duties.has(Duties::KEEPER)
                && !change.duties.iter().any(|d| d.name == m.name && !d.keeper))
                || assigned.contains(m.name.as_str());
            let burned = m
                .renewal
                .as_deref()
                .and_then(|d| crate::web::pki::Info::read(d).ok())
                .is_some_and(|i| revoked.contains(&i.serial));
            if !keeper || (!every && m.renewal.is_some() && !removes && !burned) {
                continue;
            }
            if m.key == me {
                if let Ok(p) = web.next_renewal_point() {
                    keys.insert(me, p);
                }
                continue;
            }
            let call = serde_json::to_vec(&json!({"op": "web-renewal-key"})).unwrap_or_default();
            let answered = tokio::time::timeout(DELIVERY_WAIT, links.call(m.key, call)).await;
            let point = answered
                .ok()
                .and_then(|r| r.ok())
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| v["answer"]["key"].as_str().map(str::to_owned))
                .and_then(|h| {
                    (0..h.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
                        .collect::<Option<Vec<u8>>>()
                })
                .and_then(|v| v.try_into().ok());
            if let Some(p) = point {
                keys.insert(m.key, p);
            }
        }
        keys
    }

    /// The web keys of members whose entry carries no machine authority, or
    /// one on the revocation list (a restored machine, which makes a new
    /// key): asked on each one's link, this machine's own read here. The
    /// approval signs them, which is how a restored machine is served again
    /// in manual mode or with no keeper. A member that does not answer
    /// keeps waiting; the preview says so.
    async fn waiting_web_keys(&self) -> BTreeMap<KeyId, crate::web::Point> {
        let mut keys = BTreeMap::new();
        let (Some(node), Some(web)) = (self.current(), self.web.as_ref()) else {
            return keys;
        };
        let Some(links) = node.links() else {
            return keys;
        };
        let roster = links.trust.held().current().roster.clone();
        if roster.authority.web.is_none() {
            return keys;
        }
        let revoked = crate::web::revoked(&roster);
        let me = node.key();
        let waiting = roster.members.iter().filter(|m| match &m.web {
            None => true,
            Some(d) => crate::web::pki::Info::read(d).is_ok_and(|i| revoked.contains(&i.serial)),
        });
        let mut calls = Vec::new();
        for m in waiting {
            if m.key == me {
                keys.insert(me, web.point());
                continue;
            }
            let call = serde_json::to_vec(&json!({"op": "web-key"})).unwrap_or_default();
            let (links, key) = (links.clone(), m.key);
            calls.push(async move {
                let answered = tokio::time::timeout(DELIVERY_WAIT, links.call(key, call)).await;
                let point = answered
                    .ok()
                    .and_then(|r| r.ok())
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| v["answer"]["key"].as_str().map(str::to_owned))
                    .and_then(|h| {
                        (0..h.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
                            .collect::<Option<Vec<u8>>>()
                    })
                    .and_then(|v| v.try_into().ok());
                (key, point)
            });
        }
        for (key, point) in futures_util::future::join_all(calls).await {
            if let Some(p) = point {
                keys.insert(key, p);
            }
        }
        keys
    }

    fn prepare_with(
        &self,
        change: &ChangeRequest,
        by_agent: bool,
        renewal_keys: &BTreeMap<KeyId, crate::web::Point>,
        waiting_web_keys: &BTreeMap<KeyId, crate::web::Point>,
        guest_keys: &BTreeMap<KeyId, crate::web::Point>,
        guest_accounts: &BTreeMap<String, crate::web::Point>,
    ) -> Result<Value> {
        let node = self.current().ok_or("This computer holds no roster")?;
        let links = node.links().ok_or("This computer holds no roster")?;
        let me = node.key();
        let held = links.trust.held();
        let base = held.current();
        let anchor = held.proof.starters.last().expect("genesis");
        let mut members = base.roster.members.clone();
        let mut removed = base.roster.removed.clone();
        let mut mode = base.roster.mode;
        let mut changes = Vec::new();
        let views = links.links();
        let joined_here = |k: &KeyId| views.get(k).is_some_and(|v| v.state == State::Joined);
        for name in &change.remove {
            let i = members
                .iter()
                .position(|m| &m.name == name)
                .ok_or_else(|| format!("No member is named {name}"))?;
            if members[i].key == me {
                return Err("This computer cannot remove itself".into());
            }
            let gone = members.remove(i);
            removed.push(gone.key);
            changes.push(json!({"remove": name, "key": doc::hex(&gone.key),
                "keeper": gone.duties.has(Duties::KEEPER),
                "connected_here": joined_here(&gone.key)}));
        }
        for a in &change.admit {
            let key = key_id(&a.key)?;
            if held.removed.contains(&key) || removed.contains(&key) {
                return Err(format!("{}'s key was removed and cannot come back", a.name).into());
            }
            if members.iter().any(|m| m.name == a.name || m.key == key) {
                return Err(format!("{} or its key is already listed", a.name).into());
            }
            members.push(Member {
                key,
                name: a.name.clone(),
                duties: Duties(if a.keeper { Duties::KEEPER } else { 0 }),
                evidence: Evidence::Fingerprint,
                role: Role::Member,
                web: None,
                renewal: None,
                guest: None,
            });
            changes.push(
                json!({"admit": a.name, "key": doc::hex(&key), "keeper": a.keeper,
                "evidence": "fingerprint"}),
            );
        }
        for v in &change.verify {
            let key = key_id(&v.key)?;
            let m = members
                .iter_mut()
                .find(|m| m.name == v.name)
                .ok_or_else(|| format!("No member is named {}", v.name))?;
            if m.key != key {
                return Err(format!("{}'s key is not {}", v.name, doc::hex(&key)).into());
            }
            m.evidence = Evidence::Fingerprint;
            changes.push(json!({"verify": v.name, "evidence": "fingerprint"}));
        }
        let uptime = crate::attention::suggest(&links);
        for d in &change.duties {
            let m = members
                .iter_mut()
                .find(|m| m.name == d.name)
                .ok_or_else(|| format!("No member is named {}", d.name))?;
            if m.duties.has(Duties::KEEPER) != d.keeper {
                m.duties = Duties(if d.keeper {
                    m.duties.0 | Duties::KEEPER
                } else {
                    m.duties.0 & !Duties::KEEPER
                });
                let mut seen = json!({"duty": "keeper", "name": d.name,
                    "change": if d.keeper { "assign" } else { "release" }});
                // What this computer has seen of it: how it was chosen.
                if let Some(u) = uptime.iter().find(|u| u.name == d.name) {
                    seen["connected_share"] = json!(u.share);
                    seen["connected_for_ms"] = json!(u.joined_for_ms);
                }
                changes.push(seen);
            }
        }
        // Phase 8: the guest-issuer and LAN-names duties. One member holds
        // the guest-issuer duty, so giving it moves it.
        for r in &change.roles {
            let bit = match r.duty.as_str() {
                "guest-issuer" => Duties::GUEST_ISSUER,
                "lan-names" => Duties::LAN_NAMES,
                _ => return Err("The duty is guest-issuer or lan-names".into()),
            };
            let i = members
                .iter()
                .position(|m| m.name == r.name)
                .ok_or_else(|| format!("No member is named {}", r.name))?;
            if r.give && members[i].role != Role::Member {
                return Err(format!("{} is client-only and serves nothing", r.name).into());
            }
            if members[i].duties.has(bit) == r.give {
                continue;
            }
            if r.give && bit == Duties::GUEST_ISSUER {
                for m in members.iter_mut().filter(|m| m.duties.has(bit)) {
                    m.duties = Duties(m.duties.0 & !bit);
                    changes.push(json!({"duty": r.duty, "name": m.name, "change": "release"}));
                }
            }
            let m = &mut members[i];
            m.duties = Duties(if r.give {
                m.duties.0 | bit
            } else {
                m.duties.0 & !bit
            });
            changes.push(json!({"duty": r.duty, "name": r.name,
                "change": if r.give { "assign" } else { "release" }}));
        }
        let mut guests = base.roster.guests.clone();
        for name in &change.remove_guests {
            let i = guests
                .iter()
                .position(|g| &g.name == name)
                .ok_or_else(|| format!("No guest is named {name}"))?;
            guests.remove(i);
            changes.push(json!({"remove_guest": name}));
        }
        for g in &change.guests {
            let address: IpAddr = g
                .address
                .parse()
                .map_err(|_| format!("Not an address: {}", g.address))?;
            let route = crate::web::guests::route_of(&g.route)
                .ok_or("The route is acme, signing-request or bundle")?;
            match guests.iter_mut().find(|x| x.name == g.name) {
                Some(x) => {
                    if x.route != route {
                        x.account = None;
                    }
                    x.address = address;
                    x.route = route;
                }
                None => guests.push(doc::Guest {
                    name: g.name.clone(),
                    address,
                    route,
                    account: None,
                }),
            }
            changes.push(json!({"guest": g.name, "address": address.to_string(),
                "route": crate::web::guests::route_word(route)}));
        }
        for (name, point) in guest_accounts {
            if let Some(g) = guests
                .iter_mut()
                .find(|g| &g.name == name && g.route == doc::GuestRoute::Acme)
                && g.account.as_ref() != Some(point)
            {
                g.account = Some(*point);
                changes.push(json!({"guest_account": name,
                    "account": crate::web::guests::thumbprint(point)}));
            }
        }
        if let Some(word) = &change.mode {
            let want = match word.as_str() {
                "automatic" => Mode::Automatic,
                "manual" => Mode::Manual,
                _ => return Err("The mode is automatic or manual".into()),
            };
            if want != mode {
                changes.push(json!({"mode": mode_word(want), "was": mode_word(mode)}));
                mode = want;
            }
        }
        let mut window_now = base.roster.join;
        if let Some(w) = &change.window {
            match w.action.as_str() {
                "close" => {
                    window_now = None;
                    changes.push(json!({"window": "close"}));
                }
                "open" => {
                    if w.name_address && mode == Mode::Manual {
                        return Err("This mesh is in manual mode: it does not offer admission \
                                    on name and address"
                            .into());
                    }
                    let ms = w
                        .minutes
                        .map_or(Some(crate::join::DEFAULT_WINDOW_MS), |m| {
                            m.checked_mul(60_000)
                        })
                        .filter(|ms| (60_000..=crate::join::MAX_WINDOW_MS).contains(ms))
                        .ok_or("A window lasts from 1 minute to 7 days")?;
                    let cap = w.cap.unwrap_or(crate::join::DEFAULT_CAP);
                    if !(1..=crate::join::MAX_CAP).contains(&cap) {
                        return Err("A window holds 1 to 1024 requests".into());
                    }
                    let window = doc::JoinWindow {
                        deadline_ms: (self.clock)() + ms,
                        cap,
                        name_address: w.name_address,
                    };
                    window_now = Some(window);
                    changes.push(json!({"window": "open", "minutes": ms / 60_000, "cap": cap,
                        "name_address": w.name_address, "deadline_ms": window.deadline_ms}));
                }
                _ => return Err("The window is opened or closed".into()),
            }
        }
        let mut held_back = Vec::new();
        let mut invites = Vec::new();
        let mut web_keys: BTreeMap<KeyId, crate::web::Point> = waiting_web_keys.clone();
        if let Some(given) = &change.admit_waiting {
            let now = (self.clock)();
            let window = base.roster.join.filter(|w| w.deadline_ms > now).ok_or(
                "No join window is open: open one, and admit the requests it holds before it \
                 closes",
            )?;
            let mut expected = BTreeSet::new();
            for e in &given.expect {
                let address: IpAddr = e
                    .address
                    .parse()
                    .map_err(|_| format!("Not an address: {}", e.address))?;
                expected.insert((e.name.clone(), address));
            }
            if given.phrases.len() > crate::join::MAX_PHRASES {
                return Err(
                    format!("At most {} phrases in one batch", crate::join::MAX_PHRASES).into(),
                );
            }
            let mut phrases = BTreeMap::new();
            for p in &given.phrases {
                let (name, words) = p
                    .split_once('=')
                    .ok_or("Give each phrase as NAME=WORDS, for the machine it was shown on")?;
                phrases.insert(name.trim().to_owned(), words.to_owned());
            }
            let given = crate::join::Given {
                fingerprints: given
                    .fingerprints
                    .iter()
                    .map(|f| f.trim().to_ascii_lowercase())
                    .collect(),
                phrases,
                expected,
                everyone: given.everyone,
                now_ms: now,
            };
            links.desk().drop_listed(&links.trust.view().listed);
            let waiting = links.desk().list(Some(window.deadline_ms));
            let entries =
                crate::join::review(&waiting, &self.issued()?, &given, Some(window), &held);
            for (entry, w) in entries.iter().zip(&waiting) {
                let mut seen = json!({"name": entry.name, "key": doc::hex(&entry.key),
                    "from": entry.from.to_string(), "port_answers": entry.answers,
                    "received_ms": w.received_ms});
                match &entry.verdict {
                    Ok(evidence) if !members.iter().any(|m| m.name == entry.name) => {
                        if *evidence == Evidence::Invite
                            && let Some(t) = &w.request.tag
                        {
                            invites.push(t.id);
                        }
                        if let Some(p) = w.request.request.web_key {
                            web_keys.insert(entry.key, p);
                        }
                        members.push(Member {
                            key: entry.key,
                            name: entry.name.clone(),
                            duties: Duties(0),
                            evidence: *evidence,
                            role: w.request.request.role,
                            web: None,
                            renewal: None,
                            guest: None,
                        });
                        seen["admit"] = json!(entry.name);
                        seen["evidence"] = json!(crate::join::evidence_word(*evidence));
                        changes.push(seen);
                    }
                    Ok(_) => {
                        seen["reason"] = json!("the name is already in this change");
                        held_back.push(seen);
                    }
                    Err(reason) => {
                        seen["reason"] = json!(reason);
                        held_back.push(seen);
                    }
                }
            }
            for name in crate::join::unmatched_phrases(&waiting, &given) {
                held_back.push(json!({"name": name,
                    "reason": "a phrase was given for this name, and no waiting request asks for it"}));
            }
        }
        let mut warnings = Vec::new();
        let keepers =
            |list: &[Member]| list.iter().filter(|m| m.duties.has(Duties::KEEPER)).count();
        let (keepers_before, keepers_after) = (keepers(&base.roster.members), keepers(&members));
        if keepers_after < keepers_before && keepers_after < 2 {
            warnings.push(if keepers_after == 0 {
                "No keeper would be left: rosters would be held to no freshness window, so a \
                 removal would reach a machine only when it connects"
                    .to_owned()
            } else {
                "One keeper would be left: if it is lost, peers stop accepting each other when \
                 the window ends"
                    .to_owned()
            });
        }
        let removal = (!change.remove.is_empty())
            .then(|| removal_preview(&links, &members, me, &change.remove));
        if changes.is_empty() {
            if held_back.is_empty() {
                return Err("Nothing to change".into());
            }
            // Nothing to sign; the operator still sees why.
            return Ok(json!({"prepared": null, "changes": [], "held_back": held_back}));
        }
        if base.roster.head.number - anchor.roster.head.number >= crate::chain::MAX_NUMBER_STEP {
            // Only a stolen key numbers a roster this far (format 3.5).
            return Err("This epoch has no numbers left. Recover with the words, \
                        which starts the next epoch"
                .into());
        }
        let mut roster = Roster {
            head: Head {
                epoch: base.roster.head.epoch,
                number: base.roster.head.number + 1,
                signed_at_ms: (self.clock)(),
                link: Some(Link {
                    pin: held.pin,
                    previous: base.hash,
                    anchor: anchor.hash,
                }),
            },
            // R9: who may approve is the epoch's, unchanged. Only a
            // recovery-level key changes it.
            authority: anchor.roster.authority.clone(),
            members,
            guests,
            removed,
            restored: Vec::new(),
            mode,
            join: window_now,
            revocations: base.roster.revocations.clone(),
        };
        roster.normalize();
        // Phase 7: the web branch's authorities and revocation list.
        let web = if roster.authority.web.is_some() {
            match self
                .open_secret(WEB_AUTHORITY_KEY)
                .map_err(|e| e.to_string())
                .and_then(|k| {
                    if crate::web::is_current_key(&roster, &k) {
                        Ok(k)
                    } else {
                        Err("stale".to_owned())
                    }
                }) {
                Ok(suffix_key) => crate::web::at_approval(
                    &base.roster,
                    &mut roster,
                    &crate::web::ApprovalWeb {
                        suffix_key: &suffix_key,
                        web_keys: &web_keys,
                        renewal_keys,
                        guest_keys,
                        // The keys revoked authorities named that this
                        // machine has seen beyond the two rosters.
                        burned: &self
                            .web
                            .as_ref()
                            .map(|w| w.burned_keys(&base.roster))
                            .unwrap_or_default(),
                        now_ms: (self.clock)(),
                    },
                )?,
                Err(why) => {
                    warnings.push(if why == "stale" {
                        "This computer's working copy of the web authority's key is not the \
                         current one (the web root was replaced elsewhere): no web authority is \
                         signed by this approval. Approve from the computer that replaced it, or \
                         run replace-web-root with the words here"
                            .to_owned()
                    } else {
                        "This computer holds no working copy of the web authority's key: no web \
                         authority is signed by this approval"
                            .to_owned()
                    });
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        // Review H5: keepers that gave no new renewal key at a removal renew
        // nothing until the next approval; the operator hears it before yes.
        let unkeyed: Vec<&str> = web
            .iter()
            .filter(|c| c["web"] == "renewal-key-missing")
            .filter_map(|c| c["name"].as_str())
            .collect();
        if !unkeyed.is_empty() && web.iter().any(|c| c["web"] == "keeper-authorities-revoked") {
            let renewing = roster
                .members
                .iter()
                .filter(|m| m.duties.has(Duties::KEEPER) && m.renewal.is_some())
                .count();
            let until = roster
                .members
                .iter()
                .filter_map(|m| crate::web::pki::Info::read(m.web.as_deref()?).ok())
                .map(|i| i.not_after_ms)
                .min()
                .map_or("unknown".into(), crate::web::day);
            warnings.push(if renewing == 0 {
                format!(
                    "No keeper gave a new renewal key: after this removal no keeper renews web \
                     authorities until the next approval signs one. The machine authorities \
                     signed now last until {until}"
                )
            } else {
                format!(
                    "{} gave no new renewal key: it renews nothing until the next approval \
                     signs one",
                    unkeyed.join(", ")
                )
            });
        }
        if let Some(c) = web.iter().find(|c| {
            c["web"] == "guest-key-missing"
                && roster
                    .members
                    .iter()
                    .any(|m| c["name"] == m.name.as_str() && m.guest.is_none())
        }) {
            warnings.push(format!(
                "The guest issuer {} gave no new guest key: guests get no new certificates until \
                 the next approval signs one",
                c["name"].as_str().unwrap_or_default()
            ));
        }
        let body = roster.encode();
        Roster::parse(&body)?;
        let hash = doc::hex(&doc::roster_hash(&body));
        let cosigner = anchor.roster.authority.cosigner.as_ref();
        let preview = json!({
            "prepared": hash,
            "epoch": roster.head.epoch,
            "number": roster.head.number,
            "mode": mode_word(roster.mode),
            "changes": changes,
            "held_back": held_back,
            "removal": removal,
            "warnings": warnings,
            "web": web,
            "requires": {
                "prompt": true,
                "code": node.code_required(),
                "cosignature": cosigner.map(|c| c.application.clone()),
            },
            // What a co-signing security key signs (SSHSIG over these bytes).
            "signing_message": STANDARD.encode(doc::signing_message(DocType::Roster, &body)),
        });
        let mut approvals = self.approvals.lock().expect("approvals");
        let seq = approvals.next_seq;
        approvals.next_seq += 1;
        let table = if by_agent {
            &mut approvals.prepared_by_agents
        } else {
            &mut approvals.prepared
        };
        keep(
            table,
            hash,
            Prepared {
                seq,
                base: base.hash,
                body,
                preview: preview.clone(),
                invites,
            },
        );
        Ok(preview)
    }

    /// The saved code state; none yet is a fresh one. One that cannot be
    /// read is an error, never a fresh state (review).
    fn code_state(&self) -> std::result::Result<CodeState, String> {
        match fs::read(self.dir.join(CODE_STATE_FILE)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CodeState::default()),
            Err(e) => Err(e.to_string()),
            Ok(b) => serde_json::from_slice(&b).map_err(|e| e.to_string()),
        }
    }

    fn save_code_state(&self, state: &CodeState) -> Result<()> {
        koi_crypto::private::write_private(
            &self.dir.join(CODE_STATE_FILE),
            &serde_json::to_vec(state)?,
        )?;
        Ok(())
    }

    /// Opens a session with `code`, or says why not. The state is saved
    /// whatever the answer, so a restart forgets no wrong try and no used
    /// step.
    fn open_session(&self, approvals: &mut Approvals, code: &str) -> Result<()> {
        if !self.has_secret(code::SEAL_LABEL) {
            return Err(
                "This computer requires a code, and the code's secret is missing from its \
                 sealed folder. Approvals are refused until it is restored"
                    .into(),
            );
        }
        let secret = self.open_secret(code::SEAL_LABEL)?;
        let now = (self.clock)();
        let mut state = match self.code_state() {
            Ok(state) => state,
            Err(why) => {
                self.save_code_state(&code::unreadable(now))?;
                return Err(format!(
                    "This computer's code state could not be read ({why}), so no code is \
                     accepted for the next {} minutes: one used before must not open a \
                     session again. Nothing was approved",
                    code::UNREADABLE_WAIT_S.div_ceil(60)
                )
                .into());
            }
        };
        let checked = code::check(&mut state, &secret, code, now);
        self.save_code_state(&state)?;
        checked?;
        approvals.session_until_ms = now + code::SESSION_MS;
        Ok(())
    }

    /// Confirm, sign, deliver, report.
    async fn approve(&self, request: &Value) -> Result<Value> {
        let id = request
            .get("prepared")
            .and_then(Value::as_str)
            .ok_or("Name the prepared change")?;
        if request.get("confirmed").and_then(Value::as_bool) != Some(true) {
            return Err("The change was not confirmed".into());
        }
        if !self.has_secret(OPERATOR_KEY) {
            return Err(
                "This computer holds no operator key; only the operator computer approves".into(),
            );
        }
        let node = self.current().ok_or("This computer holds no roster")?;
        let links = node.links().ok_or("This computer holds no roster")?;
        let (body, preview, invites) = {
            let mut approvals = self.approvals.lock().expect("approvals");
            let prepared = approvals
                .prepared
                .get(id)
                .or_else(|| approvals.prepared_by_agents.get(id))
                .ok_or("No such prepared change. Prepare it again")?;
            if prepared.base != links.trust.held().current().hash {
                approvals.prepared.remove(id);
                approvals.prepared_by_agents.remove(id);
                return Err("The roster changed since this preview. Prepare it again".into());
            }
            let (body, preview, invites) = (
                prepared.body.clone(),
                prepared.preview.clone(),
                prepared.invites.clone(),
            );
            if node.code_required() && (self.clock)() >= approvals.session_until_ms {
                let code = request
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or("A code from the authenticator is required")?;
                self.open_session(&mut approvals, code)?;
            }
            (body, preview, invites)
        };
        let held = links.trust.held();
        let before = links.trust.view();
        let anchor = held.proof.starters.last().expect("genesis").clone();
        let mut extra = Vec::new();
        if let Some(cosigner) = &anchor.roster.authority.cosigner {
            let blob = STANDARD.decode(
                request
                    .get("cosignature")
                    .and_then(Value::as_str)
                    .ok_or("The security key's co-signature is required")?,
            )?;
            crate::cosign::verify(
                cosigner,
                &doc::signing_message(DocType::Roster, &body),
                &blob,
            )?;
            extra.push(Attestation {
                kind: AttestationKind::Cosignature,
                id: cosigner.id(),
                bytes: blob,
            });
        }
        let frame = {
            let pkcs8 = self.open_secret(OPERATOR_KEY)?;
            let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pkcs8)
                .map_err(|_| "Invalid operator key")?;
            let mut attestations = vec![doc::sign(DocType::Roster, &body, &key)?];
            attestations.extend(extra);
            doc::frame(DocType::Roster, &body, attestations)
        };
        let mut proof: Vec<Vec<u8>> = held
            .proof
            .starters
            .iter()
            .map(|s| s.bytes.to_vec())
            .collect();
        proof.push(frame);
        {
            // Signed: the preview is spent.
            let mut approvals = self.approvals.lock().expect("approvals");
            approvals.prepared.remove(id);
            approvals.prepared_by_agents.remove(id);
        }
        let outcome = node.offer(&proof, &[]).await?;
        if !matches!(outcome, Outcome::Adopted { .. }) {
            return Err("The signed roster was not adopted".into());
        }
        // The code session ends with the batch. The guests it added may be
        // signed for, once each, for one session.
        let added: Vec<String> = links
            .trust
            .held()
            .current()
            .roster
            .guests
            .iter()
            .filter(|g| {
                !held
                    .current()
                    .roster
                    .guests
                    .iter()
                    .any(|b| b.name == g.name)
            })
            .map(|g| g.name.clone())
            .collect();
        {
            let mut approvals = self.approvals.lock().expect("approvals");
            approvals.session_until_ms = 0;
            let until = (self.clock)() + code::SESSION_MS;
            for name in added {
                approvals.guests_approved.insert(name, until);
            }
        }
        // An invite is single-use once a signed roster admitted with it. The
        // roster is adopted whatever happens here, so a failure to record
        // that is reported with the approval, not as its failure.
        let warning = self.mark_used(&invites).err().map(|e| {
            format!(
                "The roster is approved, but recording its invites as used failed: {e}. Close \
                 the join window to retire them"
            )
        });
        links.desk().drop_listed(&links.trust.view().listed);
        let delivery = delivery(&node, &before).await;
        let s = node.status();
        Ok(json!({
            "approved": true,
            "roster": s.roster.map(|r| doc::hex(&r)),
            "number": s.number,
            "changes": preview["changes"],
            "delivery": delivery,
            "warning": warning,
        }))
    }

    /// Asks to join with a join string, as `name`: opens the machine with
    /// the string's pin when it has none, signs and keeps the request, and
    /// calls the string's addresses with it. The invite in the string tags
    /// the request and is not kept.
    async fn join(&self, string: &str, name: &str) -> Result<Value> {
        let string = crate::join::JoinString::parse(string)?;
        // The name's rules, before anything is opened or kept.
        doc::Request::parse(
            &doc::Request {
                pin: string.pin,
                key: doc::PublicKey::from_slice(&[0; doc::PUBLIC_KEY])?,
                name: name.into(),
                created_at_ms: 0,
                role: Role::Member,
                web_key: None,
            }
            .encode(),
        )
        .map_err(|_| format!("{name} is not a valid machine name"))?;
        let _turn = self.opening.lock().await;
        let (node, fresh) = match self.current() {
            Some(node) => (node, false),
            None => (self.open_node(Some(string.pin), Vec::new()).await?, true),
        };
        let joining = node.join(&string, name).await;
        if fresh {
            self.serve(node.clone());
        }
        let joining = joining?;
        tracing::info!(name, "Certmesh join request kept; asking");
        Ok(json!({
            "pin": doc::hex(&string.pin),
            "name": joining.name,
            "phrase": joining.phrase,
            "fingerprint": joining.fingerprint,
            "invite": joining.invite,
            "asking": joining.asking,
        }))
    }

    /// The held checkpoint, once the mesh has one other than its first
    /// roster (ADR-048 section 4).
    fn checkpoint_to_carry(&self) -> Option<Hash> {
        let held = self.current()?.links()?.trust.held();
        (held.checkpoint != held.pin).then_some(held.checkpoint)
    }

    /// A join string with no invite: the pin, the checkpoint and this
    /// computer's address. Admission then needs a fingerprint or a phrase.
    fn join_string(&self, at: Option<&str>) -> Result<Value> {
        let node = self.current().ok_or("This computer has no mesh")?;
        let pin = node.status().pin.ok_or("This computer has no mesh")?;
        let at = reachable(node.address(), at)?;
        let string = crate::join::JoinString {
            pin,
            checkpoint: self.checkpoint_to_carry(),
            invite: None,
            hints: vec![at],
        };
        Ok(json!({"join_string": string.format()}))
    }

    /// A one-machine invite for `name` inside the open join window, shown
    /// once inside a join string.
    fn invite(&self, name: &str, at: Option<&str>) -> Result<Value> {
        if !self.has_secret(OPERATOR_KEY) {
            return Err("Only the operator computer issues invites".into());
        }
        let node = self.current().ok_or("This computer has no mesh")?;
        let links = node.links().ok_or("This computer has no mesh")?;
        let held = links.trust.held();
        let now = (self.clock)();
        let window = held
            .current()
            .roster
            .join
            .filter(|w| w.deadline_ms > now)
            .ok_or("Open a join window first: an invite admits only inside one")?;
        let at = reachable(node.address(), at)?;
        let mut secret = Zeroizing::new([0u8; crate::request::INVITE_SECRET]);
        aws_lc_rs::rand::fill(&mut secret[..]).map_err(|_| "No random source")?;
        let mut invites = self.load_invites()?;
        // Invites of a window that ended admit nothing; they go.
        invites.0.retain(|i| i.window_deadline_ms > now);
        invites.0.push(StoredInvite {
            secret: doc::hex(&secret[..]),
            name: name.into(),
            used: false,
            window_deadline_ms: window.deadline_ms,
        });
        self.save_invites(&invites)?;
        let string = crate::join::JoinString {
            pin: held.pin,
            checkpoint: self.checkpoint_to_carry(),
            invite: Some(*secret),
            hints: vec![at],
        }
        .format();
        Ok(
            json!({"name": name, "join_string": string, "expires_ms": window.deadline_ms,
            "note": "Give this to the installer for that machine only. It is not shown again. \
                     It admits nothing after the join window closes."}),
        )
    }

    fn load_invites(&self) -> Result<Invites> {
        let path = self.dir.join(INVITES_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                koi_crypto::private::check_private(&[&path])?;
                Ok(serde_json::from_slice(&bytes)?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Invites::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn save_invites(&self, invites: &Invites) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(invites)?);
        koi_crypto::private::write_private(&self.dir.join(INVITES_FILE), &plain)?;
        Ok(())
    }

    /// The invites issued here, for the review.
    fn issued(&self) -> Result<Vec<crate::join::Issued>> {
        self.load_invites()?
            .0
            .iter()
            .map(|i| {
                let secret: [u8; crate::request::INVITE_SECRET] =
                    parse_pin(&i.secret).map_err(|_| "Invalid stored invite")?;
                Ok(crate::join::Issued {
                    invite: Arc::new(crate::request::Invite::from_secret(&secret)),
                    name: i.name.clone(),
                    used: i.used,
                    window_deadline_ms: Some(i.window_deadline_ms),
                })
            })
            .collect()
    }

    fn mark_used(&self, ids: &[Hash]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut invites = self.load_invites()?;
        for i in &mut invites.0 {
            let secret: [u8; crate::request::INVITE_SECRET] =
                parse_pin(&i.secret).map_err(|_| "Invalid stored invite")?;
            if ids.contains(&crate::request::Invite::from_secret(&secret).id) {
                i.used = true;
            }
        }
        self.save_invites(&invites)
    }

    /// Makes the code's secret, seals it, records in the journal that a code
    /// is required, and shows the enrollment once.
    async fn enable_code(&self) -> Result<Value> {
        let node = self.current().ok_or("This computer holds no roster")?;
        if node.code_required() {
            return Err("A code is already required".into());
        }
        if !self.has_secret(OPERATOR_KEY) {
            return Err("Only the operator computer approves; found a mesh first".into());
        }
        let mut secret = Zeroizing::new(vec![0u8; code::SECRET_BYTES]);
        aws_lc_rs::rand::fill(&mut secret[..]).map_err(|_| "No random source")?;
        let enroll = code::enrollment(&secret[..]);
        let seal = self.keep_secret(code::SEAL_LABEL, secret)?;
        node.require_code().await?;
        let mut answer = json!({"code_required": true, "enroll": enroll,
            "note": "Add this to an authenticator now. It is not shown again."});
        if let Some(seal) = seal {
            answer["seal"] = json!([seal]);
        }
        Ok(answer)
    }

    /// Fills in what status says about the operator and the protection.
    pub(super) fn describe(&self, status: &mut CertmeshStatus) {
        if self.held_back {
            *status = CertmeshStatus::held_back(self.account.clone());
            return;
        }
        status.account = self.account.clone();
        status.reach =
            koi_crypto::private::reach(&koi_crypto::private::process_account()).map(str::to_owned);
        status.operator_key = self.has_secret(OPERATOR_KEY);
        if let Some(web) = self.web.as_ref().map(|w| w.status()) {
            let when = |ms: Option<u64>| ms.map_or("unknown".into(), |m| format!("{m} ms"));
            if let Some(why) = &web.waiting {
                status
                    .attention
                    .push(crate::attention::item("web-key-waiting", why.clone()));
            }
            if let Some(name) = &web.guest_issuer_waiting {
                status.attention.push(crate::attention::item(
                    "guest-issuer-waiting",
                    format!(
                        "The guest issuer {name} holds no guest authority, so guests get no new \
                         certificates until the next approval signs its new guest key. \
                         Certificates already issued last until they expire"
                    ),
                ));
            }
            for name in &web.keepers_waiting {
                status.attention.push(crate::attention::item(
                    "keeper-renews-nothing",
                    format!(
                        "Keeper {name} holds no renewal authority, so it renews nothing until \
                         the next approval signs its new renewal key. This machine's web \
                         deadline is {}",
                        web.deadline_ms.map_or("unknown".into(), crate::web::day)
                    ),
                ));
            }
            match web.deadline.as_str() {
                "warning" if web.enabled => status.attention.push(crate::attention::item(
                    "web-deadline",
                    format!(
                        "The web deadline is near ({}): HTTPS between members fails closed then. \
                         Any approval renews the web authorities",
                        when(web.deadline_ms)
                    ),
                )),
                "passed" if web.enabled && web.host.is_some() && web.waiting.is_none() => {
                    status.attention.push(crate::attention::item(
                        "web-deadline",
                        "The web deadline has passed: HTTPS to this machine fails closed; \
                         machine trust continues. Any approval renews the web authorities"
                            .into(),
                    ))
                }
                _ => {}
            }
            status.web = Some(web);
        }
        let fault = self
            .authority_fault
            .lock()
            .expect("authority")
            .as_ref()
            .map(|e| {
                format!(
                    "Founding and approval are unavailable here: the local authority did not \
                     open ({e})."
                )
            });
        if status.roster.is_none() {
            status.protection = Protection::outside();
            status.protection.protects.extend(fault);
            return;
        }
        let code = status.code_required;
        let code_missing = code && !self.has_secret(code::SEAL_LABEL);
        if code_missing && status.operator_key {
            status.attention.push(crate::attention::item(
                "code-missing",
                "Approvals here need a code, and the code's secret is missing from this \
                 computer's sealed folder: approvals are refused until it is restored"
                    .into(),
            ));
        }
        let operators = self
            .current()
            .and_then(|n| n.links())
            .map(|l| {
                l.trust
                    .held()
                    .proof
                    .starters
                    .last()
                    .expect("genesis")
                    .roster
                    .authority
                    .operators
                    .len()
            })
            .unwrap_or(0);
        let mut protects = vec![format!(
            "Changes need an operator key: this mesh has {operators} operator computer{}.",
            if operators == 1 { "" } else { "s" }
        )];
        let mut takeover: Vec<String> = status.reach.iter().cloned().collect();
        takeover.push(
            "Anyone holding the 24 recovery words can take over the mesh, including who may \
             approve. Keep the sheet offline."
                .to_owned(),
        );
        match &status.cosigner {
            Some(application) => protects.push(format!(
                "Every change must also be co-signed by a security key ({application}). Members \
                 refuse a change without it. This is untested on hardware: only a software \
                 stand-in has been tried."
            )),
            None => protects.push("No security key co-signs changes.".into()),
        }
        if status.operator_key {
            protects.push(format!(
                "This computer holds an operator key, sealed by {}. Koi runs as {}.",
                koi_crypto::private::SEAL_STORE,
                self.account
            ));
            protects.push(if code_missing {
                "Approving here needs a code, and the code's secret is missing: approvals are \
                 refused until it is restored."
                    .into()
            } else if code {
                "Approving here needs a code from the authenticator, which opens a session for \
                 one batch, at most ten minutes."
                    .into()
            } else {
                "Approving here needs no code from an authenticator.".into()
            });
            let mut who = format!(
                "Anyone who can act as an administrator or as the account {} on this computer",
                self.account
            );
            if code {
                who.push_str(", with a code from the authenticator");
            }
            if status.cosigner.is_some() {
                who.push_str(" and the security key");
            }
            takeover.push(format!("{who} can admit and remove machines."));
        } else {
            protects.push(
                "This computer cannot approve changes; it follows rosters the operator signs."
                    .into(),
            );
        }
        protects.extend(fault);
        status.protection = Protection {
            protects,
            can_take_over: takeover,
        };
    }
}

/// Which members hold the new roster within `DELIVERY_WAIT`, and when the
/// others stop honoring the old one: the end of its window as this
/// computer knows it.
async fn delivery(node: &Node, before: &crate::trust::View) -> Value {
    let Some(links) = node.links() else {
        return Value::Null;
    };
    let held = links.trust.held();
    let now_hash = held.current().hash;
    let me = node.key();
    let members: Vec<(KeyId, String)> = held
        .current()
        .roster
        .members
        .iter()
        .filter(|m| m.key != me)
        .map(|m| (m.key, m.name.clone()))
        .collect();
    let keepers: Vec<KeyId> = held
        .current()
        .roster
        .members
        .iter()
        .filter(|m| m.duties.has(Duties::KEEPER))
        .map(|m| m.key)
        .collect();
    let start = tokio::time::Instant::now();
    loop {
        let views = links.links();
        let holds = |k: &KeyId| views.get(k).and_then(|v| v.holds) == Some(now_hash);
        if members.iter().all(|(k, _)| holds(k)) || start.elapsed() >= DELIVERY_WAIT {
            let (reached, waiting): (Vec<_>, Vec<_>) = members.iter().partition(|(k, _)| holds(k));
            let names =
                |v: &[&(KeyId, String)]| v.iter().map(|(_, n)| n.clone()).collect::<Vec<_>>();
            let lapse = match before.freshness {
                Freshness::Fresh { until_ms } => Some(until_ms),
                _ => None,
            };
            let summary = if waiting.is_empty() {
                format!("reached {} of {}", reached.len(), members.len())
            } else {
                let keeper_waiting: Vec<String> = waiting
                    .iter()
                    .filter(|(k, _)| keepers.contains(k))
                    .map(|(_, n)| n.clone())
                    .collect();
                format!(
                    "reached {} of {}; {}",
                    reached.len(),
                    members.len(),
                    lapse_words(lapse, &keeper_waiting)
                )
            };
            return json!({"summary": summary, "reached": names(&reached),
                "not_reached": names(&waiting), "old_roster_lapses_ms": lapse});
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// When the members a change has not reached stop honoring the old roster:
/// the end of the window this computer held it to, unless a keeper among
/// them keeps stamping it, in which case they learn it when they connect.
fn lapse_words(lapse: Option<u64>, keepers_not_reached: &[String]) -> String {
    match (lapse, keepers_not_reached.is_empty()) {
        (Some(at), true) => format!("the others lapse by {}", crate::attention::utc_minute(at)),
        (Some(at), false) => format!(
            "the others lapse by {}, except those that reach only keeper {}, which has not \
             received it and keeps stamping the old roster: they learn it when they connect",
            crate::attention::utc_minute(at),
            keepers_not_reached.join(", ")
        ),
        (None, _) => "the others keep the old roster until they connect: no window bounds it, \
                      because the mesh has no keeper"
            .to_owned(),
    }
}

/// What a removal will do, read from this computer's links now: the members
/// that hold a Joined link to this computer take the new roster at once and
/// refuse the removed machines within a second; the rest when they connect,
/// and no later than the end of the window they hold.
fn removal_preview(
    links: &crate::links::Links,
    after: &[Member],
    me: KeyId,
    names: &[String],
) -> Value {
    let views = links.links();
    let others: Vec<&Member> = after.iter().filter(|m| m.key != me).collect();
    let connected: Vec<String> = others
        .iter()
        .filter(|m| views.get(&m.key).is_some_and(|v| v.state == State::Joined))
        .map(|m| m.name.clone())
        .collect();
    let keepers_away: Vec<String> = others
        .iter()
        .filter(|m| m.duties.has(Duties::KEEPER) && !connected.contains(&m.name))
        .map(|m| m.name.clone())
        .collect();
    let lapse = match links.trust.view().freshness {
        Freshness::Fresh { until_ms } => Some(until_ms),
        _ => None,
    };
    let summary = format!(
        "{} stop{} being accepted by this computer at once, and by the {} member{} connected \
         to it now within a second of the approval; {}",
        names.join(", "),
        if names.len() == 1 { "s" } else { "" },
        connected.len(),
        if connected.len() == 1 { "" } else { "s" },
        if connected.len() == others.len() {
            "no other member holds the old roster".to_owned()
        } else {
            lapse_words(lapse, &keepers_away)
        }
    );
    json!({"summary": summary, "connected": connected, "members": others.len(),
        "old_roster_lapses_ms": lapse})
}

/// A signing request as PEM, or its DER in base64.
fn pem_or_base64(text: &str) -> Result<Vec<u8>> {
    let body: String = if text.contains("-----BEGIN") {
        text.lines()
            .map(str::trim)
            .skip_while(|l| !l.starts_with("-----BEGIN "))
            .skip(1)
            .take_while(|l| !l.starts_with("-----END "))
            .collect()
    } else {
        text.split_whitespace().collect()
    };
    Ok(STANDARD.decode(body).map_err(|_| "Not a signing request")?)
}
