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

use std::{collections::BTreeMap, fs, sync::Weak};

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
const SEALED_LABELS: [&str; 2] = [OPERATOR_KEY, code::SEAL_LABEL];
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
}

#[derive(Default)]
pub(super) struct Approvals {
    prepared: BTreeMap<String, Prepared>,
    prepared_by_agents: BTreeMap<String, Prepared>,
    next_seq: u64,
    /// The end of the session a code opened.
    session_until_ms: u64,
    /// The operator key made at `found-prepare`, until the first roster
    /// arrives. It never leaves this process unsealed.
    pending_operator: Option<Zeroizing<Vec<u8>>>,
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
const READS: [&str; 4] = ["status", "first-roster", "proof", "preview"];

impl CertmeshRuntime {
    fn command(
        &self,
        handle: &tokio::runtime::Handle,
        request: &Value,
        peer: Peer,
    ) -> Result<Value> {
        let op = request.get("op").and_then(Value::as_str).unwrap_or("");
        if peer != Peer::Administrator && !READS.contains(&op) {
            return Err(CHANGE_NEEDS_ADMINISTRATION.into());
        }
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
                self.prepare(&change, false)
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
            _ => Err("Unknown request".into()),
        }
    }

    /// Keeps a secret made in this run. On Windows it is sealed and written
    /// now. On Linux it is held in memory, and the answer to give the
    /// command line, which seals it as root, is returned.
    fn keep_secret(&self, label: &'static str, plain: Zeroizing<Vec<u8>>) -> Result<Option<Value>> {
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
    fn has_secret(&self, label: &str) -> bool {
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
    fn forget_secret(&self, label: &str) {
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
        Ok(json!({"operator_key": public, "machine": doc::hex(&me)}))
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
        let seal = self.keep_secret(OPERATOR_KEY, pending)?;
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
        if let Some(seal) = seal {
            answer["seal"] = json!([seal]);
        }
        Ok(answer)
    }

    /// For an agent over HTTP or MCP: the preview, signed by nothing.
    pub fn prepare_by_agent(&self, change: &ChangeRequest) -> Result<Value> {
        self.prepare(change, true)
    }

    /// The next roster with the asked change, and a preview of it.
    fn prepare(&self, change: &ChangeRequest, by_agent: bool) -> Result<Value> {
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
            changes.push(json!({"remove": name, "key": doc::hex(&gone.key)}));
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
                changes.push(json!({"duty": "keeper", "name": d.name,
                    "change": if d.keeper { "assign" } else { "release" }}));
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
        if changes.is_empty() {
            return Err("Nothing to change".into());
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
            guests: base.roster.guests.clone(),
            removed,
            restored: Vec::new(),
            mode,
            join: base.roster.join,
            revocations: base.roster.revocations.clone(),
        };
        roster.normalize();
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
            },
        );
        Ok(preview)
    }

    fn code_state(&self) -> CodeState {
        fs::read(self.dir.join(CODE_STATE_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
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
        let mut state = self.code_state();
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
        let (body, preview) = {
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
            let (body, preview) = (prepared.body.clone(), prepared.preview.clone());
            if node.code_required() && (self.clock)() >= approvals.session_until_ms {
                let code = request
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or("A code from the authenticator is required")?;
                self.open_session(&mut approvals, code)?;
            }
            (body, preview)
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
        // The code session ends with the batch.
        self.approvals.lock().expect("approvals").session_until_ms = 0;
        let delivery = delivery(&node, &before).await;
        let s = node.status();
        Ok(json!({
            "approved": true,
            "roster": s.roster.map(|r| doc::hex(&r)),
            "number": s.number,
            "changes": preview["changes"],
            "delivery": delivery,
        }))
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
                format!("reached every member ({})", members.len())
            } else {
                format!(
                    "reached {} of {}; the others keep the old roster until they connect{}",
                    reached.len(),
                    members.len(),
                    if lapse.is_some() {
                        ", and stop honoring it when its window ends"
                    } else {
                        ""
                    }
                )
            };
            return json!({"summary": summary, "reached": names(&reached),
                "not_reached": names(&waiting), "old_roster_lapses_ms": lapse});
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
