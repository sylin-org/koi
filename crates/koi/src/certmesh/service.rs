//! Certmesh runtime service orchestrating pure `koi-roster` ADR-048 state and
//! publishing live `machines`, `links`, `knocks`, and `attention` rows into
//! `Kernel`.

use crate::kernel::Kernel;
use crate::kernel::persist::{PersistError, StateDir};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS;
use koi_roster::{
    AdmissionEvidence, Duty, InviteSecret, JoinRequest, JoinString, KeyPair, LinkTable,
    MachineKeyId, MemberEntry, MeshStore, PeerAddress, RecoverySheet, RemovalPreview, RosterBody,
    RosterMode, SignedRoster, SpacePin, WaitPolicy, sample_check_indices,
};
use koi_wire::{AttentionRow, Coverage, KnockRow, LinkRow, MachineRow};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CertmeshError {
    #[error("certmesh crypto error: {0}")]
    Crypto(#[from] koi_roster::CryptoError),
    #[error("certmesh roster error: {0}")]
    Roster(#[from] koi_roster::RosterError),
    #[error("certmesh join error: {0}")]
    Join(#[from] koi_roster::JoinError),
    #[error("certmesh words error: {0}")]
    Words(#[from] koi_roster::WordsError),
    #[error("certmesh persistence error: {0}")]
    Persist(#[from] PersistError),
    #[error("no active space founded on this machine")]
    NotFounded,
    #[error("this machine does not hold an operator key")]
    NoOperatorKey,
    #[error("a space is already active on this machine")]
    AlreadyInSpace,
    #[error("invalid request: {0}")]
    Invalid(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FoundSpaceRequest {
    pub name: String,
    pub suffix: String,
    #[serde(default = "default_mode")]
    pub mode: RosterMode,
    /// Optional 24 recovery words generated in the UI; if omitted, Koi generates a fresh sheet.
    #[serde(default)]
    pub recovery_words: Option<Vec<String>>,
    #[serde(default)]
    pub machine_name: Option<String>,
}

fn default_mode() -> RosterMode {
    RosterMode::Automatic
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FoundSpaceResponse {
    pub pin: String,
    pub space_name: String,
    pub suffix: String,
    pub machine_key_id: String,
    pub recovery_words: Vec<String>,
    pub spot_check_indices: [usize; 3],
    pub epoch: u64,
    pub number: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteRequest {
    #[serde(default)]
    pub keeper_hints: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteResponse {
    pub pin: String,
    pub join_string: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinSpaceRequest {
    pub join_string: String,
    #[serde(default)]
    pub machine_name: Option<String>,
    #[serde(default)]
    pub address_hint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinSpaceResponse {
    pub pin: String,
    pub machine_key_id: String,
    pub phrase: [String; 4],
    pub request: JoinRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdmitBatchRequest {
    pub request_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdmitBatchResponse {
    pub admitted: usize,
    pub epoch: u64,
    pub number: u64,
    pub proof_chain: Vec<SignedRoster>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoveMemberRequest {
    pub machine_key_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoveMemberResponse {
    pub removed_key_id: String,
    pub epoch: u64,
    pub number: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenameMemberRequest {
    pub machine_key_id: String,
    pub new_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenameMemberResponse {
    pub machine_key_id: String,
    pub old_name: String,
    pub new_name: String,
    pub epoch: u64,
    pub number: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRenameRow {
    pub machine_key_id: String,
    pub current_name: String,
    pub requested_name: String,
    pub requested_at_ms: u64,
}

struct PendingKnock {
    request: JoinRequest,
    evidence_kind: AdmissionEvidence,
    evidence_summary: String,
    received_at_ms: u64,
}

const CERTMESH_JOURNAL_FILE: &str = "certmesh.journal.json";
const CERTMESH_JOURNAL_SCHEMA: u32 = 1;

#[derive(Serialize, Deserialize)]
struct CertmeshJournal {
    local_name: String,
    machine_key_pkcs8_b64: String,
    operator_key_pkcs8_b64: Option<String>,
    pin: Option<String>,
    checkpoint: Option<String>,
    proof_chain: Vec<SignedRoster>,
}

struct CertmeshState {
    machine_key: KeyPair,
    local_name: String,
    operator_key: Option<KeyPair>,
    store: MeshStore,
    links: LinkTable,
    active_invite: Option<InviteSecret>,
    pending_knocks: BTreeMap<String, PendingKnock>,
}

/// Coordinates ADR-048 Certmesh state, ceremonies, and reactive `Kernel` tables.
pub struct CertmeshService {
    kernel: Arc<Kernel>,
    state_dir: Option<Arc<StateDir>>,
    state: Mutex<CertmeshState>,
}

impl CertmeshService {
    pub fn new(
        kernel: Arc<Kernel>,
        local_name: impl Into<String>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let machine_key = KeyPair::generate()?;
        let own_id = machine_key.key_id();
        let service = Arc::new(Self {
            kernel,
            state_dir: None,
            state: Mutex::new(CertmeshState {
                machine_key,
                local_name: local_name.into(),
                operator_key: None,
                store: MeshStore::outside(own_id.clone()),
                links: LinkTable::new(own_id, WaitPolicy::default()),
                active_invite: None,
                pending_knocks: BTreeMap::new(),
            }),
        });
        service.publish_snapshot();
        Ok(service)
    }

    /// Opens a crash-safe, durably backed Certmesh service in `state_dir`.
    /// Reloads existing machine/operator keys and verifies the persisted proof
    /// chain cleanly on startup; fails closed if the journal is corrupt.
    pub fn open_with_state_dir(
        kernel: Arc<Kernel>,
        default_local_name: impl Into<String>,
        state_dir: Arc<StateDir>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let loaded: Option<(u32, CertmeshJournal)> =
            state_dir.read_versioned(CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA)?;

        let (machine_key, operator_key, local_name, store, mut links) = match loaded {
            Some((_, journal)) => {
                let mk_bytes = BASE64
                    .decode(&journal.machine_key_pkcs8_b64)
                    .map_err(|e| CertmeshError::Invalid(format!("bad machine key base64: {e}")))?;
                let machine_key = KeyPair::from_pkcs8(&mk_bytes)?;
                let operator_key = match journal.operator_key_pkcs8_b64 {
                    Some(b64) => {
                        let ok_bytes = BASE64.decode(&b64).map_err(|e| {
                            CertmeshError::Invalid(format!("bad operator key base64: {e}"))
                        })?;
                        Some(KeyPair::from_pkcs8(&ok_bytes)?)
                    }
                    None => None,
                };
                let own_id = machine_key.key_id();
                let mut store = match journal.pin {
                    Some(pin) => {
                        MeshStore::asking(own_id.clone(), SpacePin(pin), journal.checkpoint.clone())
                    }
                    None => MeshStore::outside(own_id.clone()),
                };
                if !journal.proof_chain.is_empty() {
                    store.apply_proof(&journal.proof_chain)?;
                }
                let mut links = LinkTable::new(own_id, WaitPolicy::default());
                let active_keys = store.active_member_keys();
                links.sync_roster(&active_keys);
                (machine_key, operator_key, journal.local_name, store, links)
            }
            None => {
                let machine_key = KeyPair::generate()?;
                let own_id = machine_key.key_id();
                let links = LinkTable::new(own_id.clone(), WaitPolicy::default());
                (
                    machine_key,
                    None,
                    default_local_name.into(),
                    MeshStore::outside(own_id),
                    links,
                )
            }
        };

        let active_keys = store.active_member_keys();
        links.sync_roster(&active_keys);

        let service = Arc::new(Self {
            kernel,
            state_dir: Some(state_dir),
            state: Mutex::new(CertmeshState {
                machine_key,
                local_name,
                operator_key,
                store,
                links,
                active_invite: None,
                pending_knocks: BTreeMap::new(),
            }),
        });
        service.publish_snapshot();
        Ok(service)
    }

    fn persist_locked(&self, guard: &CertmeshState) -> Result<(), CertmeshError> {
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        let mk_pkcs8 = guard.machine_key.to_pkcs8()?;
        let op_pkcs8_b64 = match &guard.operator_key {
            Some(op) => Some(BASE64.encode(op.to_pkcs8()?.as_slice())),
            None => None,
        };
        let journal = CertmeshJournal {
            local_name: guard.local_name.clone(),
            machine_key_pkcs8_b64: BASE64.encode(mk_pkcs8.as_slice()),
            operator_key_pkcs8_b64: op_pkcs8_b64,
            pin: guard.store.pin().map(|p| p.0.clone()),
            checkpoint: guard.store.checkpoint().map(ToOwned::to_owned),
            proof_chain: guard.store.proof_chain(),
        };
        dir.write_versioned(CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA, &journal)?;
        Ok(())
    }

    pub fn local_key_id(&self) -> MachineKeyId {
        self.state
            .lock()
            .expect("certmesh lock poisoned")
            .machine_key
            .key_id()
    }

    /// Ceremony 1: Found a new private space with an offline 24-word recovery key.
    pub fn found_space(&self, req: FoundSpaceRequest) -> Result<FoundSpaceResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        if guard.store.pin().is_some() {
            return Err(CertmeshError::AlreadyInSpace);
        }

        let space_name = req.name.trim().to_owned();
        let suffix = req.suffix.trim().trim_matches('.').to_ascii_lowercase();
        if space_name.is_empty() || suffix.is_empty() {
            return Err(CertmeshError::Invalid(
                "space name and suffix must be non-empty".into(),
            ));
        }

        let sheet = match req.recovery_words {
            Some(words) if words.len() == 24 => {
                let joined = words.join(" ");
                match RecoverySheet::parse(&joined) {
                    Ok(valid) => valid,
                    Err(_) => RecoverySheet::generate(),
                }
            }
            _ => RecoverySheet::generate(),
        };

        let recovery_key = sheet.derive_recovery_key()?;
        let operator_key = KeyPair::generate()?;
        let own_key_id = guard.machine_key.key_id();
        let own_public_key = guard.machine_key.public_key().clone();
        let machine_name = req
            .machine_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| guard.local_name.clone());

        let body = RosterBody {
            space_name: space_name.clone(),
            suffix: suffix.clone(),
            mode: req.mode,
            epoch: 0,
            number: 1,
            prev_hash: None,
            recovery_key_id: recovery_key.key_id(),
            recovery_public_key: recovery_key.public_key().clone(),
            operator_key_id: operator_key.key_id(),
            operator_public_key: operator_key.public_key().clone(),
            members: vec![MemberEntry {
                key_id: own_key_id.clone(),
                public_key: own_public_key,
                name: machine_name.clone(),
                duties: vec![Duty::Keeper, Duty::LanNames],
                evidence: AdmissionEvidence::Recovery,
                admitted_at_ms: now_ms,
            }],
            removed_keys: Vec::new(),
            restored_keys: Vec::new(),
            stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
            signed_at_ms: now_ms,
        };

        let genesis = SignedRoster::sign(body, &recovery_key, None)?;
        let pin = SpacePin(genesis.hash.clone());
        let spot_check_indices = sample_check_indices(&pin);

        let store = MeshStore::from_genesis(own_key_id.clone(), genesis, true)?;
        let active_keys = store.active_member_keys();
        guard.links.sync_roster(&active_keys);
        guard.store = store;
        guard.operator_key = Some(operator_key);
        guard.local_name = machine_name;
        guard.pending_knocks.clear();
        guard.active_invite = None;

        self.persist_locked(&guard)?;
        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.founded",
            space_name.clone(),
            format!(
                "Founded space `{space_name}` ({suffix}), pin {}",
                &pin.0[..12]
            ),
        );

        let recovery_words = sheet.words().iter().map(|w| (*w).to_owned()).collect();
        Ok(FoundSpaceResponse {
            pin: pin.0,
            space_name,
            suffix,
            machine_key_id: own_key_id.0,
            recovery_words,
            spot_check_indices,
            epoch: 0,
            number: 1,
        })
    }

    /// Ceremony 2a: Open a bounded join window and produce one copy-pasteable join string.
    pub fn open_invite(&self, req: InviteRequest) -> Result<InviteResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        let pin = guard
            .store
            .pin()
            .cloned()
            .ok_or(CertmeshError::NotFounded)?;
        let checkpoint = guard.store.checkpoint().map(ToOwned::to_owned);
        let secret = InviteSecret::generate();
        let hints: Vec<PeerAddress> = req.keeper_hints.into_iter().map(PeerAddress).collect();
        let join_string =
            JoinString::new(pin.clone(), checkpoint, hints, Some(secret.clone()))?.encode()?;
        guard.active_invite = Some(secret);

        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.invite_opened",
            pin.0.clone(),
            "Opened join window with invite token",
        );

        Ok(InviteResponse {
            pin: pin.0,
            join_string,
        })
    }

    /// Ceremony 2b (Joining side): Parse join string, enter `Asking`, and create self-signed `JoinRequest`.
    pub fn join_space(&self, req: JoinSpaceRequest) -> Result<JoinSpaceResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        if guard.store.pin().is_some() {
            return Err(CertmeshError::AlreadyInSpace);
        }

        let parsed = JoinString::decode(req.join_string.trim())?;
        let machine_name = req
            .machine_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| guard.local_name.clone());
        let addr_hint = req.address_hint.unwrap_or_else(|| "127.0.0.1:5642".into());

        let join_req = JoinRequest::create(
            &parsed.pin,
            machine_name.clone(),
            &guard.machine_key,
            Some(PeerAddress(addr_hint)),
            now_ms,
            parsed.invite.as_ref(),
        )?;
        let phrase_refs = join_req.phrase()?;
        let phrase = [
            phrase_refs[0].to_owned(),
            phrase_refs[1].to_owned(),
            phrase_refs[2].to_owned(),
            phrase_refs[3].to_owned(),
        ];

        let own_id = guard.machine_key.key_id();
        guard.store = MeshStore::asking(own_id.clone(), parsed.pin.clone(), parsed.checkpoint);
        guard.local_name = machine_name;

        self.persist_locked(&guard)?;
        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.joining",
            parsed.pin.0.clone(),
            format!("Entered Asking state for space {}", &parsed.pin.0[..12]),
        );

        Ok(JoinSpaceResponse {
            pin: parsed.pin.0,
            machine_key_id: own_id.0,
            phrase,
            request: join_req,
        })
    }

    /// Ceremony 2c (Keeper/Operator side): Verify an incoming knock and surface it live on `knocks`.
    pub fn receive_knock(&self, request: JoinRequest) -> Result<KnockRow, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        let pin = guard
            .store
            .pin()
            .cloned()
            .ok_or(CertmeshError::NotFounded)?;

        request.verify(&pin)?;
        let phrase = request.phrase()?.join(" ");

        let (evidence_kind, evidence_summary) = match &guard.active_invite {
            Some(secret) if request.verify_invite(&pin, secret).unwrap_or(false) => (
                AdmissionEvidence::Invite,
                format!("Invite verified · phrase: {phrase}"),
            ),
            _ => (AdmissionEvidence::Phrase, format!("Phrase: {phrase}")),
        };

        let collision_warning = guard
            .store
            .current()
            .and_then(|r| {
                r.body
                    .members
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case(&request.requested_name))
            })
            .map(|m| {
                format!(
                    "Name `{}` already belongs to {}",
                    m.name,
                    &m.key_id.0[..12.min(m.key_id.0.len())]
                )
            })
            .unwrap_or_default();

        let row = KnockRow {
            request_id: request.request_id.clone(),
            requested_name: request.requested_name.clone(),
            machine_key_id: request.machine_key_id.0.clone(),
            address: request
                .address_hint
                .as_ref()
                .map(|a| a.0.clone())
                .unwrap_or_default(),
            evidence_kind: evidence_kind_str(evidence_kind).to_owned(),
            evidence_summary: evidence_summary.clone(),
            collision_warning,
            received_at_ms: now_ms,
        };

        guard.pending_knocks.insert(
            request.request_id.clone(),
            PendingKnock {
                request,
                evidence_kind,
                evidence_summary,
                received_at_ms: now_ms,
            },
        );

        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.knock_received",
            row.requested_name.clone(),
            format!(
                "Machine `{}` knocked ({})",
                row.requested_name, row.evidence_kind
            ),
        );
        Ok(row)
    }

    /// Ceremony 2d (Operator side): Sign one roster admitting a whole batch of knocks.
    pub fn admit_batch(&self, req: AdmitBatchRequest) -> Result<AdmitBatchResponse, CertmeshError> {
        if req.request_ids.is_empty() {
            return Err(CertmeshError::Invalid("no request_ids selected".into()));
        }
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        let current = guard
            .store
            .current()
            .cloned()
            .ok_or(CertmeshError::NotFounded)?;
        let op_key = guard
            .operator_key
            .as_ref()
            .ok_or(CertmeshError::NoOperatorKey)?;

        let mut next_body = current.body.clone();
        next_body.number += 1;
        next_body.prev_hash = Some(current.hash.clone());
        next_body.signed_at_ms = now_ms;
        next_body.restored_keys.clear();

        let mut admitted_names = Vec::new();
        for req_id in &req.request_ids {
            let pending = guard
                .pending_knocks
                .get(req_id)
                .ok_or_else(|| CertmeshError::Invalid(format!("unknown knock `{req_id}`")))?;
            next_body.members.push(MemberEntry {
                key_id: pending.request.machine_key_id.clone(),
                public_key: pending.request.public_key.clone(),
                name: pending.request.requested_name.clone(),
                duties: Vec::new(),
                evidence: pending.evidence_kind,
                admitted_at_ms: now_ms,
            });
            admitted_names.push(pending.request.requested_name.clone());
        }

        let signed = SignedRoster::sign(next_body, op_key, None)?;
        let epoch = signed.body.epoch;
        let number = signed.body.number;
        guard.store.apply_roster(signed)?;

        for req_id in &req.request_ids {
            guard.pending_knocks.remove(req_id);
        }

        let active_keys = guard.store.active_member_keys();
        guard.links.sync_roster(&active_keys);
        let proof_chain = guard.store.proof_chain();

        self.persist_locked(&guard)?;
        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.admitted",
            admitted_names.join(", "),
            format!(
                "Admitted {} machine(s) in roster #{epoch}.{number}",
                admitted_names.len()
            ),
        );

        Ok(AdmitBatchResponse {
            admitted: admitted_names.len(),
            epoch,
            number,
            proof_chain,
        })
    }

    /// Preview impact before removing a member (drives the Preview → Confirm modal/CLI).
    pub fn preview_removal(&self, key_id: &str) -> Result<RemovalPreview, CertmeshError> {
        let guard = self.state.lock().expect("certmesh lock poisoned");
        Ok(guard
            .store
            .preview_removal(&MachineKeyId(key_id.to_owned()))?)
    }

    /// Removes a member from the roster, immediately dropping and deleting its link.
    pub fn remove_member(
        &self,
        req: RemoveMemberRequest,
    ) -> Result<RemoveMemberResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        let current = guard
            .store
            .current()
            .cloned()
            .ok_or(CertmeshError::NotFounded)?;
        let op_key = guard
            .operator_key
            .as_ref()
            .ok_or(CertmeshError::NoOperatorKey)?;

        let target = MachineKeyId(req.machine_key_id.clone());
        let removed_name = current
            .body
            .member(&target)
            .map(|m| m.name.clone())
            .ok_or_else(|| CertmeshError::Invalid(format!("member `{}` not found", target.0)))?;

        let mut next_body = current.body.clone();
        next_body.number += 1;
        next_body.prev_hash = Some(current.hash.clone());
        next_body.signed_at_ms = now_ms;
        next_body.restored_keys.clear();
        next_body.members.retain(|m| m.key_id != target);
        if !next_body.removed_keys.contains(&target) {
            next_body.removed_keys.push(target.clone());
        }

        let signed = SignedRoster::sign(next_body, op_key, None)?;
        let epoch = signed.body.epoch;
        let number = signed.body.number;
        guard.store.apply_roster(signed)?;

        let active_keys = guard.store.active_member_keys();
        guard.links.sync_roster(&active_keys);

        self.persist_locked(&guard)?;
        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.removed",
            removed_name.clone(),
            format!("Removed `{removed_name}` in roster #{epoch}.{number}"),
        );

        Ok(RemoveMemberResponse {
            removed_key_id: target.0,
            epoch,
            number,
        })
    }

    /// Renames an active member in-place without rotating its ML-DSA-65 identity
    /// or consuming a removal-memory slot, enforcing case-insensitive DNS-label uniqueness.
    pub fn rename_member(
        &self,
        req: RenameMemberRequest,
    ) -> Result<RenameMemberResponse, CertmeshError> {
        let new_name = req.new_name.trim().to_owned();
        let new_label = koi_wire::sanitize_dns_label(&new_name);
        if new_name.is_empty() || new_label.is_empty() {
            return Err(CertmeshError::Invalid(
                "new machine name must contain at least one DNS-safe character".into(),
            ));
        }

        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        let current = guard
            .store
            .current()
            .cloned()
            .ok_or(CertmeshError::NotFounded)?;
        let op_key = guard
            .operator_key
            .as_ref()
            .ok_or(CertmeshError::NoOperatorKey)?;

        let target = MachineKeyId(req.machine_key_id.clone());
        let old_name = current
            .body
            .member(&target)
            .map(|m| m.name.clone())
            .ok_or_else(|| CertmeshError::Invalid(format!("member `{}` not found", target.0)))?;

        if let Some(conflict) = current
            .body
            .members
            .iter()
            .find(|m| m.key_id != target && koi_wire::sanitize_dns_label(&m.name) == new_label)
        {
            return Err(CertmeshError::Invalid(format!(
                "machine name `{new_name}` collides with existing member `{}`",
                conflict.name
            )));
        }

        if old_name == new_name {
            return Ok(RenameMemberResponse {
                machine_key_id: target.0,
                old_name,
                new_name,
                epoch: current.body.epoch,
                number: current.body.number,
            });
        }

        let mut next_body = current.body.clone();
        next_body.number += 1;
        next_body.prev_hash = Some(current.hash.clone());
        next_body.signed_at_ms = now_ms;
        next_body.restored_keys.clear();
        if let Some(member) = next_body.members.iter_mut().find(|m| m.key_id == target) {
            member.name = new_name.clone();
        }

        let signed = SignedRoster::sign(next_body, op_key, None)?;
        let epoch = signed.body.epoch;
        let number = signed.body.number;
        guard.store.apply_roster(signed)?;
        if guard.machine_key.key_id() == target {
            guard.local_name = new_name.clone();
        }

        self.persist_locked(&guard)?;
        self.publish_locked(&guard, now_ms);
        self.kernel.record_activity(
            "certmesh.renamed",
            new_name.clone(),
            format!("Renamed `{old_name}` to `{new_name}` in roster #{epoch}.{number}"),
        );

        Ok(RenameMemberResponse {
            machine_key_id: target.0,
            old_name,
            new_name,
            epoch,
            number,
        })
    }

    /// Adopts a proof chain received from a peer (e.g., completing `Asking -> Member`).
    pub fn apply_proof_chain(&self, chain: &[SignedRoster]) -> Result<(), CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self.state.lock().expect("certmesh lock poisoned");
        guard.store.apply_proof(chain)?;
        let active_keys = guard.store.active_member_keys();
        guard.links.sync_roster(&active_keys);
        self.persist_locked(&guard)?;
        self.publish_locked(&guard, now_ms);
        Ok(())
    }

    pub fn publish_snapshot(&self) {
        let now_ms = self.kernel.now_ms();
        let guard = self.state.lock().expect("certmesh lock poisoned");
        self.publish_locked(&guard, now_ms);
    }

    fn publish_locked(&self, guard: &CertmeshState, now_ms: u64) {
        let own_id = guard.machine_key.key_id();
        let node_state = guard.store.node_state(now_ms, &guard.links);
        let node_state_str = match &node_state {
            koi_roster::NodeState::Outside => "outside".to_owned(),
            koi_roster::NodeState::Asking => "asking".to_owned(),
            koi_roster::NodeState::Member => "member".to_owned(),
            koi_roster::NodeState::CutOff { reason } => format!("cut_off:{reason:?}"),
        };

        let mut machines = Vec::new();
        let mut links = Vec::new();

        if let Some(current) = guard.store.current() {
            let mut name_by_key: BTreeMap<&str, &str> = BTreeMap::new();
            for m in &current.body.members {
                name_by_key.insert(&m.key_id.0, &m.name);
                let duties = m
                    .duties
                    .iter()
                    .map(|d| match d {
                        Duty::Keeper => "keeper",
                        Duty::GuestIssuer => "guest_issuer",
                        Duty::LanNames => "lan_names",
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let is_local = m.key_id == own_id;
                machines.push(MachineRow {
                    machine_key_id: m.key_id.0.clone(),
                    name: m.name.clone(),
                    is_local,
                    duties,
                    state: if is_local {
                        node_state_str.clone()
                    } else {
                        "listed".into()
                    },
                    web_root_status: "ready".into(),
                    adopted_epoch: current.body.epoch,
                    adopted_number: current.body.number,
                });
            }

            for (peer_id, link) in guard.links.iter() {
                links.push(LinkRow {
                    peer_key_id: peer_id.0.clone(),
                    peer_name: name_by_key
                        .get(peer_id.0.as_str())
                        .copied()
                        .unwrap_or("unknown")
                        .to_owned(),
                    state: link.state.as_str().to_owned(),
                    address: link
                        .address
                        .as_ref()
                        .map(|a| a.0.clone())
                        .unwrap_or_default(),
                    address_proven: link.address_proven,
                    peer_can_call_us: link.state == koi_roster::LinkState::Joined,
                });
            }
        }

        let mut knocks = Vec::new();
        for (req_id, pending) in &guard.pending_knocks {
            let collision_warning = guard
                .store
                .current()
                .and_then(|r| {
                    r.body
                        .members
                        .iter()
                        .find(|m| m.name.eq_ignore_ascii_case(&pending.request.requested_name))
                })
                .map(|m| format!("Collides with existing member `{}`", m.name))
                .unwrap_or_default();

            knocks.push(KnockRow {
                request_id: req_id.clone(),
                requested_name: pending.request.requested_name.clone(),
                machine_key_id: pending.request.machine_key_id.0.clone(),
                address: pending
                    .request
                    .address_hint
                    .as_ref()
                    .map(|a| a.0.clone())
                    .unwrap_or_default(),
                evidence_kind: evidence_kind_str(pending.evidence_kind).to_owned(),
                evidence_summary: pending.evidence_summary.clone(),
                collision_warning,
                received_at_ms: pending.received_at_ms,
            });
        }

        let attention: Vec<AttentionRow> = guard
            .store
            .attention(now_ms, &guard.links)
            .into_iter()
            .enumerate()
            .map(|(i, item)| map_attention_item(i, item))
            .collect();

        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .links
            .publish_if_changed(links, Coverage::Available, rev);
        self.kernel
            .store()
            .knocks
            .publish_if_changed(knocks, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);
    }
}

fn evidence_kind_str(kind: AdmissionEvidence) -> &'static str {
    match kind {
        AdmissionEvidence::Recovery => "recovery",
        AdmissionEvidence::Invite => "invite",
        AdmissionEvidence::Fingerprint => "fingerprint",
        AdmissionEvidence::Phrase => "phrase",
        AdmissionEvidence::NameAndAddress => "name_and_address",
    }
}

fn map_attention_item(idx: usize, item: koi_roster::AttentionItem) -> AttentionRow {
    use koi_roster::AttentionItem;
    let (code, severity, summary, next_action) = match item {
        AttentionItem::NoKeeper => (
            "no_keeper",
            "warn",
            "Space has no keeper; roster freshness is not enforced.".to_owned(),
            "Assign the Keeper duty to at least one always-on member.".to_owned(),
        ),
        AttentionItem::SingleKeeper => (
            "single_keeper",
            "info",
            "Space has only one keeper; losing it pauses peer trust after the stamp window."
                .to_owned(),
            "Assign a second always-on member as Keeper for redundancy.".to_owned(),
        ),
        AttentionItem::StaleRoster { expired_at_ms } => (
            "stale_roster",
            "danger",
            format!("Roster freshness expired at {expired_at_ms}ms."),
            "Bring a keeper online so it can issue a fresh stamp.".to_owned(),
        ),
        AttentionItem::ClockSkew => (
            "clock_skew",
            "warn",
            "Local clock disagrees with roster timestamps.".to_owned(),
            "Check NTP / system clock synchronization on this machine.".to_owned(),
        ),
        AttentionItem::CutOff { reason } => (
            "cut_off",
            "danger",
            format!("This machine is cut off from the space ({reason:?})."),
            "Reconnect to a keeper or leave and rejoin if this machine was removed.".to_owned(),
        ),
        AttentionItem::WeakEvidenceMembers { names } => (
            "weak_evidence",
            "info",
            format!(
                "Members admitted on name/address evidence only: {}",
                names.join(", ")
            ),
            "Review these members if your LAN is shared.".to_owned(),
        ),
        AttentionItem::RetiredRecoveryAttempted => (
            "retired_recovery",
            "danger",
            "A roster signed under a retired recovery key was offered and rejected.".to_owned(),
            "Verify that every member holds the current checkpoint.".to_owned(),
        ),
        AttentionItem::NearRemovalLimit { remembered, limit } => (
            "near_removal_limit",
            "warn",
            format!("Remembered removals ({remembered}/{limit}) are nearing the limit."),
            "Issue an epoch-starting recovery roster to compact old removals.".to_owned(),
        ),
        AttentionItem::RecoverySheetUnverified => (
            "recovery_sheet_unverified",
            "warn",
            "Recovery sheet has not been spot-checked yet.".to_owned(),
            "Complete the 3-word spot check to confirm your 24-word backup.".to_owned(),
        ),
    };
    AttentionRow {
        attention_id: format!("certmesh:{code}:{idx}"),
        severity: severity.to_owned(),
        category: "certmesh".into(),
        subject: code.to_owned(),
        summary,
        next_action,
    }
}
