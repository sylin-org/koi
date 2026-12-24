//! Core ADR-048 signed-roster aggregates, verification, freshness, computed
//! node state, attention items, removal preview, and pure `MeshStore` state.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{
    self, CryptoError, KeyPair, LABEL_REQUEST_SIGNING, LABEL_ROSTER_NEW_RECOVERY_SIGNING,
    LABEL_ROSTER_SIGNING, LABEL_STAMP_SIGNING, PublicKey, Signature,
};
use crate::join::{self, InviteMac, InviteSecret, JoinError};
use crate::link::{LinkTable, MachineKeyId, PeerAddress, SpacePin};
use crate::words::{self, PHRASE_WORD_COUNT, WordsError};

/// Bounded number of removed `MachineKeyId` entries remembered by a node.
pub const MAX_REMOVALS: usize = 512;

/// Maximum number of machines in a signed roster.
pub const MAX_MEMBERS: usize = 256;

/// Maximum `number` step past an epoch's anchor roster (`2^32`).
pub const MAX_NUMBER_STEP: u64 = 1u64 << 32;

/// Default keeper stamp freshness window in seconds (24 hours).
pub const DEFAULT_STAMP_WINDOW_SECS: u32 = 86_400;

/// Minimum allowed keeper stamp freshness window in seconds (1 hour).
pub const MIN_STAMP_WINDOW_SECS: u32 = 3_600;

/// Maximum allowed keeper stamp freshness window in seconds (7 days).
pub const MAX_STAMP_WINDOW_SECS: u32 = 604_800;

/// Clock skew tolerance for roster/stamp timestamps (5 minutes).
pub const CLOCK_TOLERANCE_MS: u64 = 300_000;

/// Maximum number of frames allowed in a proof chain.
pub const MAX_PROOF_FRAMES: usize = 255;

/// Operational duties a listed member may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Duty {
    Keeper,
    GuestIssuer,
    LanNames,
}

/// Governance mode recorded in every roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterMode {
    Automatic,
    Manual,
}

/// Evidence kind under which a member was admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionEvidence {
    Recovery,
    Invite,
    Fingerprint,
    Phrase,
    NameAndAddress,
}

/// One member entry inside a [`RosterBody`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    pub key_id: MachineKeyId,
    pub public_key: PublicKey,
    pub name: String,
    pub duties: Vec<Duty>,
    pub evidence: AdmissionEvidence,
    pub admitted_at_ms: u64,
}

impl MemberEntry {
    /// Returns `true` if this member holds `duty`.
    pub fn has_duty(&self, duty: Duty) -> bool {
        self.duties.contains(&duty)
    }
}

/// Unsigned roster body. Signed rosters always verify over canonical `body_bytes`
/// and never re-encode this struct to verify a signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterBody {
    pub space_name: String,
    pub suffix: String,
    pub mode: RosterMode,
    pub epoch: u64,
    pub number: u64,
    pub prev_hash: Option<String>,
    /// Exact PEM digest. Absent only on older spaces without a CA commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_root_sha256: Option<String>,
    pub recovery_key_id: MachineKeyId,
    pub recovery_public_key: PublicKey,
    pub operator_key_id: MachineKeyId,
    pub operator_public_key: PublicKey,
    pub members: Vec<MemberEntry>,
    pub removed_keys: Vec<MachineKeyId>,
    pub restored_keys: Vec<MachineKeyId>,
    pub stamp_window_secs: u32,
    pub signed_at_ms: u64,
}

impl RosterBody {
    /// Validates structural invariants of this roster body.
    pub fn validate(&self) -> Result<(), RosterError> {
        if self.web_root_sha256.as_deref().is_some_and(|hash| {
            crypto::hex_decode_32(hash).is_err() || hash.bytes().any(|b| b.is_ascii_uppercase())
        }) {
            return Err(RosterError::InvalidRoster("invalid web root digest".into()));
        }
        if self.members.len() > MAX_MEMBERS
            || self.space_name.len() > 255
            || self.suffix.len() > 253
        {
            return Err(RosterError::InvalidRoster(
                "roster size limit exceeded".into(),
            ));
        }
        if self.removed_keys.len() > MAX_REMOVALS || self.restored_keys.len() > MAX_MEMBERS {
            return Err(RosterError::RemovalLimitExceeded);
        }
        if self
            .prev_hash
            .as_ref()
            .is_some_and(|hash| crypto::hex_decode_32(hash).is_err())
        {
            return Err(RosterError::InvalidRoster("invalid previous hash".into()));
        }
        for key in self.removed_keys.iter().chain(&self.restored_keys) {
            if crypto::hex_decode_32(&key.0).is_err() {
                return Err(RosterError::InvalidRoster("invalid roster key ID".into()));
            }
        }
        for public in [&self.operator_public_key, &self.recovery_public_key]
            .into_iter()
            .chain(self.members.iter().map(|m| &m.public_key))
        {
            if public.as_bytes().len() != crypto::ML_DSA_65_PUBLIC_KEY_LEN {
                return Err(RosterError::InvalidRoster(
                    "invalid public key length".into(),
                ));
            }
        }
        if self.space_name.trim().is_empty() {
            return Err(RosterError::InvalidRoster(
                "space_name cannot be empty".into(),
            ));
        }
        if self.suffix.trim().is_empty() {
            return Err(RosterError::InvalidRoster("suffix cannot be empty".into()));
        }
        if !(MIN_STAMP_WINDOW_SECS..=MAX_STAMP_WINDOW_SECS).contains(&self.stamp_window_secs) {
            return Err(RosterError::InvalidRoster(format!(
                "stamp_window_secs {} out of bounds ({MIN_STAMP_WINDOW_SECS}..={MAX_STAMP_WINDOW_SECS})",
                self.stamp_window_secs
            )));
        }
        if self.recovery_key_id != self.recovery_public_key.key_id() {
            return Err(RosterError::InvalidRoster(
                "recovery_key_id does not match public key".into(),
            ));
        }
        if self.operator_key_id != self.operator_public_key.key_id() {
            return Err(RosterError::InvalidRoster(
                "operator_key_id does not match public key".into(),
            ));
        }

        let mut seen_keys = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        let mut guest_issuers = 0usize;

        for member in &self.members {
            if member.duties.len() > 3
                || member.duties.iter().collect::<BTreeSet<_>>().len() != member.duties.len()
            {
                return Err(RosterError::InvalidRoster("duplicate duties".into()));
            }
            if member.name.len() > 255 || member.name.trim().is_empty() {
                return Err(RosterError::InvalidRoster(
                    "member name must be 1 to 255 bytes".into(),
                ));
            }
            if member.key_id != member.public_key.key_id() {
                return Err(RosterError::InvalidRoster(format!(
                    "member {} key_id does not match public key",
                    member.name
                )));
            }
            if !seen_keys.insert(member.key_id.clone()) {
                return Err(RosterError::InvalidRoster(format!(
                    "duplicate member key_id {}",
                    member.key_id.0
                )));
            }
            if !seen_names.insert(member.name.to_ascii_lowercase()) {
                return Err(RosterError::InvalidRoster(format!(
                    "duplicate member name {}",
                    member.name
                )));
            }
            if member.has_duty(Duty::GuestIssuer) {
                guest_issuers += 1;
                if guest_issuers > 1 {
                    return Err(RosterError::InvalidRoster(
                        "at most one GuestIssuer allowed".into(),
                    ));
                }
            }
        }

        let mut removed_set = BTreeSet::new();
        for rk in &self.removed_keys {
            if seen_keys.contains(rk) {
                return Err(RosterError::InvalidRoster(format!(
                    "key {} cannot be both listed and removed",
                    rk.0
                )));
            }
            if !removed_set.insert(rk.clone()) {
                return Err(RosterError::InvalidRoster(format!(
                    "duplicate removed key {}",
                    rk.0
                )));
            }
        }

        let mut restored_set = BTreeSet::new();
        for rest in &self.restored_keys {
            if !seen_keys.contains(rest) {
                return Err(RosterError::RestoredKeyUnlisted(rest.clone()));
            }
            if !restored_set.insert(rest.clone()) {
                return Err(RosterError::InvalidRoster(format!(
                    "duplicate restored key {}",
                    rest.0
                )));
            }
        }

        Ok(())
    }

    /// Looks up a member entry by `MachineKeyId`.
    pub fn member(&self, key_id: &MachineKeyId) -> Option<&MemberEntry> {
        self.members.iter().find(|m| &m.key_id == key_id)
    }
}

/// A signed ADR-048 roster. Signatures and hashes are always checked over
/// `body_bytes`, never by re-encoding `body`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRoster {
    pub body_bytes: Vec<u8>,
    pub body: RosterBody,
    pub hash: String,
    pub signer_key_id: MachineKeyId,
    pub signature: Signature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_recovery_signature: Option<Signature>,
}

impl SignedRoster {
    /// Serializes `body` once into canonical `body_bytes`, computes `hash`, and
    /// signs with `signer` (plus `new_recovery_signer` when rotating recovery keys).
    pub fn sign(
        body: RosterBody,
        signer: &KeyPair,
        new_recovery_signer: Option<&KeyPair>,
    ) -> Result<Self, RosterError> {
        body.validate()?;
        let body_bytes =
            serde_json::to_vec(&body).map_err(|e| RosterError::Serialization(e.to_string()))?;
        let hash = crypto::roster_hash(&body_bytes);
        let signature = signer.sign_with_label(LABEL_ROSTER_SIGNING, &body_bytes)?;
        let new_recovery_signature = match new_recovery_signer {
            Some(new_rec) => {
                Some(new_rec.sign_with_label(LABEL_ROSTER_NEW_RECOVERY_SIGNING, &body_bytes)?)
            }
            None => None,
        };
        Ok(Self {
            body_bytes,
            body,
            hash,
            signer_key_id: signer.key_id(),
            signature,
            new_recovery_signature,
        })
    }

    /// Verifies that `hash` matches `body_bytes` and that `body` matches the
    /// exact parsed contents of `body_bytes`, without re-encoding `body`.
    pub fn verify_self_integrity(&self) -> Result<(), RosterError> {
        let computed = crypto::roster_hash(&self.body_bytes);
        if computed != self.hash {
            return Err(RosterError::HashMismatch);
        }
        let parsed: RosterBody = serde_json::from_slice(&self.body_bytes)
            .map_err(|e| RosterError::Serialization(e.to_string()))?;
        if parsed != self.body {
            return Err(RosterError::BodyBytesMismatch);
        }
        self.body.validate()
    }

    /// Returns the total-order rank `(epoch, number, Reverse(hash))`.
    fn rank(&self) -> (u64, u64, Reverse<&str>) {
        (self.body.epoch, self.body.number, Reverse(&self.hash))
    }
}

/// A keeper's signed freshness attestation for a specific roster hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedStamp {
    pub roster_hash: String,
    pub keeper_key_id: MachineKeyId,
    pub stamped_at_ms: u64,
    pub signature: Signature,
}

impl SignedStamp {
    /// Creates and signs a keeper stamp for `roster_hash` at `stamped_at_ms`.
    pub fn sign(
        roster_hash: String,
        keeper: &KeyPair,
        stamped_at_ms: u64,
    ) -> Result<Self, RosterError> {
        let keeper_key_id = keeper.key_id();
        let payload = Self::signing_payload(&roster_hash, &keeper_key_id, stamped_at_ms);
        let signature = keeper.sign_with_label(LABEL_STAMP_SIGNING, &payload)?;
        Ok(Self {
            roster_hash,
            keeper_key_id,
            stamped_at_ms,
            signature,
        })
    }

    /// Verifies the keeper's ML-DSA-65 signature on this stamp.
    pub fn verify(&self, keeper_public_key: &PublicKey) -> Result<(), RosterError> {
        if keeper_public_key.key_id() != self.keeper_key_id {
            return Err(RosterError::InvalidSigner);
        }
        let payload =
            Self::signing_payload(&self.roster_hash, &self.keeper_key_id, self.stamped_at_ms);
        keeper_public_key
            .verify_with_label(LABEL_STAMP_SIGNING, &payload, &self.signature)
            .map_err(RosterError::from)
    }

    fn signing_payload(
        roster_hash: &str,
        keeper_key_id: &MachineKeyId,
        stamped_at_ms: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(roster_hash.len() + 1 + keeper_key_id.0.len() + 8);
        buf.extend_from_slice(roster_hash.as_bytes());
        buf.push(0);
        buf.extend_from_slice(keeper_key_id.0.as_bytes());
        buf.extend_from_slice(&stamped_at_ms.to_be_bytes());
        buf
    }
}

/// Self-signed join request presented by a newcomer during a knock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub request_id: String,
    pub requested_name: String,
    pub machine_key_id: MachineKeyId,
    pub public_key: PublicKey,
    pub address_hint: Option<PeerAddress>,
    pub created_at_ms: u64,
    pub self_signature: Signature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_mac: Option<InviteMac>,
}

impl JoinRequest {
    /// Builds and self-signs a join request targeting `pin`.
    pub fn create(
        pin: &SpacePin,
        requested_name: String,
        machine_key: &KeyPair,
        address_hint: Option<PeerAddress>,
        created_at_ms: u64,
        invite_secret: Option<&InviteSecret>,
    ) -> Result<Self, RosterError> {
        if requested_name.trim().is_empty() {
            return Err(RosterError::InvalidRequest(
                "requested_name cannot be empty".into(),
            ));
        }
        let machine_key_id = machine_key.key_id();
        let public_key = machine_key.public_key().clone();
        let body = Self::canonical_body_bytes(
            pin,
            &requested_name,
            &machine_key_id,
            &public_key,
            address_hint.as_ref(),
            created_at_ms,
        );
        let request_id = crypto::request_hash(&body);
        let self_signature = machine_key.sign_with_label(LABEL_REQUEST_SIGNING, &body)?;
        let invite_mac = match invite_secret {
            Some(secret) => Some(join::create_invite_mac(secret, &body)?),
            None => None,
        };
        Ok(Self {
            request_id,
            requested_name,
            machine_key_id,
            public_key,
            address_hint,
            created_at_ms,
            self_signature,
            invite_mac,
        })
    }

    /// Verifies the machine key ID, request hash, and self-signature against `expected_pin`.
    pub fn verify(&self, expected_pin: &SpacePin) -> Result<(), RosterError> {
        if self.requested_name.trim().is_empty() {
            return Err(RosterError::InvalidRequest(
                "requested_name cannot be empty".into(),
            ));
        }
        if self.machine_key_id != self.public_key.key_id() {
            return Err(RosterError::InvalidSigner);
        }
        let body = self.body_bytes_for_pin(expected_pin);
        if crypto::request_hash(&body) != self.request_id {
            return Err(RosterError::HashMismatch);
        }
        self.public_key
            .verify_with_label(LABEL_REQUEST_SIGNING, &body, &self.self_signature)
            .map_err(RosterError::from)
    }

    /// Verifies the request AND validates its `invite_mac` against `secret` in constant time.
    pub fn verify_invite(
        &self,
        expected_pin: &SpacePin,
        secret: &InviteSecret,
    ) -> Result<bool, RosterError> {
        self.verify(expected_pin)?;
        let Some(ref mac) = self.invite_mac else {
            return Ok(false);
        };
        let body = self.body_bytes_for_pin(expected_pin);
        Ok(join::verify_invite_mac(secret, &body, mac)?)
    }

    /// Computes the 4-word slow verification phrase from `self.request_id`.
    pub fn phrase(&self) -> Result<[&'static str; PHRASE_WORD_COUNT], WordsError> {
        words::request_phrase_hex(&self.request_id)
    }

    fn body_bytes_for_pin(&self, pin: &SpacePin) -> Vec<u8> {
        Self::canonical_body_bytes(
            pin,
            &self.requested_name,
            &self.machine_key_id,
            &self.public_key,
            self.address_hint.as_ref(),
            self.created_at_ms,
        )
    }

    fn canonical_body_bytes(
        pin: &SpacePin,
        requested_name: &str,
        machine_key_id: &MachineKeyId,
        public_key: &PublicKey,
        address_hint: Option<&PeerAddress>,
        created_at_ms: u64,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + 1952 + requested_name.len() + 64);
        write_len_prefixed(&mut out, pin.0.as_bytes());
        write_len_prefixed(&mut out, requested_name.as_bytes());
        write_len_prefixed(&mut out, machine_key_id.0.as_bytes());
        out.extend_from_slice(public_key.as_bytes());
        match address_hint {
            Some(addr) => {
                out.push(1);
                write_len_prefixed(&mut out, addr.0.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&created_at_ms.to_be_bytes());
        out
    }
}

fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Freshness evaluation of the held roster against `now_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Freshness {
    /// At least one active keeper is listed, and the latest signature/stamp is within window.
    Fresh { valid_until_ms: u64 },
    /// No active keepers are listed, so freshness is not enforced (flagged in attention).
    Unbounded,
    /// Freshness window elapsed without a newer keeper stamp.
    Stale { expired_at_ms: u64 },
    /// Local clock is more than 5 minutes behind signed evidence.
    ClockSkew,
}

impl Freshness {
    /// Returns `true` when peer links may accept traffic.
    pub fn allows_traffic(self) -> bool {
        matches!(self, Self::Fresh { .. } | Self::Unbounded)
    }
}

/// Why a node is currently in [`NodeState::CutOff`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CutOffReason {
    RosterStale { expired_at_ms: u64 },
    ClockSkew,
    NotListedInRoster,
    RefusedByPeers { refused_count: usize },
}

/// Computed ADR-048 §14 node state (never stored).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeState {
    Outside,
    Asking,
    CutOff { reason: CutOffReason },
    Member,
}

/// Actionable attention items computed from node state, roster, and links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttentionItem {
    NoKeeper,
    SingleKeeper,
    StaleRoster { expired_at_ms: u64 },
    ClockSkew,
    CutOff { reason: CutOffReason },
    WeakEvidenceMembers { names: Vec<String> },
    RetiredRecoveryAttempted,
    NearRemovalLimit { remembered: usize, limit: usize },
    RecoverySheetUnverified,
}

/// Structured impact summary returned by [`MeshStore::preview_removal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalPreview {
    pub target_key_id: MachineKeyId,
    pub target_name: String,
    pub lost_duties: Vec<Duty>,
    pub remaining_keepers: usize,
    pub will_leave_no_keepers: bool,
    pub will_leave_single_keeper: bool,
    pub requires_guest_issuer_reassignment: bool,
    pub total_members_after: usize,
    pub warnings: Vec<String>,
    pub summary: String,
}

/// Result of offering a roster or proof chain to [`MeshStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Adopted {
        newly_removed: Vec<MachineKeyId>,
        forgotten: Vec<MachineKeyId>,
        refused_listed: Vec<MachineKeyId>,
    },
    Ignored,
}

/// Errors raised by roster validation, verification, and `MeshStore` state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RosterError {
    #[error("node has no space pin")]
    NoPin,
    #[error("roster hash does not match pinned space")]
    PinMismatch,
    #[error("invalid roster: {0}")]
    InvalidRoster(String),
    #[error("invalid join request: {0}")]
    InvalidRequest(String),
    #[error("canonical body_bytes hash mismatch")]
    HashMismatch,
    #[error("parsed body does not match canonical body_bytes")]
    BodyBytesMismatch,
    #[error("genesis roster cannot appear after founding")]
    GenesisNotAllowed,
    #[error("linked roster requires prev_hash")]
    MissingPrevHash,
    #[error("epoch must advance by exactly 1 (expected {expected}, got {actual})")]
    InvalidEpochStep { expected: u64, actual: u64 },
    #[error("roster number out of allowed range relative to epoch anchor")]
    NumberOutOfRange,
    #[error("invalid roster or stamp signer")]
    InvalidSigner,
    #[error("new recovery key signature is required when rotating recovery key")]
    MissingNewRecoverySignature,
    #[error("unexpected new recovery key signature")]
    UnexpectedNewRecoverySignature,
    #[error("authority fields cannot change within an epoch")]
    AuthorityChangedInEpoch,
    #[error("restoring keys is only allowed on an epoch-starting recovery roster")]
    RestoreOutsideEpochStart,
    #[error("restored key {0:?} must also be listed in members")]
    RestoredKeyUnlisted(MachineKeyId),
    #[error("rejected roster signed under retired recovery key (checkpoint active)")]
    RetiredRecoveryKey,
    #[error("remembered removal limit ({MAX_REMOVALS}) exceeded")]
    RemovalLimitExceeded,
    #[error("stamp does not match currently held roster")]
    StampRosterMismatch,
    #[error("stamp timestamp exceeds the clock skew tolerance")]
    StampInFuture,
    #[error("inconsistent local roster journal")]
    InvalidJournal,
    #[error("stamp signer is not an active keeper")]
    NotAKeeper,
    #[error("proof chain length {0} invalid (must be 1..={MAX_PROOF_FRAMES})")]
    InvalidProofLength(usize),
    #[error("proof chain contains an intra-epoch roster before the final frame")]
    InvalidProofOrder,
    #[error("member {0:?} not found in active roster")]
    MemberNotFound(MachineKeyId),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("join error: {0}")]
    Join(#[from] JoinError),
}

/// Local-only facts omitted by the compact proof. Never accepted from a peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreMemory {
    remembered_removals: Vec<MachineKeyId>,
    stamps: Vec<SignedStamp>,
    recovery_sheet_verified: bool,
}

/// Pure sans-I/O ADR-048 node state machine and roster verifier.
#[derive(Clone, Debug)]
pub struct MeshStore {
    own_key_id: MachineKeyId,
    pin: Option<SpacePin>,
    checkpoint: Option<String>,
    current: Option<SignedRoster>,
    epoch_anchor: Option<SignedRoster>,
    epoch_history: Vec<SignedRoster>,
    retired_recovery_keys: BTreeSet<MachineKeyId>,
    remembered_removals: BTreeSet<MachineKeyId>,
    stamps: BTreeMap<MachineKeyId, SignedStamp>,
    retired_recovery_seen: bool,
    recovery_sheet_verified: bool,
}

impl MeshStore {
    /// Creates an unpinned `Outside` node.
    pub fn outside(own_key_id: MachineKeyId) -> Self {
        Self {
            own_key_id,
            pin: None,
            checkpoint: None,
            current: None,
            epoch_anchor: None,
            epoch_history: Vec::new(),
            retired_recovery_keys: BTreeSet::new(),
            remembered_removals: BTreeSet::new(),
            stamps: BTreeMap::new(),
            retired_recovery_seen: false,
            recovery_sheet_verified: true,
        }
    }

    /// Creates an `Asking` node holding a `SpacePin` and optional `checkpoint`
    /// from a join string.
    pub fn asking(own_key_id: MachineKeyId, pin: SpacePin, checkpoint: Option<String>) -> Self {
        Self {
            own_key_id,
            pin: Some(pin),
            checkpoint,
            current: None,
            epoch_anchor: None,
            epoch_history: Vec::new(),
            retired_recovery_keys: BTreeSet::new(),
            remembered_removals: BTreeSet::new(),
            stamps: BTreeMap::new(),
            retired_recovery_seen: false,
            recovery_sheet_verified: true,
        }
    }

    /// Initializes a `MeshStore` from a newly founded genesis roster.
    pub fn from_genesis(
        own_key_id: MachineKeyId,
        genesis: SignedRoster,
        recovery_sheet_verified: bool,
    ) -> Result<Self, RosterError> {
        verify_genesis_roster(&genesis, None)?;
        let pin = SpacePin(genesis.hash.clone());
        Ok(Self {
            own_key_id,
            pin: Some(pin),
            checkpoint: None,
            current: Some(genesis.clone()),
            epoch_anchor: Some(genesis.clone()),
            epoch_history: vec![genesis],
            retired_recovery_keys: BTreeSet::new(),
            remembered_removals: BTreeSet::new(),
            stamps: BTreeMap::new(),
            retired_recovery_seen: false,
            recovery_sheet_verified,
        })
    }

    /// Export local state alongside the verified proof, without changing its wire format.
    pub fn memory(&self) -> StoreMemory {
        StoreMemory {
            remembered_removals: self.remembered_removals.iter().cloned().collect(),
            stamps: self.stamps.values().cloned().collect(),
            recovery_sheet_verified: self.recovery_sheet_verified,
        }
    }

    /// Restore only after proof verification. A journal cannot erase a signed removal.
    pub fn restore_memory(&mut self, memory: StoreMemory, now_ms: u64) -> Result<(), RosterError> {
        let mut next = self.clone();
        if !next.stamps.is_empty()
            || memory.remembered_removals.len() > MAX_REMOVALS
            || memory.stamps.len() > MAX_MEMBERS
            || (self.current.is_none() && !memory.remembered_removals.is_empty())
        {
            return Err(RosterError::InvalidJournal);
        }
        let mut seen = BTreeSet::new();
        for key in memory.remembered_removals {
            if crypto::hex_decode_32(&key.0).is_err() || !seen.insert(key.clone()) {
                return Err(RosterError::InvalidJournal);
            }
            next.remembered_removals.insert(key);
        }
        if next.remembered_removals.len() > MAX_REMOVALS {
            return Err(RosterError::RemovalLimitExceeded);
        }
        seen.clear();
        for stamp in memory.stamps {
            if !seen.insert(stamp.keeper_key_id.clone()) {
                return Err(RosterError::InvalidJournal);
            }
            next.apply_stamp_at(stamp, now_ms)?;
        }
        next.recovery_sheet_verified = memory.recovery_sheet_verified;
        *self = next;
        Ok(())
    }

    /// Latest accepted stamp per active keeper for the current roster.
    pub fn stamps(&self) -> impl Iterator<Item = &SignedStamp> {
        self.stamps.values()
    }

    /// Marks the recovery sheet as verified (clears `RecoverySheetUnverified` attention).
    pub fn confirm_recovery_sheet(&mut self) {
        self.recovery_sheet_verified = true;
    }

    /// Returns this node's own `MachineKeyId`.
    pub fn own_key_id(&self) -> &MachineKeyId {
        &self.own_key_id
    }

    /// Returns the pinned `SpacePin`, if joined or asking.
    pub fn pin(&self) -> Option<&SpacePin> {
        self.pin.as_ref()
    }

    /// Returns the sticky checkpoint roster hash, if any recovery key has been retired.
    pub fn checkpoint(&self) -> Option<&str> {
        self.checkpoint.as_deref()
    }

    /// Returns the currently held roster, if any.
    pub fn current(&self) -> Option<&SignedRoster> {
        self.current.as_ref()
    }

    /// Returns the current epoch's anchor roster, if any.
    pub fn epoch_anchor(&self) -> Option<&SignedRoster> {
        self.epoch_anchor.as_ref()
    }

    /// Returns the remembered removal set.
    pub fn remembered_removals(&self) -> &BTreeSet<MachineKeyId> {
        &self.remembered_removals
    }

    /// Returns `true` if `key_id` is listed in the current roster AND not remembered as removed.
    pub fn is_listed(&self, key_id: &MachineKeyId) -> bool {
        let Some(ref cur) = self.current else {
            return false;
        };
        !self.remembered_removals.contains(key_id) && cur.body.member(key_id).is_some()
    }

    /// Returns all currently active members (listed in `current` and not remembered as removed).
    pub fn active_members(&self) -> Vec<&MemberEntry> {
        let Some(ref cur) = self.current else {
            return Vec::new();
        };
        cur.body
            .members
            .iter()
            .filter(|m| !self.remembered_removals.contains(&m.key_id))
            .collect()
    }

    /// Returns all currently active remote `MachineKeyId`s for `LinkTable::sync_roster`.
    pub fn active_member_keys(&self) -> Vec<MachineKeyId> {
        self.active_members()
            .into_iter()
            .map(|m| m.key_id.clone())
            .collect()
    }

    /// Offers a single signed roster directly to this node, enforcing ADR-048 §3 rules.
    pub fn apply_roster(&mut self, roster: SignedRoster) -> Result<ApplyOutcome, RosterError> {
        let pin = self.pin.clone().ok_or(RosterError::NoPin)?;
        roster.verify_self_integrity()?;

        // Case 1: Node has no roster yet — must receive valid genesis matching pin.
        let Some(current) = self.current.clone() else {
            verify_genesis_roster(&roster, Some(&pin))?;
            self.current = Some(roster.clone());
            self.epoch_anchor = Some(roster.clone());
            self.epoch_history = vec![roster];
            return Ok(ApplyOutcome::Adopted {
                newly_removed: Vec::new(),
                forgotten: Vec::new(),
                refused_listed: Vec::new(),
            });
        };

        if roster.hash == current.hash {
            return Ok(ApplyOutcome::Ignored);
        }
        if roster.body.prev_hash.is_none() {
            return Err(RosterError::GenesisNotAllowed);
        }

        // Ignore rosters strictly behind in total order, unless signed by a retired recovery key
        // at or above our current epoch.
        if roster.body.epoch < current.body.epoch {
            return Ok(ApplyOutcome::Ignored);
        }

        let anchor = self.epoch_anchor.clone().ok_or(RosterError::NoPin)?;

        // A signer ID is an assertion. Verify against the previously trusted key
        // before recording a sticky alarm, even for a same-epoch rival.
        if self.retired_recovery_keys.contains(&roster.signer_key_id) {
            let retired = self
                .epoch_history
                .iter()
                .find(|r| r.body.recovery_key_id == roster.signer_key_id)
                .ok_or(RosterError::InvalidSigner)?;
            retired.body.recovery_public_key.verify_with_label(
                LABEL_ROSTER_SIGNING,
                &roster.body_bytes,
                &roster.signature,
            )?;
            self.retired_recovery_seen = true;
            return Err(RosterError::RetiredRecoveryKey);
        }

        if roster.body.epoch > current.body.epoch {
            // Epoch start transition.
            if roster.body.epoch != anchor.body.epoch + 1 {
                return Err(RosterError::InvalidEpochStep {
                    expected: anchor.body.epoch + 1,
                    actual: roster.body.epoch,
                });
            }

            // If we started from a join string carrying a checkpoint from a later epoch and
            // are currently on genesis, the first epoch-start reaching us must match checkpoint.
            if let Some(ref cp) = self.checkpoint
                && !self.epoch_history.iter().any(|e| &e.hash == cp)
                && &roster.hash != cp
            {
                return Err(RosterError::RetiredRecoveryKey);
            }

            verify_epoch_start(&anchor, &roster)?;

            let (new_remembered, newly_removed, forgotten, refused_listed) =
                compute_epoch_start_removals(&self.remembered_removals, &roster.body)?;

            let retires_recovery = roster.body.recovery_key_id != anchor.body.recovery_key_id;
            if retires_recovery {
                self.retired_recovery_keys
                    .insert(anchor.body.recovery_key_id.clone());
                self.checkpoint = Some(roster.hash.clone());
            }

            self.remembered_removals = new_remembered;
            self.stamps.clear();
            self.epoch_anchor = Some(roster.clone());
            self.epoch_history.push(roster.clone());
            self.current = Some(roster);

            Ok(ApplyOutcome::Adopted {
                newly_removed,
                forgotten,
                refused_listed,
            })
        } else {
            // Intra-epoch transition (roster.body.epoch == current.body.epoch).
            if roster.rank() <= current.rank() {
                return Ok(ApplyOutcome::Ignored);
            }

            // If a join string supplied a checkpoint we have not yet reached, refuse advancing
            // an uncheckpointed epoch.
            if let Some(ref cp) = self.checkpoint
                && !self.epoch_history.iter().any(|e| &e.hash == cp)
            {
                return Err(RosterError::RetiredRecoveryKey);
            }

            verify_intra_epoch(&anchor, &roster)?;

            let (new_remembered, newly_removed, refused_listed) =
                compute_intra_epoch_removals(&self.remembered_removals, &roster.body)?;

            self.remembered_removals = new_remembered;
            self.stamps.clear();
            self.current = Some(roster);

            Ok(ApplyOutcome::Adopted {
                newly_removed,
                forgotten: Vec::new(),
                refused_listed,
            })
        }
    }

    /// Verifies and offers a complete proof chain `[genesis, ..., latest]` from the pin,
    /// enforcing total order, checkpoint stickiness, and bounded removal memory.
    pub fn apply_proof(&mut self, chain: &[SignedRoster]) -> Result<ApplyOutcome, RosterError> {
        let pin = self.pin.clone().ok_or(RosterError::NoPin)?;
        if chain.is_empty() || chain.len() > MAX_PROOF_FRAMES {
            return Err(RosterError::InvalidProofLength(chain.len()));
        }

        // 1. Verify entire proof chain from pin.
        chain[0].verify_self_integrity()?;
        verify_genesis_roster(&chain[0], Some(&pin))?;

        let mut epoch_starts = vec![chain[0].clone()];
        for (idx, frame) in chain.iter().enumerate().skip(1) {
            frame.verify_self_integrity()?;
            if frame.body.prev_hash.is_none() {
                return Err(RosterError::GenesisNotAllowed);
            }
            let anchor = epoch_starts.last().expect("non-empty epoch_starts");
            if frame.body.epoch > anchor.body.epoch {
                verify_epoch_start(anchor, frame)?;
                epoch_starts.push(frame.clone());
            } else if frame.body.epoch == anchor.body.epoch {
                if idx != chain.len() - 1 {
                    return Err(RosterError::InvalidProofOrder);
                }
                verify_intra_epoch(anchor, frame)?;
            } else {
                return Err(RosterError::InvalidEpochStep {
                    expected: anchor.body.epoch,
                    actual: frame.body.epoch,
                });
            }
        }

        let target = chain.last().expect("non-empty chain");

        // 2. Order check against held roster (if any).
        if let Some(ref current) = self.current
            && target.rank() <= current.rank()
        {
            return Ok(ApplyOutcome::Ignored);
        }

        // 3. Checkpoint stickiness check.
        if let Some(ref cp) = self.checkpoint
            && !epoch_starts.iter().any(|e| &e.hash == cp)
        {
            // Every epoch transition above was signature verified.
            self.retired_recovery_seen |= epoch_starts.iter().skip(1).any(|e| {
                self.retired_recovery_keys.contains(&e.signer_key_id)
                    && !self.epoch_history.iter().any(|known| known.hash == e.hash)
            });
            return Err(RosterError::RetiredRecoveryKey);
        }

        // 4. Compute new state (remembered removals, checkpoint, retired keys).
        let held_epoch_hashes: BTreeSet<&str> =
            self.epoch_history.iter().map(|e| e.hash.as_str()).collect();
        let mut new_remembered = self.remembered_removals.clone();
        let mut new_checkpoint = self.checkpoint.clone();
        let mut new_retired = self.retired_recovery_keys.clone();
        let mut all_newly_removed = Vec::new();
        let mut all_forgotten = Vec::new();

        for (idx, epoch_start) in epoch_starts.iter().enumerate() {
            if held_epoch_hashes.contains(epoch_start.hash.as_str()) {
                continue;
            }
            if idx == 0 {
                continue;
            }
            let prev_anchor = &epoch_starts[idx - 1];
            let (next_rem, added, forgot, _) =
                compute_epoch_start_removals(&new_remembered, &epoch_start.body)?;
            new_remembered = next_rem;
            all_newly_removed.extend(added);
            all_forgotten.extend(forgot);

            if epoch_start.body.recovery_key_id != prev_anchor.body.recovery_key_id {
                new_retired.insert(prev_anchor.body.recovery_key_id.clone());
                new_checkpoint = Some(epoch_start.hash.clone());
            }
        }

        let last_anchor = epoch_starts.last().expect("non-empty").clone();
        let mut refused_listed = Vec::new();
        if target.hash != last_anchor.hash {
            let (next_rem, added, refused) =
                compute_intra_epoch_removals(&new_remembered, &target.body)?;
            new_remembered = next_rem;
            all_newly_removed.extend(added);
            refused_listed = refused;
        } else {
            for m in &target.body.members {
                if new_remembered.contains(&m.key_id) {
                    refused_listed.push(m.key_id.clone());
                }
            }
        }

        // 5. Adopt atomically.
        self.remembered_removals = new_remembered;
        self.checkpoint = new_checkpoint;
        self.retired_recovery_keys = new_retired;
        self.epoch_history = epoch_starts;
        self.epoch_anchor = Some(last_anchor);
        self.current = Some(target.clone());
        self.stamps.clear();

        Ok(ApplyOutcome::Adopted {
            newly_removed: all_newly_removed,
            forgotten: all_forgotten,
            refused_listed,
        })
    }

    /// Verifies and records a keeper's [`SignedStamp`] for the currently held roster.
    /// Returns true only when this stamp advances the keeper's high-water mark.
    pub fn apply_stamp_at(&mut self, stamp: SignedStamp, now_ms: u64) -> Result<bool, RosterError> {
        if stamp.stamped_at_ms > now_ms.saturating_add(CLOCK_TOLERANCE_MS) {
            return Err(RosterError::StampInFuture);
        }
        let Some(ref current) = self.current else {
            return Err(RosterError::NoPin);
        };
        if stamp.roster_hash != current.hash {
            return Err(RosterError::StampRosterMismatch);
        }
        if self.remembered_removals.contains(&stamp.keeper_key_id) {
            return Err(RosterError::NotAKeeper);
        }
        let Some(member) = current.body.member(&stamp.keeper_key_id) else {
            return Err(RosterError::NotAKeeper);
        };
        if !member.has_duty(Duty::Keeper) {
            return Err(RosterError::NotAKeeper);
        }
        stamp.verify(&member.public_key)?;

        if self
            .stamps
            .get(&stamp.keeper_key_id)
            .is_some_and(|old| old.stamped_at_ms >= stamp.stamped_at_ms)
        {
            return Ok(false);
        }
        self.stamps.insert(stamp.keeper_key_id.clone(), stamp);
        Ok(true)
    }

    /// Computes roster freshness at `now_ms` per ADR-048 §3 / format §5.
    pub fn freshness(&self, now_ms: u64) -> Option<Freshness> {
        let cur = self.current.as_ref()?;
        if cur.body.signed_at_ms > now_ms.saturating_add(CLOCK_TOLERANCE_MS) {
            return Some(Freshness::ClockSkew);
        }

        let active_keepers: BTreeSet<&MachineKeyId> = cur
            .body
            .members
            .iter()
            .filter(|m| m.has_duty(Duty::Keeper) && !self.remembered_removals.contains(&m.key_id))
            .map(|m| &m.key_id)
            .collect();

        if active_keepers.is_empty() {
            return Some(Freshness::Unbounded);
        }

        let mut latest = cur.body.signed_at_ms;
        let mut saw_future_stamp = false;

        for (keeper_id, stamp) in &self.stamps {
            if stamp.roster_hash != cur.hash || !active_keepers.contains(keeper_id) {
                continue;
            }
            if stamp.stamped_at_ms > now_ms.saturating_add(CLOCK_TOLERANCE_MS) {
                saw_future_stamp = true;
            } else {
                latest = latest.max(stamp.stamped_at_ms);
            }
        }

        let window_ms = u64::from(cur.body.stamp_window_secs) * 1_000;
        let until = latest.saturating_add(window_ms);
        if now_ms <= until {
            Some(Freshness::Fresh {
                valid_until_ms: until,
            })
        } else if saw_future_stamp {
            Some(Freshness::ClockSkew)
        } else {
            Some(Freshness::Stale {
                expired_at_ms: until,
            })
        }
    }

    /// Computes the ADR-048 §14 node state from stored roster, freshness, and links.
    pub fn node_state(&self, now_ms: u64, links: &LinkTable) -> NodeState {
        if self.pin.is_none() {
            return NodeState::Outside;
        }
        if self.current.is_none() {
            return NodeState::Asking;
        }
        let Some(freshness) = self.freshness(now_ms) else {
            return NodeState::Asking;
        };

        match freshness {
            Freshness::Stale { expired_at_ms } => {
                return NodeState::CutOff {
                    reason: CutOffReason::RosterStale { expired_at_ms },
                };
            }
            Freshness::ClockSkew => {
                return NodeState::CutOff {
                    reason: CutOffReason::ClockSkew,
                };
            }
            Freshness::Fresh { .. } | Freshness::Unbounded => {}
        }

        if !self.is_listed(&self.own_key_id) {
            return NodeState::CutOff {
                reason: CutOffReason::NotListedInRoster,
            };
        }

        let has_remote_members = self
            .active_members()
            .iter()
            .any(|m| m.key_id != self.own_key_id);
        if has_remote_members && links.joined_keys().is_empty() && links.refused_count() > 0 {
            return NodeState::CutOff {
                reason: CutOffReason::RefusedByPeers {
                    refused_count: links.refused_count(),
                },
            };
        }

        NodeState::Member
    }

    /// Computes all current [`AttentionItem`] warnings for operator UX.
    pub fn attention(&self, now_ms: u64, links: &LinkTable) -> Vec<AttentionItem> {
        let mut items = Vec::new();
        let state = self.node_state(now_ms, links);
        if let NodeState::CutOff { reason } = state {
            items.push(AttentionItem::CutOff { reason });
        }

        if let Some(freshness) = self.freshness(now_ms) {
            match freshness {
                Freshness::Unbounded => items.push(AttentionItem::NoKeeper),
                Freshness::Stale { expired_at_ms } => {
                    items.push(AttentionItem::StaleRoster { expired_at_ms })
                }
                Freshness::ClockSkew => items.push(AttentionItem::ClockSkew),
                Freshness::Fresh { .. } => {
                    let keeper_count = self
                        .active_members()
                        .iter()
                        .filter(|m| m.has_duty(Duty::Keeper))
                        .count();
                    if keeper_count == 1 {
                        items.push(AttentionItem::SingleKeeper);
                    }
                }
            }
        }

        let weak_names: Vec<String> = self
            .active_members()
            .into_iter()
            .filter(|m| m.evidence == AdmissionEvidence::NameAndAddress)
            .map(|m| m.name.clone())
            .collect();
        if !weak_names.is_empty() {
            items.push(AttentionItem::WeakEvidenceMembers { names: weak_names });
        }

        if self.retired_recovery_seen {
            items.push(AttentionItem::RetiredRecoveryAttempted);
        }

        if self.remembered_removals.len() >= (MAX_REMOVALS * 3) / 4 {
            items.push(AttentionItem::NearRemovalLimit {
                remembered: self.remembered_removals.len(),
                limit: MAX_REMOVALS,
            });
        }

        if !self.recovery_sheet_verified {
            items.push(AttentionItem::RecoverySheetUnverified);
        }

        items
    }

    /// Computes a structured human-readable impact summary before confirming a removal.
    pub fn preview_removal(
        &self,
        target_key_id: &MachineKeyId,
    ) -> Result<RemovalPreview, RosterError> {
        let cur = self.current.as_ref().ok_or(RosterError::NoPin)?;
        let active = self.active_members();
        let target = active
            .iter()
            .find(|m| &m.key_id == target_key_id)
            .copied()
            .ok_or_else(|| RosterError::MemberNotFound(target_key_id.clone()))?;

        let lost_duties = target.duties.clone();
        let remaining_keepers = active
            .iter()
            .filter(|m| &m.key_id != target_key_id && m.has_duty(Duty::Keeper))
            .count();
        let will_leave_no_keepers = remaining_keepers == 0;
        let will_leave_single_keeper = remaining_keepers == 1;
        let requires_guest_issuer_reassignment = target.has_duty(Duty::GuestIssuer);
        let total_members_after = active.len().saturating_sub(1);

        let mut warnings = Vec::new();
        if target_key_id == &self.own_key_id {
            warnings.push("This removes the local machine from the mesh.".into());
        }
        if will_leave_no_keepers {
            warnings.push(
                "Removing this keeper leaves zero keepers; freshness enforcement will pause."
                    .into(),
            );
        } else if will_leave_single_keeper {
            warnings
                .push("Only one keeper will remain; losing it will halt roster stamping.".into());
        }
        if requires_guest_issuer_reassignment {
            warnings.push(
                "Target holds the GuestIssuer duty; assign a replacement for appliance certificates."
                    .into(),
            );
        }
        if target.has_duty(Duty::LanNames) {
            warnings.push("Target holds the LanNames duty.".into());
        }

        let summary = format!(
            "Remove '{}' ({} remaining members, {} remaining keepers, {} warnings) from '{}'",
            target.name,
            total_members_after,
            remaining_keepers,
            warnings.len(),
            cur.body.space_name
        );

        Ok(RemovalPreview {
            target_key_id: target.key_id.clone(),
            target_name: target.name.clone(),
            lost_duties,
            remaining_keepers,
            will_leave_no_keepers,
            will_leave_single_keeper,
            requires_guest_issuer_reassignment,
            total_members_after,
            warnings,
            summary,
        })
    }

    /// Exports the current proof chain `[genesis, ..., current]` for peer catch-up.
    pub fn proof_chain(&self) -> Vec<SignedRoster> {
        let mut chain = self.epoch_history.clone();
        if let Some(ref cur) = self.current
            && chain.last().map(|r| &r.hash) != Some(&cur.hash)
        {
            chain.push(cur.clone());
        }
        chain
    }
}

fn verify_genesis_roster(
    genesis: &SignedRoster,
    expected_pin: Option<&SpacePin>,
) -> Result<(), RosterError> {
    genesis.verify_self_integrity()?;
    if genesis.body.prev_hash.is_some() || genesis.body.epoch != 0 {
        return Err(RosterError::InvalidRoster(
            "genesis roster must have epoch 0 and prev_hash None".into(),
        ));
    }
    if let Some(pin) = expected_pin
        && genesis.hash != pin.0
    {
        return Err(RosterError::PinMismatch);
    }
    if !genesis.body.removed_keys.is_empty() || !genesis.body.restored_keys.is_empty() {
        return Err(RosterError::InvalidRoster(
            "genesis roster cannot contain removed or restored keys".into(),
        ));
    }
    if genesis.new_recovery_signature.is_some() {
        return Err(RosterError::UnexpectedNewRecoverySignature);
    }
    if genesis.signer_key_id != genesis.body.recovery_key_id {
        return Err(RosterError::InvalidSigner);
    }
    genesis
        .body
        .recovery_public_key
        .verify_with_label(
            LABEL_ROSTER_SIGNING,
            &genesis.body_bytes,
            &genesis.signature,
        )
        .map_err(RosterError::from)
}

fn verify_epoch_start(anchor: &SignedRoster, next: &SignedRoster) -> Result<(), RosterError> {
    if next.body.epoch != anchor.body.epoch + 1 {
        return Err(RosterError::InvalidEpochStep {
            expected: anchor.body.epoch + 1,
            actual: next.body.epoch,
        });
    }
    if next.body.number <= anchor.body.number
        || next.body.number > anchor.body.number.saturating_add(MAX_NUMBER_STEP)
    {
        return Err(RosterError::NumberOutOfRange);
    }
    if next.signer_key_id != anchor.body.recovery_key_id {
        return Err(RosterError::InvalidSigner);
    }
    anchor.body.recovery_public_key.verify_with_label(
        LABEL_ROSTER_SIGNING,
        &next.body_bytes,
        &next.signature,
    )?;

    if anchor.body.web_root_sha256.is_some() && next.body.web_root_sha256.is_none() {
        return Err(RosterError::InvalidRoster(
            "web root commitment removed".into(),
        ));
    }
    let recovery_changed = next.body.recovery_key_id != anchor.body.recovery_key_id
        || next.body.recovery_public_key != anchor.body.recovery_public_key;

    if recovery_changed {
        let Some(ref new_sig) = next.new_recovery_signature else {
            return Err(RosterError::MissingNewRecoverySignature);
        };
        next.body.recovery_public_key.verify_with_label(
            LABEL_ROSTER_NEW_RECOVERY_SIGNING,
            &next.body_bytes,
            new_sig,
        )?;
    } else if next.new_recovery_signature.is_some() {
        return Err(RosterError::UnexpectedNewRecoverySignature);
    }

    Ok(())
}

fn verify_intra_epoch(anchor: &SignedRoster, next: &SignedRoster) -> Result<(), RosterError> {
    if next.body.epoch != anchor.body.epoch {
        return Err(RosterError::InvalidEpochStep {
            expected: anchor.body.epoch,
            actual: next.body.epoch,
        });
    }
    if next.body.number <= anchor.body.number
        || next.body.number > anchor.body.number.saturating_add(MAX_NUMBER_STEP)
    {
        return Err(RosterError::NumberOutOfRange);
    }
    if !next.body.restored_keys.is_empty() {
        return Err(RosterError::RestoreOutsideEpochStart);
    }
    if next.new_recovery_signature.is_some() {
        return Err(RosterError::UnexpectedNewRecoverySignature);
    }
    if next.body.recovery_key_id != anchor.body.recovery_key_id
        || next.body.recovery_public_key != anchor.body.recovery_public_key
        || next.body.web_root_sha256 != anchor.body.web_root_sha256
        || next.body.suffix != anchor.body.suffix
        || next.body.operator_key_id != anchor.body.operator_key_id
        || next.body.operator_public_key != anchor.body.operator_public_key
    {
        return Err(RosterError::AuthorityChangedInEpoch);
    }
    if next.signer_key_id != anchor.body.operator_key_id {
        return Err(RosterError::InvalidSigner);
    }
    anchor
        .body
        .operator_public_key
        .verify_with_label(LABEL_ROSTER_SIGNING, &next.body_bytes, &next.signature)
        .map_err(RosterError::from)
}

#[allow(clippy::type_complexity)]
fn compute_epoch_start_removals(
    prior: &BTreeSet<MachineKeyId>,
    body: &RosterBody,
) -> Result<
    (
        BTreeSet<MachineKeyId>,
        Vec<MachineKeyId>,
        Vec<MachineKeyId>,
        Vec<MachineKeyId>,
    ),
    RosterError,
> {
    let listed: BTreeSet<&MachineKeyId> = body.members.iter().map(|m| &m.key_id).collect();
    let carried: BTreeSet<&MachineKeyId> = body.removed_keys.iter().collect();
    let restored: BTreeSet<&MachineKeyId> = body.restored_keys.iter().collect();

    let mut next = BTreeSet::new();
    let mut forgotten = Vec::new();
    for k in prior {
        if restored.contains(k) {
            continue;
        }
        if listed.contains(k) || carried.contains(k) {
            next.insert(k.clone());
        } else {
            forgotten.push(k.clone());
        }
    }

    let mut newly_removed = Vec::new();
    for k in &body.removed_keys {
        if next.insert(k.clone()) {
            newly_removed.push(k.clone());
        }
    }

    if next.len() > MAX_REMOVALS {
        return Err(RosterError::RemovalLimitExceeded);
    }

    let refused_listed = body
        .members
        .iter()
        .filter(|m| next.contains(&m.key_id))
        .map(|m| m.key_id.clone())
        .collect();

    Ok((next, newly_removed, forgotten, refused_listed))
}

#[allow(clippy::type_complexity)]
fn compute_intra_epoch_removals(
    prior: &BTreeSet<MachineKeyId>,
    body: &RosterBody,
) -> Result<(BTreeSet<MachineKeyId>, Vec<MachineKeyId>, Vec<MachineKeyId>), RosterError> {
    let mut next = prior.clone();
    let mut newly_removed = Vec::new();
    for k in &body.removed_keys {
        if next.insert(k.clone()) {
            newly_removed.push(k.clone());
        }
    }
    if next.len() > MAX_REMOVALS {
        return Err(RosterError::RemovalLimitExceeded);
    }
    let refused_listed = body
        .members
        .iter()
        .filter(|m| next.contains(&m.key_id))
        .map(|m| m.key_id.clone())
        .collect();

    Ok((next, newly_removed, refused_listed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join::{InviteSecret, JoinString};
    use crate::link::{ConnId, LinkEvent, WaitPolicy};
    use crate::words::{RecoverySheet, sample_check_indices};

    struct TestSpace {
        sheet: RecoverySheet,
        recovery_key: KeyPair,
        operator_key: KeyPair,
        founder_key: KeyPair,
        keeper2_key: KeyPair,
        genesis: SignedRoster,
        pin: SpacePin,
    }

    fn found_test_space(now_ms: u64) -> TestSpace {
        let sheet = RecoverySheet::generate();
        let recovery_key = sheet.derive_recovery_key().expect("recovery");
        let operator_key = KeyPair::generate().expect("operator");
        let founder_key = KeyPair::generate().expect("founder");
        let keeper2_key = KeyPair::generate().expect("keeper2");

        let body = RosterBody {
            space_name: "homelab".into(),
            suffix: "home.internal".into(),
            mode: RosterMode::Automatic,
            epoch: 0,
            number: 1,
            prev_hash: None,
            web_root_sha256: None,
            recovery_key_id: recovery_key.key_id(),
            recovery_public_key: recovery_key.public_key().clone(),
            operator_key_id: operator_key.key_id(),
            operator_public_key: operator_key.public_key().clone(),
            members: vec![
                MemberEntry {
                    key_id: founder_key.key_id(),
                    public_key: founder_key.public_key().clone(),
                    name: "alpha".into(),
                    duties: vec![Duty::Keeper, Duty::GuestIssuer, Duty::LanNames],
                    evidence: AdmissionEvidence::Recovery,
                    admitted_at_ms: now_ms,
                },
                MemberEntry {
                    key_id: keeper2_key.key_id(),
                    public_key: keeper2_key.public_key().clone(),
                    name: "beta".into(),
                    duties: vec![Duty::Keeper],
                    evidence: AdmissionEvidence::Invite,
                    admitted_at_ms: now_ms,
                },
            ],
            removed_keys: vec![],
            restored_keys: vec![],
            stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
            signed_at_ms: now_ms,
        };

        let genesis = SignedRoster::sign(body, &recovery_key, None).expect("sign genesis");
        let pin = SpacePin(genesis.hash.clone());
        TestSpace {
            sheet,
            recovery_key,
            operator_key,
            founder_key,
            keeper2_key,
            genesis,
            pin,
        }
    }

    #[test]
    fn found_space_24_word_round_trip_and_3_word_spot_check() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), false)
                .expect("from_genesis");
        let links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());

        // Unverified sheet shows up in attention.
        assert!(
            store
                .attention(now, &links)
                .contains(&AttentionItem::RecoverySheetUnverified)
        );

        // 24-word recovery round-trip + 3-word spot check clears attention.
        let phrase = space.sheet.format_phrase();
        let parsed = RecoverySheet::parse(&phrase).expect("parse 24 words");
        assert_eq!(
            parsed.derive_recovery_key().expect("derive").key_id(),
            space.recovery_key.key_id()
        );
        let indices = sample_check_indices(&space.pin);
        let guesses = [
            parsed.words()[indices[0]],
            parsed.words()[indices[1]],
            parsed.words()[indices[2]],
        ];
        assert!(space.sheet.verify_sample(&indices, &guesses));
        store.confirm_recovery_sheet();
        assert!(
            !store
                .attention(now, &links)
                .contains(&AttentionItem::RecoverySheetUnverified)
        );
    }

    #[test]
    fn admit_member_with_invite_mac_and_4_word_phrase_and_verify_pin() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");

        // Operator generates join string with invite secret.
        let invite = InviteSecret::generate();
        let join_token = JoinString::new(
            space.pin.clone(),
            None,
            vec![PeerAddress("10.0.0.10:5642".into())],
            Some(invite.clone()),
        )
        .expect("token")
        .encode()
        .expect("encode");

        // Joiner decodes join string, generates keypair, creates JoinRequest.
        let decoded = JoinString::decode(&join_token).expect("decode");
        let charlie_key = KeyPair::generate().expect("charlie");
        let req = JoinRequest::create(
            &decoded.pin,
            "charlie".into(),
            &charlie_key,
            Some(PeerAddress("10.0.0.30:5642".into())),
            now + 1_000,
            decoded.invite.as_ref(),
        )
        .expect("create request");

        // Operator verifies request signature, invite MAC, and 4-word phrase.
        assert!(
            req.verify_invite(&space.pin, &invite)
                .expect("verify invite")
        );
        let phrase = req.phrase().expect("4-word phrase");
        assert_eq!(phrase.len(), 4);

        // Wrong pin fails verification.
        let wrong_pin = SpacePin(crypto::hex_encode(&[0x99u8; 32]));
        assert_eq!(req.verify(&wrong_pin), Err(RosterError::HashMismatch));

        // Operator signs Roster #2 admitting charlie.
        let mut body2 = space.genesis.body.clone();
        body2.number = 2;
        body2.prev_hash = Some(space.genesis.hash.clone());
        body2.signed_at_ms = now + 2_000;
        body2.members.push(MemberEntry {
            key_id: charlie_key.key_id(),
            public_key: charlie_key.public_key().clone(),
            name: "charlie".into(),
            duties: vec![],
            evidence: AdmissionEvidence::Invite,
            admitted_at_ms: now + 2_000,
        });
        let roster2 = SignedRoster::sign(body2, &space.operator_key, None).expect("sign r2");
        assert!(matches!(
            store.apply_roster(roster2.clone()),
            Ok(ApplyOutcome::Adopted { .. })
        ));
        assert!(store.is_listed(&charlie_key.key_id()));

        // Charlie starts Asking with pin and adopts proof chain -> becomes Member.
        let mut charlie_store = MeshStore::asking(charlie_key.key_id(), decoded.pin, None);
        let mut charlie_links = LinkTable::new(charlie_key.key_id(), WaitPolicy::default());
        assert_eq!(
            charlie_store.node_state(now + 2_000, &charlie_links),
            NodeState::Asking
        );
        charlie_store
            .apply_proof(&[space.genesis.clone(), roster2])
            .expect("charlie adopts proof");
        charlie_links.sync_roster(&charlie_store.active_member_keys());
        assert_eq!(
            charlie_store.node_state(now + 2_000, &charlie_links),
            NodeState::Member
        );
    }

    #[test]
    fn removal_sticks_against_rogue_operator_and_recovery_restores_key() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");

        // Preview removing beta (keeper #2).
        let preview = store
            .preview_removal(&space.keeper2_key.key_id())
            .expect("preview");
        assert!(preview.will_leave_single_keeper);
        assert_eq!(preview.remaining_keepers, 1);

        // Operator removes beta in Roster #2.
        let mut body2 = space.genesis.body.clone();
        body2.number = 2;
        body2.prev_hash = Some(space.genesis.hash.clone());
        body2.signed_at_ms = now + 1_000;
        body2
            .members
            .retain(|m| m.key_id != space.keeper2_key.key_id());
        body2.removed_keys.push(space.keeper2_key.key_id());
        let roster2 = SignedRoster::sign(body2, &space.operator_key, None).expect("r2");
        store.apply_roster(roster2.clone()).expect("apply r2");
        assert!(!store.is_listed(&space.keeper2_key.key_id()));

        // Rogue operator tries to re-list beta in Roster #3 without recovery.
        let mut body3 = space.genesis.body.clone();
        body3.number = 3;
        body3.prev_hash = Some(roster2.hash.clone());
        body3.signed_at_ms = now + 2_000;
        let roster3 = SignedRoster::sign(body3, &space.operator_key, None).expect("r3");
        let outcome = store.apply_roster(roster3.clone()).expect("apply r3");
        assert_eq!(
            outcome,
            ApplyOutcome::Adopted {
                newly_removed: vec![],
                forgotten: vec![],
                refused_listed: vec![space.keeper2_key.key_id()],
            }
        );
        // Beta MUST remain refused!
        assert!(!store.is_listed(&space.keeper2_key.key_id()));

        // Attempting to restore within epoch is rejected.
        let mut bad_restore = space.genesis.body.clone();
        bad_restore.number = 4;
        bad_restore.prev_hash = Some(roster3.hash.clone());
        bad_restore.restored_keys.push(space.keeper2_key.key_id());
        let bad_r4 = SignedRoster::sign(bad_restore, &space.operator_key, None).expect("bad r4");
        assert_eq!(
            store.apply_roster(bad_r4),
            Err(RosterError::RestoreOutsideEpochStart)
        );

        // Epoch-starting recovery roster restores beta explicitly.
        let mut body_rec = space.genesis.body.clone();
        body_rec.epoch = 1;
        body_rec.number = 4;
        body_rec.prev_hash = Some(roster3.hash.clone());
        body_rec.restored_keys = vec![space.keeper2_key.key_id()];
        body_rec.signed_at_ms = now + 3_000;
        let rec_roster =
            SignedRoster::sign(body_rec, &space.recovery_key, None).expect("rec roster");
        store.apply_roster(rec_roster).expect("apply rec");
        assert!(store.is_listed(&space.keeper2_key.key_id()));
    }

    #[test]
    fn recovery_rotation_sets_sticky_checkpoint_and_rejects_old_words() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");

        // Rotate to a new recovery sheet (Epoch 1).
        let new_sheet = RecoverySheet::generate();
        let new_rec = new_sheet.derive_recovery_key().expect("new rec");
        let new_op = KeyPair::generate().expect("new op");

        let mut body_rot = space.genesis.body.clone();
        body_rot.epoch = 1;
        body_rot.number = 2;
        body_rot.prev_hash = Some(space.genesis.hash.clone());
        body_rot.recovery_key_id = new_rec.key_id();
        body_rot.recovery_public_key = new_rec.public_key().clone();
        body_rot.operator_key_id = new_op.key_id();
        body_rot.operator_public_key = new_op.public_key().clone();
        body_rot.signed_at_ms = now + 5_000;

        // Missing new_recovery_signature must fail.
        let missing_sig =
            SignedRoster::sign(body_rot.clone(), &space.recovery_key, None).expect("missing");
        assert_eq!(
            store.apply_roster(missing_sig),
            Err(RosterError::MissingNewRecoverySignature)
        );

        let valid_rot =
            SignedRoster::sign(body_rot, &space.recovery_key, Some(&new_rec)).expect("rot");
        store.apply_roster(valid_rot.clone()).expect("apply rot");
        assert_eq!(store.checkpoint(), Some(valid_rot.hash.as_str()));

        let mut forged_body = valid_rot.body.clone();
        forged_body.epoch += 1;
        forged_body.number += 1;
        forged_body.prev_hash = Some(valid_rot.hash.clone());
        let mut forged = SignedRoster::sign(forged_body, &new_op, None).unwrap();
        forged.signer_key_id = space.recovery_key.key_id();
        assert!(store.apply_roster(forged.clone()).is_err());
        assert!(!store.retired_recovery_seen);
        forged.body.epoch -= 1;
        let mut same_epoch = SignedRoster::sign(forged.body, &new_op, None).unwrap();
        same_epoch.signer_key_id = space.recovery_key.key_id();
        assert!(store.apply_roster(same_epoch).is_err());
        assert!(!store.retired_recovery_seen);

        // Rival roster signed by the OLD recovery key (direct epoch 2) is rejected.
        let mut rival_body = valid_rot.body.clone();
        rival_body.epoch = 2;
        rival_body.number = 999;
        rival_body.prev_hash = Some(space.genesis.hash.clone());
        let rival_direct =
            SignedRoster::sign(rival_body, &space.recovery_key, None).expect("rival");
        assert_eq!(
            store.apply_roster(rival_direct),
            Err(RosterError::RetiredRecoveryKey)
        );

        // Rival full proof chain from genesis signed by the OLD recovery key (higher epoch!)
        // is also rejected because it does not pass through the sticky checkpoint.
        let mut rival_ep1 = space.genesis.body.clone();
        rival_ep1.epoch = 1;
        rival_ep1.number = 10;
        rival_ep1.prev_hash = Some(space.genesis.hash.clone());
        let rival_ep1_signed =
            SignedRoster::sign(rival_ep1, &space.recovery_key, None).expect("rival ep1");

        let mut rival_ep2 = rival_ep1_signed.body.clone();
        rival_ep2.epoch = 2;
        rival_ep2.number = 20;
        rival_ep2.prev_hash = Some(rival_ep1_signed.hash.clone());
        let rival_ep2_signed =
            SignedRoster::sign(rival_ep2, &space.recovery_key, None).expect("rival ep2");

        assert_eq!(
            store.apply_proof(&[space.genesis, rival_ep1_signed, rival_ep2_signed]),
            Err(RosterError::RetiredRecoveryKey)
        );

        let links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());
        assert!(
            store
                .attention(now + 5_000, &links)
                .contains(&AttentionItem::RetiredRecoveryAttempted)
        );
    }

    #[test]
    fn keeper_stamp_freshness_and_expiry_with_injected_now_ms() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");
        let mut links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());
        links.sync_roster(&store.active_member_keys());
        links.apply(
            &space.keeper2_key.key_id(),
            LinkEvent::BecameLink {
                conn: ConnId(1),
                address: PeerAddress("10.0.0.2:5642".into()),
            },
        );

        let window_ms = u64::from(DEFAULT_STAMP_WINDOW_SECS) * 1_000;
        assert_eq!(store.node_state(now + window_ms, &links), NodeState::Member);

        // 1ms past window -> Stale and CutOff.
        let expired_now = now + window_ms + 1;
        assert!(matches!(
            store.freshness(expired_now),
            Some(Freshness::Stale { .. })
        ));
        assert!(matches!(
            store.node_state(expired_now, &links),
            NodeState::CutOff {
                reason: CutOffReason::RosterStale { .. }
            }
        ));

        // Non-keeper cannot stamp.
        let stranger = KeyPair::generate().expect("stranger");
        let bad_stamp = SignedStamp::sign(
            space.genesis.hash.clone(),
            &stranger,
            now + window_ms - 1_000,
        )
        .expect("bad stamp");
        assert_eq!(
            store.apply_stamp_at(bad_stamp, expired_now),
            Err(RosterError::NotAKeeper)
        );

        // Keeper2 stamps at `now + window_ms - 1_000`, extending freshness!
        let stamp_time = now + window_ms - 1_000;
        let good_stamp =
            SignedStamp::sign(space.genesis.hash.clone(), &space.keeper2_key, stamp_time)
                .expect("good stamp");
        store
            .apply_stamp_at(good_stamp, expired_now)
            .expect("apply stamp");
        assert_eq!(store.node_state(expired_now, &links), NodeState::Member);
        assert!(matches!(
            store.freshness(stamp_time + window_ms + 1),
            Some(Freshness::Stale { .. })
        ));
    }

    #[test]
    fn future_stamp_cannot_shadow_a_current_stamp() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), false)
                .unwrap();
        let stamp =
            |at| SignedStamp::sign(space.genesis.hash.clone(), &space.keeper2_key, at).unwrap();
        assert_eq!(
            store.apply_stamp_at(stamp(u64::MAX), now),
            Err(RosterError::StampInFuture)
        );
        assert!(store.stamps.is_empty());
        assert!(store.apply_stamp_at(stamp(now), now).unwrap());
        assert!(!store.apply_stamp_at(stamp(now), now).unwrap());
        assert!(
            store
                .apply_stamp_at(stamp(now + CLOCK_TOLERANCE_MS), now)
                .unwrap()
        );
        let mut restored = MeshStore::asking(
            space.founder_key.key_id(),
            store.pin().unwrap().clone(),
            None,
        );
        restored.apply_proof(&store.proof_chain()).unwrap();
        let mut broken = store.memory();
        broken.stamps[0].stamped_at_ms = now;
        assert!(restored.restore_memory(broken, now).is_err());
        assert!(restored.stamps.is_empty());
        restored.restore_memory(store.memory(), now).unwrap();
        assert_eq!(store.stamps, restored.stamps);
        assert!(!restored.recovery_sheet_verified);
    }

    #[test]
    fn roster_input_bounds() {
        let space = found_test_space(0);
        let check = |mutate: fn(&mut RosterBody)| {
            let mut body = space.genesis.body.clone();
            mutate(&mut body);
            assert!(body.validate().is_err());
        };
        let mut large = space.genesis.body.clone();
        large
            .members
            .resize(MAX_MEMBERS + 1, large.members[0].clone());
        assert!(
            matches!(large.validate(), Err(RosterError::InvalidRoster(reason)) if reason.contains("size limit"))
        );
        check(|b| b.prev_hash = Some("z".repeat(64)));
        check(|b| b.web_root_sha256 = Some("x".repeat(64)));
        check(|b| b.prev_hash = Some("ab".into()));
        check(|b| b.members[0].duties = vec![Duty::Keeper; 2]);
        check(|b| b.members[0].name = "a".repeat(256));
        check(|b| b.space_name = "a".repeat(256));
        check(|b| b.suffix = "a".repeat(254));
        check(|b| b.removed_keys.push(MachineKeyId("f".repeat(65))));
    }

    #[test]
    fn canonical_body_bytes_verification_rejects_tampered_body() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut tampered = space.genesis.clone();
        tampered.body.space_name = "evil-mesh".into();
        assert_eq!(
            tampered.verify_self_integrity(),
            Err(RosterError::BodyBytesMismatch)
        );
    }

    #[test]
    fn total_order_tie_breaks_by_lowest_hash_and_never_moves_backwards() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);

        let mut b_a = space.genesis.body.clone();
        b_a.number = 2;
        b_a.prev_hash = Some(space.genesis.hash.clone());
        b_a.signed_at_ms = now + 1_000;
        let r_a = SignedRoster::sign(b_a, &space.operator_key, None).expect("r_a");

        let mut b_b = space.genesis.body.clone();
        b_b.number = 2;
        b_b.prev_hash = Some(space.genesis.hash.clone());
        b_b.signed_at_ms = now + 2_000;
        let r_b = SignedRoster::sign(b_b, &space.operator_key, None).expect("r_b");

        let (low, high) = if r_a.hash < r_b.hash {
            (r_a, r_b)
        } else {
            (r_b, r_a)
        };

        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");
        assert!(matches!(
            store.apply_roster(high.clone()),
            Ok(ApplyOutcome::Adopted { .. })
        ));
        // Lower hash at same (epoch, number) wins tie-break!
        assert!(matches!(
            store.apply_roster(low.clone()),
            Ok(ApplyOutcome::Adopted { .. })
        ));
        assert_eq!(store.current().map(|r| &r.hash), Some(&low.hash));
        // Offering higher hash afterwards is ignored (never moves backwards).
        assert_eq!(store.apply_roster(high), Ok(ApplyOutcome::Ignored));
    }

    #[test]
    fn removal_memory_is_bounded_and_epoch_start_prunes_stale_removals() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");

        // Fill up to MAX_REMOVALS (512).
        let mut body2 = space.genesis.body.clone();
        body2.number = 2;
        body2.prev_hash = Some(space.genesis.hash.clone());
        body2.removed_keys = (0..MAX_REMOVALS)
            .map(|i| MachineKeyId(format!("{i:064x}")))
            .collect();
        let r2 = SignedRoster::sign(body2, &space.operator_key, None).expect("r2");
        store.apply_roster(r2.clone()).expect("apply 512 removals");
        assert_eq!(store.remembered_removals().len(), MAX_REMOVALS);

        // 513th removal inside same epoch fails without mutating state.
        let mut body3 = space.genesis.body.clone();
        body3.number = 3;
        body3.prev_hash = Some(r2.hash.clone());
        body3.removed_keys = vec![MachineKeyId("f".repeat(64))];
        let r3 = SignedRoster::sign(body3, &space.operator_key, None).expect("r3");
        assert_eq!(
            store.apply_roster(r3),
            Err(RosterError::RemovalLimitExceeded)
        );
        assert_eq!(store.current().map(|r| &r.hash), Some(&r2.hash));

        // Epoch-starting recovery roster carrying only 1 removal forgets the rest.
        let mut body_rec = space.genesis.body.clone();
        body_rec.epoch = 1;
        body_rec.number = 4;
        body_rec.prev_hash = Some(r2.hash.clone());
        body_rec.removed_keys = vec![MachineKeyId("0".repeat(64))];
        let rec = SignedRoster::sign(body_rec, &space.recovery_key, None).expect("rec");
        let outcome = store.apply_roster(rec).expect("apply epoch start");
        assert!(matches!(
            outcome,
            ApplyOutcome::Adopted { ref forgotten, .. } if forgotten.len() == MAX_REMOVALS - 1
        ));
        assert_eq!(store.remembered_removals().len(), 1);
    }

    #[test]
    fn no_keepers_is_unbounded_and_flagged_and_outside_node_state_works() {
        let now = 1_700_000_000_000;
        let space = found_test_space(now);
        let outside = MeshStore::outside(space.founder_key.key_id());
        let links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());
        assert_eq!(outside.node_state(now, &links), NodeState::Outside);

        let mut store =
            MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
                .expect("store");
        let mut no_keepers_body = space.genesis.body.clone();
        no_keepers_body.number = 2;
        no_keepers_body.prev_hash = Some(space.genesis.hash.clone());
        for m in &mut no_keepers_body.members {
            m.duties.retain(|d| *d != Duty::Keeper);
        }
        let r2 = SignedRoster::sign(no_keepers_body, &space.operator_key, None).expect("r2");
        store.apply_roster(r2).expect("apply r2");

        let far_future = now + 365 * 86_400 * 1_000;
        assert_eq!(store.freshness(far_future), Some(Freshness::Unbounded));
        assert_eq!(store.node_state(far_future, &links), NodeState::Member);
        assert!(
            store
                .attention(far_future, &links)
                .contains(&AttentionItem::NoKeeper)
        );
    }
}
