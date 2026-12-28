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
    /// Optional capability/role tags signed into the roster for local mesh ACLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub evidence: AdmissionEvidence,
    pub admitted_at_ms: u64,
}

impl MemberEntry {
    /// Returns `true` if this member holds `duty`.
    pub fn has_duty(&self, duty: Duty) -> bool {
        self.duties.contains(&duty)
    }

    /// Returns `true` if this member holds capability/role `tag` (case-insensitive).
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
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
            if member.tags.len() > crate::acl::MAX_MEMBER_TAGS {
                return Err(RosterError::InvalidRoster(
                    "member tag limit exceeded".into(),
                ));
            }
            let mut seen_tags = BTreeSet::new();
            for tag in &member.tags {
                if !crate::acl::is_valid_tag(tag) || !seen_tags.insert(tag.as_str()) {
                    return Err(RosterError::InvalidRoster(format!(
                        "invalid or duplicate member tag `{tag}`"
                    )));
                }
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SignedRoster {
    #[serde(serialize_with = "encode_body")]
    pub body_bytes: Vec<u8>,
    #[serde(skip)]
    pub body: RosterBody,
    pub hash: String,
    pub signer_key_id: MachineKeyId,
    pub signature: Signature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_recovery_signature: Option<Signature>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_operator_signature: Option<Signature>,
}

/// Budget for a batch of eight full rosters, including member tags and signatures.
pub const MAX_CHAIN_BYTES: usize = 8 * MAX_MEMBERS * 4096;
pub const LABEL_NEW_OPERATOR: &[u8] = b"koi-certmesh/roster-new-operator/v1\0";

fn encode_body<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    use base64::Engine;
    serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

impl<'de> Deserialize<'de> for SignedRoster {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use base64::Engine;
        use serde::de::Error;
        // Existing private journals stored both the byte array and parsed body.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Bytes {
            Compact(String),
            Legacy(Vec<u8>),
        }
        #[derive(Deserialize)]
        struct Envelope {
            body_bytes: Bytes,
            body: Option<RosterBody>,
            hash: String,
            signer_key_id: MachineKeyId,
            signature: Signature,
            new_recovery_signature: Option<Signature>,
            new_operator_signature: Option<Signature>,
        }
        let env = Envelope::deserialize(deserializer)?;
        let body_bytes = match env.body_bytes {
            Bytes::Compact(text) => base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(D::Error::custom)?,
            Bytes::Legacy(bytes) => bytes,
        };
        let body: RosterBody = serde_json::from_slice(&body_bytes).map_err(D::Error::custom)?;
        if env.body.is_some_and(|old| old != body) || crypto::roster_hash(&body_bytes) != env.hash {
            return Err(D::Error::custom("inconsistent signed roster"));
        }
        Ok(Self {
            body_bytes,
            body,
            hash: env.hash,
            signer_key_id: env.signer_key_id,
            signature: env.signature,
            new_recovery_signature: env.new_recovery_signature,
            new_operator_signature: env.new_operator_signature,
        })
    }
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
            new_operator_signature: None,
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
    pub(super) fn rank(&self) -> (u64, u64, Reverse<&str>) {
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

mod store;
pub use store::{MeshStore, StoreMemory};

#[cfg(test)]
mod tests;
