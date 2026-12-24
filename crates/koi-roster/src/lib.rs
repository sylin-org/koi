//! Pure sans-I/O ADR-048 Certmesh core.
//!
//! Zero Tokio, zero sockets, zero filesystem access. All state transitions are
//! pure functions of `(State, Event, Now)` so protocol rules, 250-peer meshes,
//! partitions, and recovery races can be tested deterministically and fuzzed
//! independently of any runtime.

pub mod crypto;
pub mod join;
pub mod link;
pub mod recovery_card;
pub mod roster;
pub mod totp;
pub mod words;

pub use crypto::{CryptoError, KeyPair, PublicKey, Signature};
pub use join::{InviteMac, InviteSecret, JoinError, JoinString};
pub use link::*;
pub use recovery_card::{
    RECOVERY_ENC_PREFIX, RECOVERY_PLAIN_PREFIX, RecoveryCardError, decode_recovery_input,
    encode_encrypted_recovery_token, encode_plain_recovery_token,
};
pub use roster::{
    AdmissionEvidence, ApplyOutcome, AttentionItem, CutOffReason, Duty, Freshness, JoinRequest,
    MAX_REMOVALS, MemberEntry, MeshStore, NodeState, RemovalPreview, RosterBody, RosterError,
    RosterMode, SignedRoster, SignedStamp,
};
pub use words::{RecoverySheet, WordsError, request_phrase, sample_check_indices};
