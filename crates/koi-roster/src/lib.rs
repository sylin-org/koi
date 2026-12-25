//! Pure sans-I/O ADR-048 Certmesh core.
//!
//! Zero Tokio, zero sockets, zero filesystem access. All state transitions are
//! pure functions of `(State, Event, Now)` so protocol rules, 250-peer meshes,
//! partitions, and recovery races can be tested deterministically and fuzzed
//! independently of any runtime.
//!
//! # Examples
//!
//! Generating an ML-DSA-65 identity keypair, encoding a 24-word recovery sheet,
//! and verifying a domain-separated signature:
//!
//! ```
//! use koi_roster::{KeyPair, RecoverySheet};
//!
//! let kp = KeyPair::generate().expect("ML-DSA-65 keygen");
//! let sig = kp.sign_with_label(b"koi-example\0", b"hello mesh").expect("sign");
//! kp.public_key()
//!     .verify_with_label(b"koi-example\0", b"hello mesh", &sig)
//!     .expect("verify");
//!
//! let sheet = RecoverySheet::generate();
//! let words = sheet.format_phrase();
//! assert_eq!(words.split_whitespace().count(), 24);
//! let parsed = RecoverySheet::parse(&words).expect("valid checksummed mnemonic");
//! assert_eq!(parsed.format_phrase(), words);
//! ```

pub mod acl;
pub mod crypto;
pub mod join;
pub mod link;
pub mod quorum;
pub mod recovery_card;
pub mod roster;
pub mod ssh_ca;
pub mod sshsig;
pub mod totp;
pub mod words;

pub use acl::{MAX_MEMBER_TAGS, MAX_TAG_LEN, MeshAclDecision, MeshAclPolicy, is_valid_tag};
pub use crypto::{
    CryptoError, KeyPair, LABEL_RECOVERY_BACKUP_INFO, PublicKey, RecoveryKeyBundle, Signature,
    derive_recovery_backup_seed,
};
pub use join::{InviteMac, InviteSecret, JoinError, JoinString};
pub use link::*;
pub use quorum::{
    KeeperCosignature, KeeperQuorumPolicy, LABEL_QUORUM_PROPOSAL, QuorumAction, QuorumError,
    QuorumProposal, QuorumVerification, cosign_proposal, verify_quorum,
};
pub use recovery_card::{
    RECOVERY_ENC_PREFIX, RECOVERY_PLAIN_PREFIX, RecoveryCardError, decode_recovery_input,
    encode_encrypted_recovery_token, encode_plain_recovery_token,
};
pub use roster::{
    AdmissionEvidence, ApplyOutcome, AttentionItem, CutOffReason, Duty, Freshness, JoinRequest,
    MAX_REMOVALS, MemberEntry, MeshStore, NodeState, RemovalPreview, RosterBody, RosterError,
    RosterMode, SignedRoster, SignedStamp,
};
pub use ssh_ca::{
    DEFAULT_HOST_CERT_TTL_SECS, DEFAULT_USER_CERT_TTL_SECS, MAX_HOST_CERT_TTL_SECS,
    MAX_USER_CERT_TTL_SECS, SignedSshCert, SshCaError, SshCaKeyPair, SshCertRequest, SshCertType,
    VerifiedSshCert, default_user_extensions, parse_openssh_ed25519_pubkey,
    verify_openssh_ed25519_cert,
};
pub use sshsig::{
    ApproverPublicKey, FIDO_FLAG_USER_PRESENCE, SSHSIG_APPROVAL_NAMESPACE, SshSigError,
    VerifiedSshSig, parse_approver_public_key, verify_sshsig,
};
pub use words::{RecoverySheet, WordsError, request_phrase, sample_check_indices};
