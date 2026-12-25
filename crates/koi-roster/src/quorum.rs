//! Pure sans-I/O M-of-N multi-keeper quorum co-signing governance.
//!
//! Allows high-assurance spaces to require `threshold` (>= 2) distinct active
//! `Duty::Keeper` ML-DSA-65 co-signatures over a canonical domain-separated
//! proposal digest before applying sensitive roster ceremonies.

use crate::crypto::{self, CryptoError, KeyPair, Signature};
use crate::link::{MachineKeyId, SpacePin};
use crate::roster::{Duty, RosterBody};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

/// Domain-separation label for ML-DSA-65 multi-keeper quorum co-signatures.
pub const LABEL_QUORUM_PROPOSAL: &[u8] = b"koi-certmesh-quorum-proposal-v1\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuorumError {
    #[error("quorum threshold {threshold} exceeds active keeper count {active_keepers}")]
    ThresholdExceedsKeepers {
        threshold: u8,
        active_keepers: usize,
    },
    #[error("quorum proposal expired at {expires_at_ms} (now {now_ms})")]
    Expired { expires_at_ms: u64, now_ms: u64 },
    #[error("quorum proposal does not match active roster epoch/number")]
    StaleRoster,
    #[error("duplicate co-signature from keeper `{0}`")]
    DuplicateSigner(String),
    #[error("co-signer `{0}` is not an active keeper in the signed roster")]
    UnauthorizedSigner(String),
    #[error("co-signature from keeper `{0}` failed ML-DSA-65 verification")]
    InvalidSignature(String),
    #[error("insufficient keeper co-signatures: got {got}, required {required}")]
    InsufficientApprovals { got: usize, required: usize },
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<CryptoError> for QuorumError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err.to_string())
    }
}

/// Sensitive governance actions that can be protected by an M-of-N keeper quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumAction {
    AdmitMember,
    RemoveMember,
    DelegateOperator,
    RotateRecovery,
    SetMemberTags,
    SetQuorumPolicy,
}

/// M-of-N keeper approval requirement for sensitive ceremonies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeeperQuorumPolicy {
    /// Minimum distinct active keepers required to co-sign a protected action (`>= 1`).
    pub threshold: u8,
    /// Actions requiring multi-keeper co-signing when `threshold >= 2`.
    #[serde(default)]
    pub protected_actions: Vec<QuorumAction>,
}

impl Default for KeeperQuorumPolicy {
    fn default() -> Self {
        Self {
            threshold: 1,
            protected_actions: Vec::new(),
        }
    }
}

impl KeeperQuorumPolicy {
    /// Returns whether `action` currently requires `>= 2` keeper co-signatures.
    pub fn requires_quorum(&self, action: QuorumAction) -> bool {
        self.threshold >= 2 && self.protected_actions.contains(&action)
    }

    /// Validates that `threshold` is achievable given the active keepers in `roster`.
    pub fn validate_for_roster(&self, roster: &RosterBody) -> Result<(), QuorumError> {
        let active_keepers = roster
            .members
            .iter()
            .filter(|m| m.has_duty(Duty::Keeper))
            .count();
        if usize::from(self.threshold) > active_keepers && self.threshold >= 2 {
            return Err(QuorumError::ThresholdExceedsKeepers {
                threshold: self.threshold,
                active_keepers,
            });
        }
        Ok(())
    }
}

/// Canonical governance proposal co-signed by active keepers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumProposal {
    pub space_pin: SpacePin,
    pub epoch: u64,
    pub roster_number: u64,
    pub action: QuorumAction,
    /// Lowercase SHA-256 hex digest of the canonical proposed change payload.
    pub payload_sha256: String,
    pub expires_at_ms: u64,
}

impl QuorumProposal {
    /// Builds a canonical proposal over raw `payload_bytes`.
    pub fn new(
        space_pin: SpacePin,
        epoch: u64,
        roster_number: u64,
        action: QuorumAction,
        payload_bytes: &[u8],
        expires_at_ms: u64,
    ) -> Self {
        let digest = Sha256::digest(payload_bytes);
        Self {
            space_pin,
            epoch,
            roster_number,
            action,
            payload_sha256: crypto::hex_encode(&digest),
            expires_at_ms,
        }
    }

    /// Deterministic canonical byte representation signed under [`LABEL_QUORUM_PROPOSAL`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, QuorumError> {
        serde_json::to_vec(self).map_err(|e| QuorumError::Crypto(e.to_string()))
    }
}

/// One active keeper's ML-DSA-65 endorsement of a [`QuorumProposal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeeperCosignature {
    pub keeper_key_id: MachineKeyId,
    pub signature: Signature,
}

/// Signs `proposal` with `keeper_key` using domain-separated ML-DSA-65.
pub fn cosign_proposal(
    keeper_key: &KeyPair,
    proposal: &QuorumProposal,
) -> Result<KeeperCosignature, QuorumError> {
    let bytes = proposal.canonical_bytes()?;
    let signature = keeper_key.sign_with_label(LABEL_QUORUM_PROPOSAL, &bytes)?;
    Ok(KeeperCosignature {
        keeper_key_id: keeper_key.key_id(),
        signature,
    })
}

/// Verified outcome of a quorum check, listing the distinct approving keeper IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumVerification {
    pub required: usize,
    pub approved_by: Vec<MachineKeyId>,
}

/// Verifies that `cosigs` satisfy `policy` against the active keepers in `roster`.
pub fn verify_quorum(
    policy: &KeeperQuorumPolicy,
    roster: &RosterBody,
    proposal: &QuorumProposal,
    cosigs: &[KeeperCosignature],
    now_ms: u64,
) -> Result<QuorumVerification, QuorumError> {
    if !policy.requires_quorum(proposal.action) {
        return Ok(QuorumVerification {
            required: 1,
            approved_by: Vec::new(),
        });
    }
    policy.validate_for_roster(roster)?;
    if now_ms > proposal.expires_at_ms {
        return Err(QuorumError::Expired {
            expires_at_ms: proposal.expires_at_ms,
            now_ms,
        });
    }
    if proposal.epoch != roster.epoch || proposal.roster_number != roster.number {
        return Err(QuorumError::StaleRoster);
    }

    let bytes = proposal.canonical_bytes()?;
    let mut seen = BTreeSet::new();
    let mut approved_by = Vec::new();

    for cosig in cosigs {
        if !seen.insert(cosig.keeper_key_id.clone()) {
            return Err(QuorumError::DuplicateSigner(cosig.keeper_key_id.0.clone()));
        }
        let Some(member) = roster.member(&cosig.keeper_key_id) else {
            return Err(QuorumError::UnauthorizedSigner(
                cosig.keeper_key_id.0.clone(),
            ));
        };
        if !member.has_duty(Duty::Keeper) {
            return Err(QuorumError::UnauthorizedSigner(
                cosig.keeper_key_id.0.clone(),
            ));
        }
        member
            .public_key
            .verify_with_label(LABEL_QUORUM_PROPOSAL, &bytes, &cosig.signature)
            .map_err(|_| QuorumError::InvalidSignature(cosig.keeper_key_id.0.clone()))?;
        approved_by.push(cosig.keeper_key_id.clone());
    }

    let required = usize::from(policy.threshold);
    if approved_by.len() < required {
        return Err(QuorumError::InsufficientApprovals {
            got: approved_by.len(),
            required,
        });
    }

    Ok(QuorumVerification {
        required,
        approved_by,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::{AdmissionEvidence, MemberEntry, RosterMode};

    fn fixture_roster(keys: &[(&str, &KeyPair, bool)]) -> RosterBody {
        let op = keys[0].1;
        RosterBody {
            space_name: "QuorumLab".into(),
            suffix: "internal".into(),
            mode: RosterMode::Manual,
            epoch: 0,
            number: 5,
            prev_hash: None,
            web_root_sha256: None,
            recovery_key_id: op.key_id(),
            recovery_public_key: op.public_key().clone(),
            operator_key_id: op.key_id(),
            operator_public_key: op.public_key().clone(),
            members: keys
                .iter()
                .map(|(name, kp, is_keeper)| MemberEntry {
                    key_id: kp.key_id(),
                    public_key: kp.public_key().clone(),
                    name: (*name).to_owned(),
                    duties: if *is_keeper {
                        vec![Duty::Keeper]
                    } else {
                        vec![]
                    },
                    tags: vec![],
                    evidence: AdmissionEvidence::Invite,
                    admitted_at_ms: 1_000,
                })
                .collect(),
            removed_keys: vec![],
            restored_keys: vec![],
            stamp_window_secs: 86_400,
            signed_at_ms: 1_000,
        }
    }

    #[test]
    fn two_of_three_keeper_quorum_enforces_distinct_valid_keepers_and_expiry() {
        let k1 = KeyPair::generate().unwrap();
        let k2 = KeyPair::generate().unwrap();
        let k3 = KeyPair::generate().unwrap();
        let worker = KeyPair::generate().unwrap();
        let roster = fixture_roster(&[
            ("keeper-1", &k1, true),
            ("keeper-2", &k2, true),
            ("keeper-3", &k3, true),
            ("worker-1", &worker, false),
        ]);

        let policy = KeeperQuorumPolicy {
            threshold: 2,
            protected_actions: vec![QuorumAction::RemoveMember, QuorumAction::DelegateOperator],
        };
        let proposal = QuorumProposal::new(
            SpacePin("a".repeat(64)),
            0,
            5,
            QuorumAction::RemoveMember,
            b"remove:worker-1",
            10_000,
        );

        let c1 = cosign_proposal(&k1, &proposal).unwrap();
        let c2 = cosign_proposal(&k2, &proposal).unwrap();
        let cw = cosign_proposal(&worker, &proposal).unwrap();

        // 2-of-3 distinct keepers passes.
        let ok = verify_quorum(
            &policy,
            &roster,
            &proposal,
            &[c1.clone(), c2.clone()],
            5_000,
        )
        .unwrap();
        assert_eq!(ok.required, 2);
        assert_eq!(ok.approved_by.len(), 2);

        // Single keeper fails insufficient approvals.
        assert!(matches!(
            verify_quorum(
                &policy,
                &roster,
                &proposal,
                std::slice::from_ref(&c1),
                5_000
            ),
            Err(QuorumError::InsufficientApprovals {
                got: 1,
                required: 2
            })
        ));

        // Duplicate keeper fails.
        assert!(matches!(
            verify_quorum(
                &policy,
                &roster,
                &proposal,
                &[c1.clone(), c1.clone()],
                5_000
            ),
            Err(QuorumError::DuplicateSigner(_))
        ));

        // Non-keeper fails.
        assert!(matches!(
            verify_quorum(&policy, &roster, &proposal, &[c1.clone(), cw], 5_000),
            Err(QuorumError::UnauthorizedSigner(_))
        ));

        // Expired proposal fails.
        assert!(matches!(
            verify_quorum(&policy, &roster, &proposal, &[c1, c2], 10_001),
            Err(QuorumError::Expired { .. })
        ));

        // Unprotected action passes without co-signatures.
        let unprotected = QuorumProposal::new(
            SpacePin("a".repeat(64)),
            0,
            5,
            QuorumAction::SetMemberTags,
            b"tags",
            10_000,
        );
        assert!(verify_quorum(&policy, &roster, &unprotected, &[], 5_000).is_ok());
    }
}
