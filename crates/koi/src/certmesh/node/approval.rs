//! A decision covers one exact action on one roster. No session-wide unlock.
use super::*;
use koi_roster::totp::{Failure, Totp};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct Pending {
    otp: Totp,
    expires_ms: u64,
    roster_hash: String,
}

#[derive(Default, Deserialize)]
pub struct Approval {
    pub otp: Option<Zeroizing<String>>,
    pub roster_hash: Option<String>,
    pub proposal_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Change {
    Admit(AdmitBatchRequest),
    Remove(RemoveMemberRequest),
    Rename(RenameMemberRequest),
    Duties {
        machine_key_id: String,
        keeper: bool,
    },
    MemberDuties {
        machine_key_id: String,
        keeper: bool,
        lan_names: bool,
    },
    DelegateOperator {
        machine_key_id: String,
        target_addr: Option<SocketAddr>,
    },
}

#[derive(Serialize)]
pub struct Preview {
    pub roster_hash: String,
    pub proposal_hash: String,
    pub review: serde_json::Value,
}

impl CertmeshState {
    fn review(&self, change: &Change) -> Result<Preview, CertmeshError> {
        let roster = self.store.current().ok_or(CertmeshError::NotFounded)?;
        let roster_hash = roster.hash.clone();
        let mut review = serde_json::json!(change);
        if let Change::Admit(req) = change {
            let mut peers = Vec::new();
            for id in &req.request_ids {
                let pending = self
                    .pending_knocks
                    .get(id)
                    .ok_or_else(|| CertmeshError::Invalid("unknown knock".into()))?;
                peers.push(serde_json::json!({"name":pending.request.requested_name,"key":pending.request.machine_key_id,"evidence":pending.evidence_summary}));
            }
            review["peers"] = peers.into();
        } else if let Some(id) = review["machine_key_id"].as_str() {
            let member = roster
                .body
                .member(&MachineKeyId(id.into()))
                .ok_or_else(|| CertmeshError::Invalid("unknown member".into()))?;
            review["current_name"] = member.name.clone().into();
        }
        let bytes = serde_json::to_vec(&("koi-operator-approval-v1", &roster_hash, &review))
            .expect("serializable proposal");
        let proposal_hash = koi_roster::crypto::hex_encode(&Sha256::digest(bytes));
        Ok(Preview {
            roster_hash,
            proposal_hash,
            review,
        })
    }
}

impl CertmeshNode {
    pub fn preview_approval(&self, change: &Change) -> Result<Preview, CertmeshError> {
        let live = crate::kernel::sync::lock_authority(&self.state, "node state");
        if live.operator_key.is_none() {
            return Err(CertmeshError::NoOperatorKey);
        }
        live.review(change)
    }

    pub fn begin_totp(&self) -> Result<(Zeroizing<String>, Zeroizing<String>), CertmeshError> {
        let mut live = crate::kernel::sync::lock_authority(&self.state, "node state");
        if live.operator_key.is_none() {
            return Err(CertmeshError::NoOperatorKey);
        }
        if self.state_dir.is_none() {
            return Err(CertmeshError::Invalid(
                "approval needs a durable state directory".into(),
            ));
        }
        if live.totp.is_some() {
            return Err(CertmeshError::ApprovalRequired);
        }
        let roster_hash = live
            .store
            .current()
            .ok_or(CertmeshError::NotFounded)?
            .hash
            .clone();
        let otp = Totp::new(rand::random());
        let secret = otp.base32();
        let uri = otp.uri(&live.local_name);
        live.enrollment = Some(Pending {
            otp,
            expires_ms: self.kernel.now_ms().saturating_add(300_000),
            roster_hash,
        });
        Ok((secret, uri))
    }

    // Only failed guesses enter the process-local limiter. Missing credentials,
    // stale proposals and replayed steps cannot modify the protected state.
    fn consume_code(&self, otp: &mut Totp, code: &str) -> Result<(), CertmeshError> {
        let now = self.kernel.now_ms();
        let mut limiter =
            crate::kernel::sync::lock_authority(&self.otp_failures, "approval limiter");
        let window = now / 60_000;
        if limiter.0 == window && limiter.1 >= 5 {
            return Err(CertmeshError::ApprovalRequired);
        }
        match otp.consume(now, code) {
            Ok(()) => Ok(()),
            Err(Failure::Replay) => Err(CertmeshError::ApprovalRequired),
            Err(Failure::Invalid) => {
                if limiter.0 != window {
                    *limiter = (window, 0)
                }
                limiter.1 += 1;
                Err(CertmeshError::ApprovalRequired)
            }
        }
    }

    pub fn confirm_totp(&self, code: &str) -> Result<(), CertmeshError> {
        let mut live = crate::kernel::sync::lock_authority(&self.state, "node state");
        let mut next = live.clone();
        let mut enrollment = next
            .enrollment
            .take()
            .ok_or(CertmeshError::ApprovalRequired)?;
        if next.operator_key.is_none()
            || next.totp.is_some()
            || self.kernel.now_ms() >= enrollment.expires_ms
            || next
                .store
                .current()
                .is_none_or(|r| r.hash != enrollment.roster_hash)
        {
            return Err(CertmeshError::ApprovalRequired);
        }
        self.consume_code(&mut enrollment.otp, code)?;
        next.totp = Some(enrollment.otp);
        self.persist_locked(&next)?;
        *live = next;
        Ok(())
    }

    pub fn disable_totp(&self, code: &str) -> Result<(), CertmeshError> {
        let mut live = crate::kernel::sync::lock_authority(&self.state, "node state");
        let mut next = live.clone();
        let mut otp = next.totp.take().ok_or(CertmeshError::ApprovalRequired)?;
        self.consume_code(&mut otp, code)?;
        self.persist_locked(&next)?;
        *live = next;
        Ok(())
    }

    // Called under the journal lock on a private candidate. The consumed
    // counter and the signed change share the same persist-before-publish point.
    pub(super) fn authorize(
        &self,
        next: &mut CertmeshState,
        change: &Change,
        approval: &Approval,
    ) -> Result<(), CertmeshError> {
        if next.totp.is_none() {
            return if approval.otp.is_none()
                && approval.roster_hash.is_none()
                && approval.proposal_hash.is_none()
            {
                Ok(())
            } else {
                Err(CertmeshError::ApprovalRequired)
            };
        }
        let code = approval
            .otp
            .as_ref()
            .ok_or(CertmeshError::ApprovalRequired)?;
        let expected = next.review(change)?;
        if approval.roster_hash.as_ref() != Some(&expected.roster_hash)
            || approval.proposal_hash.as_ref() != Some(&expected.proposal_hash)
        {
            return Err(CertmeshError::ApprovalRequired);
        }
        let otp = next.totp.as_mut().ok_or(CertmeshError::ApprovalRequired)?;
        self.consume_code(otp, code)
    }
}
