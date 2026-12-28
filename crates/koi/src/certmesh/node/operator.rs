use super::*;
use koi_roster::{PublicKey, Signature};

const PREPARE: &[u8] = b"koi-certmesh/operator-prepare/v1\0";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct StagedOperator {
    base: String,
    peer: MachineKeyId,
    returning: bool,
    key: zeroize::Zeroizing<String>,
}

impl StagedOperator {
    fn decode(&self) -> Result<KeyPair, CertmeshError> {
        let bytes = zeroize::Zeroizing::new(
            BASE64
                .decode(self.key.as_bytes())
                .map_err(|_| CertmeshError::Invalid("invalid staged key".into()))?,
        );
        Ok(KeyPair::from_pkcs8(&bytes)?)
    }
}

fn draft(
    current: &SignedRoster,
    public_key: &PublicKey,
    at: u64,
) -> Result<RosterBody, CertmeshError> {
    let mut body = current.body.clone();
    body.number = body
        .number
        .checked_add(1)
        .ok_or_else(|| CertmeshError::Invalid("operator revision exhausted".into()))?;
    body.prev_hash = Some(current.hash.clone());
    body.signed_at_ms = at;
    body.restored_keys.clear();
    body.operator_key_id = public_key.key_id();
    body.operator_public_key = public_key.clone();
    Ok(body)
}

impl CertmeshState {
    fn keeper_pair(&self, peer: &MachineKeyId) -> Result<&SignedRoster, CertmeshError> {
        let current = self.store.current().ok_or(CertmeshError::NotFounded)?;
        if peer == self.store.own_key_id()
            || ![peer, self.store.own_key_id()].iter().all(|id| {
                self.store.is_listed(id)
                    && current
                        .body
                        .member(id)
                        .is_some_and(|m| m.has_duty(Duty::Keeper))
            })
        {
            return Err(CertmeshError::Invalid(
                "handover requires two active keepers".into(),
            ));
        }
        Ok(current)
    }

    pub(super) fn prepare_request(
        &self,
        target: &MachineKeyId,
    ) -> Result<WireFrame, CertmeshError> {
        let current = self.keeper_pair(target)?;
        let op = self
            .operator_key
            .as_ref()
            .ok_or(CertmeshError::NoOperatorKey)?;
        let message = format!(
            "{}:{}:{}",
            current.hash,
            self.machine_key.key_id().0,
            target.0
        );
        Ok(WireFrame::OperatorPrepare {
            chain: self.store.proof_chain(),
            authorization: op.sign_with_label(PREPARE, message.as_bytes())?,
            web_root: self.web_root.clone(),
        })
    }

    pub(super) fn reconcile_operator(&mut self) -> Result<(), CertmeshError> {
        let Some(current) = self.store.current() else {
            return Ok(());
        };
        if self
            .operator_key
            .as_ref()
            .is_some_and(|k| k.key_id() != current.body.operator_key_id)
        {
            self.operator_key = None;
            self.delegated_from = None;
        }
        if let Some(stage) = &self.staged_operator
            && current.hash != stage.base
        {
            let key = stage.decode()?;
            if key.key_id() == current.body.operator_key_id
                && self.store.is_listed(self.store.own_key_id())
            {
                self.operator_key = Some(Arc::new(key));
                self.delegated_from = (!stage.returning).then(|| stage.peer.0.clone());
                self.delegated_to = None;
            }
            self.staged_operator = None;
        }
        Ok(())
    }
}

impl CertmeshNode {
    pub(in crate::certmesh) fn receive_prepare(
        &self,
        peer: &MachineKeyId,
        chain: &[SignedRoster],
        authorization: Signature,
        root: Option<WebRootBundle>,
    ) -> Result<Handover, CertmeshError> {
        self.runtime
            .receive_operator_proof(chain)
            .map_err(transport_err)?;
        self.stage_operator(peer, Some(authorization), root)
    }

    pub(super) fn stage_operator(
        &self,
        peer: &MachineKeyId,
        authorization: Option<Signature>,
        root: Option<WebRootBundle>,
    ) -> Result<Handover, CertmeshError> {
        let mut live = self.state.lock().expect("node state");
        let mut next = live.clone();
        let current = live.keeper_pair(peer)?;
        let returning = authorization.is_none();
        if live.operator_key.is_some() {
            return Err(CertmeshError::Invalid("operator already held".into()));
        }
        if let Some(sig) = authorization {
            let message = format!(
                "{}:{}:{}",
                current.hash,
                peer.0,
                live.machine_key.key_id().0
            );
            current.body.operator_public_key.verify_with_label(
                PREPARE,
                message.as_bytes(),
                &sig,
            )?;
        } else if live.delegated_to.as_ref().map(|p| &p.key_id) != Some(&peer.0) {
            return Err(CertmeshError::Invalid("delegate changed".into()));
        }
        if let Some(bundle) = root {
            next.verify_bundle(&bundle)?;
            next.web_root = Some(bundle);
        }
        // Retries of the same transaction must never replace the only usable staged key.
        let stage = match &live.staged_operator {
            Some(stage)
                if stage.base == current.hash
                    && stage.peer == *peer
                    && stage.returning == returning =>
            {
                stage.clone()
            }
            Some(stage) if stage.base == current.hash => {
                return Err(CertmeshError::Invalid("handover already pending".into()));
            }
            _ => StagedOperator {
                base: current.hash.clone(),
                peer: peer.clone(),
                returning,
                key: zeroize::Zeroizing::new(
                    BASE64.encode(KeyPair::generate()?.to_pkcs8()?.as_slice()),
                ),
            },
        };
        let key = stage.decode()?;
        let signed_at_ms = self.kernel.now_ms();
        let body = draft(current, key.public_key(), signed_at_ms)?;
        let bytes = serde_json::to_vec(&body).map_err(|e| CertmeshError::Invalid(e.to_string()))?;
        let proposal = Handover {
            base: stage.base.clone(),
            signed_at_ms,
            public_key: key.public_key().clone(),
            signature: key.sign_with_label(koi_roster::roster::LABEL_NEW_OPERATOR, &bytes)?,
        };
        next.staged_operator = Some(stage);
        self.persist_locked(&next)?;
        *live = next;
        Ok(proposal)
    }

    pub(in crate::certmesh) fn commit_handover(
        &self,
        peer: &MachineKeyId,
        proposal: Handover,
        delegate: Option<DelegatedPeerInfo>,
    ) -> Result<Vec<SignedRoster>, CertmeshError> {
        let mut live = self.state.lock().expect("node state");
        let current = live.keeper_pair(peer)?;
        if current.hash != proposal.base
            || proposal.signed_at_ms.abs_diff(self.kernel.now_ms())
                > koi_roster::roster::CLOCK_TOLERANCE_MS
            || (delegate.is_none()
                && (live.totp.is_some() || live.delegated_from.as_ref() != Some(&peer.0)))
        {
            return Err(CertmeshError::ApprovalRequired);
        }
        let op = live
            .operator_key
            .as_ref()
            .ok_or(CertmeshError::NoOperatorKey)?;
        let mut signed = SignedRoster::sign(
            draft(current, &proposal.public_key, proposal.signed_at_ms)?,
            op,
            None,
        )?;
        signed.new_operator_signature = Some(proposal.signature);
        let mut next = live.clone();
        if !matches!(
            next.store.apply_roster(signed)?,
            koi_roster::ApplyOutcome::Adopted { .. }
        ) {
            return Err(CertmeshError::ApprovalRequired);
        }
        next.operator_key = None;
        next.delegated_from = None;
        next.delegated_to = delegate;
        // Never expose the old operator signature until release is durable.
        self.persist_locked(&next)?;
        *live = next;
        self.runtime.roster_changed(&mut live);
        let chain = live.store.proof_chain();
        drop(live);
        self.publish_snapshot();
        Ok(chain)
    }
}
