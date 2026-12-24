use super::*;

impl CertmeshNode {
    pub(super) fn handle_incoming_operator_transfer(
        &self,
        sender_key_id: MachineKeyId,
        operator_key_pkcs8_b64: zeroize::Zeroizing<String>,
        web_root: Option<WebRootBundle>,
    ) -> OperatorTransferOutcome {
        // Ensure we have the latest roster synced from PeerRuntime before validating.

        let Ok(pkcs8) = BASE64
            .decode(operator_key_pkcs8_b64.as_bytes())
            .map(zeroize::Zeroizing::new)
        else {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("invalid operator key base64".into()),
            };
        };
        let Ok(op_key) = KeyPair::from_pkcs8(&pkcs8) else {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("invalid ML-DSA-65 operator key PKCS#8".into()),
            };
        };

        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        let Some(current) = guard.store.current() else {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("this machine has no adopted roster".into()),
            };
        };
        if !guard.store.is_listed(&sender_key_id)
            || !current
                .body
                .member(&sender_key_id)
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("sender is not an active member of this space".into()),
            };
        }
        if !guard.store.is_listed(guard.store.own_key_id())
            || !current
                .body
                .member(guard.store.own_key_id())
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("operator target has no keeper duty".into()),
            };
        }
        if op_key.key_id() != current.body.operator_key_id {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("operator key does not match current roster operator_key_id".into()),
            };
        }

        let sender_name = current
            .body
            .member(&sender_key_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| sender_key_id.0.clone());
        if let Some(bundle) = &web_root
            && guard.verify_bundle(bundle).is_err()
        {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some("invalid keeper authority".into()),
            };
        }
        guard.operator_key = Some(Arc::new(op_key));
        if let Some(bundle) = web_root.clone() {
            guard.web_root = Some(bundle);
        }
        guard.delegated_from = Some(sender_key_id.0);
        guard.delegated_to = None;
        if let Err(err) = self.persist_locked(&guard) {
            return OperatorTransferOutcome {
                accepted: false,
                reason: Some(format!("failed to persist operator key: {err}")),
            };
        }
        *live = guard;
        drop(live);

        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_received",
            sender_name.clone(),
            format!("Accepted delegated Operator authority from `{sender_name}`"),
        );
        OperatorTransferOutcome {
            accepted: true,
            reason: None,
        }
    }
    pub(super) fn handle_incoming_operator_reclaim(
        &self,
        requester_key_id: MachineKeyId,
    ) -> OperatorReclaimOutcome {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if guard.totp.is_some() {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some(
                    "operator approval is enabled here. Delegate back from this machine".into(),
                ),
            };
        }
        if guard.delegated_from.as_deref() != Some(requester_key_id.0.as_str())
            || !guard.store.is_listed(&requester_key_id)
            || !guard
                .store
                .current()
                .and_then(|r| r.body.member(&requester_key_id))
                .is_some_and(|m| m.has_duty(Duty::Keeper))
        {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some(
                    "only the original delegating machine may gracefully reclaim Operator authority"
                        .into(),
                ),
            };
        }
        let Some(op_key) = guard.operator_key.as_ref().filter(|op| {
            guard
                .store
                .current()
                .is_some_and(|r| r.body.operator_key_id == op.key_id())
        }) else {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some("this machine no longer holds Operator authority".into()),
            };
        };
        let Ok(pkcs8) = op_key.to_pkcs8() else {
            return OperatorReclaimOutcome {
                accepted: false,
                operator_key_pkcs8_b64: None,
                web_root: None,
                reason: Some("failed to export operator key".into()),
            };
        };
        let web_root = guard.web_root.clone();
        OperatorReclaimOutcome {
            accepted: true,
            operator_key_pkcs8_b64: Some(zeroize::Zeroizing::new(BASE64.encode(pkcs8.as_slice()))),
            web_root,
            reason: None,
        }
    }
    /// Journal a matching key before acknowledging receipt. Retain the remote
    /// identity until the holder confirms its own durable release.
    pub(in crate::certmesh) fn accept_reclaimed(
        &self,
        peer: &MachineKeyId,
        encoded: zeroize::Zeroizing<String>,
        bundle: Option<WebRootBundle>,
    ) -> Result<(), CertmeshError> {
        let bytes = BASE64
            .decode(encoded.as_bytes())
            .map(zeroize::Zeroizing::new)
            .map_err(|_| CertmeshError::Invalid("invalid reclaimed key".into()))?;
        let key = KeyPair::from_pkcs8(&bytes)?;
        {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let current = live.store.current().ok_or(CertmeshError::NotFounded)?;
            if live.delegated_to.as_ref().map(|d| &d.key_id) != Some(&peer.0)
                || !live.store.is_listed(peer)
                || !current
                    .body
                    .member(peer)
                    .is_some_and(|m| m.has_duty(Duty::Keeper))
                || key.key_id() != current.body.operator_key_id
            {
                return Err(CertmeshError::Invalid(
                    "reclaim identity or authority changed".into(),
                ));
            }
            let mut next = live.clone();
            if let Some(bundle) = &bundle {
                next.verify_bundle(bundle)?;
                next.web_root = Some(bundle.clone());
            }
            next.operator_key = Some(Arc::new(key));
            self.persist_locked(&next)?;
            *live = next;
        }

        Ok(())
    }
    pub(in crate::certmesh) fn finish_reclaim(
        &self,
        peer: &MachineKeyId,
        hash: &str,
    ) -> Result<(), CertmeshError> {
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        if live.delegated_from.as_deref() != Some(&peer.0)
            || !live.store.is_listed(peer)
            || live.store.current().is_none_or(|r| r.hash != hash)
        {
            return Err(CertmeshError::Invalid(
                "reclaim state changed during acknowledgement".into(),
            ));
        }
        let mut next = live.clone();
        next.delegated_from = None;
        next.operator_key = None;
        self.persist_locked(&next)?;
        *live = next;
        drop(live);
        self.publish_snapshot();
        self.kernel.record_activity(
            "certmesh.operator_returned",
            peer.0.clone(),
            "Released operator key after signed acknowledgement",
        );
        Ok(())
    }
}
