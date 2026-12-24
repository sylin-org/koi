//! Only an active keeper can offer web signing material.
use super::*;

pub(in crate::certmesh) enum Offer {
    Machine(String, MachineWebAuthority),
    Keeper(WebRootBundle),
}

impl Offer {
    pub(in crate::certmesh) fn root(&self) -> &str {
        match self {
            Self::Machine(root, _) => root,
            Self::Keeper(bundle) => &bundle.root_cert_pem,
        }
    }
}

impl PeerRuntime {
    pub(super) fn accept_authority(
        &self,
        peer: &MachineKeyId,
        conn: koi_roster::ConnId,
        offer: Offer,
    ) -> Result<(), TransportError> {
        let mut guard = self.state.lock().expect("peer state lock poisoned");
        let reject = || {
            TransportError::Rejected("unauthorized web issuer or invalid certificate chain".into())
        };
        if guard.conn_ids.get(peer) != Some(&conn)
            || !accepts_peer_locked(&guard, peer, self.kernel.now_ms())
        {
            return Err(reject());
        }
        let body = &guard.store.current().ok_or_else(reject)?.body;
        if !body.member(peer).is_some_and(|m| m.has_duty(Duty::Keeper)) {
            return Err(reject());
        }
        web::check_commitment(body, offer.root()).map_err(|_| reject())?;
        let local = body.member(guard.store.own_key_id()).ok_or_else(reject)?;
        let pin = guard
            .web_root_bundle
            .as_ref()
            .map(|b| b.root_cert_pem.as_str())
            .or_else(|| {
                guard
                    .received_web_cert
                    .as_ref()
                    .map(|(root, _)| root.as_str())
            });
        match &offer {
            Offer::Machine(root, authority) => {
                let expected = format!(
                    "{}.{}",
                    koi_wire::sanitize_dns_label(&local.name),
                    body.suffix
                );
                web::check_root(pin, root)
                    .and_then(|()| web::verify_machine(root, authority, &expected))
                    .map_err(|_| reject())?;
            }
            Offer::Keeper(bundle) => {
                if !local.has_duty(Duty::Keeper) {
                    return Err(reject());
                }
                web::verify_bundle(bundle, pin, &body.suffix, &local.name).map_err(|_| reject())?;
            }
        }
        if let Some(owner) = guard.owner.as_ref() {
            owner
                .upgrade()
                .ok_or_else(reject)?
                .commit_authority(self, &guard.store, &offer)
                .map_err(|e| TransportError::Rejected(e.to_string()))?;
        }
        match offer {
            Offer::Keeper(bundle) => {
                let suffix = bundle.suffix.clone();
                guard.received_keeper_web_root = Some(bundle.clone());
                guard.web_root_bundle = Some(bundle);
                self.kernel.record_activity(
                    "certmesh.keeper_promoted",
                    suffix,
                    "Verified keeper web root",
                );
            }
            Offer::Machine(root, authority) => {
                let domain = authority.machine_domain.clone();
                guard.received_web_cert = Some((root, authority));
                self.web_cert_tx
                    .send_replace(guard.received_web_cert.clone());
                self.kernel.record_activity(
                    "certmesh.machine_web_authority_received",
                    domain,
                    "Verified name-constrained web authority",
                );
            }
        }
        self.publish_kernel_tables(&guard);
        Ok(())
    }
}
