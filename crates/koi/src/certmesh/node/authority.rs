use super::*;

impl CertmeshNode {
    /// Subscribes to newly received/persisted `MachineWebAuthority` updates on this node.
    /// Survives internal `PeerRuntime` swaps cleanly.
    pub fn subscribe_web_cert(&self) -> watch::Receiver<u64> {
        self.web_cert_tx.subscribe()
    }
    /// Returns the founded or received space Web Root CA certificate PEM, if available.
    pub fn web_root_pem(&self) -> Option<String> {
        {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if let Some(bundle) = &guard.web_root {
                return Some(bundle.root_cert_pem.clone());
            }
            if let Some(pem) = &guard.web_root_cert_pem {
                return Some(pem.clone());
            }
        }
        None
    }
    /// Returns metadata for the active space (if founded or joined) and whether
    /// this node currently holds either the keeper Web Root bundle or its own
    /// name-constrained `MachineWebAuthority`.
    pub fn space_summary(&self) -> Option<SpaceSummary> {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let own_id = guard.machine_key.key_id();
        let has_web_root = guard.web_root.is_some()
            || (guard.web_root_cert_pem.is_some() && guard.machine_authority.is_some());
        if let Some(current) = guard.store.current() {
            let local_machine_name = current
                .body
                .members
                .iter()
                .find(|m| m.key_id == own_id)
                .map(|m| m.name.clone())
                .unwrap_or_else(|| guard.local_name.clone());
            let web_authority_domain = if guard.web_root.is_some() {
                let label = sanitize_dns_label(&local_machine_name);
                (!label.is_empty()).then(|| format!("{label}.{}", current.body.suffix))
            } else {
                guard
                    .machine_authority
                    .as_ref()
                    .map(|a| a.machine_domain.clone())
            };
            return Some(SpaceSummary {
                space_name: current.body.space_name.clone(),
                suffix: current.body.suffix.clone(),
                local_machine_name,
                has_web_root,
                web_authority_domain,
            });
        }
        None
    }
    /// Issues a TLS leaf certificate for `dns_names` under `<machine_name>.<suffix>`.
    ///
    /// On a founding keeper this derives from `WebRootBundle`; on a joined member it
    /// signs directly from the peer's own name-constrained `MachineWebAuthority`,
    /// refusing to sign if the authority's permitted domain does not yet match
    /// `<machine_name>.<suffix>` (e.g. during an in-flight rename re-issuance).
    pub fn issue_member_leaf(
        &self,
        machine_name: &str,
        dns_names: &[String],
        validity_days: u32,
    ) -> Result<LeafCertificate, CertmeshError> {
        let (bundle, machine_auth, suffix) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let suffix = guard.store.current().map(|r| r.body.suffix.clone());
            (
                guard.web_root.clone().filter(|_| {
                    guard.store.is_listed(guard.store.own_key_id())
                        && guard
                            .store
                            .current()
                            .and_then(|r| r.body.member(guard.store.own_key_id()))
                            .is_some_and(|m| m.has_duty(Duty::Keeper))
                }),
                guard.machine_authority.clone(),
                suffix,
            )
        };
        if let Some(bundle) = bundle {
            let authority = web::issue_machine_authority(
                &bundle,
                &sanitize_dns_label(machine_name),
                validity_days,
            )
            .map_err(web_err)?;
            return web::issue_leaf_cert(&authority, dns_names, validity_days).map_err(web_err);
        }
        if let Some(authority) = machine_auth {
            let label = sanitize_dns_label(machine_name);
            if let Some(suffix) = suffix
                && !label.is_empty()
            {
                let expected_domain = format!("{label}.{suffix}");
                if !authority
                    .machine_domain
                    .eq_ignore_ascii_case(&expected_domain)
                {
                    return Err(CertmeshError::Invalid(format!(
                        "awaiting name-constrained machine web authority for `{expected_domain}` (currently `{}`)",
                        authority.machine_domain
                    )));
                }
            }
            return web::issue_leaf_cert(&authority, dns_names, validity_days).map_err(web_err);
        }
        Err(CertmeshError::NotFounded)
    }
}
