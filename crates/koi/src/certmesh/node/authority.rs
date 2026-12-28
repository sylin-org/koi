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
            if !guard.store.is_listed(guard.store.own_key_id()) {
                return None;
            }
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
        if !guard.store.is_listed(&own_id) {
            return None;
        }
        let has_web_root = guard.web_root.is_some()
            || (guard.web_root_cert_pem.is_some() && guard.machine_authority.is_some());
        if let Some(current) = guard.store.current() {
            let local_machine_name = current
                .body
                .members
                .iter()
                .find(|m| m.key_id == own_id)
                .map(|m| m.name.clone())?;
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

    fn machine_issuer(&self, label: &str) -> Result<MachineWebAuthority, CertmeshError> {
        let mut guard = self.state.lock().expect("node state");
        let own = guard.store.own_key_id();
        let current = guard.store.current().ok_or(CertmeshError::NotFounded)?;
        let member = current.body.member(own).ok_or(CertmeshError::NotFounded)?;
        let label = sanitize_dns_label(label);
        if !guard.store.is_listed(own) {
            return Err(CertmeshError::NotFounded);
        }
        let domain = format!("{label}.{}", current.body.suffix);
        let now = time::OffsetDateTime::now_utc();
        let keeper = guard
            .web_root
            .as_ref()
            .filter(|_| member.has_duty(Duty::Keeper));
        let local = label == sanitize_dns_label(&member.name);
        let target = if local {
            own.clone()
        } else {
            current
                .body
                .members
                .iter()
                .find(|m| {
                    keeper.is_some()
                        && sanitize_dns_label(&m.name) == label
                        && guard.store.is_listed(&m.key_id)
                })
                .ok_or(CertmeshError::NotFounded)?
                .key_id
                .clone()
        };
        let cached = if local {
            guard.machine_authority.as_ref()
        } else {
            guard.peer_issuers.get(&target)
        };
        if let Some(auth) = cached
            && auth.machine_domain.eq_ignore_ascii_case(&domain)
            && let Ok(end) = web::not_after(&auth.cert_pem)
            && end > now
            && keeper.is_none_or(|bundle| {
                (end > now + time::Duration::hours(24) + time::Duration::seconds(2)
                    || web::not_after(&bundle.suffix_ca_cert_pem).ok() == Some(end))
                    && end <= now + time::Duration::hours(48)
                    && auth.chain_pem.contains(bundle.suffix_ca_cert_pem.trim())
            })
        {
            return Ok(auth.clone());
        }
        let bundle = keeper.ok_or_else(|| {
            CertmeshError::Invalid(format!("awaiting machine web authority for {domain}"))
        })?;
        let auth = web::issue_machine_authority(bundle, &label, web::MACHINE_VALIDITY_DAYS)
            .map_err(web_err)?;
        if local {
            guard.machine_authority = Some(auth.clone());
            self.web_cert_tx.send_modify(|v| *v = v.wrapping_add(1));
        } else {
            let CertmeshState {
                store,
                peer_issuers,
                ..
            } = &mut *guard;
            peer_issuers.retain(|id, _| store.is_listed(id));
            peer_issuers.insert(target, auth.clone());
        }
        Ok(auth)
    }

    pub fn web_authority_fingerprint(&self, label: &str) -> Result<String, CertmeshError> {
        web::fingerprint(&self.machine_issuer(label)?.cert_pem).map_err(web_err)
    }

    pub fn issue_member_leaf(
        &self,
        machine_name: &str,
        dns_names: &[String],
        validity_days: u32,
    ) -> Result<LeafCertificate, CertmeshError> {
        web::issue_leaf_cert(
            &self.machine_issuer(machine_name)?,
            dns_names,
            validity_days,
        )
        .map_err(web_err)
    }

    pub fn issue_member_leaf_from_csr(
        &self,
        csr_der: &[u8],
        dns_names: &[String],
        validity_days: u32,
    ) -> Result<LeafCertificate, CertmeshError> {
        let summary = self.space_summary().ok_or(CertmeshError::NotFounded)?;
        web::issue_leaf_cert_from_csr(
            &self.machine_issuer(&summary.local_machine_name)?,
            csr_der,
            dns_names,
            validity_days,
        )
        .map_err(web_err)
    }
}
