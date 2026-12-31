use super::*;

pub(super) const CERTMESH_JOURNAL_FILE: &str = "certmesh.journal.json";
pub(super) const CERTMESH_JOURNAL_SCHEMA: u32 = 1;

#[derive(Serialize, Deserialize)]
pub(super) struct CertmeshNodeJournal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp: Option<koi_roster::totp::Totp>,
    local_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_operator: Option<operator::StagedOperator>,
    machine_key_pkcs8_b64: zeroize::Zeroizing<String>,
    operator_key_pkcs8_b64: Option<zeroize::Zeroizing<String>>,
    pin: Option<String>,
    checkpoint: Option<String>,
    pub(super) proof_chain: Vec<SignedRoster>,
    #[serde(default)]
    memory: Option<koi_roster::roster::StoreMemory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_root: Option<WebRootBundle>,
    #[serde(default, skip_serializing_if = "publication::Ledger::empty")]
    publication: publication::Ledger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_root_cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_authority: Option<MachineWebAuthority>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted_networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keeper_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    peer_addrs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_join_request: Option<JoinRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegated_to: Option<DelegatedPeerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegated_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_os_hostname: Option<String>,
}

// A receipt survives accidental loss of the journal. This is a local
// consistency check, not a rollback-proof external checkpoint.
const RECEIPT: &str = "certmesh.identity.json";

fn check_presence(dir: &StateDir) -> Result<(), PersistError> {
    if !dir.path(CERTMESH_JOURNAL_FILE).try_exists()?
        && dir
            .read_versioned::<bool>(RECEIPT, 1)?
            .is_some_and(|(_, active)| active)
    {
        return Err(PersistError::Corrupt(
            "provisioned identity journal missing, restore the state backup".into(),
        ));
    }
    Ok(())
}

fn retire(dir: &StateDir) -> Result<(), PersistError> {
    dir.write_versioned(RECEIPT, 1, &false)?;
    if let Err(error) = std::fs::remove_file(dir.path(CERTMESH_JOURNAL_FILE)) {
        dir.write_versioned(RECEIPT, 1, &true)?;
        return Err(error.into());
    }
    Ok(())
}

impl CertmeshNode {
    /// Local, offline decommissioning. Unlike leave, this also retires the
    /// operator and keeper keys. Never infer consent from a matching name.
    pub(crate) fn teardown_offline(
        dir: &StateDir,
        apply: bool,
        expected: Option<&str>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let _lock = dir.lock_state()?;
        let (_, journal) = dir
            .read_private::<CertmeshNodeJournal>(CERTMESH_JOURNAL_FILE)?
            .ok_or("no local Certmesh journal")?;
        let pin = journal.pin.ok_or("no pinned space to tear down")?;
        if pin.is_empty() || expected.is_some_and(|value| value != pin) {
            return Err("space pin mismatch, no changes made".into());
        }
        if apply {
            if expected.is_none() {
                return Err("teardown requires --expect-pin from the preview".into());
            }
            retire(dir)?;
        }
        Ok(pin)
    }

    pub(crate) fn leave_offline(
        dir: &StateDir,
        apply: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _lock = dir.lock_state()?;
        check_presence(dir)?;
        if let Some((_, journal)) =
            dir.read_private::<CertmeshNodeJournal>(CERTMESH_JOURNAL_FILE)?
        {
            if journal.operator_key_pkcs8_b64.is_some()
                || journal.web_root.is_some()
                || journal.delegated_to.is_some()
                || journal.delegated_from.is_some()
                || journal.staged_operator.is_some()
            {
                return Err(
                    "Transfer operator or keeper duties and resolve delegations before leaving"
                        .into(),
                );
            }
            if apply {
                // Commit departure before OS cleanup. An interrupted cleanup
                // resumes from public receipts on the next service start.
                retire(dir)?;
            }
        }
        Ok(())
    }

    // Only a new or supported plaintext journal may cause provisioning.
    // Lost wrapping material must be restored, never silently regenerated.
    pub(crate) fn check_unsealed(dir: &StateDir) -> std::io::Result<()> {
        check_presence(dir).map_err(std::io::Error::other)?;
        dir.read_versioned::<CertmeshNodeJournal>(CERTMESH_JOURNAL_FILE,2)
            .map_err(|_|std::io::Error::other("restore the original Koi credential and verify the journal before provisioning"))?;
        Ok(())
    }

    pub(in crate::certmesh) fn prepare(
        peer_addr: SocketAddr,
        local_name: String,
        kernel: Arc<Kernel>,
        state_dir: Option<Arc<StateDir>>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let (mut loaded, version) = if let Some(dir) = &state_dir {
            let _lock = dir.lock_state()?;
            check_presence(dir)?;
            let journal = dir.read_private::<CertmeshNodeJournal>(CERTMESH_JOURNAL_FILE)?;
            let version = dir.file_version(CERTMESH_JOURNAL_FILE)?;
            if journal.is_some()
                && !dir
                    .read_versioned::<bool>(RECEIPT, 1)?
                    .is_some_and(|(_, active)| active)
            {
                dir.write_versioned(RECEIPT, 1, &true)?;
            }
            (journal, version)
        } else {
            (None, None)
        };

        let migrate = loaded.as_ref().is_some_and(|(migrate, _)| *migrate);
        let staged_operator = loaded.as_ref().and_then(|(_, j)| j.staged_operator.clone());
        let totp = loaded.as_ref().and_then(|(_, j)| j.totp.clone());
        let publication = loaded
            .as_mut()
            .map(|(_, j)| std::mem::take(&mut j.publication))
            .unwrap_or_default();
        let startup_os_hostname = local_name;
        let (
            machine_key,
            operator_key,
            local_name,
            last_os_hostname,
            pending_os_rename,
            web_root,
            web_root_cert_pem,
            machine_authority,
            trusted_networks,
            store,
            mut links,
            keeper_hints,
            peer_addrs,
            active_join_request,
            delegated_to,
            delegated_from,
        ) = match loaded {
            Some((_, journal)) => {
                let mk_bytes = zeroize::Zeroizing::new(
                    BASE64
                        .decode(journal.machine_key_pkcs8_b64.as_bytes())
                        .map_err(|e| {
                            CertmeshError::Invalid(format!("bad machine key base64: {e}"))
                        })?,
                );
                let machine_key = KeyPair::from_pkcs8(&mk_bytes)?;
                let operator_key = match journal.operator_key_pkcs8_b64 {
                    Some(b64) => {
                        let ok_bytes =
                            zeroize::Zeroizing::new(BASE64.decode(b64.as_bytes()).map_err(
                                |e| CertmeshError::Invalid(format!("bad operator key base64: {e}")),
                            )?);
                        Some(KeyPair::from_pkcs8(&ok_bytes)?)
                    }
                    None => None,
                };
                let own_id = machine_key.key_id();
                let mut store = match journal.pin {
                    Some(pin) => {
                        MeshStore::asking(own_id.clone(), SpacePin(pin), journal.checkpoint.clone())
                    }
                    None => MeshStore::outside(own_id.clone()),
                };
                if !journal.proof_chain.is_empty() {
                    store.apply_proof(&journal.proof_chain)?;
                }
                if let Some(memory) = journal.memory {
                    store.restore_memory(memory, kernel.now_ms())?;
                }
                let links = LinkTable::new(own_id.clone(), WaitPolicy::default());
                let prev_os_host = journal
                    .last_os_hostname
                    .unwrap_or_else(|| journal.local_name.clone());
                let is_member = store
                    .current()
                    .is_some_and(|r| r.body.member(&own_id).is_some());
                let os_drifted = !startup_os_hostname.is_empty()
                    && sanitize_dns_label(&startup_os_hostname)
                        != sanitize_dns_label(&prev_os_host)
                    && !sanitize_dns_label(&startup_os_hostname).is_empty();
                let (effective_local_name, pending_rename) = if is_member {
                    (
                        journal.local_name,
                        os_drifted.then_some(startup_os_hostname.clone()),
                    )
                } else if os_drifted {
                    // Outside a space: immediately adopt the new OS hostname.
                    (startup_os_hostname.clone(), None)
                } else {
                    (journal.local_name, None)
                };
                (
                    machine_key,
                    operator_key,
                    effective_local_name,
                    prev_os_host,
                    pending_rename,
                    journal.web_root,
                    journal.web_root_cert_pem,
                    journal.machine_authority,
                    journal.trusted_networks,
                    store,
                    links,
                    journal.keeper_hints,
                    journal.peer_addrs,
                    journal.active_join_request,
                    journal.delegated_to,
                    journal.delegated_from,
                )
            }
            None => {
                let machine_key = KeyPair::generate()?;
                let own_id = machine_key.key_id();
                let links = LinkTable::new(own_id.clone(), WaitPolicy::default());
                (
                    machine_key,
                    None,
                    startup_os_hostname.clone(),
                    startup_os_hostname,
                    None,
                    None,
                    None,
                    None,
                    Vec::new(),
                    MeshStore::outside(own_id),
                    links,
                    Vec::new(),
                    BTreeMap::new(),
                    None,
                    None,
                    None,
                )
            }
        };

        links.sync_roster(&store.active_member_keys());

        if let Some(roster) = store.current() {
            for pem in web_root
                .as_ref()
                .map(|bundle| &bundle.root_cert_pem)
                .into_iter()
                .chain(web_root_cert_pem.as_ref())
            {
                web::check_commitment(&roster.body, pem).map_err(web_err)?;
            }
            if let Some(bundle) = &web_root {
                web::revocation::verify_publication(bundle).map_err(web_err)?;
                let der = crate::web_pki::certificate(&bundle.suffix_ca_cert_pem)
                    .ok_or_else(|| CertmeshError::Invalid("invalid suffix intermediate".into()))?;
                if !crate::web_pki::suffix_valid(&bundle.root_cert_pem, &der, &roster.body.suffix) {
                    return Err(CertmeshError::Invalid(
                        "suffix signing certificate does not match roster".into(),
                    ));
                }
            }
        }
        let (front_shutdown_tx, _) = watch::channel(false);
        let (web_cert_tx, _) = watch::channel(0u64);
        let default_window_expires = kernel.now_ms().saturating_add(15 * 60 * 1_000);

        let mut state = CertmeshState::detached(machine_key, store, links);
        state.staged_operator = staged_operator;
        state.totp = totp;
        state.local_name = local_name;
        state.last_os_hostname = last_os_hostname;
        state.pending_os_rename = pending_os_rename;
        state.operator_key = operator_key.map(Arc::new);
        state.web_root = web_root;
        state.publication = publication;
        state.web_root_cert_pem = web_root_cert_pem;
        state.machine_authority = machine_authority;
        state.reconcile_issuance();
        state.trusted_networks = trusted_networks;
        state.onboarding.window_expires_at_ms = default_window_expires;
        state.keeper_hints = keeper_hints;
        state.peer_addrs = peer_addrs;
        state.active_join_request = active_join_request;
        state.delegated_to = delegated_to;
        state.delegated_from = delegated_from;
        state.reconcile_operator()?;
        let state = Arc::new(Mutex::new(state));
        let runtime = PeerRuntime::prepare(peer_addr, state.clone(), kernel.clone());
        let node = Arc::new(Self {
            mailbox: Default::default(),
            otp_failures: Mutex::new((0, 0)),
            peer_addr,
            kernel,
            state_dir,
            journal_version: Mutex::new(version),
            state,
            runtime,
            self_weak: Mutex::new(Weak::new()),
            front_shutdown_tx,
            web_cert_tx,
            sync_notify: Arc::new(tokio::sync::Notify::new()),
        });

        if migrate {
            // Authenticate and persist before publishing any restored fact.
            node.persist_locked(&crate::kernel::sync::lock_authority(
                &node.state,
                "node state",
            ))?;
        }
        *crate::kernel::sync::lock_authority(&node.self_weak, "self weak lock poisoned") =
            Arc::downgrade(&node);
        node.attach_handlers_to_runtime(&node.current_runtime());
        crate::kernel::sync::lock_authority(&node.state, "node state").owner =
            Some(Arc::downgrade(&node));
        node.publish_snapshot();
        Ok(node)
    }
    pub(in crate::certmesh) fn commit_runtime_store(
        &self,
        live: &mut CertmeshState,
        next: &MeshStore,
    ) -> Result<(), CertmeshError> {
        let mut candidate = live.clone();
        if let (Some(roster), Some(root)) = (next.current(), live.pinned_root()) {
            web::check_commitment(&roster.body, root).map_err(web_err)?;
        }
        if live.store.current().map(|r| &r.body.operator_key_id)
            != next.current().map(|r| &r.body.operator_key_id)
        {
            candidate.delegated_to = None;
            candidate.delegated_from = None;
        }
        candidate.store = next.clone();
        candidate.reconcile_issuance();
        candidate.reconcile_operator()?;

        let own = candidate.machine_key.key_id();
        if next.is_listed(&own)
            && let Some(member) = next.current().and_then(|r| r.body.member(&own))
        {
            candidate.active_join_request = None;
            candidate.local_name = member.name.clone();
        }
        self.persist_locked(&candidate)?;
        *live = candidate;
        Ok(())
    }
    // Persist authenticated listening addresses, never an inbound source port.
    pub(in crate::certmesh) fn remember_peer(
        &self,
        key: &MachineKeyId,
        conn: koi_roster::ConnId,
    ) -> Result<(), CertmeshError> {
        let mut live = crate::kernel::sync::lock_authority(&self.state, "node state");
        if live.conn_ids.get(key) != Some(&conn) {
            return Ok(());
        }
        let Some(address) = live.links.get(key).and_then(|l| l.address.as_ref()) else {
            return Ok(());
        };
        if live.peer_addrs.get(&key.0) == Some(&address.0) {
            return Ok(());
        }
        let mut next = live.clone();
        next.peer_addrs.insert(key.0.clone(), address.0.clone());
        self.persist_locked(&next)?;
        *live = next;
        Ok(())
    }
    pub(in crate::certmesh) fn commit_authority(
        &self,
        live: &mut CertmeshState,
        offer: &Offer,
    ) -> Result<(), CertmeshError> {
        web::check_root(live.pinned_root(), offer.root()).map_err(web_err)?;
        let mut next = live.clone();
        match offer {
            Offer::Keeper(bundle) => next.web_root = Some(bundle.clone()),
            Offer::Machine(root, authority) => {
                next.web_root_cert_pem = Some(root.clone());
                next.machine_authority = Some(authority.clone());
            }
        }
        self.persist_locked(&next)?;
        *live = next;
        self.web_cert_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
        Ok(())
    }
    pub(super) fn persist_locked(&self, guard: &CertmeshState) -> Result<(), CertmeshError> {
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        let mk_pkcs8 = guard.machine_key.to_pkcs8()?;
        let op_pkcs8_b64 = match &guard.operator_key {
            Some(op) => Some(zeroize::Zeroizing::new(
                BASE64.encode(op.to_pkcs8()?.as_slice()),
            )),
            None => None,
        };
        let journal = CertmeshNodeJournal {
            staged_operator: guard.staged_operator.clone(),
            totp: guard.totp.clone(),
            local_name: guard.local_name.clone(),
            machine_key_pkcs8_b64: zeroize::Zeroizing::new(BASE64.encode(mk_pkcs8.as_slice())),
            operator_key_pkcs8_b64: op_pkcs8_b64,
            pin: guard.store.pin().map(|p| p.0.clone()),
            checkpoint: guard.store.checkpoint().map(ToOwned::to_owned),
            proof_chain: guard.store.proof_chain(),
            memory: Some(guard.store.memory()),
            web_root: guard.web_root.clone(),
            publication: guard.publication.clone(),
            web_root_cert_pem: guard.web_root_cert_pem.clone(),
            machine_authority: guard.machine_authority.clone(),
            trusted_networks: guard.trusted_networks.clone(),
            keeper_hints: guard.keeper_hints.clone(),
            peer_addrs: guard.peer_addrs.clone(),
            active_join_request: guard.active_join_request.clone(),
            delegated_to: guard.delegated_to.clone(),
            delegated_from: guard.delegated_from.clone(),
            last_os_hostname: Some(guard.last_os_hostname.clone()),
        };
        let _lock = dir.lock_state()?;
        let mut version =
            crate::kernel::sync::lock_authority(&self.journal_version, "journal version");
        if dir.file_version(CERTMESH_JOURNAL_FILE)? != *version {
            return Err(CertmeshError::Invalid(
                "journal changed since load, reopen state".into(),
            ));
        }
        if version.is_none() {
            check_presence(dir)?;
            dir.write_versioned(RECEIPT, 1, &true)?;
        }
        match dir.write_private(CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA, &journal) {
            Ok(next) => *version = Some(next),
            Err(error) => {
                if version.is_none() {
                    dir.write_versioned(RECEIPT, 1, &false)?;
                }
                return Err(error.into());
            }
        }
        Ok(())
    }
}
