use super::*;

impl CertmeshNode {
    /// Ceremony 1: Founds a new private space (epoch 0, number 1), generates the
    /// name-constrained `WebRootBundle`, syncs `PeerRuntime`, persists the journal,
    /// and publishes `machines`/`links`/`attention`.
    pub fn found_space(&self, req: FoundSpaceRequest) -> Result<FoundSpaceResponse, CertmeshError> {
        self.found_with_confirmation(req, false)
    }
    pub(crate) fn found_with_confirmation(
        &self,
        req: FoundSpaceRequest,
        confirmed: bool,
    ) -> Result<FoundSpaceResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if guard.store.pin().is_some() {
            return Err(CertmeshError::AlreadyInSpace);
        }

        let space_name = req.name.trim().to_owned();
        let suffix = req.suffix.trim().trim_matches('.').to_ascii_lowercase();
        if space_name.is_empty() || suffix.is_empty() {
            return Err(CertmeshError::Invalid(
                "space name and suffix must be non-empty".into(),
            ));
        }

        let sheet = crate::certmesh::service::founding_sheet(req.recovery_words, confirmed)?;
        let recovery_key = sheet.derive_recovery_key()?;
        let operator_key = KeyPair::generate()?;
        let own_key_id = guard.machine_key.key_id();
        let own_public_key = guard.machine_key.public_key().clone();
        let machine_name = req
            .machine_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| guard.local_name.clone());

        let web_root = match guard.pond_port {
            Some(port) => WebRootBundle::generate_published(
                &space_name,
                &suffix,
                &sanitize_dns_label(&machine_name),
                port,
            ),
            None => WebRootBundle::generate(&space_name, &suffix),
        }
        .map_err(web_err)?;

        let body = RosterBody {
            space_name: space_name.clone(),
            suffix: suffix.clone(),
            mode: req.mode,
            epoch: 0,
            number: 1,
            prev_hash: None,
            web_root_sha256: Some(crate::web_pki::sha256_hex(
                web_root.root_cert_pem.as_bytes(),
            )),
            recovery_key_id: recovery_key.key_id(),
            recovery_public_key: recovery_key.public_key().clone(),
            operator_key_id: operator_key.key_id(),
            operator_public_key: operator_key.public_key().clone(),
            members: vec![MemberEntry {
                key_id: own_key_id.clone(),
                public_key: own_public_key,
                name: machine_name.clone(),
                duties: vec![Duty::Keeper, Duty::LanNames],
                tags: Vec::new(),
                evidence: AdmissionEvidence::Recovery,
                admitted_at_ms: now_ms,
            }],
            removed_keys: Vec::new(),
            restored_keys: Vec::new(),
            stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
            signed_at_ms: now_ms,
        };

        let genesis = SignedRoster::sign(body, &recovery_key, None)?;
        let pin = SpacePin(genesis.hash.clone());
        let spot_check_indices = sample_check_indices(&pin);

        let store = MeshStore::from_genesis(own_key_id.clone(), genesis, confirmed)?;

        guard.store = store;
        guard.operator_key = Some(Arc::new(operator_key));
        guard.web_root = Some(web_root);
        guard.local_name = machine_name;
        guard.pending_knocks.clear();
        guard.admitted_request_ids.clear();
        guard.active_invite = None;
        guard.incoming_invites.clear();

        self.persist_locked(&guard)?;
        *live = guard;
        self.runtime.roster_changed(&mut live);
        drop(live);
        self.kernel.record_activity(
            "certmesh.founded",
            space_name.clone(),
            format!(
                "Founded space `{space_name}` ({suffix}), pin {}",
                &pin.0[..12]
            ),
        );

        let recovery_words = sheet.words().iter().map(|w| (*w).to_owned()).collect();
        Ok(FoundSpaceResponse {
            pin: pin.0,
            space_name,
            suffix,
            machine_key_id: own_key_id.0,
            recovery_words,
            spot_check_indices,
            epoch: 0,
            number: 1,
        })
    }
    /// Ceremony 2a: Opens a join window, includes `self.peer_addr()` in `keeper_hints`,
    /// sets `active_invite` on `PeerRuntime`, and returns a `koi-join:v1:...` string.
    pub fn open_invite(&self, extra_hints: Vec<String>) -> Result<InviteResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let (pin, join_string) = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let pin = guard
                .store
                .pin()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let checkpoint = guard.store.checkpoint().map(ToOwned::to_owned);
            let secret = InviteSecret::generate();

            let mut hints = Vec::new();
            for hint in extra_hints {
                let trimmed = hint.trim();
                if !trimmed.is_empty() && !hints.iter().any(|h: &PeerAddress| h.0 == trimmed) {
                    hints.push(PeerAddress(trimmed.to_owned()));
                }
            }
            if !self.peer_addr.ip().is_unspecified() {
                let own = self.peer_addr.to_string();
                if !hints.iter().any(|h| h.0 == own) {
                    hints.push(PeerAddress(own));
                }
            } else if hints.is_empty()
                && let Some(lan_ip) =
                    crate::kernel::lan::listener_ip(self.kernel.lan_ip(), self.peer_addr)
            {
                hints.push(PeerAddress(format!("{lan_ip}:{}", self.peer_addr.port())));
            }

            let join_string =
                JoinString::new(pin.clone(), checkpoint, hints, Some(secret.clone()))?.encode()?;
            guard.active_invite =
                Some(crate::certmesh::service::InviteWindow::open(secret, now_ms));

            (pin, join_string)
        };
        self.kernel.record_activity(
            "certmesh.invite_opened",
            pin.0.clone(),
            "Opened join window with invite token",
        );

        Ok(InviteResponse {
            pin: pin.0,
            join_string,
        })
    }
    pub(in crate::certmesh) fn prepare_join(
        &self,
        req: JoinSpaceRequest,
    ) -> Result<(JoinSpaceResponse, Option<String>), CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let parsed = JoinString::decode(req.join_string.trim())?;
        let mut live = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        let mut guard = live.clone();
        if guard.store.pin().is_some() {
            return Err(CertmeshError::AlreadyInSpace);
        }

        let machine_name = req
            .machine_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| guard.local_name.clone());
        let addr_hint = req
            .address_hint
            .filter(|a| !a.trim().is_empty())
            .unwrap_or_else(|| self.peer_addr.to_string());

        let join_req = JoinRequest::create(
            &parsed.pin,
            machine_name.clone(),
            &guard.machine_key,
            Some(PeerAddress(addr_hint)),
            now_ms,
            parsed.invite.as_ref(),
        )?;
        let phrase_refs = join_req.phrase()?;
        let phrase = [
            phrase_refs[0].to_owned(),
            phrase_refs[1].to_owned(),
            phrase_refs[2].to_owned(),
            phrase_refs[3].to_owned(),
        ];

        let own_id = guard.machine_key.key_id();
        let store = MeshStore::asking(
            own_id.clone(),
            parsed.pin.clone(),
            parsed.checkpoint.clone(),
        );
        let keeper_hints: Vec<String> = parsed.keeper_hints.iter().map(|h| h.0.clone()).collect();
        let first_hint = keeper_hints.first().cloned();

        guard.store = store;
        guard.local_name = machine_name;
        guard.keeper_hints = keeper_hints;
        guard.active_join_request = Some(join_req.clone());

        self.persist_locked(&guard)?;
        *live = guard;

        self.runtime.roster_changed(&mut live);
        drop(live);
        let pin = parsed.pin;
        self.kernel.record_activity(
            "certmesh.joining",
            pin.0.clone(),
            format!("Entered Asking state for space {}", &pin.0[..12]),
        );

        Ok((
            JoinSpaceResponse {
                pin: pin.0,
                machine_key_id: own_id.0,
                phrase,
                request: join_req,
            },
            first_hint,
        ))
    }
    /// Ceremony 2b: Decodes `JoinString`, switches into `Asking`, persists the active
    /// `JoinRequest` + keeper hints, and automatically dials the first keeper hint over TCP.
    pub async fn join_and_knock(
        &self,
        req: JoinSpaceRequest,
    ) -> Result<JoinSpaceResponse, CertmeshError> {
        let (response, first_hint) = self.work(move |node| node.prepare_join(req)).await?;
        if let Some(hint) = first_hint {
            let keeper_addr: SocketAddr = hint.parse().map_err(|e| {
                CertmeshError::Invalid(format!("invalid keeper hint `{hint}`: {e}"))
            })?;
            let rt = self.current_runtime();
            let outcome = rt
                .dial_peer(keeper_addr, Some(response.request.clone()))
                .await
                .map_err(transport_err)?;
            if outcome == DialOutcome::Refused {
                return Err(CertmeshError::Invalid(format!(
                    "keeper {keeper_addr} refused knock"
                )));
            }
        }

        Ok(response)
    }
    /// Commit selected authenticated knocks as a single signed roster.
    pub fn admit_batch(&self, req: AdmitBatchRequest) -> Result<AdmitBatchResponse, CertmeshError> {
        self.admit_batch_approved(req, Approval::default())
    }
    pub fn admit_batch_approved(
        &self,
        req: AdmitBatchRequest,
        approval: Approval,
    ) -> Result<AdmitBatchResponse, CertmeshError> {
        if req.request_ids.is_empty() {
            return Err(CertmeshError::Invalid("no request_ids selected".into()));
        }

        let now_ms = self.kernel.now_ms();
        let (response, admitted_summary) = {
            let mut live = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let mut guard = live.clone();
            self.authorize(&mut guard, &Change::Admit(req.clone()), &approval)?;

            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();

            let mut admitted_names = Vec::new();
            for req_id in &req.request_ids {
                let pending = guard
                    .pending_knocks
                    .get(req_id)
                    .ok_or_else(|| CertmeshError::Invalid(format!("unknown knock `{req_id}`")))?;
                crate::certmesh::service::check_admission(
                    &next_body,
                    pending,
                    guard.active_invite.as_ref(),
                    guard.store.pin(),
                    now_ms,
                )?;
                next_body.members.push(MemberEntry {
                    key_id: pending.request.machine_key_id.clone(),
                    public_key: pending.request.public_key.clone(),
                    name: pending.request.requested_name.clone(),
                    duties: Vec::new(),
                    tags: Vec::new(),
                    evidence: pending.evidence_kind,
                    admitted_at_ms: now_ms,
                });
                admitted_names.push(pending.request.requested_name.clone());
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed)?;

            for req_id in &req.request_ids {
                if let Some(pending) = guard.pending_knocks.remove(req_id)
                    && let Some(hint) = pending.request.address_hint.as_ref()
                    && hint.0.parse::<SocketAddr>().is_ok()
                {
                    guard
                        .peer_addrs
                        .insert(pending.request.machine_key_id.0, hint.0.clone());
                }
                guard.admitted_request_ids.insert(req_id.clone());
            }

            let proof_chain = guard.store.proof_chain();
            guard.active_invite = None;

            self.persist_locked(&guard)?;
            *live = guard;
            self.runtime.roster_changed(&mut live);
            let resp = AdmitBatchResponse {
                admitted: admitted_names.len(),
                epoch,
                number,
                proof_chain,
            };
            let summary = (
                admitted_names.join(", "),
                admitted_names.len(),
                epoch,
                number,
            );
            (resp, summary)
        };

        let (names_joined, count, epoch, number) = admitted_summary;
        self.kernel.record_activity(
            "certmesh.admitted",
            names_joined,
            format!("Admitted {count} machine(s) in roster #{epoch}.{number}"),
        );
        self.nudge_peer_sync();

        Ok(response)
    }
    pub(super) fn ingest_tcp_knocks_locked(
        &self,
        guard: &mut CertmeshState,
        pin: &SpacePin,
        tcp_knocks: Vec<JoinRequest>,
        now_ms: u64,
    ) -> Result<(), CertmeshError> {
        for request in tcp_knocks {
            if guard.admitted_request_ids.contains(&request.request_id)
                || guard.pending_knocks.contains_key(&request.request_id)
            {
                continue;
            }
            if request.verify(pin).is_err() {
                continue;
            }
            guard.enqueue_verified(pin, request, now_ms);
        }
        Ok(())
    }
    pub fn receive_knock(&self, request: JoinRequest) -> Result<koi_wire::KnockRow, CertmeshError> {
        let id = request.request_id.clone();
        let mut guard = crate::kernel::sync::lock_authority(&self.state, "node state");
        let pin = guard
            .store
            .pin()
            .cloned()
            .ok_or(CertmeshError::NotFounded)?;
        self.ingest_tcp_knocks_locked(&mut guard, &pin, vec![request], self.kernel.now_ms())?;
        let row = knock_rows(&guard.store, &guard.pending_knocks)
            .into_iter()
            .find(|k| k.request_id == id)
            .ok_or_else(|| CertmeshError::Invalid("invalid knock".into()))?;
        crate::certmesh::projection::publish(&self.kernel, &guard);
        Ok(row)
    }
    pub fn apply_proof_chain(&self, chain: &[SignedRoster]) -> Result<(), CertmeshError> {
        self.runtime
            .adopt_and_reconcile(chain, None)
            .map_err(transport_err)
    }
}
