//! Unified live Certmesh node combining durable `StateDir` journal, real
//! ML-DSA-65 TCP `PeerRuntime` door/links, and ADR-048 web PKI ceremonies.

use crate::certmesh::service::{
    AdmitBatchRequest, AdmitBatchResponse, CertmeshError, FoundSpaceRequest, FoundSpaceResponse,
    InviteResponse, JoinSpaceRequest, JoinSpaceResponse, RemoveMemberRequest, RemoveMemberResponse,
};
use crate::certmesh::transport::{DialOutcome, PeerRuntime, TransportError};
use crate::certmesh::web::{self, LeafCertificate, WebCertError, WebRootBundle};
use crate::kernel::Kernel;
use crate::kernel::persist::{PersistError, StateDir};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS;
use koi_roster::{
    AdmissionEvidence, AttentionItem, Duty, InviteSecret, JoinRequest, JoinString, KeyPair,
    LinkState, LinkTable, MachineKeyId, MemberEntry, MeshStore, PeerAddress, RecoverySheet,
    RemovalPreview, RosterBody, SignedRoster, SpacePin, WaitPolicy, sample_check_indices,
};
use koi_wire::{AttentionRow, Coverage, KnockRow, MachineRow};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const CERTMESH_JOURNAL_FILE: &str = "certmesh.journal.json";
const CERTMESH_JOURNAL_SCHEMA: u32 = 1;

#[derive(Serialize, Deserialize)]
struct CertmeshNodeJournal {
    local_name: String,
    machine_key_pkcs8_b64: String,
    operator_key_pkcs8_b64: Option<String>,
    pin: Option<String>,
    checkpoint: Option<String>,
    proof_chain: Vec<SignedRoster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_root: Option<WebRootBundle>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keeper_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_join_request: Option<JoinRequest>,
}

struct PendingKnock {
    request: JoinRequest,
    evidence_kind: AdmissionEvidence,
    evidence_summary: String,
    received_at_ms: u64,
}

struct NodeState {
    machine_key: KeyPair,
    local_name: String,
    operator_key: Option<KeyPair>,
    web_root: Option<WebRootBundle>,
    store: MeshStore,
    links: LinkTable,
    active_invite: Option<InviteSecret>,
    pending_knocks: BTreeMap<String, PendingKnock>,
    admitted_request_ids: BTreeSet<String>,
    keeper_hints: Vec<String>,
    active_join_request: Option<JoinRequest>,
}

/// Live Certmesh daemon node uniting durable persistence, ML-DSA-65 peer TCP
/// transport (`PeerRuntime`), and name-constrained ADR-048 web PKI ceremonies.
pub struct CertmeshNode {
    peer_addr: SocketAddr,
    kernel: Arc<Kernel>,
    state_dir: Option<Arc<StateDir>>,
    state: Mutex<NodeState>,
    runtime: Mutex<Arc<PeerRuntime>>,
    front_shutdown_tx: watch::Sender<bool>,
    front_accept_handle: Mutex<Option<JoinHandle<()>>>,
    forward_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for CertmeshNode {
    fn drop(&mut self) {
        let _ = self.front_shutdown_tx.send(true);
    }
}

impl CertmeshNode {
    /// Starts a live `CertmeshNode`, binding a real TCP door at `peer_bind` and
    /// optionally restoring keys, proof chain, and web PKI from `state_dir`.
    pub fn start(
        peer_bind: SocketAddr,
        local_name: impl Into<String>,
        kernel: Arc<Kernel>,
        state_dir: Option<Arc<StateDir>>,
    ) -> Result<Arc<Self>, CertmeshError> {
        let loaded = match &state_dir {
            Some(dir) => {
                dir.read_versioned::<CertmeshNodeJournal>(
                    CERTMESH_JOURNAL_FILE,
                    CERTMESH_JOURNAL_SCHEMA,
                )?
            }
            None => None,
        };

        let (
            machine_key,
            operator_key,
            local_name,
            web_root,
            store,
            mut links,
            keeper_hints,
            active_join_request,
        ) = match loaded {
            Some((_, journal)) => {
                let mk_bytes = BASE64
                    .decode(&journal.machine_key_pkcs8_b64)
                    .map_err(|e| CertmeshError::Invalid(format!("bad machine key base64: {e}")))?;
                let machine_key = KeyPair::from_pkcs8(&mk_bytes)?;
                let operator_key = match journal.operator_key_pkcs8_b64 {
                    Some(b64) => {
                        let ok_bytes = BASE64.decode(&b64).map_err(|e| {
                            CertmeshError::Invalid(format!("bad operator key base64: {e}"))
                        })?;
                        Some(KeyPair::from_pkcs8(&ok_bytes)?)
                    }
                    None => None,
                };
                let own_id = machine_key.key_id();
                let mut store = match journal.pin {
                    Some(pin) => MeshStore::asking(
                        own_id.clone(),
                        SpacePin(pin),
                        journal.checkpoint.clone(),
                    ),
                    None => MeshStore::outside(own_id.clone()),
                };
                if !journal.proof_chain.is_empty() {
                    store.apply_proof(&journal.proof_chain)?;
                }
                let mut links = LinkTable::new(own_id, WaitPolicy::default());
                links.sync_roster(&store.active_member_keys());
                (
                    machine_key,
                    operator_key,
                    journal.local_name,
                    journal.web_root,
                    store,
                    links,
                    journal.keeper_hints,
                    journal.active_join_request,
                )
            }
            None => {
                let machine_key = KeyPair::generate()?;
                let own_id = machine_key.key_id();
                let links = LinkTable::new(own_id.clone(), WaitPolicy::default());
                (
                    machine_key,
                    None,
                    local_name.into(),
                    None,
                    MeshStore::outside(own_id),
                    links,
                    Vec::new(),
                    None,
                )
            }
        };

        links.sync_roster(&store.active_member_keys());

        let std_listener = std::net::TcpListener::bind(peer_bind).map_err(PersistError::Io)?;
        std_listener.set_nonblocking(true).map_err(PersistError::Io)?;
        let peer_addr = std_listener.local_addr().map_err(PersistError::Io)?;
        let listener = TcpListener::from_std(std_listener).map_err(PersistError::Io)?;

        let runtime = PeerRuntime::bind(
            loopback_ephemeral(),
            clone_keypair(&machine_key)?,
            store.clone(),
            Arc::clone(&kernel),
        )
        .map_err(PersistError::Io)?;

        let (front_shutdown_tx, front_shutdown_rx) = watch::channel(false);

        let node = Arc::new(Self {
            peer_addr,
            kernel,
            state_dir,
            state: Mutex::new(NodeState {
                machine_key,
                local_name,
                operator_key,
                web_root,
                store,
                links,
                active_invite: None,
                pending_knocks: BTreeMap::new(),
                admitted_request_ids: BTreeSet::new(),
                keeper_hints,
                active_join_request,
            }),
            runtime: Mutex::new(runtime),
            front_shutdown_tx,
            front_accept_handle: Mutex::new(None),
            forward_handles: Mutex::new(Vec::new()),
        });

        let weak_node = Arc::downgrade(&node);
        let accept_handle = tokio::spawn(front_accept_loop(listener, weak_node, front_shutdown_rx));
        *node
            .front_accept_handle
            .lock()
            .expect("front accept handle lock poisoned") = Some(accept_handle);

        node.publish_snapshot();
        Ok(node)
    }

    /// Returns the live bound TCP socket address for incoming peer connections.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns this node's ML-DSA-65 `MachineKeyId`.
    pub fn local_key_id(&self) -> MachineKeyId {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .machine_key
            .key_id()
    }

    /// Returns the current `LinkState` for `peer`, if tracked by `PeerRuntime`.
    pub fn link_state(&self, peer: &MachineKeyId) -> Option<LinkState> {
        let rt = self.current_runtime();
        rt.link_state(peer)
    }

    /// Ceremony 1: Founds a new private space (epoch 0, number 1), generates the
    /// name-constrained `WebRootBundle`, syncs `PeerRuntime`, persists the journal,
    /// and publishes `machines`/`links`/`attention`.
    pub fn found_space(&self, req: FoundSpaceRequest) -> Result<FoundSpaceResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let mut guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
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

        let web_root = WebRootBundle::generate(&space_name, &suffix).map_err(web_err)?;

        let sheet = match req.recovery_words {
            Some(words) if words.len() == 24 => {
                let joined = words.join(" ");
                match RecoverySheet::parse(&joined) {
                    Ok(valid) => valid,
                    Err(_) => RecoverySheet::generate(),
                }
            }
            _ => RecoverySheet::generate(),
        };

        let recovery_key = sheet.derive_recovery_key()?;
        let operator_key = KeyPair::generate()?;
        let own_key_id = guard.machine_key.key_id();
        let own_public_key = guard.machine_key.public_key().clone();
        let machine_name = req
            .machine_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| guard.local_name.clone());

        let body = RosterBody {
            space_name: space_name.clone(),
            suffix: suffix.clone(),
            mode: req.mode,
            epoch: 0,
            number: 1,
            prev_hash: None,
            recovery_key_id: recovery_key.key_id(),
            recovery_public_key: recovery_key.public_key().clone(),
            operator_key_id: operator_key.key_id(),
            operator_public_key: operator_key.public_key().clone(),
            members: vec![MemberEntry {
                key_id: own_key_id.clone(),
                public_key: own_public_key,
                name: machine_name.clone(),
                duties: vec![Duty::Keeper, Duty::LanNames],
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

        let store = MeshStore::from_genesis(own_key_id.clone(), genesis, true)?;
        let new_rt = PeerRuntime::bind(
            loopback_ephemeral(),
            clone_keypair(&guard.machine_key)?,
            store.clone(),
            Arc::clone(&self.kernel),
        )
        .map_err(PersistError::Io)?;

        guard.links.sync_roster(&store.active_member_keys());
        guard.store = store;
        guard.operator_key = Some(operator_key);
        guard.web_root = Some(web_root);
        guard.local_name = machine_name;
        guard.pending_knocks.clear();
        guard.admitted_request_ids.clear();
        guard.active_invite = None;

        self.persist_locked(&guard)?;
        let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
        drop(guard);

        let old_rt = self.swap_runtime(new_rt);
        tokio::spawn(async move {
            old_rt.shutdown().await;
        });

        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.founded",
            space_name.clone(),
            format!("Founded space `{space_name}` ({suffix}), pin {}", &pin.0[..12]),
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
        let (pin, secret, join_string, machines, attention) = {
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
            }

            let join_string =
                JoinString::new(pin.clone(), checkpoint, hints, Some(secret.clone()))?.encode()?;
            guard.active_invite = Some(secret.clone());

            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            (pin, secret, join_string, machines, attention)
        };

        let rt = self.current_runtime();
        rt.set_active_invite(Some(secret));

        self.publish_machines_and_attention(machines, attention);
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

    /// Ceremony 2b: Decodes `JoinString`, switches into `Asking`, persists the active
    /// `JoinRequest` + keeper hints, and automatically dials the first keeper hint over TCP.
    pub async fn join_and_knock(
        &self,
        req: JoinSpaceRequest,
    ) -> Result<JoinSpaceResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let parsed = JoinString::decode(req.join_string.trim())?;

        let (pin, own_id, phrase, join_req, first_hint, new_rt, machines, attention) = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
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
            let store =
                MeshStore::asking(own_id.clone(), parsed.pin.clone(), parsed.checkpoint.clone());
            let new_rt = PeerRuntime::bind(
                loopback_ephemeral(),
                clone_keypair(&guard.machine_key)?,
                store.clone(),
                Arc::clone(&self.kernel),
            )
            .map_err(PersistError::Io)?;

            let keeper_hints: Vec<String> =
                parsed.keeper_hints.iter().map(|h| h.0.clone()).collect();
            let first_hint = keeper_hints.first().cloned();

            guard.store = store;
            guard.local_name = machine_name;
            guard.keeper_hints = keeper_hints;
            guard.active_join_request = Some(join_req.clone());

            self.persist_locked(&guard)?;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            (
                parsed.pin,
                own_id,
                phrase,
                join_req,
                first_hint,
                new_rt,
                machines,
                attention,
            )
        };

        let old_rt = self.swap_runtime(new_rt);
        old_rt.shutdown().await;

        self.publish_machines_and_attention(machines, attention);
        self.kernel.record_activity(
            "certmesh.joining",
            pin.0.clone(),
            format!("Entered Asking state for space {}", &pin.0[..12]),
        );

        if let Some(hint) = first_hint {
            let keeper_addr: SocketAddr = hint.parse().map_err(|e| {
                CertmeshError::Invalid(format!("invalid keeper hint `{hint}`: {e}"))
            })?;
            let rt = self.current_runtime();
            let outcome = rt
                .dial_peer(keeper_addr, Some(join_req.clone()))
                .await
                .map_err(transport_err)?;
            if outcome == DialOutcome::Refused {
                return Err(CertmeshError::Invalid(format!(
                    "keeper {keeper_addr} refused knock"
                )));
            }
        }

        Ok(JoinSpaceResponse {
            pin: pin.0,
            machine_key_id: own_id.0,
            phrase,
            request: join_req,
        })
    }

    /// Ceremony 2d: Syncs newly arrived TCP knocks from `PeerRuntime`, signs one roster
    /// admitting all selected `request_ids`, applies it to `PeerRuntime`, persists
    /// the journal, and publishes updated `machines`/`links`/`knocks`.
    pub fn admit_batch(&self, req: AdmitBatchRequest) -> Result<AdmitBatchResponse, CertmeshError> {
        if req.request_ids.is_empty() {
            return Err(CertmeshError::Invalid("no request_ids selected".into()));
        }

        let now_ms = self.kernel.now_ms();
        let rt = self.current_runtime();
        let tcp_knocks = rt.pending_knocks();

        let (signed, response, machines, knocks, attention, admitted_summary) = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let pin = guard
                .store
                .pin()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;

            self.ingest_tcp_knocks_locked(&mut guard, &pin, tcp_knocks, now_ms)?;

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
                next_body.members.push(MemberEntry {
                    key_id: pending.request.machine_key_id.clone(),
                    public_key: pending.request.public_key.clone(),
                    name: pending.request.requested_name.clone(),
                    duties: Vec::new(),
                    evidence: pending.evidence_kind,
                    admitted_at_ms: now_ms,
                });
                admitted_names.push(pending.request.requested_name.clone());
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed.clone())?;

            for req_id in &req.request_ids {
                guard.pending_knocks.remove(req_id);
                guard.admitted_request_ids.insert(req_id.clone());
            }

            let active_keys = guard.store.active_member_keys();
            guard.links.sync_roster(&active_keys);
            let proof_chain = guard.store.proof_chain();

            self.persist_locked(&guard)?;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let knocks = self.build_knock_rows_locked(&guard);
            let resp = AdmitBatchResponse {
                admitted: admitted_names.len(),
                epoch,
                number,
                proof_chain,
            };
            let summary = (admitted_names.join(", "), admitted_names.len(), epoch, number);
            (signed, resp, machines, knocks, attention, summary)
        };

        rt.apply_local_roster(signed)?;

        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .knocks
            .publish_if_changed(knocks, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);

        let (names_joined, count, epoch, number) = admitted_summary;
        self.kernel.record_activity(
            "certmesh.admitted",
            names_joined,
            format!("Admitted {count} machine(s) in roster #{epoch}.{number}"),
        );

        Ok(response)
    }

    /// Dials `peer_addr` over real TCP to catch up on the latest `ProofChain` and
    /// promote the peer link to `LinkState::Joined` (`address_proven = true`).
    pub async fn sync_with_peer(&self, peer_addr: SocketAddr) -> Result<DialOutcome, CertmeshError> {
        let rt = self.current_runtime();
        let outcome = rt
            .dial_peer(peer_addr, None)
            .await
            .map_err(transport_err)?;

        let snapshot_members = rt.store_snapshot_members();
        if outcome == DialOutcome::Joined && !snapshot_members.is_empty() {
            let now_ms = self.kernel.now_ms();
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            if guard.store.current().is_some() {
                let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
                drop(guard);
                self.publish_machines_and_attention(machines, attention);
            } else {
                let own_id = guard.machine_key.key_id();
                let local_name = guard.local_name.clone();
                let web_root_status = if guard.web_root.is_some() {
                    "ready"
                } else {
                    "pending"
                };
                drop(guard);

                let machines = snapshot_members
                    .into_iter()
                    .map(|key_id| {
                        let is_local = key_id == own_id;
                        MachineRow {
                            machine_key_id: key_id.0,
                            name: if is_local {
                                local_name.clone()
                            } else {
                                "peer".to_owned()
                            },
                            is_local,
                            duties: String::new(),
                            state: if is_local {
                                "member".to_owned()
                            } else {
                                "listed".to_owned()
                            },
                            web_root_status: web_root_status.to_owned(),
                            adopted_epoch: 0,
                            adopted_number: 0,
                        }
                    })
                    .collect();
                let rev = self.kernel.store().global_rev_counter();
                self.kernel
                    .store()
                    .machines
                    .publish_if_changed(machines, Coverage::Available, rev);
            }
        }

        Ok(outcome)
    }

    /// Previews impact before removing a member from the active roster.
    pub fn preview_removal(&self, key_id: &str) -> Result<RemovalPreview, CertmeshError> {
        let guard = self
            .state
            .lock()
            .expect("certmesh node state lock poisoned");
        Ok(guard
            .store
            .preview_removal(&MachineKeyId(key_id.to_owned()))?)
    }

    /// Removes a member from the roster, immediately drops its live TCP link via
    /// `PeerRuntime`, persists the journal, and publishes updated `machines`/`links`.
    pub fn remove_member(
        &self,
        req: RemoveMemberRequest,
    ) -> Result<RemoveMemberResponse, CertmeshError> {
        let now_ms = self.kernel.now_ms();
        let (signed, response, machines, knocks, attention, removed_name) = {
            let mut guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            let current = guard
                .store
                .current()
                .cloned()
                .ok_or(CertmeshError::NotFounded)?;
            let op_key = guard
                .operator_key
                .as_ref()
                .ok_or(CertmeshError::NoOperatorKey)?;

            let target = MachineKeyId(req.machine_key_id.clone());
            let removed_name = current
                .body
                .member(&target)
                .map(|m| m.name.clone())
                .ok_or_else(|| CertmeshError::Invalid(format!("member `{}` not found", target.0)))?;

            let mut next_body = current.body.clone();
            next_body.number += 1;
            next_body.prev_hash = Some(current.hash.clone());
            next_body.signed_at_ms = now_ms;
            next_body.restored_keys.clear();
            next_body.members.retain(|m| m.key_id != target);
            if !next_body.removed_keys.contains(&target) {
                next_body.removed_keys.push(target.clone());
            }

            let signed = SignedRoster::sign(next_body, op_key, None)?;
            let epoch = signed.body.epoch;
            let number = signed.body.number;
            guard.store.apply_roster(signed.clone())?;
            let active_keys = guard.store.active_member_keys();
            guard.links.sync_roster(&active_keys);

            self.persist_locked(&guard)?;
            let (machines, attention) = self.build_machines_and_attention(&guard, now_ms);
            let knocks = self.build_knock_rows_locked(&guard);
            let resp = RemoveMemberResponse {
                removed_key_id: target.0,
                epoch,
                number,
            };
            (signed, resp, machines, knocks, attention, removed_name)
        };

        let rt = self.current_runtime();
        rt.apply_local_roster(signed)?;

        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .knocks
            .publish_if_changed(knocks, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);

        self.kernel.record_activity(
            "certmesh.removed",
            removed_name.clone(),
            format!(
                "Removed `{removed_name}` in roster #{}.{}",
                response.epoch, response.number
            ),
        );

        Ok(response)
    }

    /// Returns the founded space's Web Root CA certificate PEM, if available.
    pub fn web_root_pem(&self) -> Option<String> {
        self.state
            .lock()
            .expect("certmesh node state lock poisoned")
            .web_root
            .as_ref()
            .map(|b| b.root_cert_pem.clone())
    }

    /// Issues a name-constrained per-machine authority and TLS leaf certificate for
    /// `dns_names` under `<machine_name>.<suffix>`.
    pub fn issue_member_leaf(
        &self,
        machine_name: &str,
        dns_names: &[String],
        validity_days: u32,
    ) -> Result<LeafCertificate, CertmeshError> {
        let bundle = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            guard
                .web_root
                .clone()
                .ok_or(CertmeshError::NotFounded)?
        };
        let authority =
            web::issue_machine_authority(&bundle, machine_name, validity_days).map_err(web_err)?;
        web::issue_leaf_cert(&authority, dns_names, validity_days).map_err(web_err)
    }

    /// Cleanly shuts down the TCP door listener, active forwarders, and `PeerRuntime`.
    pub async fn shutdown(&self) {
        let _ = self.front_shutdown_tx.send(true);

        let accept_handle = self
            .front_accept_handle
            .lock()
            .expect("front accept handle lock poisoned")
            .take();
        if let Some(handle) = accept_handle {
            let _ = handle.await;
        }

        let rt = self.current_runtime();
        rt.shutdown().await;

        let forward_handles = {
            let mut guard = self
                .forward_handles
                .lock()
                .expect("forward handles lock poisoned");
            std::mem::take(&mut *guard)
        };
        for handle in forward_handles {
            let _ = handle.await;
        }
    }

    fn current_runtime(&self) -> Arc<PeerRuntime> {
        Arc::clone(
            &self
                .runtime
                .lock()
                .expect("certmesh runtime lock poisoned"),
        )
    }

    fn swap_runtime(&self, new_rt: Arc<PeerRuntime>) -> Arc<PeerRuntime> {
        let mut guard = self
            .runtime
            .lock()
            .expect("certmesh runtime lock poisoned");
        std::mem::replace(&mut *guard, new_rt)
    }

    fn persist_locked(&self, guard: &NodeState) -> Result<(), CertmeshError> {
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        let mk_pkcs8 = guard.machine_key.to_pkcs8()?;
        let op_pkcs8_b64 = match &guard.operator_key {
            Some(op) => Some(BASE64.encode(op.to_pkcs8()?.as_slice())),
            None => None,
        };
        let journal = CertmeshNodeJournal {
            local_name: guard.local_name.clone(),
            machine_key_pkcs8_b64: BASE64.encode(mk_pkcs8.as_slice()),
            operator_key_pkcs8_b64: op_pkcs8_b64,
            pin: guard.store.pin().map(|p| p.0.clone()),
            checkpoint: guard.store.checkpoint().map(ToOwned::to_owned),
            proof_chain: guard.store.proof_chain(),
            web_root: guard.web_root.clone(),
            keeper_hints: guard.keeper_hints.clone(),
            active_join_request: guard.active_join_request.clone(),
        };
        dir.write_versioned(CERTMESH_JOURNAL_FILE, CERTMESH_JOURNAL_SCHEMA, &journal)?;
        Ok(())
    }

    fn ingest_tcp_knocks_locked(
        &self,
        guard: &mut NodeState,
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
            let phrase = request
                .phrase()
                .map(|p| p.join(" "))
                .unwrap_or_else(|_| "unknown".to_owned());
            let (evidence_kind, evidence_summary) = match &guard.active_invite {
                Some(secret) if request.verify_invite(pin, secret).unwrap_or(false) => (
                    AdmissionEvidence::Invite,
                    format!("Invite verified · phrase: {phrase}"),
                ),
                _ => (AdmissionEvidence::Phrase, format!("Phrase: {phrase}")),
            };
            guard.pending_knocks.insert(
                request.request_id.clone(),
                PendingKnock {
                    request,
                    evidence_kind,
                    evidence_summary,
                    received_at_ms: now_ms,
                },
            );
        }
        Ok(())
    }

    fn publish_snapshot(&self) {
        let now_ms = self.kernel.now_ms();
        let (machines, attention) = {
            let guard = self
                .state
                .lock()
                .expect("certmesh node state lock poisoned");
            self.build_machines_and_attention(&guard, now_ms)
        };
        self.publish_machines_and_attention(machines, attention);
    }

    fn publish_machines_and_attention(
        &self,
        machines: Vec<MachineRow>,
        attention: Vec<AttentionRow>,
    ) {
        let rev = self.kernel.store().global_rev_counter();
        self.kernel
            .store()
            .machines
            .publish_if_changed(machines, Coverage::Available, rev);
        self.kernel
            .store()
            .set_attention_slice("certmesh", attention);
    }

    fn build_machines_and_attention(
        &self,
        guard: &NodeState,
        now_ms: u64,
    ) -> (Vec<MachineRow>, Vec<AttentionRow>) {
        let own_id = guard.machine_key.key_id();
        let node_state = guard.store.node_state(now_ms, &guard.links);
        let node_state_str = match &node_state {
            koi_roster::NodeState::Outside => "outside".to_owned(),
            koi_roster::NodeState::Asking => "asking".to_owned(),
            koi_roster::NodeState::Member => "member".to_owned(),
            koi_roster::NodeState::CutOff { reason } => format!("cut_off:{reason:?}"),
        };
        let web_root_status = if guard.web_root.is_some() {
            "ready"
        } else {
            "pending"
        };

        let mut machines = Vec::new();
        if let Some(current) = guard.store.current() {
            for m in &current.body.members {
                let duties = m
                    .duties
                    .iter()
                    .map(|d| match d {
                        Duty::Keeper => "keeper",
                        Duty::GuestIssuer => "guest_issuer",
                        Duty::LanNames => "lan_names",
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let is_local = m.key_id == own_id;
                machines.push(MachineRow {
                    machine_key_id: m.key_id.0.clone(),
                    name: m.name.clone(),
                    is_local,
                    duties,
                    state: if is_local {
                        node_state_str.clone()
                    } else {
                        "listed".into()
                    },
                    web_root_status: web_root_status.into(),
                    adopted_epoch: current.body.epoch,
                    adopted_number: current.body.number,
                });
            }
        }

        let attention: Vec<AttentionRow> = guard
            .store
            .attention(now_ms, &guard.links)
            .into_iter()
            .enumerate()
            .map(|(i, item)| map_attention_item(i, item))
            .collect();

        (machines, attention)
    }

    fn build_knock_rows_locked(&self, guard: &NodeState) -> Vec<KnockRow> {
        guard
            .pending_knocks
            .iter()
            .map(|(req_id, pending)| {
                let collision_warning = guard
                    .store
                    .current()
                    .and_then(|r| {
                        r.body
                            .members
                            .iter()
                            .find(|m| m.name.eq_ignore_ascii_case(&pending.request.requested_name))
                    })
                    .map(|m| format!("Collides with existing member `{}`", m.name))
                    .unwrap_or_default();

                KnockRow {
                    request_id: req_id.clone(),
                    requested_name: pending.request.requested_name.clone(),
                    machine_key_id: pending.request.machine_key_id.0.clone(),
                    address: pending
                        .request
                        .address_hint
                        .as_ref()
                        .map(|a| a.0.clone())
                        .unwrap_or_default(),
                    evidence_kind: evidence_kind_str(pending.evidence_kind).to_owned(),
                    evidence_summary: pending.evidence_summary.clone(),
                    collision_warning,
                    received_at_ms: pending.received_at_ms,
                }
            })
            .collect()
    }
}

async fn front_accept_loop(
    listener: TcpListener,
    weak_node: Weak<CertmeshNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Some(node) = weak_node.upgrade() else {
            break;
        };

        let (mut inbound, _) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "certmesh node tcp accept error");
                continue;
            }
        };

        let backend_addr = node.current_runtime().local_addr();
        let mut conn_shutdown_rx = shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
                return;
            };
            let _ = inbound.set_nodelay(true);
            let _ = backend.set_nodelay(true);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut inbound, &mut backend) => {}
                _ = conn_shutdown_rx.changed() => {}
            }
        });

        let mut handles = node
            .forward_handles
            .lock()
            .expect("forward handles lock poisoned");
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
    }
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn clone_keypair(keypair: &KeyPair) -> Result<KeyPair, CertmeshError> {
    let pkcs8 = keypair.to_pkcs8()?;
    Ok(KeyPair::from_pkcs8(&pkcs8)?)
}

fn web_err(err: WebCertError) -> CertmeshError {
    CertmeshError::Invalid(err.to_string())
}

fn transport_err(err: TransportError) -> CertmeshError {
    match err {
        TransportError::Roster(r) => CertmeshError::Roster(r),
        TransportError::Crypto(c) => CertmeshError::Crypto(c),
        other => CertmeshError::Invalid(other.to_string()),
    }
}

fn evidence_kind_str(kind: AdmissionEvidence) -> &'static str {
    match kind {
        AdmissionEvidence::Recovery => "recovery",
        AdmissionEvidence::Invite => "invite",
        AdmissionEvidence::Fingerprint => "fingerprint",
        AdmissionEvidence::Phrase => "phrase",
        AdmissionEvidence::NameAndAddress => "name_and_address",
    }
}

fn map_attention_item(idx: usize, item: AttentionItem) -> AttentionRow {
    let (code, severity, summary, next_action) = match item {
        AttentionItem::NoKeeper => (
            "no_keeper",
            "warn",
            "Space has no keeper; roster freshness is not enforced.".to_owned(),
            "Assign the Keeper duty to at least one always-on member.".to_owned(),
        ),
        AttentionItem::SingleKeeper => (
            "single_keeper",
            "info",
            "Space has only one keeper; losing it pauses peer trust after the stamp window."
                .to_owned(),
            "Assign a second always-on member as Keeper for redundancy.".to_owned(),
        ),
        AttentionItem::StaleRoster { expired_at_ms } => (
            "stale_roster",
            "danger",
            format!("Roster freshness expired at {expired_at_ms}ms."),
            "Bring a keeper online so it can issue a fresh stamp.".to_owned(),
        ),
        AttentionItem::ClockSkew => (
            "clock_skew",
            "warn",
            "Local clock disagrees with roster timestamps.".to_owned(),
            "Check NTP / system clock synchronization on this machine.".to_owned(),
        ),
        AttentionItem::CutOff { reason } => (
            "cut_off",
            "danger",
            format!("This machine is cut off from the space ({reason:?})."),
            "Reconnect to a keeper or leave and rejoin if this machine was removed.".to_owned(),
        ),
        AttentionItem::WeakEvidenceMembers { names } => (
            "weak_evidence",
            "info",
            format!(
                "Members admitted on name/address evidence only: {}",
                names.join(", ")
            ),
            "Review these members if your LAN is shared.".to_owned(),
        ),
        AttentionItem::RetiredRecoveryAttempted => (
            "retired_recovery",
            "danger",
            "A roster signed under a retired recovery key was offered and rejected.".to_owned(),
            "Verify that every member holds the current checkpoint.".to_owned(),
        ),
        AttentionItem::NearRemovalLimit { remembered, limit } => (
            "near_removal_limit",
            "warn",
            format!("Remembered removals ({remembered}/{limit}) are nearing the limit."),
            "Issue an epoch-starting recovery roster to compact old removals.".to_owned(),
        ),
        AttentionItem::RecoverySheetUnverified => (
            "recovery_sheet_unverified",
            "warn",
            "Recovery sheet has not been spot-checked yet.".to_owned(),
            "Complete the 3-word spot check to confirm your 24-word backup.".to_owned(),
        ),
    };
    AttentionRow {
        attention_id: format!("certmesh:{code}:{idx}"),
        severity: severity.to_owned(),
        category: "certmesh".into(),
        subject: code.to_owned(),
        summary,
        next_action,
    }
}
