mod approval_checks;
mod sealing;
use super::*;
use crate::kernel::clock::{Clock, ManualClock};
use koi_roster::{AttentionItem, Freshness};
use std::time::Duration;
use tempfile::TempDir;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn create() -> FoundSpaceRequest {
    FoundSpaceRequest {
        name: "test".into(),
        suffix: "test.internal".into(),
        mode: RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    }
}

fn start(kernel: Arc<Kernel>, name: &str, dir: Option<Arc<StateDir>>) -> Arc<CertmeshNode> {
    CertmeshNode::start(loopback_ephemeral(), name, kernel, dir).unwrap()
}

fn temp() -> (TempDir, Arc<StateDir>) {
    let tmp = TempDir::new().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    (tmp, dir)
}

fn knock(node: &CertmeshNode, name: &str) -> (MachineKeyId, String) {
    let mut guard = node.state.lock().unwrap();
    let pin = guard.store.pin().unwrap().clone();
    let key = KeyPair::generate().unwrap();
    let now = node.kernel.now_ms();
    let req = JoinRequest::create(&pin, name.into(), &key, None, now, None).unwrap();
    let id = req.request_id.clone();
    node.ingest_tcp_knocks_locked(&mut guard, &pin, vec![req], now)
        .unwrap();
    (key.key_id(), id)
}

#[tokio::test]
async fn supplied_words_are_never_replaced_and_verification_is_durable() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    for words in [vec![], vec!["invalid-word".into(); 24]] {
        let req = FoundSpaceRequest {
            recovery_words: Some(words),
            ..create()
        };
        let service =
            crate::certmesh::service::CertmeshService::new(Kernel::new(), "keeper").unwrap();
        assert!(service.found_space(req.clone()).is_err());
        assert!(node.found_space(req).is_err());
    }
    node.found_space(create()).unwrap();
    node.shutdown().await;
    let node = start(Kernel::new(), "keeper", Some(dir));
    {
        let guard = node.state.lock().unwrap();
        assert!(
            guard
                .store
                .attention(node.kernel.now_ms(), &guard.links)
                .contains(&AttentionItem::RecoverySheetUnverified)
        );
    }
    node.shutdown().await;
}

#[tokio::test]
async fn keeper_teardown_is_local_and_requires_the_exact_pin() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    let pin = node.found_space(create()).unwrap().pin;
    node.shutdown().await;
    drop(node);
    let _lock = dir.lock_membership().unwrap();
    assert!(CertmeshNode::leave_offline(&dir, true).is_err());
    assert_eq!(
        CertmeshNode::teardown_offline(&dir, false, None).unwrap(),
        pin
    );
    assert!(CertmeshNode::teardown_offline(&dir, true, None).is_err());
    assert!(CertmeshNode::teardown_offline(&dir, true, Some("wrong")).is_err());
    assert!(dir.path(CERTMESH_JOURNAL_FILE).exists());
    CertmeshNode::teardown_offline(&dir, true, Some(&pin)).unwrap();
    assert!(!dir.path(CERTMESH_JOURNAL_FILE).exists());
}

#[tokio::test]
async fn failed_journal_write_cannot_publish_or_poison_a_retry() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    std::fs::create_dir(&path).unwrap();
    assert!(node.trust_network_fingerprint("sample".into()).is_err());
    assert!(node.trusted_networks().is_empty());
    assert!(node.found_space(create()).is_err());
    assert!(node.space_summary().is_none());
    assert!(node.kernel.store().machines.snapshot().rows.is_empty());
    std::fs::remove_dir(path).unwrap();
    node.trust_network_fingerprint("sample".into()).unwrap();
    node.found_space(create()).unwrap();
    node.shutdown().await;
    let node = start(Kernel::new(), "keeper", Some(dir));
    assert_eq!(node.trusted_networks(), ["sample"]);
    assert!(node.space_summary().is_some());
    node.shutdown().await;
}

#[tokio::test]
async fn automatic_offer_keeps_checkpoint() {
    let node = start(Kernel::new(), "joining", None);
    node.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: 0,
    });
    let checkpoint = "ab".repeat(32);
    let join_string = JoinString::new(
        SpacePin("01".repeat(32)),
        Some(checkpoint.clone()),
        vec![],
        None,
    )
    .unwrap()
    .encode()
    .unwrap();
    let reply = node.handle_incoming_invite_offer(IncomingInviteOffer {
        join_string,
        space_name: "test".into(),
        suffix: "test.internal".into(),
        keeper_name: "keeper".into(),
    });
    assert!(reply.accepted, "{:?}", reply.reason);
    assert_eq!(
        node.state.lock().unwrap().store.checkpoint(),
        Some(checkpoint.as_str())
    );
    node.shutdown().await;
}

#[tokio::test]
async fn dns_labels_are_unique_against_existing_and_batch_members() {
    let node = start(Kernel::new(), "host-a", None);
    node.found_space(create()).unwrap();
    let (_, a) = knock(&node, "host a");
    let (_, b) = knock(&node, "host b");
    let (_, c) = knock(&node, "host-b");
    for request_ids in [vec![a], vec![b, c]] {
        assert!(node.admit_batch(AdmitBatchRequest { request_ids }).is_err());
    }
    assert_eq!(node.state.lock().unwrap().store.active_members().len(), 1);
    node.shutdown().await;
}

#[tokio::test]
async fn crl_removal_survives_restart_and_failed_issuance_is_not_released() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    node.configure_publication(6789);
    node.found_space(create()).unwrap();
    let (key, id) = knock(&node, "guest");
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    let root = web::fingerprint(&node.web_root_pem().unwrap()).unwrap();
    assert!(node.web_crl(&root, "root.crl").unwrap().is_some());
    assert!(node.web_crl("unknown", "root.crl").unwrap().is_none());
    assert!(node.web_crl(&root, "deadbeef.crl").unwrap().is_none());
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    std::fs::rename(&path, dir.path("previous")).unwrap();
    std::fs::create_dir(&path).unwrap();
    let issue = || node.issue_member_leaf("guest", &["koi.guest.test.internal".into()], 1);
    assert!(issue().is_err());
    let file = web::revocation::machine_file(&node.local_key_id());
    assert!(node.web_crl(&root, &file).unwrap().is_none());
    std::fs::remove_dir(&path).unwrap();
    assert!(
        issue().is_err(),
        "missing journal must not be recreated from stale memory"
    );
    std::fs::rename(dir.path("previous"), &path).unwrap();
    let leaf = issue().unwrap();
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let chain: Vec<_> = CertificateDer::pem_slice_iter(leaf.full_chain_pem.as_bytes())
        .map(Result::unwrap)
        .collect();
    let machine = x509_parser::parse_x509_certificate(&chain[1]).unwrap().1;
    let suffix = x509_parser::parse_x509_certificate(&chain[2]).unwrap().1;
    let check = |node: &CertmeshNode, removed: bool| {
        let list = node.web_crl(&root, &file).unwrap().unwrap();
        let crl = x509_parser::parse_x509_crl(&list).unwrap().1;
        crl.verify_signature(suffix.public_key()).unwrap();
        assert_eq!(
            crl.iter_revoked_certificates()
                .any(|r| r.raw_serial() == machine.raw_serial()),
            removed
        );
    };
    check(&node, false);
    node.remove_member(RemoveMemberRequest {
        machine_key_id: key.0,
    })
    .unwrap();
    check(&node, true);
    node.shutdown().await;
    let restored = start(Kernel::new(), "keeper", Some(dir));
    restored.configure_publication(6789);
    check(&restored, true);
    restored.shutdown().await;
}

#[tokio::test]
async fn a_successful_batch_closes_the_invite() {
    let node = start(Kernel::new(), "keeper", None);
    node.found_space(create()).unwrap();
    node.open_invite(vec![]).unwrap();
    let (_, id) = knock(&node, "guest");
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    assert!(node.state.lock().unwrap().active_invite.is_none());
    node.shutdown().await;
}

#[tokio::test]
async fn recovery_releases_removal_without_granting_membership() {
    let node = start(Kernel::new(), "keeper", None);
    let found = node.found_space(create()).unwrap();
    let (key, id) = knock(&node, "guest");
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    node.remove_member(RemoveMemberRequest {
        machine_key_id: key.0.clone(),
    })
    .unwrap();
    let result = node
        .recover_space(RecoverSpaceRequest {
            rotate_recovery: false,
            recovery_input: found.recovery_words.join(" "),
            passphrase: None,
            restore_removed_keys: vec![key.0.clone()],
        })
        .unwrap();
    assert_eq!(result.restored_count, 1);
    {
        let guard = node.state.lock().unwrap();
        assert!(!guard.store.remembered_removals().contains(&key));
        assert!(!guard.store.is_listed(&key));
    }
    node.shutdown().await;
}

#[tokio::test]
async fn compact_proof_restart_preserves_intermediate_removal() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    node.found_space(create()).unwrap();
    let guest = KeyPair::generate().unwrap();
    {
        let mut guard = node.state.lock().unwrap();
        let first = guard.store.current().unwrap().clone();
        let mut second = first.body.clone();
        second.number = 2;
        second.prev_hash = Some(first.hash);
        second.removed_keys.push(guest.key_id());
        let removal =
            SignedRoster::sign(second, guard.operator_key.as_ref().unwrap(), None).unwrap();
        guard.store.apply_roster(removal.clone()).unwrap();
        let mut third = first.body;
        third.number = 3;
        third.prev_hash = Some(removal.hash);
        third.members.push(MemberEntry {
            key_id: guest.key_id(),
            public_key: guest.public_key().clone(),
            name: "guest".into(),
            duties: vec![],
            tags: Vec::new(),
            evidence: AdmissionEvidence::Invite,
            admitted_at_ms: node.kernel.now_ms(),
        });
        let rogue = SignedRoster::sign(third, guard.operator_key.as_ref().unwrap(), None).unwrap();
        guard.store.apply_roster(rogue).unwrap();
        assert!(!guard.store.is_listed(&guest.key_id()));
        assert_eq!(guard.store.proof_chain().len(), 2);
        node.persist_locked(&guard).unwrap();
    }
    node.shutdown().await;
    let node = start(Kernel::new(), "keeper", Some(dir));
    assert!(!node.state.lock().unwrap().store.is_listed(&guest.key_id()));
    assert!(
        !node
            .current_runtime()
            .store_snapshot_members()
            .contains(&guest.key_id())
    );
    node.shutdown().await;
}

async fn join_pair(keeper: &CertmeshNode, member: &CertmeshNode) {
    keeper.found_space(create()).unwrap();
    let invite = keeper.open_invite(vec![]).unwrap();
    let joined = member
        .join_and_knock(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .unwrap();
    keeper
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![joined.request.request_id],
        })
        .unwrap();
    assert_eq!(
        member.sync_with_peer(keeper.peer_addr()).await.unwrap(),
        DialOutcome::Joined
    );
}

#[tokio::test]
async fn reconnect_adopts_renames_missed_offline_before_publishing_the_new_name() {
    let (_tmp, dir) = temp();
    let keeper = start(Kernel::new(), "keeper", None);
    let member = start(Kernel::new(), "member", Some(dir.clone()));
    join_pair(&keeper, &member).await;
    let id = member.local_key_id();
    member.shutdown().await;
    drop(member);
    for name in ["intermediate", "renamed"] {
        keeper
            .rename_member(RenameMemberRequest {
                machine_key_id: id.0.clone(),
                new_name: name.into(),
            })
            .unwrap();
    }
    let returned = start(Kernel::new(), "member", Some(dir));
    assert_eq!(returned.local_key_id(), id);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if returned.local_name() == "renamed"
                && returned.link_state(&keeper.local_key_id()) == Some(LinkState::Joined)
            {
                break;
            }
            let _ = returned.sync_with_peer(keeper.peer_addr()).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("reconnected member must adopt the latest signed roster");
    assert_eq!(
        returned.runtime.proof_chain().last().unwrap().hash,
        keeper.runtime.proof_chain().last().unwrap().hash
    );
    assert!(returned.space_summary().unwrap().freshness.allows_traffic());
    returned.shutdown().await;
    keeper.shutdown().await;
}

#[tokio::test]
async fn stamps_keep_real_links_fresh_across_a_day_and_expire_after_keeper_loss() {
    let clock = ManualClock::new(1_800_000_000_000);
    let (_tmp, dir) = temp();
    let keeper = start(Kernel::with_clock(clock.clone()), "keeper", None);
    let member = start(
        Kernel::with_clock(clock.clone()),
        "member",
        Some(dir.clone()),
    );
    join_pair(&keeper, &member).await;
    let step = Duration::from_secs(8 * 3600);
    for _ in 0..4 {
        clock.advance_ms(step.as_millis() as u64);
        // Advance the roster clock only. Jumping socket time eight hours
        // would also simulate a dead peer. Exercise the real scheduled action
        // and test the timer itself independently below.
        assert_eq!(keeper.current_runtime().renew_if_due().unwrap(), Some(step));
        // Loopback I/O is scheduled by the OS, independently of the
        // simulated clock. Allow the real socket to deliver each renewal.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if member
                .state
                .lock()
                .unwrap()
                .store
                .stamps()
                .any(|s| s.stamped_at_ms == clock.now_ms())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            member
                .state
                .lock()
                .unwrap()
                .store
                .stamps()
                .any(|s| s.stamped_at_ms == clock.now_ms()),
            "missing stamp at {}",
            clock.now_ms()
        );
        assert_eq!(
            member.link_state(&keeper.local_key_id()),
            Some(LinkState::Joined)
        );
        for node in [&keeper, &member] {
            assert!(
                node.current_runtime()
                    .route_state(|store, _| store.freshness(clock.now_ms()))
                    .is_some_and(|f| matches!(f, Freshness::Fresh { .. }))
            );
        }
    }
    keeper.shutdown().await;
    member.shutdown().await;
    let restarted = start(Kernel::with_clock(clock.clone()), "member", Some(dir));
    {
        let guard = restarted.state.lock().unwrap();
        assert!(matches!(
            guard.store.freshness(clock.now_ms()),
            Some(Freshness::Fresh { .. })
        ));
        clock.advance_ms(86_400_001);
        assert!(matches!(
            guard.store.node_state(clock.now_ms(), &guard.links),
            koi_roster::NodeState::CutOff { .. }
        ));
    }
    assert!(
        !restarted
            .space_summary()
            .expect("listed")
            .freshness
            .allows_traffic()
    );
    assert!(
        restarted
            .current_runtime()
            .route_state(|_, _| Some(()))
            .is_none()
    );
    restarted.shutdown().await;
}

#[tokio::test]
async fn no_keeper_route_is_unbounded_but_still_requires_membership() {
    let node = start(Kernel::new(), "keeper", None);
    node.found_space(create()).unwrap();
    let signed = {
        let guard = node.state.lock().unwrap();
        let first = guard.store.current().unwrap();
        let mut body = first.body.clone();
        body.number += 1;
        body.prev_hash = Some(first.hash.clone());
        body.members[0].duties.clear();
        SignedRoster::sign(body, guard.operator_key.as_ref().unwrap(), None).unwrap()
    };
    node.current_runtime().apply_local_roster(signed).unwrap();
    assert_eq!(
        node.current_runtime()
            .route_state(|store, _| store.freshness(node.kernel.now_ms())),
        Some(Freshness::Unbounded)
    );
    node.shutdown().await;
}

#[tokio::test]
async fn invite_evidence_expires_even_while_queued() {
    let clock = ManualClock::new(1_800_000_000_000);
    let node = start(Kernel::with_clock(clock.clone()), "keeper", None);
    node.found_space(create()).unwrap();
    let invite = JoinString::decode(&node.open_invite(vec![]).unwrap().join_string).unwrap();
    let req = JoinRequest::create(
        &invite.pin,
        "other".into(),
        &KeyPair::generate().unwrap(),
        None,
        clock.now_ms(),
        invite.invite.as_ref(),
    )
    .unwrap();
    let id = req.request_id.clone();
    node.ingest_tcp_knocks_locked(
        &mut node.state.lock().unwrap(),
        &invite.pin,
        vec![req],
        clock.now_ms(),
    )
    .unwrap();
    clock.advance_ms(15 * 60_000);
    assert!(
        node.admit_batch(AdmitBatchRequest {
            request_ids: vec![id]
        })
        .is_err()
    );
    assert_eq!(node.current_runtime().store_snapshot_members().len(), 1);
    node.shutdown().await;
}

#[tokio::test]
async fn verification_requires_explicit_confirmation_and_supplied_words() {
    let node = start(Kernel::new(), "keeper", None);
    assert!(node.found_with_confirmation(create(), true).is_err());
    let words = koi_roster::RecoverySheet::generate()
        .words()
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    let req = FoundSpaceRequest {
        recovery_words: Some(words.clone()),
        ..create()
    };
    let response = node.found_with_confirmation(req, true).unwrap();
    assert_eq!(response.recovery_words, words);
    {
        let guard = node.state.lock().unwrap();
        assert!(
            !guard
                .store
                .attention(node.kernel.now_ms(), &guard.links)
                .contains(&AttentionItem::RecoverySheetUnverified)
        );
    }
    node.shutdown().await;
}

#[tokio::test]
async fn failed_incoming_transfer_preserves_previous_state() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    node.found_space(create()).unwrap();
    let (peer, id) = knock(&node, "delegator");
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    node.set_member_keeper_duty(&peer.0, true).unwrap();
    let authorization = {
        let mut guard = node.state.lock().unwrap();
        let op = guard.operator_key.take().unwrap();
        let message = format!(
            "{}:{}:{}",
            guard.store.current().unwrap().hash,
            peer.0,
            guard.machine_key.key_id().0
        );
        op.sign_with_label(b"koi-certmesh/operator-prepare/v1\0", message.as_bytes())
            .unwrap()
    };
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    std::fs::rename(&path, dir.path("test-backup")).unwrap();
    std::fs::create_dir(path).unwrap();
    assert!(
        node.stage_operator(&peer, Some(authorization), None)
            .is_err()
    );
    assert!(node.state.lock().unwrap().staged_operator.is_none());
    assert!(!node.governance_status().has_operator_key);
    assert!(node.governance_status().delegated_from.is_none());
    node.shutdown().await;
}

#[tokio::test]
async fn invalid_reclaim_proposal_cannot_delete_the_only_operator_key() {
    let node = start(Kernel::new(), "delegate", None);
    node.found_space(create()).unwrap();
    let (peer, id) = knock(&node, "delegator");
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    node.set_member_keeper_duty(&peer.0, true).unwrap();
    node.state.lock().unwrap().delegated_from = Some(peer.0.clone());
    let proposal = test_proposal(&node);
    assert!(node.commit_handover(&peer, proposal, None).is_err());
    assert!(node.governance_status().has_operator_key);
    assert_eq!(node.governance_status().delegated_from, Some(peer.0));
    node.shutdown().await;
}

#[tokio::test]
async fn failed_reclaim_save_preserves_holder_and_allows_retry_over_tcp() {
    let (_tmp, dir) = temp();
    let requester = start(Kernel::new(), "requester", Some(dir.clone()));
    let holder = start(Kernel::new(), "holder", None);
    holder.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });
    requester.found_space(create()).unwrap();
    requester
        .invite_and_admit_fleet(vec![holder.peer_addr()], vec![])
        .await
        .unwrap();
    requester
        .delegate_operator(&holder.local_key_id().0, Some(holder.peer_addr()))
        .await
        .unwrap();
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    std::fs::rename(&path, dir.path("test-backup")).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(requester.reclaim_operator(None).await.is_err());
    assert!(!requester.governance_status().has_operator_key);
    assert!(holder.governance_status().has_operator_key);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(dir.path("test-backup"), path).unwrap();
    assert!(
        requester
            .reclaim_operator(None)
            .await
            .unwrap()
            .has_operator_key
    );
    assert!(!holder.governance_status().has_operator_key);
    requester.shutdown().await;
    holder.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn keeper_task_schedules_every_third_window_without_roster_edits() {
    let clock = ManualClock::new(1_800_000_000_000);
    let node = start(Kernel::with_clock(clock.clone()), "keeper", None);
    node.found_space(create()).unwrap();
    tokio::task::yield_now().await;
    let interval = Duration::from_secs(8 * 3600);
    for _ in 0..4 {
        clock.advance_ms(interval.as_millis() as u64);
        tokio::time::advance(interval).await;
        // Blocking-pool completion has a real scheduler, independent of Tokio time.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if node
                .state
                .lock()
                .unwrap()
                .store
                .stamps()
                .any(|s| s.stamped_at_ms == clock.now_ms())
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        let guard = node.state.lock().unwrap();
        assert_eq!(
            guard.store.stamps().next().map(|s| s.stamped_at_ms),
            Some(clock.now_ms())
        );
        assert_eq!(guard.store.current().unwrap().body.number, 1);
    }
    node.shutdown().await;
}

#[tokio::test]
async fn pending_knocks_keep_only_the_latest_sixty_four_of_one_hundred() {
    let node = start(Kernel::new(), "keeper", None);
    node.found_space(create()).unwrap();
    let ids: Vec<_> = (0..100)
        .map(|i| knock(&node, &format!("guest-{i}")).1)
        .collect();
    {
        let state = node.state.lock().unwrap();
        assert_eq!(state.pending_knocks.len(), 64);
        assert!(
            ids[36..]
                .iter()
                .all(|id| state.pending_knocks.contains_key(id))
        );
    }
    node.shutdown().await;
}

mod reconnect;

fn test_proposal(node: &CertmeshNode) -> Handover {
    let key = KeyPair::generate().unwrap();
    Handover {
        base: node
            .state
            .lock()
            .unwrap()
            .store
            .current()
            .unwrap()
            .hash
            .clone(),
        signed_at_ms: 0,
        public_key: key.public_key().clone(),
        signature: key.sign_with_label(b"test", b"bad").unwrap(),
    }
}
mod state_machines;

#[tokio::test]
async fn independent_journal_writers_and_missing_provisioned_state_fail_closed() {
    let (_tmp, dir) = temp();
    let first = start(Kernel::new(), "node", Some(dir.clone()));
    let stale = start(Kernel::new(), "node", Some(dir.clone()));
    first.trust_network_fingerprint("first".into()).unwrap();
    assert!(stale.trust_network_fingerprint("stale".into()).is_err());
    assert!(stale.trusted_networks().is_empty());
    first.shutdown().await;
    stale.shutdown().await;
    let restored = start(Kernel::new(), "node", Some(dir.clone()));
    assert_eq!(restored.trusted_networks(), ["first"]);
    restored.shutdown().await;
    std::fs::remove_file(dir.path(CERTMESH_JOURNAL_FILE)).unwrap();
    assert!(CertmeshNode::check_unsealed(&dir).is_err());
}
