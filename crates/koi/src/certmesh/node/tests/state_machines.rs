use super::*;

fn relaxed() -> OnboardingPolicy {
    OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    }
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn interrupted_delegation_leaves_one_operator_key_holder() {
    let (_tmp, dir) = temp();
    let a = start(Kernel::new(), "a", Some(dir.clone()));
    let b = start(Kernel::new(), "b", None);
    b.set_onboarding_policy(relaxed());
    a.found_space(create()).unwrap();
    a.invite_and_admit_fleet(vec![b.peer_addr()], vec![])
        .await
        .unwrap();
    let b_key = b.local_key_id().0;
    a.set_member_keeper_duty(&b_key, true).unwrap();
    until("b to learn its keeper duty", || {
        b.governance_status().is_keeper
    })
    .await;

    // The source can no longer save: same injection as
    // `failed_incoming_transfer_preserves_previous_state`.
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    std::fs::rename(&path, dir.path("test-backup")).unwrap();
    std::fs::create_dir(&path).unwrap();

    let outcome = a.delegate_operator(&b_key, Some(b.peer_addr())).await;
    assert!(outcome.is_err(), "the source could not record the release");

    let (on_a, on_b) = (a.governance_status(), b.governance_status());
    let holders = [on_a.has_operator_key, on_b.has_operator_key];
    assert_eq!(
        holders.iter().filter(|held| **held).count(),
        1,
        "operator key held on a={} b={}; a.delegated_to={:?} b.delegated_from={:?}",
        on_a.has_operator_key,
        on_b.has_operator_key,
        on_a.delegated_to,
        on_b.delegated_from,
    );
    assert!(b.state.lock().unwrap().staged_operator.is_some());
    let old = a.state.lock().unwrap().operator_key.clone().unwrap();
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(dir.path("test-backup"), &path).unwrap();
    a.delegate_operator(&b_key, Some(b.peer_addr()))
        .await
        .unwrap();
    assert!(!a.governance_status().has_operator_key);
    assert!(b.governance_status().has_operator_key);
    a.shutdown().await;
    drop(a);
    let a = start(Kernel::new(), "a", Some(dir));
    assert!(!a.governance_status().has_operator_key);
    let mut store = a.state.lock().unwrap().store.clone();
    let active = store.current().unwrap();
    let mut body = active.body.clone();
    body.prev_hash = Some(active.hash.clone());
    body.number += 1;
    assert!(
        store
            .apply_roster(SignedRoster::sign(body, &old, None).unwrap())
            .is_err()
    );
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn boot_with_clock_behind_a_journaled_stamp_still_starts() {
    const T0: u64 = 1_800_000_000_000;
    const EIGHT_HOURS: u64 = 8 * 3600 * 1000;
    let clock = ManualClock::new(T0);
    let (_tmp, dir) = temp();
    let node = start(
        Kernel::with_clock(clock.clone()),
        "keeper",
        Some(dir.clone()),
    );
    node.found_space(create()).unwrap();
    clock.advance_ms(EIGHT_HOURS);
    node.current_runtime().renew_if_due().unwrap();
    assert!(
        node.state.lock().unwrap().store.stamps().count() > 0,
        "precondition: the keeper journaled a stamp"
    );
    node.shutdown().await;

    // Power loss on a board without a battery clock: time restarts one hour
    // before the stamp (tolerance is five minutes).
    let earlier = ManualClock::new(T0 + EIGHT_HOURS - 3600 * 1000);
    match CertmeshNode::start(
        loopback_ephemeral(),
        "keeper",
        Kernel::with_clock(earlier),
        Some(dir),
    ) {
        Ok(node) => {
            {
                let guard = node.state.lock().unwrap();
                assert_eq!(
                    guard.store.node_state(node.kernel.now_ms(), &guard.links),
                    koi_roster::NodeState::CutOff {
                        reason: koi_roster::CutOffReason::ClockSkew
                    }
                );
            }
            node.shutdown().await;
        }
        Err(err) => panic!("daemon cannot start: {err}"),
    }
}

#[tokio::test]
async fn recovery_outranks_any_roster_an_operator_key_signed() {
    let node = start(Kernel::new(), "keeper", None);
    let found = node.found_space(create()).unwrap();
    {
        let mut guard = node.state.lock().unwrap();
        let first = guard.store.current().unwrap().clone();
        let mut body = first.body.clone();
        body.number = first.body.number + koi_roster::roster::MAX_NUMBER_STEP;
        body.prev_hash = Some(first.hash);
        let top = SignedRoster::sign(body, guard.operator_key.as_ref().unwrap(), None).unwrap();
        guard.store.apply_roster(top).unwrap();
    }
    let recovered = node.recover_space(RecoverSpaceRequest {
        rotate_recovery: false,
        recovery_input: found.recovery_words.join(" "),
        passphrase: None,
        restore_removed_keys: vec![],
    });
    assert!(
        recovered.is_ok(),
        "recovery refused: {}",
        recovered.err().map(|e| e.to_string()).unwrap_or_default()
    );
    node.shutdown().await;
}

#[tokio::test]
async fn an_adopted_roster_fits_in_one_link_frame() {
    let node = start(Kernel::new(), "keeper", None);
    let found = node.found_space(create()).unwrap();
    for _ in 0..2 {
        node.recover_space(RecoverSpaceRequest {
            rotate_recovery: false,
            recovery_input: found.recovery_words.join(" "),
            passphrase: None,
            restore_removed_keys: vec![],
        })
        .unwrap();
    }
    let mut sizes = Vec::new();
    for members in [40usize, 80, 256] {
        let mut guard = node.state.lock().unwrap();
        let current = guard.store.current().unwrap().clone();
        let mut body = current.body.clone();
        body.number += 1;
        body.prev_hash = Some(current.hash);
        while body.members.len() < members {
            let key = KeyPair::generate().unwrap();
            body.members.push(MemberEntry {
                key_id: key.key_id(),
                public_key: key.public_key().clone(),
                name: format!("m{}", body.members.len()),
                duties: vec![],
                tags: Vec::new(),
                evidence: AdmissionEvidence::Invite,
                admitted_at_ms: node.kernel.now_ms(),
            });
        }
        let next = SignedRoster::sign(body, guard.operator_key.as_ref().unwrap(), None).unwrap();
        guard.store.apply_roster(next).unwrap();
        let frame = crate::certmesh::transport::WireFrame::LinkRoster {
            chain: guard.store.proof_chain(),
        };
        sizes.push((members, serde_json::to_vec(&frame).unwrap().len()));
    }
    let chain = node.current_runtime().proof_chain();
    let mut cold = MeshStore::asking(node.local_key_id(), SpacePin(chain[0].hash.clone()), None);
    let frame = crate::certmesh::transport::WireFrame::LinkRoster { chain };
    let decoded = crate::certmesh::transport::test_transfer(&frame).await;
    let crate::certmesh::transport::WireFrame::LinkRoster { chain } = decoded else {
        panic!("expected proof")
    };
    cold.apply_proof(&chain).unwrap();
    assert_eq!(cold.current().unwrap().body.members.len(), 256);
    assert_eq!(cold.current().unwrap().body.epoch, 2);
    // `MAX_PROOF_BYTES` in certmesh/transport/mod.rs.
    let limit = crate::certmesh::transport::MAX_PROOF_BYTES;
    assert!(
        sizes.iter().all(|(_, bytes)| *bytes <= limit),
        "(members, frame bytes) = {sizes:?}, limit = {limit}"
    );
    node.shutdown().await;
}

#[tokio::test]
async fn a_silent_peer_does_not_make_this_machine_cut_off() {
    let node = start(Kernel::new(), "keeper", None);
    node.found_space(create()).unwrap();
    let (peer, id) = knock(&node, "sleeper");
    node.admit_batch(AdmitBatchRequest {
        request_ids: vec![id],
    })
    .unwrap();
    let state = {
        let mut guard = node.state.lock().unwrap();
        let conn = koi_roster::ConnId(1);
        guard.links.apply(
            &peer,
            LinkEvent::BecameLink {
                conn,
                address: koi_roster::PeerAddress("192.0.2.7:5642".into()),
            },
        );
        // What `run_live_link` reports after 90 s without a frame.
        guard
            .links
            .apply(&peer, LinkEvent::ConnectionEnded { conn });
        guard.links.apply(&peer, LinkEvent::CallNoAnswer);
        guard.store.node_state(node.kernel.now_ms(), &guard.links)
    };
    assert_eq!(state, koi_roster::NodeState::Member);
    node.shutdown().await;
}

#[tokio::test]
async fn rotating_recovery_retires_the_previous_sheet_on_peers_and_restart() {
    let (_tmp, dir) = temp();
    let node = start(Kernel::new(), "keeper", Some(dir.clone()));
    let found = node.found_space(create()).unwrap();
    let old = found.recovery_words.join(" ");
    let request = |words: String, rotate_recovery| RecoverSpaceRequest {
        recovery_input: words,
        passphrase: None,
        restore_removed_keys: vec![],
        rotate_recovery,
    };
    let mut peer = node.state.lock().unwrap().store.clone();
    let replacement = node
        .recover_space(request(old.clone(), true))
        .unwrap()
        .recovery_words
        .unwrap();
    assert_eq!(replacement.len(), 24);
    peer.apply_proof(&node.current_runtime().proof_chain())
        .unwrap();
    assert_eq!(
        peer.checkpoint(),
        Some(peer.current().unwrap().hash.as_str())
    );
    node.shutdown().await;
    let restored = start(Kernel::new(), "keeper", Some(dir));
    assert_eq!(
        restored.state.lock().unwrap().store.checkpoint(),
        peer.checkpoint()
    );
    assert!(restored.recover_space(request(old, false)).is_err());
    assert!(
        restored
            .recover_space(request(replacement.join(" "), false))
            .unwrap()
            .recovery_words
            .is_none()
    );
    restored.shutdown().await;
}

#[tokio::test]
async fn leave_offline_refuses_while_operator_handover_is_staged() {
    let (_tmp_a, dir_a) = temp();
    let (_tmp_b, dir_b) = temp();
    let a = start(Kernel::new(), "a", Some(dir_a));
    let b = start(Kernel::new(), "b", Some(dir_b.clone()));
    b.set_onboarding_policy(relaxed());
    a.found_space(create()).unwrap();
    a.invite_and_admit_fleet(vec![b.peer_addr()], vec![])
        .await
        .unwrap();
    let b_key = b.local_key_id().0;
    a.set_member_keeper_duty(&b_key, true).unwrap();
    until("b to learn its keeper duty", || {
        b.governance_status().is_keeper
    })
    .await;

    // Stage an incoming handover on b without committing on a yet.
    let req = a
        .state
        .lock()
        .unwrap()
        .prepare_request(&MachineKeyId(b_key.clone()))
        .unwrap();
    let crate::certmesh::transport::WireFrame::OperatorPrepare {
        chain,
        authorization,
        web_root,
    } = req
    else {
        panic!("expected OperatorPrepare")
    };
    b.receive_prepare(&a.local_key_id(), &chain, authorization, web_root)
        .unwrap();
    assert!(b.state.lock().unwrap().staged_operator.is_some());
    b.shutdown().await;
    a.shutdown().await;

    assert!(
        CertmeshNode::leave_offline(&dir_b, true).is_err(),
        "leave_offline must refuse while a staged operator key is pending"
    );
    assert!(dir_b.path(CERTMESH_JOURNAL_FILE).exists());
}

#[test]
fn apply_roster_preflights_proof_chain_length_before_adopting() {
    let recovery = KeyPair::generate().unwrap();
    let operator = KeyPair::generate().unwrap();
    let machine = KeyPair::generate().unwrap();
    let genesis_body = koi_roster::RosterBody {
        space_name: "Lab".into(),
        suffix: "lab.internal".into(),
        mode: koi_roster::RosterMode::Automatic,
        epoch: 0,
        number: 1,
        prev_hash: None,
        recovery_key_id: recovery.key_id(),
        recovery_public_key: recovery.public_key().clone(),
        operator_key_id: operator.key_id(),
        operator_public_key: operator.public_key().clone(),
        web_root_sha256: None,
        stamp_window_secs: 86_400,
        members: vec![MemberEntry {
            key_id: machine.key_id(),
            public_key: machine.public_key().clone(),
            name: "keeper".into(),
            duties: vec![Duty::Keeper],
            tags: vec![],
            evidence: AdmissionEvidence::Recovery,
            admitted_at_ms: 1_000,
        }],
        removed_keys: vec![],
        restored_keys: vec![],
        signed_at_ms: 1_000,
    };
    let genesis = SignedRoster::sign(genesis_body, &recovery, None).unwrap();
    let mut store = MeshStore::asking(
        machine.key_id(),
        koi_roster::SpacePin(genesis.hash.clone()),
        None,
    );
    store.apply_roster(genesis).unwrap();

    for i in 1..koi_roster::roster::MAX_PROOF_FRAMES {
        let mut body = store.draft_epoch_start().unwrap();
        body.signed_at_ms = 1_000 + i as u64;
        let next = SignedRoster::sign(body, &recovery, None).unwrap();
        store.apply_roster(next).unwrap();
    }
    assert_eq!(
        store.proof_chain().len(),
        koi_roster::roster::MAX_PROOF_FRAMES
    );

    // One more epoch start would make proof_chain exceed MAX_PROOF_FRAMES.
    let mut overflow = store.draft_epoch_start().unwrap();
    overflow.signed_at_ms = 9_999;
    let overflow_signed = SignedRoster::sign(overflow, &recovery, None).unwrap();
    let err = store.apply_roster(overflow_signed).unwrap_err();
    assert!(matches!(
        err,
        koi_roster::RosterError::InvalidProofLength(_)
    ));
    assert_eq!(
        store.proof_chain().len(),
        koi_roster::roster::MAX_PROOF_FRAMES
    );
}
