use super::*;
use std::fs;
include!("../../../../tests/support/authenticator.rs");

fn permit(node: &CertmeshNode, change: &Change, otp: String) -> Approval {
    let p = node.preview_approval(change).unwrap();
    Approval {
        otp: Some(zeroize::Zeroizing::new(otp)),
        roster_hash: Some(p.roster_hash),
        proposal_hash: Some(p.proposal_hash),
    }
}

#[tokio::test]
async fn totp_binds_change_rollback_and_restart() {
    let clock = ManualClock::new(1_800_000_000_000);
    let (tmp, dir) = temp();
    let node = start(
        Kernel::with_clock(clock.clone()),
        "keeper",
        Some(dir.clone()),
    );
    let found = node.found_space(create()).unwrap();
    assert!(!node.governance_status().totp_enabled);
    let (secret, _) = node.begin_totp().unwrap();
    let first = code(&secret, clock.now_ms());
    node.confirm_totp(&first).unwrap();
    assert!(node.begin_totp().is_err());
    let (peer, id) = knock(&node, "peer");
    let req = AdmitBatchRequest {
        request_ids: vec![id],
    };
    let change = Change::Admit(req.clone());
    let path = dir.path(CERTMESH_JOURNAL_FILE);
    let before = fs::read(&path).unwrap();
    assert!(node.admit_batch(req.clone()).is_err());
    assert!(
        node.admit_batch_approved(req.clone(), permit(&node, &change, first))
            .is_err()
    );
    clock.advance_ms(30_000);
    let otp = code(&secret, clock.now_ms());
    let mut wrong = permit(&node, &change, otp.clone());
    wrong.roster_hash = None;
    assert!(node.admit_batch_approved(req.clone(), wrong).is_err());
    let mut wrong = permit(&node, &change, otp.clone());
    wrong.proposal_hash = Some("0".repeat(64));
    assert!(node.admit_batch_approved(req.clone(), wrong).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    let saved = tmp.path().join("saved");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        node.admit_batch_approved(req.clone(), permit(&node, &change, otp.clone()))
            .is_err()
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(saved, &path).unwrap();
    assert_eq!(node.state.lock().unwrap().store.active_members().len(), 1);
    node.admit_batch_approved(req, permit(&node, &change, otp.clone()))
        .unwrap();
    node.shutdown().await;
    let node = start(Kernel::with_clock(clock.clone()), "keeper", Some(dir));
    assert!(node.governance_status().totp_enabled);
    let before = fs::read(&path).unwrap();
    let remove = RemoveMemberRequest {
        machine_key_id: peer.0.clone(),
    };
    assert!(
        node.remove_member_approved(
            remove.clone(),
            permit(&node, &Change::Remove(remove.clone()), otp.clone())
        )
        .is_err()
    );
    assert!(node.disable_totp(&otp).is_err());
    assert!(node.remove_member(remove.clone()).is_err());
    assert!(node.set_member_keeper_duty(&peer.0, true).is_err());
    assert!(matches!(
        node.delegate_operator(&peer.0, None).await,
        Err(CertmeshError::ApprovalRequired)
    ));
    assert!(
        node.rename_member(RenameMemberRequest {
            machine_key_id: peer.0.clone(),
            new_name: "other".into()
        })
        .is_err()
    );
    assert_eq!(fs::read(path).unwrap(), before);
    assert!(
        node.handle_incoming_rename_request(peer.clone(), "other".into())
            .pending
    );
    assert!(node.approve_pending_rename(&peer.0).is_err());
    clock.advance_ms(30_000);
    let otp = code(&secret, clock.now_ms());
    let wrong = permit(&node, &Change::Remove(remove.clone()), otp.clone());
    assert!(node.duties_approved(&peer.0, true, wrong).is_err());
    node.duties_approved(
        &peer.0,
        true,
        permit(
            &node,
            &Change::Duties {
                machine_key_id: peer.0.clone(),
                keeper: true,
            },
            otp,
        ),
    )
    .unwrap();
    node.state.lock().unwrap().delegated_from = Some(peer.0.clone());
    assert!(matches!(
        node.commit_handover(&peer, test_proposal(&node), None),
        Err(CertmeshError::ApprovalRequired)
    ));
    node.recover_space(RecoverSpaceRequest {
        rotate_recovery: false,
        recovery_input: found.recovery_words.join(" "),
        passphrase: None,
        restore_removed_keys: vec![],
    })
    .unwrap();
    assert!(!node.governance_status().totp_enabled);
    node.remove_member(remove).unwrap();
    node.shutdown().await;
}

#[tokio::test]
async fn totp_expiry_and_failed_guesses() {
    let clock = ManualClock::new(1_800_000_000_000);
    let (_tmp, dir) = temp();
    let node = start(Kernel::with_clock(clock.clone()), "keeper", Some(dir));
    node.found_space(create()).unwrap();
    let (secret, _) = node.begin_totp().unwrap();
    clock.advance_ms(300_000);
    assert!(node.confirm_totp(&code(&secret, clock.now_ms())).is_err());
    let (secret, _) = node.begin_totp().unwrap();
    for _ in 0..5 {
        assert!(node.confirm_totp("invalid").is_err())
    }
    assert!(node.confirm_totp(&code(&secret, clock.now_ms())).is_err());
    clock.advance_ms(60_000);
    node.confirm_totp(&code(&secret, clock.now_ms())).unwrap();
    node.shutdown().await;
}
