use super::*;
use crate::join::{InviteSecret, JoinString};
use crate::link::{ConnId, LinkEvent, WaitPolicy};
use crate::words::{RecoverySheet, sample_check_indices};

struct TestSpace {
    sheet: RecoverySheet,
    recovery_key: KeyPair,
    operator_key: KeyPair,
    founder_key: KeyPair,
    keeper2_key: KeyPair,
    genesis: SignedRoster,
    pin: SpacePin,
}

fn found_test_space(now_ms: u64) -> TestSpace {
    let sheet = RecoverySheet::generate();
    let recovery_key = sheet.derive_recovery_key().expect("recovery");
    let operator_key = KeyPair::generate().expect("operator");
    let founder_key = KeyPair::generate().expect("founder");
    let keeper2_key = KeyPair::generate().expect("keeper2");

    let body = RosterBody {
        space_name: "homelab".into(),
        suffix: "home.internal".into(),
        mode: RosterMode::Automatic,
        epoch: 0,
        number: 1,
        prev_hash: None,
        web_root_sha256: None,
        recovery_key_id: recovery_key.key_id(),
        recovery_public_key: recovery_key.public_key().clone(),
        operator_key_id: operator_key.key_id(),
        operator_public_key: operator_key.public_key().clone(),
        members: vec![
            MemberEntry {
                key_id: founder_key.key_id(),
                public_key: founder_key.public_key().clone(),
                name: "alpha".into(),
                duties: vec![Duty::Keeper, Duty::GuestIssuer, Duty::LanNames],
                tags: Vec::new(),
                evidence: AdmissionEvidence::Recovery,
                admitted_at_ms: now_ms,
            },
            MemberEntry {
                key_id: keeper2_key.key_id(),
                public_key: keeper2_key.public_key().clone(),
                name: "beta".into(),
                duties: vec![Duty::Keeper],
                tags: Vec::new(),
                evidence: AdmissionEvidence::Invite,
                admitted_at_ms: now_ms,
            },
        ],
        removed_keys: vec![],
        restored_keys: vec![],
        stamp_window_secs: DEFAULT_STAMP_WINDOW_SECS,
        signed_at_ms: now_ms,
    };

    let genesis = SignedRoster::sign(body, &recovery_key, None).expect("sign genesis");
    let pin = SpacePin(genesis.hash.clone());
    TestSpace {
        sheet,
        recovery_key,
        operator_key,
        founder_key,
        keeper2_key,
        genesis,
        pin,
    }
}

#[test]
fn found_space_24_word_round_trip_and_3_word_spot_check() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), false)
            .expect("from_genesis");
    let links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());

    // Unverified sheet shows up in attention.
    assert!(
        store
            .attention(now, &links)
            .contains(&AttentionItem::RecoverySheetUnverified)
    );

    // 24-word recovery round-trip + 3-word spot check clears attention.
    let phrase = space.sheet.format_phrase();
    let parsed = RecoverySheet::parse(&phrase).expect("parse 24 words");
    assert_eq!(
        parsed.derive_recovery_key().expect("derive").key_id(),
        space.recovery_key.key_id()
    );
    let indices = sample_check_indices(&space.pin);
    let guesses = [
        parsed.words()[indices[0]],
        parsed.words()[indices[1]],
        parsed.words()[indices[2]],
    ];
    assert!(space.sheet.verify_sample(&indices, &guesses));
    store.confirm_recovery_sheet();
    assert!(
        !store
            .attention(now, &links)
            .contains(&AttentionItem::RecoverySheetUnverified)
    );
}

#[test]
fn admit_member_with_invite_mac_and_4_word_phrase_and_verify_pin() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");

    // Operator generates join string with invite secret.
    let invite = InviteSecret::generate();
    let join_token = JoinString::new(
        space.pin.clone(),
        None,
        vec![PeerAddress("10.0.0.10:5642".into())],
        Some(invite.clone()),
    )
    .expect("token")
    .encode()
    .expect("encode");

    // Joiner decodes join string, generates keypair, creates JoinRequest.
    let decoded = JoinString::decode(&join_token).expect("decode");
    let charlie_key = KeyPair::generate().expect("charlie");
    let req = JoinRequest::create(
        &decoded.pin,
        "charlie".into(),
        &charlie_key,
        Some(PeerAddress("10.0.0.30:5642".into())),
        now + 1_000,
        decoded.invite.as_ref(),
    )
    .expect("create request");

    // Operator verifies request signature, invite MAC, and 4-word phrase.
    assert!(
        req.verify_invite(&space.pin, &invite)
            .expect("verify invite")
    );
    let phrase = req.phrase().expect("4-word phrase");
    assert_eq!(phrase.len(), 4);

    // Wrong pin fails verification.
    let wrong_pin = SpacePin(crypto::hex_encode(&[0x99u8; 32]));
    assert_eq!(req.verify(&wrong_pin), Err(RosterError::HashMismatch));

    // Operator signs Roster #2 admitting charlie.
    let mut body2 = space.genesis.body.clone();
    body2.number = 2;
    body2.prev_hash = Some(space.genesis.hash.clone());
    body2.signed_at_ms = now + 2_000;
    body2.members.push(MemberEntry {
        key_id: charlie_key.key_id(),
        public_key: charlie_key.public_key().clone(),
        name: "charlie".into(),
        duties: vec![],
        tags: Vec::new(),
        evidence: AdmissionEvidence::Invite,
        admitted_at_ms: now + 2_000,
    });
    let roster2 = SignedRoster::sign(body2, &space.operator_key, None).expect("sign r2");
    assert!(matches!(
        store.apply_roster(roster2.clone()),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    assert!(store.is_listed(&charlie_key.key_id()));

    // Charlie starts Asking with pin and adopts proof chain -> becomes Member.
    let mut charlie_store = MeshStore::asking(charlie_key.key_id(), decoded.pin, None);
    let mut charlie_links = LinkTable::new(charlie_key.key_id(), WaitPolicy::default());
    assert_eq!(
        charlie_store.node_state(now + 2_000, &charlie_links),
        NodeState::Asking
    );
    charlie_store
        .apply_proof(&[space.genesis.clone(), roster2])
        .expect("charlie adopts proof");
    charlie_links.sync_roster(&charlie_store.active_member_keys());
    assert_eq!(
        charlie_store.node_state(now + 2_000, &charlie_links),
        NodeState::Member
    );
}

#[test]
fn removal_sticks_against_rogue_operator_and_recovery_restores_key() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");

    // Preview removing beta (keeper #2).
    let preview = store
        .preview_removal(&space.keeper2_key.key_id())
        .expect("preview");
    assert!(preview.will_leave_single_keeper);
    assert_eq!(preview.remaining_keepers, 1);

    // Operator removes beta in Roster #2.
    let mut body2 = space.genesis.body.clone();
    body2.number = 2;
    body2.prev_hash = Some(space.genesis.hash.clone());
    body2.signed_at_ms = now + 1_000;
    body2
        .members
        .retain(|m| m.key_id != space.keeper2_key.key_id());
    body2.removed_keys.push(space.keeper2_key.key_id());
    let roster2 = SignedRoster::sign(body2, &space.operator_key, None).expect("r2");
    store.apply_roster(roster2.clone()).expect("apply r2");
    assert!(!store.is_listed(&space.keeper2_key.key_id()));

    // Rogue operator tries to re-list beta in Roster #3 without recovery.
    let mut body3 = space.genesis.body.clone();
    body3.number = 3;
    body3.prev_hash = Some(roster2.hash.clone());
    body3.signed_at_ms = now + 2_000;
    let roster3 = SignedRoster::sign(body3, &space.operator_key, None).expect("r3");
    let outcome = store.apply_roster(roster3.clone()).expect("apply r3");
    assert_eq!(
        outcome,
        ApplyOutcome::Adopted {
            newly_removed: vec![],
            forgotten: vec![],
            refused_listed: vec![space.keeper2_key.key_id()],
        }
    );
    // Beta MUST remain refused!
    assert!(!store.is_listed(&space.keeper2_key.key_id()));

    // Attempting to restore within epoch is rejected.
    let mut bad_restore = space.genesis.body.clone();
    bad_restore.number = 4;
    bad_restore.prev_hash = Some(roster3.hash.clone());
    bad_restore.restored_keys.push(space.keeper2_key.key_id());
    let bad_r4 = SignedRoster::sign(bad_restore, &space.operator_key, None).expect("bad r4");
    assert_eq!(
        store.apply_roster(bad_r4),
        Err(RosterError::RestoreOutsideEpochStart)
    );

    // Epoch-starting recovery roster restores beta explicitly.
    let mut body_rec = space.genesis.body.clone();
    body_rec.epoch = 1;
    body_rec.number = 4;
    body_rec.prev_hash = Some(roster3.hash.clone());
    body_rec.restored_keys = vec![space.keeper2_key.key_id()];
    body_rec.signed_at_ms = now + 3_000;
    let rec_roster = SignedRoster::sign(body_rec, &space.recovery_key, None).expect("rec roster");
    store.apply_roster(rec_roster).expect("apply rec");
    assert!(store.is_listed(&space.keeper2_key.key_id()));
}

#[test]
fn recovery_rotation_sets_sticky_checkpoint_and_rejects_old_words() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");

    // Rotate to a new recovery sheet (Epoch 1).
    let new_sheet = RecoverySheet::generate();
    let new_rec = new_sheet.derive_recovery_key().expect("new rec");
    let new_op = KeyPair::generate().expect("new op");

    let mut body_rot = space.genesis.body.clone();
    body_rot.epoch = 1;
    body_rot.number = 2;
    body_rot.prev_hash = Some(space.genesis.hash.clone());
    body_rot.recovery_key_id = new_rec.key_id();
    body_rot.recovery_public_key = new_rec.public_key().clone();
    body_rot.operator_key_id = new_op.key_id();
    body_rot.operator_public_key = new_op.public_key().clone();
    body_rot.signed_at_ms = now + 5_000;

    // Missing new_recovery_signature must fail.
    let missing_sig =
        SignedRoster::sign(body_rot.clone(), &space.recovery_key, None).expect("missing");
    assert_eq!(
        store.apply_roster(missing_sig),
        Err(RosterError::MissingNewRecoverySignature)
    );

    let valid_rot = SignedRoster::sign(body_rot, &space.recovery_key, Some(&new_rec)).expect("rot");
    store.apply_roster(valid_rot.clone()).expect("apply rot");
    assert_eq!(store.checkpoint(), Some(valid_rot.hash.as_str()));

    let mut forged_body = valid_rot.body.clone();
    forged_body.epoch += 1;
    forged_body.number += 1;
    forged_body.prev_hash = Some(valid_rot.hash.clone());
    let mut forged = SignedRoster::sign(forged_body, &new_op, None).unwrap();
    forged.signer_key_id = space.recovery_key.key_id();
    assert!(store.apply_roster(forged.clone()).is_err());
    assert!(!store.retired_recovery_seen);
    forged.body.epoch -= 1;
    let mut same_epoch = SignedRoster::sign(forged.body, &new_op, None).unwrap();
    same_epoch.signer_key_id = space.recovery_key.key_id();
    assert!(store.apply_roster(same_epoch).is_err());
    assert!(!store.retired_recovery_seen);

    let mut committed = store.clone();
    // Rival roster signed by the OLD recovery key (direct epoch 2) is rejected.
    let mut rival_body = valid_rot.body.clone();
    rival_body.epoch = 2;
    rival_body.number = 999;
    rival_body.prev_hash = Some(space.genesis.hash.clone());
    let rival_direct = SignedRoster::sign(rival_body, &space.recovery_key, None).expect("rival");
    assert_eq!(
        store.apply_roster(rival_direct),
        Err(RosterError::RetiredRecoveryKey)
    );

    // Rival full proof chain from genesis signed by the OLD recovery key (higher epoch!)
    // is also rejected because it does not pass through the sticky checkpoint.
    let mut rival_ep1 = space.genesis.body.clone();
    rival_ep1.epoch = 1;
    rival_ep1.number = 10;
    rival_ep1.prev_hash = Some(space.genesis.hash.clone());
    let rival_ep1_signed =
        SignedRoster::sign(rival_ep1, &space.recovery_key, None).expect("rival ep1");

    let mut rival_ep2 = rival_ep1_signed.body.clone();
    rival_ep2.epoch = 2;
    rival_ep2.number = 20;
    rival_ep2.prev_hash = Some(rival_ep1_signed.hash.clone());
    let rival_ep2_signed =
        SignedRoster::sign(rival_ep2, &space.recovery_key, None).expect("rival ep2");

    assert_eq!(
        store.apply_proof(&[space.genesis, rival_ep1_signed, rival_ep2_signed]),
        Err(RosterError::RetiredRecoveryKey)
    );

    let prior = committed.proof_chain();
    assert!(committed.retain_warnings(&store));
    assert!(!committed.retain_warnings(&store));
    assert_eq!(committed.proof_chain(), prior);
    assert!(committed.memory().retired_recovery_seen);
    let links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());
    assert!(
        committed
            .attention(now + 5_000, &links)
            .contains(&AttentionItem::RetiredRecoveryAttempted)
    );
}

#[test]
fn keeper_stamp_freshness_and_expiry_with_injected_now_ms() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");
    let mut links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());
    links.sync_roster(&store.active_member_keys());
    links.apply(
        &space.keeper2_key.key_id(),
        LinkEvent::BecameLink {
            conn: ConnId(1),
            address: PeerAddress("10.0.0.2:5642".into()),
        },
    );

    let window_ms = u64::from(DEFAULT_STAMP_WINDOW_SECS) * 1_000;
    assert_eq!(store.node_state(now + window_ms, &links), NodeState::Member);

    // 1ms past window -> Stale and CutOff.
    let expired_now = now + window_ms + 1;
    assert!(matches!(
        store.freshness(expired_now),
        Some(Freshness::Stale { .. })
    ));
    assert!(matches!(
        store.node_state(expired_now, &links),
        NodeState::CutOff {
            reason: CutOffReason::RosterStale { .. }
        }
    ));

    // Non-keeper cannot stamp.
    let stranger = KeyPair::generate().expect("stranger");
    let bad_stamp = SignedStamp::sign(
        space.genesis.hash.clone(),
        &stranger,
        now + window_ms - 1_000,
    )
    .expect("bad stamp");
    assert_eq!(
        store.apply_stamp_at(bad_stamp, expired_now),
        Err(RosterError::NotAKeeper)
    );

    // Keeper2 stamps at `now + window_ms - 1_000`, extending freshness!
    let stamp_time = now + window_ms - 1_000;
    let good_stamp = SignedStamp::sign(space.genesis.hash.clone(), &space.keeper2_key, stamp_time)
        .expect("good stamp");
    store
        .apply_stamp_at(good_stamp, expired_now)
        .expect("apply stamp");
    assert_eq!(store.node_state(expired_now, &links), NodeState::Member);
    assert!(matches!(
        store.freshness(stamp_time + window_ms + 1),
        Some(Freshness::Stale { .. })
    ));
}

#[test]
fn future_stamp_cannot_shadow_a_current_stamp() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), false).unwrap();
    let stamp = |at| SignedStamp::sign(space.genesis.hash.clone(), &space.keeper2_key, at).unwrap();
    assert_eq!(
        store.apply_stamp_at(stamp(u64::MAX), now),
        Err(RosterError::StampInFuture)
    );
    assert!(store.stamps.is_empty());
    assert!(store.apply_stamp_at(stamp(now), now).unwrap());
    assert!(!store.apply_stamp_at(stamp(now), now).unwrap());
    assert!(
        store
            .apply_stamp_at(stamp(now + CLOCK_TOLERANCE_MS), now)
            .unwrap()
    );
    let mut restored = MeshStore::asking(
        space.founder_key.key_id(),
        store.pin().unwrap().clone(),
        None,
    );
    restored.apply_proof(&store.proof_chain()).unwrap();
    let mut broken = store.memory();
    broken.stamps[0].stamped_at_ms = now;
    assert!(restored.restore_memory(broken, now).is_err());
    assert!(restored.stamps.is_empty());
    restored.restore_memory(store.memory(), now).unwrap();
    assert_eq!(store.stamps, restored.stamps);
    assert!(!restored.recovery_sheet_verified);
}

#[test]
fn roster_input_bounds() {
    let space = found_test_space(0);
    let check = |mutate: fn(&mut RosterBody)| {
        let mut body = space.genesis.body.clone();
        mutate(&mut body);
        assert!(body.validate().is_err());
    };
    let mut large = space.genesis.body.clone();
    large
        .members
        .resize(MAX_MEMBERS + 1, large.members[0].clone());
    assert!(
        matches!(large.validate(), Err(RosterError::InvalidRoster(reason)) if reason.contains("size limit"))
    );
    check(|b| b.prev_hash = Some("z".repeat(64)));
    check(|b| b.web_root_sha256 = Some("x".repeat(64)));
    check(|b| b.prev_hash = Some("ab".into()));
    check(|b| b.members[0].duties = vec![Duty::Keeper; 2]);
    check(|b| b.members[0].name = "a".repeat(256));
    check(|b| b.space_name = "a".repeat(256));
    check(|b| b.suffix = "a".repeat(254));
    check(|b| b.removed_keys.push(MachineKeyId("f".repeat(65))));
}

#[test]
fn canonical_body_bytes_verification_rejects_tampered_body() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut tampered = space.genesis.clone();
    tampered.body.space_name = "evil-mesh".into();
    assert_eq!(
        tampered.verify_self_integrity(),
        Err(RosterError::BodyBytesMismatch)
    );
}

#[test]
fn total_order_tie_breaks_by_lowest_hash_and_never_moves_backwards() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);

    let mut b_a = space.genesis.body.clone();
    b_a.number = 2;
    b_a.prev_hash = Some(space.genesis.hash.clone());
    b_a.signed_at_ms = now + 1_000;
    let r_a = SignedRoster::sign(b_a, &space.operator_key, None).expect("r_a");

    let mut b_b = space.genesis.body.clone();
    b_b.number = 2;
    b_b.prev_hash = Some(space.genesis.hash.clone());
    b_b.signed_at_ms = now + 2_000;
    let r_b = SignedRoster::sign(b_b, &space.operator_key, None).expect("r_b");

    let (low, high) = if r_a.hash < r_b.hash {
        (r_a, r_b)
    } else {
        (r_b, r_a)
    };

    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");
    assert!(matches!(
        store.apply_roster(high.clone()),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    // Lower hash at same (epoch, number) wins tie-break!
    assert!(matches!(
        store.apply_roster(low.clone()),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    assert_eq!(store.current().map(|r| &r.hash), Some(&low.hash));
    // Offering higher hash afterwards is ignored (never moves backwards).
    assert_eq!(store.apply_roster(high), Ok(ApplyOutcome::Ignored));
}

#[test]
fn removal_memory_is_bounded_and_epoch_start_prunes_stale_removals() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");

    // Fill up to MAX_REMOVALS (512).
    let mut body2 = space.genesis.body.clone();
    body2.number = 2;
    body2.prev_hash = Some(space.genesis.hash.clone());
    body2.removed_keys = (0..MAX_REMOVALS)
        .map(|i| MachineKeyId(format!("{i:064x}")))
        .collect();
    let r2 = SignedRoster::sign(body2, &space.operator_key, None).expect("r2");
    store.apply_roster(r2.clone()).expect("apply 512 removals");
    assert_eq!(store.remembered_removals().len(), MAX_REMOVALS);

    // 513th removal inside same epoch fails without mutating state.
    let mut body3 = space.genesis.body.clone();
    body3.number = 3;
    body3.prev_hash = Some(r2.hash.clone());
    body3.removed_keys = vec![MachineKeyId("f".repeat(64))];
    let r3 = SignedRoster::sign(body3, &space.operator_key, None).expect("r3");
    assert_eq!(
        store.apply_roster(r3),
        Err(RosterError::RemovalLimitExceeded)
    );
    assert_eq!(store.current().map(|r| &r.hash), Some(&r2.hash));

    // Epoch-starting recovery roster carrying only 1 removal forgets the rest.
    let mut body_rec = space.genesis.body.clone();
    body_rec.epoch = 1;
    body_rec.number = 4;
    body_rec.prev_hash = Some(r2.hash.clone());
    body_rec.removed_keys = vec![MachineKeyId("0".repeat(64))];
    let rec = SignedRoster::sign(body_rec, &space.recovery_key, None).expect("rec");
    let outcome = store.apply_roster(rec).expect("apply epoch start");
    assert!(matches!(
        outcome,
        ApplyOutcome::Adopted { ref forgotten, .. } if forgotten.len() == MAX_REMOVALS - 1
    ));
    assert_eq!(store.remembered_removals().len(), 1);
}

#[test]
fn no_keepers_is_unbounded_and_flagged_and_outside_node_state_works() {
    let now = 1_700_000_000_000;
    let space = found_test_space(now);
    let outside = MeshStore::outside(space.founder_key.key_id());
    let links = LinkTable::new(space.founder_key.key_id(), WaitPolicy::default());
    assert_eq!(outside.node_state(now, &links), NodeState::Outside);

    let mut store =
        MeshStore::from_genesis(space.founder_key.key_id(), space.genesis.clone(), true)
            .expect("store");
    let mut no_keepers_body = space.genesis.body.clone();
    no_keepers_body.number = 2;
    no_keepers_body.prev_hash = Some(space.genesis.hash.clone());
    for m in &mut no_keepers_body.members {
        m.duties.retain(|d| *d != Duty::Keeper);
    }
    let r2 = SignedRoster::sign(no_keepers_body, &space.operator_key, None).expect("r2");
    store.apply_roster(r2).expect("apply r2");

    let far_future = now + 365 * 86_400 * 1_000;
    assert_eq!(store.freshness(far_future), Some(Freshness::Unbounded));
    assert_eq!(store.node_state(far_future, &links), NodeState::Member);
    assert!(
        store
            .attention(far_future, &links)
            .contains(&AttentionItem::NoKeeper)
    );
}
