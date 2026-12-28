//! Executable Certmesh 2.0 cryptographic and protocol test vectors.
//!
//! Loads `docs/spec/certmesh-vectors.json` and verifies every positive and
//! negative vector against `koi-roster`. To regenerate the checked-in fixture
//! deterministically from fixed seeds, run:
//! `KOI_REGEN_VECTORS=1 cargo test -p koi-roster --test spec_vectors -- --ignored --nocapture`

#![allow(clippy::unwrap_used)]

use koi_roster::{
    AdmissionEvidence, ApplyOutcome, Duty, InviteMac, InviteSecret, JoinRequest, JoinString,
    KeyPair, MachineKeyId, MemberEntry, MeshStore, PeerAddress, RecoveryCardError, RecoverySheet,
    RosterBody, RosterError, RosterMode, SignedRoster, SignedStamp, SpacePin, WordsError, crypto,
    decode_recovery_input, encode_encrypted_recovery_token, encode_plain_recovery_token,
    request_phrase, sample_check_indices, totp,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const FIXTURE_VERSION: u32 = 2;

#[derive(Serialize, Deserialize)]
struct VectorSuite {
    format_version: u32,
    description: String,
    key_derivations: Vec<KeyDerivationVector>,
    recovery_sheets: Vec<RecoverySheetVector>,
    mdns_tags: Vec<MdnsTagVector>,
    totp_vectors: Vec<TotpVector>,
    invite_macs: Vec<InviteMacVector>,
    join_requests: Vec<JoinRequestVector>,
    rosters: RosterLifecycleVector,
    negative_cases: NegativeVectorSuite,
}

#[derive(Serialize, Deserialize)]
struct KeyDerivationVector {
    name: String,
    seed_hex: String,
    expected_key_id: String,
    public_key_sha256: String,
}

#[derive(Serialize, Deserialize)]
struct RecoverySheetVector {
    name: String,
    entropy_hex: String,
    expected_phrase: String,
    expected_recovery_key_id: String,
    expected_plain_token: String,
    encrypted_passphrase: String,
    encrypted_token: String,
    spot_check_pin: String,
    expected_spot_check_indices: [usize; 3],
}

#[derive(Serialize, Deserialize)]
struct MdnsTagVector {
    pin: String,
    key_id: String,
    utc_day: u32,
    expected_tag: String,
}

#[derive(Serialize, Deserialize)]
struct TotpVector {
    secret_ascii: String,
    expected_base32: String,
    steps: Vec<(u64, String)>,
}

#[derive(Serialize, Deserialize)]
struct InviteMacVector {
    invite_secret_hex: String,
    request_body_utf8: String,
    expected_invite_id: String,
    expected_tag: String,
    join_string: String,
    pin: String,
    keeper_hint: String,
}

#[derive(Serialize, Deserialize)]
struct JoinRequestVector {
    pin: String,
    invite_secret_hex: Option<String>,
    request: JoinRequest,
    expected_four_word_phrase: [String; 4],
}

#[derive(Serialize, Deserialize)]
struct RosterLifecycleVector {
    now_ms: u64,
    pin: String,
    genesis: SignedRoster,
    admit_charlie: SignedRoster,
    remove_beta: SignedRoster,
    rogue_relist_beta: SignedRoster,
    recovery_rotate_epoch1: SignedRoster,
    valid_stamp_on_genesis: SignedStamp,
    keeper2_key_id: String,
    beta_key_id: String,
    charlie_key_id: String,
    founder_key_id: String,
}

#[derive(Serialize, Deserialize)]
struct NegativeVectorSuite {
    tampered_body_roster: serde_json::Value,
    wrong_pin_request_pin: String,
    bad_recovery_phrase_checksum: String,
    bad_recovery_phrase_word_count: String,
    bad_recovery_phrase_unknown_word: String,
    wrong_passphrase_encrypted_token: String,
    rival_retired_recovery_roster: SignedRoster,
    missing_new_recovery_sig_roster: SignedRoster,
    non_keeper_stamp: SignedStamp,
    future_stamp: SignedStamp,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs")
        .join("spec")
        .join("certmesh-vectors.json")
}

fn build_vectors() -> VectorSuite {
    let now_ms = 1_766_620_800_000u64;

    let recovery_entropy = [0x11u8; 32];
    let recovery_sheet = RecoverySheet::from_entropy(recovery_entropy);
    let recovery_key = recovery_sheet.derive_recovery_key().unwrap();

    let next_recovery_entropy = [0x22u8; 32];
    let next_recovery_sheet = RecoverySheet::from_entropy(next_recovery_entropy);
    let next_recovery_key = next_recovery_sheet.derive_recovery_key().unwrap();

    let operator_seed = [0x33u8; 32];
    let operator_key = KeyPair::from_seed(&operator_seed).unwrap();
    let next_operator_seed = [0x34u8; 32];
    let next_operator_key = KeyPair::from_seed(&next_operator_seed).unwrap();
    let founder_seed = [0x44u8; 32];
    let founder_key = KeyPair::from_seed(&founder_seed).unwrap();
    let beta_seed = [0x55u8; 32];
    let beta_key = KeyPair::from_seed(&beta_seed).unwrap();
    let charlie_seed = [0x66u8; 32];
    let charlie_key = KeyPair::from_seed(&charlie_seed).unwrap();
    let stranger_seed = [0x77u8; 32];
    let stranger_key = KeyPair::from_seed(&stranger_seed).unwrap();

    let key_derivations = [
        ("operator-v2", operator_seed, &operator_key),
        ("founder-v2", founder_seed, &founder_key),
        ("beta-v2", beta_seed, &beta_key),
        ("charlie-v2", charlie_seed, &charlie_key),
    ]
    .into_iter()
    .map(|(name, seed, kp)| KeyDerivationVector {
        name: name.into(),
        seed_hex: crypto::hex_encode(&seed),
        expected_key_id: kp.key_id().0,
        public_key_sha256: crypto::hex_encode(&crypto::sha256_domain(
            b"koi-vector-pk\0",
            kp.public_key().as_bytes(),
        )),
    })
    .collect();

    let genesis_body = RosterBody {
        space_name: "spec-mesh".into(),
        suffix: "spec.internal".into(),
        mode: RosterMode::Automatic,
        epoch: 0,
        number: 1,
        prev_hash: None,
        web_root_sha256: Some(crypto::hex_encode(&[0xab; 32])),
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
                key_id: beta_key.key_id(),
                public_key: beta_key.public_key().clone(),
                name: "beta".into(),
                duties: vec![Duty::Keeper],
                tags: Vec::new(),
                evidence: AdmissionEvidence::Invite,
                admitted_at_ms: now_ms,
            },
        ],
        removed_keys: vec![],
        restored_keys: vec![],
        stamp_window_secs: 86_400,
        signed_at_ms: now_ms,
    };
    let genesis = SignedRoster::sign(genesis_body.clone(), &recovery_key, None).unwrap();
    let pin = SpacePin(genesis.hash.clone());

    let recovery_sheets = vec![RecoverySheetVector {
        name: "deterministic-entropy-0x11".into(),
        entropy_hex: crypto::hex_encode(&recovery_entropy),
        expected_phrase: recovery_sheet.format_phrase(),
        expected_recovery_key_id: recovery_key.key_id().0,
        expected_plain_token: encode_plain_recovery_token(&recovery_sheet).to_string(),
        encrypted_passphrase: "night-garden-spec-v2".into(),
        encrypted_token: encode_encrypted_recovery_token(&recovery_sheet, "night-garden-spec-v2")
            .unwrap(),
        spot_check_pin: pin.0.clone(),
        expected_spot_check_indices: sample_check_indices(&pin),
    }];

    let mdns_tags = vec![
        MdnsTagVector {
            pin: pin.0.clone(),
            key_id: founder_key.key_id().0,
            utc_day: 20_811,
            expected_tag: crypto::mdns_tag(&pin, &founder_key.key_id(), 20_811).unwrap(),
        },
        MdnsTagVector {
            pin: pin.0.clone(),
            key_id: founder_key.key_id().0,
            utc_day: 20_812,
            expected_tag: crypto::mdns_tag(&pin, &founder_key.key_id(), 20_812).unwrap(),
        },
    ];

    let totp_vectors = vec![TotpVector {
        secret_ascii: "12345678901234567890".into(),
        expected_base32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        steps: vec![
            (59_000, "287082".into()),
            (1_111_111_109_000, "081804".into()),
            (1_234_567_890_000, "005924".into()),
            (2_000_000_000_000, "279037".into()),
        ],
    }];

    let invite_bytes = [0x88u8; 32];
    let invite_secret = InviteSecret::from_bytes(invite_bytes);
    let sample_mac =
        koi_roster::join::create_invite_mac(&invite_secret, b"canonical-join-body-v2").unwrap();
    let join_token = JoinString::new(
        pin.clone(),
        None,
        vec![PeerAddress("192.0.2.10:5642".into())],
        Some(invite_secret.clone()),
    )
    .unwrap()
    .encode()
    .unwrap()
    .to_string();
    let invite_macs = vec![InviteMacVector {
        invite_secret_hex: crypto::hex_encode(&invite_bytes),
        request_body_utf8: "canonical-join-body-v2".into(),
        expected_invite_id: crypto::hex_encode(&sample_mac.invite_id),
        expected_tag: crypto::hex_encode(&sample_mac.tag),
        join_string: join_token,
        pin: pin.0.clone(),
        keeper_hint: "192.0.2.10:5642".into(),
    }];

    let join_req = JoinRequest::create(
        &pin,
        "charlie".into(),
        &charlie_key,
        Some(PeerAddress("192.0.2.30:5642".into())),
        now_ms + 1_000,
        Some(&invite_secret),
    )
    .unwrap();
    let phrase_arr = join_req.phrase().unwrap();
    let join_requests = vec![JoinRequestVector {
        pin: pin.0.clone(),
        invite_secret_hex: Some(crypto::hex_encode(&invite_bytes)),
        request: join_req,
        expected_four_word_phrase: phrase_arr.map(str::to_owned),
    }];

    // Roster #2: admit charlie
    let mut admit_body = genesis_body.clone();
    admit_body.number = 2;
    admit_body.prev_hash = Some(genesis.hash.clone());
    admit_body.signed_at_ms = now_ms + 2_000;
    admit_body.members.push(MemberEntry {
        key_id: charlie_key.key_id(),
        public_key: charlie_key.public_key().clone(),
        name: "charlie".into(),
        duties: vec![],
        tags: Vec::new(),
        evidence: AdmissionEvidence::Invite,
        admitted_at_ms: now_ms + 2_000,
    });
    let admit_charlie = SignedRoster::sign(admit_body.clone(), &operator_key, None).unwrap();

    // Roster #3: remove beta
    let mut remove_body = admit_body.clone();
    remove_body.number = 3;
    remove_body.prev_hash = Some(admit_charlie.hash.clone());
    remove_body.signed_at_ms = now_ms + 3_000;
    remove_body
        .members
        .retain(|m| m.key_id != beta_key.key_id());
    remove_body.removed_keys.push(beta_key.key_id());
    let remove_beta = SignedRoster::sign(remove_body, &operator_key, None).unwrap();

    // Roster #4: rogue operator re-lists beta without epoch recovery (must be adopted with beta refused)
    let mut rogue_body = admit_body.clone();
    rogue_body.number = 4;
    rogue_body.prev_hash = Some(remove_beta.hash.clone());
    rogue_body.signed_at_ms = now_ms + 4_000;
    let rogue_relist_beta = SignedRoster::sign(rogue_body, &operator_key, None).unwrap();

    // Epoch 1 recovery + key rotation + explicit restore of beta
    let mut rotate_body = admit_body;
    rotate_body.epoch = 1;
    rotate_body.number = 5;
    rotate_body.prev_hash = Some(rogue_relist_beta.hash.clone());
    rotate_body.recovery_key_id = next_recovery_key.key_id();
    rotate_body.recovery_public_key = next_recovery_key.public_key().clone();
    rotate_body.operator_key_id = next_operator_key.key_id();
    rotate_body.operator_public_key = next_operator_key.public_key().clone();
    rotate_body.restored_keys = vec![beta_key.key_id()];
    rotate_body.signed_at_ms = now_ms + 5_000;
    let missing_new_recovery_sig_roster =
        SignedRoster::sign(rotate_body.clone(), &recovery_key, None).unwrap();
    let recovery_rotate_epoch1 =
        SignedRoster::sign(rotate_body, &recovery_key, Some(&next_recovery_key)).unwrap();

    // Rival roster signed by RETIRED recovery key at Epoch 2
    let mut rival_body = recovery_rotate_epoch1.body.clone();
    rival_body.epoch = 2;
    rival_body.number = 6;
    rival_body.prev_hash = Some(recovery_rotate_epoch1.hash.clone());
    rival_body.restored_keys.clear();
    let rival_retired_recovery_roster =
        SignedRoster::sign(rival_body, &recovery_key, None).unwrap();

    let valid_stamp_on_genesis =
        SignedStamp::sign(genesis.hash.clone(), &beta_key, now_ms + 10_000).unwrap();
    let non_keeper_stamp =
        SignedStamp::sign(genesis.hash.clone(), &stranger_key, now_ms + 10_000).unwrap();
    let future_stamp =
        SignedStamp::sign(genesis.hash.clone(), &beta_key, now_ms + 900_000).unwrap();

    let mut tampered_body_roster = serde_json::to_value(&genesis).unwrap();
    tampered_body_roster["hash"] = serde_json::json!("0".repeat(64));

    let mut bad_words: Vec<&str> = recovery_sheet.words().to_vec();
    bad_words[23] = if bad_words[23] == "abandon" {
        "ability"
    } else {
        "abandon"
    };

    VectorSuite {
        format_version: FIXTURE_VERSION,
        description: "Executable Certmesh 2.0 cryptographic and protocol test vectors matching docs/spec/certmesh-format.md".into(),
        key_derivations,
        recovery_sheets,
        mdns_tags,
        totp_vectors,
        invite_macs,
        join_requests,
        rosters: RosterLifecycleVector {
            now_ms,
            pin: pin.0,
            genesis,
            admit_charlie,
            remove_beta,
            rogue_relist_beta,
            recovery_rotate_epoch1,
            valid_stamp_on_genesis,
            keeper2_key_id: beta_key.key_id().0,
            beta_key_id: beta_key.key_id().0,
            charlie_key_id: charlie_key.key_id().0,
            founder_key_id: founder_key.key_id().0,
        },
        negative_cases: NegativeVectorSuite {
            tampered_body_roster,
            wrong_pin_request_pin: crypto::hex_encode(&[0x99; 32]),
            bad_recovery_phrase_checksum: bad_words.join(" "),
            bad_recovery_phrase_word_count: recovery_sheet.words()[..23].join(" "),
            bad_recovery_phrase_unknown_word: format!(
                "{} notaword",
                recovery_sheet.words()[..23].join(" ")
            ),
            wrong_passphrase_encrypted_token: encode_encrypted_recovery_token(
                &recovery_sheet,
                "correct-passphrase-2",
            )
            .unwrap(),
            rival_retired_recovery_roster,
            missing_new_recovery_sig_roster,
            non_keeper_stamp,
            future_stamp,
        },
    }
}

#[test]
#[ignore = "Run explicitly with KOI_REGEN_VECTORS=1 to regenerate docs/spec/certmesh-vectors.json"]
fn regenerate_certmesh_vectors_fixture() {
    assert_eq!(
        std::env::var("KOI_REGEN_VECTORS").as_deref(),
        Ok("1"),
        "set KOI_REGEN_VECTORS=1 to overwrite docs/spec/certmesh-vectors.json"
    );
    let suite = build_vectors();
    // Serialize compactly so ML-DSA-65 `body_bytes` byte arrays stay concise in git.
    let json = serde_json::to_string(&suite).unwrap() + "\n";
    std::fs::write(fixture_path(), json).unwrap();
}

#[test]
fn verify_all_published_certmesh_v2_vectors() {
    let raw = std::fs::read_to_string(fixture_path()).expect("read certmesh-vectors.json");
    let suite: VectorSuite = serde_json::from_str(&raw).expect("parse certmesh-vectors.json");
    assert_eq!(suite.format_version, FIXTURE_VERSION);

    // 1. Deterministic ML-DSA-65 seed -> key_id & public key digest
    assert!(!suite.key_derivations.is_empty());
    for v in &suite.key_derivations {
        let seed = crypto::hex_decode_32(&v.seed_hex).unwrap();
        let kp = KeyPair::from_seed(&seed).unwrap();
        assert_eq!(kp.key_id().0, v.expected_key_id, "key_id for {}", v.name);
        let pk_hash = crypto::hex_encode(&crypto::sha256_domain(
            b"koi-vector-pk\0",
            kp.public_key().as_bytes(),
        ));
        assert_eq!(pk_hash, v.public_key_sha256, "pk hash for {}", v.name);
    }

    // 2. 24-word recovery sheets, plain/encrypted QR tokens, spot-check indices
    assert!(!suite.recovery_sheets.is_empty());
    for v in &suite.recovery_sheets {
        let entropy = crypto::hex_decode_32(&v.entropy_hex).unwrap();
        let sheet = RecoverySheet::from_entropy(entropy);
        assert_eq!(sheet.format_phrase(), v.expected_phrase);
        let parsed = RecoverySheet::parse(&v.expected_phrase).unwrap();
        assert_eq!(parsed, sheet);
        assert_eq!(
            parsed.derive_recovery_key().unwrap().key_id().0,
            v.expected_recovery_key_id
        );
        assert_eq!(
            encode_plain_recovery_token(&sheet).as_str(),
            v.expected_plain_token
        );
        assert_eq!(
            decode_recovery_input(&v.expected_plain_token, None).unwrap(),
            sheet
        );
        assert_eq!(
            decode_recovery_input(&v.encrypted_token, Some(&v.encrypted_passphrase)).unwrap(),
            sheet
        );
        assert_eq!(
            sample_check_indices(&SpacePin(v.spot_check_pin.clone())),
            v.expected_spot_check_indices
        );
    }

    // 3. Daily mDNS discovery tags
    assert!(suite.mdns_tags.len() >= 2);
    for v in &suite.mdns_tags {
        let actual = crypto::mdns_tag(
            &SpacePin(v.pin.clone()),
            &MachineKeyId(v.key_id.clone()),
            v.utc_day,
        )
        .unwrap();
        assert_eq!(actual, v.expected_tag);
    }
    assert_ne!(
        suite.mdns_tags[0].expected_tag,
        suite.mdns_tags[1].expected_tag
    );

    // 4. RFC 6238 TOTP vectors & replay rejection
    for v in &suite.totp_vectors {
        let secret: [u8; 20] = v.secret_ascii.as_bytes().try_into().unwrap();
        let mut otp = totp::Totp::new(secret);
        assert_eq!(otp.base32().as_str(), v.expected_base32);
        for (now_ms, code) in &v.steps {
            assert_eq!(otp.consume(*now_ms, code), Ok(()));
            assert_eq!(otp.consume(*now_ms, code), Err(totp::Failure::Replay));
        }
    }

    // 5. Invite HKDF / HMAC-SHA256 & JoinString round-trip
    for v in &suite.invite_macs {
        let secret = InviteSecret::from_bytes(crypto::hex_decode_32(&v.invite_secret_hex).unwrap());
        let expected_mac = InviteMac::new(
            crypto::hex_decode_32(&v.expected_invite_id).unwrap(),
            crypto::hex_decode_32(&v.expected_tag).unwrap(),
        );
        assert!(
            koi_roster::join::verify_invite_mac(
                &secret,
                v.request_body_utf8.as_bytes(),
                &expected_mac
            )
            .unwrap()
        );
        assert!(!koi_roster::join::verify_invite_mac(&secret, b"tampered", &expected_mac).unwrap());
        let decoded = JoinString::decode(&v.join_string).unwrap();
        assert_eq!(decoded.pin.0, v.pin);
        assert_eq!(
            decoded.keeper_hints,
            vec![PeerAddress(v.keeper_hint.clone())]
        );
        assert_eq!(
            decoded.invite.as_ref().map(|i| i.as_bytes()),
            Some(secret.as_bytes())
        );
    }

    // 6. Canonical JoinRequest self-signature, InviteMac, and 4-word PBKDF2 phrase
    for v in &suite.join_requests {
        let pin = SpacePin(v.pin.clone());
        v.request.verify(&pin).unwrap();
        if let Some(hex) = &v.invite_secret_hex {
            let secret = InviteSecret::from_bytes(crypto::hex_decode_32(hex).unwrap());
            assert!(v.request.verify_invite(&pin, &secret).unwrap());
        }
        let req_bytes = crypto::hex_decode_32(&v.request.request_id).unwrap();
        let actual_phrase: Vec<String> = request_phrase(&req_bytes)
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(actual_phrase, v.expected_four_word_phrase);
    }

    // 7. Full signed roster lifecycle + proof chain verification + keeper stamp
    let r = &suite.rosters;
    let founder = MachineKeyId(r.founder_key_id.clone());
    let beta = MachineKeyId(r.beta_key_id.clone());
    let charlie = MachineKeyId(r.charlie_key_id.clone());
    let mut store = MeshStore::from_genesis(founder.clone(), r.genesis.clone(), true).unwrap();
    assert_eq!(store.pin().unwrap().0, r.pin);

    // Keeper stamp on genesis verifies and advances watermark
    assert!(
        store
            .apply_stamp_at(r.valid_stamp_on_genesis.clone(), r.now_ms + 10_000)
            .unwrap()
    );
    assert!(
        !store
            .apply_stamp_at(r.valid_stamp_on_genesis.clone(), r.now_ms + 10_000)
            .unwrap()
    );

    // Negative stamps fail closed
    assert_eq!(
        store.apply_stamp_at(
            suite.negative_cases.non_keeper_stamp.clone(),
            r.now_ms + 10_000
        ),
        Err(RosterError::NotAKeeper)
    );
    assert_eq!(
        store.apply_stamp_at(suite.negative_cases.future_stamp.clone(), r.now_ms + 10_000),
        Err(RosterError::StampInFuture)
    );

    // Admit charlie -> Remove beta -> Rogue re-list keeps beta refused -> Epoch 1 rotates & restores beta
    assert!(matches!(
        store.apply_roster(r.admit_charlie.clone()),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    assert!(store.is_listed(&charlie));

    assert!(matches!(
        store.apply_roster(r.remove_beta.clone()),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    assert!(!store.is_listed(&beta));

    assert_eq!(
        store.apply_roster(r.rogue_relist_beta.clone()).unwrap(),
        ApplyOutcome::Adopted {
            newly_removed: vec![],
            forgotten: vec![],
            refused_listed: vec![beta.clone()],
        }
    );
    assert!(!store.is_listed(&beta));

    // Missing new_recovery_signature on rotation must fail
    assert_eq!(
        store.apply_roster(suite.negative_cases.missing_new_recovery_sig_roster.clone()),
        Err(RosterError::MissingNewRecoverySignature)
    );

    // Valid epoch-1 recovery rotation adopts, sets sticky checkpoint, and restores beta
    assert!(matches!(
        store.apply_roster(r.recovery_rotate_epoch1.clone()),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    assert!(store.is_listed(&beta));
    assert_eq!(
        store.checkpoint(),
        Some(r.recovery_rotate_epoch1.hash.as_str())
    );

    // Rival roster signed by retired recovery key is rejected
    assert_eq!(
        store.apply_roster(suite.negative_cases.rival_retired_recovery_roster.clone()),
        Err(RosterError::RetiredRecoveryKey)
    );

    // A cold asking peer adopts the compact proof chain [genesis, epoch1] cleanly
    let mut cold = MeshStore::asking(charlie.clone(), SpacePin(r.pin.clone()), None);
    assert!(matches!(
        cold.apply_proof(&[r.genesis.clone(), r.recovery_rotate_epoch1.clone()]),
        Ok(ApplyOutcome::Adopted { .. })
    ));
    assert!(cold.is_listed(&charlie));
    assert!(cold.is_listed(&beta));

    // 8. Remaining negative refusal vectors
    let neg = &suite.negative_cases;
    assert!(serde_json::from_value::<SignedRoster>(neg.tampered_body_roster.clone()).is_err());
    let mut inconsistent = r.genesis.clone();
    inconsistent.body.space_name = "tampered".into();
    assert_eq!(
        inconsistent.verify_self_integrity(),
        Err(RosterError::BodyBytesMismatch)
    );
    assert_eq!(
        suite.join_requests[0]
            .request
            .verify(&SpacePin(neg.wrong_pin_request_pin.clone())),
        Err(RosterError::HashMismatch)
    );
    assert_eq!(
        RecoverySheet::parse(&neg.bad_recovery_phrase_checksum),
        Err(WordsError::ChecksumMismatch)
    );
    assert_eq!(
        RecoverySheet::parse(&neg.bad_recovery_phrase_word_count),
        Err(WordsError::WordCount {
            expected: 24,
            actual: 23,
        })
    );
    assert!(matches!(
        RecoverySheet::parse(&neg.bad_recovery_phrase_unknown_word),
        Err(WordsError::UnknownWord { position: 23, .. })
    ));
    assert_eq!(
        decode_recovery_input(
            &neg.wrong_passphrase_encrypted_token,
            Some("wrong-passphrase")
        ),
        Err(RecoveryCardError::DecryptionFailed)
    );
    assert_eq!(
        decode_recovery_input(&neg.wrong_passphrase_encrypted_token, None),
        Err(RecoveryCardError::PassphraseRequired)
    );
}

#[test]
fn compact_handover_chain_fences_old_keys_even_in_full_proofs() {
    let suite: VectorSuite =
        serde_json::from_str(&std::fs::read_to_string(fixture_path()).unwrap()).unwrap();
    let genesis = suite.rosters.genesis;
    let original = KeyPair::from_seed(&[0x33; 32]).unwrap();
    let mut store = MeshStore::from_genesis(original.key_id(), genesis.clone(), true).unwrap();
    let mut active = KeyPair::from_seed(&[0x33; 32]).unwrap();
    for seed in [0x34, 0x35] {
        let next = KeyPair::from_seed(&[seed; 32]).unwrap();
        let current = store.current().unwrap();
        let mut body = current.body.clone();
        body.prev_hash = Some(current.hash.clone());
        body.number += 1;
        body.operator_key_id = next.key_id();
        body.operator_public_key = next.public_key().clone();
        let mut handover = SignedRoster::sign(body, &active, None).unwrap();
        assert!(store.apply_roster(handover.clone()).is_err());
        handover.new_operator_signature = Some(
            next.sign_with_label(
                b"koi-certmesh/roster-new-operator/v1\0",
                &handover.body_bytes,
            )
            .unwrap(),
        );
        let wire = serde_json::to_value(&handover).unwrap();
        assert!(wire.get("body").is_none() && wire["body_bytes"].is_string());
        store
            .apply_roster(serde_json::from_value(wire).unwrap())
            .unwrap();
        active = next;
    }
    let mut latest = store.current().unwrap().body.clone();
    latest.prev_hash = Some(store.current().unwrap().hash.clone());
    latest.number += 1;
    store
        .apply_roster(SignedRoster::sign(latest, &active, None).unwrap())
        .unwrap();
    let mut cold = MeshStore::asking(active.key_id(), SpacePin(genesis.hash.clone()), None);
    assert_eq!(store.proof_chain().len(), 4);
    cold.apply_proof(&store.proof_chain()).unwrap();
    assert_eq!(cold.current(), store.current());
    let mut fork = genesis.body.clone();
    fork.number += 100;
    fork.prev_hash = Some(genesis.hash.clone());
    let stale = SignedRoster::sign(fork, &original, None).unwrap();
    assert!(cold.apply_roster(stale.clone()).is_err());
    assert!(cold.apply_proof(&[genesis, stale]).is_err());
}
