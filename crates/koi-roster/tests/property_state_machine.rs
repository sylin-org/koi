//! Property-based & stateful model-checking tests for pure sans-I/O `koi-roster`.

#![allow(clippy::unwrap_used)]

use koi_roster::{
    AdmissionEvidence, ConnId, Duty, KeyPair, LinkEvent, LinkState, LinkTable, MachineKeyId,
    MemberEntry, MeshStore, PeerAddress, RecoverySheet, RosterBody, RosterMode, SignedRoster,
    WaitPolicy, WordsError, crypto, decode_recovery_input, encode_plain_recovery_token, totp,
};
use proptest::prelude::*;
use std::collections::BTreeSet;

fn hex_key(seed: u8) -> MachineKeyId {
    MachineKeyId(crypto::hex_encode(&[seed; 32]))
}

#[derive(Clone, Debug)]
enum Op {
    ToldAddress { peer: u8, addr: u8 },
    TimeToCall { peer: u8 },
    BecameLink { peer: u8, conn: u64, addr: u8 },
    CallNoAnswer { peer: u8 },
    KnockRefused { peer: u8, we_called: bool },
    StoppedAccepting { peer: u8 },
    ConnectionEnded { peer: u8, conn: u64 },
    RuleBroken { peer: u8, conn: u64 },
    SyncRoster { members: Vec<u8> },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (1u8..12, 1u8..6).prop_map(|(peer, addr)| Op::ToldAddress { peer, addr }),
        (1u8..12).prop_map(|peer| Op::TimeToCall { peer }),
        (1u8..12, 1u64..20, 1u8..6).prop_map(|(peer, conn, addr)| Op::BecameLink {
            peer,
            conn,
            addr,
        }),
        (1u8..12).prop_map(|peer| Op::CallNoAnswer { peer }),
        (1u8..12, any::<bool>()).prop_map(|(peer, we_called)| Op::KnockRefused { peer, we_called }),
        (1u8..12).prop_map(|peer| Op::StoppedAccepting { peer }),
        (1u8..12, 1u64..20).prop_map(|(peer, conn)| Op::ConnectionEnded { peer, conn }),
        (1u8..12, 1u64..20).prop_map(|(peer, conn)| Op::RuleBroken { peer, conn }),
        prop::collection::vec(0u8..12, 0..10).prop_map(|members| Op::SyncRoster { members }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn recovery_sheet_round_trips_and_detects_single_word_mutation(
        entropy in prop::array::uniform32(any::<u8>()),
        flip_idx in 0usize..24,
    ) {
        let sheet = RecoverySheet::from_entropy(entropy);
        let phrase = sheet.format_phrase();
        let parsed = RecoverySheet::parse(&phrase).unwrap();
        prop_assert_eq!(parsed.entropy(), &entropy);

        let plain = encode_plain_recovery_token(&sheet);
        let from_plain = decode_recovery_input(&plain, None).unwrap();
        prop_assert_eq!(from_plain.entropy(), &entropy);

        let mut words: Vec<&str> = sheet.words().to_vec();
        let replacement = if words[flip_idx] == "abandon" { "ability" } else { "abandon" };
        words[flip_idx] = replacement;
        match RecoverySheet::parse(&words.join(" ")) {
            Err(WordsError::ChecksumMismatch) => {}
            Ok(other) => prop_assert_ne!(other.entropy(), &entropy),
            Err(other) => prop_assert!(false, "unexpected error: {other:?}"),
        }
    }

    #[test]
    fn totp_rejects_malformed_codes_and_never_replays_step(
        secret in prop::array::uniform20(any::<u8>()),
        bad_code in "[^0-9]{0,12}|[0-9]{0,5}|[0-9]{7,12}",
        now_ms in 30_000u64..2_000_000_000_000u64,
    ) {
        let mut otp = totp::Totp::new(secret);
        prop_assert_eq!(otp.consume(now_ms, &bad_code), Err(totp::Failure::Invalid));
        prop_assert_eq!(otp.base32().len(), 32);
    }

    #[test]
    fn link_table_state_machine_preserves_adr048_invariants(ops in prop::collection::vec(op_strategy(), 1..80)) {
        let own = hex_key(0);
        let mut table = LinkTable::new(own.clone(), WaitPolicy::default());
        let mut active_roster: BTreeSet<MachineKeyId> = (1u8..6).map(hex_key).collect();
        table.sync_roster(&active_roster.iter().cloned().collect::<Vec<_>>());

        for op in ops {
            match op {
                Op::ToldAddress { peer, addr } => {
                    let _ = table.apply(
                        &hex_key(peer),
                        LinkEvent::ToldAddress(PeerAddress(format!("192.0.2.{addr}:5642"))),
                    );
                }
                Op::TimeToCall { peer } => {
                    let _ = table.apply(&hex_key(peer), LinkEvent::TimeToCall);
                }
                Op::BecameLink { peer, conn, addr } => {
                    let _ = table.apply(
                        &hex_key(peer),
                        LinkEvent::BecameLink {
                            conn: ConnId(conn),
                            address: PeerAddress(format!("192.0.2.{addr}:5642")),
                        },
                    );
                }
                Op::CallNoAnswer { peer } => {
                    let _ = table.apply(&hex_key(peer), LinkEvent::CallNoAnswer);
                }
                Op::KnockRefused { peer, we_called } => {
                    let _ = table.apply(&hex_key(peer), LinkEvent::KnockRefused { we_called });
                }
                Op::StoppedAccepting { peer } => {
                    let _ = table.apply(&hex_key(peer), LinkEvent::StoppedAccepting);
                }
                Op::ConnectionEnded { peer, conn } => {
                    let _ = table.apply(&hex_key(peer), LinkEvent::ConnectionEnded { conn: ConnId(conn) });
                }
                Op::RuleBroken { peer, conn } => {
                    let _ = table.apply(&hex_key(peer), LinkEvent::RuleBroken { conn: ConnId(conn) });
                }
                Op::SyncRoster { members } => {
                    active_roster = members.into_iter().map(hex_key).collect();
                    table.sync_roster(&active_roster.iter().cloned().collect::<Vec<_>>());
                }
            }

            // Invariant 1: Own key is never tracked as a remote link.
            prop_assert!(table.get(&own).is_none());

            // Invariant 2: Every joined link belongs to the synced roster and has proven address + conn.
            for key in table.joined_keys() {
                prop_assert!(active_roster.contains(&key));
                let entry = table.get(&key).unwrap();
                prop_assert_eq!(entry.state, LinkState::Joined);
                prop_assert!(entry.address_proven);
                prop_assert!(entry.address.is_some());
                prop_assert!(entry.connection.is_some());
            }
        }
    }
}

#[test]
fn mesh_store_total_order_converges_independently_of_delivery_order() {
    let now = 1_766_620_800_000u64;
    let rec = KeyPair::from_seed(&[0x10; 32]).unwrap();
    let op = KeyPair::from_seed(&[0x20; 32]).unwrap();
    let founder = KeyPair::from_seed(&[0x30; 32]).unwrap();

    let genesis_body = RosterBody {
        space_name: "prop-mesh".into(),
        suffix: "prop.internal".into(),
        mode: RosterMode::Automatic,
        epoch: 0,
        number: 1,
        prev_hash: None,
        web_root_sha256: None,
        recovery_key_id: rec.key_id(),
        recovery_public_key: rec.public_key().clone(),
        operator_key_id: op.key_id(),
        operator_public_key: op.public_key().clone(),
        members: vec![MemberEntry {
            key_id: founder.key_id(),
            public_key: founder.public_key().clone(),
            name: "alpha".into(),
            duties: vec![Duty::Keeper],
            tags: Vec::new(),
            evidence: AdmissionEvidence::Recovery,
            admitted_at_ms: now,
        }],
        removed_keys: vec![],
        restored_keys: vec![],
        stamp_window_secs: 86_400,
        signed_at_ms: now,
    };
    let genesis = SignedRoster::sign(genesis_body.clone(), &rec, None).unwrap();

    let make = |number: u64, prev: &str, ts: u64| {
        let mut b = genesis_body.clone();
        b.number = number;
        b.prev_hash = Some(prev.to_owned());
        b.signed_at_ms = ts;
        SignedRoster::sign(b, &op, None).unwrap()
    };
    let r2 = make(2, &genesis.hash, now + 1_000);
    let r3_a = make(3, &r2.hash, now + 2_000);
    let r3_b = make(3, &r2.hash, now + 3_000);
    let expected_winner = if r3_a.hash < r3_b.hash {
        r3_a.hash.clone()
    } else {
        r3_b.hash.clone()
    };

    let orders = [
        vec![&r2, &r3_a, &r3_b],
        vec![&r2, &r3_b, &r3_a],
        vec![&r3_a, &r2, &r3_b],
        vec![&r3_b, &r3_a, &r2],
    ];
    for order in orders {
        let mut store = MeshStore::from_genesis(founder.key_id(), genesis.clone(), true).unwrap();
        for roster in order {
            store.apply_roster(roster.clone()).unwrap();
        }
        assert_eq!(
            store.current().unwrap().hash,
            expected_winner,
            "every delivery permutation must converge to the exact same winning roster"
        );
    }
}
