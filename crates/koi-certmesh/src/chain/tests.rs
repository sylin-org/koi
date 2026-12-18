//! Phase 1 at the level of documents: R1, R4, R5, R8, R9, R10 and R11. The
//! five properties over generated cases are in `model.rs`.
use super::*;
use crate::{document::Envelope, testkit::*};
use aws_lc_rs::signature::PqdsaKeyPair;

fn held(mesh: &Mesh) -> Held {
    Held::found(mesh.pin, &mesh.genesis).unwrap()
}

#[test]
fn genesis_is_checked_against_the_pin_before_it_is_read() {
    let mesh = Mesh::new();
    let held = held(&mesh);
    assert_eq!(held.current().hash, mesh.pin);
    let mut other = mesh.pin;
    other[0] ^= 1;
    assert_eq!(Held::found(other, &mesh.genesis).err(), Some(Fault("pin")));
    // A genesis signed by a key it does not name as recovery key.
    let forged = sign(&mesh.genesis_roster, &mesh.operators[0]);
    assert_eq!(
        Held::found(hash_of(&forged), &forged).err(),
        Some(Fault("signer"))
    );
}

#[test]
fn signatures_cover_the_received_bytes() {
    let mesh = Mesh::new();
    let mut held = held(&mesh);
    let next = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1]),
        vec![],
        &mesh.operators[0],
    );
    // A changed body byte that still parses, and changes nothing else a
    // rule looks at: the member name m1 becomes m2. Only the signature
    // refuses it (review section 7).
    let at = next
        .windows(2)
        .rposition(|w| w == b"m1")
        .expect("the name m1 is in the body");
    let mut renamed = next.clone();
    renamed[at + 1] = b'2';
    let body = Envelope::split(&renamed).unwrap().body;
    assert!(
        doc::Roster::parse(body).is_ok(),
        "the changed body still parses"
    );
    assert_eq!(
        held.offer(&[&mesh.genesis, &renamed]).err(),
        Some(Fault("signature"))
    );
    // A signature moved between document types: the operator signs these
    // exact body bytes as a stamp, and the frame says roster. The signing
    // message names the type, so the signature does not carry over.
    let body = Envelope::split(&next).unwrap().body.to_vec();
    let as_stamp = doc::sign(doc::DocType::Stamp, &body, &mesh.operators[0]).unwrap();
    let moved = doc::frame(doc::DocType::Roster, &body, vec![as_stamp]);
    assert_eq!(
        held.offer(&[&mesh.genesis, &moved]).err(),
        Some(Fault("signature"))
    );
    // A body with a trailing byte, validly signed, is still refused: the
    // reader accepts exactly one spelling.
    let mut body = Envelope::split(&next).unwrap().body.to_vec();
    body.push(0);
    let a = doc::sign(doc::DocType::Roster, &body, &mesh.operators[0]).unwrap();
    let trailing = doc::frame(doc::DocType::Roster, &body, vec![a]);
    assert_eq!(
        held.offer(&[&mesh.genesis, &trailing]).err(),
        Some(Fault("trailing-bytes"))
    );
    // The verified value keeps the received bytes, and its encoding is
    // the received body.
    assert_eq!(
        held.offer(&[&mesh.genesis, &next]).unwrap(),
        Outcome::Adopted {
            removed: vec![],
            forgotten: vec![],
            refused: vec![]
        }
    );
    let current = held.current();
    assert_eq!(&current.bytes[..], &next[..]);
    assert_eq!(
        current.roster.encode(),
        Envelope::split(&next).unwrap().body
    );
}

#[test]
fn r1_an_old_roster_replayed_is_ignored() {
    let mesh = Mesh::new();
    let mut held = held(&mesh);
    let one = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1]),
        vec![],
        &mesh.operators[0],
    );
    let two = mesh.successor(
        &mesh.genesis,
        &one,
        2,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    held.offer(&[&mesh.genesis, &two]).unwrap();
    assert_eq!(
        held.offer(&[&mesh.genesis, &one]).unwrap(),
        Outcome::Ignored
    );
    assert_eq!(held.offer(&[&mesh.genesis]).unwrap(), Outcome::Ignored);
    assert_eq!(
        held.offer(&[&mesh.genesis, &two]).unwrap(),
        Outcome::Ignored
    );
    assert_eq!(held.current().roster.head.number, 2);
}

#[test]
fn r4_two_operators_at_one_number_converge_and_keep_seen_removals() {
    let mesh = Mesh::new();
    let base = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[0],
    );
    // Operator 0 removes machine 2; operator 1 adds machine 3. Same number.
    let removes = mesh.successor(
        &mesh.genesis,
        &base,
        2,
        mesh.members(&[0, 1]),
        vec![id(&mesh.machines[2])],
        &mesh.operators[0],
    );
    let adds = mesh.successor(
        &mesh.genesis,
        &base,
        2,
        mesh.members(&[0, 1, 2, 3]),
        vec![],
        &mesh.operators[1],
    );
    let winner = hash_of(&removes).min(hash_of(&adds));
    let mut a = held(&mesh);
    let mut b = held(&mesh);
    a.offer(&[&mesh.genesis, &removes]).unwrap();
    a.offer(&[&mesh.genesis, &adds]).unwrap();
    b.offer(&[&mesh.genesis, &adds]).unwrap();
    b.offer(&[&mesh.genesis, &removes]).unwrap();
    assert_eq!(a.current().hash, winner);
    assert_eq!(b.current().hash, winner);
    // A saw the removal when it adopted the removing roster, and keeps it
    // whichever won. B adopted the removing roster only if it won: a member
    // learns removals from rosters it adopts, never from ones it ignores,
    // so a lower-ranked roster cannot remove anything.
    let removes_won = winner == hash_of(&removes);
    assert!(!a.lists(&id(&mesh.machines[2])));
    assert_eq!(b.lists(&id(&mesh.machines[2])), !removes_won);
    // A member that never saw the removing roster does not know of it.
    let mut c = held(&mesh);
    c.offer(&[&mesh.genesis, &adds]).unwrap();
    assert!(c.lists(&id(&mesh.machines[2])));
}

/// A recovery-signed roster starting `epoch` on top of `anchor`.
#[allow(clippy::too_many_arguments)]
fn recovery_roster(
    mesh: &Mesh,
    anchor: &[u8],
    previous: &[u8],
    epoch: u64,
    number: u64,
    operators: &[&PqdsaKeyPair],
    members: Vec<doc::Member>,
    removed: Vec<KeyId>,
    signer: &PqdsaKeyPair,
) -> Vec<u8> {
    let r = roster(
        linked_head(
            epoch,
            number,
            T0 + number,
            mesh.pin,
            hash_of(previous),
            hash_of(anchor),
        ),
        authority(&mesh.recovery, operators),
        members,
        removed,
    );
    sign(&r, signer)
}

#[test]
fn r5_a_stolen_operator_key_loses_to_recovery_whatever_it_signs() {
    let mesh = Mesh::new();
    let stolen = &mesh.operators[0];
    let replacement = seeded(0x23);
    // The recovery roster retires both old operator keys.
    let recovery = recovery_roster(
        &mesh,
        &mesh.genesis,
        &mesh.genesis,
        1,
        1,
        &[&replacement],
        mesh.members(&[0, 1]),
        vec![],
        &mesh.recovery,
    );
    // The thief signs far ahead in the old epoch, removing machine 1.
    let mut thief = Vec::new();
    for n in [5u64, 50, 5000] {
        thief.push(mesh.successor(
            &mesh.genesis,
            &mesh.genesis,
            n,
            mesh.members(&[0]),
            vec![id(&mesh.machines[1])],
            stolen,
        ));
    }
    // And tries to sign in the new epoch.
    let new_epoch = mesh.successor(&recovery, &recovery, 2, mesh.members(&[0]), vec![], stolen);
    for order in 0..2 {
        let mut h = held(&mesh);
        if order == 0 {
            h.offer(&[&mesh.genesis, &recovery]).unwrap();
            for t in &thief {
                assert_eq!(h.offer(&[&mesh.genesis, t]).unwrap(), Outcome::Ignored);
            }
        } else {
            for t in &thief {
                h.offer(&[&mesh.genesis, t]).unwrap();
            }
            assert!(matches!(
                h.offer(&[&mesh.genesis, &recovery]).unwrap(),
                Outcome::Adopted { .. }
            ));
        }
        assert_eq!(h.current().hash, hash_of(&recovery));
        assert_eq!(
            h.offer(&[&mesh.genesis, &recovery, &new_epoch]).err(),
            Some(Fault("signer"))
        );
    }
}

#[test]
fn r8_a_listed_key_seen_removed_is_refused_and_reported() {
    let mesh = Mesh::new();
    let gone = id(&mesh.machines[1]);
    let removal = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0]),
        vec![gone],
        &mesh.operators[0],
    );
    // A later recovery prepared from an old view lists the key again.
    let stale = recovery_roster(
        &mesh,
        &mesh.genesis,
        &mesh.genesis,
        1,
        1,
        &[&mesh.operators[0]],
        mesh.members(&[0, 1]),
        vec![],
        &mesh.recovery,
    );
    let mut h = held(&mesh);
    assert_eq!(
        h.offer(&[&mesh.genesis, &removal]).unwrap(),
        Outcome::Adopted {
            removed: vec![gone],
            forgotten: vec![],
            refused: vec![]
        }
    );
    assert_eq!(
        h.offer(&[&mesh.genesis, &stale]).unwrap(),
        Outcome::Adopted {
            removed: vec![],
            forgotten: vec![],
            refused: vec![gone]
        }
    );
    assert_eq!(h.current().hash, hash_of(&stale));
    assert!(!h.lists(&gone));
    assert!(h.lists(&id(&mesh.machines[0])));
}

#[test]
fn r9_an_operator_key_cannot_change_who_may_approve() {
    let mesh = Mesh::new();
    let mut h = held(&mesh);
    let intruder = seeded(0x24);
    // Adding an operator within the epoch.
    let r = roster(
        linked_head(0, 1, T0 + 1, mesh.pin, mesh.pin, mesh.pin),
        authority(
            &mesh.recovery,
            &[&mesh.operators[0], &mesh.operators[1], &intruder],
        ),
        mesh.members(&[0]),
        vec![],
    );
    assert_eq!(
        h.offer(&[&mesh.genesis, &sign(&r, &mesh.operators[0])])
            .err(),
        Some(Fault("authority-changed"))
    );
    // Replacing the recovery key.
    let r = roster(
        linked_head(0, 1, T0 + 1, mesh.pin, mesh.pin, mesh.pin),
        authority(&intruder, &[&mesh.operators[0], &mesh.operators[1]]),
        mesh.members(&[0]),
        vec![],
    );
    assert_eq!(
        h.offer(&[&mesh.genesis, &sign(&r, &mesh.operators[0])])
            .err(),
        Some(Fault("authority-changed"))
    );
    // Starting an epoch.
    let starter = recovery_roster(
        &mesh,
        &mesh.genesis,
        &mesh.genesis,
        1,
        1,
        &[&intruder],
        mesh.members(&[0]),
        vec![],
        &mesh.operators[0],
    );
    assert_eq!(
        h.offer(&[&mesh.genesis, &starter]).err(),
        Some(Fault("signer"))
    );
    // Changing the stamp window or the suffix is also the recovery key's.
    let mut a = authority(&mesh.recovery, &[&mesh.operators[0], &mesh.operators[1]]);
    a.stamp_window_s = DEFAULT_STAMP_WINDOW_S * 2;
    let r = roster(
        linked_head(0, 1, T0 + 1, mesh.pin, mesh.pin, mesh.pin),
        a,
        mesh.members(&[0]),
        vec![],
    );
    assert_eq!(
        h.offer(&[&mesh.genesis, &sign(&r, &mesh.operators[0])])
            .err(),
        Some(Fault("authority-changed"))
    );
    assert_eq!(h.current().hash, mesh.pin);
}

#[test]
fn r10_a_valid_roster_from_another_mesh_is_ignored() {
    let mesh = Mesh::new();
    let other = {
        let r = roster(
            genesis_head(T0 + 7),
            authority(&mesh.recovery, &[&mesh.operators[0]]),
            mesh.members(&[0]),
            vec![],
        );
        sign(&r, &mesh.recovery)
    };
    // Same recovery key, different first roster: a different pin.
    let other_pin = hash_of(&other);
    assert_ne!(other_pin, mesh.pin);
    let other_next = {
        let r = roster(
            linked_head(0, 9, T0 + 9, other_pin, other_pin, other_pin),
            authority(&mesh.recovery, &[&mesh.operators[0]]),
            mesh.members(&[0, 1]),
            vec![],
        );
        sign(&r, &mesh.operators[0])
    };
    let mut h = held(&mesh);
    assert_eq!(h.offer(&[&other, &other_next]).err(), Some(Fault("pin")));
    assert_eq!(
        h.offer(&[&mesh.genesis, &other_next]).err(),
        Some(Fault("other-mesh"))
    );
    assert_eq!(h.current().hash, mesh.pin);
}

#[test]
fn r11_clock_reasons_at_the_level_of_documents() {
    let mesh = Mesh::new();
    let h = held(&mesh);
    let keeper = &mesh.machines[0];
    let window = u64::from(DEFAULT_STAMP_WINDOW_S) * 1000;
    let s = |at| {
        verify_stamp(
            &h,
            &stamp(mesh.pin, &mesh.genesis, &mesh.genesis_roster, at, keeper),
        )
        .unwrap()
    };
    // Fresh on the roster's own signing time.
    assert_eq!(
        freshness(&h, &[], T0 + 1),
        Freshness::Fresh {
            until_ms: T0 + window
        }
    );
    // A keeper stamp extends the window.
    let later = s(T0 + window);
    assert!(freshness(&h, std::slice::from_ref(&later), T0 + window + 10).accepts());
    // Clock far ahead: stale, with a reason.
    let f = freshness(&h, std::slice::from_ref(&later), T0 + 3 * window);
    assert!(matches!(f, Freshness::Stale { .. }));
    // Clock set back behind the roster's own time.
    let f = freshness(&h, &[], T0 - CLOCK_TOLERANCE_MS - 1);
    assert!(matches!(f, Freshness::ClockRefused(_)), "{f:?}");
    // A stamp from the future is not counted, and is named when it is the
    // only thing that would have kept the roster fresh.
    let future = s(T0 + 10 * window);
    let f = freshness(&h, std::slice::from_ref(&future), T0 + 2 * window);
    assert!(matches!(f, Freshness::ClockRefused(_)), "{f:?}");
    // Acceptance returns when the clock is right.
    assert!(freshness(&h, &[future], T0 + 10 * window).accepts());
}

#[test]
fn a_stamp_must_come_from_a_listed_keeper_for_this_roster() {
    let mesh = Mesh::new();
    let h = held(&mesh);
    // Not a keeper.
    let bad = stamp(
        mesh.pin,
        &mesh.genesis,
        &mesh.genesis_roster,
        T0,
        &mesh.machines[1],
    );
    assert_eq!(verify_stamp(&h, &bad).err(), Some(Fault("not-a-keeper")));
    // Another roster.
    let next = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0]),
        vec![],
        &mesh.operators[0],
    );
    let next_roster = Roster::parse(Envelope::split(&next).unwrap().body).unwrap();
    let wrong = stamp(mesh.pin, &next, &next_roster, T0, &mesh.machines[0]);
    assert_eq!(verify_stamp(&h, &wrong).err(), Some(Fault("other-roster")));
    // A changed byte.
    let mut tampered = stamp(
        mesh.pin,
        &mesh.genesis,
        &mesh.genesis_roster,
        T0,
        &mesh.machines[0],
    );
    let n = tampered.len();
    tampered[n - 100] ^= 1;
    assert!(verify_stamp(&h, &tampered).is_err());
}

#[test]
fn a_roster_naming_no_keeper_has_no_window_and_says_so() {
    let mesh = Mesh::new();
    let mut h = held(&mesh);
    let r = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[1, 2]),
        vec![],
        &mesh.operators[0],
    );
    h.offer(&[&mesh.genesis, &r]).unwrap();
    let f = freshness(&h, &[], T0 + 365 * 24 * 3600 * 1000);
    assert_eq!(f, Freshness::Unbounded);
    assert!(f.reason().contains("not held to a freshness window"));
}

#[test]
fn a_cosignature_is_required_when_the_epoch_names_one() {
    use crate::cosign;
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    // Software stand-in for a security key. It proves the arithmetic, not
    // a touch.
    let sk = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let point: [u8; 65] = sk.public_key().as_ref().try_into().unwrap();
    let mesh = Mesh::new();
    let mut a = authority(&mesh.recovery, &[&mesh.operators[0]]);
    a.cosigner = Some(doc::Cosigner {
        point,
        application: "ssh:".into(),
    });
    let cosigner = a.cosigner.clone().unwrap();
    let starter = {
        let r = roster(
            linked_head(1, 1, T0 + 1, mesh.pin, mesh.pin, mesh.pin),
            a.clone(),
            mesh.members(&[0]),
            vec![],
        );
        sign(&r, &mesh.recovery)
    };
    let body_of = |number| {
        roster(
            linked_head(
                1,
                number,
                T0 + number,
                mesh.pin,
                hash_of(&starter),
                hash_of(&starter),
            ),
            a.clone(),
            mesh.members(&[0, 1]),
            vec![],
        )
    };
    let cosign_with = |r: &Roster, flags: u8| {
        let message = doc::signing_message(doc::DocType::Roster, &r.encode());
        let signed = cosign::signed_by_key(b"ssh:", flags, 7, &message);
        let sig = sk.sign(&SystemRandom::new(), &signed).unwrap();
        let (rr, ss) = sig.as_ref().split_at(32);
        doc::Attestation {
            kind: doc::AttestationKind::Cosignature,
            id: cosigner.id(),
            bytes: cosign::blob(rr.try_into().unwrap(), ss.try_into().unwrap(), flags, 7),
        }
    };
    let mut h = held(&mesh);
    h.offer(&[&mesh.genesis, &starter]).unwrap();
    let alone = sign(&body_of(2), &mesh.operators[0]);
    assert_eq!(
        h.offer(&[&mesh.genesis, &starter, &alone]).err(),
        Some(Fault("cosignature-missing"))
    );
    let r3 = body_of(3);
    let untouched = sign_with(&r3, &mesh.operators[0], vec![cosign_with(&r3, 0)]);
    assert_eq!(
        h.offer(&[&mesh.genesis, &starter, &untouched]).err(),
        Some(Fault("cosignature-no-touch"))
    );
    // A co-signature over another roster does not transfer.
    let r4 = body_of(4);
    let moved = sign_with(
        &r4,
        &mesh.operators[0],
        vec![cosign_with(&r3, cosign::USER_PRESENT)],
    );
    assert_eq!(
        h.offer(&[&mesh.genesis, &starter, &moved]).err(),
        Some(Fault("cosignature"))
    );
    let good = sign_with(
        &r4,
        &mesh.operators[0],
        vec![cosign_with(&r4, cosign::USER_PRESENT)],
    );
    assert!(matches!(
        h.offer(&[&mesh.genesis, &starter, &good]).unwrap(),
        Outcome::Adopted { .. }
    ));
}

// ------------------------------------------------------ generated cases

/// SplitMix64: a recorded seed reproduces every case.
pub(crate) struct Rng(pub(crate) u64);
impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(crate) fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i as u64 + 1) as usize);
        }
    }
}

/// Recorded in the evidence ledger with the case count.
pub(crate) const PROPERTY_SEED: u64 = 0x4b4f_495f_524f_5354;
#[test]
fn a_recovery_roster_advances_the_epoch_by_exactly_one() {
    // A stolen recovery-level key that could jump to the top epoch would
    // leave no epoch for the owner to start, ending the mesh for good.
    let mesh = Mesh::new();
    let operator = [&mesh.operators[0]];
    for (epoch, expect) in [(2u64, Err(Fault("epoch"))), (u64::MAX, Err(Fault("epoch")))] {
        let far = recovery_roster(
            &mesh,
            &mesh.genesis,
            &mesh.genesis,
            epoch,
            1,
            &operator,
            mesh.members(&[0]),
            vec![],
            &mesh.recovery,
        );
        let got = Proof::verify(&mesh.pin, &[&mesh.genesis, &far]).map(|_| ());
        assert_eq!(got, expect, "epoch {epoch}");
    }
    let next = recovery_roster(
        &mesh,
        &mesh.genesis,
        &mesh.genesis,
        1,
        1,
        &operator,
        mesh.members(&[0]),
        vec![],
        &mesh.recovery,
    );
    assert!(Proof::verify(&mesh.pin, &[&mesh.genesis, &next]).is_ok());
}

#[test]
fn a_reader_refuses_the_256th_frame_as_it_arrives() {
    // 255 frames fit: the first roster and 254 epoch starts. A 256th frame
    // is refused when it arrives, whether or not it starts an epoch.
    let mesh = Mesh::new();
    let mut frames = vec![mesh.genesis.clone()];
    for n in 1..MAX_PROOF_FRAMES as u64 {
        let last = frames.last().unwrap().clone();
        frames.push(epoch_start(
            mesh.pin,
            &last,
            &last,
            n,
            authority(&mesh.recovery, &[&mesh.operators[0]]),
            mesh.members(&[0]),
            vec![],
            vec![],
            &mesh.recovery,
            None,
        ));
    }
    let mut reader = ProofReader::new(mesh.pin);
    for f in &frames {
        reader.push(f).unwrap();
    }
    let last = frames.last().unwrap().clone();
    let within = mesh.successor(
        &last,
        &last,
        1000,
        mesh.members(&[0]),
        vec![],
        &mesh.operators[0],
    );
    assert_eq!(reader.push(&within), Err(Fault("proof-length")));
    let proof = Proof::verify(
        &mesh.pin,
        &frames.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    assert_eq!(proof.unwrap().starters.len(), MAX_PROOF_FRAMES);
}
