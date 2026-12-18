//! The published test vectors (`docs/reference/certmesh-vectors.json`).
//!
//! `published_vectors_hold` checks every committed vector against this
//! implementation. With `KOI_WRITE_VECTORS=1`, `write_vectors` regenerates
//! the file; it is a generator, not evidence. ML-DSA signatures are
//! randomized, so regenerated frames differ while the cases stay the same.
//! Every key is a test value from a fixed seed.
use super::{
    chain::{self, Freshness, Held, Outcome, Proof},
    cosign,
    document::{
        self as doc, Attestation, AttestationKind, DocType, Duties, Envelope, Evidence, Fault,
        Guest, GuestRoute, Hash, JoinWindow, Mode, RecoveryKey, RecoveryRole, Request, Role,
        Roster,
    },
    request::{self, Invite},
    testkit::*,
    words::{self, Secret},
};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, PqdsaKeyPair};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/reference/certmesh-vectors.json"
);

/// How many vectors of each kind the file holds. Both verifiers refuse a
/// file with any other count, so a dropped case cannot pass unnoticed.
const COUNTS: [(&str, usize); 8] = [
    ("proofs", 72),
    ("stamps", 6),
    ("requests", 7),
    ("sequences", 19),
    ("freshness", 7),
    ("derivation", 3),
    ("words", 6),
    ("mdns_tags", 4),
];

/// Offers each proof in turn and records, after each, the outcome and what
/// the member then holds (format section 12).
fn play(held: &mut Held, offers: &[Vec<Vec<u8>>]) -> Vec<Value> {
    let keys = |v: &[doc::KeyId]| v.iter().map(|k| hex(k)).collect::<Vec<_>>();
    offers
        .iter()
        .map(|frames| {
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            let mut step = match held.offer(&refs) {
                Ok(Outcome::Adopted {
                    removed,
                    forgotten,
                    refused,
                }) => json!({"result": "adopted", "removed": keys(&removed),
                    "forgotten": keys(&forgotten), "refused": keys(&refused)}),
                Ok(Outcome::Ignored) => json!({"result": "ignored"}),
                Err(f) => json!({"result": "invalid", "fault": f.0}),
            };
            let listed: Vec<String> = held
                .current()
                .roster
                .members
                .iter()
                .filter(|m| held.lists(&m.key))
                .map(|m| hex(&m.key))
                .collect();
            step["roster"] = json!(hex(&held.current().hash));
            step["checkpoint"] = json!(hex(&held.checkpoint));
            step["listed"] = json!(listed);
            step["remembered"] = json!(held.removed.len());
            step
        })
        .collect()
}

fn start(pin: Hash, genesis: &[u8], checkpoint: Option<&str>) -> Held {
    Held::joining(
        pin,
        genesis,
        checkpoint.map(|c| unhex(c).try_into().unwrap()),
    )
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    doc::hex(b)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Test value: a fixed P-256 co-signer standing in for a security key.
fn cosigner_key() -> EcdsaKeyPair {
    let scalar = [0x42u8; 32];
    let mut der = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
    der.extend_from_slice(&scalar);
    der.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).unwrap()
}

fn cosign_attestation(
    sk: &EcdsaKeyPair,
    cosigner: &doc::Cosigner,
    r: &Roster,
    flags: u8,
) -> Attestation {
    let message = doc::signing_message(DocType::Roster, &r.encode());
    let signed = cosign::signed_by_key(cosigner.application.as_bytes(), flags, 1, &message);
    let sig = sk
        .sign(&aws_lc_rs::rand::SystemRandom::new(), &signed)
        .unwrap();
    let (rr, ss) = sig.as_ref().split_at(32);
    Attestation {
        kind: AttestationKind::Cosignature,
        id: cosigner.id(),
        bytes: cosign::blob(rr.try_into().unwrap(), ss.try_into().unwrap(), flags, 1),
    }
}

/// Re-frames a body with a valid signature by `key`, for cases that test
/// the reader rather than the signature.
fn resign(body: &[u8], key: &PqdsaKeyPair) -> Vec<u8> {
    doc::frame(
        DocType::Roster,
        body,
        vec![doc::sign(DocType::Roster, body, key).unwrap()],
    )
}

fn parse(frame: &[u8]) -> Roster {
    Roster::parse(Envelope::split(frame).unwrap().body).unwrap()
}

struct Book {
    frames: BTreeMap<String, String>,
}

impl Book {
    fn put(&mut self, name: &str, frame: &[u8]) -> String {
        self.frames.insert(name.into(), hex(frame));
        name.into()
    }
}

fn generate() -> Value {
    let mesh = Mesh::new();
    let mut book = Book {
        frames: BTreeMap::new(),
    };
    let g = book.put("genesis", &mesh.genesis);
    let pin = mesh.pin;
    let op = &mesh.operators[0];
    let mut proofs = Vec::new();
    let mut case = |name: &str, frames: Vec<String>, expect: Result<(), Fault>| {
        proofs.push(json!({
            "name": name,
            "frames": frames,
            "expect": if expect.is_ok() { "valid" } else { "invalid" },
            "fault": expect.err().map(|f| f.0),
        }));
    };
    case("first roster alone", vec![g.clone()], Ok(()));

    let s1 = mesh.successor(
        &mesh.genesis,
        &mesh.genesis,
        1,
        mesh.members(&[0, 1, 2]),
        vec![],
        op,
    );
    let s1n = book.put("s1", &s1);
    case("operator successor", vec![g.clone(), s1n.clone()], Ok(()));

    // Every field in use.
    let mut full = parse(&s1);
    full.head.number = 2;
    full.head.link.as_mut().unwrap().previous = hash_of(&s1);
    full.members[1].role = Role::ClientOnly;
    full.members[1].evidence = Evidence::Phrase;
    full.members[2].web = Some(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    full.members[2].duties = Duties(Duties::GUEST_ISSUER | Duties::LAN_NAMES);
    full.members[2].guest = Some(vec![0x30, 0x03, 0x02, 0x01, 0x02]);
    full.guests = vec![
        Guest {
            name: "gateway".into(),
            address: "192.168.1.1".parse().unwrap(),
            route: GuestRoute::Acme,
            account: Some({
                let mut point = [7; doc::POINT];
                point[0] = 4;
                point
            }),
        },
        Guest {
            name: "printer".into(),
            address: "fd00::7".parse().unwrap(),
            route: GuestRoute::Bundle,
            account: None,
        },
    ];
    full.removed = vec![id(&mesh.machines[3])];
    full.join = Some(JoinWindow {
        deadline_ms: T0 + 86_400_000,
        cap: 25,
        name_address: true,
    });
    full.revocations = Some(vec![0x30, 0x00]);
    full.normalize();
    let fulln = book.put("full", &sign(&full, op));
    case("every field in use", vec![g.clone(), fulln], Ok(()));

    // A recovery epoch, then a successor in it.
    let e1r = roster(
        linked_head(1, 3, T0 + 3, pin, hash_of(&s1), pin),
        authority(&mesh.recovery, &[&mesh.operators[1]]),
        mesh.members(&[0, 1]),
        vec![],
    );
    let e1 = sign(&e1r, &mesh.recovery);
    let e1n = book.put("epoch1", &e1);
    case(
        "recovery starts an epoch",
        vec![g.clone(), e1n.clone()],
        Ok(()),
    );
    let e1s = mesh.successor(
        &e1,
        &e1,
        4,
        mesh.members(&[0, 1, 2]),
        vec![],
        &mesh.operators[1],
    );
    let e1sn = book.put("epoch1-successor", &e1s);
    case(
        "successor in a later epoch",
        vec![g.clone(), e1n.clone(), e1sn.clone()],
        Ok(()),
    );
    let e1_old = mesh.successor(&e1, &e1, 5, mesh.members(&[0]), vec![], op);
    let e1_oldn = book.put("epoch1-retired-operator", &e1_old);
    case(
        "a retired operator key in a later epoch",
        vec![g.clone(), e1n.clone(), e1_oldn],
        Err(Fault("signer")),
    );
    case(
        "a later-epoch successor without its epoch",
        vec![g.clone(), e1sn.clone()],
        Err(Fault("anchor")),
    );
    case(
        "successor before its epoch's first roster",
        vec![g.clone(), s1n.clone(), e1n.clone()],
        Err(Fault("proof-order")),
    );

    // A standby holder signs the next epoch.
    let standby = seeded(0x12);
    let mut a2 = authority(&mesh.recovery, &[&mesh.operators[1]]);
    a2.recovery.push(RecoveryKey {
        role: RecoveryRole::Standby,
        key: public(&standby),
    });
    let e2r = roster(
        linked_head(2, 6, T0 + 6, pin, hash_of(&e1s), hash_of(&e1)),
        a2.clone(),
        mesh.members(&[0, 1]),
        vec![],
    );
    let e2 = sign(&e2r, &mesh.recovery);
    let e2n = book.put("epoch2-with-standby", &e2);
    let e3r = roster(
        linked_head(3, 7, T0 + 7, pin, hash_of(&e2), hash_of(&e2)),
        a2.clone(),
        mesh.members(&[0]),
        vec![],
    );
    let e3 = sign(&e3r, &standby);
    let e3n = book.put("epoch3-by-standby", &e3);
    case(
        "a standby holder starts an epoch",
        vec![g.clone(), e1n.clone(), e2n.clone(), e3n.clone()],
        Ok(()),
    );

    // ADR-048 revision 2026-12-18: a standby starts an epoch only on one the
    // recovery key started, and a linked roster is numbered above its
    // anchor and at most 2^32 past it.
    let e4r = roster(
        linked_head(4, 8, T0 + 8, pin, hash_of(&e3), hash_of(&e3)),
        a2.clone(),
        mesh.members(&[0]),
        vec![],
    );
    case(
        "a standby starts an epoch on one the standby started",
        vec![
            g.clone(),
            e1n.clone(),
            e2n.clone(),
            e3n.clone(),
            book.put("epoch4-by-standby-again", &sign(&e4r, &standby)),
        ],
        Err(Fault("standby-anchor")),
    );
    case(
        "the recovery key starts an epoch on the standby's",
        vec![
            g.clone(),
            e1n.clone(),
            e2n.clone(),
            e3n,
            book.put("epoch4-by-recovery", &sign(&e4r, &mesh.recovery)),
        ],
        Ok(()),
    );
    let step = chain::MAX_NUMBER_STEP;
    let numbered = |number: u64| {
        let r = roster(
            linked_head(2, number, T0 + 6, pin, hash_of(&e1s), hash_of(&e1)),
            authority(&mesh.recovery, &[&mesh.operators[1]]),
            mesh.members(&[0, 1]),
            vec![],
        );
        sign(&r, &mesh.recovery)
    };
    case(
        "an epoch start numbered at its anchor's number",
        vec![
            g.clone(),
            e1n.clone(),
            book.put("epoch-start-number-at-anchor", &numbered(3)),
        ],
        Err(Fault("number-range")),
    );
    case(
        "an epoch start numbered 2^32 past its anchor",
        vec![
            g.clone(),
            e1n.clone(),
            book.put("epoch-start-number-step", &numbered(3 + step)),
        ],
        Ok(()),
    );
    case(
        "an epoch start numbered 2^32 + 1 past its anchor",
        vec![
            g.clone(),
            e1n.clone(),
            book.put("epoch-start-number-past-step", &numbered(3 + step + 1)),
        ],
        Err(Fault("number-range")),
    );
    let far = |number: u64| {
        mesh.successor(
            &mesh.genesis,
            &mesh.genesis,
            number,
            mesh.members(&[0, 1, 2]),
            vec![],
            op,
        )
    };
    case(
        "a roster numbered 2^32 past its epoch's first",
        vec![g.clone(), book.put("successor-number-step", &far(step))],
        Ok(()),
    );
    case(
        "a roster numbered 2^32 + 1 past its epoch's first",
        vec![
            g.clone(),
            book.put("successor-number-past-step", &far(step + 1)),
        ],
        Err(Fault("number-range")),
    );

    // Co-signature.
    let sk = cosigner_key();
    let mut ac = authority(&mesh.recovery, &[op]);
    ac.cosigner = Some(doc::Cosigner {
        point: sk.public_key().as_ref().try_into().unwrap(),
        application: "ssh:".into(),
    });
    let cosigner = ac.cosigner.clone().unwrap();
    let ecr = roster(
        linked_head(1, 1, T0 + 1, pin, pin, pin),
        ac.clone(),
        mesh.members(&[0]),
        vec![],
    );
    let ec = sign(&ecr, &mesh.recovery);
    let ecn = book.put("epoch1-cosigned", &ec);
    let succ = |n: u64| {
        roster(
            linked_head(1, n, T0 + n, pin, hash_of(&ec), hash_of(&ec)),
            ac.clone(),
            mesh.members(&[0, 1]),
            vec![],
        )
    };
    let r2 = succ(2);
    let good = sign_with(
        &r2,
        op,
        vec![cosign_attestation(
            &sk,
            &cosigner,
            &r2,
            cosign::USER_PRESENT,
        )],
    );
    let goodn = book.put("cosigned", &good);
    case(
        "operator roster with its co-signature",
        vec![g.clone(), ecn.clone(), goodn],
        Ok(()),
    );
    let alone = book.put("cosignature-missing", &sign(&succ(3), op));
    case(
        "co-signature required and missing",
        vec![g.clone(), ecn.clone(), alone],
        Err(Fault("cosignature-missing")),
    );
    let r4 = succ(4);
    let untouched = book.put(
        "cosignature-untouched",
        &sign_with(&r4, op, vec![cosign_attestation(&sk, &cosigner, &r4, 0)]),
    );
    case(
        "co-signature without user presence",
        vec![g.clone(), ecn.clone(), untouched],
        Err(Fault("cosignature-no-touch")),
    );
    let r5 = succ(5);
    let moved = book.put(
        "cosignature-moved",
        &sign_with(
            &r5,
            op,
            vec![cosign_attestation(
                &sk,
                &cosigner,
                &r4,
                cosign::USER_PRESENT,
            )],
        ),
    );
    case(
        "co-signature over another roster",
        vec![g.clone(), ecn.clone(), moved],
        Err(Fault("cosignature")),
    );

    // Pin and mesh.
    let mut wrong = mesh.genesis_roster.clone();
    wrong.head.signed_at_ms += 1;
    let wrongn = book.put("other-first-roster", &sign(&wrong, &mesh.recovery));
    case(
        "a first roster that is not the pinned one",
        vec![wrongn.clone()],
        Err(Fault("pin")),
    );
    case(
        "first roster signed by an operator key",
        vec![book.put("genesis-by-operator", &sign(&mesh.genesis_roster, op))],
        Err(Fault("signer")),
    );
    let other_pin = hash_of(&sign(&wrong, &mesh.recovery));
    let mut other = parse(&s1);
    other.head.link = Some(doc::Link {
        pin: other_pin,
        previous: other_pin,
        anchor: pin,
    });
    case(
        "a roster naming another mesh",
        vec![g.clone(), book.put("other-mesh", &sign(&other, op))],
        Err(Fault("other-mesh")),
    );

    // Authority within an epoch.
    let mut changed = parse(&s1);
    changed.authority = authority(&mesh.recovery, &[op]);
    case(
        "an operator key drops another operator",
        vec![
            g.clone(),
            book.put("authority-changed", &sign(&changed, op)),
        ],
        Err(Fault("authority-changed")),
    );
    let mut win = parse(&s1);
    win.authority.stamp_window_s = 7200;
    case(
        "an operator key changes the stamp window",
        vec![g.clone(), book.put("window-changed", &sign(&win, op))],
        Err(Fault("authority-changed")),
    );
    let mut starter = e1r.clone();
    starter.authority = authority(&mesh.recovery, &[op, &mesh.operators[1]]);
    case(
        "an operator key starts an epoch",
        vec![
            g.clone(),
            book.put("epoch-by-operator", &sign(&starter, op)),
        ],
        Err(Fault("signer")),
    );
    let mut pos = parse(&s1);
    pos.head.number = 0;
    // The writer does not police the head; the reader does.
    case(
        "a linked roster numbered 0",
        vec![
            g.clone(),
            book.put("linked-number-0", &resign(&pos.encode(), op)),
        ],
        Err(Fault("number")),
    );
    let mut skip = e1r.clone();
    skip.head.epoch = 2;
    case(
        "a recovery roster that skips an epoch",
        vec![
            g.clone(),
            book.put("epoch-skipped", &sign(&skip, &mesh.recovery)),
        ],
        Err(Fault("epoch")),
    );
    let mut back = parse(&e1s);
    back.head.epoch = 0;
    case(
        "a successor whose epoch is below its anchor",
        vec![
            g.clone(),
            e1n.clone(),
            book.put("epoch-below-anchor", &sign(&back, &mesh.operators[1])),
        ],
        Err(Fault("position")),
    );

    // Reader cases, validly signed so only the reader can refuse them.
    let s1_body = Envelope::split(&s1).unwrap().body.to_vec();
    let mut t = s1_body.clone();
    t.push(0);
    case(
        "a trailing byte in the body",
        vec![g.clone(), book.put("body-trailing", &resign(&t, op))],
        Err(Fault("trailing-bytes")),
    );
    let mut unsorted = parse(&s1);
    unsorted.members.swap(0, 1);
    case(
        "members out of order",
        vec![
            g.clone(),
            book.put("members-unsorted", &resign(&unsorted.encode(), op)),
        ],
        Err(Fault("member-order")),
    );
    let mut dupe = parse(&s1);
    dupe.members[1].name = dupe.members[0].name.clone();
    case(
        "one name twice",
        vec![
            g.clone(),
            book.put("name-twice", &resign(&dupe.encode(), op)),
        ],
        Err(Fault("name-reuse")),
    );
    let mut upper = parse(&s1);
    upper.members[0].name = "Keeper".into();
    case(
        "an upper-case name",
        vec![
            g.clone(),
            book.put("name-upper", &resign(&upper.encode(), op)),
        ],
        Err(Fault("label")),
    );
    let mut reuse = parse(&s1);
    reuse.removed = vec![reuse.members[0].key];
    case(
        "a key both listed and removed",
        vec![
            g.clone(),
            book.put("listed-and-removed", &resign(&reuse.encode(), op)),
        ],
        Err(Fault("key-reuse")),
    );
    let mut duties = parse(&s1);
    duties.members[0].duties = Duties(8);
    case(
        "an unknown duty bit",
        vec![
            g.clone(),
            book.put("duty-bit", &resign(&duties.encode(), op)),
        ],
        Err(Fault("duties")),
    );
    let mut issuers = parse(&s1);
    issuers.members[0].duties = Duties(Duties::GUEST_ISSUER);
    issuers.members[1].duties = Duties(Duties::GUEST_ISSUER);
    case(
        "two guest issuers",
        vec![
            g.clone(),
            book.put("two-issuers", &resign(&issuers.encode(), op)),
        ],
        Err(Fault("guest-issuer")),
    );
    let mut stray = parse(&s1);
    stray.members[0].guest = Some(vec![0x30, 0x03, 0x02, 0x01, 0x02]);
    case(
        "a guest authority on a member without the duty",
        vec![
            g.clone(),
            book.put("stray-guest-authority", &resign(&stray.encode(), op)),
        ],
        Err(Fault("guest-authority")),
    );
    let mut reserved = parse(&s1);
    reserved.guests = vec![Guest {
        name: crate::document::GUEST_ISSUER_ROLE.into(),
        address: "192.0.2.9".parse().unwrap(),
        route: GuestRoute::Acme,
        account: None,
    }];
    case(
        "a guest named for the issuer's role",
        vec![
            g.clone(),
            book.put("reserved-name", &resign(&reserved.encode(), op)),
        ],
        Err(Fault("name-reserved")),
    );
    let mut mapped = parse(&s1);
    mapped.guests = vec![Guest {
        name: "gw".into(),
        address: "::ffff:192.168.1.1".parse().unwrap(),
        route: GuestRoute::Acme,
        account: None,
    }];
    case(
        "an IPv4-mapped guest address",
        vec![
            g.clone(),
            book.put("mapped-address", &resign(&mapped.encode(), op)),
        ],
        Err(Fault("address")),
    );
    let flag_body = {
        // With no join window and no list, the body ends with those two
        // flags. Write 2 in the join-window flag.
        let mut b = s1_body.clone();
        let n = b.len();
        b[n - 2] = 2;
        b
    };
    case(
        "a flag of 2",
        vec![g.clone(), book.put("flag-2", &resign(&flag_body, op))],
        Err(Fault("non-canonical-flag")),
    );

    // The mode (ADR-048 section 7): a byte before the join window, 0 for
    // automatic and 1 for manual. Every valid case records the mode read.
    let mut manual = parse(&s1);
    manual.head.number = 2;
    manual.head.link.as_mut().unwrap().previous = hash_of(&s1);
    manual.mode = Mode::Manual;
    case(
        "an operator roster sets manual mode",
        vec![g.clone(), book.put("mode-manual", &sign(&manual, op))],
        Ok(()),
    );
    let mut em = e1r.clone();
    em.mode = Mode::Manual;
    let em = sign(&em, &mesh.recovery);
    let emn = book.put("epoch1-manual", &em);
    case(
        "a recovery roster starts an epoch in manual mode",
        vec![g.clone(), emn.clone()],
        Ok(()),
    );
    let ems = mesh.successor(
        &em,
        &em,
        4,
        mesh.members(&[0, 1]),
        vec![],
        &mesh.operators[1],
    );
    case(
        "an approval returns a manual mesh to automatic mode",
        vec![
            g.clone(),
            emn,
            book.put("epoch1-manual-then-automatic", &ems),
        ],
        Ok(()),
    );
    let mut founded = mesh.genesis_roster.clone();
    founded.mode = Mode::Manual;
    let founded = sign(&founded, &mesh.recovery);
    case(
        &format!(
            "a mesh founded in manual mode [pin {}]",
            hex(&hash_of(&founded))
        ),
        vec![book.put("genesis-manual", &founded)],
        Ok(()),
    );
    for (value, name) in [(2u8, "mode-2"), (0xff, "mode-255")] {
        // With no join window and no list, the mode is the third byte
        // from the end.
        let mut b = s1_body.clone();
        let n = b.len();
        assert_eq!(b[n - 3], Mode::Automatic as u8);
        b[n - 3] = value;
        case(
            &format!("a mode of {value}"),
            vec![g.clone(), book.put(name, &resign(&b, op))],
            Err(Fault("mode")),
        );
    }

    // Framing.
    let mut v2 = s1.clone();
    v2[1] = 2;
    case(
        "version 2",
        vec![g.clone(), book.put("version-2", &v2)],
        Err(Fault("version")),
    );
    let mut ty = s1.clone();
    ty[0] = 9;
    case(
        "an unknown document type",
        vec![g.clone(), book.put("type-9", &ty)],
        Err(Fault("document-type")),
    );
    let mut tail = s1.clone();
    tail.push(0);
    case(
        "a byte after the attestations",
        vec![g.clone(), book.put("frame-trailing", &tail)],
        Err(Fault("trailing-bytes")),
    );
    let mut flipped = s1.clone();
    flipped[6 + doc::Head::MAX_LEN + 100] ^= 1;
    case(
        "a changed body byte",
        vec![g.clone(), book.put("body-flipped", &flipped)],
        Err(Fault("signature")),
    );
    let short_sig = {
        let body = &s1_body;
        let mut a = doc::sign(DocType::Roster, body, op).unwrap();
        a.bytes.pop();
        doc::frame(DocType::Roster, body, vec![a])
    };
    case(
        "a short signature",
        vec![g.clone(), book.put("signature-short", &short_sig)],
        Err(Fault("attestation-length")),
    );
    let four = {
        let body = &s1_body;
        let a = doc::sign(DocType::Roster, body, op).unwrap();
        let mut b = a.clone();
        b.id[0] ^= 1;
        let mut c = a.clone();
        c.id[0] ^= 2;
        let mut d = a.clone();
        d.id[0] ^= 3;
        doc::frame(DocType::Roster, body, vec![a, b, c, d])
    };
    case(
        "four attestations",
        vec![g.clone(), book.put("four-attestations", &four)],
        Err(Fault("attestation-count")),
    );
    let mut oversized = s1.clone();
    oversized.resize(doc::MAX_FRAME + 1, 0);
    case(
        "a frame over 256 KiB",
        vec![g.clone(), book.put("oversized", &oversized)],
        Err(Fault("oversized")),
    );

    // Stamps.
    let mut stamps = Vec::new();
    let keeper = &mesh.machines[0];
    let st = stamp(pin, &mesh.genesis, &mesh.genesis_roster, T0 + 10, keeper);
    stamps.push(json!({"name": "a keeper's stamp", "proof": [g.clone()], "removed": [], "stamp": hex(&st), "expect": "valid", "fault": null}));
    let not_keeper = stamp(pin, &s1, &parse(&s1), T0 + 10, &mesh.machines[1]);
    stamps.push(json!({"name": "a listed member that is not a keeper", "proof": [g.clone(), s1n.clone()], "removed": [], "stamp": hex(&not_keeper), "expect": "invalid", "fault": "not-a-keeper"}));
    stamps.push(json!({"name": "a keeper this member saw removed", "proof": [g.clone()], "removed": [hex(&id(keeper))], "stamp": hex(&st), "expect": "invalid", "fault": "removed-keeper"}));
    let other_roster = stamp(pin, &s1, &parse(&s1), T0 + 10, keeper);
    stamps.push(json!({"name": "a stamp for another roster", "proof": [g.clone()], "removed": [], "stamp": hex(&other_roster), "expect": "invalid", "fault": "other-roster"}));
    let mut bad = st.clone();
    let n = bad.len();
    bad[n - 50] ^= 1;
    stamps.push(json!({"name": "a changed signature byte", "proof": [g.clone()], "removed": [], "stamp": hex(&bad), "expect": "invalid", "fault": "signature"}));
    let swapped = {
        let body = Envelope::split(&st).unwrap().body.to_vec();
        doc::frame(
            DocType::Stamp,
            &body,
            vec![doc::sign(DocType::Stamp, &body, &mesh.machines[1]).unwrap()],
        )
    };
    stamps.push(json!({"name": "signed by a key it does not carry", "proof": [g.clone()], "removed": [], "stamp": hex(&swapped), "expect": "invalid", "fault": "signer"}));

    // Requests.
    let mut requests = Vec::new();
    let nk = seeded(0x41);
    let req = Request {
        pin,
        key: public(&nk),
        name: "nas".into(),
        created_at_ms: T0,
        role: Role::Member,
        web_key: Some(cosigner_key().public_key().as_ref().try_into().unwrap()),
    };
    let invite_secret = [0x77u8; 32];
    let invite = Invite::from_secret(&invite_secret);
    let plain = request::signed_request(&req, &nk, None).unwrap();
    let body = req.encode();
    let fixed_phrase = words::phrase(&body).join(" ");
    requests.push(json!({"name": "a request", "frame": hex(&plain), "pin": hex(&pin), "expect": "valid", "fault": null,
        "request_hash": hex(&doc::request_hash(&body)), "phrase": fixed_phrase, "invite_secret": null, "invite_vouches": null}));
    let tagged = request::signed_request(&req, &nk, Some(&invite)).unwrap();
    requests.push(json!({"name": "a request with its invite tag", "frame": hex(&tagged), "pin": hex(&pin), "expect": "valid", "fault": null,
        "request_hash": hex(&doc::request_hash(&body)), "phrase": fixed_phrase, "invite_secret": hex(&invite_secret), "invite_id": hex(&invite.id), "invite_vouches": true}));
    requests.push(json!({"name": "a tag checked with another invite", "frame": hex(&tagged), "pin": hex(&pin), "expect": "valid", "fault": null,
        "request_hash": hex(&doc::request_hash(&body)), "phrase": fixed_phrase, "invite_secret": hex(&[0x78u8; 32]), "invite_vouches": false}));
    let mut wrong_tag = invite.tag(&body);
    wrong_tag.bytes[0] ^= 1;
    let mistagged = doc::frame(
        DocType::Request,
        &body,
        vec![doc::sign(DocType::Request, &body, &nk).unwrap(), wrong_tag],
    );
    requests.push(json!({"name": "a wrong tag under the right invite id", "frame": hex(&mistagged), "pin": hex(&pin), "expect": "valid", "fault": null,
        "request_hash": hex(&doc::request_hash(&body)), "phrase": fixed_phrase, "invite_secret": hex(&invite_secret), "invite_id": hex(&invite.id), "invite_vouches": false}));
    let mut other_pin2 = pin;
    other_pin2[0] ^= 1;
    requests.push(json!({"name": "a request for another mesh", "frame": hex(&plain), "pin": hex(&other_pin2), "expect": "invalid", "fault": "other-mesh"}));
    let forged = doc::frame(
        DocType::Request,
        &body,
        vec![doc::sign(DocType::Request, &body, op).unwrap()],
    );
    requests.push(json!({"name": "signed by another key", "frame": hex(&forged), "pin": hex(&pin), "expect": "invalid", "fault": "signer"}));
    let tag_only = doc::frame(DocType::Request, &body, vec![invite.tag(&body)]);
    requests.push(json!({"name": "a tag without a signature", "frame": hex(&tag_only), "pin": hex(&pin), "expect": "invalid", "fault": "attestation-set"}));

    // Sequences: order and removal.
    let mut sequences = Vec::new();
    let s2 = mesh.successor(
        &mesh.genesis,
        &s1,
        2,
        mesh.members(&[0, 1, 2, 3]),
        vec![],
        op,
    );
    let s2n = book.put("s2", &s2);
    let removes = mesh.successor(
        &mesh.genesis,
        &s1,
        2,
        mesh.members(&[0, 1]),
        vec![id(&mesh.machines[2])],
        op,
    );
    let removesn = book.put("s2-removes", &removes);
    let adds = mesh.successor(
        &mesh.genesis,
        &s1,
        2,
        mesh.members(&[0, 1, 2, 3]),
        vec![],
        &mesh.operators[1],
    );
    let addsn = book.put("s2-adds", &adds);
    let stale = roster(
        linked_head(1, 3, T0 + 3, pin, hash_of(&s1), pin),
        authority(&mesh.recovery, &[op]),
        mesh.members(&[0, 1, 2]),
        vec![],
    );
    let stalen = book.put("recovery-from-old-view", &sign(&stale, &mesh.recovery));
    let thief = mesh.successor(
        &mesh.genesis,
        &s1,
        900,
        mesh.members(&[0]),
        vec![id(&mesh.machines[1])],
        op,
    );
    let thiefn = book.put("stolen-key-far-ahead", &thief);
    let seq_list: Vec<(&str, Vec<Vec<String>>)> = vec![
        (
            "R1 an older roster after a newer one",
            vec![vec![g.clone(), s2n.clone()], vec![g.clone(), s1n.clone()]],
        ),
        (
            "R4 the removing roster first",
            vec![
                vec![g.clone(), removesn.clone()],
                vec![g.clone(), addsn.clone()],
            ],
        ),
        (
            "R4 the adding roster first",
            vec![
                vec![g.clone(), addsn.clone()],
                vec![g.clone(), removesn.clone()],
            ],
        ),
        (
            "R5 the thief first",
            vec![
                vec![g.clone(), thiefn.clone()],
                vec![g.clone(), stalen.clone()],
            ],
        ),
        (
            "R5 recovery first",
            vec![
                vec![g.clone(), stalen.clone()],
                vec![g.clone(), thiefn.clone()],
            ],
        ),
        (
            "R8 a removal, then a stale recovery",
            vec![
                vec![g.clone(), removesn.clone()],
                vec![g.clone(), stalen.clone()],
            ],
        ),
        (
            "an invalid offer changes nothing",
            vec![
                vec![g.clone(), s1n.clone()],
                vec![g.clone(), "body-flipped".into()],
            ],
        ),
    ];
    let mut seq_list: Vec<(String, Option<String>, Vec<Vec<String>>)> = seq_list
        .into_iter()
        .map(|(n, o)| (n.to_owned(), None, o))
        .collect();
    seq_list.extend(recovery_cases(&mesh, &mut book, &mut case));
    for (name, checkpoint, offers) in seq_list {
        let mut held = start(pin, &mesh.genesis, checkpoint.as_deref());
        let frames: Vec<Vec<Vec<u8>>> = offers
            .iter()
            .map(|o| o.iter().map(|n| unhex(&book.frames[n])).collect())
            .collect();
        let steps = play(&mut held, &frames);
        sequences.push(json!({
            "name": name, "checkpoint": checkpoint, "offers": offers, "steps": steps,
        }));
    }

    // Freshness.
    let window = u64::from(chain::DEFAULT_STAMP_WINDOW_S) * 1000;
    let late = stamp(
        pin,
        &mesh.genesis,
        &mesh.genesis_roster,
        T0 + window,
        keeper,
    );
    let future = stamp(
        pin,
        &mesh.genesis,
        &mesh.genesis_roster,
        T0 + 10 * window,
        keeper,
    );
    let no_keeper = book.put(
        "no-keeper",
        &mesh.successor(
            &mesh.genesis,
            &mesh.genesis,
            1,
            mesh.members(&[1, 2]),
            vec![],
            op,
        ),
    );
    let fresh_cases = vec![
        (
            "fresh on its own signing time",
            vec![g.clone()],
            vec![],
            T0 + 1,
        ),
        (
            "a stamp extends the window",
            vec![g.clone()],
            vec![hex(&late)],
            T0 + window + 10,
        ),
        (
            "stale after the window",
            vec![g.clone()],
            vec![hex(&late)],
            T0 + 3 * window,
        ),
        (
            "clock behind the roster",
            vec![g.clone()],
            vec![],
            T0 - chain::CLOCK_TOLERANCE_MS - 1,
        ),
        (
            "only a future stamp would keep it fresh",
            vec![g.clone()],
            vec![hex(&future)],
            T0 + 2 * window,
        ),
        (
            "the future stamp counts once the clock reaches it",
            vec![g.clone()],
            vec![hex(&future)],
            T0 + 10 * window,
        ),
        (
            "no keeper, no window",
            vec![g.clone(), no_keeper],
            vec![],
            T0 + 400 * window,
        ),
    ];
    let mut freshness = Vec::new();
    for (name, proof, stamps_hex, now) in fresh_cases {
        let frames: Vec<Vec<u8>> = proof.iter().map(|n| unhex(&book.frames[n])).collect();
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let verified = Proof::verify(&pin, &refs).unwrap();
        let held = Held {
            pin,
            checkpoint: pin,
            removed: verified.roster.roster.removed.iter().copied().collect(),
            proof: verified,
        };
        let verified: Vec<doc::Stamp> = stamps_hex
            .iter()
            .map(|s| chain::verify_stamp(&held, &unhex(s)).unwrap())
            .collect();
        let (answer, until) = match chain::freshness(&held, &verified, now) {
            Freshness::Fresh { until_ms } => ("fresh", Some(until_ms)),
            Freshness::Unbounded => ("unbounded", None),
            Freshness::Stale { since_ms } => ("stale", Some(since_ms)),
            Freshness::ClockRefused(_) => ("clock", None),
        };
        freshness.push(json!({"name": name, "proof": proof, "stamps": stamps_hex, "now_ms": now, "expect": answer, "boundary_ms": until}));
    }

    // Derivation.
    let mut derivation = Vec::new();
    for entropy in [[0u8; 32], [0x7f; 32], [0x5a; 32]] {
        let s = Secret::from_entropy(entropy);
        derivation.push(json!({
            "entropy": hex(&entropy),
            "words": s.words().to_string(),
            "recovery_seed": hex(&s.recovery_seed()[..]),
            "recovery_public": hex(s.recovery_key().unwrap().public_key().as_ref()),
            "web_authority_scalar": hex(&s.web_authority_scalar()[..]),
            "web_authority_public": hex(s.web_authority_key().unwrap().public_key().as_ref()),
        }));
    }

    // Proof outcomes. Each case is checked here as it is written, so a
    // case cannot be published with an outcome this verifier does not give.
    let mut proofs_out = Vec::new();
    for p in proofs {
        let mut p = p;
        // A name ending "[pin <hex>]" carries its own pin.
        let name = p["name"].as_str().unwrap().to_owned();
        if let Some((n, rest)) = name.split_once(" [pin ") {
            p["name"] = json!(n);
            p["pin"] = json!(rest.trim_end_matches(']'));
        }
        let frames: Vec<Vec<u8>> = p["frames"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| unhex(&book.frames[n.as_str().unwrap()]))
            .collect();
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let case_pin = p["pin"]
            .as_str()
            .map_or(pin, |h| unhex(h).try_into().unwrap());
        let result = Proof::verify(&case_pin, &refs);
        assert_eq!(
            result.as_ref().err().map(|f| f.0),
            p["fault"].as_str(),
            "{}",
            p["name"]
        );
        if let Ok(v) = result {
            p["roster_hash"] = json!(hex(&v.roster.hash));
            p["epoch"] = json!(v.roster.roster.head.epoch);
            p["number"] = json!(v.roster.roster.head.number);
            p["mode"] = json!(v.roster.roster.mode as u8);
        }
        proofs_out.push(p);
    }

    json!({
        "format": "koi-certmesh vectors v1",
        "note": "Test values only. Every key comes from a fixed seed and protects nothing.",
        "pin": hex(&pin),
        "frames": book.frames,
        "proofs": proofs_out,
        "stamps": stamps,
        "requests": requests,
        "sequences": sequences,
        "freshness": freshness,
        "derivation": derivation,
        "words": word_cases(&mesh),
        "mdns_tags": mdns_tag_cases(&pin),
        "counts": COUNTS.iter().map(|(k, n)| (k.to_string(), json!(n))).collect::<serde_json::Map<_, _>>(),
    })
}

fn frames_of(v: &Value, book: &Value) -> Vec<Vec<u8>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|n| unhex(book[n.as_str().unwrap()].as_str().unwrap()))
        .collect()
}

fn fault_or_ok<T>(r: Result<T, Fault>) -> (String, Option<String>) {
    match r {
        Ok(_) => ("valid".into(), None),
        Err(f) => ("invalid".into(), Some(f.0.into())),
    }
}

#[test]
fn write_vectors() {
    if std::env::var("KOI_WRITE_VECTORS").as_deref() != Ok("1") {
        return;
    }
    let text = serde_json::to_string_pretty(&generate()).unwrap();
    std::fs::write(PATH, text + "\n").unwrap();
}

#[test]
fn published_vectors_hold() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let book = &v["frames"];
    let pin: Hash = unhex(v["pin"].as_str().unwrap()).try_into().unwrap();
    let mut count = 0;
    for p in v["proofs"].as_array().unwrap() {
        let frames = frames_of(&p["frames"], book);
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        // A case may name its own pin, for a first roster that is not
        // the file's.
        let case_pin = p["pin"]
            .as_str()
            .map_or(pin, |h| unhex(h).try_into().unwrap());
        let result = Proof::verify(&case_pin, &refs);
        if let Ok(proof) = &result {
            assert_eq!(
                hex(&proof.roster.hash),
                p["roster_hash"].as_str().unwrap(),
                "{}",
                p["name"]
            );
            assert_eq!(
                Some(proof.roster.roster.mode as u64),
                p["mode"].as_u64(),
                "{}",
                p["name"]
            );
            // One spelling: the verified body is the encoding of its value.
            assert_eq!(
                proof.roster.roster.encode(),
                Envelope::split(&proof.roster.bytes).unwrap().body
            );
        }
        let (expect, fault) = fault_or_ok(result);
        assert_eq!(expect, p["expect"].as_str().unwrap(), "{}", p["name"]);
        assert_eq!(fault.as_deref(), p["fault"].as_str(), "{}", p["name"]);
        count += 1;
    }
    for s in v["stamps"].as_array().unwrap() {
        let frames = frames_of(&s["proof"], book);
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let removed = s["removed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| unhex(k.as_str().unwrap()).try_into().unwrap())
            .collect();
        let held = Held {
            pin,
            proof: Proof::verify(&pin, &refs).unwrap(),
            checkpoint: pin,
            removed,
        };
        let (expect, fault) = fault_or_ok(chain::verify_stamp(
            &held,
            &unhex(s["stamp"].as_str().unwrap()),
        ));
        assert_eq!(expect, s["expect"].as_str().unwrap(), "{}", s["name"]);
        assert_eq!(fault.as_deref(), s["fault"].as_str(), "{}", s["name"]);
        count += 1;
    }
    for r in v["requests"].as_array().unwrap() {
        let pin: Hash = unhex(r["pin"].as_str().unwrap()).try_into().unwrap();
        let result = request::verify_request(&pin, &unhex(r["frame"].as_str().unwrap()));
        if let Ok(req) = &result {
            assert_eq!(hex(&req.hash), r["request_hash"].as_str().unwrap());
            assert_eq!(
                words::phrase(&req.body).join(" "),
                r["phrase"].as_str().unwrap()
            );
            if let Some(secret) = r["invite_secret"].as_str() {
                let invite = Invite::from_secret(&unhex(secret).try_into().unwrap());
                assert_eq!(
                    Some(invite.vouches(req)),
                    r["invite_vouches"].as_bool(),
                    "{}",
                    r["name"]
                );
            }
        }
        let (expect, fault) = fault_or_ok(result);
        assert_eq!(expect, r["expect"].as_str().unwrap(), "{}", r["name"]);
        assert_eq!(fault.as_deref(), r["fault"].as_str(), "{}", r["name"]);
        count += 1;
    }
    for s in v["sequences"].as_array().unwrap() {
        let genesis = unhex(book["genesis"].as_str().unwrap());
        let mut held = start(pin, &genesis, s["checkpoint"].as_str());
        let offers: Vec<Vec<Vec<u8>>> = s["offers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| frames_of(o, book))
            .collect();
        assert_eq!(json!(play(&mut held, &offers)), s["steps"], "{}", s["name"]);
        count += 1;
    }
    for f in v["freshness"].as_array().unwrap() {
        let frames = frames_of(&f["proof"], book);
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let verified = Proof::verify(&pin, &refs).unwrap();
        let held = Held {
            pin,
            checkpoint: pin,
            removed: verified.roster.roster.removed.iter().copied().collect(),
            proof: verified,
        };
        let stamps: Vec<doc::Stamp> = f["stamps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| chain::verify_stamp(&held, &unhex(s.as_str().unwrap())).unwrap())
            .collect();
        let answer = match chain::freshness(&held, &stamps, f["now_ms"].as_u64().unwrap()) {
            Freshness::Fresh { until_ms } => ("fresh", Some(until_ms)),
            Freshness::Unbounded => ("unbounded", None),
            Freshness::Stale { since_ms } => ("stale", Some(since_ms)),
            Freshness::ClockRefused(_) => ("clock", None),
        };
        assert_eq!(answer.0, f["expect"].as_str().unwrap(), "{}", f["name"]);
        assert_eq!(answer.1, f["boundary_ms"].as_u64(), "{}", f["name"]);
        count += 1;
    }
    for d in v["derivation"].as_array().unwrap() {
        let s = Secret::from_words(d["words"].as_str().unwrap()).unwrap();
        assert_eq!(
            hex(s.recovery_key().unwrap().public_key().as_ref()),
            d["recovery_public"].as_str().unwrap()
        );
        assert_eq!(
            hex(s.web_authority_key().unwrap().public_key().as_ref()),
            d["web_authority_public"].as_str().unwrap()
        );
        count += 1;
    }
    for w in v["words"].as_array().unwrap() {
        let (expect, fault) = fault_or_ok(Secret::from_words(w["text"].as_str().unwrap()));
        assert_eq!(expect, w["expect"].as_str().unwrap(), "{}", w["name"]);
        assert_eq!(fault.as_deref(), w["fault"].as_str(), "{}", w["name"]);
        count += 1;
    }
    for t in v["mdns_tags"].as_array().unwrap() {
        let pin: Hash = unhex(t["pin"].as_str().unwrap()).try_into().unwrap();
        let key: Hash = unhex(t["key"].as_str().unwrap()).try_into().unwrap();
        let day = u32::try_from(t["day"].as_u64().unwrap()).unwrap();
        assert_eq!(
            crate::mdns_tag::tag(&pin, &key, day),
            t["tag"].as_str().unwrap(),
            "{}",
            t["name"]
        );
        count += 1;
    }
    for (kind, n) in COUNTS {
        assert_eq!(v[kind].as_array().unwrap().len(), n, "{kind}");
        assert_eq!(v["counts"][kind], json!(n), "{kind}");
    }
    assert_eq!(count, COUNTS.iter().map(|(_, n)| n).sum::<usize>());
}

type Sequence = (String, Option<String>, Vec<Vec<String>>);
type Case<'a> = dyn FnMut(&str, Vec<String>, Result<(), Fault>) + 'a;

/// Restores, replaced recovery keys, the checkpoint and the bound on
/// remembered removals (ADR-048 section 3, as revised; R14 to R20).
fn recovery_cases(mesh: &Mesh, book: &mut Book, case: &mut Case<'_>) -> Vec<Sequence> {
    let pin = mesh.pin;
    let op = &mesh.operators[0];
    let g = "genesis".to_owned();
    let s1 = unhex(&book.frames["s1"]);
    let m = |i: usize| id(&mesh.machines[i]);
    let ops = |root: &PqdsaKeyPair| authority(root, &[op]);
    let mut seqs: Vec<Sequence> = Vec::new();
    let seq = |name: &str, offers: Vec<Vec<&str>>| -> Sequence {
        (
            name.into(),
            None,
            offers
                .into_iter()
                .map(|o| o.into_iter().map(str::to_owned).collect())
                .collect(),
        )
    };

    // Document rules.
    let mut with_removed = mesh.genesis_roster.clone();
    with_removed.removed = vec![m(3)];
    let first_removed = sign(&with_removed, &mesh.recovery);
    case(
        &format!(
            "a first roster carrying removals [pin {}]",
            hex(&hash_of(&first_removed))
        ),
        vec![book.put("first-with-removals", &first_removed)],
        Err(Fault("genesis-removed")),
    );
    let mut restoring = parse(&s1);
    restoring.head.number = 2;
    restoring.restored = vec![m(1)];
    case(
        "R16 an operator roster restores a key",
        vec![
            g.clone(),
            book.put("operator-restores", &sign(&restoring, op)),
        ],
        Err(Fault("restore-outside-epoch-start")),
    );
    let unlisted = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        5,
        ops(&mesh.recovery),
        mesh.members(&[0, 1]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let mut body = parse(&unlisted);
    body.restored = vec![m(3)];
    case(
        "a restore names a key the roster does not list",
        vec![
            g.clone(),
            book.put("restores-unlisted", &sign(&body, &mesh.recovery)),
        ],
        Err(Fault("restored-unlisted")),
    );

    let mut first_restored = mesh.genesis_roster.clone();
    first_restored.restored = vec![m(0)];
    let first_restored = sign(&first_restored, &mesh.recovery);
    case(
        &format!(
            "a first roster restoring a key [pin {}]",
            hex(&hash_of(&first_restored))
        ),
        vec![book.put("first-with-restored", &first_restored)],
        Err(Fault("genesis-removed")),
    );
    let mut unordered = parse(&unlisted);
    unordered.members = mesh.members(&[0, 1, 2]);
    unordered.normalize();
    unordered.restored = vec![m(1), m(2)];
    unordered.restored.sort_unstable();
    unordered.restored.reverse();
    case(
        "restored keys out of order",
        vec![
            g.clone(),
            book.put(
                "restored-out-of-order",
                &resign(&unordered.encode(), &mesh.recovery),
            ),
        ],
        Err(Fault("restored-order")),
    );
    case("an empty proof", vec![], Err(Fault("proof-length")));
    case(
        "255 frames are read: the second fails on its own",
        vec![g.clone(); 255],
        Err(Fault("genesis-elsewhere")),
    );
    case(
        "256 frames, checked before any frame is read",
        vec![g.clone(); 256],
        Err(Fault("proof-length")),
    );

    // R14: a stolen operator key removes every other machine.
    let thief = mesh.successor(
        &mesh.genesis,
        &s1,
        50,
        mesh.members(&[0]),
        vec![m(1), m(2)],
        op,
    );
    let thiefn = book.put("thief-removes-all", &thief);
    let restore = epoch_start(
        pin,
        &mesh.genesis,
        &thief,
        60,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![m(1), m(2)],
        &mesh.recovery,
        None,
    );
    let restoren = book.put("recovery-restores", &restore);
    case(
        "a recovery roster restores keys",
        vec![g.clone(), restoren.clone()],
        Ok(()),
    );
    seqs.push(seq(
        "R14 the thief's removals, then a recovery that restores",
        vec![vec![&g, &thiefn], vec![&g, &restoren]],
    ));
    seqs.push(seq(
        "R14 the recovery first, then the thief's removals",
        vec![vec![&g, &restoren], vec![&g, &thiefn]],
    ));

    // R15: a removal the recovery did not restore, then one more roster
    // signed with the words.
    let thief2 = mesh.successor(
        &mesh.genesis,
        &s1,
        40,
        mesh.members(&[0, 1]),
        vec![m(2)],
        op,
    );
    let thief2n = book.put("thief-removes-m2", &thief2);
    let plain = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        41,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let plainn = book.put("recovery-restores-nothing", &plain);
    let again = epoch_start(
        pin,
        &plain,
        &plain,
        42,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![m(2)],
        &mesh.recovery,
        None,
    );
    let againn = book.put("second-recovery-restores", &again);
    seqs.push(seq(
        "R15 a removal the recovery left, then a second recovery",
        vec![
            vec![&g, &thief2n],
            vec![&g, &plainn],
            vec![&g, &plainn, &againn],
        ],
    ));

    seqs.push(seq("the first roster offered alone", vec![vec![&g]]));

    // R6's price: an epoch start that neither lists nor carries a removed
    // key forgets it.
    let leaves = epoch_start(
        pin,
        &mesh.genesis,
        &thief2,
        43,
        ops(&mesh.recovery),
        mesh.members(&[0, 1]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let leavesn = book.put("recovery-leaves-a-removal-out", &leaves);
    seqs.push(seq(
        "an epoch start forgets a removal it neither lists nor carries",
        vec![vec![&g, &thief2n], vec![&g, &leavesn]],
    ));

    // R17, R18, R19: replacing the recovery key.
    let new_root = seeded(0x13);
    let replace = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        10,
        ops(&new_root),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        Some(&new_root),
    );
    let replacen = book.put("recovery-key-replaced", &replace);
    case(
        "the recovery key is replaced with both signatures",
        vec![g.clone(), replacen.clone()],
        Ok(()),
    );
    let unsigned = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        10,
        ops(&new_root),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    case(
        "R19 a new recovery key without its own signature",
        vec![g.clone(), book.put("new-recovery-unsigned", &unsigned)],
        Err(Fault("new-recovery-missing")),
    );
    let other = seeded(0x15);
    let wrong_id = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        10,
        ops(&new_root),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        Some(&other),
    );
    case(
        "the new-key signature from another key",
        vec![g.clone(), book.put("new-recovery-other-key", &wrong_id)],
        Err(Fault("attestation-set")),
    );
    let needless = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        10,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        Some(&mesh.recovery),
    );
    case(
        "a new-key signature where the recovery key is unchanged",
        vec![g.clone(), book.put("new-recovery-needless", &needless)],
        Err(Fault("attestation-set")),
    );
    let mut op_body = parse(&s1);
    op_body.head.number = 3;
    let extra = vec![new_recovery_signature(&op_body.encode(), &new_root)];
    case(
        "a new-key signature on an operator roster",
        vec![
            g.clone(),
            book.put("new-recovery-on-operator", &sign_with(&op_body, op, extra)),
        ],
        Err(Fault("attestation-set")),
    );
    let moved = {
        let target = Envelope::split(&replace).unwrap();
        let mut elsewhere = parse(&replace);
        elsewhere.head.number += 1;
        assert_ne!(elsewhere.encode(), target.body);
        let mut attestations = target.attestations.clone();
        let stolen = new_recovery_signature(&elsewhere.encode(), &new_root);
        attestations.retain(|a| a.kind != AttestationKind::NewRecovery);
        attestations.push(stolen);
        doc::frame(DocType::Roster, target.body, attestations)
    };
    case(
        "the new key's signature over another body",
        vec![g.clone(), book.put("new-recovery-moved", &moved)],
        Err(Fault("signature")),
    );
    let old_after = epoch_start(
        pin,
        &replace,
        &replace,
        11,
        ops(&mesh.recovery),
        mesh.members(&[0]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    case(
        "R17 the replaced key signs the next epoch",
        vec![
            g.clone(),
            replacen.clone(),
            book.put("replaced-key-next-epoch", &old_after),
        ],
        Err(Fault("signer")),
    );
    let rival = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        20,
        ops(&mesh.recovery),
        mesh.members(&[0, 1]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let rivaln = book.put("old-words-restart-epoch", &rival);
    let rival2 = epoch_start(
        pin,
        &rival,
        &rival,
        21,
        ops(&mesh.recovery),
        mesh.members(&[0]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let rival2n = book.put("old-words-later-epoch", &rival2);
    seqs.push(seq(
        "R17 a member holding the checkpoint",
        vec![
            vec![&g, &replacen],
            vec![&g, &rivaln],
            vec![&g, &rivaln, &rival2n],
        ],
    ));
    seqs.push(seq(
        "R17 a member without the checkpoint follows the old words",
        vec![
            vec![&g, &rivaln],
            vec![&g, &rivaln, &rival2n],
            vec![&g, &replacen],
        ],
    ));
    seqs.push((
        "R17 a join string that carries the checkpoint".into(),
        Some(hex(&hash_of(&replace))),
        vec![
            vec![g.clone(), rivaln.clone()],
            vec![g.clone(), replacen.clone()],
            vec![g.clone(), rivaln.clone(), rival2n.clone()],
        ],
    ));
    let other_root = seeded(0x14);
    let replace_b = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        11,
        ops(&other_root),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        Some(&other_root),
    );
    let replace_bn = book.put("recovery-key-replaced-rival", &replace_b);
    seqs.push(seq(
        "R18 two replacements: the lower first",
        vec![vec![&g, &replacen], vec![&g, &replace_bn]],
    ));
    seqs.push(seq(
        "R18 two replacements: the higher first",
        vec![vec![&g, &replace_bn], vec![&g, &replacen]],
    ));

    // The standby: it starts an epoch that keeps the keys, cannot change
    // them, and its retirement by the recovery key is a checkpoint.
    let standby = seeded(0x12);
    let mut with_standby = ops(&mesh.recovery);
    with_standby.recovery.push(RecoveryKey {
        role: RecoveryRole::Standby,
        key: public(&standby),
    });
    let add = epoch_start(
        pin,
        &mesh.genesis,
        &s1,
        30,
        with_standby.clone(),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let addn = book.put("recovery-adds-standby", &add);
    case(
        "the recovery key adds a standby",
        vec![g.clone(), addn.clone()],
        Ok(()),
    );
    let by_standby = epoch_start(
        pin,
        &add,
        &add,
        31,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &standby,
        None,
    );
    case(
        "R19 a standby changes the recovery-level keys",
        vec![
            g.clone(),
            addn.clone(),
            book.put("standby-retires-itself", &by_standby),
        ],
        Err(Fault("recovery-change-signer")),
    );
    let retire = epoch_start(
        pin,
        &add,
        &add,
        32,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    let retiren = book.put("recovery-retires-standby", &retire);
    case(
        "the recovery key retires a standby",
        vec![g.clone(), addn.clone(), retiren.clone()],
        Ok(()),
    );
    let standby_rival = epoch_start(
        pin,
        &add,
        &add,
        40,
        with_standby,
        mesh.members(&[0]),
        vec![],
        vec![],
        &standby,
        None,
    );
    let standby_rivaln = book.put("retired-standby-restarts-epoch", &standby_rival);
    seqs.push(seq(
        "a retired standby cannot lead a member that saw the retirement",
        vec![vec![&g, &addn, &retiren], vec![&g, &addn, &standby_rivaln]],
    ));

    // R20: removals of keys nobody holds, past the bound, then recovery.
    let fake = |batch: u32| -> Vec<doc::KeyId> {
        (0..doc::MAX_REMOVED as u32)
            .map(|i| {
                let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
                c.update(b"koi-certmesh/test-fake-key/v1\0");
                c.update(&batch.to_be_bytes());
                c.update(&i.to_be_bytes());
                c.finish().as_ref().try_into().unwrap()
            })
            .collect()
    };
    let mut previous = s1.clone();
    let mut offers: Vec<Vec<String>> = Vec::new();
    for batch in 0..5u32 {
        let f = mesh.successor(
            &mesh.genesis,
            &previous,
            100 + u64::from(batch),
            mesh.members(&[0, 1, 2]),
            fake(batch),
            op,
        );
        offers.push(vec![
            g.clone(),
            book.put(&format!("thief-fake-removals-{batch}"), &f),
        ]);
        previous = f;
    }
    let recover = epoch_start(
        pin,
        &mesh.genesis,
        &previous,
        200,
        ops(&mesh.recovery),
        mesh.members(&[0, 1, 2]),
        vec![],
        vec![],
        &mesh.recovery,
        None,
    );
    offers.push(vec![
        g.clone(),
        book.put("recovery-after-fake-removals", &recover),
    ]);
    seqs.push((
        "R20 removals past the bound, then recovery".into(),
        None,
        offers,
    ));
    seqs
}

/// Typed words: separators, case, count, list and checksum (format 12).
fn word_cases(_mesh: &Mesh) -> Vec<Value> {
    let words = Secret::from_entropy([0u8; 32]).words().to_string();
    let list: Vec<&str> = words.split(' ').collect();
    let mut out = Vec::new();
    let mut push = |name: &str, text: String| {
        let (expect, fault) = fault_or_ok(Secret::from_words(&text));
        out.push(json!({"name": name, "text": text, "expect": expect, "fault": fault}));
    };
    push("the sheet as written", words.clone());
    push(
        "upper case, tabs and line breaks",
        list.iter()
            .enumerate()
            .map(|(i, w)| {
                format!(
                    "{}{}",
                    w.to_ascii_uppercase(),
                    if i % 2 == 0 { "\t" } else { "\r\n" }
                )
            })
            .collect(),
    );
    push(
        "a vertical tab between two words",
        words.replacen(' ', "\u{b}", 1),
    );
    push("23 words", list[..23].join(" "));
    push(
        "a word not on the list",
        format!("{} koiwordx", list[..23].join(" ")),
    );
    let checksum = list
        .iter()
        .map(|w| format!("{} {w}", list[..23].join(" ")))
        .find(|t| matches!(Secret::from_words(t), Err(Fault("words-checksum"))))
        .unwrap();
    push("one wrong word on the list", checksum);
    out
}

/// The day's mDNS tag (format section 13). The key ids are fixed test
/// bytes, not keys.
fn mdns_tag_cases(pin: &Hash) -> Vec<Value> {
    let a = [0x31u8; 32];
    let b = [0x32u8; 32];
    let other_pin = [0xaau8; 32];
    [
        ("a member's tag", pin, &a, 20_000u32),
        ("the same member the next day", pin, &a, 20_001),
        ("another member the same day", pin, &b, 20_000),
        ("the same member in another mesh", &other_pin, &a, 20_000),
    ]
    .into_iter()
    .map(|(name, pin, key, day)| {
        json!({"name": name, "pin": hex(pin), "key": hex(key), "day": day,
            "tag": crate::mdns_tag::tag(pin, key, day)})
    })
    .collect()
}
