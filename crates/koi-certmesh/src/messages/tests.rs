//! The message table: every kind reads back what was written, appears only
//! where its row allows, and is refused outside its limits before anything
//! is allocated for it.

use super::*;
use crate::testkit::*;

fn samples() -> Vec<Message> {
    let mesh = Mesh::new();
    let roster = parse(&mesh.genesis);
    let stamp = stamp(mesh.pin, &mesh.genesis, &roster, T0, &mesh.machines[0]);
    vec![
        Message::Open {
            port: 7447,
            accepts: true,
            versions: vec![2, 3],
        },
        Message::Proof(vec![mesh.genesis.clone()]),
        Message::Stamps(vec![stamp.clone(), stamp]),
        Message::Request(vec![1, 2, 3]),
        Message::Shown,
        Message::Decide(false),
        Message::Holds {
            summary: Summary {
                epoch: 1,
                number: 2,
                roster: [7; 32],
                stamps: vec![5, 6],
            },
            answered: true,
        },
        Message::Holds {
            summary: Summary {
                epoch: 0,
                number: 0,
                roster: [8; 32],
                stamps: vec![],
            },
            answered: false,
        },
        Message::Ask(What::Roster),
        Message::Ask(What::Stamps),
        Message::AskAddresses(vec![[1; 32], [2; 32]]),
        Message::Addresses(vec![
            ([1; 32], "10.0.0.1:7447".parse().unwrap()),
            ([2; 32], "[fd00::1]:7447".parse().unwrap()),
        ]),
        Message::Call(9, b"{}".to_vec()),
        Message::Answer(9, b"{}".to_vec()),
        Message::Recover,
        Message::Challenge(vec![([3; 32], vec![1, 2, 3]), ([4; 32], vec![])]),
        Message::Possession {
            index: 1,
            signature: vec![9; crate::document::SIGNATURE],
        },
        Message::Kept(vec![(T0, mesh.genesis.clone()), (T0 + 1, vec![1, 2])]),
        Message::Refuses(vec![[5; 32]]),
    ]
}

fn parse(frame: &[u8]) -> crate::document::Roster {
    let e = crate::document::Envelope::split(frame).unwrap();
    crate::document::Roster::parse(e.body).unwrap()
}

fn part_of(m: &Message) -> Part {
    let code = encode(m)[0];
    KINDS.iter().find(|k| k.code == code).unwrap().parts[0]
}

async fn read_one(bytes: &[u8], part: Part) -> io::Result<Option<Message>> {
    let mut r = bytes;
    read(&mut r, part, None).await
}

#[test]
fn every_kind_has_one_row_and_one_code() {
    let mut codes: Vec<u8> = KINDS.iter().map(|k| k.code).collect();
    codes.sort();
    codes.dedup();
    assert_eq!(codes.len(), KINDS.len());
    for k in KINDS {
        assert!(k.min <= k.max, "{}", k.name);
        assert!(!k.parts.is_empty(), "{}", k.name);
    }
}

#[test]
fn a_stamp_frame_is_the_size_the_table_allows() {
    let mesh = Mesh::new();
    let s = stamp(
        mesh.pin,
        &mesh.genesis,
        &parse(&mesh.genesis),
        T0,
        &mesh.machines[0],
    );
    assert_eq!(s.len(), STAMP_FRAME);
}

#[tokio::test]
async fn every_kind_reads_back_what_was_written_where_its_row_allows() {
    for m in samples() {
        let bytes = encode(&m);
        let part = part_of(&m);
        assert_eq!(read_one(&bytes, part).await.unwrap(), Some(m.clone()));
        let row = KINDS.iter().find(|k| k.code == bytes[0]).unwrap();
        for other in [Part::Opening, Part::Knock, Part::Link, Part::Recovery] {
            if !row.parts.contains(&other) {
                let e = read_one(&bytes, other).await.unwrap_err();
                assert!(
                    e.to_string().contains("not expected here"),
                    "{} in {other:?}",
                    row.name
                );
            }
        }
    }
    assert_eq!(read_one(&[], Part::Link).await.unwrap(), None);
}

#[tokio::test]
async fn a_length_outside_its_row_is_refused_before_anything_is_read() {
    for k in KINDS {
        let part = k.parts[0];
        let mut too_long = vec![k.code];
        too_long.extend_from_slice(&(k.max as u32 + 1).to_be_bytes());
        // No payload follows: a reader that tried to read one would fail
        // with an end of stream, not with the length.
        let e = read_one(&too_long, part).await.unwrap_err();
        assert!(e.to_string().ends_with("length"), "{}: {e}", k.name);
        if k.min > 0 {
            let mut too_short = vec![k.code];
            too_short.extend_from_slice(&(k.min as u32 - 1).to_be_bytes());
            let e = read_one(&too_short, part).await.unwrap_err();
            assert!(e.to_string().ends_with("length"), "{}: {e}", k.name);
        }
    }
    assert!(read_one(&[99, 0, 0, 0, 0], Part::Link).await.is_err());
}

#[tokio::test]
async fn a_proof_is_checked_frame_by_frame_and_a_stamp_frame_is_bounded() {
    let mesh = Mesh::new();
    // Another mesh's first roster: signed by another recovery key.
    let other = sign(&mesh.genesis_roster, &seeded(0x99));
    let bytes = encode(&Message::Proof(vec![other]));
    let mut r = &bytes[..];
    let e = read(&mut r, Part::Knock, Some(&mesh.pin))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("proof frame refused"), "{e}");
    let mut r = &bytes[..];
    assert!(read(&mut r, Part::Knock, None).await.is_ok());
    // One stamp longer than a stamp frame.
    let long = encode(&Message::Stamps(vec![vec![0; STAMP_FRAME + 1]]));
    assert!(
        read_one(&long, Part::Link)
            .await
            .unwrap_err()
            .to_string()
            .contains("frame length")
    );
    // A count that promises more than the length holds.
    let mut lying = encode(&Message::Stamps(vec![]));
    lying[5..7].copy_from_slice(&3u16.to_be_bytes());
    assert!(read_one(&lying, Part::Link).await.is_err());
}

#[tokio::test]
async fn malformed_payloads_are_refused() {
    let cases: Vec<Vec<u8>> = vec![
        // decide 2
        vec![5, 0, 0, 0, 1, 2],
        // ask 3
        vec![10, 0, 0, 0, 1, 3],
        // open with no version
        vec![12, 0, 0, 0, 4, 0x1d, 0x1f, 1, 0],
        // open with accepts 2
        vec![12, 0, 0, 0, 6, 0x1d, 0x1f, 2, 1, 0, 2],
        // holds whose count disagrees with its length
        {
            let mut h = encode(&holds(true));
            h[5 + 49..5 + 51].copy_from_slice(&2u16.to_be_bytes());
            h
        },
        // holds whose answered flag is 2
        {
            let mut h = encode(&holds(true));
            h[5 + 48] = 2;
            h
        },
        // a challenge whose evidence is longer than the message
        {
            let mut c = encode(&Message::Challenge(vec![([3; 32], vec![1])]));
            c[5 + 1 + 32 + 3] = 2;
            c
        },
        // a challenge with no key
        {
            let mut c = encode(&Message::Challenge(vec![([3; 32], vec![1, 2, 3])]));
            c[5] = 0;
            c
        },
        // refuses whose count disagrees with its length
        vec![17, 0, 0, 0, 2, 0, 1],
        // kept that promises a roster it does not hold
        vec![16, 0, 0, 0, 2, 0, 1],
        // an address of family 5
        {
            let mut a = encode(&Message::Addresses(vec![(
                [1; 32],
                "10.0.0.1:1".parse().unwrap(),
            )]));
            a[5 + 2 + 32] = 5;
            a
        },
    ];
    for c in cases {
        let part = KINDS.iter().find(|k| k.code == c[0]).unwrap().parts[0];
        assert!(read_one(&c, part).await.is_err(), "{c:?}");
    }
}

fn holds(answered: bool) -> Message {
    Message::Holds {
        summary: Summary {
            epoch: 0,
            number: 0,
            roster: [0; 32],
            stamps: vec![1],
        },
        answered,
    }
}

#[test]
fn the_common_version_is_the_highest_both_speak() {
    assert_eq!(common_version(&[1, 2, 3], &[2, 3, 4]), Some(3));
    assert_eq!(common_version(&[2], &[3]), None);
}
