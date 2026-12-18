//! The shipped Certmesh readers, from `crates/koi-certmesh`, and a fixed
//! mesh for the targets that need one.
pub use koi_certmesh::{
    chain, container, cosign, document, grants, join_string, messages, recovery, request, web_root,
};

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use document::{
    Authority, Duties, Evidence, Member, Mode, RecoveryKey, RecoveryRole, Role, Roster,
};

/// A fixed genesis for the proof target. Test values from fixed seeds.
pub fn fixture() -> (document::Hash, Vec<u8>, PqdsaKeyPair) {
    let recovery = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x11; 32]).unwrap();
    let operator = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x21; 32]).unwrap();
    let keeper = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x31; 32]).unwrap();
    let pk = |k: &PqdsaKeyPair| document::PublicKey::from_slice(k.public_key().as_ref()).unwrap();
    let roster = Roster {
        head: document::Head {
            epoch: 0,
            number: 0,
            signed_at_ms: 1_800_000_000_000,
            link: None,
        },
        authority: Authority {
            recovery: vec![RecoveryKey {
                role: RecoveryRole::Recovery,
                key: pk(&recovery),
            }],
            operators: vec![document::OperatorKey {
                key: pk(&operator),
                name: "operator".into(),
            }],
            cosigner: None,
            stamp_window_s: chain::DEFAULT_STAMP_WINDOW_S,
            suffix: "home.internal".into(),
            web: None,
        },
        members: vec![Member {
            key: pk(&keeper).id(),
            name: "keeper".into(),
            duties: Duties(Duties::KEEPER),
            evidence: Evidence::Invite,
            role: Role::Member,
            web: None,
        }],
        guests: vec![],
        removed: vec![],
        restored: vec![],
        mode: Mode::Automatic,
        join: None,
        revocations: None,
    };
    let frame = document::signed_roster(&roster, &recovery, vec![]).unwrap();
    let pin = document::roster_hash(document::Envelope::split(&frame).unwrap().body);
    (pin, frame, operator)
}
