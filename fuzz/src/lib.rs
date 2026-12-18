//! The shipped Certmesh readers, from `crates/koi-certmesh`, and a fixed
//! mesh for the targets that need one.
pub use koi_certmesh::{
    chain, container, cosign, document, grants, join_string, messages, recovery, request, web,
    web_root,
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
            renewal: None,
            guest: None,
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

/// The fixed mesh with the web branch (Phase 7): founded with fixed TEST
/// words, the keeper's machine and renewal authorities signed, and the
/// keeper's own branch in a throwaway folder, for the `web` target.
pub struct WebFixture {
    pub roster: Roster,
    pub me: document::KeyId,
    pub suffix_authority: Vec<u8>,
    pub branch: std::sync::Arc<web::branch::Branch>,
}

pub fn web_fixture() -> &'static WebFixture {
    static FIXTURE: std::sync::OnceLock<WebFixture> = std::sync::OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (_, frame, _) = fixture();
        let mut roster = Roster::parse(document::Envelope::split(&frame).unwrap().body).unwrap();
        let me = roster.members[0].key;
        let dir = std::env::temp_dir().join(format!("koi-fuzz-web-{}", std::process::id()));
        let clock: koi_certmesh::links::Clock = std::sync::Arc::new(|| 1_800_000_000_000);
        let branch = web::branch::Branch::open(dir, None, clock).unwrap();
        // TEST words: a fixed entropy.
        let words = koi_certmesh::words::Secret::from_entropy([0x5a; 32]);
        web::found_first(
            &mut roster,
            &words,
            Some(branch.point()),
            Some(branch.next_renewal_point().unwrap()),
            1_800_000_000_000,
        )
        .unwrap();
        let suffix_authority = roster.authority.web.as_ref().unwrap().authority.clone();
        WebFixture {
            roster,
            me,
            suffix_authority,
            branch,
        }
    })
}

/// The fixed mesh with guests (Phase 8): the web fixture's roster with the
/// keeper holding the guest-issuer duty, the ACME guest `gw`, the suffix
/// authority's key from the fixed TEST words, an issuer's desk holding one
/// released binding, and the operator key, for the `guests` target.
pub struct GuestFixture {
    pub roster: Roster,
    pub me: document::KeyId,
    pub suffix_authority: Vec<u8>,
    pub suffix_key: Vec<u8>,
    pub desk: std::sync::Mutex<web::guests::Desk>,
}

pub fn guest_fixture() -> &'static GuestFixture {
    static FIXTURE: std::sync::OnceLock<GuestFixture> = std::sync::OnceLock::new();
    FIXTURE.get_or_init(|| {
        let w = web_fixture();
        let mut roster = w.roster.clone();
        roster.members[0].duties = Duties(Duties::KEEPER | Duties::GUEST_ISSUER);
        roster.guests.push(document::Guest {
            name: "gw".into(),
            address: std::net::IpAddr::from([192, 168, 1, 1]),
            route: document::GuestRoute::Acme,
            account: None,
        });
        // TEST words: a fixed entropy.
        let words = koi_certmesh::words::Secret::from_entropy([0x5a; 32]);
        let suffix_key = web::suffix_key(&roster, &words, false).unwrap().to_vec();
        let mut desk = web::guests::Desk::default();
        desk.release("gw", [7; 32], 1_800_000_000_000).unwrap();
        GuestFixture {
            me: w.me,
            suffix_authority: w.suffix_authority.clone(),
            roster,
            suffix_key,
            desk: std::sync::Mutex::new(desk),
        }
    })
}
