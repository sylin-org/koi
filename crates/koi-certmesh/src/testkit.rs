//! Builders for test meshes. Every key here is generated for a test or
//! derived from a fixed seed that is labelled as a test value.
use super::{
    chain::DEFAULT_STAMP_WINDOW_S,
    document::{
        self as doc, Attestation, Authority, DocType, Duties, Evidence, Hash, Head, KeyId, Link,
        Member, OperatorKey, PublicKey, RecoveryKey, RecoveryRole, Role, Roster, Stamp,
    },
};
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

pub const SUFFIX: &str = "home.internal";

/// A key from a fixed 32-byte seed. Test value.
pub fn seeded(seed: u8) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[seed; 32]).unwrap()
}

pub fn public(key: &PqdsaKeyPair) -> PublicKey {
    PublicKey::from_slice(key.public_key().as_ref()).unwrap()
}

pub fn id(key: &PqdsaKeyPair) -> KeyId {
    public(key).id()
}

pub fn authority(recovery: &PqdsaKeyPair, operators: &[&PqdsaKeyPair]) -> Authority {
    let mut operators: Vec<OperatorKey> = operators
        .iter()
        .enumerate()
        .map(|(i, k)| OperatorKey {
            key: public(k),
            name: format!("operator-{i}"),
        })
        .collect();
    operators.sort_by_key(|o| o.key.id());
    Authority {
        recovery: vec![RecoveryKey {
            role: RecoveryRole::Recovery,
            key: public(recovery),
        }],
        operators,
        cosigner: None,
        stamp_window_s: DEFAULT_STAMP_WINDOW_S,
        suffix: SUFFIX.into(),
        web: None,
    }
}

pub fn member(key: KeyId, name: &str, duties: u8) -> Member {
    Member {
        key,
        name: name.into(),
        duties: Duties(duties),
        evidence: Evidence::Invite,
        role: Role::Member,
        web: None,
        renewal: None,
        guest: None,
    }
}

pub fn roster(
    head: Head,
    authority: Authority,
    members: Vec<Member>,
    removed: Vec<KeyId>,
) -> Roster {
    let mut roster = Roster {
        head,
        authority,
        members,
        guests: Vec::new(),
        removed,
        restored: Vec::new(),
        mode: doc::Mode::Automatic,
        join: None,
        revocations: None,
    };
    roster.normalize();
    roster
}

/// A roster that starts epoch `anchor + 1`, signed by `signer` (a
/// recovery-level key of `anchor`). `new_root` is the new recovery key,
/// which signs too when the roster names it for the first time.
#[allow(clippy::too_many_arguments)]
pub fn epoch_start(
    pin: Hash,
    anchor: &[u8],
    previous: &[u8],
    number: u64,
    authority: Authority,
    members: Vec<Member>,
    removed: Vec<KeyId>,
    restored: Vec<KeyId>,
    signer: &PqdsaKeyPair,
    new_root: Option<&PqdsaKeyPair>,
) -> Vec<u8> {
    let anchor_roster = Roster::parse(doc::Envelope::split(anchor).unwrap().body).unwrap();
    let mut r = roster(
        linked_head(
            anchor_roster.head.epoch + 1,
            number,
            T0 + number,
            pin,
            hash_of(previous),
            hash_of(anchor),
        ),
        authority,
        members,
        removed,
    );
    r.restored = restored;
    r.normalize();
    let extra = new_root
        .map(|k| new_recovery_signature(&r.encode(), k))
        .into_iter()
        .collect();
    sign_with(&r, signer, extra)
}

/// The kind-4 attestation a new recovery key gives a roster body.
pub fn new_recovery_signature(body: &[u8], key: &PqdsaKeyPair) -> Attestation {
    let mut a = doc::sign(DocType::Roster, b"", key).unwrap();
    let message = doc::signing_message_with(doc::label::ROSTER_NEW_RECOVERY, body);
    let mut signature = vec![0; doc::SIGNATURE];
    let n = key.sign(&message, &mut signature).unwrap();
    signature.truncate(n);
    a.kind = doc::AttestationKind::NewRecovery;
    a.bytes = signature;
    a
}

pub fn genesis_head(signed_at_ms: u64) -> Head {
    Head {
        epoch: 0,
        number: 0,
        signed_at_ms,
        link: None,
    }
}

pub fn linked_head(
    epoch: u64,
    number: u64,
    signed_at_ms: u64,
    pin: Hash,
    previous: Hash,
    anchor: Hash,
) -> Head {
    Head {
        epoch,
        number,
        signed_at_ms,
        link: Some(Link {
            pin,
            previous,
            anchor,
        }),
    }
}

pub fn sign(roster: &Roster, key: &PqdsaKeyPair) -> Vec<u8> {
    doc::signed_roster(roster, key, Vec::new()).unwrap()
}

pub fn sign_with(roster: &Roster, key: &PqdsaKeyPair, extra: Vec<Attestation>) -> Vec<u8> {
    doc::signed_roster(roster, key, extra).unwrap()
}

pub fn hash_of(frame: &[u8]) -> Hash {
    doc::roster_hash(doc::Envelope::split(frame).unwrap().body)
}

pub fn stamp(
    pin: Hash,
    roster_frame: &[u8],
    roster: &Roster,
    at_ms: u64,
    keeper: &PqdsaKeyPair,
) -> Vec<u8> {
    let body = Stamp {
        pin,
        roster: hash_of(roster_frame),
        epoch: roster.head.epoch,
        number: roster.head.number,
        stamped_at_ms: at_ms,
        keeper: public(keeper),
    }
    .encode();
    let a = doc::sign(DocType::Stamp, &body, keeper).unwrap();
    doc::frame(DocType::Stamp, &body, vec![a])
}

/// A small mesh: the recovery key from fixed words, two operator keys and
/// four machines, the first of them a keeper.
pub struct Mesh {
    pub recovery: PqdsaKeyPair,
    pub operators: Vec<PqdsaKeyPair>,
    pub machines: Vec<PqdsaKeyPair>,
    pub genesis: Vec<u8>,
    pub genesis_roster: Roster,
    pub pin: Hash,
}

pub const T0: u64 = 1_800_000_000_000;

impl Mesh {
    pub fn new() -> Self {
        let recovery = seeded(0x11);
        let operators = vec![seeded(0x21), seeded(0x22)];
        let machines: Vec<PqdsaKeyPair> = (0..4).map(|i| seeded(0x31 + i)).collect();
        let genesis_roster = roster(
            genesis_head(T0),
            authority(&recovery, &[&operators[0], &operators[1]]),
            vec![member(id(&machines[0]), "keeper", Duties::KEEPER)],
            vec![],
        );
        let genesis = sign(&genesis_roster, &recovery);
        let pin = hash_of(&genesis);
        Self {
            recovery,
            operators,
            machines,
            genesis,
            genesis_roster,
            pin,
        }
    }

    pub fn members(&self, which: &[usize]) -> Vec<Member> {
        which
            .iter()
            .map(|i| {
                let duties = if *i == 0 { Duties::KEEPER } else { 0 };
                member(id(&self.machines[*i]), &format!("m{i}"), duties)
            })
            .collect()
    }

    /// An operator-signed successor anchored on `anchor` (its epoch's
    /// first roster) and replacing `previous`.
    pub fn successor(
        &self,
        anchor: &[u8],
        previous: &[u8],
        number: u64,
        members: Vec<Member>,
        removed: Vec<KeyId>,
        signer: &PqdsaKeyPair,
    ) -> Vec<u8> {
        let anchor_roster = doc::Roster::parse(doc::Envelope::split(anchor).unwrap().body).unwrap();
        let r = roster(
            linked_head(
                anchor_roster.head.epoch,
                number,
                T0 + number,
                self.pin,
                hash_of(previous),
                hash_of(anchor),
            ),
            anchor_roster.authority.clone(),
            members,
            removed,
        );
        sign(&r, signer)
    }
}
