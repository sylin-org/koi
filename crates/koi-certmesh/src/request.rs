//! A newcomer's request and the invite that can vouch for it
//! (ADR-048 section 4). The request is public and self-signed. An invite
//! keys a MAC over it, so the invite never crosses the network.
use super::{
    chain::verify_signature,
    document::{
        self as doc, Attestation, AttestationKind, DocType, Envelope, Fault, Hash, PublicKey,
        Request, Result,
    },
};
use aws_lc_rs::{constant_time, hkdf, hmac};
use zeroize::Zeroizing;

pub mod label {
    pub const INVITE_SALT: &[u8] = b"koi-certmesh/invite/v1";
    pub const INVITE_ID: &[u8] = b"id";
    pub const INVITE_MAC: &[u8] = b"mac";
}

pub const INVITE_SECRET: usize = 32;

/// A request whose self-signature was checked over the received bytes.
#[derive(Clone, Debug)]
pub struct Verified {
    pub request: Request,
    pub hash: Hash,
    pub body: Vec<u8>,
    /// The invite id and tag, unchecked until the invite's holder checks it.
    pub tag: Option<Attestation>,
}

pub fn verify_request(pin: &Hash, bytes: &[u8]) -> Result<Verified> {
    let envelope = Envelope::split(bytes)?;
    if envelope.doc_type != DocType::Request {
        return Err(Fault("document-type"));
    }
    let (signature, tag) = match envelope.attestations.as_slice() {
        [s] if s.kind == AttestationKind::Signature => (s, None),
        [s, t] if s.kind == AttestationKind::Signature && t.kind == AttestationKind::InviteTag => {
            (s, Some(t.clone()))
        }
        _ => return Err(Fault("attestation-set")),
    };
    let start = Request::KEY_OFFSET;
    let key = envelope
        .body
        .get(start..start + doc::PUBLIC_KEY)
        .ok_or(Fault("truncated"))?;
    let key = PublicKey::from_slice(key)?;
    if key.id() != signature.id {
        return Err(Fault("signer"));
    }
    verify_signature(&key, &envelope.signed_message(), &signature.bytes)?;
    let request = Request::parse(envelope.body)?;
    if &request.pin != pin {
        return Err(Fault("other-mesh"));
    }
    Ok(Verified {
        hash: doc::request_hash(envelope.body),
        body: envelope.body.to_vec(),
        request,
        tag,
    })
}

/// The two keys an invite secret yields: its public id and its MAC key.
pub struct Invite {
    pub id: Hash,
    mac: Zeroizing<[u8; 32]>,
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

impl Invite {
    pub fn from_secret(secret: &[u8; INVITE_SECRET]) -> Self {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, label::INVITE_SALT).extract(secret);
        let mut id = [0u8; 32];
        let mut mac = Zeroizing::new([0u8; 32]);
        prk.expand(&[label::INVITE_ID], Len32)
            .and_then(|okm| okm.fill(&mut id))
            .expect("HKDF");
        prk.expand(&[label::INVITE_MAC], Len32)
            .and_then(|okm| okm.fill(&mut mac[..]))
            .expect("HKDF");
        Self { id, mac }
    }

    fn tag_bytes(&self, body: &[u8]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.mac[..]);
        let mut context = hmac::Context::with_key(&key);
        context.update(doc::label::INVITE_TAG);
        context.update(body);
        context.sign().as_ref().try_into().expect("32 bytes")
    }

    pub fn tag(&self, body: &[u8]) -> Attestation {
        Attestation {
            kind: AttestationKind::InviteTag,
            id: self.id,
            bytes: self.tag_bytes(body).to_vec(),
        }
    }

    /// Whether a verified request carries this invite's valid tag.
    pub fn vouches(&self, request: &Verified) -> bool {
        request.tag.as_ref().is_some_and(|t| {
            t.id == self.id
                && constant_time::verify_slices_are_equal(&t.bytes, &self.tag_bytes(&request.body))
                    .is_ok()
        })
    }
}

/// Builds and signs a request frame.
pub fn signed_request(
    request: &Request,
    key: &aws_lc_rs::signature::PqdsaKeyPair,
    invite: Option<&Invite>,
) -> Result<Vec<u8>> {
    let body = request.encode();
    let mut attestations = vec![doc::sign(DocType::Request, &body, key)?];
    if let Some(invite) = invite {
        attestations.push(invite.tag(&body));
    }
    Ok(doc::frame(DocType::Request, &body, attestations))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{document::Role, testkit::*};

    fn request(pin: Hash, name: &str) -> (Request, aws_lc_rs::signature::PqdsaKeyPair) {
        let key = seeded(0x41);
        (
            Request {
                pin,
                key: public(&key),
                name: name.into(),
                created_at_ms: T0,
                role: Role::Member,
                web_key: None,
            },
            key,
        )
    }

    #[test]
    fn a_request_is_self_signed_and_names_its_mesh() {
        let mesh = Mesh::new();
        let (r, key) = request(mesh.pin, "nas");
        let frame = signed_request(&r, &key, None).unwrap();
        let v = verify_request(&mesh.pin, &frame).unwrap();
        assert_eq!(v.request, r);
        let mut other = mesh.pin;
        other[3] ^= 1;
        assert_eq!(
            verify_request(&other, &frame).err(),
            Some(Fault("other-mesh"))
        );
        // Signed by another key than the one it carries.
        let body = r.encode();
        let a = doc::sign(DocType::Request, &body, &mesh.operators[0]).unwrap();
        let forged = doc::frame(DocType::Request, &body, vec![a]);
        assert_eq!(
            verify_request(&mesh.pin, &forged).err(),
            Some(Fault("signer"))
        );
    }

    #[test]
    fn an_invite_tag_vouches_only_for_the_request_it_was_made_over() {
        let mesh = Mesh::new();
        let invite = Invite::from_secret(&[0x77; 32]);
        let other = Invite::from_secret(&[0x78; 32]);
        let (r, key) = request(mesh.pin, "nas");
        let frame = signed_request(&r, &key, Some(&invite)).unwrap();
        let v = verify_request(&mesh.pin, &frame).unwrap();
        assert!(invite.vouches(&v));
        assert!(!other.vouches(&v));
        // The same tag moved onto a different request.
        let (r2, key2) = request(mesh.pin, "printer");
        let body2 = r2.encode();
        let moved = doc::frame(
            DocType::Request,
            &body2,
            vec![
                doc::sign(DocType::Request, &body2, &key2).unwrap(),
                invite.tag(&r.encode()),
            ],
        );
        let v2 = verify_request(&mesh.pin, &moved).unwrap();
        assert!(!invite.vouches(&v2));
        // The invite secret appears nowhere in the frame.
        assert!(!frame.windows(32).any(|w| w == [0x77; 32]));
    }
}
