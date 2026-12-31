//! Carrier-independent member messages. Payloads are opaque to Koi. A relay
//! forwards the signed packet unchanged, without acquiring the author's role.
use super::{CertmeshNode, CredentialError as Error, MachineKeyId, SpacePin};
use crate::kernel::sync::MutexRecoverExt;
use age::pq::{Identity, Recipient};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use koi_roster::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const CARD: &[u8] = b"koi/recipient/age-pq/v1\0";
const MESSAGE: &[u8] = b"koi/message/v1\0";
const MAX_BYTES: usize = 32768;
const MAX_GROUP: usize = 32;
const KEY_TTL: u64 = 300_000;
const MAX_TTL: u64 = 120_000;
type Result<T> = std::result::Result<T, Error>;

fn invalid(reason: &str) -> Error {
    Error::BadRequest(reason.into())
}
fn reject(reason: &str) -> Error {
    Error::Forbidden(reason.into())
}
fn inactive() -> Error {
    Error::Unavailable("current mesh membership required".into())
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Internal("message serialization failed".into()))
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub service: String,
    pub purpose: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Origin {
    scope: Scope,
    mesh: SpacePin,
    roster: String,
    sender: MachineKeyId,
    issued_ms: u64,
    expires_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signed<T> {
    body: T,
    signature: Signature,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecipientKey {
    origin: Origin,
    public_key: String,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Protection {
    Signed,
    Confidential,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Header {
    origin: Origin,
    protection: Protection,
    audience: Vec<MachineKeyId>,
    correlation: String,
    id: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Packet {
    header: Header,
    // Base64url of plaintext (signed) or a complete age file (confidential).
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SendRequest {
    pub scope: Scope,
    pub audience: Vec<MachineKeyId>,
    pub correlation: String,
    pub ttl_ms: u64,
    pub payload: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EncryptRequest {
    pub message: SendRequest,
    pub recipients: Vec<Signed<RecipientKey>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpenRequest {
    pub scope: Scope,
    pub packet: Signed<Packet>,
    pub expected_sender: Option<MachineKeyId>,
    pub expected_correlation: Option<String>,
    pub expected_audience: Option<Vec<MachineKeyId>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verified {
    header: Header,
    payload: String,
}

#[derive(Default)]
pub(super) struct Mailbox {
    // Process-local, never persisted or exported. Each service and purpose
    // gets a separate key. A new roster invalidates all previous certificates.
    keys: Mutex<BTreeMap<Scope, Arc<Identity>>>,
}

impl Mailbox {
    fn identity(&self, scope: &Scope, create: bool) -> Result<Arc<Identity>> {
        let mut keys = self.keys.lock_or_recover();
        if let Some(key) = keys.get(scope) {
            return Ok(key.clone());
        }
        if !create {
            return Err(reject("no active recipient key"));
        }
        if keys.len() >= 128 {
            return Err(Error::Busy("recipient key capacity reached".into()));
        }
        let identity = Arc::new(Identity::generate());
        keys.insert(scope.clone(), identity.clone());
        Ok(identity)
    }
}

struct Membership {
    pin: SpacePin,
    roster: String,
    own: MachineKeyId,
}

impl Membership {
    fn current(node: &CertmeshNode) -> Result<Self> {
        node.current_runtime()
            .route_state(|store, key| {
                Some(Self {
                    pin: store.pin()?.clone(),
                    roster: store.current()?.hash.clone(),
                    own: key.key_id(),
                })
            })
            .ok_or_else(inactive)
    }

    fn member(&self, node: &CertmeshNode, id: &MachineKeyId) -> Result<PublicKey> {
        node.current_runtime()
            .route_state(|store, _| {
                let signed = store.current()?;
                if signed.hash != self.roster || !store.is_listed(id) {
                    return None;
                }
                Some(signed.body.member(id)?.public_key.clone())
            })
            .ok_or_else(|| reject("unknown or revoked member, or roster changed"))
    }

    fn origin(&self, scope: Scope, now: u64, ttl: u64) -> Origin {
        Origin {
            scope,
            mesh: self.pin.clone(),
            roster: self.roster.clone(),
            sender: self.own.clone(),
            issued_ms: now,
            expires_ms: now.saturating_add(ttl),
        }
    }

    fn check_origin(&self, o: &Origin, scope: &Scope, now: u64, limit: u64) -> Result<()> {
        if o.mesh != self.pin {
            return Err(reject("wrong mesh"));
        }
        if o.roster != self.roster {
            return Err(reject("stale roster"));
        }
        if &o.scope != scope {
            return Err(reject("wrong service or purpose"));
        }
        if o.issued_ms > now.saturating_add(5_000)
            || o.expires_ms <= now
            || o.expires_ms <= o.issued_ms
            || o.expires_ms - o.issued_ms > limit
        {
            return Err(reject("expired or invalid validity interval"));
        }
        Ok(())
    }

    fn sign<T: Serialize>(&self, node: &CertmeshNode, label: &[u8], body: T) -> Result<Signed<T>> {
        let bytes = encode(&body)?;
        let signature = node
            .current_runtime()
            .route_state(|store, key| {
                if store.current()?.hash != self.roster || key.key_id() != self.own {
                    return None;
                }
                key.sign_with_label(label, &bytes).ok()
            })
            .ok_or_else(inactive)?;
        Ok(Signed { body, signature })
    }

    fn verify<T: Serialize>(
        &self,
        node: &CertmeshNode,
        label: &[u8],
        sender: &MachineKeyId,
        signed: &Signed<T>,
    ) -> Result<()> {
        self.member(node, sender)?
            .verify_with_label(label, &encode(&signed.body)?, &signed.signature)
            .map_err(|_| reject("invalid member signature"))
    }
}

fn payload(raw: &str) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() > MAX_BYTES.div_ceil(3) * 4 {
        return Err(invalid("payload exceeds 32 KiB"));
    }
    let data = Zeroizing::new(
        B64.decode(raw)
            .map_err(|_| invalid("invalid base64url payload"))?,
    );
    if data.len() > MAX_BYTES {
        return Err(invalid("payload exceeds 32 KiB"));
    }
    Ok(data)
}

fn validate_header(h: &Header) -> Result<()> {
    if h.audience.is_empty()
        || h.audience.len() > MAX_GROUP
        || !h.audience.windows(2).all(|w| w[0] < w[1])
    {
        return Err(invalid("expected 1 to 32 unique, ordered audience members"));
    }
    if h.id.len() != 32
        || !h.id.bytes().all(|b| b.is_ascii_hexdigit())
        || !(1..=128).contains(&h.correlation.len())
        || !h.correlation.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(invalid("invalid message id or correlation"));
    }
    Ok(())
}

impl CertmeshNode {
    pub(crate) fn recipient_key(&self, scope: Scope, now: u64) -> Result<Signed<RecipientKey>> {
        let m = Membership::current(self)?;
        let key = self.mailbox.identity(&scope, true)?;
        m.sign(
            self,
            CARD,
            RecipientKey {
                origin: m.origin(scope, now, KEY_TTL),
                public_key: key.to_public().to_string(),
            },
        )
    }

    pub(crate) fn sign_message(&self, req: SendRequest, now: u64) -> Result<Signed<Packet>> {
        self.seal(req, None, now)
    }

    pub(crate) fn encrypt_message(&self, req: EncryptRequest, now: u64) -> Result<Signed<Packet>> {
        self.seal(req.message, Some(req.recipients), now)
    }

    fn seal(
        &self,
        mut req: SendRequest,
        keys: Option<Vec<Signed<RecipientKey>>>,
        now: u64,
    ) -> Result<Signed<Packet>> {
        if !(1..=MAX_TTL).contains(&req.ttl_ms) {
            return Err(invalid("ttl_ms must be 1..120000"));
        }
        let m = Membership::current(self)?;
        if req.audience.len() > MAX_GROUP {
            return Err(invalid("audience too large"));
        }
        req.audience.sort();
        let header = Header {
            origin: m.origin(req.scope, now, req.ttl_ms),
            protection: if keys.is_some() {
                Protection::Confidential
            } else {
                Protection::Signed
            },
            audience: req.audience,
            correlation: req.correlation,
            id: format!("{:032x}", rand::random::<u128>()),
        };
        validate_header(&header)?;
        payload(&req.payload)?;
        let data = if let Some(keys) = keys {
            let recipients = self.recipients(&m, &header, keys, now)?;
            // Bind the encrypted content to its original signed header. A different
            // authorized signer cannot re-label someone else's opaque ciphertext.
            let inner = Zeroizing::new(encode(&Verified {
                header: header.clone(),
                payload: req.payload,
            })?);
            let encryptor = age::Encryptor::with_recipients(
                recipients.iter().map(|r| r as &dyn age::Recipient),
            )
            .map_err(|_| invalid("unsupported recipient"))?;
            let mut writer = encryptor
                .wrap_output(Vec::new())
                .map_err(|_| invalid("encryption failed"))?;
            writer
                .write_all(&inner)
                .map_err(|_| invalid("encryption failed"))?;
            B64.encode(writer.finish().map_err(|_| invalid("encryption failed"))?)
        } else {
            for id in &header.audience {
                m.member(self, id)?;
            }
            req.payload
        };
        m.check_origin(
            &header.origin,
            &header.origin.scope,
            self.message_now(),
            MAX_TTL,
        )?;
        m.sign(self, MESSAGE, Packet { header, data })
    }

    fn recipients(
        &self,
        m: &Membership,
        h: &Header,
        keys: Vec<Signed<RecipientKey>>,
        now: u64,
    ) -> Result<Vec<Recipient>> {
        if keys.len() != h.audience.len() {
            return Err(invalid("one recipient key required per audience member"));
        }
        let mut seen = BTreeSet::new();
        let mut result = Vec::new();
        for key in keys {
            let origin = &key.body.origin;
            if !h.audience.contains(&origin.sender) || !seen.insert(origin.sender.clone()) {
                return Err(reject("recipient list differs from audience"));
            }
            m.check_origin(origin, &h.origin.scope, now, KEY_TTL)?;
            m.verify(self, CARD, &origin.sender, &key)?;
            if key.body.public_key.len() > 4096 {
                return Err(invalid("invalid recipient key"));
            }
            result.push(
                key.body
                    .public_key
                    .parse()
                    .map_err(|_| invalid("invalid recipient key"))?,
            );
        }
        Ok(result)
    }

    pub(crate) fn open_message(
        &self,
        req: OpenRequest,
        required: Protection,
        now: u64,
    ) -> Result<Verified> {
        let m = Membership::current(self)?;
        let packet = &req.packet.body;
        let h = &packet.header;
        validate_header(h)?;
        if h.protection != required {
            return Err(reject("wrong protection mode"));
        }
        m.check_origin(&h.origin, &req.scope, now, MAX_TTL)?;
        if !h.audience.contains(&m.own)
            || req
                .expected_sender
                .as_ref()
                .is_some_and(|s| s != &h.origin.sender)
            || req
                .expected_correlation
                .as_ref()
                .is_some_and(|s| s != &h.correlation)
            || req.expected_audience.is_some_and(|mut a| {
                a.sort();
                a != h.audience
            })
        {
            return Err(reject("unexpected sender, audience or correlation"));
        }
        m.verify(self, MESSAGE, &h.origin.sender, &req.packet)?;
        for id in &h.audience {
            m.member(self, id)?;
        }
        let verified = match required {
            Protection::Signed => {
                payload(&packet.data)?;
                Verified {
                    header: h.clone(),
                    payload: packet.data.clone(),
                }
            }
            Protection::Confidential => {
                if packet.data.len() > 256 * 1024 {
                    return Err(invalid("oversized packet"));
                }
                let identity = self.mailbox.identity(&req.scope, false)?;
                let data = B64
                    .decode(&packet.data)
                    .map_err(|_| invalid("invalid ciphertext"))?;
                let raw = Zeroizing::new(
                    age::decrypt(identity.as_ref(), &data)
                        .map_err(|_| reject("decryption failed"))?,
                );
                let inner: Verified =
                    serde_json::from_slice(&raw).map_err(|_| reject("invalid sealed payload"))?;
                if inner.header != *h {
                    return Err(reject("sealed header mismatch"));
                }
                payload(&inner.payload)?;
                inner
            }
        };
        if !self.route_current(&m.roster) {
            return Err(inactive());
        }
        m.check_origin(&h.origin, &req.scope, self.message_now(), MAX_TTL)?;
        Ok(verified)
    }
}

#[cfg(test)]
mod tests;
