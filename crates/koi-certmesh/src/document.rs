//! The three signed Certmesh documents: roster, stamp and request.
//!
//! Each document has exactly one valid byte string. Fields come in a fixed
//! order with explicit lengths, every list is strictly sorted, and nothing
//! may follow the last field. A signature covers a label naming the
//! document type and version, followed by the body exactly as received.
//! [`docs/reference/certmesh-format.md`](../../docs/reference/certmesh-format.md)
//! is the specification. This module is its reference reader and writer.
use aws_lc_rs::digest;
use std::net::IpAddr;

/// The one format version this build reads and writes.
pub const VERSION: u8 = 1;
/// Room for a 250-member roster with a web authority certificate for
/// every member (ADR-048 plan, named limits).
pub const MAX_FRAME: usize = 256 * 1024;
/// FIPS 204 sizes for ML-DSA-65.
pub const PUBLIC_KEY: usize = 1952;
pub const SIGNATURE: usize = 3309;
pub const HASH: usize = 32;
/// A stamp's frame: its body and its one signature are fixed in size.
pub const STAMP_FRAME: usize = 5391;
/// An uncompressed P-256 point, the only classical key the roster carries.
pub const POINT: usize = 65;
/// Bounds on lists. The frame limit is what binds in practice; these
/// stop a count field from promising more than a frame could hold.
pub const MAX_RECOVERY_KEYS: usize = 2;
pub const MAX_OPERATORS: usize = 8;
pub const MAX_MEMBERS: usize = 1024;
pub const MAX_GUESTS: usize = 256;
pub const MAX_REMOVED: usize = 4096;
/// A restored key is a listed member, so the member limit binds.
pub const MAX_RESTORED: usize = MAX_MEMBERS;
pub const MAX_ATTESTATIONS: usize = 3;
/// A DER certificate or revocation list. Web certificates are a few
/// hundred bytes. The list grows with removed authorities.
pub const MAX_DER: usize = 8 * 1024;
pub const MAX_LIST_DER: usize = 64 * 1024 - 1;
pub const MAX_COSIGNATURE: usize = 512;
pub const MAX_APPLICATION: usize = 64;
/// A DNS label and a DNS name (RFC 1035).
pub const MAX_LABEL: usize = 63;
pub const MAX_NAME: usize = 253;
/// The role name under the mesh suffix at which the guest issuer serves
/// ACME (ADR-048 section 6). No member or guest may take it.
pub const GUEST_ISSUER_ROLE: &str = "acme";
/// Bounds on the stamp window the recovery key may set. An hour lets a
/// keeper miss one stamp interval; a week bounds how long a cut-off
/// member trusts a removed machine.
pub const MIN_STAMP_WINDOW_S: u32 = 60 * 60;
pub const MAX_STAMP_WINDOW_S: u32 = 7 * 24 * 60 * 60;
/// A waiting list a keeper holds during one join window.
pub const MAX_WAITING: u16 = 1024;

/// Domain-separation labels. They are new names and leave the frozen
/// labels of STACK-0001 alone.
pub mod label {
    pub const ROSTER: &[u8] = b"koi-certmesh/roster/v1\0";
    /// The new recovery key's own signature over a roster that first
    /// names it (attestation kind 4).
    pub const ROSTER_NEW_RECOVERY: &[u8] = b"koi-certmesh/roster-new-recovery/v1\0";
    pub const STAMP: &[u8] = b"koi-certmesh/stamp/v1\0";
    pub const REQUEST: &[u8] = b"koi-certmesh/request/v1\0";
    pub const ROSTER_HASH: &[u8] = b"koi-certmesh/roster-hash/v1\0";
    pub const REQUEST_HASH: &[u8] = b"koi-certmesh/request-hash/v1\0";
    pub const KEY_ID: &[u8] = b"koi-certmesh/key-id/v1\0";
    pub const COSIGNER_ID: &[u8] = b"koi-certmesh/cosigner-id/v1\0";
    pub const INVITE_TAG: &[u8] = b"koi-certmesh/invite-tag/v1\0";
    /// OpenSSH SSHSIG namespace for a security-key co-signature.
    pub const COSIGN_NAMESPACE: &[u8] = b"koi-certmesh-roster-v1";
}

pub type Hash = [u8; HASH];
pub type KeyId = [u8; HASH];

/// Why a document was refused. The code is stable and the test vectors
/// record it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault(pub &'static str);

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Fault {}

pub type Result<T> = std::result::Result<T, Fault>;

fn tagged_hash(label: &[u8], parts: &[&[u8]]) -> Hash {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(label);
    for part in parts {
        context.update(part);
    }
    context
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 output")
}

/// The identity of an ML-DSA-65 public key.
pub fn key_id(key: &PublicKey) -> KeyId {
    tagged_hash(label::KEY_ID, &[&key.0[..]])
}

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(pub Box<[u8; PUBLIC_KEY]>);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", hex(&key_id(self)[..8]))
    }
}

impl PublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let array: [u8; PUBLIC_KEY] = bytes.try_into().map_err(|_| Fault("key-length"))?;
        Ok(Self(Box::new(array)))
    }
    pub fn id(&self) -> KeyId {
        key_id(self)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A hash as [`hex`] writes it, space around it ignored; `None` for
/// anything else.
pub fn hash_from_hex(text: &str) -> Option<Hash> {
    let text = text.trim();
    if text.len() != 2 * HASH || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; HASH];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------- reading

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Fault("truncated"))?;
        let out = self.bytes.get(self.at..end).ok_or(Fault("truncated"))?;
        self.at = end;
        Ok(out)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("exact length"))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Fault("non-canonical-flag")),
        }
    }
    fn key(&mut self) -> Result<PublicKey> {
        PublicKey::from_slice(self.take(PUBLIC_KEY)?)
    }
    fn label(&mut self) -> Result<String> {
        let n = self.u8()? as usize;
        let bytes = self.take(n)?;
        valid_label(bytes)?;
        Ok(String::from_utf8(bytes.to_vec()).expect("ASCII label"))
    }
    fn dns_name(&mut self) -> Result<String> {
        let n = self.u8()? as usize;
        let bytes = self.take(n)?;
        valid_dns_name(bytes)?;
        Ok(String::from_utf8(bytes.to_vec()).expect("ASCII name"))
    }
    fn der(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u16()? as usize;
        if n == 0 || n > max {
            return Err(Fault("der-length"));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn point(&mut self) -> Result<[u8; POINT]> {
        let point: [u8; POINT] = self.array()?;
        if point[0] != 0x04 {
            return Err(Fault("point-encoding"));
        }
        Ok(point)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Fault("trailing-bytes"))
        }
    }
}

/// A DNS label in its one canonical spelling: lower-case letters, digits
/// and inner hyphens.
fn valid_label(bytes: &[u8]) -> Result<()> {
    let ok = !bytes.is_empty()
        && bytes.len() <= MAX_LABEL
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-';
    if ok { Ok(()) } else { Err(Fault("label")) }
}

fn valid_dns_name(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_NAME {
        return Err(Fault("dns-name"));
    }
    bytes
        .split(|b| *b == b'.')
        .try_for_each(valid_label)
        .map_err(|_| Fault("dns-name"))
}

pub fn is_label(name: &str) -> bool {
    valid_label(name.as_bytes()).is_ok()
}
pub fn is_dns_name(name: &str) -> bool {
    valid_dns_name(name.as_bytes()).is_ok()
}

fn strictly_ascending<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut previous = None;
    for item in items {
        if previous.as_ref().is_some_and(|p| p >= &item) {
            return false;
        }
        previous = Some(item);
    }
    true
}

fn count(n: usize, max: usize) -> Result<usize> {
    if n > max {
        Err(Fault("list-length"))
    } else {
        Ok(n)
    }
}

// ---------------------------------------------------------------- writing

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v)
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v)
    }
    fn flag(&mut self, v: bool) {
        self.u8(v as u8)
    }
    fn short(&mut self, v: &str) {
        self.u8(v.len() as u8);
        self.bytes(v.as_bytes());
    }
    fn der(&mut self, v: &[u8]) {
        self.u16(v.len() as u16);
        self.bytes(v);
    }
}

// ---------------------------------------------------------------- envelope

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DocType {
    Roster = 1,
    Stamp = 2,
    Request = 3,
}

impl DocType {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Roster),
            2 => Ok(Self::Stamp),
            3 => Ok(Self::Request),
            _ => Err(Fault("document-type")),
        }
    }
    pub fn signing_label(self) -> &'static [u8] {
        match self {
            Self::Roster => label::ROSTER,
            Self::Stamp => label::STAMP,
            Self::Request => label::REQUEST,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum AttestationKind {
    /// ML-DSA-65 over the signing label and the body.
    Signature = 1,
    /// A security key's signature through the SSH agent, over the same
    /// bytes wrapped as OpenSSH SSHSIG.
    Cosignature = 2,
    /// HMAC-SHA-256 keyed by an invite, over the same bytes.
    InviteTag = 3,
    /// ML-DSA-65 by a recovery key a roster names for the first time, over
    /// its own label and the body.
    NewRecovery = 4,
}

impl AttestationKind {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Signature),
            2 => Ok(Self::Cosignature),
            3 => Ok(Self::InviteTag),
            4 => Ok(Self::NewRecovery),
            _ => Err(Fault("attestation-kind")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub kind: AttestationKind,
    /// The signer's key id, the co-signer's id or the invite id.
    pub id: KeyId,
    pub bytes: Vec<u8>,
}

/// A document split along its framing, before anything in the body is
/// read. `body` is the exact received slice that signatures cover.
#[derive(Debug)]
pub struct Envelope<'a> {
    pub doc_type: DocType,
    pub body: &'a [u8],
    pub attestations: Vec<Attestation>,
}

impl<'a> Envelope<'a> {
    /// Reads only the framing: type, version, body length and the
    /// attestation list. The body stays unread.
    pub fn split(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_FRAME {
            return Err(Fault("oversized"));
        }
        let mut r = Reader::new(bytes);
        let doc_type = DocType::from_u8(r.u8()?)?;
        if r.u8()? != VERSION {
            return Err(Fault("version"));
        }
        let body_len = r.u32()? as usize;
        let body = r.take(body_len)?;
        let n = r.u8()? as usize;
        if n == 0 || n > MAX_ATTESTATIONS {
            return Err(Fault("attestation-count"));
        }
        let mut attestations = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = AttestationKind::from_u8(r.u8()?)?;
            let id = r.array::<HASH>()?;
            let len = r.u16()? as usize;
            let valid_len = match kind {
                AttestationKind::Signature | AttestationKind::NewRecovery => len == SIGNATURE,
                AttestationKind::Cosignature => (1..=MAX_COSIGNATURE).contains(&len),
                AttestationKind::InviteTag => len == HASH,
            };
            if !valid_len {
                return Err(Fault("attestation-length"));
            }
            attestations.push(Attestation {
                kind,
                id,
                bytes: r.take(len)?.to_vec(),
            });
        }
        r.end()?;
        if !strictly_ascending(attestations.iter().map(|a| (a.kind, a.id))) {
            return Err(Fault("attestation-order"));
        }
        Ok(Self {
            doc_type,
            body,
            attestations,
        })
    }

    /// The exact bytes a signature, co-signature or tag covers.
    pub fn signed_message(&self) -> Vec<u8> {
        let label = self.doc_type.signing_label();
        let mut message = Vec::with_capacity(label.len() + self.body.len());
        message.extend_from_slice(label);
        message.extend_from_slice(self.body);
        message
    }

    pub fn only(&self, kind: AttestationKind) -> Vec<&Attestation> {
        self.attestations
            .iter()
            .filter(|a| a.kind == kind)
            .collect()
    }
}

/// Frames a body with its attestations. Attestations are sorted here so a
/// writer cannot produce a second spelling.
pub fn frame(doc_type: DocType, body: &[u8], mut attestations: Vec<Attestation>) -> Vec<u8> {
    attestations.sort_by_key(|a| (a.kind, a.id));
    let mut w = Writer::default();
    w.u8(doc_type as u8);
    w.u8(VERSION);
    w.u32(body.len() as u32);
    w.bytes(body);
    w.u8(attestations.len() as u8);
    for a in &attestations {
        w.u8(a.kind as u8);
        w.bytes(&a.id);
        w.u16(a.bytes.len() as u16);
        w.bytes(&a.bytes);
    }
    w.0
}

/// `label || body`, for the attestations that carry their own label.
pub fn signing_message_with(label: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = label.to_vec();
    m.extend_from_slice(body);
    m
}

pub fn signing_message(doc_type: DocType, body: &[u8]) -> Vec<u8> {
    let mut m = doc_type.signing_label().to_vec();
    m.extend_from_slice(body);
    m
}

// ---------------------------------------------------------------- roster

pub fn roster_hash(body: &[u8]) -> Hash {
    tagged_hash(label::ROSTER_HASH, &[body])
}

/// The chain position a verifier reads before checking a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub epoch: u64,
    pub number: u64,
    pub signed_at_ms: u64,
    pub link: Option<Link>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// The hash of the mesh's first roster.
    pub pin: Hash,
    /// The roster this one replaces.
    pub previous: Hash,
    /// For a roster that starts an epoch, the first roster of the epoch
    /// whose recovery-level key signs it. For any other roster, the first
    /// roster of its own epoch.
    pub anchor: Hash,
}

impl Head {
    pub const MAX_LEN: usize = 8 * 3 + 1 + HASH * 3;

    /// Reads the fixed head of a roster body and nothing after it.
    pub fn peek(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        Self::read(&mut r)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let epoch = r.u64()?;
        let number = r.u64()?;
        let signed_at_ms = r.u64()?;
        let link = if r.flag()? {
            Some(Link {
                pin: r.array()?,
                previous: r.array()?,
                anchor: r.array()?,
            })
        } else {
            None
        };
        match (&link, epoch, number) {
            (None, 0, 0) => {}
            (None, _, _) => return Err(Fault("genesis-position")),
            (Some(_), _, 0) => return Err(Fault("number")),
            (Some(_), _, _) => {}
        }
        Ok(Self {
            epoch,
            number,
            signed_at_ms,
            link,
        })
    }

    fn write(&self, w: &mut Writer) {
        w.u64(self.epoch);
        w.u64(self.number);
        w.u64(self.signed_at_ms);
        w.flag(self.link.is_some());
        if let Some(link) = &self.link {
            w.bytes(&link.pin);
            w.bytes(&link.previous);
            w.bytes(&link.anchor);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum RecoveryRole {
    /// Derived from the 24 recovery words.
    Recovery = 1,
    /// The optional standby holder on a chosen always-on machine.
    Standby = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryKey {
    pub role: RecoveryRole,
    pub key: PublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorKey {
    pub key: PublicKey,
    /// The operator computer's display name.
    pub name: String,
}

/// A hardware security key whose co-signature every operator approval
/// in the epoch must carry. Classical and only ever additive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosigner {
    /// `sk-ecdsa-sha2-nistp256@openssh.com` public point.
    pub point: [u8; POINT],
    /// The FIDO application string, `ssh:` by default.
    pub application: String,
}

impl Cosigner {
    pub const KIND_SK_ECDSA_P256: u8 = 1;
    pub fn id(&self) -> KeyId {
        tagged_hash(
            label::COSIGNER_ID,
            &[&self.point, self.application.as_bytes()],
        )
    }
}

/// The certificates every member installs. Opaque to this module; the
/// web branch reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebRoot {
    pub root: Vec<u8>,
    pub authority: Vec<u8>,
}

/// What only a recovery-level key may change. Every roster in an epoch
/// carries the same bytes here as the roster that started the epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    pub recovery: Vec<RecoveryKey>,
    pub operators: Vec<OperatorKey>,
    pub cosigner: Option<Cosigner>,
    pub stamp_window_s: u32,
    pub suffix: String,
    pub web: Option<WebRoot>,
}

impl Authority {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let n = r.u8()? as usize;
        if n == 0 || n > MAX_RECOVERY_KEYS {
            return Err(Fault("recovery-keys"));
        }
        let mut recovery = Vec::with_capacity(n);
        for _ in 0..n {
            let role = match r.u8()? {
                1 => RecoveryRole::Recovery,
                2 => RecoveryRole::Standby,
                _ => return Err(Fault("recovery-role")),
            };
            recovery.push(RecoveryKey {
                role,
                key: r.key()?,
            });
        }
        if recovery[0].role != RecoveryRole::Recovery
            || !strictly_ascending(recovery.iter().map(|k| k.role))
        {
            return Err(Fault("recovery-keys"));
        }
        let n = count(r.u8()? as usize, MAX_OPERATORS)?;
        let mut operators = Vec::with_capacity(n);
        for _ in 0..n {
            operators.push(OperatorKey {
                key: r.key()?,
                name: r.label()?,
            });
        }
        if !strictly_ascending(operators.iter().map(|o| o.key.id())) {
            return Err(Fault("operator-order"));
        }
        let mut names: Vec<&str> = operators.iter().map(|o| o.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err(Fault("operator-name"));
        }
        let cosigner = if r.flag()? {
            if r.u8()? != Cosigner::KIND_SK_ECDSA_P256 {
                return Err(Fault("cosigner-kind"));
            }
            let point = r.point()?;
            let n = r.u8()? as usize;
            let app = r.take(n)?;
            if n == 0
                || n > MAX_APPLICATION
                || !app.starts_with(b"ssh:")
                || !app.iter().all(|b| b.is_ascii_graphic())
            {
                return Err(Fault("cosigner-application"));
            }
            Some(Cosigner {
                point,
                application: String::from_utf8(app.to_vec()).expect("ASCII"),
            })
        } else {
            None
        };
        let stamp_window_s = r.u32()?;
        if !(MIN_STAMP_WINDOW_S..=MAX_STAMP_WINDOW_S).contains(&stamp_window_s) {
            return Err(Fault("stamp-window"));
        }
        let suffix = r.dns_name()?;
        let web = if r.flag()? {
            Some(WebRoot {
                root: r.der(MAX_DER)?,
                authority: r.der(MAX_DER)?,
            })
        } else {
            None
        };
        let authority = Self {
            recovery,
            operators,
            cosigner,
            stamp_window_s,
            suffix,
            web,
        };
        let mut ids: Vec<KeyId> = authority.approver_ids().collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(Fault("key-reuse"));
        }
        Ok(authority)
    }

    fn write(&self, w: &mut Writer) {
        w.u8(self.recovery.len() as u8);
        for k in &self.recovery {
            w.u8(k.role as u8);
            w.bytes(&k.key.0[..]);
        }
        w.u8(self.operators.len() as u8);
        for o in &self.operators {
            w.bytes(&o.key.0[..]);
            w.short(&o.name);
        }
        w.flag(self.cosigner.is_some());
        if let Some(c) = &self.cosigner {
            w.u8(Cosigner::KIND_SK_ECDSA_P256);
            w.bytes(&c.point);
            w.short(&c.application);
        }
        w.u32(self.stamp_window_s);
        w.short(&self.suffix);
        w.flag(self.web.is_some());
        if let Some(web) = &self.web {
            w.der(&web.root);
            w.der(&web.authority);
        }
    }

    pub fn approver_ids(&self) -> impl Iterator<Item = KeyId> + '_ {
        self.recovery
            .iter()
            .map(|k| k.key.id())
            .chain(self.operators.iter().map(|o| o.key.id()))
    }

    pub fn recovery_key(&self, id: &KeyId) -> Option<&RecoveryKey> {
        self.recovery.iter().find(|k| &k.key.id() == id)
    }

    pub fn operator_key(&self, id: &KeyId) -> Option<&OperatorKey> {
        self.operators.iter().find(|o| &o.key.id() == id)
    }
}

/// A duty is a bit. A duty conveys no authority (ADR-048 section 6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Duties(pub u8);

impl Duties {
    pub const KEEPER: u8 = 1;
    pub const GUEST_ISSUER: u8 = 2;
    pub const LAN_NAMES: u8 = 4;
    const ALL: u8 = Self::KEEPER | Self::GUEST_ISSUER | Self::LAN_NAMES;
    pub fn has(self, duty: u8) -> bool {
        self.0 & duty == duty
    }
}

/// The evidence that admitted a member (ADR-048 section 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Evidence {
    /// Admitted by a recovery-level signature: an operator computer.
    Recovery = 1,
    Invite = 2,
    Fingerprint = 3,
    Phrase = 4,
    /// The weakest: the expected name and address inside the window.
    NameAddress = 5,
}

impl Evidence {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::Recovery,
            2 => Self::Invite,
            3 => Self::Fingerprint,
            4 => Self::Phrase,
            5 => Self::NameAddress,
            _ => return Err(Fault("evidence")),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    Member = 1,
    /// ADR-026: a client-only identity whose web authority issues client
    /// certificates only.
    ClientOnly = 2,
}

impl Role {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Member),
            2 => Ok(Self::ClientOnly),
            _ => Err(Fault("role")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub key: KeyId,
    pub name: String,
    pub duties: Duties,
    pub evidence: Evidence,
    pub role: Role,
    /// The machine web authority certificate, once the web branch issues it.
    pub web: Option<Vec<u8>>,
    /// A keeper's renewal authority certificate (ADR-048 section 5): the
    /// suffix-limited authority the approval that gives it the duty signs
    /// over the keeper's own renewal key.
    pub renewal: Option<Vec<u8>>,
    /// The guest issuer's authority certificate (ADR-048 section 6):
    /// limited to the guests' names and the issuer's role name, over a key
    /// the issuer made. Only the guest-issuer duty's holder carries one.
    pub guest: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GuestRoute {
    Acme = 1,
    SigningRequest = 2,
    /// The key crosses once. The weakest route, and labelled so.
    Bundle = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guest {
    pub name: String,
    pub address: IpAddr,
    pub route: GuestRoute,
    /// The guest's ACME account key, an uncompressed P-256 point, once a
    /// binding tied it to this guest. Whichever member holds the
    /// guest-issuer duty knows the account from it, so moving the duty
    /// needs no visit to the appliance.
    pub account: Option<[u8; POINT]>,
}

/// Whether changes need a person behind them (ADR-048 section 7). An
/// approval sets it, at founding or later, and the roster carries it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// The default.
    #[default]
    Automatic = 0,
    /// No keeper renews web authorities, and neither admission on name and
    /// address nor the standby holder is offered. Later phases apply this.
    Manual = 1,
}

impl Mode {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Automatic),
            1 => Ok(Self::Manual),
            _ => Err(Fault("mode")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinWindow {
    pub deadline_ms: u64,
    pub cap: u16,
    /// ADR-048 choice 6: admission on name and address, off by default.
    pub name_address: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub head: Head,
    pub authority: Authority,
    pub members: Vec<Member>,
    pub guests: Vec<Guest>,
    pub removed: Vec<KeyId>,
    /// Keys a roster that starts an epoch brings back (ADR-048 section 3).
    /// Each is a member this roster lists.
    pub restored: Vec<KeyId>,
    pub mode: Mode,
    pub join: Option<JoinWindow>,
    pub revocations: Option<Vec<u8>>,
}

fn read_address(r: &mut Reader<'_>) -> Result<IpAddr> {
    let address = match r.u8()? {
        4 => IpAddr::from(r.array::<4>()?),
        6 => {
            let v6 = std::net::Ipv6Addr::from(r.array::<16>()?);
            // A mapped IPv4 address would be a second spelling.
            if v6.to_ipv4_mapped().is_some() {
                return Err(Fault("address"));
            }
            IpAddr::V6(v6)
        }
        _ => return Err(Fault("address")),
    };
    let unusable = address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(v4) if v4.is_broadcast());
    if unusable {
        Err(Fault("address"))
    } else {
        Ok(address)
    }
}

fn write_address(w: &mut Writer, address: &IpAddr) {
    match address {
        IpAddr::V4(v4) => {
            w.u8(4);
            w.bytes(&v4.octets());
        }
        IpAddr::V6(v6) => {
            w.u8(6);
            w.bytes(&v6.octets());
        }
    }
}

impl Roster {
    /// Parses a roster body. Callers verify the signature over these same
    /// bytes first; see `chain`.
    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let head = Head::read(&mut r)?;
        let authority = Authority::read(&mut r)?;
        let n = count(r.u16()? as usize, MAX_MEMBERS)?;
        let mut members = Vec::with_capacity(n);
        for _ in 0..n {
            let key = r.array()?;
            let name = r.label()?;
            let duties = Duties(r.u8()?);
            if duties.0 & !Duties::ALL != 0 {
                return Err(Fault("duties"));
            }
            let evidence = Evidence::from_u8(r.u8()?)?;
            let role = Role::from_u8(r.u8()?)?;
            let web = if r.flag()? {
                Some(r.der(MAX_DER)?)
            } else {
                None
            };
            let renewal = if r.flag()? {
                Some(r.der(MAX_DER)?)
            } else {
                None
            };
            let guest = if r.flag()? {
                Some(r.der(MAX_DER)?)
            } else {
                None
            };
            if guest.is_some() && !duties.has(Duties::GUEST_ISSUER) {
                return Err(Fault("guest-authority"));
            }
            members.push(Member {
                key,
                name,
                duties,
                evidence,
                role,
                web,
                renewal,
                guest,
            });
        }
        if !strictly_ascending(members.iter().map(|m| m.key)) {
            return Err(Fault("member-order"));
        }
        if members
            .iter()
            .filter(|m| m.duties.has(Duties::GUEST_ISSUER))
            .count()
            > 1
        {
            return Err(Fault("guest-issuer"));
        }
        let n = count(r.u16()? as usize, MAX_GUESTS)?;
        let mut guests = Vec::with_capacity(n);
        for _ in 0..n {
            let name = r.label()?;
            let address = read_address(&mut r)?;
            let route = match r.u8()? {
                1 => GuestRoute::Acme,
                2 => GuestRoute::SigningRequest,
                3 => GuestRoute::Bundle,
                _ => return Err(Fault("guest-route")),
            };
            let account = if r.flag()? { Some(r.point()?) } else { None };
            guests.push(Guest {
                name,
                address,
                route,
                account,
            });
        }
        if !strictly_ascending(guests.iter().map(|g| g.name.as_bytes())) {
            return Err(Fault("guest-order"));
        }
        let n = count(r.u16()? as usize, MAX_REMOVED)?;
        let mut removed = Vec::with_capacity(n);
        for _ in 0..n {
            removed.push(r.array::<HASH>()?);
        }
        if !strictly_ascending(removed.iter()) {
            return Err(Fault("removed-order"));
        }
        let n = count(r.u16()? as usize, MAX_RESTORED)?;
        let mut restored = Vec::with_capacity(n);
        for _ in 0..n {
            restored.push(r.array::<HASH>()?);
        }
        if !strictly_ascending(restored.iter()) {
            return Err(Fault("restored-order"));
        }
        let mode = Mode::from_u8(r.u8()?)?;
        let join = if r.flag()? {
            let deadline_ms = r.u64()?;
            let cap = r.u16()?;
            if cap == 0 || cap > MAX_WAITING {
                return Err(Fault("join-cap"));
            }
            let name_address = r.flag()?;
            Some(JoinWindow {
                deadline_ms,
                cap,
                name_address,
            })
        } else {
            None
        };
        let revocations = if r.flag()? {
            Some(r.der(MAX_LIST_DER)?)
        } else {
            None
        };
        r.end()?;
        let roster = Self {
            head,
            authority,
            members,
            guests,
            removed,
            restored,
            mode,
            join,
            revocations,
        };
        roster.check_names_and_keys()?;
        Ok(roster)
    }

    fn check_names_and_keys(&self) -> Result<()> {
        let mut names: Vec<&str> = self
            .members
            .iter()
            .map(|m| m.name.as_str())
            .chain(self.guests.iter().map(|g| g.name.as_str()))
            .collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err(Fault("name-reuse"));
        }
        if names.binary_search(&GUEST_ISSUER_ROLE).is_ok() {
            return Err(Fault("name-reserved"));
        }
        let mut keys: Vec<KeyId> = self
            .members
            .iter()
            .map(|m| m.key)
            .chain(self.removed.iter().copied())
            .chain(self.authority.approver_ids())
            .collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(Fault("key-reuse"));
        }
        if self.restored.iter().any(|k| self.member(k).is_none()) {
            return Err(Fault("restored-unlisted"));
        }
        Ok(())
    }

    /// The one byte string for this roster's body. Lists are written in
    /// the order the reader requires; an unsorted roster cannot be written.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.head.write(&mut w);
        self.authority.write(&mut w);
        w.u16(self.members.len() as u16);
        for m in &self.members {
            w.bytes(&m.key);
            w.short(&m.name);
            w.u8(m.duties.0);
            w.u8(m.evidence as u8);
            w.u8(m.role as u8);
            w.flag(m.web.is_some());
            if let Some(web) = &m.web {
                w.der(web);
            }
            w.flag(m.renewal.is_some());
            if let Some(renewal) = &m.renewal {
                w.der(renewal);
            }
            w.flag(m.guest.is_some());
            if let Some(guest) = &m.guest {
                w.der(guest);
            }
        }
        w.u16(self.guests.len() as u16);
        for g in &self.guests {
            w.short(&g.name);
            write_address(&mut w, &g.address);
            w.u8(g.route as u8);
            w.flag(g.account.is_some());
            if let Some(account) = &g.account {
                w.bytes(account);
            }
        }
        w.u16(self.removed.len() as u16);
        for k in &self.removed {
            w.bytes(k);
        }
        w.u16(self.restored.len() as u16);
        for k in &self.restored {
            w.bytes(k);
        }
        w.u8(self.mode as u8);
        w.flag(self.join.is_some());
        if let Some(j) = &self.join {
            w.u64(j.deadline_ms);
            w.u16(j.cap);
            w.flag(j.name_address);
        }
        w.flag(self.revocations.is_some());
        if let Some(list) = &self.revocations {
            w.der(list);
        }
        w.0
    }

    /// Sorts lists into the one order the format allows.
    pub fn normalize(&mut self) {
        self.authority.recovery.sort_by_key(|k| k.role);
        self.authority.operators.sort_by_key(|o| o.key.id());
        self.members.sort_by_key(|m| m.key);
        self.guests.sort_by(|a, b| a.name.cmp(&b.name));
        self.removed.sort_unstable();
        self.removed.dedup();
        self.restored.sort_unstable();
        self.restored.dedup();
    }

    /// The authority section's exact bytes, compared across an epoch.
    pub fn authority_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.authority.write(&mut w);
        w.0
    }

    pub fn member(&self, key: &KeyId) -> Option<&Member> {
        self.members
            .binary_search_by(|m| m.key.cmp(key))
            .ok()
            .map(|i| &self.members[i])
    }

    pub fn keepers(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|m| m.duties.has(Duties::KEEPER))
    }
}

/// Reads the authority section's exact bytes out of a parsed body
/// without re-encoding: the slice between the head and the member count.
pub fn authority_slice(body: &[u8]) -> Result<&[u8]> {
    let mut r = Reader::new(body);
    Head::read(&mut r)?;
    let start = r.at;
    Authority::read(&mut r)?;
    Ok(&body[start..r.at])
}

// ---------------------------------------------------------------- stamp

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub pin: Hash,
    pub roster: Hash,
    pub epoch: u64,
    pub number: u64,
    pub stamped_at_ms: u64,
    pub keeper: PublicKey,
}

impl Stamp {
    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let stamp = Self {
            pin: r.array()?,
            roster: r.array()?,
            epoch: r.u64()?,
            number: r.u64()?,
            stamped_at_ms: r.u64()?,
            keeper: r.key()?,
        };
        r.end()?;
        Ok(stamp)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.pin);
        w.bytes(&self.roster);
        w.u64(self.epoch);
        w.u64(self.number);
        w.u64(self.stamped_at_ms);
        w.bytes(&self.keeper.0[..]);
        w.0
    }
    /// The signer key id a stamp must carry, read from the fixed offset of
    /// the keeper key before the body is parsed.
    pub const KEEPER_OFFSET: usize = HASH * 2 + 8 * 3;
}

// ---------------------------------------------------------------- request

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The mesh it asks to join.
    pub pin: Hash,
    pub key: PublicKey,
    pub name: String,
    pub created_at_ms: u64,
    pub role: Role,
    /// The public key of the machine's web authority, generated there.
    pub web_key: Option<[u8; POINT]>,
}

impl Request {
    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let request = Self {
            pin: r.array()?,
            key: r.key()?,
            name: r.label()?,
            created_at_ms: r.u64()?,
            role: Role::from_u8(r.u8()?)?,
            web_key: if r.flag()? { Some(r.point()?) } else { None },
        };
        r.end()?;
        Ok(request)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.pin);
        w.bytes(&self.key.0[..]);
        w.short(&self.name);
        w.u64(self.created_at_ms);
        w.u8(self.role as u8);
        w.flag(self.web_key.is_some());
        if let Some(point) = &self.web_key {
            w.bytes(point);
        }
        w.0
    }
    /// The signer key, read from its fixed offset before the body is parsed.
    pub const KEY_OFFSET: usize = HASH;
}

/// The hash the request fingerprint and the phrase are taken from. It
/// covers the body only: the invite tag is evidence about the request.
pub fn request_hash(body: &[u8]) -> Hash {
    tagged_hash(label::REQUEST_HASH, &[body])
}

// ---------------------------------------------------------------- signing

/// An ML-DSA-65 signature attestation over `label || body`.
pub fn sign(
    doc_type: DocType,
    body: &[u8],
    key: &aws_lc_rs::signature::PqdsaKeyPair,
) -> Result<Attestation> {
    use aws_lc_rs::signature::KeyPair;
    let public = PublicKey::from_slice(key.public_key().as_ref())?;
    let mut signature = vec![0; SIGNATURE];
    let n = key
        .sign(&signing_message(doc_type, body), &mut signature)
        .map_err(|_| Fault("sign"))?;
    signature.truncate(n);
    Ok(Attestation {
        kind: AttestationKind::Signature,
        id: public.id(),
        bytes: signature,
    })
}

/// A complete signed roster frame.
pub fn signed_roster(
    roster: &Roster,
    key: &aws_lc_rs::signature::PqdsaKeyPair,
    extra: Vec<Attestation>,
) -> Result<Vec<u8>> {
    let body = roster.encode();
    let mut attestations = vec![sign(DocType::Roster, &body, key)?];
    attestations.extend(extra);
    Ok(frame(DocType::Roster, &body, attestations))
}
