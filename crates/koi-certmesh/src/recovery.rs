//! Recovery from the words (ADR-048 sections 8 and 14, plan Phase 6).
//!
//! A computer recovering is not a member until its roster lands, so it works
//! through knocks. It calls with a throwaway machine key, shows a `recover`
//! in its knock and accepts nobody. After the decisions, a member whose
//! roster names a recovery-level key sends a **challenge**: one tag per such
//! key, each bound to this connection (`tag`). Only a caller that knows the
//! key can match a tag, and the tags say nothing to anyone else. If no tag
//! matches a key the caller holds, it closes and has signed nothing. If one
//! matches, it signs **possession** under its own label over this
//! connection, both machine keys and nothing else, so the signature is no
//! roster and is good on no other connection. The member checks it and
//! shows the holder its proof, the rosters it keeps and the listed keys it
//! refuses.
//!
//! The recovering computer trusts only a chain that contains a roster its own
//! words signed (`gather`). A mesh that only names the key gets the one
//! possession signature and is then refused: ADR-048 section 14 shows a
//! roster only to the holder of a key it names, and holding is shown by a
//! signature. The evidence ledger records this reading of Gate 6.
//!
//! Its roster reaches each member as evidence: the same knock carries the
//! new proof before `recover`, so the member adopts it and then shows what it
//! holds, which is the delivery report.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
    sync::Arc,
};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    signature::{KeyPair, PqdsaKeyPair},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
use tokio_rustls::{TlsStream, rustls::ClientConfig};

use crate::{
    Result,
    chain::{self, Proof, Verified},
    document::{
        self as doc, Attestation, AttestationKind, Authority, DocType, Hash, Head, KeyId, Link,
        Member, PublicKey, Roster,
    },
    keycheck::Identity,
    links::{configs, connect},
    messages::{Message, Part, VERSIONS, encode, invalid, read},
};

const TAG: &[u8] = b"koi-certmesh/recovery-tag/v1\0";
const POSSESSION: &[u8] = b"koi-certmesh/recovery-possession/v1\0";
const EVIDENCE: &[u8] = b"koi-certmesh/recovery-evidence/v1\0";
const EXPORTER: &[u8] = b"EXPORTER-koi-certmesh-recovery-v1";

/// The connection's binding: TLS keying material both ends compute and no
/// third party can.
pub fn binding<IO>(tls: &TlsStream<IO>) -> io::Result<Hash> {
    let mut out = [0u8; 32];
    let done = match tls {
        TlsStream::Client(c) => c
            .get_ref()
            .1
            .export_keying_material(&mut out, EXPORTER, None),
        TlsStream::Server(s) => s
            .get_ref()
            .1
            .export_keying_material(&mut out, EXPORTER, None),
    };
    done.map_err(|e| io::Error::other(e.to_string()))?;
    Ok(out)
}

/// The tag for `key` on the connection `binding`.
pub fn tag(key: &PublicKey, binding: &Hash) -> Hash {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(TAG);
    c.update(&key.0[..]);
    c.update(binding);
    c.finish().as_ref().try_into().expect("SHA-256")
}

/// What the holder signs: this connection, the member's machine key and the
/// holder's throwaway one.
pub fn possession_message(binding: &Hash, member: &KeyId, holder: &KeyId) -> Vec<u8> {
    [POSSESSION, binding, member, holder].concat()
}

/// The key that encrypts a recovery-level key's evidence on one
/// connection: only a caller that knows the key computes it.
fn evidence_key(key: &PublicKey, binding: &Hash) -> LessSafeKey {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(EVIDENCE);
    c.update(&key.0[..]);
    c.update(binding);
    let k = c.finish();
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, k.as_ref()).expect("32 bytes"))
}

fn encode_frames(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![frames.len() as u8];
    for f in frames {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// A recovery-level key's evidence on one connection: `frames`, encoded
/// and encrypted for `key`.
pub fn seal(key: &PublicKey, binding: &Hash, frames: &[Vec<u8>]) -> Option<Vec<u8>> {
    seal_bytes(key, binding, encode_frames(frames))
}

/// As `seal`, of bytes already encoded: for the fuzz target, which reaches
/// the reader behind the encryption with any bytes.
#[doc(hidden)]
pub fn seal_bytes(key: &PublicKey, binding: &Hash, mut sealed: Vec<u8>) -> Option<Vec<u8>> {
    evidence_key(key, binding)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0; NONCE_LEN]),
            Aad::from(binding),
            &mut sealed,
        )
        .ok()?;
    Some(sealed)
}

fn decode_frames(mut p: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (&n, rest) = p.split_first()?;
    p = rest;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let len = u32::from_be_bytes(p.get(..4)?.try_into().ok()?) as usize;
        if len > doc::MAX_FRAME {
            return None;
        }
        out.push(p.get(4..4 + len)?.to_vec());
        p = &p[4 + len..];
    }
    p.is_empty().then_some(out)
}

/// The epoch starts a member shows a caller that knows `key`: from the
/// first up to the first that names it. Whoever knows the key was shown a
/// roster that names it, and so a proof holding all of these. None when no
/// held epoch start names it.
pub fn evidence_for(held: &chain::Held, key: &PublicKey) -> Option<Vec<Vec<u8>>> {
    let i = held
        .proof
        .starters
        .iter()
        .position(|s| s.roster.authority.recovery.iter().any(|k| k.key == *key))?;
    Some(
        held.proof.starters[..=i]
            .iter()
            .map(|s| s.bytes.to_vec())
            .collect(),
    )
}

/// What a member shows the holder of a recovery-level key its roster names.
pub struct Showing {
    pub me: KeyId,
    /// Each recovery-level key the current roster names, with the epoch
    /// starts a caller that knows it may read (`evidence_for`).
    pub keys: Vec<(PublicKey, Vec<Vec<u8>>)>,
    pub proof: Vec<Vec<u8>>,
    pub refuses: Vec<KeyId>,
    /// Reads the kept rosters; called only after possession is shown.
    pub kept: Box<dyn FnOnce() -> Vec<(u64, Vec<u8>)> + Send>,
}

async fn write<W: AsyncWrite + Unpin>(w: &mut W, m: &Message) -> io::Result<()> {
    w.write_all(&encode(m)).await?;
    w.flush().await
}

/// The member's side, after a knock in which the caller asked: challenge,
/// check possession, show. A caller that closes instead is no error.
pub async fn answer<R, W>(
    r: &mut R,
    w: &mut W,
    binding: &Hash,
    holder: &KeyId,
    showing: Showing,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let challenge = showing
        .keys
        .iter()
        .map(|(k, frames)| {
            seal(k, binding, frames)
                .map(|sealed| (tag(k, binding), sealed))
                .ok_or_else(|| io::Error::other("seal"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    write(w, &Message::Challenge(challenge)).await?;
    let Some(m) = read(r, Part::Recovery, None).await? else {
        return Ok(());
    };
    let Message::Possession { index, signature } = m else {
        return Err(invalid("recovery out of order"));
    };
    let (key, _) = showing
        .keys
        .get(index as usize)
        .ok_or_else(|| invalid("possession"))?;
    chain::verify_signature(
        key,
        &possession_message(binding, &showing.me, holder),
        &signature,
    )
    .map_err(|_| invalid("possession"))?;
    let kept = tokio::task::spawn_blocking(showing.kept)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    write(w, &Message::Proof(showing.proof)).await?;
    write(w, &Message::Kept(kept)).await?;
    write(w, &Message::Refuses(showing.refuses)).await?;
    write(w, &Message::Shown).await
}

/// What one member showed the holder.
#[derive(Clone, Debug)]
pub struct Shown {
    pub at: SocketAddr,
    pub member: KeyId,
    pub proof: Vec<Vec<u8>>,
    pub kept: Vec<(u64, Vec<u8>)>,
    pub refuses: Vec<KeyId>,
}

/// One address's answer.
#[derive(Debug)]
pub enum Answer {
    /// It holds no chain with a roster that a key held here signed (or, for
    /// a standby, that names it under the standby's pin). Nothing was
    /// signed.
    NotNamed,
    Shown(Shown),
}

/// A recovery-level key held here: the words' key, which must have signed
/// a roster in the chain, or a standby's, whose chain must start at `pin`
/// and name it.
pub struct Holder<'a> {
    pub key: &'a PqdsaKeyPair,
    pub pin: Option<Hash>,
}

impl Holder<'_> {
    /// Whether the challenge entry `tag`, `sealed` is for this key and opens
    /// to the evidence it needs before it signs anything: the reader a
    /// member, or anyone at the address asked, reaches.
    pub fn opens(&self, binding: &Hash, tag_seen: &Hash, sealed: &[u8]) -> bool {
        let Ok(public) = PublicKey::from_slice(self.key.public_key().as_ref()) else {
            return false;
        };
        if tag(&public, binding) != *tag_seen {
            return false;
        }
        let mut bytes = sealed.to_vec();
        let Ok(plain) = evidence_key(&public, binding).open_in_place(
            Nonce::assume_unique_for_key([0; NONCE_LEN]),
            Aad::from(binding),
            &mut bytes,
        ) else {
            return false;
        };
        decode_frames(plain).is_some_and(|frames| self.trusts(&public, &frames))
    }

    /// Whether `frames`, decrypted from a challenge, are the evidence this
    /// key needs before it signs anything.
    fn trusts(&self, public: &PublicKey, frames: &[Vec<u8>]) -> bool {
        let Some(first) = frames.first() else {
            return false;
        };
        let Ok(e) = doc::Envelope::split(first) else {
            return false;
        };
        let pin = doc::roster_hash(e.body);
        if self.pin.is_some_and(|p| p != pin) {
            return false;
        }
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let Ok(proof) = Proof::verify(&pin, &refs) else {
            return false;
        };
        let last = proof.starters.last().expect("genesis");
        match self.pin {
            None => signed_by(&last.bytes, &public.id()),
            Some(_) => last
                .roster
                .authority
                .recovery
                .iter()
                .any(|k| k.key == *public),
        }
    }
}

/// The recovering side: a throwaway machine key.
pub struct Recoverer {
    client: Arc<ClientConfig>,
    me: KeyId,
}

impl Recoverer {
    pub fn new() -> Result<Self> {
        let (identity, _) = Identity::generate()?;
        let (_, client) = configs(&identity)?;
        Ok(Self {
            client: Arc::new(client),
            me: identity.key.id(),
        })
    }

    /// Calls `at`: delivers `deliver` when given, then asks to be shown.
    /// A key signs possession only after the evidence the member encrypted
    /// for it shows a genuine chain (`Holder::trusts`).
    pub async fn ask(
        &self,
        at: SocketAddr,
        keys: &[Holder<'_>],
        deliver: Option<&[Vec<u8>]>,
    ) -> io::Result<Answer> {
        let (member, tls) = connect(&self.client, at).await?;
        let tls = TlsStream::from(tls);
        let binding = binding(&tls)?;
        let (mut r, mut w) = split(tls);
        write(
            &mut w,
            &Message::Open {
                port: 0,
                accepts: false,
                versions: VERSIONS.to_vec(),
            },
        )
        .await?;
        let Some(Message::Open { .. }) = read(&mut r, Part::Opening, None).await? else {
            return Err(invalid("no opening"));
        };
        if let Some(frames) = deliver {
            write(&mut w, &Message::Proof(frames.to_vec())).await?;
        }
        write(&mut w, &Message::Recover).await?;
        write(&mut w, &Message::Shown).await?;
        // A member shows a stranger nothing: read up to its end.
        loop {
            match read(&mut r, Part::Knock, None).await? {
                Some(Message::Shown) => break,
                Some(Message::Proof(_) | Message::Stamps(_)) => {}
                _ => return Err(invalid("knock out of order")),
            }
        }
        write(&mut w, &Message::Decide(false)).await?;
        let Some(Message::Decide(_)) = read(&mut r, Part::Knock, None).await? else {
            return Err(invalid("no decision"));
        };
        let Some(Message::Challenge(challenge)) = read(&mut r, Part::Recovery, None).await? else {
            return Ok(Answer::NotNamed);
        };
        let found = challenge.iter().enumerate().find_map(|(i, (t, sealed))| {
            keys.iter()
                .find(|h| h.opens(&binding, t, sealed))
                .map(|h| (i, h.key))
        });
        let Some((index, key)) = found else {
            let _ = w.shutdown().await;
            return Ok(Answer::NotNamed);
        };
        let mut signature = vec![0; doc::SIGNATURE];
        let n = key
            .sign(
                &possession_message(&binding, &member, &self.me),
                &mut signature,
            )
            .map_err(|_| io::Error::other("sign"))?;
        signature.truncate(n);
        write(
            &mut w,
            &Message::Possession {
                index: index as u8,
                signature,
            },
        )
        .await?;
        let (mut proof, mut kept, mut refuses) = (None, None, None);
        loop {
            match read(&mut r, Part::Recovery, None).await? {
                Some(Message::Proof(p)) if proof.is_none() => proof = Some(p),
                Some(Message::Kept(k)) if kept.is_none() => kept = Some(k),
                Some(Message::Refuses(k)) if refuses.is_none() => refuses = Some(k),
                Some(Message::Shown) => break,
                _ => return Err(invalid("recovery out of order")),
            }
        }
        Ok(Answer::Shown(Shown {
            at,
            member,
            proof: proof.ok_or_else(|| invalid("no proof"))?,
            kept: kept.unwrap_or_default(),
            refuses: refuses.unwrap_or_default(),
        }))
    }

    /// Asks every address at once, each within `limit`. What did not answer,
    /// or answered with nothing for these keys, is left out.
    pub async fn ask_all(
        &self,
        at: &[SocketAddr],
        keys: &[Holder<'_>],
        deliver: Option<&[Vec<u8>]>,
        limit: std::time::Duration,
    ) -> Vec<Shown> {
        let asks = at.iter().map(|a| async move {
            match tokio::time::timeout(limit, self.ask(*a, keys, deliver)).await {
                Ok(Ok(Answer::Shown(s))) => Some(s),
                _ => None,
            }
        });
        let mut seen = BTreeSet::new();
        futures_util::future::join_all(asks)
            .await
            .into_iter()
            .flatten()
            .filter(|s| seen.insert(s.member))
            .collect()
    }
}

/// Whether a roster frame carries a signature, or a new recovery key's
/// signature, by `key`.
fn signed_by(frame: &[u8], key: &KeyId) -> bool {
    doc::Envelope::split(frame).is_ok_and(|e| {
        e.attestations.iter().any(|a| {
            &a.id == key
                && matches!(
                    a.kind,
                    AttestationKind::Signature | AttestationKind::NewRecovery
                )
        })
    })
}

/// What recovery learned from the members that answered.
#[derive(Clone, Debug)]
pub struct Gathered {
    pub pin: Hash,
    /// The newest proof any member showed.
    pub newest: Proof,
    /// Each answering member, its address, and the proof it holds.
    pub members: Vec<(KeyId, SocketAddr, Proof)>,
    /// Every kept roster that verified, with the latest time a member says
    /// it adopted it, oldest first. One member cannot backdate a roster; it
    /// can only make one look newer, so [`Gathered::as_of`] picks an older
    /// one (review).
    pub kept: Vec<(u64, Verified)>,
    /// Each listed key and the members that refuse it.
    pub refused: BTreeMap<KeyId, BTreeSet<KeyId>>,
}

impl Gathered {
    /// How many members the newest roster lists, and how many of them
    /// answered.
    pub fn answered(&self) -> (usize, usize) {
        let listed = &self.newest.roster.roster.members;
        let answered = self
            .members
            .iter()
            .filter(|(k, _, _)| listed.iter().any(|m| m.key == *k))
            .count();
        (listed.len(), answered)
    }

    /// Fewer than half of the listed members answered (ADR-048 section 8).
    pub fn few_answered(&self) -> bool {
        let (listed, answered) = self.answered();
        answered * 2 < listed
    }

    /// The newest kept roster adopted at or before `at_ms`.
    pub fn as_of(&self, at_ms: u64) -> Option<&Verified> {
        self.kept
            .iter()
            .filter(|(t, _)| *t <= at_ms)
            .max_by_key(|(_, v)| v.rank)
            .map(|(_, v)| v)
    }

    /// Machines recovery may restore (review H3): listed in `since`, and
    /// removed by a signed roster recovery was shown that ranks after it and
    /// that no later one restored. Each with its entry in `since`. With no
    /// `since`, each roster shown is taken in turn as the one that listed
    /// it. What members say they refuse is not here: a member's answer is
    /// a claim, shown to the operator ([`Gathered::claims`]) and never acted
    /// on. Only a removal a key signed brings a machine back.
    pub fn restorable(&self, since: Option<&Verified>) -> Vec<Member> {
        let history = self.history();
        let mut out: BTreeMap<KeyId, Member> = BTreeMap::new();
        for (i, listed) in history.iter().enumerate() {
            if since.is_some_and(|s| s.hash != listed.hash) {
                continue;
            }
            let mut removed: BTreeSet<KeyId> = BTreeSet::new();
            for later in &history[i + 1..] {
                removed.extend(later.roster.removed.iter().copied());
                for k in &later.roster.restored {
                    removed.remove(k);
                }
            }
            for m in &listed.roster.members {
                if removed.contains(&m.key) {
                    out.insert(m.key, m.clone());
                }
            }
        }
        out.into_values().collect()
    }

    /// Keys members say they refuse that no signed roster shown removes
    /// after `since` (or at all): claims for the operator to read, which
    /// recovery never acts on.
    pub fn claims(&self, since: Option<&Verified>) -> Vec<KeyId> {
        let proven: BTreeSet<KeyId> = self.restorable(since).iter().map(|m| m.key).collect();
        self.refused
            .keys()
            .filter(|k| !proven.contains(*k))
            .copied()
            .collect()
    }

    /// Every roster recovery was shown, kept or newest, once each, oldest
    /// first: the history the operator picks the last change they made
    /// from.
    pub fn history(&self) -> Vec<&Verified> {
        let mut out: Vec<&Verified> = self.kept.iter().map(|(_, v)| v).collect();
        out.push(&self.newest.roster);
        out.sort_by_key(|v| v.rank);
        out.dedup_by_key(|v| v.hash);
        out
    }

    /// Undoing every change after `last_good`, the last roster the operator
    /// made themselves: the machines it listed that were removed since, to
    /// restore, and the members listed now that it did not list, to drop
    /// (a thief may have admitted its own). `keep` is never dropped: the
    /// computer that recovers.
    pub fn undo_after(&self, last_good: &Verified, keep: &KeyId) -> (Vec<Member>, Vec<KeyId>) {
        let drop = self
            .newest
            .roster
            .roster
            .members
            .iter()
            .filter(|m| last_good.roster.member(&m.key).is_none() && m.key != *keep)
            .map(|m| m.key)
            .collect();
        (self.restorable(Some(last_good)), drop)
    }
}

/// Sorts what answered into one mesh. Only proofs that contain a roster
/// signed by one of `keys` count, or, for a standby (`pin` given), proofs
/// from that pin whose roster names one of them. Answers from two meshes
/// are refused.
pub fn gather(keys: &[KeyId], pin: Option<Hash>, shown: &[Shown]) -> Result<Gathered> {
    let wanted = pin;
    let mut members = Vec::new();
    let mut pin = None;
    for s in shown {
        let Some(first) = s.proof.first() else {
            continue;
        };
        let Ok(envelope) = doc::Envelope::split(first) else {
            continue;
        };
        let p = doc::roster_hash(envelope.body);
        let refs: Vec<&[u8]> = s.proof.iter().map(Vec::as_slice).collect();
        let Ok(proof) = Proof::verify(&p, &refs) else {
            continue;
        };
        let ours = match wanted {
            None => proof
                .starters
                .iter()
                .any(|v| keys.iter().any(|k| signed_by(&v.bytes, k))),
            Some(w) => {
                w == p
                    && proof
                        .roster
                        .roster
                        .authority
                        .recovery
                        .iter()
                        .any(|r| keys.contains(&r.key.id()))
            }
        };
        if !ours {
            continue;
        }
        match pin {
            None => pin = Some(p),
            Some(q) if q != p => {
                return Err("Two meshes answered to these words. Nothing was signed".into());
            }
            _ => {}
        }
        members.push((s.member, s.at, proof));
    }
    let pin =
        pin.ok_or("No mesh that holds a roster these words signed answered. Nothing was signed")?;
    let newest = members
        .iter()
        .map(|(_, _, p)| p)
        .max_by_key(|p| p.roster.rank)
        .expect("one")
        .clone();
    // Every epoch start any member showed anchors a kept roster.
    let mut starters: BTreeMap<Hash, Verified> = BTreeMap::new();
    for (_, _, p) in &members {
        for v in &p.starters {
            starters.insert(v.hash, v.clone());
        }
    }
    let mut kept: BTreeMap<Hash, (u64, Verified)> = BTreeMap::new();
    let mut refused: BTreeMap<KeyId, BTreeSet<KeyId>> = BTreeMap::new();
    for s in shown {
        if !members.iter().any(|(k, _, _)| *k == s.member) {
            continue;
        }
        for (at, frame) in &s.kept {
            let Some(v) = verify_kept(&pin, &starters, frame) else {
                continue;
            };
            let e = kept.entry(v.hash).or_insert((*at, v));
            e.0 = e.0.max(*at);
        }
        for k in &s.refuses {
            refused.entry(*k).or_default().insert(s.member);
        }
    }
    let mut kept: Vec<(u64, Verified)> = kept.into_values().collect();
    kept.sort_by_key(|(_, v)| v.rank);
    // A member can keep a roster newer than any member showed as its own,
    // when rosters arrive while recovery asks. The newest is the highest
    // of all, so the history ends at the roster the new epoch builds on,
    // and picking the newest undoes nothing.
    let mut newest = newest;
    if let Some((_, top)) = kept.last()
        && top.rank > newest.roster.rank
        && let Some(p) = proof_for(&members, top)
    {
        newest = p;
    }
    Ok(Gathered {
        pin,
        newest,
        members,
        kept,
        refused,
    })
}

/// A proof of `v`, a kept roster that verified: the epoch starts of a
/// member's proof up to `v` itself, when it starts an epoch, or up to its
/// anchor.
fn proof_for(members: &[(KeyId, SocketAddr, Proof)], v: &Verified) -> Option<Proof> {
    let anchor = v.roster.head.link.map(|l| l.anchor);
    members.iter().find_map(|(_, _, p)| {
        let at = p
            .starters
            .iter()
            .position(|s| s.hash == v.hash)
            .or_else(|| p.starters.iter().position(|s| Some(s.hash) == anchor))?;
        Some(Proof {
            starters: p.starters[..=at].to_vec(),
            roster: v.clone(),
        })
    })
}

/// A kept roster that verifies: an epoch start some proof showed, or a
/// roster within the epoch of one. Anything else is skipped.
fn verify_kept(pin: &Hash, starters: &BTreeMap<Hash, Verified>, frame: &[u8]) -> Option<Verified> {
    let envelope = doc::Envelope::split(frame).ok()?;
    if let Some(v) = starters.get(&doc::roster_hash(envelope.body)) {
        return Some(v.clone());
    }
    let link = Head::peek(envelope.body).ok()?.link?;
    let anchor = starters.get(&link.anchor)?;
    if link.pin != *pin {
        return None;
    }
    let v = chain::verify_linked(anchor, frame).ok()?;
    (v.roster.head.epoch == anchor.roster.head.epoch).then_some(v)
}

/// The roster that starts the next epoch: what to change.
#[derive(Clone, Debug, Default)]
pub struct Change {
    /// Members to drop: their keys join the removals.
    pub drop: Vec<KeyId>,
    /// Machines to list again as they were, each confirmed by name.
    pub restore: Vec<Member>,
    /// The operator keys from here on, when they change.
    pub operators: Option<Vec<doc::OperatorKey>>,
    /// The recovery-level keys from here on, when they change.
    pub recovery: Option<Vec<doc::RecoveryKey>>,
    /// A machine to list, such as the computer recovering.
    pub add: Option<Member>,
    /// Its number: higher than any attempt recorded here.
    pub number: u64,
    pub now_ms: u64,
    /// The web branch, when the words derive its key (Phase 7).
    pub web: Option<WebChange>,
}

/// The web branch of a roster the words sign: a restored machine's entry
/// waits for the new web key it makes (a keeper or the next approval signs
/// it), the revocation list carries forward, a dropped machine's
/// authorities join it, and with `replace` (L2: the web authority's key was
/// on a lost or stolen disk) the web root is replaced.
#[derive(Clone, Default)]
pub struct WebChange {
    /// The suffix authority's key ([`crate::web::suffix_key`]): the one the
    /// base roster carries, or the next generation's with `replace`.
    pub suffix_key: zeroize::Zeroizing<Vec<u8>>,
    pub replace: bool,
    /// Web keys of machines listed without an authority yet, and with
    /// `replace`, of members waiting for a new key to be signed.
    pub web_keys: BTreeMap<KeyId, crate::web::Point>,
    /// With `replace`, keepers' new renewal keys, which the new root signs.
    pub renewal_keys: BTreeMap<KeyId, crate::web::Point>,
}

impl std::fmt::Debug for WebChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebChange")
            .field("replace", &self.replace)
            .field("web_keys", &self.web_keys.len())
            .field("renewal_keys", &self.renewal_keys.len())
            .finish_non_exhaustive()
    }
}

/// Builds the next epoch's first roster on `base`, the newest proof. It
/// carries the removals of `base` and each dropped machine, less the keys it
/// restores; the join window closes.
///
/// `shown` is every roster recovery was shown ([`Gathered::history`]). A
/// removal any of them makes stays a removal (review M2) unless a later
/// epoch start restored the key or this change restores it: the newest
/// roster forgetting one, or listing the key again, does not undo it.
pub fn build(base: &Proof, shown: &[&Verified], change: &Change) -> Result<Roster> {
    let anchor = base.starters.last().expect("genesis");
    let previous = &base.roster;
    let mut roster = previous.roster.clone();
    let pin = anchor.roster.head.link.map_or(anchor.hash, |l| l.pin);
    roster.head = Head {
        epoch: anchor.roster.head.epoch + 1,
        // Above the anchor's number (format 3.5), and above any attempt
        // recorded for this epoch, which `change.number` carries.
        number: change.number.max(anchor.roster.head.number + 1),
        signed_at_ms: change.now_ms,
        link: Some(Link {
            pin,
            previous: previous.hash,
            anchor: anchor.hash,
        }),
    };
    let mut authority: Authority = roster.authority.clone();
    if let Some(o) = &change.operators {
        authority.operators = o.clone();
    }
    if let Some(r) = &change.recovery {
        authority.recovery = r.clone();
    }
    roster.authority = authority;
    let restored: BTreeSet<KeyId> = change.restore.iter().map(|m| m.key).collect();
    // Review H3: a dropped machine stays dropped. Restoring it as well was
    // read as a restore.
    if change.drop.iter().any(|k| restored.contains(k)) {
        return Err("A machine cannot be both restored and dropped. Nothing was signed".into());
    }
    let removed = carried_removals(base, shown, &roster, &change.drop, &restored)?;
    roster
        .members
        .retain(|m| !removed.contains(&m.key) && !restored.contains(&m.key));
    roster.members.extend(change.restore.iter().cloned());
    if let Some(add) = &change.add {
        if roster
            .members
            .iter()
            .any(|m| m.name == add.name && m.key != add.key)
        {
            return Err(format!("A member is already named {}", add.name).into());
        }
        roster.members.retain(|m| m.key != add.key);
        roster.members.push(add.clone());
    }
    let names: BTreeSet<&str> = roster.members.iter().map(|m| m.name.as_str()).collect();
    if names.len() != roster.members.len() {
        return Err("Two members would share a name".into());
    }
    for k in &restored {
        if removed.contains(k) {
            return Err("A restored key cannot also be removed".into());
        }
    }
    roster.removed = removed.into_iter().collect();
    roster.restored = restored.into_iter().collect();
    roster.join = None;
    if roster.removed.len() > doc::MAX_REMOVED {
        return Err("The recovery roster would carry more removals than a roster holds".into());
    }
    if let (Some(web), true) = (&change.web, roster.authority.web.is_some()) {
        if web.replace {
            crate::web::replace_root_with(
                &mut roster,
                &web.suffix_key,
                &web.web_keys,
                &web.renewal_keys,
                change.now_ms,
            )?;
        } else {
            crate::web::at_approval(
                &previous.roster,
                &mut roster,
                &crate::web::ApprovalWeb {
                    suffix_key: &web.suffix_key,
                    web_keys: &web.web_keys,
                    renewal_keys: &BTreeMap::new(),
                    guest_keys: &BTreeMap::new(),
                    burned: &crate::web::pki::Burned::default(),
                    now_ms: change.now_ms,
                },
            )?;
        }
    }
    roster.normalize();
    Ok(roster)
}

/// The removals a recovery roster carries (review M2): the drops, and every
/// key a roster shown removed, in rank order, that no later epoch start
/// restored and this change does not restore. The newest proof's epoch
/// starts count too, so a restore an earlier recovery signed holds. Within
/// the bound, the drops and keys still listed come first, then the latest
/// removed.
fn carried_removals(
    base: &Proof,
    shown: &[&Verified],
    roster: &Roster,
    drop: &[KeyId],
    restored: &BTreeSet<KeyId>,
) -> Result<BTreeSet<KeyId>> {
    let mut all: Vec<&Verified> = shown
        .iter()
        .copied()
        .chain(base.starters.iter())
        .chain([&base.roster])
        .collect();
    all.sort_by_key(|v| v.rank);
    all.dedup_by_key(|v| v.hash);
    let mut last: BTreeMap<KeyId, usize> = BTreeMap::new();
    for (i, v) in all.iter().enumerate() {
        for k in &v.roster.removed {
            last.insert(*k, i);
        }
        for k in &v.roster.restored {
            last.remove(k);
        }
    }
    for k in drop {
        last.insert(*k, usize::MAX);
    }
    let mut order: Vec<(bool, usize, KeyId)> = last
        .into_iter()
        .filter(|(k, _)| !restored.contains(k))
        .map(|(k, i)| (i == usize::MAX || roster.member(&k).is_some(), i, k))
        .collect();
    order.sort_unstable_by(|a, b| b.cmp(a));
    if order.iter().filter(|(must, ..)| *must).count() > doc::MAX_REMOVED {
        return Err("The recovery roster would carry more removals than a roster holds".into());
    }
    Ok(order
        .into_iter()
        .take(doc::MAX_REMOVED)
        .map(|(.., k)| k)
        .collect())
}

/// Signs an epoch start with a recovery-level key, and with the new
/// recovery key when it first names one.
pub fn sign(
    roster: &Roster,
    key: &PqdsaKeyPair,
    new_root: Option<&PqdsaKeyPair>,
) -> Result<Vec<u8>> {
    let body = roster.encode();
    let mut extra = Vec::new();
    if let Some(n) = new_root {
        let public = PublicKey::from_slice(n.public_key().as_ref())?;
        let mut signature = vec![0; doc::SIGNATURE];
        let len = n
            .sign(
                &doc::signing_message_with(doc::label::ROSTER_NEW_RECOVERY, &body),
                &mut signature,
            )
            .map_err(|_| "Could not sign with the new words")?;
        signature.truncate(len);
        extra.push(Attestation {
            kind: AttestationKind::NewRecovery,
            id: public.id(),
            bytes: signature,
        });
    }
    let mut attestations = vec![doc::sign(DocType::Roster, &body, key)?];
    attestations.extend(extra);
    Ok(doc::frame(DocType::Roster, &body, attestations))
}

/// The proof of `frame`, an epoch start on `base`: every epoch start, then
/// it. It verifies from the pin before anything is sent.
pub fn proof_of(pin: &Hash, base: &Proof, frame: Vec<u8>) -> Result<Vec<Vec<u8>>> {
    let mut frames: Vec<Vec<u8>> = base.starters.iter().map(|s| s.bytes.to_vec()).collect();
    frames.push(frame);
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    Proof::verify(pin, &refs)?;
    Ok(frames)
}

/// The number the next attempt at `epoch` takes: 1, or above the attempt
/// recorded here for the same epoch.
pub fn next_number(epoch: u64, recorded: Option<(u64, u64)>) -> u64 {
    match recorded {
        Some((e, n)) if e == epoch => n + 1,
        _ => 1,
    }
}

/// One member, after delivery: whether it holds the roster delivered, and
/// the listed keys it still refuses.
#[derive(Clone, Debug)]
pub struct Delivered {
    pub member: KeyId,
    pub at: SocketAddr,
    pub holds: bool,
    pub refuses: Vec<KeyId>,
}

/// Reads each answer after delivery against the roster delivered.
pub fn delivered(roster: &Hash, shown: &[Shown]) -> Vec<Delivered> {
    shown
        .iter()
        .map(|s| Delivered {
            member: s.member,
            at: s.at,
            holds: s
                .proof
                .last()
                .and_then(|f| doc::Envelope::split(f).ok())
                .is_some_and(|e| doc::roster_hash(e.body) == *roster),
            refuses: s.refuses.clone(),
        })
        .collect()
}

/// The members `roster` lists that the report does not show holding it:
/// they did not answer, or hold another roster. After a recovery-level key
/// is replaced or retired, these lack the checkpoint.
pub fn not_holding(roster: &Roster, report: &[Delivered]) -> Vec<KeyId> {
    roster
        .members
        .iter()
        .map(|m| m.key)
        .filter(|k| !report.iter().any(|d| d.member == *k && d.holds))
        .collect()
}

#[cfg(test)]
mod tests;
