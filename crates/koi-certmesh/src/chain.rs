//! Validity, order, removal and freshness of rosters, as pure functions.
//!
//! Nothing here reads a clock, the network or a disk. A caller supplies the
//! pin, the documents and, for freshness, the time. ADR-048 section 3 is
//! the rule set; `docs/reference/certmesh-format.md` states it in bytes.
use super::document::{
    self as doc, AttestationKind, DocType, Envelope, Fault, Hash, Head, KeyId, PublicKey, Result,
    Roster, Stamp,
};
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use std::{cmp::Reverse, collections::BTreeSet, sync::Arc};

/// How far a document's time may run ahead of the local clock before it
/// is refused: ordinary drift on a machine without a time service.
pub const CLOCK_TOLERANCE_MS: u64 = 5 * 60 * 1000;
/// The default stamp window (ADR-048 section 3).
pub const DEFAULT_STAMP_WINDOW_S: u32 = 24 * 60 * 60;
/// Frames in one proof: the first roster, each later epoch start and the
/// roster itself. Every use of a recovery-level key adds a frame, so this
/// bounds how often those keys can be used in a mesh's life. It is the one
/// proof limit: every door and every saved state uses it, and it fits the
/// one-byte count on the wire.
pub const MAX_PROOF_FRAMES: usize = 255;
/// Total bytes of one proof.
pub const MAX_PROOF_BYTES: usize = 16 * 1024 * 1024;
/// How far a linked roster's number may run past its anchor's (format
/// 3.5). With at most 255 epoch starts in a proof, no valid roster's number
/// comes near the top of a u64, so a later roster can always be numbered.
pub const MAX_NUMBER_STEP: u64 = 1 << 32;
/// Removals one member remembers (ADR-048 section 3, plan named limits):
/// four full removal lists. A roster that starts an epoch always fits.
pub const MAX_REMEMBERED: usize = 16_384;

pub fn verify_signature(key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
    UnparsedPublicKey::new(&ML_DSA_65, &key.0[..])
        .verify(message, signature)
        .map_err(|_| Fault("signature"))
}

/// A roster whose signature was checked over the received bytes, and which
/// was then parsed from those same bytes.
#[derive(Clone, Debug)]
pub struct Verified {
    pub bytes: Arc<[u8]>,
    pub hash: Hash,
    pub roster: Roster,
    pub signer: KeyId,
    /// The role of the key that started this roster's epoch: the recovery
    /// key for the first roster. A standby may start an epoch only on one
    /// the recovery key started (format 3.5).
    pub epoch_by: doc::RecoveryRole,
    /// The rank in ADR-048's one order: highest epoch, then highest
    /// number, then the lower hash.
    pub rank: Rank,
}

pub type Rank = (u64, u64, Reverse<Hash>);

fn signature_from<'a>(envelope: &'a Envelope<'_>) -> Result<&'a doc::Attestation> {
    match envelope.only(AttestationKind::Signature).as_slice() {
        [one] => Ok(one),
        _ => Err(Fault("signature-count")),
    }
}

/// Verifies the first roster against the pin. The body's hash is compared
/// with the pin before any of it is parsed, so the recovery key read from
/// it is the pinned one.
pub fn verify_genesis(pin: &Hash, bytes: &[u8]) -> Result<Verified> {
    let envelope = Envelope::split(bytes)?;
    if envelope.doc_type != DocType::Roster {
        return Err(Fault("document-type"));
    }
    let head = Head::peek(envelope.body)?;
    if head.link.is_some() {
        return Err(Fault("not-genesis"));
    }
    let hash = doc::roster_hash(envelope.body);
    if &hash != pin {
        return Err(Fault("pin"));
    }
    let signature = signature_from(&envelope)?;
    if envelope.attestations.len() != 1 {
        return Err(Fault("attestation-set"));
    }
    let roster = Roster::parse(envelope.body)?;
    let recovery = roster
        .authority
        .recovery_key(&signature.id)
        .filter(|k| k.role == doc::RecoveryRole::Recovery)
        .ok_or(Fault("signer"))?;
    verify_signature(&recovery.key, &envelope.signed_message(), &signature.bytes)?;
    if !roster.removed.is_empty() || !roster.restored.is_empty() {
        return Err(Fault("genesis-removed"));
    }
    Ok(Verified {
        bytes: bytes.into(),
        hash,
        signer: signature.id,
        epoch_by: doc::RecoveryRole::Recovery,
        rank: (head.epoch, head.number, Reverse(hash)),
        roster,
    })
}

/// Verifies a roster that names `anchor` as its anchor. `anchor` was
/// verified before. The signer is looked up in the anchor, the signature
/// is checked over the received body, and only then is the body parsed.
pub fn verify_linked(anchor: &Verified, bytes: &[u8]) -> Result<Verified> {
    let envelope = Envelope::split(bytes)?;
    if envelope.doc_type != DocType::Roster {
        return Err(Fault("document-type"));
    }
    let head = Head::peek(envelope.body)?;
    let link = head.link.ok_or(Fault("genesis-elsewhere"))?;
    let pin = anchor.roster.head.link.map_or(anchor.hash, |l| l.pin);
    if link.pin != pin {
        return Err(Fault("other-mesh"));
    }
    if link.anchor != anchor.hash {
        return Err(Fault("anchor"));
    }
    let signature = signature_from(&envelope)?;
    let message = envelope.signed_message();
    let anchor_head = &anchor.roster.head;
    let authority = &anchor.roster.authority;
    let mut parsed = None;
    let mut epoch_by = anchor.epoch_by;
    // Every linked roster is numbered above its anchor and not far past it,
    // so no roster can leave the ones after it without a number.
    let in_range = |n: u64| n > anchor_head.number && n - anchor_head.number <= MAX_NUMBER_STEP;
    if head.epoch > anchor_head.epoch {
        // Starts an epoch: a recovery-level key of the epoch before it.
        // It advances the epoch by one, so no signature can use up the
        // epochs the owner needs to win a race.
        if head.epoch != anchor_head.epoch + 1 {
            return Err(Fault("epoch"));
        }
        if !in_range(head.number) {
            return Err(Fault("number-range"));
        }
        let new_recovery = envelope.only(AttestationKind::NewRecovery);
        if envelope.attestations.len() != 1 + new_recovery.len() || new_recovery.len() > 1 {
            return Err(Fault("attestation-set"));
        }
        let key = authority
            .recovery_key(&signature.id)
            .ok_or(Fault("signer"))?;
        // A standby starts an epoch only on one the recovery key started,
        // so it cannot chain epoch starts until the proof limit leaves the
        // words no room (ADR-048 section 1).
        if key.role == doc::RecoveryRole::Standby && anchor.epoch_by != doc::RecoveryRole::Recovery
        {
            return Err(Fault("standby-anchor"));
        }
        verify_signature(&key.key, &message, &signature.bytes)?;
        epoch_by = key.role;
        // The body is now covered by a key of the epoch before, so its
        // recovery list can be read and compared.
        let roster = Roster::parse(envelope.body)?;
        let before = &authority.recovery;
        let after = &roster.authority.recovery;
        if after != before {
            // Only the recovery key changes the recovery-level keys.
            if key.role != doc::RecoveryRole::Recovery {
                return Err(Fault("recovery-change-signer"));
            }
        }
        let old_root = &before[0].key;
        let new_root = &after[0].key;
        match (new_root != old_root, new_recovery.as_slice()) {
            (false, []) => {}
            (true, [one]) => {
                if one.id != new_root.id() {
                    return Err(Fault("attestation-set"));
                }
                let message =
                    doc::signing_message_with(doc::label::ROSTER_NEW_RECOVERY, envelope.body);
                verify_signature(new_root, &message, &one.bytes)?;
            }
            (true, []) => return Err(Fault("new-recovery-missing")),
            _ => return Err(Fault("attestation-set")),
        }
        parsed = Some(roster);
    } else if head.epoch == anchor_head.epoch && head.number > anchor_head.number {
        if !in_range(head.number) {
            return Err(Fault("number-range"));
        }
        // Within an epoch: an operator key its first roster names.
        let key = authority
            .operator_key(&signature.id)
            .ok_or(Fault("signer"))?;
        verify_signature(&key.key, &message, &signature.bytes)?;
        if !envelope.only(AttestationKind::NewRecovery).is_empty() {
            return Err(Fault("attestation-set"));
        }
        let cosignatures = envelope.only(AttestationKind::Cosignature);
        match (&authority.cosigner, cosignatures.as_slice()) {
            (None, []) => {
                if envelope.attestations.len() != 1 {
                    return Err(Fault("attestation-set"));
                }
            }
            (Some(cosigner), [one]) if one.id == cosigner.id() => {
                if envelope.attestations.len() != 2 {
                    return Err(Fault("attestation-set"));
                }
                super::cosign::verify(cosigner, &message, &one.bytes)?;
            }
            (Some(_), []) => return Err(Fault("cosignature-missing")),
            _ => return Err(Fault("attestation-set")),
        }
        // Only a recovery-level key changes who may approve.
        if doc::authority_slice(envelope.body)? != doc::authority_slice(&anchor.bytes_body()?)? {
            return Err(Fault("authority-changed"));
        }
    } else {
        return Err(Fault("position"));
    }
    let hash = doc::roster_hash(envelope.body);
    let starts_epoch = parsed.is_some();
    let roster = match parsed {
        Some(roster) => roster,
        None => Roster::parse(envelope.body)?,
    };
    if !starts_epoch && !roster.restored.is_empty() {
        return Err(Fault("restore-outside-epoch-start"));
    }
    Ok(Verified {
        bytes: bytes.into(),
        hash,
        signer: signature.id,
        epoch_by,
        rank: (head.epoch, head.number, Reverse(hash)),
        roster,
    })
}

impl Verified {
    fn bytes_body(&self) -> Result<Vec<u8>> {
        Ok(Envelope::split(&self.bytes)?.body.to_vec())
    }
}

/// Whether `start`, an epoch start, drops a recovery-level key of the
/// epoch before it: some key of `before`, by key and whatever its role, is
/// not among its own. Such a roster becomes a member's checkpoint.
pub fn drops_recovery(before: &Verified, start: &Verified) -> bool {
    let after = &start.roster.authority.recovery;
    before
        .roster
        .authority
        .recovery
        .iter()
        .any(|k| !after.iter().any(|n| n.key == k.key))
}

/// Verifies a proof one frame at a time as it arrives (format 3.6), so a
/// door stops at the first frame that fails and holds at most one
/// unverified frame.
pub struct ProofReader {
    pin: Hash,
    starters: Vec<Verified>,
    roster: Option<Verified>,
    frames: usize,
    bytes: usize,
}

impl ProofReader {
    pub fn new(pin: Hash) -> Self {
        Self {
            pin,
            starters: Vec::new(),
            roster: None,
            frames: 0,
            bytes: 0,
        }
    }

    pub fn push(&mut self, frame: &[u8]) -> Result<()> {
        if self.roster.is_some() {
            // Only the last frame may be other than an epoch start.
            return Err(Fault("proof-order"));
        }
        self.frames += 1;
        if self.frames > MAX_PROOF_FRAMES {
            return Err(Fault("proof-length"));
        }
        self.bytes += frame.len();
        if self.bytes > MAX_PROOF_BYTES {
            return Err(Fault("proof-size"));
        }
        let Some(anchor) = self.starters.last() else {
            self.starters.push(verify_genesis(&self.pin, frame)?);
            return Ok(());
        };
        let next = verify_linked(anchor, frame)?;
        if next.roster.head.epoch > anchor.roster.head.epoch {
            self.starters.push(next);
        } else {
            self.roster = Some(next);
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Proof> {
        let roster = match self.roster {
            Some(r) => r,
            None => self.starters.last().ok_or(Fault("proof-length"))?.clone(),
        };
        Ok(Proof {
            starters: self.starters,
            roster,
        })
    }
}

/// The epoch-starting rosters from the first to the newest, and a roster
/// anchored on the last of them. Strangers verify a proof from the pin.
#[derive(Clone, Debug)]
pub struct Proof {
    pub starters: Vec<Verified>,
    pub roster: Verified,
}

impl Proof {
    /// `frames` is the first roster, each later epoch's first roster in
    /// order, and the roster itself unless it is the last of those.
    pub fn verify(pin: &Hash, frames: &[&[u8]]) -> Result<Self> {
        if frames.is_empty() || frames.len() > MAX_PROOF_FRAMES {
            return Err(Fault("proof-length"));
        }
        if frames.iter().map(|f| f.len()).sum::<usize>() > MAX_PROOF_BYTES {
            return Err(Fault("proof-size"));
        }
        let mut reader = ProofReader::new(*pin);
        for frame in frames {
            reader.push(frame)?;
        }
        reader.finish()
    }

    pub fn frames(&self) -> Vec<Arc<[u8]>> {
        let mut out: Vec<Arc<[u8]>> = self.starters.iter().map(|s| s.bytes.clone()).collect();
        if self.roster.hash != self.starters.last().expect("genesis").hash {
            out.push(self.roster.bytes.clone());
        }
        out
    }
}

/// What a member holds (format 3.7): its pin, the newest roster it has
/// adopted with the proof that roster rests on, its checkpoint, and the
/// removals it remembers.
#[derive(Clone, Debug)]
pub struct Held {
    pub pin: Hash,
    pub proof: Proof,
    /// The pin, or the hash of the newest adopted epoch start that dropped
    /// a recovery-level key. Only proofs that pass through it are followed.
    pub checkpoint: Hash,
    pub removed: BTreeSet<KeyId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The offered roster now ranks first. `removed` lists keys this
    /// member now remembers that it did not before, `forgotten` keys it no
    /// longer remembers (restored, or neither listed nor carried by an
    /// epoch start). `refused` lists entries the roster names that this
    /// member will not honor (R8).
    Adopted {
        removed: Vec<KeyId>,
        forgotten: Vec<KeyId>,
        refused: Vec<KeyId>,
    },
    /// A valid roster that does not outrank the held one.
    Ignored,
}

/// An offer judged and not yet adopted: the caller saves `next` first.
#[derive(Clone, Debug)]
pub struct Judged {
    pub next: Held,
    pub outcome: Outcome,
}

impl Held {
    /// A member that holds only the first roster, with the pin as its
    /// checkpoint and nothing remembered.
    pub fn found(pin: Hash, genesis: &[u8]) -> Result<Self> {
        let proof = Proof::verify(&pin, &[genesis])?;
        Ok(Self {
            pin,
            proof,
            checkpoint: pin,
            removed: BTreeSet::new(),
        })
    }

    /// The same, for a machine whose join string carries a checkpoint: it
    /// follows only proofs that pass through that roster.
    pub fn joining(pin: Hash, genesis: &[u8], checkpoint: Option<Hash>) -> Result<Self> {
        let mut held = Self::found(pin, genesis)?;
        if let Some(c) = checkpoint {
            held.checkpoint = c;
        }
        Ok(held)
    }

    /// Takes back exactly what was saved. The proof verifies from the pin
    /// and the checkpoint is one of its epoch starts, or the proof is the
    /// first roster alone (a joiner that has adopted nothing since its join
    /// string named the checkpoint); the remembered set is not rebuilt.
    pub fn restore(
        pin: Hash,
        frames: &[&[u8]],
        checkpoint: Hash,
        removed: BTreeSet<KeyId>,
    ) -> Result<Self> {
        let proof = Proof::verify(&pin, frames)?;
        let joining = frames.len() == 1;
        if !joining && !proof.starters.iter().any(|s| s.hash == checkpoint) {
            return Err(Fault("retired-recovery"));
        }
        if removed.len() > MAX_REMEMBERED {
            return Err(Fault("removal-limit"));
        }
        Ok(Self {
            pin,
            proof,
            checkpoint,
            removed,
        })
    }

    pub fn current(&self) -> &Verified {
        &self.proof.roster
    }

    /// Judges an offered proof in the order of format 3.8 and returns the
    /// state it leads to, without changing this one.
    pub fn judge(&self, frames: &[&[u8]]) -> Result<Judged> {
        // 1. Verify from the pin.
        let proof = Proof::verify(&self.pin, frames)?;
        // 2. Order: an offer that does not outrank is ignored, whatever
        //    chain it is on, so a member that is merely behind raises no
        //    alarm.
        if proof.roster.rank <= self.current().rank {
            return Ok(Judged {
                next: self.clone(),
                outcome: Outcome::Ignored,
            });
        }
        // 3. Checkpoint.
        if !proof.starters.iter().any(|s| s.hash == self.checkpoint) {
            return Err(Fault("retired-recovery"));
        }
        // 4. New state.
        let held: BTreeSet<Hash> = self.proof.starters.iter().map(|s| s.hash).collect();
        let mut checkpoint = self.checkpoint;
        let mut memory = self.removed.clone();
        let mut last_new = None;
        for (i, start) in proof.starters.iter().enumerate() {
            if held.contains(&start.hash) {
                continue;
            }
            let roster = &start.roster;
            memory
                .retain(|k| roster.member(k).is_some() || roster.removed.binary_search(k).is_ok());
            for k in &roster.restored {
                memory.remove(k);
            }
            memory.extend(roster.removed.iter().copied());
            if i > 0 && drops_recovery(&proof.starters[i - 1], start) {
                checkpoint = start.hash;
            }
            last_new = Some(start.hash);
        }
        if last_new != Some(proof.roster.hash) {
            memory.extend(proof.roster.roster.removed.iter().copied());
        }
        if memory.len() > MAX_REMEMBERED {
            return Err(Fault("removal-limit"));
        }
        let removed = memory.difference(&self.removed).copied().collect();
        let forgotten = self.removed.difference(&memory).copied().collect();
        let next = Self {
            pin: self.pin,
            proof,
            checkpoint,
            removed: memory,
        };
        let refused = next.refused();
        Ok(Judged {
            next,
            outcome: Outcome::Adopted {
                removed,
                forgotten,
                refused,
            },
        })
    }

    /// Judges and adopts in one step, for callers that keep no saved state.
    pub fn offer(&mut self, frames: &[&[u8]]) -> Result<Outcome> {
        let judged = self.judge(frames)?;
        *self = judged.next;
        Ok(judged.outcome)
    }

    /// Members the held roster lists that this member has seen removed.
    pub fn refused(&self) -> Vec<KeyId> {
        self.current()
            .roster
            .members
            .iter()
            .map(|m| m.key)
            .filter(|k| self.removed.contains(k))
            .collect()
    }

    /// Whether a machine key is in the held roster and is not remembered as
    /// removed. Freshness is judged separately.
    pub fn lists(&self, key: &KeyId) -> bool {
        self.current().roster.member(key).is_some() && !self.removed.contains(key)
    }
}

/// Verifies a stamp for the held roster. The keeper key is read from its
/// fixed offset and matched to the attestation, the signature is checked
/// over the received body, and then the body is parsed.
pub fn verify_stamp(held: &Held, bytes: &[u8]) -> Result<Stamp> {
    let envelope = Envelope::split(bytes)?;
    if envelope.doc_type != DocType::Stamp {
        return Err(Fault("document-type"));
    }
    if envelope.attestations.len() != 1 {
        return Err(Fault("attestation-set"));
    }
    let signature = signature_from(&envelope)?;
    let start = Stamp::KEEPER_OFFSET;
    let key = envelope
        .body
        .get(start..start + doc::PUBLIC_KEY)
        .ok_or(Fault("truncated"))?;
    let key = PublicKey::from_slice(key)?;
    if key.id() != signature.id {
        return Err(Fault("signer"));
    }
    let roster = &held.current().roster;
    let keeper = roster
        .member(&signature.id)
        .filter(|m| m.duties.has(doc::Duties::KEEPER))
        .ok_or(Fault("not-a-keeper"))?;
    if held.removed.contains(&keeper.key) {
        return Err(Fault("removed-keeper"));
    }
    verify_signature(&key, &envelope.signed_message(), &signature.bytes)?;
    let stamp = Stamp::parse(envelope.body)?;
    let current = held.current();
    if stamp.pin != held.pin {
        return Err(Fault("other-mesh"));
    }
    if stamp.roster != current.hash
        || stamp.epoch != current.roster.head.epoch
        || stamp.number != current.roster.head.number
    {
        return Err(Fault("other-roster"));
    }
    Ok(stamp)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    /// Fresh until the given time.
    Fresh { until_ms: u64 },
    /// ADR-048 choice 11: a roster that names no keeper has no window.
    /// Status says so.
    Unbounded,
    /// The window ended at the given time.
    Stale { since_ms: u64 },
    /// The local clock disagrees with the evidence. The reason says how.
    ClockRefused(&'static str),
}

impl Freshness {
    pub fn accepts(self) -> bool {
        matches!(self, Self::Fresh { .. } | Self::Unbounded)
    }
    pub fn reason(self) -> &'static str {
        match self {
            Self::Fresh { .. } => "Fresh: signed or stamped within the window",
            Self::Unbounded => "No keeper: this roster is not held to a freshness window",
            Self::Stale { .. } => {
                "Stale: no keeper stamp within the window. If this machine's clock is ahead, correct it"
            }
            Self::ClockRefused(reason) => reason,
        }
    }
}

/// Judges the held roster's freshness at `now_ms`, from its own signing
/// time and the given stamps, each already verified for it.
pub fn freshness<'a>(
    held: &Held,
    stamps: impl IntoIterator<Item = &'a Stamp>,
    now_ms: u64,
) -> Freshness {
    let current = held.current();
    let roster = &current.roster;
    let keepers: BTreeSet<KeyId> = roster
        .keepers()
        .map(|k| k.key)
        .filter(|k| !held.removed.contains(k))
        .collect();
    let ahead = now_ms.saturating_add(CLOCK_TOLERANCE_MS);
    if roster.head.signed_at_ms > ahead {
        return Freshness::ClockRefused(
            "The roster is signed later than this machine's clock allows. This clock may be behind",
        );
    }
    if roster.keepers().next().is_none() {
        return Freshness::Unbounded;
    }
    let mut latest = roster.head.signed_at_ms;
    let mut future = false;
    for stamp in stamps {
        if !keepers.contains(&stamp.keeper.id()) || stamp.roster != current.hash {
            continue;
        }
        if stamp.stamped_at_ms > ahead {
            future = true;
            continue;
        }
        latest = latest.max(stamp.stamped_at_ms);
    }
    let window = u64::from(roster.authority.stamp_window_s) * 1000;
    let until_ms = latest.saturating_add(window);
    if now_ms <= until_ms {
        Freshness::Fresh { until_ms }
    } else if future {
        Freshness::ClockRefused(
            "A keeper stamp is later than this machine's clock allows. This clock may be behind",
        )
    } else {
        Freshness::Stale { since_ms: until_ms }
    }
}

#[cfg(test)]
mod model;
#[cfg(test)]
mod tests;
