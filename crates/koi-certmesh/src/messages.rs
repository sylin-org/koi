//! What machines say on the peer port (ADR-048 section 14): one table of
//! message kinds, each with the parts of a conversation it may appear in and
//! its length limit. The reader applies only that row. Kept apart from the
//! port so the fuzz target compiles this exact file.
//!
//! On the wire every message is `u8 kind, u32 length, payload`. Nothing is
//! allocated before the length is checked against its kind's row, and a
//! proof is read one frame at a time, each checked from the pin as it
//! arrives when the reader holds one.

use std::{io, net::SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{
    chain::{MAX_PROOF_BYTES, MAX_PROOF_FRAMES, ProofReader},
    document::{Hash, KeyId, MAX_FRAME, MAX_MEMBERS, MAX_RECOVERY_KEYS, SIGNATURE, STAMP_FRAME},
    kept::{MAX_KEPT, MAX_KEPT_BYTES},
};

/// One key's encrypted evidence in a challenge: a proof's frames with
/// their counts and lengths, and the cipher's tag.
pub const EVIDENCE: usize = 1 + MAX_PROOF_FRAMES * 4 + MAX_PROOF_BYTES + 16;

/// The protocol versions this build speaks, newest last.
pub const VERSIONS: &[u16] = &[2];
/// The most versions an opening may name.
pub const MAX_VERSIONS: usize = 16;
/// The largest join request a keeper reads.
pub const MAX_REQUEST: usize = 16 * 1024;
/// The largest operation, and the largest answer to one.
pub const MAX_CALL: usize = 64 * 1024;
pub const MAX_ANSWER: usize = 1024 * 1024;
/// Stamps in one message: two for each machine a roster can list.
pub const MAX_STAMPS: usize = 2 * MAX_MEMBERS;

/// The parts of a conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Each side's first message.
    Opening,
    /// The bounded exchange of evidence when either side does not accept.
    Knock,
    /// A Joined link.
    Link,
    /// After a knock in which the caller asked to be challenged: the
    /// challenge, the proof that the caller holds a recovery-level key, and
    /// what a member shows that holder (plan Phase 6).
    Recovery,
}

/// What a link asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    Roster,
    Stamps,
}

/// What a machine holds, in a few numbers: its roster's epoch, number and
/// hash, and the time of each keeper's newest stamp, in the roster's order
/// of keepers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub epoch: u64,
    pub number: u64,
    pub roster: Hash,
    pub stamps: Vec<u64>,
}

impl Summary {
    /// The rank of section 3: epoch, number, then the lower hash.
    pub fn rank(&self) -> (u64, u64, std::cmp::Reverse<Hash>) {
        (self.epoch, self.number, std::cmp::Reverse(self.roster))
    }

    /// Whether `other` holds a newer stamp for this same roster.
    pub fn stamps_behind(&self, other: &Summary) -> bool {
        self.roster == other.roster
            && other
                .stamps
                .iter()
                .enumerate()
                .any(|(i, t)| *t > self.stamps.get(i).copied().unwrap_or(0))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The opening: the sender's peer port, whether it accepts the other
    /// side, and the protocol versions it speaks.
    Open {
        port: u16,
        accepts: bool,
        versions: Vec<u16>,
    },
    /// Frames of a proof, the pinned first roster first.
    Proof(Vec<Vec<u8>>),
    Stamps(Vec<Vec<u8>>),
    /// A machine that is asking: its signed join request.
    Request(Vec<u8>),
    /// The end of one side's evidence in a knock.
    Shown,
    /// After the evidence: whether the sender now accepts the other side.
    Decide(bool),
    /// Presence: what the sender holds, and whether the sender's own last
    /// call to the other side got an answer (true if it never called).
    /// Repeated at the presence interval and whenever what it holds changes.
    Holds {
        summary: Summary,
        answered: bool,
    },
    Ask(What),
    /// Asks for the proven addresses of these keys.
    AskAddresses(Vec<KeyId>),
    Addresses(Vec<(KeyId, SocketAddr)>),
    /// An operation, and its answer: `u32 id, JSON`.
    Call(u32, Vec<u8>),
    Answer(u32, Vec<u8>),
    /// In a knock: the caller asks to be challenged for a recovery-level key.
    Recover,
    /// For each recovery-level key the member's roster names: its tag and
    /// the epoch starts up to the first that names it, encrypted so that only
    /// a caller that knows the key reads them (`recovery`), both bound to
    /// this connection.
    Challenge(Vec<(Hash, Vec<u8>)>),
    /// The caller's signature, with the key whose tag it matched, over this
    /// connection (`recovery::possession_message`).
    Possession {
        index: u8,
        signature: Vec<u8>,
    },
    /// The rosters the member keeps, each with the time it adopted it.
    Kept(Vec<(u64, Vec<u8>)>),
    /// The keys the member's roster lists that it refuses (R8, R15).
    Refuses(Vec<KeyId>),
}

/// One row of the table: a kind, where it may appear, and its length
/// limits.
pub struct Kind {
    pub code: u8,
    pub name: &'static str,
    pub parts: &'static [Part],
    pub min: usize,
    pub max: usize,
}

const ADDRESS: usize = 32 + 1 + 16 + 2;
/// `u64 epoch, u64 number, roster hash, u8 answered, u16 count`, before the
/// stamp times.
const HOLDS: usize = 8 + 8 + 32 + 1 + 2;

pub const KINDS: &[Kind] = &[
    Kind {
        code: 1,
        name: "proof",
        parts: &[Part::Knock, Part::Link, Part::Recovery],
        min: 1 + 4,
        max: 1 + MAX_PROOF_FRAMES * 4 + MAX_PROOF_BYTES,
    },
    Kind {
        code: 2,
        name: "stamps",
        parts: &[Part::Knock, Part::Link],
        min: 2,
        max: 2 + MAX_STAMPS * (4 + STAMP_FRAME),
    },
    Kind {
        code: 3,
        name: "shown",
        parts: &[Part::Knock, Part::Recovery],
        min: 0,
        max: 0,
    },
    Kind {
        code: 4,
        name: "request",
        parts: &[Part::Knock],
        min: 1,
        max: MAX_REQUEST,
    },
    Kind {
        code: 5,
        name: "decide",
        parts: &[Part::Knock],
        min: 1,
        max: 1,
    },
    Kind {
        code: 6,
        name: "call",
        parts: &[Part::Link],
        min: 4,
        max: 4 + MAX_CALL,
    },
    Kind {
        code: 7,
        name: "answer",
        parts: &[Part::Link],
        min: 4,
        max: 4 + MAX_ANSWER,
    },
    Kind {
        code: 8,
        name: "addresses",
        parts: &[Part::Link],
        min: 2,
        max: 2 + MAX_MEMBERS * ADDRESS,
    },
    Kind {
        code: 9,
        name: "holds",
        parts: &[Part::Link],
        min: HOLDS,
        max: HOLDS + 8 * MAX_MEMBERS,
    },
    Kind {
        code: 10,
        name: "ask",
        parts: &[Part::Link],
        min: 1,
        max: 1,
    },
    Kind {
        code: 11,
        name: "ask-addresses",
        parts: &[Part::Link],
        min: 2,
        max: 2 + 32 * MAX_MEMBERS,
    },
    Kind {
        code: 12,
        name: "open",
        parts: &[Part::Opening],
        min: 4,
        max: 4 + 2 * MAX_VERSIONS,
    },
    Kind {
        code: 13,
        name: "recover",
        parts: &[Part::Knock],
        min: 0,
        max: 0,
    },
    Kind {
        code: 14,
        name: "challenge",
        parts: &[Part::Recovery],
        min: 1 + 32 + 4,
        max: 1 + MAX_RECOVERY_KEYS * (32 + 4 + EVIDENCE),
    },
    Kind {
        code: 15,
        name: "possession",
        parts: &[Part::Recovery],
        min: 1 + SIGNATURE,
        max: 1 + SIGNATURE,
    },
    Kind {
        code: 16,
        name: "kept",
        parts: &[Part::Recovery],
        min: 2,
        max: 2 + MAX_KEPT_BYTES,
    },
    Kind {
        code: 17,
        name: "refuses",
        parts: &[Part::Recovery],
        min: 2,
        max: 2 + 32 * MAX_MEMBERS,
    },
];

fn kind(code: u8) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.code == code)
}

fn code_of(message: &Message) -> u8 {
    let name = match message {
        Message::Proof(_) => "proof",
        Message::Stamps(_) => "stamps",
        Message::Shown => "shown",
        Message::Request(_) => "request",
        Message::Decide(_) => "decide",
        Message::Call(..) => "call",
        Message::Answer(..) => "answer",
        Message::Addresses(_) => "addresses",
        Message::Holds { .. } => "holds",
        Message::Ask(_) => "ask",
        Message::AskAddresses(_) => "ask-addresses",
        Message::Open { .. } => "open",
        Message::Recover => "recover",
        Message::Challenge(_) => "challenge",
        Message::Possession { .. } => "possession",
        Message::Kept(_) => "kept",
        Message::Refuses(_) => "refuses",
    };
    KINDS
        .iter()
        .find(|k| k.name == name)
        .expect("every message has a row")
        .code
}

pub fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// Reads one message allowed in `part`. `None` is a clean end of the
/// stream. With a pin, a proof is checked frame by frame from it as it
/// arrives and refused at the first frame that fails (format 3.6).
pub async fn read<R: AsyncRead + Unpin>(
    r: &mut R,
    part: Part,
    pin: Option<&Hash>,
) -> io::Result<Option<Message>> {
    let code = match r.read_u8().await {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    };
    let row = kind(code).ok_or_else(|| invalid("unknown message"))?;
    if !row.parts.contains(&part) {
        return Err(invalid(&format!("{} is not expected here", row.name)));
    }
    let len = r.read_u32().await? as usize;
    if !(row.min..=row.max).contains(&len) {
        return Err(invalid(&format!("{} length", row.name)));
    }
    if row.name == "proof" {
        return read_proof(r, len, pin).await.map(Some);
    }
    if row.name == "stamps" {
        return read_stamps(r, len).await.map(Some);
    }
    if row.name == "kept" {
        return read_kept(r, len).await.map(Some);
    }
    let mut p = vec![0u8; len];
    r.read_exact(&mut p).await?;
    parse(row, &p).map(Some)
}

fn parse(row: &Kind, p: &[u8]) -> io::Result<Message> {
    let bad = || invalid(row.name);
    let u16_at = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
    let u64_at = |i: usize| u64::from_be_bytes(p[i..i + 8].try_into().expect("8"));
    Ok(match row.name {
        "shown" => Message::Shown,
        "recover" => Message::Recover,
        "challenge" => {
            let n = p[0] as usize;
            if n == 0 || n > MAX_RECOVERY_KEYS {
                return Err(bad());
            }
            let mut at = 1;
            let mut keys = Vec::with_capacity(n);
            for _ in 0..n {
                if p.len() < at + 36 {
                    return Err(bad());
                }
                let tag: Hash = p[at..at + 32].try_into().expect("32");
                let len = u32::from_be_bytes(p[at + 32..at + 36].try_into().expect("4")) as usize;
                at += 36;
                if len > EVIDENCE || p.len() < at + len {
                    return Err(bad());
                }
                keys.push((tag, p[at..at + len].to_vec()));
                at += len;
            }
            if at != p.len() {
                return Err(bad());
            }
            Message::Challenge(keys)
        }
        "possession" => Message::Possession {
            index: p[0],
            signature: p[1..].to_vec(),
        },
        "refuses" => {
            let n = u16_at(0) as usize;
            if n > MAX_MEMBERS || p.len() != 2 + 32 * n {
                return Err(bad());
            }
            Message::Refuses(p[2..].as_chunks::<32>().0.to_vec())
        }
        "request" => Message::Request(p.to_vec()),
        "decide" => Message::Decide(flag(p[0]).ok_or_else(bad)?),
        "call" | "answer" => {
            let id = u32::from_be_bytes(p[..4].try_into().expect("4"));
            if row.name == "call" {
                Message::Call(id, p[4..].to_vec())
            } else {
                Message::Answer(id, p[4..].to_vec())
            }
        }
        "holds" => {
            let n = u16_at(49) as usize;
            if p.len() != HOLDS + 8 * n {
                return Err(bad());
            }
            Message::Holds {
                summary: Summary {
                    epoch: u64_at(0),
                    number: u64_at(8),
                    roster: p[16..48].try_into().expect("32"),
                    stamps: (0..n).map(|i| u64_at(HOLDS + 8 * i)).collect(),
                },
                answered: flag(p[48]).ok_or_else(bad)?,
            }
        }
        "ask" => Message::Ask(match p[0] {
            1 => What::Roster,
            2 => What::Stamps,
            _ => return Err(bad()),
        }),
        "ask-addresses" => {
            let n = u16_at(0) as usize;
            if p.len() != 2 + 32 * n {
                return Err(bad());
            }
            Message::AskAddresses(p[2..].as_chunks::<32>().0.to_vec())
        }
        "addresses" => {
            let n = u16_at(0) as usize;
            let mut rest = &p[2..];
            let mut out = Vec::with_capacity(n.min(MAX_MEMBERS));
            for _ in 0..n {
                let (key, address, tail) = address_at(rest).ok_or_else(bad)?;
                out.push((key, address));
                rest = tail;
            }
            if !rest.is_empty() {
                return Err(bad());
            }
            Message::Addresses(out)
        }
        "open" => {
            let n = p[3] as usize;
            if n == 0 || n > MAX_VERSIONS || p.len() != 4 + 2 * n {
                return Err(bad());
            }
            Message::Open {
                port: u16_at(0),
                accepts: flag(p[2]).ok_or_else(bad)?,
                versions: (0..n).map(|i| u16_at(4 + 2 * i)).collect(),
            }
        }
        _ => return Err(bad()),
    })
}

fn flag(b: u8) -> Option<bool> {
    match b {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// `key id, u8 4 or 6, address, u16 port`.
fn address_at(p: &[u8]) -> Option<(KeyId, SocketAddr, &[u8])> {
    let key: KeyId = p.get(..32)?.try_into().ok()?;
    let (ip, rest): (std::net::IpAddr, &[u8]) = match p.get(32)? {
        4 => (
            <[u8; 4]>::try_from(p.get(33..37)?).ok()?.into(),
            p.get(37..)?,
        ),
        6 => (
            <[u8; 16]>::try_from(p.get(33..49)?).ok()?.into(),
            p.get(49..)?,
        ),
        _ => return None,
    };
    let port = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
    Some((key, SocketAddr::new(ip, port), rest.get(2..)?))
}

async fn read_proof<R: AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
    pin: Option<&Hash>,
) -> io::Result<Message> {
    let mut left = len - 1;
    let n = r.read_u8().await? as usize;
    if n == 0 || n > MAX_PROOF_FRAMES {
        return Err(invalid("proof frame count"));
    }
    let mut reader = pin.map(|p| ProofReader::new(*p));
    let mut frames = Vec::with_capacity(n);
    for _ in 0..n {
        let frame = read_frame(r, &mut left, MAX_FRAME).await?;
        if let Some(reader) = &mut reader {
            reader
                .push(&frame)
                .map_err(|f| invalid(&format!("proof frame refused: {}", f.0)))?;
        }
        frames.push(frame);
    }
    if left != 0 {
        return Err(invalid("trailing proof bytes"));
    }
    Ok(Message::Proof(frames))
}

async fn read_stamps<R: AsyncRead + Unpin>(r: &mut R, len: usize) -> io::Result<Message> {
    let mut left = len - 2;
    let n = r.read_u16().await? as usize;
    if n > MAX_STAMPS {
        return Err(invalid("stamp count"));
    }
    let mut stamps = Vec::with_capacity(n);
    for _ in 0..n {
        stamps.push(read_frame(r, &mut left, STAMP_FRAME).await?);
    }
    if left != 0 {
        return Err(invalid("trailing stamp bytes"));
    }
    Ok(Message::Stamps(stamps))
}

/// `u16 n`, then n times `u64 adopted, u32 length, roster frame`.
async fn read_kept<R: AsyncRead + Unpin>(r: &mut R, len: usize) -> io::Result<Message> {
    let mut left = len - 2;
    let n = r.read_u16().await? as usize;
    if n > MAX_KEPT {
        return Err(invalid("kept count"));
    }
    let mut kept = Vec::with_capacity(n);
    for _ in 0..n {
        if left < 8 {
            return Err(invalid("truncated kept roster"));
        }
        let adopted = r.read_u64().await?;
        left -= 8;
        kept.push((adopted, read_frame(r, &mut left, MAX_FRAME).await?));
    }
    if left != 0 {
        return Err(invalid("trailing kept bytes"));
    }
    Ok(Message::Kept(kept))
}

/// `u32 length, frame`, within what is left of the message and `max`.
async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    left: &mut usize,
    max: usize,
) -> io::Result<Vec<u8>> {
    if *left < 4 {
        return Err(invalid("truncated frame"));
    }
    let flen = r.read_u32().await? as usize;
    *left -= 4;
    if flen > max || flen > *left {
        return Err(invalid("frame length"));
    }
    let mut frame = vec![0u8; flen];
    r.read_exact(&mut frame).await?;
    *left -= flen;
    Ok(frame)
}

fn push_frames(p: &mut Vec<u8>, frames: &[Vec<u8>]) {
    for f in frames {
        p.extend_from_slice(&(f.len() as u32).to_be_bytes());
        p.extend_from_slice(f);
    }
}

pub fn encode(message: &Message) -> Vec<u8> {
    let mut p = Vec::new();
    match message {
        Message::Proof(frames) => {
            p.push(u8::try_from(frames.len()).expect("at most 255 frames"));
            push_frames(&mut p, frames);
        }
        Message::Stamps(stamps) => {
            p.extend_from_slice(&(stamps.len() as u16).to_be_bytes());
            push_frames(&mut p, stamps);
        }
        Message::Shown => {}
        Message::Request(frame) => p.extend_from_slice(frame),
        Message::Decide(b) => p.push(u8::from(*b)),
        Message::Call(id, body) | Message::Answer(id, body) => {
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(body);
        }
        Message::Holds {
            summary: s,
            answered,
        } => {
            p.extend_from_slice(&s.epoch.to_be_bytes());
            p.extend_from_slice(&s.number.to_be_bytes());
            p.extend_from_slice(&s.roster);
            p.push(u8::from(*answered));
            p.extend_from_slice(&(s.stamps.len() as u16).to_be_bytes());
            for t in &s.stamps {
                p.extend_from_slice(&t.to_be_bytes());
            }
        }
        Message::Ask(what) => p.push(match what {
            What::Roster => 1,
            What::Stamps => 2,
        }),
        Message::AskAddresses(keys) => {
            p.extend_from_slice(&(keys.len() as u16).to_be_bytes());
            for k in keys {
                p.extend_from_slice(k);
            }
        }
        Message::Addresses(list) => {
            p.extend_from_slice(&(list.len() as u16).to_be_bytes());
            for (key, address) in list {
                p.extend_from_slice(key);
                match address.ip() {
                    std::net::IpAddr::V4(a) => {
                        p.push(4);
                        p.extend_from_slice(&a.octets());
                    }
                    std::net::IpAddr::V6(a) => {
                        p.push(6);
                        p.extend_from_slice(&a.octets());
                    }
                }
                p.extend_from_slice(&address.port().to_be_bytes());
            }
        }
        Message::Open {
            port,
            accepts,
            versions,
        } => {
            p.extend_from_slice(&port.to_be_bytes());
            p.push(u8::from(*accepts));
            p.push(versions.len() as u8);
            for v in versions {
                p.extend_from_slice(&v.to_be_bytes());
            }
        }
        Message::Recover => {}
        Message::Challenge(keys) => {
            p.push(keys.len() as u8);
            for (tag, evidence) in keys {
                p.extend_from_slice(tag);
                p.extend_from_slice(&(evidence.len() as u32).to_be_bytes());
                p.extend_from_slice(evidence);
            }
        }
        Message::Possession { index, signature } => {
            p.push(*index);
            p.extend_from_slice(signature);
        }
        Message::Kept(kept) => {
            p.extend_from_slice(&(kept.len() as u16).to_be_bytes());
            for (adopted, frame) in kept {
                p.extend_from_slice(&adopted.to_be_bytes());
                p.extend_from_slice(&(frame.len() as u32).to_be_bytes());
                p.extend_from_slice(frame);
            }
        }
        Message::Refuses(keys) => {
            p.extend_from_slice(&(keys.len() as u16).to_be_bytes());
            for k in keys {
                p.extend_from_slice(k);
            }
        }
    }
    let mut out = vec![code_of(message)];
    out.extend_from_slice(&(p.len() as u32).to_be_bytes());
    out.extend_from_slice(&p);
    out
}

/// The highest version both sides speak.
pub fn common_version(ours: &[u16], theirs: &[u16]) -> Option<u16> {
    ours.iter().filter(|v| theirs.contains(v)).max().copied()
}

#[cfg(test)]
mod tests;
