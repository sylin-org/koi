//! The join string an installer gives a new machine (ADR-048 section 4).
//! Kept apart so the fuzz target compiles this exact file.

use std::net::SocketAddr;

use super::{
    document::{self as doc, Hash},
    request::INVITE_SECRET,
};

/// `koi-join-1:PIN[/CHECKPOINT][+INVITE][@ADDRESS,ADDRESS]`, all hex but
/// the addresses. A checkpoint is carried once the mesh has one (ADR-048
/// section 4): the joiner follows only proofs that pass through it.
pub const PREFIX: &str = "koi-join-1:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinString {
    pub pin: Hash,
    pub checkpoint: Option<Hash>,
    pub invite: Option<[u8; INVITE_SECRET]>,
    pub hints: Vec<SocketAddr>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl JoinString {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let rest = s
            .trim()
            .strip_prefix(PREFIX)
            .ok_or("A join string starts with koi-join-1:")?;
        let (keys, hints) = match rest.split_once('@') {
            Some((k, h)) => (k, h),
            None => (rest, ""),
        };
        let (pin, invite) = match keys.split_once('+') {
            Some((p, i)) => (p, Some(i)),
            None => (keys, None),
        };
        let (pin, checkpoint) = match pin.split_once('/') {
            Some((p, c)) => (p, Some(c)),
            None => (pin, None),
        };
        let pin = hex32(pin).ok_or("The join string's pin is not 64 hex digits")?;
        let checkpoint = checkpoint
            .map(|c| hex32(c).ok_or("The join string's checkpoint is not 64 hex digits"))
            .transpose()?;
        let invite = invite
            .map(|i| hex32(i).ok_or("The join string's invite is not 64 hex digits"))
            .transpose()?;
        let hints = hints
            .split(',')
            .filter(|h| !h.is_empty())
            .map(|h| h.parse::<SocketAddr>())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| "The join string's addresses must have ports")?;
        Ok(Self {
            pin,
            checkpoint,
            invite,
            hints,
        })
    }

    pub fn format(&self) -> String {
        let mut out = format!("{PREFIX}{}", doc::hex(&self.pin));
        if let Some(c) = &self.checkpoint {
            out.push('/');
            out.push_str(&doc::hex(c));
        }
        if let Some(i) = &self.invite {
            out.push('+');
            out.push_str(&doc::hex(i));
        }
        if !self.hints.is_empty() {
            out.push('@');
            out.push_str(
                &self
                    .hints
                    .iter()
                    .map(SocketAddr::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        out
    }
}
