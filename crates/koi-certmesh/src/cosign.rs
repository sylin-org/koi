//! Verification of a security key's co-signature (ADR-048 section 1).
//!
//! The key signs through the SSH agent as `sk-ecdsa-sha2-nistp256@openssh.com`
//! over an OpenSSH SSHSIG wrapping of the roster's signed bytes
//! (PROTOCOL.sshsig, PROTOCOL.u2f). The attestation carries the signature
//! blob: string type, string (mpint r, mpint s), byte flags, uint32 counter.
//! Proof of touch is the user-presence flag the authenticator sets.
use super::document::{Cosigner, Fault, Result, label};
use aws_lc_rs::{
    digest,
    signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey},
};

pub const KEY_TYPE: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const HASH_ALGORITHM: &[u8] = b"sha512";
/// FIDO user-presence flag: the key was touched.
pub const USER_PRESENT: u8 = 0x01;

struct Ssh<'a>(&'a [u8]);

impl<'a> Ssh<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(Fault("cosignature-encoding"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// A positive mpint in its minimal encoding, as 32 big-endian bytes.
    fn scalar(&mut self) -> Result<[u8; 32]> {
        let v = self.string()?;
        let v = match v {
            [0, rest @ ..] if rest.first().is_some_and(|b| b & 0x80 != 0) => rest,
            [first, ..] if first & 0x80 == 0 && *first != 0 => v,
            _ => return Err(Fault("cosignature-encoding")),
        };
        if v.len() > 32 {
            return Err(Fault("cosignature-encoding"));
        }
        let mut out = [0u8; 32];
        out[32 - v.len()..].copy_from_slice(v);
        Ok(out)
    }
}

fn ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// The SSHSIG data a security key signs for `message`.
pub fn sshsig_data(message: &[u8]) -> Vec<u8> {
    let mut data = SSHSIG_MAGIC.to_vec();
    ssh_string(&mut data, label::COSIGN_NAMESPACE);
    ssh_string(&mut data, b"");
    ssh_string(&mut data, HASH_ALGORITHM);
    ssh_string(&mut data, digest::digest(&digest::SHA512, message).as_ref());
    data
}

/// What the authenticator's ECDSA signature covers (PROTOCOL.u2f).
pub fn signed_by_key(application: &[u8], flags: u8, counter: u32, message: &[u8]) -> Vec<u8> {
    let mut out = digest::digest(&digest::SHA256, application)
        .as_ref()
        .to_vec();
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(digest::digest(&digest::SHA256, &sshsig_data(message)).as_ref());
    out
}

pub fn verify(cosigner: &Cosigner, message: &[u8], blob: &[u8]) -> Result<()> {
    let mut r = Ssh(blob);
    if r.string()? != KEY_TYPE {
        return Err(Fault("cosignature-type"));
    }
    let mut inner = Ssh(r.string()?);
    let mut rs = inner.scalar()?.to_vec();
    rs.extend_from_slice(&inner.scalar()?);
    if !inner.0.is_empty() {
        return Err(Fault("cosignature-encoding"));
    }
    let flags = r.take(1)?[0];
    let counter = r.u32()?;
    if !r.0.is_empty() {
        return Err(Fault("cosignature-encoding"));
    }
    if flags & USER_PRESENT == 0 {
        return Err(Fault("cosignature-no-touch"));
    }
    let signed = signed_by_key(cosigner.application.as_bytes(), flags, counter, message);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &cosigner.point[..])
        .verify(&signed, &rs)
        .map_err(|_| Fault("cosignature"))
}

/// Encodes a signature blob. Used by the software stand-in in tests and by
/// the tool that relays the agent's answer.
pub fn blob(r: &[u8; 32], s: &[u8; 32], flags: u8, counter: u32) -> Vec<u8> {
    fn mpint(v: &[u8; 32]) -> Vec<u8> {
        let trimmed: &[u8] = {
            let start = v.iter().position(|b| *b != 0).unwrap_or(31);
            &v[start..]
        };
        let mut out = Vec::new();
        if trimmed[0] & 0x80 != 0 {
            out.push(0);
        }
        out.extend_from_slice(trimmed);
        out
    }
    let mut inner = Vec::new();
    ssh_string(&mut inner, &mpint(r));
    ssh_string(&mut inner, &mpint(s));
    let mut out = Vec::new();
    ssh_string(&mut out, KEY_TYPE);
    ssh_string(&mut out, &inner);
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    out
}
