//! The authenticator code (plan Phase 3, ADR-048 section 9): a code from an
//! authenticator app opens a bounded approval session. It is accepted once,
//! the adjacent time step is tolerated, and a code from further away is
//! named as clock skew and never accepted afterwards.
//!
//! The code is RFC 6238 TOTP (HMAC-SHA-1, 30-second steps, six digits),
//! because that is what authenticator apps compute; its derivation is the
//! RFC's and carries no label of its own. The 20-byte secret is sealed by
//! the operating system under its own label, [`SEAL_LABEL`], beside the
//! operator key. This module reads no clock: the caller passes the time.

use std::collections::BTreeSet;

use aws_lc_rs::{constant_time, hmac};
use serde::{Deserialize, Serialize};

/// The label the code's secret is sealed under (DPAPI entropy on Windows,
/// the credential name on Linux). New in Phase 3; the operator key keeps
/// `koi-certmesh-operator-key-v1`.
pub const SEAL_LABEL: &str = "koi-certmesh-approval-code-v1";
/// RFC 4226 recommends 160 bits.
pub const SECRET_BYTES: usize = 20;
pub const STEP_S: u64 = 30;
const DIGITS: u32 = 6;
/// A code opens an approval session for one batch, or this long if the
/// batch is not approved (plan, named limits: code session).
pub const SESSION_MS: u64 = 10 * 60 * 1000;
/// Wrong codes allowed before each further try waits: 30 s, doubling, at
/// most an hour.
pub const FREE_TRIES: u32 = 3;
pub const FIRST_DELAY_MS: u64 = 30_000;
const LONGEST_DELAY_MS: u64 = 60 * 60 * 1000;
/// Steps a skew message named, kept so none of them is ever accepted.
const NAMED_KEPT: usize = 64;
/// Steps further than this are not named as clock skew; they are wrong.
const SKEW_STEPS: i64 = 10;

/// The six-digit code for time step `step` (RFC 6238 section 4).
pub fn code_at_step(secret: &[u8], step: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let offset = (h[h.len() - 1] & 0x0f) as usize;
    let value =
        u32::from_be_bytes([h[offset], h[offset + 1], h[offset + 2], h[offset + 3]]) & 0x7fff_ffff;
    format!(
        "{:0width$}",
        value % 10u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

/// The code at `now_ms`.
pub fn code_at(secret: &[u8], now_ms: u64) -> String {
    code_at_step(secret, now_ms / 1000 / STEP_S)
}

/// RFC 4648 base32 without padding, as `otpauth` URIs carry the secret.
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The enrollment URI an authenticator app reads, shown once.
pub fn enrollment(secret: &[u8]) -> String {
    format!(
        "otpauth://totp/Koi:mesh?issuer=Koi&secret={}&algorithm=SHA1&digits=6&period=30",
        base32(secret)
    )
}

/// Wrong tries, the delay they earned, the last step used and the steps a
/// skew message named, kept across restarts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeState {
    pub last_step: Option<u64>,
    pub failures: u32,
    pub not_before_ms: u64,
    pub named: BTreeSet<u64>,
}

/// Checks `code` at `now_ms` against `secret` and updates `state`. Accepts
/// the current or an adjacent step once: never a step used before and never
/// one a skew message named. A code from further away is named as clock
/// skew. Wrong tries past [`FREE_TRIES`] wait, longer each time. The caller
/// saves `state` whatever the answer.
pub fn check(
    state: &mut CodeState,
    secret: &[u8],
    code: &str,
    now_ms: u64,
) -> std::result::Result<(), String> {
    if now_ms < state.not_before_ms {
        return Err(format!(
            "Too many wrong codes. The next try is allowed in {} seconds",
            (state.not_before_ms - now_ms).div_ceil(1000)
        ));
    }
    let code = code.trim();
    let now_step = (now_ms / 1000 / STEP_S) as i64;
    let mut found = None;
    if code.len() == DIGITS as usize && code.bytes().all(|b| b.is_ascii_digit()) {
        for k in std::iter::once(0).chain((1..=SKEW_STEPS).flat_map(|k| [k, -k])) {
            let step = now_step + k;
            let expected = code_at_step(secret, step.max(0) as u64);
            if step >= 0
                && constant_time::verify_slices_are_equal(expected.as_bytes(), code.as_bytes())
                    .is_ok()
            {
                found = Some((k, step as u64));
                break;
            }
        }
    }
    let result = match found {
        Some((k, step)) if k.abs() <= 1 && !state.named.contains(&step) => {
            if state.last_step.is_some_and(|last| step <= last) {
                return Err("This code was already used. Wait for the next one".into());
            }
            state.last_step = Some(step);
            state.failures = 0;
            state.not_before_ms = 0;
            state.named.retain(|s| *s > step);
            return Ok(());
        }
        Some((k, step)) if k.abs() > 1 => {
            // Named once, never accepted later: the message would otherwise
            // confirm a code that becomes valid by waiting.
            state.named.insert(step);
            while state.named.len() > NAMED_KEPT {
                state.named.pop_first();
            }
            Err(format!(
                "This code belongs to a time {} seconds {} this computer's clock. \
                 This computer's clock or the authenticator's is wrong",
                k.unsigned_abs() * STEP_S,
                if k > 0 { "after" } else { "before" }
            ))
        }
        Some(_) => Err("That code was named as clock skew before and is not accepted".into()),
        None => Err("That code is not valid".into()),
    };
    state.failures += 1;
    if state.failures >= FREE_TRIES {
        let doubling = (state.failures - FREE_TRIES).min(16);
        state.not_before_ms = now_ms + (FIRST_DELAY_MS << doubling).min(LONGEST_DELAY_MS);
    }
    result
}

/// The state kept when the saved one cannot be read (review): not a fresh
/// one. No step up to [`SKEW_STEPS`] past `now_ms` is accepted, so neither a
/// code used before nor one a skew message named opens a session, and the
/// free wrong tries count as spent.
pub fn unreadable(now_ms: u64) -> CodeState {
    CodeState {
        last_step: Some(now_ms / 1000 / STEP_S + SKEW_STEPS as u64),
        failures: FREE_TRIES,
        not_before_ms: 0,
        named: BTreeSet::new(),
    }
}

/// How long [`unreadable`] accepts no code.
pub const UNREADABLE_WAIT_S: u64 = (SKEW_STEPS as u64 + 1) * STEP_S;

#[cfg(test)]
mod tests {
    use super::*;

    /// Review: a state that could not be read takes no code of the last or
    /// next five minutes, so a used one is not used again; a code after
    /// that opens a session.
    #[test]
    fn an_unreadable_state_accepts_no_code_a_lost_state_could_have_seen() {
        let secret = b"TEST secret, not a mesh's";
        let now = 1_700_000_000_000u64;
        let mut state = unreadable(now);
        for t in [now, now + 5 * 60 * 1000] {
            assert!(check(&mut state, secret, &code_at(secret, t), t).is_err());
        }
        let after = now + UNREADABLE_WAIT_S * 1000;
        state.not_before_ms = 0;
        assert_eq!(
            check(&mut state, secret, &code_at(secret, after), after),
            Ok(())
        );
    }

    /// RFC 6238 appendix B, SHA-1, truncated to six digits: the codes an
    /// authenticator app shows for the RFC's test secret.
    #[test]
    fn the_rfc_6238_vectors_hold() {
        let secret = b"12345678901234567890";
        for (t, code) in [
            (59u64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(secret, t * 1000), code, "t={t}");
        }
        assert_eq!(
            base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
    }

    /// Gate 3: a code is taken once; the adjacent step is tolerated; a code
    /// further away is named as clock skew and never taken, even once the
    /// clock reaches its step; wrong tries past the free ones wait. The
    /// secret is a fixed test value; the time is passed in.
    #[test]
    fn a_code_is_taken_once_skew_is_named_and_wrong_tries_wait() {
        let secret = [7u8; SECRET_BYTES];
        let step = STEP_S * 1000;
        let t0 = 1_800_000_000_000 / step * step;
        let mut state = CodeState::default();
        let ahead = code_at(&secret, t0 + 5 * step);
        let e = check(&mut state, &secret, &ahead, t0).unwrap_err();
        assert!(e.contains("150 seconds after"), "{e}");
        let e = check(&mut state, &secret, &ahead, t0 + 5 * step).unwrap_err();
        assert!(e.contains("named as clock skew"), "{e}");
        // The adjacent step, once.
        let next = code_at(&secret, t0 + 7 * step);
        check(&mut state, &secret, &next, t0 + 6 * step).unwrap();
        let e = check(&mut state, &secret, &next, t0 + 6 * step).unwrap_err();
        assert!(e.contains("already used"), "{e}");
        // An earlier step than one used is refused too.
        let earlier = code_at(&secret, t0 + 6 * step);
        assert!(check(&mut state, &secret, &earlier, t0 + 6 * step).is_err());
        let mut state = CodeState::default();
        for _ in 0..FREE_TRIES {
            assert!(check(&mut state, &secret, "000000x", t0).is_err());
        }
        let e = check(&mut state, &secret, &code_at(&secret, t0), t0).unwrap_err();
        assert!(e.contains("Too many wrong codes"), "{e}");
        let later = t0 + FIRST_DELAY_MS;
        check(&mut state, &secret, &code_at(&secret, later), later).unwrap();
    }
}
