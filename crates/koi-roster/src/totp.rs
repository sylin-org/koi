//! RFC 6238 with the authenticator-compatible RFC 4226 profile.
//! Callers supply entropy and time, and commit a successful candidate durably.
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Totp {
    secret: [u8; 20],
    last_accepted_step: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Replay,
}

impl Totp {
    pub fn new(secret: [u8; 20]) -> Self {
        Self {
            secret,
            last_accepted_step: None,
        }
    }
    pub fn base32(&self) -> Zeroizing<String> {
        Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&self.secret))
    }
    pub fn uri(&self, account: &str) -> Zeroizing<String> {
        let mut label = String::new();
        for b in account.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                label.push(b as char)
            } else {
                label.push_str(&format!("%{b:02X}"));
            }
        }
        Zeroizing::new(format!(
            "otpauth://totp/Koi:{label}?secret={}&issuer=Koi&algorithm=SHA1&digits=6&period=30",
            self.base32().as_str()
        ))
    }

    fn digits(&self, step: u64) -> [u8; 6] {
        let mut mac = Hmac::<Sha1>::new_from_slice(&self.secret).expect("20-byte key");
        mac.update(&step.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let start = usize::from(digest[19] & 15);
        let bytes = [
            digest[start],
            digest[start + 1],
            digest[start + 2],
            digest[start + 3],
        ];
        let mut n = (u32::from_be_bytes(bytes) & 0x7fff_ffff) % 1_000_000;
        let mut digits = [0; 6];
        for c in digits.iter_mut().rev() {
            *c = b'0' + (n % 10) as u8;
            n /= 10;
        }
        digits
    }

    pub fn consume(&mut self, now_ms: u64, code: &str) -> Result<(), Failure> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Failure::Invalid);
        }
        let current = now_ms / 30_000;
        let mut matched = None;
        let mut replay = false;
        for step in current.saturating_sub(1)..=current + 1 {
            if bool::from(self.digits(step).ct_eq(code.as_bytes())) {
                replay |= self.last_accepted_step.is_some_and(|last| step <= last);
                matched = Some(step);
            }
        }
        if replay {
            return Err(Failure::Replay);
        }
        self.last_accepted_step = Some(matched.ok_or(Failure::Invalid)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_sha1_six_digits_and_replay() {
        let mut totp = Totp::new(*b"12345678901234567890");
        assert_eq!(totp.base32().as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        for (seconds, code) in [
            (59u64, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(totp.consume(seconds * 1000, code), Ok(()));
            assert_eq!(totp.consume(seconds * 1000, code), Err(Failure::Replay));
        }
        assert!(
            totp.uri("host")
                .starts_with("otpauth://totp/Koi:host?secret=GEZDG")
        );
        assert!(
            totp.uri("host")
                .contains("&issuer=Koi&algorithm=SHA1&digits=6&period=30")
        );
    }
    #[test]
    fn skew_is_one_step_and_never_moves_backwards() {
        let mut otp = Totp::new(*b"12345678901234567890");
        for bad in ["", "28708", "2870820", "28708x", " 287082"] {
            assert!(otp.consume(59_000, bad).is_err());
        }
        assert!(otp.consume(90_000, "287082").is_err());
        assert_eq!(otp.consume(60_000, "287082"), Ok(()));
        assert_eq!(otp.consume(30_000, "359152"), Ok(()));
        assert!(otp.consume(0, "755224").is_err());
    }
}
