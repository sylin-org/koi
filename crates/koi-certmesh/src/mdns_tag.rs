//! The day's tag a member advertises its peer port under on the local
//! network (ADR-048 section 14, plan Phase 2 item 11; format section 13).
//!
//! The tag is HMAC-SHA-256 keyed by the pin over the label, the machine's
//! key id and the UTC day number, cut to 16 bytes and written as 32
//! lower-case hex digits. Only a holder of the pin can compute it, so it
//! names no key, and it changes each UTC day. A listener matches the tags
//! of the day before, the day and the day after, so clocks near midnight
//! still meet.
//!
//! The tag is the whole DNS-SD instance name; the record carries no TXT.
//! What a listener reads from the network is the instance name, compared
//! for equality with tags it computed itself, and the address and port the
//! mDNS domain already parsed. No reader of untrusted bytes lives here.

use std::collections::HashMap;

use aws_lc_rs::hmac;

use crate::document::{Hash, KeyId};

/// Domain-separation label of the tag. A new name; the frozen labels of
/// STACK-0001 are untouched.
pub const LABEL: &[u8] = b"koi-certmesh/mdns-tag/v1\0";
/// The DNS-SD service type members advertise under.
pub const SERVICE_TYPE: &str = "_koi-certmesh._tcp";
/// Bytes of the HMAC the tag keeps.
pub const TAG_BYTES: usize = 16;
const DAY_MS: u64 = 86_400_000;

/// The UTC day number of a time in milliseconds since 1970.
pub fn day(now_ms: u64) -> u32 {
    (now_ms / DAY_MS) as u32
}

/// The tag `key` advertises under on `day`, in the mesh of `pin`.
pub fn tag(pin: &Hash, key: &KeyId, day: u32) -> String {
    let mac = hmac::Key::new(hmac::HMAC_SHA256, pin);
    let mut context = hmac::Context::with_key(&mac);
    context.update(LABEL);
    context.update(key);
    context.update(&day.to_be_bytes());
    let out = context.sign();
    out.as_ref()[..TAG_BYTES]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The tags of `keys` on the day of `now_ms` and the days either side.
pub struct Matcher {
    tags: HashMap<String, KeyId>,
}

impl Matcher {
    pub fn new<'a>(pin: &Hash, keys: impl IntoIterator<Item = &'a KeyId>, now_ms: u64) -> Self {
        let today = day(now_ms);
        let mut tags = HashMap::new();
        for key in keys {
            for d in [today.saturating_sub(1), today, today.saturating_add(1)] {
                tags.insert(tag(pin, key, d), *key);
            }
        }
        Self { tags }
    }

    /// The key whose tag `instance` is. A name the responder made unique,
    /// such as `tag (2)`, still matches on its first word.
    pub fn key(&self, instance: &str) -> Option<KeyId> {
        let first = instance.split([' ', '.']).next().unwrap_or("");
        self.tags.get(first).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P10's last clause, and the named limit: the tag names no key and
    /// changes each day, and the day either side still matches while two
    /// days away does not.
    #[test]
    fn the_tag_names_no_key_changes_daily_and_matches_one_day_either_side() {
        let pin = [7u8; 32];
        let key = [9u8; 32];
        let now = 20_000 * DAY_MS + 5;
        let t = tag(&pin, &key, day(now));
        assert_eq!(t.len(), 2 * TAG_BYTES);
        let key_hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!key_hex.contains(&t) && !t.contains(&key_hex[..8]));
        assert_ne!(t, tag(&pin, &key, day(now) + 1));
        assert_ne!(t, tag(&[8u8; 32], &key, day(now)), "another pin");
        for offset in [-1i64, 0, 1] {
            let then = (now as i64 + offset * DAY_MS as i64) as u64;
            assert_eq!(Matcher::new(&pin, [&key], then).key(&t), Some(key));
        }
        assert_eq!(Matcher::new(&pin, [&key], now + 2 * DAY_MS).key(&t), None);
        assert_eq!(
            Matcher::new(&pin, [&key], now).key(&format!("{t} (2)")),
            Some(key)
        );
    }
}
