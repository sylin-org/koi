pub mod member;
pub mod offer;
pub mod rows;
pub mod schema;

#[cfg(feature = "client")]
pub mod client;

pub const API_VERSION: &str = "v1";
pub const DEFAULT_HTTP_PORT: u16 = 5641;
pub const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:5641";
/// Maximum number of readiness reports accepted in a single HTTP batch request.
pub const MAX_READINESS_BATCH_SIZE: usize = 512;

pub use offer::*;
pub use rows::*;
pub use schema::*;

#[cfg(feature = "client")]
pub use client::{ClientError, ClientTimeouts, KoiClient};

/// Sanitizes an arbitrary machine or service name into a lowercase RFC-1123 DNS label
/// (`a-z`, `0-9`, `-`, collapsed internal dashes, trimmed edges, max 63 chars).
pub fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            if out.len() >= 63 {
                break;
            }
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() && out.len() < 63 {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_dns_label;

    #[test]
    fn sanitize_dns_label_normalizes_and_bounds_rfc1123_labels() {
        assert_eq!(sanitize_dns_label("DEV-DESKTOP-01"), "dev-desktop-01");
        assert_eq!(sanitize_dns_label("  My App / v2! "), "my-app-v2");
        assert_eq!(sanitize_dns_label("---"), "");
        assert_eq!(sanitize_dns_label(&"a".repeat(80)).len(), 63);
    }
}
