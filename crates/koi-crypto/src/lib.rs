//! Koi Crypto - cryptographic utilities shared by Koi's capabilities.
//!
//! Provides passphrase encryption at rest, an encrypted vault, TOTP
//! generation/verification with rate limiting, HMAC, and certificate
//! fingerprinting.
//!
//! ## Optional backends
//!
//! - `keyring` (default): OS credential-store key sealing ([`tpm`]). Off → the vault
//!   falls back to its passphrase backend and nothing is sealed in the OS store.
//! - `qr` (default): QR rendering in [`totp`] (qrcode + image PNG codec). Off → the
//!   renderers return the `otpauth://` URI text verbatim.
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
// No `unsafe` in this crate except the Windows calls of the private module,
// which `private.rs` allows on that one file.
#![deny(unsafe_code)]

pub mod hmac;
pub mod keys;
pub mod pinning;
#[cfg(any(windows, target_os = "linux"))]
pub mod private;
pub mod secret;
pub mod totp;
pub mod tpm;
pub mod vault;
