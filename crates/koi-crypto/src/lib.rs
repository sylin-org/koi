//! Koi Crypto - cryptographic utilities shared by Koi's capabilities.
//!
//! Provides owner-only secret-file writes, private files and folders, HMAC,
//! and certificate fingerprinting.
// No `unsafe` in this crate except the Windows calls of the private module,
// which `private.rs` allows on that one file.
#![deny(unsafe_code)]

pub mod hmac;
pub mod keys;
pub mod pinning;
#[cfg(any(windows, target_os = "linux"))]
pub mod private;
