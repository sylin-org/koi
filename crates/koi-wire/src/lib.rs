pub mod offer;
pub mod rows;
pub mod schema;

#[cfg(feature = "client")]
pub mod client;

pub const API_VERSION: &str = "v1";
pub const DEFAULT_HTTP_PORT: u16 = 5641;
pub const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:5641";

pub use offer::*;
pub use rows::*;
pub use schema::*;

#[cfg(feature = "client")]
pub use client::{ClientError, KoiClient};
