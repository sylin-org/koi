//! # koi-serve — the serving layer
//!
//! koi-serve exposes the composed domain cores ([`koi_compose::cores::Cores`]) over the
//! network. It owns every **transport adapter** and the **trust-plane presence**
//! supervisor; it sits one layer above [`koi_compose`] (which *builds* the cores) and is
//! consumed by the two top-level hosts — the `koi` binary and `koi-embedded`.
//!
//! The split keeps two responsibilities crisp:
//! - **koi-compose** — construct cores, wire cross-domain bridges, run the orchestrator,
//!   project capability status, and own ordered shutdown.
//! - **koi-serve** — serve those cores: the HTTP/OpenAPI router, authenticated local IPC,
//!   the in-process MCP HTTP transport, Prometheus service discovery, and the
//!   dashboard/browser wiring.
//!
//! Nothing depends on koi-serve except the top-level consumers, so the kernel and domain
//! closures stay clean (no cycle: koi-serve → koi-compose → domains).
//!
//! ## Modules
//! - [`http`] — the axum router (domain routes, system endpoints, dashboard, MCP, OpenAPI,
//!   DAT auth, CORS) + `build_openapi`.
//! - [`local_ipc`] — authenticated local control + mDNS NDJSON transport.
//! - [`dispatch`] — NDJSON request dispatch for [`local_ipc`].
//! - [`mcp_http`] — `CoreSource`, the live-cores backing for the in-process MCP transport.
//! - [`prometheus_sd`] — Prometheus HTTP service-discovery target builder.
//! - [`dashboard`] — dashboard `DashboardState` wiring (snapshot closure).

pub mod catalog;
pub mod dashboard;
pub mod dispatch;
pub mod http;
mod inventory;
pub mod local_ipc;
pub mod mcp_http;
pub mod network;
pub mod pond;
pub mod pond_public_status;
pub mod preferences;
pub mod prometheus_sd;
pub mod serve;
pub mod ui;
#[cfg(windows)]
pub mod windows_firewall;

/// The unified serving entry point — spawn the full transport + presence stack for a
/// constructed [`koi_compose::cores::Cores`]. See [`serve`](serve::serve).
pub use serve::{serve, ServeConfig};
