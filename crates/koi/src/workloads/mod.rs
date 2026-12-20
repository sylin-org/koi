//! Workload adapters bounded context (built-in Docker/Podman OCI adapter).
//!
//! Boundary law: projects strictly into `kernel`'s universal Offer/Coverage
//! contract; never imports `network`, `certmesh`, or `surfaces`.

pub mod oci;

pub use oci::{
    OciConfig, OciContainer, OciEndpoint, OciError, OciPort, OciWatcher, OciWatcherHandle,
    parse_container_offers,
};
