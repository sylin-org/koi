//! Workload adapters bounded context (built-in Docker/Podman OCI adapter and
//! declarative static drop-in route watcher).
//!
//! Boundary law: projects strictly into `kernel`'s universal Offer/Coverage
//! contract; never imports `network`, `certmesh`, or `surfaces`.

pub mod dropin;
pub mod oci;

pub use dropin::{
    DROPIN_OWNER, DropInExposure, DropInRouteSpec, DropInWatcherHandle, load_dropin_offers,
    parse_dropin_file, spawn_dropin_watcher, try_load_dropin_offers,
};
pub use oci::{
    OciConfig, OciContainer, OciEndpoint, OciError, OciPort, OciWatcher, OciWatcherHandle,
    parse_container_offers,
};
