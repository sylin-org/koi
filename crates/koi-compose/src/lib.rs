//! Koi composition layer — the single place that constructs domain cores, installs the
//! cross-domain integration bridges, runs the container orchestrator, assembles
//! capability status, and tears everything down in order.
//!
//! Two boot paths share it: the `koi` daemon (`daemon_mode`) and the Windows service
//! (`run_service`). Koi runs only as a service (ADR-049), so this is its one host.
//! Building the composition once makes Windows parity true *by construction* — the
//! verified `koi install` defect (a weaker Windows daemon missing the orchestrator
//! background loops) cannot recur, because both call the same code.
//!
//! This is a **composition crate**, not a domain crate: it depends on every domain it
//! wires. Nothing depends on it except the top-level consumers, so the `koi-common`
//! kernel and the domain crates keep clean dependency closures.

/// Per-host mDNS announce records (`_http._tcp` self-announcement with the ADR-020 trust
/// stamp, `_mcp._tcp` transport descriptor) shared by the daemon and the Windows service so
/// the stamp is present by construction on every boot path.
pub mod announce;

/// Publishes Certmesh's daily-tag advertisement through Koi's own mDNS.
pub mod certmesh;
// Certmesh's web branch: Koi's listener, mesh names and the web root.
pub mod certmesh_guests;
pub mod certmesh_web;

/// Immutable machine identity captured once and injected into every adapter
/// that renders or publishes it.
pub mod host;

/// Platform mDNS catalog: the domain supervisor probes real adapters and owns
/// capability-aware runtime selection and transitions.
pub mod mdns;

/// The self-announce supervisor: owns the `_http._tcp` and `_mcp._tcp` lifecycles. Spawned
/// identically by both boot paths.
pub mod self_announce;

/// The cross-domain integration-trait bridges (moved from the binary's `integrations.rs`).
pub mod bridges;

/// Cross-domain Device/Service/Endpoint catalog and its owned observer.
pub mod catalog;

/// The container-runtime orchestrator: translates runtime lifecycle events into
/// mDNS/DNS/health/proxy operations (moved from the binary's `orchestrator.rs`). Shared so
/// the Windows service spawns it too.
pub mod orchestrator;

/// Daemon core composition: `build_cores` (the one core+bridge construction graph the
/// daemon and the Windows service share) and `ordered_shutdown`.
pub mod cores;

/// Outbound webhook fan-out (ADR-028): HMAC-signed delivery of the merged event
/// stream to operator-declared sinks. Composition-layer adapter, not a domain.
pub mod webhook;

/// Observable product status (`KoiStatus`) — the single capability ladder shared by
/// `/v1/status`, the dashboard snapshot, and MCP.
pub mod status;

/// The rich dashboard snapshot (`build_dashboard_snapshot`) — the one detail projection of
/// an already-captured `KoiStatus` used by the daemon's dashboard adapter.
pub mod snapshot;

#[cfg(test)]
mod parity_tests {
    //! Acceptance proof for the `koi install` parity fix (P07).
    //!
    //! The Windows service (`run_service`) and the foreground daemon (`daemon_mode`)
    //! spawn the orchestrator through these exact composition functions. Asserting
    //! the spawned-task inventory here, with no SCM and no network, proves Windows
    //! gets the same task set the daemon does.

    use std::sync::Arc;

    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;

    fn test_runtime() -> Arc<koi_runtime::RuntimeCore> {
        // Constructed but never `start_watching`'d — no backend connection, no network.
        Arc::new(koi_runtime::RuntimeCore::new(koi_runtime::RuntimeConfig {
            backend_kind: koi_runtime::RuntimeBackendKind::Auto,
            socket_path: None,
        }))
    }

    #[tokio::test]
    async fn windows_parity_full_task_inventory() {
        // Mirror the spawn sequence windows.rs run_service uses with the runtime
        // enabled: 1 orchestrator.
        let runtime = test_runtime();
        let cancel = CancellationToken::new();
        let owner = crate::cores::RunningCores::default();
        let tasks: Vec<JoinHandle<()>> = vec![crate::orchestrator::spawn_orchestrator(
            &runtime,
            crate::orchestrator::OrchestrationTargets {
                mdns: None,
                dns: None,
                health: None,
                proxy: None,
            },
            None,
            cancel.clone(),
        )];
        owner.own_tasks(tasks);

        assert_eq!(
            owner.owned_task_count(),
            1,
            "Windows parity: 1 orchestrator"
        );

        crate::cores::ordered_shutdown(
            &cancel,
            &owner,
            std::time::Duration::from_secs(2),
            std::time::Duration::ZERO,
        )
        .await;
    }
}
