//! Real-API check that a Windows provider follows a peer that restarts under
//! the same instance name on a new port without sending a goodbye.
//!
//! The peer is a child process of this test binary publishing through Koi's
//! own engine (the native adapter). It is killed with `TerminateProcess`, so no goodbye
//! leaves the host, and a second child announces the same name on a new port:
//! the restart-inside-the-goodbye-window case that left Certmesh on a stale
//! port. Both tests are `#[ignore]`: they need a live Windows responder and
//! put a short-lived probe record on the LAN.

use std::collections::HashMap;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::adapter::MdnsAdapter;
use crate::provider::Announcement;
use crate::MdnsCore;

const PROBE_TYPE: &str = "_koiprobe._tcp";
const PUBLISH_ENV: &str = "KOI_RESTART_PROBE_PUBLISH";
const PUBLISHER_TEST: &str = "windows_restart_probe::real_restart_probe_publisher";
/// The first sighting can wait behind dead instances still in the OS cache;
/// the restart itself must be followed within [`RESTART_WAIT`].
const SIGHTING_WAIT: Duration = Duration::from_secs(60);
const RESTART_WAIT: Duration = Duration::from_secs(10);
/// One fixed name, so repeated runs leave no new dead instances in caches.
const PROBE_NAME: &str = "koi-restart-probe";

/// A publisher child, killed (without a goodbye) when dropped, so a failed
/// run leaves no process behind.
struct Publisher(Child);

impl Publisher {
    fn spawn(name: &str, port: u16) -> Self {
        Self(
            Command::new(std::env::current_exe().expect("test binary path"))
                .args(["--ignored", "--exact", PUBLISHER_TEST, "--nocapture"])
                .env(PUBLISH_ENV, format!("{name}:{port}"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the probe publisher"),
        )
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        // TerminateProcess: the peer dies without a goodbye.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for_port(core: &MdnsCore, name: &str, port: u16, within: Duration) -> Duration {
    let started = Instant::now();
    loop {
        let snapshot = core.discovery_snapshot();
        if let Some(record) = snapshot.records.iter().find(|record| record.name == name) {
            if record.port == Some(port) {
                println!(
                    "snapshot: port {port} after {:?}; addresses {:?}; sources {:?}",
                    started.elapsed(),
                    record.addresses,
                    snapshot
                        .sources
                        .iter()
                        .map(|source| format!("{source:?}"))
                        .collect::<Vec<_>>()
                );
                return started.elapsed();
            }
        }
        if started.elapsed() > within {
            panic!(
                "snapshot never showed {name} on port {port} within {within:?}; records: {:?}",
                snapshot.records
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Drive one adapter through a peer restart and report how long the snapshot
/// took to show the new port.
pub(crate) async fn follows_a_restarted_peer(adapter: Arc<dyn MdnsAdapter>) {
    let name = PROBE_NAME;
    let provider = adapter.descriptor().name;
    let core = MdnsCore::with_adapters(vec![adapter], CancellationToken::new())
        .await
        .expect("start the mDNS core");
    let _browse = core.subscribe_type(PROBE_TYPE).await.expect("browse");

    let first = Publisher::spawn(name, 47101);
    wait_for_port(&core, name, 47101, SIGHTING_WAIT).await;
    drop(first);
    // The answer must come through the adapter under test, not Koi's own
    // engine as a fallback.
    let routed = core.discovery_snapshot();
    assert!(
        routed
            .sources
            .iter()
            .any(|source| source.provider.as_deref() == Some(provider)),
        "the browse is not routed through {provider}: {:?}",
        routed.sources
    );

    let second = Publisher::spawn(name, 47102);
    let moved = wait_for_port(&core, name, 47102, RESTART_WAIT).await;
    // A steady peer must not churn the snapshot.
    let revision = core.discovery_snapshot().revision;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let settled = core.discovery_snapshot();
    let record = settled.records.iter().find(|record| record.name == name);
    println!(
        "steady 10 s: {} new revisions; port {:?}; addresses {:?}",
        settled.revision - revision,
        record.and_then(|record| record.port),
        record.map(|record| &record.addresses)
    );
    drop(second);
    println!("RESTART_FOLLOWED_IN {moved:?}");
    core.shutdown().await.expect("shut the core down");
}

/// The peer role. A no-op unless the driver set the publish variable.
#[tokio::test]
#[ignore = "child role of the restart probe"]
async fn real_restart_probe_publisher() {
    let Ok(spec) = std::env::var(PUBLISH_ENV) else {
        return;
    };
    let (name, port) = spec.rsplit_once(':').expect("name:port");
    let session = crate::native::NativeMdnsAdapter
        .open()
        .await
        .expect("open Koi's own engine");
    let _lease = session
        .publish(&Announcement {
            id: format!("restart-probe-{port}"),
            name: name.to_string(),
            service_type: format!("{PROBE_TYPE}.local."),
            port: port.parse().expect("port"),
            address: None,
            txt: HashMap::from([("probe".to_string(), "restart".to_string())]),
        })
        .await
        .expect("publish the probe");
    std::future::pending::<()>().await;
}

#[tokio::test]
#[ignore = "real Windows DNS Client; publishes a short-lived probe record on the LAN"]
async fn real_dnsapi_follows_a_restarted_peer() {
    follows_a_restarted_peer(Arc::new(crate::windows_dnsapi::WindowsDnsSdAdapter)).await;
}

#[tokio::test]
#[ignore = "real Bonjour for Windows; publishes a short-lived probe record on the LAN"]
async fn real_bonjour_follows_a_restarted_peer() {
    follows_a_restarted_peer(Arc::new(crate::windows_bonjour::WindowsBonjourAdapter)).await;
}
