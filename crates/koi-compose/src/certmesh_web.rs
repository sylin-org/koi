//! Certmesh's web branch, wired to the domains that serve it (plan Phase
//! 7): Koi's listener takes the certificate a member issues itself through
//! the TLS identity port, DNS answers the mesh names of verified members in
//! a scope of their own, and on Windows the trust domain installs the web
//! root the roster carries. On Linux the root-run step installs the root
//! from the proof Certmesh stages (`koi certmesh install-web-root`), since
//! Koi's own account cannot write the system store.

use std::sync::Arc;
use std::time::Duration;

use koi_certmesh::web::branch::Branch;
use koi_common::integration::{TlsIdentitySnapshot, TlsIdentitySource};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// A mesh name's TTL: short, so a removal stops resolving within a second
/// of a member adopting the roster.
pub const MESH_NAME_TTL: u32 = 1;
const RETRY: Duration = Duration::from_secs(5);

/// The member's own certificate, for Koi's listener.
pub struct WebIdentity(pub Arc<Branch>);

impl TlsIdentitySource for WebIdentity {
    fn tls_identity(&self) -> Arc<TlsIdentitySnapshot> {
        self.0.watch_identity().borrow().clone()
    }

    fn watch_tls_identity(&self) -> watch::Receiver<Arc<TlsIdentitySnapshot>> {
        self.0.watch_identity()
    }
}

/// Keeps DNS's Certmesh scope equal to the verified members' names.
pub fn spawn_names(
    branch: Arc<Branch>,
    dns: Arc<koi_dns::DnsRuntime>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mut names = branch.watch_names();
    tokio::spawn(async move {
        loop {
            let now = names.borrow_and_update().clone();
            let entries: Vec<koi_dns::DnsEntry> = now
                .names
                .iter()
                .filter_map(|(name, at)| {
                    Some(koi_dns::DnsEntry {
                        name: name.clone(),
                        ip: at.first()?.to_string(),
                        ttl: Some(MESH_NAME_TTL),
                    })
                })
                .collect();
            let settled =
                match dns.replace_scoped_entries(koi_dns::DnsEntryScope::Certmesh, entries) {
                    Ok(()) => true,
                    Err(error) => {
                        tracing::warn!(%error, "Certmesh mesh names refused by DNS: is the \
                            mesh suffix inside Koi's DNS zone?");
                        false
                    }
                };
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = names.changed() => if changed.is_err() { break },
                _ = tokio::time::sleep(RETRY), if !settled => {}
            }
        }
        let _ = dns.replace_scoped_entries(koi_dns::DnsEntryScope::Certmesh, Vec::new());
    })
}

/// Windows: the trust domain installs the web root the held roster carries
/// and removes the one it replaced or that leaving dropped.
pub fn spawn_root(
    branch: Arc<Branch>,
    trust: Arc<koi_trust::TrustCore>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    const NAME: &str = "koi-certmesh-web-root";
    const SOURCE: &str = "certmesh";
    let mut root = branch.watch_root();
    tokio::spawn(async move {
        loop {
            let want = root.borrow_and_update().clone();
            let result = match &want {
                Some(der) => {
                    trust
                        .ensure_installed(koi_trust::InstallRoot {
                            name: NAME.into(),
                            source: SOURCE.into(),
                            certificate_pem: koi_certmesh::web::pki::pem("CERTIFICATE", der),
                        })
                        .await
                }
                None => trust.ensure_removed(NAME, SOURCE).await,
            };
            let settled = match result {
                Ok(_) => true,
                Err(error) => {
                    tracing::warn!(%error, "Certmesh web root not settled in the trust store");
                    false
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = root.changed() => if changed.is_err() { break },
                _ = tokio::time::sleep(RETRY), if !settled => {}
            }
        }
    })
}
