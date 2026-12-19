//! Certmesh's web branch, wired to the domains that serve it (plan Phase
//! 7): Koi's listener takes the certificate a member issues itself through
//! the TLS identity port, DNS answers the mesh names of verified members in
//! a scope of their own, and on Windows the trust domain installs the web
//! root the roster carries. On Linux the root-run step installs the root
//! from the proof Certmesh stages (`koi certmesh install-web-root`), since
//! Koi's own account cannot write the system store.

use std::sync::Arc;
use std::time::Duration;

use koi_certmesh::web::branch::{Branch, SystemStep};
use koi_common::integration::{TlsIdentitySnapshot, TlsIdentitySource};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// A mesh name's TTL: short, so a removal stops resolving within a second
/// of a member adopting the roster.
pub const MESH_NAME_TTL: u32 = 1;
const RETRY: Duration = Duration::from_secs(5);
/// What the service put in the Untrusted Certificates store, in the
/// branch's folder.
const DISTRUST_RECORD: &str = "distrusted-system.json";
/// How long an empty watch at start waits to be filled (see `first_word`).
const FIRST_WORD: Duration = Duration::from_secs(60);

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
        if root.borrow().is_none() && !first_word(&mut root, &cancel).await {
            return;
        }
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

/// How long a failed system step waits before Koi asks it again.
const STEP_RETRY: Duration = Duration::from_secs(60);

/// Windows (row 0.10, option B): Koi's account stages the proof, and the
/// Local System step, which Koi may only start, verifies it and installs
/// the web root, the name rule and the distrust it allows. Asks the step to
/// run at start and after each change to the stage, and keeps what it said
/// for status.
pub fn spawn_system_step(
    branch: Arc<Branch>,
    step: fn() -> Result<SystemStep, String>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mut staged = branch.watch_staged();
    tokio::spawn(async move {
        if !first_word(&mut staged, &cancel).await {
            return;
        }
        loop {
            staged.borrow_and_update();
            let failed = |said: String| SystemStep {
                ok: false,
                at_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or_default(),
                said,
            };
            let said = match tokio::task::spawn_blocking(step).await {
                Ok(Ok(said)) => said,
                Ok(Err(why)) => failed(why),
                Err(e) => failed(e.to_string()),
            };
            if said.ok {
                tracing::info!(said = %said.said, "Certmesh system step");
            } else {
                tracing::warn!(said = %said.said, "Certmesh system step failed");
            }
            let settled = said.ok;
            branch.set_system_step(Some(said));
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = staged.changed() => if changed.is_err() { break },
                _ = tokio::time::sleep(STEP_RETRY), if !settled => {}
            }
        }
    })
}

/// The branch's watches start empty and fill once the runtime steps it with
/// the held roster, so empty at start means not known yet. Acting on it
/// would take the web root and the name rule away at every start and put
/// them back a moment later. Waits for the first change, or for
/// [`FIRST_WORD`] with none (a machine in no mesh); false when cancelled.
async fn first_word<T>(rx: &mut watch::Receiver<T>, cancel: &CancellationToken) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => false,
        changed = rx.changed() => changed.is_ok(),
        _ = tokio::time::sleep(FIRST_WORD) => true,
    }
}

/// Windows: the name rule (`koi_dns::name_rule`) follows the suffix the
/// held roster carries, naming Koi's DNS on loopback, and goes when this
/// machine leaves.
pub fn spawn_name_rule(
    branch: Arc<Branch>,
    dns: Arc<koi_dns::DnsRuntime>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mut names = branch.watch_names();
    tokio::spawn(async move {
        if names.borrow().suffix.is_none() && !first_word(&mut names, &cancel).await {
            return;
        }
        let mut done: Option<Option<String>> = None;
        loop {
            let suffix = names.borrow_and_update().suffix.clone();
            let settled = if done.as_ref() == Some(&suffix) {
                true
            } else if suffix.is_some() && dns.status().port != 53 {
                tracing::warn!(
                    port = dns.status().port,
                    "Certmesh name rule not set: Windows asks DNS on port 53 only"
                );
                false
            } else {
                let want = suffix.clone();
                let result = tokio::task::spawn_blocking(move || {
                    koi_dns::name_rule::set(want.as_deref(), "127.0.0.1")
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                match result {
                    Ok(what) => {
                        tracing::info!(name_rule = %what, "Certmesh name rule settled");
                        done = Some(suffix);
                        true
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Certmesh name rule not settled");
                        false
                    }
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = names.changed() => if changed.is_err() { break },
                _ = tokio::time::sleep(RETRY), if !settled => {}
            }
        }
    })
}

/// Windows: the machine's Untrusted Certificates store holds exactly the
/// authorities the held roster removed (`koi_trust::distrust`), recorded
/// in the branch's folder, and none once this machine leaves.
pub fn spawn_distrust(branch: Arc<Branch>, cancel: CancellationToken) -> JoinHandle<()> {
    let mut want = branch.watch_distrusted();
    let record = branch.dir().join(DISTRUST_RECORD);
    tokio::spawn(async move {
        if want.borrow().is_empty() && !first_word(&mut want, &cancel).await {
            return;
        }
        loop {
            let now = want.borrow_and_update().clone();
            let at = record.clone();
            let result = tokio::task::spawn_blocking(move || koi_trust::distrust::apply(&now, &at))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            let settled = match result {
                Ok(applied) => {
                    if applied.added + applied.removed > 0 {
                        tracing::info!(
                            added = applied.added,
                            removed = applied.removed,
                            held = applied.held,
                            "Certmesh distrust settled"
                        );
                    }
                    true
                }
                Err(error) => {
                    tracing::warn!(%error, "Certmesh distrust not settled");
                    false
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                changed = want.changed() => if changed.is_err() { break },
                _ = tokio::time::sleep(RETRY), if !settled => {}
            }
        }
    })
}

/// The member's side of local ACME: it signs only this machine's host name
/// and the names beneath it, from the chain the branch serves from. The
/// dns-01 challenge is the gate: the client publishes its TXT value through
/// Koi's DNS API, whose writes need the daemon's token.
struct LocalIssuer(Arc<Branch>);

impl koi_acme::Issuer for LocalIssuer {
    fn open(&self) -> bool {
        true
    }

    fn ready(&self) -> koi_acme::IssuerFuture<'_, ()> {
        let ready = self.0.acme_host().is_some();
        Box::pin(async move {
            if ready {
                Ok(())
            } else {
                Err(koi_acme::AcmeError::NotReady(
                    "this machine has no usable web authority".into(),
                ))
            }
        })
    }

    fn authorize<'a>(
        &'a self,
        _account: &'a str,
        names: &'a [String],
    ) -> koi_acme::IssuerFuture<'a, Vec<String>> {
        let host = self.0.acme_host();
        Box::pin(async move {
            let host = host.ok_or_else(|| {
                koi_acme::AcmeError::NotReady("this machine has no usable web authority".into())
            })?;
            let beneath = |n: &str| {
                n == host
                    || n.strip_suffix(host.as_str())
                        .and_then(|p| p.strip_suffix('.'))
                        .is_some_and(|l| !l.is_empty() && !l.contains('.'))
            };
            match names.iter().find(|n| !beneath(n)) {
                Some(n) => Err(koi_acme::AcmeError::Forbidden(format!(
                    "{n} is not this machine's name ({host} and the names beneath it)"
                ))),
                None => Ok(names.to_vec()),
            }
        })
    }

    fn issue<'a>(
        &'a self,
        _account: &'a str,
        names: &'a [String],
        csr_pem: &'a str,
    ) -> koi_acme::IssuerFuture<'a, String> {
        Box::pin(async move {
            let der = pem_contents(csr_pem)
                .ok_or_else(|| koi_acme::AcmeError::Invalid("not a PEM request".into()))?;
            self.0
                .acme_issue(names, &der)
                .map_err(|e| koi_acme::AcmeError::Invalid(e.to_string()))
        })
    }

    fn revoke<'a>(&'a self, _fingerprint: &'a str) -> koi_acme::IssuerFuture<'a, bool> {
        // Its certificates last a week; nothing keeps a list of them.
        Box::pin(async { Ok(false) })
    }
}

fn pem_contents(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let body: String = text
        .lines()
        .map(str::trim)
        .skip_while(|l| !l.starts_with("-----BEGIN "))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END "))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// The local ACME endpoint (plan Phase 7, local issuance), served at `at`
/// while Koi runs: loopback only (the configured `acme_port`, standard
/// 5643), plain HTTP, the directory at `/acme/directory`. dns-01 reads the
/// TXT values DNS holds; names must be inside Koi's DNS zone, as the mesh
/// names already are.
pub fn spawn_acme(
    branch: Arc<Branch>,
    dns: Arc<koi_dns::DnsRuntime>,
    at: std::net::SocketAddr,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::bind(at).await {
            Ok(l) => l,
            Err(error) => {
                tracing::warn!(%error, %at, "Certmesh local ACME did not start");
                return;
            }
        };
        let at = listener.local_addr().unwrap_or(at);
        let state = koi_acme::AcmeState::new(koi_acme::AcmeStateConfig {
            base_url: format!("http://{at}"),
            zone: dns.status().zone.clone(),
            dns: crate::bridges::AcmeDnsBridge::new(Arc::clone(&dns)),
            accounts: branch.dir().join("acme-accounts.json"),
            issuer: Arc::new(LocalIssuer(branch)),
        });
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(%error, "Certmesh local ACME did not start");
                return;
            }
        };
        tracing::info!(%at, "Certmesh local ACME listening");
        let app = axum::Router::new().nest("/acme", koi_acme::routes(state));
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(cancel.cancelled_owned())
            .await;
    })
}
