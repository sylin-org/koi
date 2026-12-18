//! Certmesh guests (plan Phase 8): while this member holds the guest-issuer
//! duty, an HTTPS listener at its role name `acme.<suffix>` serves ACME to
//! appliances that cannot run Koi, with an external account binding
//! required, and the roster's revocation list at `/revocations.crl`. It
//! closes when the duty leaves. The challenge each order offers comes from
//! `koi_certmesh::web::guests::POLICY`; both are checked against the
//! guest's roster address, never a resolver's answer.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::{http::header, response::IntoResponse, routing::get};
use koi_acme::challenge::ChallengeKind;
use koi_certmesh::web::{
    branch::{Branch, GuestTls},
    guests::{self, Challenge},
};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// How long a challenge check waits on the guest.
const CHECK_WAIT: Duration = Duration::from_secs(10);
/// The most of a guest's answer read.
const MAX_ANSWER: usize = 8192;

/// The guest issuer's side of ACME.
struct GuestIssuer(Arc<Branch>);

fn not_ready() -> koi_acme::AcmeError {
    koi_acme::AcmeError::NotReady("this machine issues to no guest now".into())
}

impl koi_acme::Issuer for GuestIssuer {
    fn open(&self) -> bool {
        false
    }

    fn ready(&self) -> koi_acme::IssuerFuture<'_, ()> {
        let ready = self.0.guest_ready();
        Box::pin(async move {
            if ready {
                Ok(())
            } else {
                Err(not_ready())
            }
        })
    }

    fn authorize<'a>(
        &'a self,
        account: &'a str,
        names: &'a [String],
    ) -> koi_acme::IssuerFuture<'a, Vec<String>> {
        let answer = self
            .0
            .guest_authorize(account, names)
            .map_err(koi_acme::AcmeError::Forbidden);
        Box::pin(async move { answer })
    }

    fn issue<'a>(
        &'a self,
        _account: &'a str,
        names: &'a [String],
        csr_pem: &'a str,
    ) -> koi_acme::IssuerFuture<'a, String> {
        Box::pin(async move {
            let der = CertificateDer::from_pem_slice(csr_pem.as_bytes())
                .ok()
                .map(|d| d.to_vec())
                .or_else(|| pem_body(csr_pem))
                .ok_or_else(|| koi_acme::AcmeError::Invalid("not a PEM request".into()))?;
            self.0
                .guest_issue(names, &der)
                .map_err(|e| koi_acme::AcmeError::Invalid(e.to_string()))
        })
    }

    fn revoke<'a>(&'a self, _fingerprint: &'a str) -> koi_acme::IssuerFuture<'a, bool> {
        // A guest's certificate ends with its time; removing the guest
        // narrows the issuer's authority and revokes the old one.
        Box::pin(async { Ok(false) })
    }

    fn challenges(&self) -> Vec<ChallengeKind> {
        guests::POLICY
            .challenges
            .iter()
            .map(|c| match c {
                Challenge::Http01 => ChallengeKind::Http01,
                Challenge::Dns01 => ChallengeKind::Dns01,
            })
            .collect()
    }

    fn validate<'a>(
        &'a self,
        kind: ChallengeKind,
        identifier: &'a str,
        token: &'a str,
        key_authorization: &'a str,
    ) -> Option<koi_acme::IssuerFuture<'a, bool>> {
        let at = self.0.guest_address(identifier);
        Some(Box::pin(async move {
            let Some(at) = at else { return Ok(false) };
            let found = match kind {
                ChallengeKind::Http01 => {
                    tokio::time::timeout(CHECK_WAIT, http01(at, identifier, token))
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|body| body.trim() == key_authorization)
                }
                ChallengeKind::Dns01 => {
                    let want = koi_acme::challenge::dns_txt_value(key_authorization);
                    let name = koi_acme::challenge::challenge_dns_name(identifier);
                    tokio::time::timeout(CHECK_WAIT, dns01(at, &name))
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|txt| txt.contains(&want))
                }
            };
            tracing::info!(
                guest = identifier,
                challenge = kind.word(),
                found,
                "Certmesh guest challenge checked at its roster address"
            );
            Ok(found)
        }))
    }

    fn bind(
        &self,
        kid: &str,
        _account_id: &str,
        jwk: &koi_acme::jws::Jwk,
        mac_ok: &dyn Fn(&[u8]) -> bool,
    ) -> Result<(), koi_acme::AcmeError> {
        let point = guests::point_of_jwk(&jwk.x, &jwk.y)
            .filter(|_| jwk.kty == "EC" && jwk.crv == "P-256")
            .ok_or_else(|| koi_acme::AcmeError::Invalid("the account key is not P-256".into()))?;
        self.0
            .guest_bind(kid, point, mac_ok)
            .map(|_| ())
            .map_err(koi_acme::AcmeError::Forbidden)
    }

    fn known_account(&self, id: &str) -> Option<koi_acme::jws::Jwk> {
        let point = self.0.guest_account(id)?;
        let (x, y) = guests::jwk_of(&point);
        Some(koi_acme::jws::Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x,
            y,
        })
    }
}

fn pem_body(text: &str) -> Option<Vec<u8>> {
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

/// http-01: the body the guest serves at port 80 for `token`, asked with
/// the guest's name as Host. No redirect is followed.
async fn http01(at: IpAddr, host: &str, token: &str) -> Option<String> {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let mut stream = tokio::net::TcpStream::connect(SocketAddr::new(at, 80))
        .await
        .ok()?;
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\n\
         User-Agent: koi-certmesh\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    stream
        .take(MAX_ANSWER as u64)
        .read_to_end(&mut answer)
        .await
        .ok()?;
    let text = String::from_utf8(answer).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    if status.split_whitespace().nth(1) != Some("200") {
        return None;
    }
    if head.lines().any(|l| {
        l.to_ascii_lowercase()
            .starts_with("transfer-encoding: chunked")
    }) {
        // One chunk: size line, data.
        let (_, rest) = body.split_once("\r\n")?;
        return Some(rest.split("\r\n").next()?.to_owned());
    }
    Some(body.to_owned())
}

/// dns-01: the TXT values the guest's address answers for `name` on port
/// 53, asked once over UDP.
async fn dns01(at: IpAddr, name: &str) -> Option<Vec<String>> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    let mut query = Message::new(rand_id(), MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).ok()?, RecordType::TXT));
    let bytes = query.to_bytes().ok()?;
    let local: SocketAddr = if at.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let socket = tokio::net::UdpSocket::bind(local).await.ok()?;
    socket.connect(SocketAddr::new(at, 53)).await.ok()?;
    socket.send(&bytes).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = socket.recv(&mut buf).await.ok()?;
    let answer = Message::from_bytes(&buf[..n]).ok()?;
    if answer.metadata.id != query.metadata.id {
        return None;
    }
    Some(
        answer
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::TXT(t) => Some(
                    t.txt_data
                        .iter()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect(),
    )
}

fn rand_id() -> u16 {
    let id = uuid::Uuid::new_v4();
    u16::from_be_bytes([id.as_bytes()[0], id.as_bytes()[1]])
}

/// The rustls provider the guest listener uses: aws-lc-rs with classic key
/// exchange only, as Koi's other listeners.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            ];
            Arc::new(p)
        })
        .clone()
}

fn server_config(tls: &GuestTls) -> Option<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(tls.chain_pem.as_bytes())
            .collect::<Result<_, _>>()
            .ok()?;
    let key = PrivateKeyDer::from_pem_slice(tls.key_pem.as_bytes()).ok()?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .ok()?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Some(Arc::new(config))
}

/// The guest listener at `at` (configured `guest_port`, standard 5646, on
/// every address): up while this machine holds the guest-issuer duty with
/// a usable guest authority, its certificate the role name's, reloaded as
/// it renews. Not opened in any firewall by Koi: the operator opens it on
/// the issuer for the LAN.
pub fn spawn_guests(
    branch: Arc<Branch>,
    dns: Arc<koi_dns::DnsRuntime>,
    at: SocketAddr,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mut identity = branch.watch_guest_identity();
    tokio::spawn(async move {
        loop {
            let current = identity.borrow_and_update().clone();
            let serving = match current
                .as_deref()
                .and_then(|t| Some((t, server_config(t)?)))
            {
                None => None,
                Some((tls, config)) => {
                    let handle = axum_server::Handle::new();
                    let rustls = axum_server::tls_rustls::RustlsConfig::from_config(config);
                    serve(&branch, &dns, at, tls, rustls.clone(), handle.clone())
                        .await
                        .map(|task| (handle, rustls, task))
                }
            };
            // Follow renewals; stop when the duty or authority leaves.
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        if let Some((h, _, _)) = &serving { h.shutdown(); }
                        return;
                    }
                    changed = identity.changed() => {
                        if changed.is_err() {
                            if let Some((h, _, _)) = &serving { h.shutdown(); }
                            return;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(30)), if serving.is_none() && current.is_some() => {
                        break;
                    }
                }
                let next = identity.borrow().clone();
                match (
                    &serving,
                    next.as_deref().and_then(|t| Some((t, server_config(t)?))),
                ) {
                    (Some((_, rustls, _)), Some((tls, config)))
                        if current.as_deref().is_some_and(|c| c.role == tls.role) =>
                    {
                        rustls.reload_from_config(config);
                        tracing::info!("Certmesh guest listener's role certificate renewed");
                    }
                    _ => {
                        if let Some((h, _, _)) = &serving {
                            h.graceful_shutdown(Some(Duration::from_secs(5)));
                            tracing::info!(
                                "Certmesh guest listener closed: the duty or its authority left"
                            );
                        }
                        break;
                    }
                }
            }
            if let Some((_, _, task)) = serving {
                let _ = task.await;
            }
        }
    })
}

async fn serve(
    branch: &Arc<Branch>,
    dns: &Arc<koi_dns::DnsRuntime>,
    at: SocketAddr,
    tls: &GuestTls,
    rustls: axum_server::tls_rustls::RustlsConfig,
    handle: axum_server::Handle<SocketAddr>,
) -> Option<JoinHandle<()>> {
    let listener = match std::net::TcpListener::bind(at) {
        Ok(l) => l,
        Err(error) => {
            tracing::warn!(%error, %at, "Certmesh guest listener did not start");
            return None;
        }
    };
    let _ = listener.set_nonblocking(true);
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(at.port());
    branch.set_guest_port(port);
    let suffix = tls.role.split_once('.').map(|(_, s)| s.to_owned())?;
    let state = koi_acme::AcmeState::new(koi_acme::AcmeStateConfig {
        base_url: format!("https://{}:{port}", tls.role),
        zone: suffix,
        dns: crate::bridges::AcmeDnsBridge::new(Arc::clone(dns)),
        accounts: branch.dir().join("guest-acme-accounts.json"),
        issuer: Arc::new(GuestIssuer(Arc::clone(branch))),
    });
    let state = match state {
        Ok(s) => s,
        Err(error) => {
            tracing::warn!(%error, "Certmesh guest ACME did not start");
            return None;
        }
    };
    let crl_branch = Arc::clone(branch);
    let app = axum::Router::new()
        .nest("/acme", koi_acme::routes(state))
        .route(
            "/revocations.crl",
            get(move || {
                let list = crl_branch.guest_revocations();
                async move {
                    match list {
                        Some(der) => {
                            ([(header::CONTENT_TYPE, "application/pkix-crl")], der).into_response()
                        }
                        None => axum::http::StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        );
    tracing::info!(%at, port, role = %tls.role, "Certmesh guest listener up");
    let server = axum_server::from_tcp_rustls(listener, rustls)
        .ok()?
        .handle(handle);
    Some(tokio::spawn(async move {
        if let Err(error) = server.serve(app.into_make_service()).await {
            tracing::warn!(%error, "Certmesh guest listener stopped");
        }
    }))
}
