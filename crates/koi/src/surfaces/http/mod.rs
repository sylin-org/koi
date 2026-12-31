mod acme;
use acme::*;
pub(crate) mod crypto_posture;
use crypto_posture::*;
mod doh;
use doh::*;
mod identity;
use identity::*;
mod middleware;
mod sd;
use sd::*;
mod ssh_ca;
use ssh_ca::*;
mod sse;
use sse::*;
mod certmesh;
use certmesh::*;
mod messages;
mod peers;
mod routes;
use routes::*;
mod governance;
use governance::*;
mod error;
use crate::certmesh::CredentialError;
use error::ApiError;
impl From<CredentialError> for ApiError {
    fn from(error: CredentialError) -> Self {
        match error {
            CredentialError::Mesh(e) => Self::Certmesh(e),
            CredentialError::Persistence(e) => Self::Kernel(e.into()),
            CredentialError::Internal(e) => Self::Internal(e),
            CredentialError::Busy(e) => Self::Busy(e),
            CredentialError::NotFound(e) => Self::NotFound(e),
            CredentialError::BadRequest(e) => Self::BadRequest(e),
            CredentialError::Forbidden(e) => Self::Forbidden(e),
            CredentialError::Unavailable(e) => Self::Unavailable(e),
        }
    }
}

mod metrics;
use metrics::openmetrics;
mod token;
use crate::kernel::persist::StateDir;
pub(crate) use token::{local_endpoint, read_local};

use crate::certmesh::{
    AdmitBatchRequest, CertmeshError, CertmeshNode, CertmeshService, FoundSpaceRequest,
    InviteRequest, JoinSpaceRequest, RecoverSpaceRequest, RemoveMemberRequest, RenameMemberRequest,
};
use crate::kernel::grant::{CallerContext, Role};
use crate::kernel::query::QueryError;
use crate::kernel::{Kernel, KernelError};
use crate::network::dns::{DnsError, DnsZone};
use crate::network::udp::{UdpError, UdpHub};
use crate::surfaces::https::{
    HttpsInfoResponse, HttpsPondHandle, IngressRouteSpec, RouteError, build_onboarding_qr,
    render_apple_mobileconfig_with_doh, render_qr_svg, render_recovery_card_svg,
};
use crate::surfaces::{mcp, ui};
use axum::extract::Path;
/// Listener defaults are overridden only by the authentication middleware.
struct State<T>(T);
impl axum::extract::FromRequestParts<HttpState> for State<HttpState> {
    type Rejection = Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        listener: &HttpState,
    ) -> Result<Self, Infallible> {
        let mut state = listener.clone();
        if let Some(caller) = parts.extensions.get::<CallerContext>() {
            state.default_caller = caller.clone();
        }
        Ok(Self(state))
    }
}

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use koi_roster::JoinRequest;
use koi_wire::{
    DaemonLifecycle, DnsRecordSpec, OwnerCoverageUpdate, QueryOutput, QueryRequest,
    ReadinessReport, ReplaceOffersRequest, SavedViewRow, Source, UdpListenRequest, UdpSendRequest,
};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Optional bounded-context service handles exposed through the HTTP/SSE surface.
#[derive(Clone, Default)]
pub struct HttpProviders {
    pub dns_zone: Option<Arc<DnsZone>>,
    pub udp: Option<Arc<UdpHub>>,
    pub certmesh: Option<Arc<CertmeshService>>,
    pub certmesh_node: Option<Arc<CertmeshNode>>,
    pub https_pond: Option<Arc<HttpsPondHandle>>,
}

#[derive(Clone)]
pub struct HttpState {
    pub kernel: Arc<Kernel>,
    pub providers: HttpProviders,
    pub default_caller: CallerContext,
    pub shutdown: watch::Receiver<bool>,
    pub token_required: bool,
    pub acme: Arc<acme::AcmeStore>,
    pub ssh_ca: Arc<ssh_ca::SshCaState>,
    pub jwt_svid: Arc<identity::JwtSvidState>,
}

// Every listener for one daemon must publish the same keys and serialize
// updates to one ACME journal. Weak entries let shutdown release private keys.
struct Credentials {
    acme: Arc<acme::AcmeStore>,
    ssh_ca: Arc<ssh_ca::SshCaState>,
    jwt_svid: Arc<identity::JwtSvidState>,
}
impl Credentials {
    fn shared(kernel: &Kernel) -> Result<Arc<Self>, CredentialError> {
        use crate::kernel::sync::MutexRecoverExt;
        use std::sync::{Mutex, Weak};
        static LIVE: Mutex<Vec<(String, Weak<Credentials>)>> = Mutex::new(Vec::new());
        let mut live = LIVE.lock_or_recover();
        live.retain(|(_, entry)| entry.strong_count() > 0);
        let id = kernel.instance_id();
        if let Some(existing) = live
            .iter()
            .find(|(name, _)| name == id)
            .and_then(|(_, entry)| entry.upgrade())
        {
            return Ok(existing);
        }
        let (acme, jwt_svid) = match kernel.state_dir() {
            Some(dir) => (
                acme::AcmeStore::open(dir.clone())?,
                identity::JwtSvidState::open(dir)?,
            ),
            None => (acme::AcmeStore::new(), identity::JwtSvidState::new()),
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&jwt_svid);
            runtime.spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(86400)).await;
                    let Some(keys) = weak.upgrade() else { break };
                    match tokio::task::spawn_blocking(move || keys.rotate()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => tracing::warn!(%err,"JWT-SVID rotation deferred"),
                        Err(err) => tracing::warn!(%err,"JWT-SVID rotation task failed"),
                    }
                }
            });
        }
        let services = Arc::new(Self {
            acme,
            jwt_svid,
            ssh_ca: ssh_ca::SshCaState::new(),
        });
        live.push((id.to_owned(), Arc::downgrade(&services)));
        Ok(services)
    }
}

/// Handle to a bound, live HTTP/SSE listener with graceful shutdown.
pub struct BoundServer {
    pub addr: SocketAddr,
    shutdown: Option<watch::Sender<bool>>,
    join: tokio::task::JoinHandle<()>,
}

impl BoundServer {
    pub(crate) fn begin_shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
    }

    pub async fn shutdown(mut self) {
        self.begin_shutdown();
        let _ = self.join.await;
    }
}

/// Builds the versioned HTTP/SSE + UI + MCP router for a given default `CallerContext`.
///
/// Loopback management uses `CallerContext::local_operator()`; an optional LAN
/// Pond listener simply binds `CallerContext::pond_read_only()` onto the exact
/// same router.
pub fn router(
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    default_caller: CallerContext,
    shutdown: watch::Receiver<bool>,
) -> Router {
    listener_router(
        SocketAddr::from(([127, 0, 0, 1], 5641)),
        kernel,
        providers,
        default_caller,
        shutdown,
        None,
    )
    .unwrap_or_else(|_| Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE }))
}

fn listener_router(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    default_caller: CallerContext,
    shutdown: watch::Receiver<bool>,
    token: Option<token::Token>,
) -> Result<Router, CredentialError> {
    let credentials = Credentials::shared(&kernel)?;
    let state = HttpState {
        kernel,
        providers,
        default_caller,
        shutdown,
        token_required: token.is_some(),
        acme: credentials.acme.clone(),
        ssh_ca: credentials.ssh_ca.clone(),
        jwt_svid: credentials.jwt_svid.clone(),
    };
    Ok(Router::new()
        // Presentation (Night-Garden UI & Pond read-only view, including /koi/ui alias)
        .route("/", get(|| async { Redirect::temporary("/ui") }))
        .route("/ui", get(ui_page))
        .route("/koi", get(|| async { Redirect::temporary("/koi/ui") }))
        .route("/koi/ui", get(ui_page))
        .route("/assets/koi.png", get(mascot_png))
        .route(
            "/assets/styles.css",
            get(|| async { ui_asset("text/css; charset=utf-8", ui::SHARED_CSS) }),
        )
        .route("/assets/ui/{module}", get(ui_module))
        // Core health, status, LinqR query/watch, explain, and activity
        .route("/healthz", get(healthz))
        .route("/metrics", get(openmetrics))
        .route("/dns-query", get(doh_get).post(doh_post))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/.well-known/koi/crl/{root}/{file}", get(certmesh_crl))
        .route("/v1/sd/prometheus", get(prometheus_sd))
        .route("/v1/identity/rotate", post(rotate_identity))
        .route("/v1/identity/jwks", get(jwks))
        .route("/v1/identity/jwt-svid", post(issue_jwt_svid))
        .route("/v1/status", get(status))
        .route("/v1/machine/invalidate", post(invalidate_machine))
        .route("/v1/peers/{prefix}", get(peers::list))
        .route("/v1/messages/recipient", post(messages::recipient))
        .route("/v1/messages/sign", post(messages::sign))
        .route("/v1/messages/check", post(messages::check))
        .route("/v1/messages/encrypt", post(messages::encrypt))
        .route("/v1/messages/decrypt", post(messages::decrypt))
        .route("/v1/lifecycle", get(lifecycle))
        .route("/v1/query", post(query))
        .route("/v1/watch", post(watch))
        .route("/v1/watch/ui", get(watch_ui))
        .route("/v1/views", put(put_view))
        .route("/v1/views/{view_id}", delete(delete_view))
        .route("/v1/explain/{target}", get(explain).post(active_explain))
        .route("/v1/activity", get(activity))
        // Universal workload offers & readiness evidence
        .route("/v1/workloads/tokens", get(token::list).post(token::create))
        .route("/v1/workloads/tokens/{id}", delete(token::revoke))
        .route("/v1/offers/observation", put(replace_snapshot))
        .route("/v1/offers", put(replace_offers))
        .route("/v1/offers/coverage", put(set_owner_coverage))
        .route("/v1/evidence/readiness", post(report_readiness))
        .route("/v1/evidence/readiness/batch", post(report_readiness_batch))
        // Network providers (local DNS & shared UDP)
        .route(
            "/v1/dns/records",
            put(put_dns_record).delete(remove_dns_record),
        )
        .route("/v1/udp/listen", post(listen_udp))
        .route("/v1/udp/send", post(send_udp))
        // Certmesh (ADR-048 operator ceremonies & knock intake)
        .route("/v1/certmesh/create", post(certmesh_create))
        .route("/v1/certmesh/invite", post(certmesh_invite))
        .route("/v1/certmesh/join", post(certmesh_join))
        .route("/v1/certmesh/knock", post(certmesh_knock))
        .route("/v1/certmesh/admit", post(certmesh_admit))
        .route("/v1/certmesh/sync", post(certmesh_sync))
        .route("/v1/certmesh/web-root", get(certmesh_web_root))
        .route("/v1/certmesh/ssh/ca", get(ssh_ca_info))
        .route("/v1/certmesh/ssh/host-cert", post(ssh_issue_host_cert))
        .route("/v1/certmesh/ssh/user-cert", post(ssh_issue_user_cert))
        .route("/v1/acme/directory", get(acme_directory))
        .route(
            "/v1/acme/new-nonce",
            get(acme_new_nonce).head(acme_new_nonce),
        )
        .route("/v1/acme/new-account", post(acme_new_account))
        .route("/v1/acme/new-order", post(acme_new_order))
        .route(
            "/v1/acme/order/{order_id}/finalize",
            post(acme_finalize_order),
        )
        .route(
            "/v1/acme/cert/{order_id}",
            get(acme_download_cert).post(acme_download_cert),
        )
        .route("/v1/acme/renewalInfo/{cert_id}", get(acme_renewal_info))
        .route("/v1/crypto/posture", get(crypto_posture))
        .route("/v1/crypto/cbom", get(crypto_cbom))
        .route("/v1/certmesh/apple-profile", get(certmesh_apple_profile))
        .route("/v1/certmesh/onboarding-qr", get(certmesh_onboarding_qr))
        .route("/v1/certmesh/trust/reconcile", post(reconcile_trust))
        .route("/v1/certmesh/https-info", get(certmesh_https_info))
        .route("/v1/certmesh/eligible", get(certmesh_eligible))
        .route("/v1/certmesh/invite-fleet", post(certmesh_invite_fleet))
        .route(
            "/v1/certmesh/incoming-invites/accept",
            post(certmesh_accept_incoming_invite),
        )
        .route(
            "/v1/certmesh/incoming-invites/ignore",
            post(certmesh_ignore_incoming_invite),
        )
        .route("/v1/certmesh/trust-network", post(certmesh_trust_network))
        .route("/v1/certmesh/governance", get(certmesh_governance))
        .route("/v1/certmesh/totp/begin", post(totp_begin))
        .route("/v1/certmesh/totp/confirm", post(totp_confirm))
        .route("/v1/certmesh/totp/disable", post(totp_disable))
        .route("/v1/certmesh/totp/preview", post(totp_preview))
        .route(
            "/v1/certmesh/approval/verify-sshsig",
            post(approval_verify_sshsig),
        )
        .route("/v1/certmesh/duties", post(certmesh_set_duties))
        .route(
            "/v1/certmesh/delegate-operator",
            post(certmesh_delegate_operator),
        )
        .route(
            "/v1/certmesh/reclaim-operator",
            post(certmesh_reclaim_operator),
        )
        .route("/v1/certmesh/recovery-card", post(certmesh_recovery_card))
        .route("/v1/certmesh/recover", post(certmesh_recover))
        // Local HTTPS SNI routes (`{prefix}.<machine>.<suffix> -> local port`)
        .route("/v1/routes", get(list_routes).put(put_route))
        .route("/v1/routes/{prefix}", delete(delete_route))
        .route(
            "/v1/certmesh/remove-preview/{key_id}",
            get(certmesh_remove_preview),
        )
        .route("/v1/certmesh/remove", post(certmesh_remove))
        .route("/v1/certmesh/rename", post(certmesh_rename))
        .route(
            "/v1/certmesh/renames/approve",
            post(certmesh_approve_rename),
        )
        .route(
            "/v1/certmesh/renames/dismiss",
            post(certmesh_dismiss_rename),
        )
        // Read-only / explain Streamable HTTP MCP endpoint
        .route("/v1/mcp", post(mcp_http))
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            middleware::Boundary::new(addr, &state, token),
            middleware::guard,
        ))
        .layer(axum::Extension(credentials))
        .with_state(state))
}

/// Binds the TCP listener before returning so readiness is established before
/// any caller or supervisor sees the address.
pub async fn bind_and_serve(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    default_caller: CallerContext,
) -> std::io::Result<BoundServer> {
    bind_and_serve_with_providers(addr, kernel, HttpProviders::default(), default_caller).await
}

pub async fn bind_and_serve_with_providers(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    default_caller: CallerContext,
) -> std::io::Result<BoundServer> {
    bind_listener(addr, kernel, providers, default_caller, None).await
}

/// Bind a management listener. Passing a private state directory enables a per-run token.
pub async fn bind_operator(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    token_dir: Option<Arc<StateDir>>,
) -> std::io::Result<BoundServer> {
    bind_listener(
        addr,
        kernel,
        providers,
        CallerContext::local_operator(),
        token_dir,
    )
    .await
}

async fn bind_listener(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    default_caller: CallerContext,
    token_dir: Option<Arc<StateDir>>,
) -> std::io::Result<BoundServer> {
    if default_caller.role() == Role::Operator && !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "management listener requires loopback",
        ));
    }
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    let (tx, rx) = watch::channel(false);
    let token = match token_dir {
        Some(dir) => Some(
            tokio::task::spawn_blocking(move || token::Token::issue(&dir, bound_addr))
                .await
                .map_err(std::io::Error::other)??,
        ),
        None => None,
    };
    let app = listener_router(
        bound_addr,
        kernel,
        providers,
        default_caller,
        rx.clone(),
        token,
    )
    .map_err(std::io::Error::other)?;

    let join = tokio::spawn(async move {
        let mut shutdown_rx = rx;
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown_rx.wait_for(|v| *v).await;
        });
        if let Err(err) = server.await {
            tracing::error!(error = %err, "HTTP server exited with error");
        }
    });

    Ok(BoundServer {
        addr: bound_addr,
        shutdown: Some(tx),
        join,
    })
}

async fn ui_page(State(state): State<HttpState>) -> Response {
    let is_pond = state.default_caller.role() != Role::Operator;
    let html = ui::render_with_auth(
        is_pond,
        state.token_required,
        !is_pond && state.providers.certmesh_node.is_some(),
    );
    let mut resp = Html(html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ui::ui_csp_header()),
    );
    resp
}

fn ui_asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

async fn ui_module(
    State(state): State<HttpState>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    if matches!(name.as_str(), "operator.js" | "machines.js")
        && state.default_caller.role() != Role::Operator
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match ui::MODULES.iter().find(|(key, _)| *key == name) {
        Some((_, body)) => ui_asset("text/javascript; charset=utf-8", body),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn mascot_png() -> Response {
    ([(header::CONTENT_TYPE, "image/png")], ui::KOI_MASCOT_PNG).into_response()
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineHint {
    kind: crate::kernel::machine::Fact,
}

async fn invalidate_machine(
    State(state): State<HttpState>,
    Json(hint): Json<MachineHint>,
) -> Result<StatusCode, ApiError> {
    if state.default_caller.role() != Role::Operator {
        return Err(ApiError::Forbidden(
            "machine hints require a local operator".into(),
        ));
    }
    if !crate::platform::machine(&state.kernel).invalidate(hint.kind) {
        return Err(ApiError::Unavailable("machine observer stopped".into()));
    }
    Ok(StatusCode::ACCEPTED)
}

async fn status(State(state): State<HttpState>) -> impl IntoResponse {
    Json(state.kernel.status())
}

/// One snapshot followed by at most one transition. No history, polling, or
/// dependency on the activity ring retaining a particular startup event.
async fn query(
    State(state): State<HttpState>,
    Json(req): Json<QueryRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let answer = state.kernel.ask(&state.default_caller, &req)?;
    Ok(Json(answer))
}

async fn explain(State(state): State<HttpState>, Path(target): Path<String>) -> impl IntoResponse {
    Json(super::explain::explain(
        &state.kernel,
        &state.default_caller,
        state.providers.https_pond.as_deref(),
        &target,
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveCheckRequest {
    active_check: bool,
}

async fn active_explain(
    State(state): State<HttpState>,
    Path(target): Path<String>,
    Json(req): Json<ActiveCheckRequest>,
) -> Result<impl IntoResponse, ApiError> {
    use super::explain::CheckError;
    ensure_operator(&state)?;
    if !req.active_check {
        return Err(ApiError::BadRequest(
            "Use GET for a passive explanation.".into(),
        ));
    }
    super::explain::active(
        &state.kernel,
        &state.default_caller,
        &state.providers,
        &target,
    )
    .await
    .map(Json)
    .map_err(|e| match e {
        CheckError::Forbidden => ApiError::Forbidden(e.to_string()),
        CheckError::Busy => ApiError::Busy(e.to_string()),
        CheckError::Invalid => ApiError::BadRequest(e.to_string()),
    })
}

async fn put_view(
    State(state): State<HttpState>,
    Json(view): Json<SavedViewRow>,
) -> Result<impl IntoResponse, ApiError> {
    let kernel = Arc::clone(&state.kernel);
    let caller = state.default_caller.clone();
    let revision = tokio::task::spawn_blocking(move || kernel.put_saved_view(&caller, view))
        .await
        .map_err(|e| ApiError::Internal(format!("saved view mutation task failed: {e}")))??;
    Ok(Json(json!({ "revision": revision })))
}

async fn delete_view(
    State(state): State<HttpState>,
    Path(view_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let kernel = Arc::clone(&state.kernel);
    let caller = state.default_caller.clone();
    let revision = tokio::task::spawn_blocking(move || kernel.delete_saved_view(&caller, &view_id))
        .await
        .map_err(|e| ApiError::Internal(format!("saved view deletion task failed: {e}")))??;
    Ok(Json(json!({ "revision": revision })))
}

async fn replace_offers(
    State(state): State<HttpState>,
    Json(req): Json<ReplaceOffersRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let revision = state.kernel.replace_offers(&state.default_caller, req)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn replace_snapshot(
    State(state): State<HttpState>,
    Json(req): Json<koi_wire::ObservationRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let revision = state.kernel.replace_snapshot(&state.default_caller, req)?;
    Ok(Json(json!({ "revision": revision })))
}

#[derive(serde::Deserialize)]
struct CoverageRequest {
    writer: Option<String>,
    #[serde(flatten)]
    update: OwnerCoverageUpdate,
}

async fn set_owner_coverage(
    State(state): State<HttpState>,
    Json(req): Json<CoverageRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let revision = state.kernel.set_writer_coverage(
        &state.default_caller,
        req.update,
        req.writer.as_deref(),
    )?;
    Ok(Json(json!({ "revision": revision })))
}

async fn report_readiness(
    State(state): State<HttpState>,
    Json(req): Json<ReadinessReport>,
) -> Result<impl IntoResponse, ApiError> {
    let revision = state.kernel.report_readiness(&state.default_caller, req)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn report_readiness_batch(
    State(state): State<HttpState>,
    Json(req): Json<Vec<ReadinessReport>>,
) -> Result<impl IntoResponse, ApiError> {
    if req.len() > koi_wire::MAX_READINESS_BATCH_SIZE {
        return Err(ApiError::BadRequest(format!(
            "readiness batch size {} exceeds maximum {}",
            req.len(),
            koi_wire::MAX_READINESS_BATCH_SIZE
        )));
    }
    let revision = state
        .kernel
        .report_readiness_batch(&state.default_caller, req)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn rotate_identity(State(state): State<HttpState>) -> Result<Json<Value>, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        state.jwt_svid.rotate()?;
        Ok(Json(state.jwt_svid.jwks()?))
    })
    .await
}

#[derive(serde::Deserialize)]
struct RemoveDnsRecord {
    name: String,
    #[serde(alias = "type")]
    rtype: Option<String>,
}
async fn remove_dns_record(
    State(state): State<HttpState>,
    Json(req): Json<RemoveDnsRecord>,
) -> Result<Json<Value>, ApiError> {
    ensure_operator(&state)?;
    let zone = state
        .providers
        .dns_zone
        .ok_or_else(|| ApiError::Unavailable("DNS zone is not enabled on this listener".into()))?;
    ceremony(move || {
        let revision =
            zone.remove_operator_record(&req.name, req.rtype.as_deref().unwrap_or("A"))?;
        Ok(Json(json!({"revision":revision})))
    })
    .await
}

async fn put_dns_record(
    State(state): State<HttpState>,
    Json(spec): Json<DnsRecordSpec>,
) -> Result<impl IntoResponse, ApiError> {
    if state.default_caller.role() != Role::Operator {
        return Err(ApiError::Forbidden(
            "only an operator may modify durable DNS records".into(),
        ));
    }
    let zone =
        Arc::clone(state.providers.dns_zone.as_ref().ok_or_else(|| {
            ApiError::Unavailable("DNS zone is not enabled on this listener".into())
        })?);
    let revision = tokio::task::spawn_blocking(move || zone.put_operator_record(&spec))
        .await
        .map_err(|e| ApiError::Internal(format!("DNS mutation task failed: {e}")))??;
    Ok(Json(json!({ "revision": revision })))
}

async fn send_udp(
    State(state): State<HttpState>,
    Json(req): Json<UdpSendRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if state.default_caller.role() != Role::Operator {
        return Err(ApiError::Forbidden("caller lacks UDP send grant".into()));
    }
    let hub =
        state.providers.udp.as_ref().ok_or_else(|| {
            ApiError::Unavailable("UDP hub is not enabled on this listener".into())
        })?;

    let bind_ip: IpAddr = req
        .bind_addr
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid bind_addr `{}`", req.bind_addr)))?;
    let target: SocketAddr = req
        .target
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid target `{}`", req.target)))?;

    let sent = hub
        .send_b64(SocketAddr::new(bind_ip, req.port), target, &req.payload_b64)
        .await?;
    Ok(Json(json!({ "sent": sent })))
}

fn ensure_operator(state: &HttpState) -> Result<(), ApiError> {
    if state.default_caller.role() != Role::Operator {
        return Err(ApiError::Forbidden(
            "only a local operator may perform Certmesh ceremonies".into(),
        ));
    }
    Ok(())
}

async fn mcp_http(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if state.default_caller.role() == Role::PondReadOnly {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "MCP is not exposed on Pond", "code": "forbidden" })),
        )
            .into_response();
    }
    let requested_scope = headers
        .get("x-koi-scope")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let Some(agent_caller) = state.default_caller.narrow_for_mcp(requested_scope) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let pond = if matches!(
        state.default_caller.role(),
        Role::Operator | Role::AgentRead
    ) {
        state.providers.https_pond.as_deref()
    } else {
        None
    };
    match mcp::handle_with_routes(
        &state.kernel,
        &agent_caller,
        payload,
        pond,
        (state.default_caller.role() == Role::Operator).then_some(&state.providers),
    )
    .await
    {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

#[tokio::test]
async fn local_ceremony_work_runs_off_the_async_worker() {
    let worker = std::thread::current().id();
    let Ok(actual) = ceremony(|| Ok(std::thread::current().id())).await else {
        panic!("ceremony rejected")
    };
    assert_ne!(worker, actual);
}

#[tokio::test(start_paused = true)]
async fn daily_jwt_rotation_keeps_previous_verifier() {
    let credentials = Credentials::shared(&Kernel::new()).expect("credentials");
    let keys = &credentials.jwt_svid;
    let first = keys.active_jwk().expect("initial JWK");
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(86400)).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while keys.active_jwk().expect("active JWK") == first {
        assert!(std::time::Instant::now() < deadline, "rotation did not run");
        tokio::task::yield_now().await;
    }
    let jwks = keys.jwks().expect("overlap");
    assert!(jwks["keys"].as_array().expect("keys").contains(&first));
}
