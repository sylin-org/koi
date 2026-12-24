mod boundary;
mod token;
use crate::kernel::persist::StateDir;
pub(crate) use token::read_local;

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
    render_apple_mobileconfig, render_qr_svg, render_recovery_card_svg,
};
use crate::surfaces::{mcp, ui};
use axum::extract::{Path, State};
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
}

fn listener_router(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    default_caller: CallerContext,
    shutdown: watch::Receiver<bool>,
    token: Option<token::Token>,
) -> Router {
    let state = HttpState {
        kernel,
        providers,
        default_caller,
        shutdown,
        token_required: token.is_some(),
    };
    Router::new()
        // Presentation (Night-Garden UI & Pond read-only view, including /koi/ui alias)
        .route("/", get(|| async { Redirect::temporary("/ui") }))
        .route("/ui", get(ui_page))
        .route("/koi", get(|| async { Redirect::temporary("/koi/ui") }))
        .route("/koi/ui", get(ui_page))
        .route("/assets/koi.png", get(mascot_png))
        // Core health, status, LinqR query/watch, explain, and activity
        .route("/healthz", get(healthz))
        .route("/v1/status", get(status))
        .route("/v1/lifecycle", get(lifecycle))
        .route("/v1/query", post(query))
        .route("/v1/watch", post(watch))
        .route("/v1/watch/ui", get(watch_ui))
        .route("/v1/views", put(put_view))
        .route("/v1/views/{view_id}", delete(delete_view))
        .route("/v1/explain/{target}", get(explain))
        .route("/v1/activity", get(activity))
        // Universal workload offers & readiness evidence
        .route("/v1/offers", put(replace_offers))
        .route("/v1/offers/coverage", put(set_owner_coverage))
        .route("/v1/evidence/readiness", post(report_readiness))
        .route("/v1/evidence/readiness/batch", post(report_readiness_batch))
        // Network providers (local DNS & shared UDP)
        .route("/v1/dns/records", put(put_dns_record))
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
        .route("/v1/certmesh/apple-profile", get(certmesh_apple_profile))
        .route("/v1/certmesh/onboarding-qr", get(certmesh_onboarding_qr))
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
            boundary::Boundary::new(addr, &state, token),
            boundary::guard,
        ))
        .with_state(state)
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
    if default_caller.role == Role::Operator && !addr.ip().is_loopback() {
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
    );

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
    let is_pond = state.default_caller.role != Role::Operator;
    let html = ui::render_with_auth(is_pond, state.token_required);
    let mut resp = Html(html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ui::ui_csp_header()),
    );
    resp
}

async fn mascot_png() -> Response {
    ([(header::CONTENT_TYPE, "image/png")], ui::KOI_MASCOT_PNG).into_response()
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn status(State(state): State<HttpState>) -> impl IntoResponse {
    Json(state.kernel.status())
}

/// One snapshot followed by at most one transition. No history, polling, or
/// dependency on the activity ring retaining a particular startup event.
async fn lifecycle(State(state): State<HttpState>) -> Result<impl IntoResponse, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden(
            "lifecycle requires a local registration endpoint".into(),
        ));
    }
    let instance_id = state.kernel.instance_id().to_owned();
    let mut shutdown = state.shutdown;
    let ready = (!*shutdown.borrow()).then(|| DaemonLifecycle::Ready {
        instance_id: instance_id.clone(),
    });
    let stopping = futures_util::stream::once(async move {
        let _ = shutdown.wait_for(|v| *v).await;
        DaemonLifecycle::Stopping { instance_id }
    });
    let events = futures_util::stream::iter(ready)
        .chain(stopping)
        .map(|event| Event::default().event("lifecycle").json_data(event));
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

async fn query(
    State(state): State<HttpState>,
    Json(req): Json<QueryRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let answer = state.kernel.ask(&state.default_caller, &req)?;
    Ok(Json(answer))
}

async fn watch(
    State(state): State<HttpState>,
    Json(req): Json<QueryRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let stream = state.kernel.watch(&state.default_caller, &req)?;
    let mut shutdown = state.shutdown.clone();
    let sse = stream
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|res| {
            let event = match res {
                Ok(answer) => {
                    let data = serde_json::to_string(&answer).unwrap_or_else(|_| "{}".into());
                    Event::default().event("answer").data(data)
                }
                Err(err) => {
                    let data = json!({ "error": err.to_string() }).to_string();
                    Event::default().event("error").data(data)
                }
            };
            Ok(event)
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}

/// Single multiplexed SSE stream for the Night-Garden UI & Pond view.
///
/// Using one SSE connection per browser tab prevents HTTP/1.1's 6-connection-per-origin
/// browser cap from starving images, `/v1/status`, and interactive button requests.
async fn watch_ui(
    State(state): State<HttpState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let sources: &[Source] = if state.default_caller.role == Role::PondReadOnly {
        &[Source::Services, Source::Endpoints, Source::MdnsRecords]
    } else {
        &[
            Source::Services,
            Source::Endpoints,
            Source::Offers,
            Source::MdnsRecords,
            Source::Machines,
            Source::Links,
            Source::Knocks,
            Source::Attention,
            Source::DnsRecords,
            Source::UdpBindings,
        ]
    };

    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(64);
    for &source in sources {
        let req = QueryRequest {
            source,
            output: QueryOutput::Rows,
            query: Default::default(),
        };
        let Ok(stream) = state.kernel.watch(&state.default_caller, &req) else {
            continue;
        };
        let tx = tx.clone();
        let mut shutdown = state.shutdown.clone();
        tokio::spawn(async move {
            let mut stream = std::pin::pin!(stream);
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => break,
                    _ = tx.closed() => break,
                    item = stream.next() => {
                        let Some(res) = item else { break; };
                        let Ok(answer) = res else { continue; };
                        let payload = json!({
                            "source": source.as_str(),
                            "answer": answer,
                        })
                        .to_string();
                        if tx.send(Event::default().event("table").data(payload)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Stream live `https_info` changes (TLS activation, machine-wide Web Root CA install,
    // split-DNS readiness, and network posture) directly to the Night-Garden UI.
    let role = state.default_caller.role;
    if let Some(https_pond) = state.providers.https_pond.clone() {
        let tx = tx.clone();
        let mut shutdown = state.shutdown.clone();
        let mut info_rx = https_pond.subscribe_info();
        tokio::spawn(async move {
            let initial = project_info(role, &info_rx.borrow_and_update());
            if let Ok(payload) = serde_json::to_string(&initial)
                && tx
                    .send(Event::default().event("https_info").data(payload))
                    .await
                    .is_err()
            {
                return;
            }
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => break,
                    _ = tx.closed() => break,
                    changed = info_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let snap = project_info(role, &info_rx.borrow_and_update());
                        let Ok(payload) = serde_json::to_string(&snap) else { continue; };
                        if tx.send(Event::default().event("https_info").data(payload)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Stream recent + live operational activity events on the same multiplexed connection.
    if role == Role::Operator {
        let tx = tx.clone();
        let mut shutdown = state.shutdown.clone();
        let kernel = Arc::clone(&state.kernel);
        tokio::spawn(async move {
            let initial = kernel.recent_activity();
            let init_payload = json!({ "events": initial }).to_string();
            if tx
                .send(Event::default().event("activity").data(init_payload))
                .await
                .is_err()
            {
                return;
            }
            let mut stream = kernel.subscribe_activity();
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|v| *v).await; } => break,
                    _ = tx.closed() => break,
                    item = stream.next() => {
                        let Some(ev) = item else { break; };
                        let Ok(payload) = serde_json::to_string(&ev) else { continue; };
                        if tx.send(Event::default().event("activity").data(payload)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    drop(tx);

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let ev = rx.recv().await?;
        Some((Ok(ev), rx))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn explain(State(state): State<HttpState>, Path(target): Path<String>) -> impl IntoResponse {
    Json(super::explain::explain(
        &state.kernel,
        &state.default_caller,
        state.providers.https_pond.as_deref(),
        &target,
    ))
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

async fn activity(State(state): State<HttpState>) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let stream = state.kernel.subscribe_activity();
    let mut shutdown = state.shutdown.clone();
    let sse = stream
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Ok::<_, Infallible>(Event::default().event("activity").data(data))
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}

async fn replace_offers(
    State(state): State<HttpState>,
    Json(req): Json<ReplaceOffersRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let revision = state.kernel.replace_offers(&state.default_caller, req)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn set_owner_coverage(
    State(state): State<HttpState>,
    Json(req): Json<OwnerCoverageUpdate>,
) -> Result<impl IntoResponse, ApiError> {
    let revision = state
        .kernel
        .set_owner_coverage(&state.default_caller, req)?;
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

async fn put_dns_record(
    State(state): State<HttpState>,
    Json(spec): Json<DnsRecordSpec>,
) -> Result<impl IntoResponse, ApiError> {
    if state.default_caller.role != Role::Operator {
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

async fn listen_udp(
    State(state): State<HttpState>,
    Json(req): Json<UdpListenRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden("caller lacks UDP receive grant".into()));
    }
    let hub =
        state.providers.udp.as_ref().ok_or_else(|| {
            ApiError::Unavailable("UDP hub is not enabled on this listener".into())
        })?;

    let ip: IpAddr = req
        .bind_addr
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid bind_addr `{}`", req.bind_addr)))?;
    let from_filter = match req.from.as_deref() {
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| ApiError::BadRequest(format!("invalid from IP `{raw}`")))?,
        ),
        None => None,
    };

    let sub = hub
        .listen(SocketAddr::new(ip, req.port), from_filter)
        .await?;
    let mut shutdown = state.shutdown.clone();
    let sse = sub
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Ok(Event::default().event("datagram").data(data))
        });
    Ok(Sse::new(sse).keep_alive(KeepAlive::default()))
}

async fn send_udp(
    State(state): State<HttpState>,
    Json(req): Json<UdpSendRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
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
    if state.default_caller.role != Role::Operator {
        return Err(ApiError::Forbidden(
            "only a local operator may perform Certmesh ceremonies".into(),
        ));
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct CreateSpace {
    #[serde(flatten)]
    request: FoundSpaceRequest,
    /// Caller attestation after the local spot check or saving the recovery card.
    #[serde(default)]
    recovery_sheet_verified: bool,
}

async fn ceremony<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let permit = PERMITS
        .try_acquire()
        .map_err(|_| ApiError::Unavailable("ceremony busy".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
}

async fn certmesh_create(
    State(state): State<HttpState>,
    Json(req): Json<CreateSpace>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.found_with_confirmation(
                req.request,
                req.recovery_sheet_verified,
            )?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.found_with_confirmation(
            req.request,
            req.recovery_sheet_verified,
        )?))
    })
    .await
}

async fn certmesh_invite(
    State(state): State<HttpState>,
    Json(req): Json<InviteRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.open_invite(req.keeper_hints)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.open_invite(req)?))
    })
    .await
}

async fn certmesh_join(
    State(state): State<HttpState>,
    Json(req): Json<JoinSpaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    if let Some(node) = &state.providers.certmesh_node {
        return Ok(Json(node.join_and_knock(req).await?));
    }

    ceremony(move || {
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.join_space(req)?))
    })
    .await
}

async fn certmesh_knock(
    State(state): State<HttpState>,
    Json(req): Json<JoinRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.receive_knock(req)?))
    })
    .await
}

async fn certmesh_admit(
    State(state): State<HttpState>,
    Json(req): Json<AdmitBatchRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.admit_batch(req)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.admit_batch(req)?))
    })
    .await
}

#[derive(serde::Deserialize)]
struct SyncPeerRequest {
    peer_addr: SocketAddr,
}

async fn certmesh_sync(
    State(state): State<HttpState>,
    Json(req): Json<SyncPeerRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh peer transport is not enabled".into())
        })?;
    let outcome = node.sync_with_peer(req.peer_addr).await?;
    Ok(Json(json!({ "outcome": format!("{outcome:?}") })))
}

async fn certmesh_web_root(State(state): State<HttpState>) -> Result<Response, ApiError> {
    // Public Web Root CA certificate PEM (no private key) — safe to download
    // from both the Operator UI and the read-only Pond so phones and browsers
    // can trust `<machine>.<suffix>` HTTPS endpoints.
    let node = state
        .providers
        .certmesh_node
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let pem = node
        .web_root_pem()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let suffix = node
        .space_summary()
        .map(|s| s.suffix)
        .unwrap_or_else(|| "internal".to_owned());
    let disp = format!("attachment; filename=\"koi-{suffix}.crt\"");
    let mut resp = ([(header::CONTENT_TYPE, "application/x-x509-ca-cert")], pem).into_response();
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

async fn certmesh_apple_profile(State(state): State<HttpState>) -> Result<Response, ApiError> {
    let node = state
        .providers
        .certmesh_node
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let space = node
        .space_summary()
        .ok_or_else(|| ApiError::Unavailable("no active Certmesh space".into()))?;
    let pem = node
        .web_root_pem()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let xml = render_apple_mobileconfig(&space.space_name, &space.suffix, &pem)
        .map_err(ApiError::BadRequest)?;
    let disp = format!("attachment; filename=\"koi-{}.mobileconfig\"", space.suffix);
    let mut resp = (
        [(header::CONTENT_TYPE, "application/x-apple-aspen-config")],
        xml,
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

async fn certmesh_onboarding_qr(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    let info = if let Some(https_pond) = &state.providers.https_pond {
        https_pond.info()
    } else {
        let mut fallback = HttpsInfoResponse::default();
        if let Some(node) = &state.providers.certmesh_node
            && let Some(space) = node.space_summary()
        {
            fallback.space_name = Some(space.space_name);
            fallback.suffix = Some(space.suffix);
            fallback.machine_name = Some(space.local_machine_name);
            fallback.web_root_available = space.has_web_root;
        }
        fallback
    };
    let payload = build_onboarding_qr(&info).map_err(ApiError::Unavailable)?;
    Ok(Json(payload))
}

// Allowlist fields so new diagnostics cannot accidentally cross the LAN boundary.
// Endpoint IDs can themselves contain the private socket address.
fn project_routes(role: Role, routes: &[super::https::IngressRouteRow]) -> Value {
    if role == Role::Operator {
        return json!(routes);
    }
    Value::Array(
        routes
            .iter()
            .filter(|r| !r.loopback_only)
            .map(|r| {
                json!({
                    "prefix": r.prefix, "fqdn": r.fqdn, "url": r.url, "source": r.source,
                    "loopback_only": false, "upstream": ""
                })
            })
            .collect(),
    )
}

fn project_info(role: Role, info: &HttpsInfoResponse) -> Value {
    if role == Role::Operator {
        return json!(info);
    }
    let mesh_routes: Vec<_> = info
        .mesh_routes
        .iter()
        .map(|r| {
            json!({
                "prefix":r.prefix, "machine":r.machine, "fqdn":r.fqdn, "url":r.url,
                "address":r.address, "port":r.port
            })
        })
        .collect();
    json!({
        "active": info.active, "space_name": info.space_name, "suffix": info.suffix,
        "machine_name": info.machine_name, "https_urls": info.https_urls,
        "routes": project_routes(role, &info.routes), "mesh_routes": mesh_routes,
        "lan_ip": info.lan_ip, "pond_port":info.pond_port, "web_root_url":info.web_root_url,
        "web_root_available":info.web_root_available, "web_revocation_available":info.web_revocation_available,
        "route_caller_verification":info.route_caller_verification
    })
}

async fn certmesh_https_info(State(state): State<HttpState>) -> Json<Value> {
    let role = state.default_caller.role;
    if let Some(https_pond) = &state.providers.https_pond {
        return Json(project_info(role, &https_pond.info()));
    }
    let mut info = HttpsInfoResponse::default();
    if let Some(node) = &state.providers.certmesh_node
        && let Some(space) = node.space_summary()
    {
        info.space_name = Some(space.space_name);
        info.suffix = Some(space.suffix);
        info.machine_name = Some(space.local_machine_name);
        info.web_root_available = space.has_web_root;
    }
    Json(project_info(role, &info))
}

async fn certmesh_eligible(State(state): State<HttpState>) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let eligible = match (&state.providers.https_pond, &state.providers.certmesh_node) {
        (Some(https), Some(node)) => https.eligible_machines(&state.kernel, node),
        _ => Vec::new(),
    };
    let incoming_invites = state
        .providers
        .certmesh_node
        .as_ref()
        .map(|n| n.incoming_invites())
        .unwrap_or_default();
    let https_info = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.info())
        .unwrap_or_default();
    Ok(Json(json!({
        "eligible": eligible,
        "incoming_invites": incoming_invites,
        "network_posture": https_info.network_posture,
        "onboarding_mode": https_info.onboarding_mode,
    })))
}

#[derive(serde::Deserialize)]
struct InviteFleetRequest {
    targets: Vec<SocketAddr>,
    #[serde(default)]
    keeper_hints: Vec<String>,
}

async fn certmesh_invite_fleet(
    State(state): State<HttpState>,
    Json(req): Json<InviteFleetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let report = node
        .invite_and_admit_fleet(req.targets, req.keeper_hints)
        .await?;
    Ok(Json(report))
}

#[derive(serde::Deserialize)]
struct IncomingInviteAction {
    offer_id: String,
}

async fn certmesh_accept_incoming_invite(
    State(state): State<HttpState>,
    Json(req): Json<IncomingInviteAction>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let res = node.accept_incoming_invite(&req.offer_id).await?;
    Ok(Json(res))
}

async fn certmesh_ignore_incoming_invite(
    State(state): State<HttpState>,
    Json(req): Json<IncomingInviteAction>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let removed = node.ignore_incoming_invite(&req.offer_id);
    Ok(Json(json!({ "removed": removed })))
}

async fn certmesh_governance(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(node.governance_status()))
    })
    .await
}

#[derive(serde::Deserialize)]
struct SetDutiesRequest {
    machine_key_id: String,
    keeper: bool,
}

async fn certmesh_set_duties(
    State(state): State<HttpState>,
    Json(req): Json<SetDutiesRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let res = node.set_member_keeper_duty(&req.machine_key_id, req.keeper)?;
        Ok(Json(res))
    })
    .await
}

#[derive(serde::Deserialize)]
struct DelegateOperatorRequest {
    machine_key_id: String,
    #[serde(default)]
    target_addr: Option<SocketAddr>,
}

async fn certmesh_delegate_operator(
    State(state): State<HttpState>,
    Json(req): Json<DelegateOperatorRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let res = node
        .delegate_operator(&req.machine_key_id, req.target_addr)
        .await?;
    Ok(Json(res))
}

#[derive(serde::Deserialize)]
struct ReclaimOperatorRequest {
    #[serde(default)]
    target_addr: Option<SocketAddr>,
}

async fn certmesh_reclaim_operator(
    State(state): State<HttpState>,
    Json(req): Json<ReclaimOperatorRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let res = node.reclaim_operator(req.target_addr).await?;
    Ok(Json(res))
}

#[derive(serde::Deserialize)]
struct RecoveryCardRequest {
    #[serde(default)]
    words: Option<Vec<String>>,
    #[serde(default)]
    passphrase: Option<String>,
    #[serde(default)]
    space_name: Option<String>,
    #[serde(default)]
    suffix: Option<String>,
}

async fn certmesh_recovery_card(
    State(state): State<HttpState>,
    Json(req): Json<RecoveryCardRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let sheet = crate::certmesh::service::founding_sheet(req.words, false)?;

        let words: Vec<String> = sheet.words().iter().map(|w| (*w).to_owned()).collect();
        let space_name = req
            .space_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "home".to_owned());
        let suffix = req
            .suffix
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "internal".to_owned());

        let passphrase = req.passphrase.map(zeroize::Zeroizing::new);
        let (token, encrypted) = match passphrase
            .as_ref()
            .map(|pass| pass.trim())
            .filter(|p| !p.is_empty())
        {
            Some(pass) => (
                zeroize::Zeroizing::new(
                    koi_roster::encode_encrypted_recovery_token(&sheet, pass)
                        .map_err(|e| ApiError::BadRequest(e.to_string()))?,
                ),
                true,
            ),
            None => (koi_roster::encode_plain_recovery_token(&sheet), false),
        };

        let qr_svg = render_qr_svg(&token).map_err(ApiError::BadRequest)?;
        let card_svg = render_recovery_card_svg(&space_name, &suffix, &token, encrypted)
            .map_err(ApiError::BadRequest)?;

        Ok(Json(json!({
            "words": words,
            "token": token,
            "encrypted": encrypted,
            "qr_svg": qr_svg,
            "card_svg": card_svg,
        })))
    })
    .await
}

async fn certmesh_recover(
    State(state): State<HttpState>,
    Json(req): Json<RecoverSpaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let res = node.recover_space(req)?;
        Ok(Json(res))
    })
    .await
}

async fn certmesh_trust_network(
    State(state): State<HttpState>,
    Json(_): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let https = state
            .providers
            .https_pond
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("HTTPS coordinator is not enabled".into()))?;
        let info = https.info();
        let Some(fp) = info.network_posture.fingerprint else {
            return Err(ApiError::BadRequest(
                "no gateway fingerprint detected on the current network".into(),
            ));
        };
        node.trust_network_fingerprint(fp.clone())?;
        https.poke();
        Ok(Json(json!({ "trusted_fingerprint": fp })))
    })
    .await
}

async fn list_routes(State(state): State<HttpState>) -> impl IntoResponse {
    let routes = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.routes())
        .unwrap_or_default();
    Json(json!({ "routes": project_routes(state.default_caller.role, &routes) }))
}

async fn put_route(
    State(state): State<HttpState>,
    Json(spec): Json<IngressRouteSpec>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let https_pond = Arc::clone(state.providers.https_pond.as_ref().ok_or_else(|| {
        ApiError::Unavailable("HTTPS SNI router is not enabled on this daemon".into())
    })?);
    let row = tokio::task::spawn_blocking(move || https_pond.put_route(spec))
        .await
        .map_err(|e| ApiError::Internal(format!("route mutation task failed: {e}")))??;
    Ok(Json(row))
}

async fn delete_route(
    State(state): State<HttpState>,
    Path(prefix): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let https_pond = Arc::clone(state.providers.https_pond.as_ref().ok_or_else(|| {
        ApiError::Unavailable("HTTPS SNI router is not enabled on this daemon".into())
    })?);
    let prefix_for_task = prefix.clone();
    let removed = tokio::task::spawn_blocking(move || https_pond.remove_route(&prefix_for_task))
        .await
        .map_err(|e| ApiError::Internal(format!("route mutation task failed: {e}")))??;
    Ok(Json(json!({ "removed": removed, "prefix": prefix })))
}

async fn certmesh_remove_preview(
    State(state): State<HttpState>,
    Path(key_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.preview_removal(&key_id)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.preview_removal(&key_id)?))
    })
    .await
}

async fn certmesh_remove(
    State(state): State<HttpState>,
    Json(req): Json<RemoveMemberRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.remove_member(req)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.remove_member(req)?))
    })
    .await
}

async fn certmesh_rename(
    State(state): State<HttpState>,
    Json(req): Json<RenameMemberRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            let res = node.rename_member(req)?;
            if let Some(https) = &state.providers.https_pond {
                https.poke();
            }
            return Ok(Json(res));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.rename_member(req)?))
    })
    .await
}

#[derive(serde::Deserialize)]
struct PendingRenameKeyPayload {
    machine_key_id: String,
}

async fn certmesh_approve_rename(
    State(state): State<HttpState>,
    Json(req): Json<PendingRenameKeyPayload>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let res = node.approve_pending_rename(&req.machine_key_id)?;
        if let Some(https) = &state.providers.https_pond {
            https.poke();
        }
        Ok(Json(res))
    })
    .await
}

async fn certmesh_dismiss_rename(
    State(state): State<HttpState>,
    Json(req): Json<PendingRenameKeyPayload>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let dismissed = node.dismiss_pending_rename(&req.machine_key_id);
        Ok(Json(json!({ "dismissed": dismissed })))
    })
    .await
}

async fn mcp_http(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if state.default_caller.role == Role::PondReadOnly {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "MCP is not exposed on Pond" })),
        )
            .into_response();
    }
    let requested_scope = headers
        .get("x-koi-scope")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    // Only allow narrowing an unscoped caller, never broadening an already scoped one.
    let network_scope = match (&state.default_caller.network_scope, requested_scope) {
        (Some(existing), _) => Some(existing.clone()),
        (None, Some(narrow)) => Some(narrow),
        (None, None) => None,
    };
    let agent_caller = CallerContext {
        principal: format!("mcp:{}", state.default_caller.principal),
        role: Role::AgentRead,
        network_scope,
        allowed_owner_prefix: None,
    };
    let pond = if matches!(state.default_caller.role, Role::Operator | Role::AgentRead) {
        state.providers.https_pond.as_deref()
    } else {
        None
    };
    match mcp::handle_with_routes(&state.kernel, &agent_caller, payload, pond) {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

enum ApiError {
    Kernel(KernelError),
    Dns(DnsError),
    Udp(UdpError),
    Certmesh(CertmeshError),
    Route(RouteError),
    Forbidden(String),
    BadRequest(String),
    Unavailable(String),
    Internal(String),
}

impl From<KernelError> for ApiError {
    fn from(value: KernelError) -> Self {
        Self::Kernel(value)
    }
}

impl From<DnsError> for ApiError {
    fn from(value: DnsError) -> Self {
        Self::Dns(value)
    }
}

impl From<UdpError> for ApiError {
    fn from(value: UdpError) -> Self {
        Self::Udp(value)
    }
}

impl From<CertmeshError> for ApiError {
    fn from(value: CertmeshError) -> Self {
        Self::Certmesh(value)
    }
}

impl From<RouteError> for ApiError {
    fn from(value: RouteError) -> Self {
        Self::Route(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Kernel(e) => {
                let code = match &e {
                    KernelError::Forbidden(_) | KernelError::Query(QueryError::Forbidden(_)) => {
                        StatusCode::FORBIDDEN
                    }
                    KernelError::Query(QueryError::Invalid(_)) => StatusCode::BAD_REQUEST,
                    KernelError::Query(QueryError::Eval(_)) | KernelError::Persist(_) => {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                };
                (code, e.to_string())
            }
            Self::Dns(e) => {
                let code = match &e {
                    DnsError::InvalidRecord(_) => StatusCode::BAD_REQUEST,
                    DnsError::Io(_) | DnsError::Persist(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Udp(e) => {
                let code = match &e {
                    UdpError::InvalidAddr(_) | UdpError::InvalidPayload(_) => {
                        StatusCode::BAD_REQUEST
                    }
                    UdpError::Capacity => StatusCode::TOO_MANY_REQUESTS,
                    UdpError::Closed => StatusCode::SERVICE_UNAVAILABLE,
                    UdpError::NotBound(_) => StatusCode::NOT_FOUND,
                    UdpError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Certmesh(e) => {
                let code = match &e {
                    CertmeshError::Invalid(_)
                    | CertmeshError::Join(_)
                    | CertmeshError::Words(_)
                    | CertmeshError::Roster(_) => StatusCode::BAD_REQUEST,
                    CertmeshError::NotFounded | CertmeshError::AlreadyInSpace => {
                        StatusCode::CONFLICT
                    }
                    CertmeshError::NoOperatorKey => StatusCode::FORBIDDEN,
                    CertmeshError::Crypto(_) | CertmeshError::Persist(_) => {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                };
                (code, e.to_string())
            }
            Self::Route(e) => {
                let code = match &e {
                    RouteError::Invalid(_) => StatusCode::BAD_REQUEST,
                    RouteError::Persist(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m),
            Self::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
        };
        (status, Json(json!({ "error": message }))).into_response()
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
