use crate::kernel::grant::{CallerContext, Role};
use crate::kernel::query::QueryError;
use crate::kernel::{Kernel, KernelError};
use crate::network::dns::{DnsError, DnsZone};
use crate::network::udp::{UdpError, UdpHub};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use koi_wire::{
    DnsRecordSpec, OwnerCoverageUpdate, QueryRequest, ReadinessReport, ReplaceOffersRequest,
    UdpListenRequest, UdpSendRequest,
};
use serde_json::json;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Optional network provider handles exposed through the HTTP/SSE surface.
#[derive(Clone, Default)]
pub struct HttpProviders {
    pub dns_zone: Option<Arc<DnsZone>>,
    pub udp: Option<Arc<UdpHub>>,
}

#[derive(Clone)]
pub struct HttpState {
    pub kernel: Arc<Kernel>,
    pub providers: HttpProviders,
    pub default_caller: CallerContext,
    pub shutdown: watch::Receiver<bool>,
}

/// Handle to a bound, live HTTP/SSE listener with graceful shutdown.
pub struct BoundServer {
    pub addr: SocketAddr,
    shutdown: Option<watch::Sender<bool>>,
    join: tokio::task::JoinHandle<()>,
}

impl BoundServer {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        let _ = self.join.await;
    }
}

/// Builds the versioned HTTP/SSE router for a given default `CallerContext`.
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
    let state = HttpState {
        kernel,
        providers,
        default_caller,
        shutdown,
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/status", get(status))
        .route("/v1/query", post(query))
        .route("/v1/watch", post(watch))
        .route("/v1/explain/{target}", get(explain))
        .route("/v1/activity", get(activity))
        .route("/v1/offers", put(replace_offers))
        .route("/v1/offers/coverage", put(set_owner_coverage))
        .route("/v1/evidence/readiness", post(report_readiness))
        .route("/v1/dns/records", put(put_dns_record))
        .route("/v1/udp/listen", post(listen_udp))
        .route("/v1/udp/send", post(send_udp))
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
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    let (tx, rx) = watch::channel(false);
    let app = router(kernel, providers, default_caller, rx.clone());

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

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn status(State(state): State<HttpState>) -> impl IntoResponse {
    Json(state.kernel.status())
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

async fn explain(
    State(state): State<HttpState>,
    Path(target): Path<String>,
) -> impl IntoResponse {
    Json(state.kernel.explain(&state.default_caller, &target))
}

async fn activity(
    State(state): State<HttpState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = state.kernel.subscribe_activity();
    let mut shutdown = state.shutdown.clone();
    let sse = stream
        .take_until(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Ok(Event::default().event("activity").data(data))
        });
    Sse::new(sse).keep_alive(KeepAlive::default())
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

async fn put_dns_record(
    State(state): State<HttpState>,
    Json(spec): Json<DnsRecordSpec>,
) -> Result<impl IntoResponse, ApiError> {
    if state.default_caller.role != Role::Operator {
        return Err(ApiError::Forbidden(
            "only an operator may modify durable DNS records".into(),
        ));
    }
    let zone = state
        .providers
        .dns_zone
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("DNS zone is not enabled on this listener".into()))?;
    let revision = zone.put_operator_record(&spec)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn listen_udp(
    State(state): State<HttpState>,
    Json(req): Json<UdpListenRequest>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden(
            "caller lacks UDP receive grant".into(),
        ));
    }
    let hub = state
        .providers
        .udp
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("UDP hub is not enabled on this listener".into()))?;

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

    let sub = hub.listen(SocketAddr::new(ip, req.port), from_filter).await?;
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
    let hub = state
        .providers
        .udp
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("UDP hub is not enabled on this listener".into()))?;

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

enum ApiError {
    Kernel(KernelError),
    Dns(DnsError),
    Udp(UdpError),
    Forbidden(String),
    BadRequest(String),
    Unavailable(String),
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

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Kernel(e) => {
                let code = match &e {
                    KernelError::Forbidden(_) | KernelError::Query(QueryError::Forbidden(_)) => {
                        StatusCode::FORBIDDEN
                    }
                    KernelError::Query(QueryError::Invalid(_)) => StatusCode::BAD_REQUEST,
                    KernelError::Query(QueryError::Eval(_)) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Dns(e) => {
                let code = match &e {
                    DnsError::InvalidRecord(_) => StatusCode::BAD_REQUEST,
                    DnsError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Udp(e) => {
                let code = match &e {
                    UdpError::InvalidAddr(_) | UdpError::InvalidPayload(_) => {
                        StatusCode::BAD_REQUEST
                    }
                    UdpError::NotBound(_) => StatusCode::NOT_FOUND,
                    UdpError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (code, e.to_string())
            }
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m),
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}
