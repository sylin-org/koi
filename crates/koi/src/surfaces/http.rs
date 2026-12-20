use crate::kernel::grant::CallerContext;
use crate::kernel::query::QueryError;
use crate::kernel::{Kernel, KernelError};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use koi_wire::{OwnerCoverageUpdate, QueryRequest, ReadinessReport, ReplaceOffersRequest};
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Clone)]
pub struct HttpState {
    pub kernel: Arc<Kernel>,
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
    default_caller: CallerContext,
    shutdown: watch::Receiver<bool>,
) -> Router {
    let state = HttpState {
        kernel,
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
        .with_state(state)
}

/// Binds the TCP listener before returning so readiness is established before
/// any caller or supervisor sees the address.
pub async fn bind_and_serve(
    addr: SocketAddr,
    kernel: Arc<Kernel>,
    default_caller: CallerContext,
) -> std::io::Result<BoundServer> {
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    let (tx, rx) = watch::channel(false);
    let app = router(kernel, default_caller, rx.clone());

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

struct ApiError(KernelError);

impl From<KernelError> for ApiError {
    fn from(value: KernelError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            KernelError::Forbidden(_) | KernelError::Query(QueryError::Forbidden(_)) => {
                StatusCode::FORBIDDEN
            }
            KernelError::Query(QueryError::Invalid(_)) => StatusCode::BAD_REQUEST,
            KernelError::Query(QueryError::Eval(_)) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(json!({ "error": self.0.to_string() }))).into_response()
    }
}
