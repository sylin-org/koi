//! Typed operator catalog snapshot and coalescing subscription.

use std::convert::Infallible;
use std::sync::Arc;

use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::Json;
use axum::routing::get;
use axum::{Extension, Router};
use futures_util::StreamExt;
use koi_compose::catalog::ServiceCatalogRuntime;
use tokio_util::sync::CancellationToken;

pub fn routes(catalog: Arc<ServiceCatalogRuntime>, cancel: CancellationToken) -> Router {
    Router::new()
        .route(crate::http::paths::CATALOG, get(snapshot))
        .route(crate::http::paths::CATALOG_EVENTS, get(events))
        .layer(Extension(cancel))
        .with_state(catalog)
}

#[utoipa::path(get, path = "/v1/catalog", tag = "catalog",
    responses((status = 200, body = koi_common::service::CatalogSnapshot)))]
pub(crate) async fn snapshot(
    axum::extract::State(catalog): axum::extract::State<Arc<ServiceCatalogRuntime>>,
) -> Json<Arc<koi_common::service::CatalogSnapshot>> {
    Json(catalog.status())
}

#[utoipa::path(get, path = "/v1/catalog/events", tag = "catalog",
    responses((status = 200, description = "Catalog snapshot SSE stream")))]
pub(crate) async fn events(
    Extension(cancel): Extension<CancellationToken>,
    axum::extract::State(catalog): axum::extract::State<Arc<ServiceCatalogRuntime>>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let mut snapshots = catalog.watch_status();
    let stream = async_stream::stream! {
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            let id = format!("{}:{}", snapshot.epoch, snapshot.revision);
            match Event::default().event("catalog").id(id).json_data(snapshot.as_ref()) {
                Ok(event) => yield Ok(event),
                Err(error) => {
                    tracing::error!(%error, "catalog SSE serialization failed");
                    break;
                }
            }
            if snapshots.changed().await.is_err() {
                break;
            }
        }
    };
    // Graceful HTTP shutdown waits for open responses. The catalog owner
    // outlives the listener, so waiting for watch closure would deadlock.
    Sse::new(stream.take_until(cancel.cancelled_owned())).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn discovery_availability_is_an_optional_documented_wire_field() {
        let api = serde_json::to_value(crate::http::build_openapi()).unwrap();
        let schemas = &api["components"]["schemas"];
        let catalog = &schemas["CatalogSnapshot"];
        assert!(catalog["properties"]["discovery"].is_object());
        assert!(!catalog["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "discovery"));
        assert_eq!(
            schemas["DiscoveryAvailability"]["enum"],
            serde_json::json!(["unknown", "available", "partial", "unavailable"])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unrelated_product_updates_send_no_catalog_payloads() {
        use futures_util::FutureExt;
        use std::time::Duration;

        let cores = koi_compose::cores::Cores::default();
        let cancel = CancellationToken::new();
        let response = routes(cores.system_status.catalog(), cancel.clone())
            .oneshot(
                Request::get("/v1/catalog/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut stream = response.into_body().into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        assert!(std::str::from_utf8(&first)
            .unwrap()
            .contains("event: catalog"));
        for second in 1..=21 {
            cores.publish_composition_status(koi_compose::status::CapabilityReport::available(
                "ipc",
                format!("activity {second}"),
                true,
            ));
            tokio::time::advance(Duration::from_secs(1)).await;
            if let Some(frame) = stream.next().now_or_never() {
                let bytes = frame.unwrap().unwrap();
                assert!(
                    bytes.starts_with(b":"),
                    "only SSE keepalive comments may be sent"
                );
            }
        }
        cancel.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn snapshot_is_the_catalogs_typed_current_value() {
        let catalog = Arc::new(ServiceCatalogRuntime::default());
        let expected = catalog.status();
        let response = routes(catalog, CancellationToken::new())
            .oneshot(Request::get("/v1/catalog").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let actual: koi_common::service::CatalogSnapshot = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, *expected);
    }
}
