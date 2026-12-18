//! Security regression test for hostile mDNS values in the retained JSON adapter.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt; // for `oneshot`

use koi_common::integration::MdnsDiscoverySnapshot;
use koi_common::status::StatusFeed;
use koi_common::types::ServiceRecord;
use koi_dashboard::browse_source::{BrowseError, BrowseHandle, BrowseSource, BrowserEvent};
use koi_dashboard::browser::{self, BrowserCache, BrowserState};
use koi_dashboard::meta_browse::LazyMetaBrowse;

/// Minimal `BrowseSource` for serving `/snapshot` (which never calls `browse`/`subscribe`
/// in anger; the worker that `touch()` spawns just parks).
struct StubSource {
    tx: tokio::sync::broadcast::Sender<BrowserEvent>,
    snapshots: StatusFeed<MdnsDiscoverySnapshot>,
}

impl BrowseSource for StubSource {
    fn browse(
        &self,
        _service_type: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BrowseHandle, BrowseError>> + Send + '_>,
    > {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Box::pin(async move { Ok(BrowseHandle::new(rx)) })
    }

    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<BrowserEvent> {
        self.tx.subscribe()
    }

    fn snapshot(&self) -> Arc<MdnsDiscoverySnapshot> {
        self.snapshots.current()
    }

    fn watch_snapshot(&self) -> tokio::sync::watch::Receiver<Arc<MdnsDiscoverySnapshot>> {
        self.snapshots.subscribe()
    }
}

fn resolved(name: &str, txt: HashMap<String, String>) -> ServiceRecord {
    ServiceRecord {
        name: name.to_string(),
        service_type: "_http._tcp".to_string(),
        host: Some("evil.local".to_string()),
        ip: Some("10.0.0.66".to_string()),
        addresses: Vec::new(),
        port: Some(8080),
        txt,
    }
}

#[tokio::test]
async fn snapshot_serves_hostile_names_as_inert_json() {
    let (tx, _) = tokio::sync::broadcast::channel(16);
    let cache = BrowserCache::new();

    // Seed the cache with LAN-attacker-controlled hostile data.
    let img = r#""><img src=x onerror=alert(1)>"#;
    let handler = r#"" onmouseover="alert(1)"#;
    let mut js_txt = HashMap::new();
    js_txt.insert("url".to_string(), "javascript:alert(1)".to_string());

    let discovery = MdnsDiscoverySnapshot {
        revision: 1,
        service_types: vec!["_http._tcp.local.".to_string()],
        records: vec![resolved(img, HashMap::new()), resolved(handler, js_txt)],
        sources: Vec::new(),
        observations: Vec::new(),
    };
    cache.reconcile(&discovery).await;
    let source: Arc<dyn BrowseSource> = Arc::new(StubSource {
        tx,
        snapshots: StatusFeed::new(discovery),
    });

    let cancel = tokio_util::sync::CancellationToken::new();
    let meta = LazyMetaBrowse::new(source.clone(), cache.clone(), cancel.clone());
    let state = BrowserState::new(source, cache, meta, cancel);

    let app = browser::routes(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/snapshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("application/json"),
        "snapshot must be JSON (a browser never renders it as HTML), got {ct}"
    );

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("snapshot is valid JSON");

    // The hostile names round-trip as JSON string values — serde escapes them as JSON,
    // never as live HTML. (The client-side render is hardened structurally; the asset
    // guards above lock that in.)
    let blob = json.to_string();
    assert!(
        blob.contains("onerror=alert(1)"),
        "hostile name present as data"
    );
    assert!(blob.contains("onmouseover"), "hostile name present as data");
    // The javascript: url is carried as inert TXT data; the client drops it at render.
    assert!(blob.contains("javascript:alert(1)"));
}
