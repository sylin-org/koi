//! A stalled evidence request must not make shutdown wait for the HTTP deadline.
#![allow(clippy::unwrap_used)]

use axum::{
    Json, Router,
    http::HeaderMap,
    routing::{get, post, put},
};
use koi_k8s::{K8sBridge, K8sBridgeConfig};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
};

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn isolated_bearers_rotation_dynamic_ttl_and_shutdown_mid_query() {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "read-1\n").unwrap();
    let path = token.clone();
    let k8s=serve(Router::new().route("/api/v1/services",get(move |h:HeaderMap| async move{
        assert_eq!(h["authorization"],"Bearer read-1");
        std::fs::write(path,"read-2\n").unwrap();
        Json(json!({"items":[{"metadata":{"name":"test","annotations":{"koi.sylin.org/announce":"true"}},"spec":{"clusterIP":"192.0.2.2","ports":[{"port":8080}]}}]}))
    })).route("/apis/discovery.k8s.io/v1/endpointslices",get(|h:HeaderMap|async move{
        assert_eq!(h["authorization"],"Bearer read-2");
        Json(json!({"items":[]}))
    }))).await;
    let (tx, mut rx) = mpsc::channel(4);
    let batch = tx.clone();
    let koi = serve(
        Router::new()
            .route(
                "/v1/offers",
                put(move |h: HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(h["authorization"], "Bearer operator-test");
                    assert_eq!(body["owner"], "k8s:fixture");
                    tx.send(body["offers"].as_array().unwrap().len() as u64)
                        .await
                        .unwrap();
                    Json(json!({"revision":1}))
                }),
            )
            .route(
                "/v1/evidence/readiness/batch",
                post(move |h: HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(h["authorization"], "Bearer operator-test");
                    batch
                        .send(body[0]["ttl_ms"].as_u64().unwrap())
                        .await
                        .unwrap();
                    std::future::pending::<()>().await
                }),
            ),
    )
    .await;

    let bridge = K8sBridge::new(K8sBridgeConfig {
        k8s_api_url: k8s,
        koi_url: koi,
        cluster_name: "fixture".into(),
        namespace: None,
        bearer_token: None,
        poll_interval: Duration::from_secs(32),
    })
    .with_koi_token("operator-test".into())
    .with_token_file(token);
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(bridge.run_loop(shutdown));
    tokio::time::timeout(Duration::from_secs(4), async {
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(rx.recv().await, Some(96000));
        stop.send(true).unwrap();
        assert_eq!(rx.recv().await, Some(0));
        task.await.unwrap();
    })
    .await
    .expect("reconcile was not cancelled");
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_cancels_the_binary_and_withdraws() {
    use std::process::{Child, Command};
    struct Fixture(Child);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let (tx, mut rx) = mpsc::channel(2);
    let started = tx.clone();
    let server = serve(
        Router::new()
            .route(
                "/api/v1/services",
                get(move || async move {
                    started.send("started").await.unwrap();
                    std::future::pending::<()>().await
                }),
            )
            .route(
                "/v1/offers",
                put(move |h: HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(h["authorization"], "Bearer test-only");
                    assert_eq!(body["offers"], json!([]));
                    tx.send("withdrawn").await.unwrap();
                    Json(json!({"revision":1}))
                }),
            ),
    )
    .await;
    let mut child = Fixture(
        Command::new(env!("CARGO_BIN_EXE_koi-k8s"))
            .env_clear()
            .env("KOI_TOKEN", "test-only")
            .args(["--koi-url", &server, "--k8s-url", &server])
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(rx.recv().await, Some("started"));
        assert!(
            Command::new("kill")
                .args(["-TERM", &child.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(rx.recv().await, Some("withdrawn"));
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
