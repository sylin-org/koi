#![cfg(feature = "client")]
#![forbid(unsafe_code)]
use koi_wire::{KoiClient, OfferSession, OfferSpec, ReadinessReport};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::oneshot,
    time::{Duration, timeout},
};

async fn request(server: &TcpListener, expected: &str, response: &str) -> Value {
    let (mut socket, _) = server.accept().await.expect("connection");
    let mut req = BufReader::new(&mut socket);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(req.read_line(&mut headers).await.expect("line") > 0);
    }
    assert!(headers.starts_with(expected), "{headers}");
    let len = headers
        .to_ascii_lowercase()
        .lines()
        .find_map(|s| {
            s.strip_prefix("content-length: ")
                .and_then(|n| n.parse().ok())
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    req.read_exact(&mut body).await.expect("body");
    let message = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len()
    );
    socket
        .write_all(message.as_bytes())
        .await
        .expect("response");
    if len == 0 {
        Value::Null
    } else {
        serde_json::from_slice(&body).expect("json")
    }
}

async fn ready(server: &TcpListener, id: &str) -> tokio::net::TcpStream {
    let (mut socket, _) = server.accept().await.expect("connection");
    let mut headers = String::new();
    let mut req = BufReader::new(&mut socket);
    while !headers.ends_with("\r\n\r\n") {
        assert!(req.read_line(&mut headers).await.expect("line") > 0);
    }
    assert!(headers.starts_with("GET /v1/lifecycle"));
    let data = json!({"state":"ready","instance_id":id});
    let msg = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {data}\n\n"
    );
    socket.write_all(msg.as_bytes()).await.expect("ready");
    socket
}

fn snapshot() -> (Vec<OfferSpec>, Vec<ReadinessReport>) {
    let offer = serde_json::from_value(json!({
        "stable_id":"api","service_name":"api","generation":"1",
        "kind":"_http._tcp","host":"node","address":"127.0.0.1",
        "port":8123,"locality":"loopback","network_scope":"lan"
    }))
    .expect("offer");
    let report = serde_json::from_value(json!({
        "endpoint_id":koi_wire::endpoint_id_for("api","api","127.0.0.1",8123),"generation":"1","observer":"app",
        "kind":"http","ok":true,"detail":"ok","ttl_ms":10000
    }))
    .expect("report");
    (vec![offer], vec![report])
}

#[tokio::test]
async fn restart_republishes_same_snapshot_and_shutdown_withdraws() {
    let server = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let client = KoiClient::new(format!("http://{}", server.local_addr().expect("addr")));
    let session = OfferSession::new(client, "api").with_heartbeat(Duration::from_millis(100));
    let (tx, rx) = oneshot::channel();
    let daemon = async {
        let reply = r#"{"revision":1}"#;
        let mut writer = None;
        for id in ["first", "first", "second"] {
            let stream = ready(&server, id).await;
            for _ in 0..2 {
                let published = request(&server, "PUT /v1/offers/observation", reply).await;
                assert_eq!(published["owner"], "api");
                assert_eq!(published["offers"][0]["generation"], "1");
                assert_eq!(published["offers"][0]["lifetime"], "lease");
                assert_eq!(published["reports"][0]["ok"], true);
                assert_eq!(
                    writer.get_or_insert(published["writer"].clone()),
                    &published["writer"]
                );
            }
            drop(stream);
        }
        tx.send(()).expect("shutdown");
        assert_eq!(
            request(&server, "PUT /v1/offers/observation", reply).await["offers"],
            json!([])
        );
    };
    let exercise = async {
        let (_, result) = tokio::join!(
            daemon,
            session.run_until(snapshot, async {
                let _ = rx.await;
            })
        );
        result.expect("withdraw");
    };
    timeout(Duration::from_secs(8), exercise)
        .await
        .expect("deadline");
}
