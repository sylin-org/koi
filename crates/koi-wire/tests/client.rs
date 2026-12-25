#![allow(clippy::unwrap_used)]
#![cfg(feature = "client")]
use futures_util::StreamExt;
use koi_wire::{ClientError, DaemonLifecycle, KoiClient};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::Duration,
};

async fn server(status: u16, chunks: Vec<Vec<u8>>, pause: bool) -> KoiClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0; 4096];
        assert_ne!(sock.read(&mut buf).await.unwrap(), 0);
        if status != 0 {
            sock.write_all(
                format!("HTTP/1.1 {status} Test\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            for chunk in chunks {
                let mut packet = format!("{:x}\r\n", chunk.len()).into_bytes();
                packet.extend_from_slice(&chunk);
                packet.extend_from_slice(b"\r\n");
                if sock.write_all(&packet).await.is_err() {
                    return;
                }
            }
        }
        if pause {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    });
    KoiClient::new(url)
}

#[tokio::test]
async fn split_codepoint_crlf_and_final_frame() {
    let body = "data: {\"state\":\"ready\",\"instance_id\":\"🌊\"}\r\n\r\ndata: {\"state\":\"stopping\",\"instance_id\":\"尾\"}";
    let chunks = body.as_bytes().chunks(1).map(<[u8]>::to_vec).collect();
    let client = server(200, chunks, false).await;
    let mut events = client.watch_lifecycle().await.unwrap();
    assert_eq!(
        events.next().await.unwrap().unwrap(),
        DaemonLifecycle::Ready {
            instance_id: "🌊".into()
        }
    );
    assert_eq!(
        events.next().await.unwrap().unwrap(),
        DaemonLifecycle::Stopping {
            instance_id: "尾".into()
        }
    );
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn oversized_success_and_error_are_rejected() {
    for status in [200, 500] {
        let client = server(status, vec![vec![b' '; 16 * 1024 * 1024 + 1]], false).await;
        let error = client.status().await.unwrap_err();
        assert!(matches!(error,ClientError::Transport(ref reason) if reason.contains("limit")));
    }
}

#[tokio::test]
async fn stalled_headers_body_and_stream_are_distinct() {
    let short = Duration::from_millis(150);
    for (status, expected) in [
        (0, "request timeout"),
        (200, "body timeout"),
        (500, "body timeout"),
    ] {
        let client = server(status, vec![], true)
            .await
            .with_timeouts(koi_wire::ClientTimeouts {
                request: short,
                body: short,
                ..Default::default()
            });
        assert!(matches!(client.status().await,Err(ClientError::Transport(msg)) if msg==expected));
    }
    let client = server(200, vec![], true)
        .await
        .with_timeouts(koi_wire::ClientTimeouts {
            body: Duration::from_millis(1),
            sse_idle: Some(short),
            ..Default::default()
        });
    let mut s = client.watch_lifecycle().await.unwrap();
    assert!(matches!(s.next().await,Some(Err(ClientError::Transport(e))) if e=="SSE idle timeout"));
    assert!(s.next().await.is_none());
}

#[tokio::test]
async fn sse_frame_limit_is_terminal_and_bad_utf8_is_not_replaced() {
    let client = server(
        200,
        vec![b"data: \xff\n\n".to_vec(), vec![b'a'; 4 * 1024 * 1024 + 1]],
        false,
    )
    .await;
    let mut s = client.watch_lifecycle().await.unwrap();
    assert!(matches!(s.next().await, Some(Err(ClientError::Decode(_)))));
    assert!(matches!(s.next().await,Some(Err(ClientError::Transport(e))) if e.contains("limit")));
    assert!(s.next().await.is_none());
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn https_requires_the_supplied_root_and_preserves_host_and_scope() {
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
    };
    let (pem, acceptor) = {
        let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let config = ServerConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
        )
        .unwrap();
        (
            identity.cert.pem(),
            TlsAcceptor::from(std::sync::Arc::new(config)),
        )
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(tcp).await.is_err());
        let (tcp, _) = listener.accept().await.unwrap();
        let mut sock = acceptor.accept(tcp).await.unwrap();
        let mut bytes = vec![0; 4096];
        let n = sock.read(&mut bytes).await.unwrap();
        let req = std::str::from_utf8(&bytes[..n]).unwrap().to_lowercase();
        assert!(req.starts_with("get /v1/mcp http/1.1"));
        assert!(req.contains(&format!("host: {addr}\r\n")));
        assert!(req.contains("x-koi-scope: demo\r\n"));
        assert!(req.contains("authorization: bearer sample\r\n"));
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        sock.shutdown().await.unwrap();
    });
    let client = KoiClient::new(format!("https://{addr}")).with_token("sample");
    assert!(client.clone().with_ca_pem(b"").is_err());
    assert!(client.status().await.is_err());
    let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    assert!(
        client
            .clone()
            .with_ca_pem(other.cert.pem().as_bytes())
            .unwrap()
            .status()
            .await
            .is_err()
    );
    let client = client.with_ca_pem(pem.as_bytes()).unwrap();
    assert_eq!(
        client
            .request_bytes("GET", "/v1/mcp", None, Some("demo"))
            .await
            .unwrap(),
        b"ok"
    );
    task.await.unwrap();
}
