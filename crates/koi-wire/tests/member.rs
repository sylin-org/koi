#![cfg(feature = "client")]
#![forbid(unsafe_code)]
use koi_wire::member::{MAX_LINE_BYTES, accept_on, dial_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[tokio::test]
async fn inbound_checks_both_identities_and_preserves_payload() {
    let caller = "a".repeat(64);
    let own = "b".repeat(64);
    let host = "api.home.internal";
    let line = format!("KOI/2 member {host} {caller} {own}\n");
    let (mut app, mut daemon) = duplex(2048);
    daemon
        .write_all(format!("{line}!").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        accept_on(&mut app, host, &own).await.expect("member"),
        caller
    );
    assert_eq!(app.read_u8().await.expect("payload"), b'!');
    let mut ack = vec![0; 6 + line.len()];
    daemon.read_exact(&mut ack).await.expect("ack");
    assert_eq!(ack, format!("READY {line}").as_bytes());
    for bad in [
        line.replace(&own, &caller),
        line.replace(&caller, &own),
        line.replace(host, "api.else.internal"),
        line.replace(&caller, "xyz"),
        "x".repeat(MAX_LINE_BYTES + 1),
    ] {
        let (mut app, mut daemon) = duplex(2048);
        daemon.write_all(bad.as_bytes()).await.expect("write");
        assert!(accept_on(&mut app, host, &own).await.is_err());
        drop(app);
        assert!(daemon.read_u8().await.is_err());
    }
}

#[tokio::test]
async fn custom_opener_requires_exact_ack() {
    let target = "c".repeat(64);
    for ack in [target.clone(), "d".repeat(64)] {
        let (mut daemon, app) = duplex(2048);
        daemon
            .write_all(format!("READY KOI/2 connect svc.host.internal {ack}\n").as_bytes())
            .await
            .expect("write");
        let result = dial_with("svc.host.internal", &target, || async { Ok(app) }).await;
        assert_eq!(result.is_ok(), ack == target);
    }
}

#[cfg(windows)]
#[tokio::test]
async fn pool_replenishes_and_authenticates_before_acknowledging() {
    use koi_wire::member::MemberListener;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut listener = MemberListener::bind_with("api", move || {
        let (client, server) = duplex(1024);
        tx.send(server).expect("enqueue");
        async { Ok(client) }
    })
    .expect("listener");
    let id = "a".repeat(64);
    let caller = "b".repeat(64);
    let host = "api.home.internal";
    for _ in 0..6 {
        let mut srv = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .expect("timeout")
            .expect("pipe");
        let expected = b"KOI/2 accept api\n";
        let mut sent = vec![0; expected.len()];
        srv.read_exact(&mut sent).await.expect("registration");
        assert_eq!(sent, expected);
        srv.write_all(format!("KOI/2 member {host} {caller} {id}\n").as_bytes())
            .await
            .expect("write");
        assert_eq!(listener.accept(host, &id).await.expect("caller").1, caller);
    }
}
