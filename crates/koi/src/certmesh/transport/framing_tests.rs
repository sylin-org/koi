use super::*;

#[tokio::test(start_paused = true)]
async fn cancellation_preserves_partial_prefix_and_body_across_ticks() {
    let mut reader = FrameReader::new(MAX_PROOF_BYTES);
    let (mut sender, mut receiver) = tokio::io::duplex(16);
    let payload = serde_json::to_vec(&WireFrame::LinkSummary {
        epoch: 5,
        number: 14,
        roster_hash: "ab".repeat(32),
    })
    .unwrap();
    let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(&payload);
    let mut keepalive = tokio::time::interval(LINK_KEEPALIVE_INTERVAL);
    keepalive.tick().await;
    for byte in &bytes[..bytes.len() - 1] {
        sender.write_all(&[*byte]).await.unwrap();
        tokio::time::advance(LINK_KEEPALIVE_INTERVAL).await;
        tokio::select! {
            biased;
            result=reader.next(&mut receiver)=>panic!("premature frame: {result:?}"),
            _=keepalive.tick()=>{}
        }
    }
    sender.write_all(&bytes[bytes.len() - 1..]).await.unwrap();
    drop(sender);
    assert!(
        matches!(reader.next(&mut receiver).await.unwrap(),WireFrame::LinkSummary{epoch:5,number:14,roster_hash} if roster_hash=="ab".repeat(32))
    );
    assert!(reader.next(&mut receiver).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn accept_errors_back_off() {
    let started = tokio::time::Instant::now();
    accept_backoff().await;
    assert!(started.elapsed() >= Duration::from_millis(50));
}

#[test]
fn debug_hides_frame_and_ceremony_secrets() {
    let secret = "secret_value_123";
    let mut bundle = WebRootBundle::generate("fixture", "test.internal").unwrap();
    let mut authority = web::issue_machine_authority(&bundle, "host", 30).unwrap();
    authority.key_pem = secret.into();
    bundle.suffix_ca_key_pem = secret.into();
    let frames = [
        WireFrame::OperatorTransfer {
            operator_key_pkcs8_b64: secret.to_owned().into(),
            web_root: Some(bundle.clone()),
        },
        WireFrame::OperatorReclaimReply {
            accepted: true,
            challenge: [1; 32],
            operator_key_pkcs8_b64: Some(secret.to_owned().into()),
            web_root: None,
            reason: None,
        },
        WireFrame::KeeperWebRoot { bundle },
        WireFrame::MachineWebCert {
            root_cert_pem: String::new(),
            authority,
        },
        WireFrame::InviteOffer {
            join_string: secret.to_owned().into(),
            space_name: String::new(),
            suffix: String::new(),
            keeper_name: String::new(),
        },
    ];
    for frame in frames {
        let debug = format!("{frame:?}");
        assert!(!debug.contains(secret));
        assert!(debug.contains("[REDACTED]"));
        assert!(serde_json::to_string(&frame).unwrap().contains(secret));
    }
    let req = crate::certmesh::RecoverSpaceRequest {
        recovery_input: secret.into(),
        passphrase: Some(secret.into()),
        restore_removed_keys: vec![],
    };
    assert!(!format!("{req:?}").contains(secret));
    let reply = OperatorReclaimOutcome {
        accepted: true,
        operator_key_pkcs8_b64: Some(secret.to_owned().into()),
        web_root: None,
        reason: None,
    };
    assert!(!format!("{reply:?}").contains(secret));
}
