use super::*;
use crate::certmesh::{
    AdmitBatchRequest, FoundSpaceRequest, JoinSpaceRequest, RemoveMemberRequest,
};
use crate::kernel::Kernel;
use koi_roster::RosterMode;

fn scope() -> Scope {
    Scope {
        service: "demo".into(),
        purpose: "query".into(),
    }
}
fn request(audience: Vec<MachineKeyId>) -> SendRequest {
    SendRequest {
        scope: scope(),
        audience,
        correlation: "test-query-1".into(),
        ttl_ms: 60_000,
        payload: B64.encode([0, 1, 0xff, 0x80]),
    }
}
fn receive(packet: Signed<Packet>) -> OpenRequest {
    OpenRequest {
        scope: scope(),
        packet,
        expected_sender: None,
        expected_correlation: Some("test-query-1".into()),
        expected_audience: None,
    }
}
fn forward(packet: &Signed<Packet>) -> Signed<Packet> {
    serde_json::from_slice(&serde_json::to_vec(packet).unwrap()).unwrap()
}
fn node(name: &str) -> Arc<CertmeshNode> {
    CertmeshNode::start("127.0.0.1:0".parse().unwrap(), name, Kernel::new(), None).unwrap()
}

#[tokio::test]
async fn gossip_preserves_origin_group_confidentiality_and_reply_scope() {
    let a = node("sender");
    let relay = node("relay");
    let b = node("blue");
    let c = node("green");
    assert!(a.recipient_key(scope(), a.message_now()).is_err());
    a.found_space(FoundSpaceRequest {
        name: "Transport".into(),
        suffix: "test.internal".into(),
        mode: RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    for target in [&b, &c, &relay] {
        let invite = a.open_invite(vec![]).unwrap();
        let pending = target
            .join_and_knock(JoinSpaceRequest {
                join_string: invite.join_string,
                machine_name: None,
                address_hint: None,
            })
            .await
            .unwrap();
        a.admit_batch(AdmitBatchRequest {
            request_ids: vec![pending.request.request_id],
        })
        .unwrap();
        target.sync_with_peer(a.peer_addr()).await.unwrap();
    }
    for target in [&b, &c, &relay] {
        target.sync_with_peer(a.peer_addr()).await.unwrap();
    }
    let now = a.message_now();
    let group = vec![b.local_key_id(), c.local_key_id()];
    let clear = a
        .sign_message(
            request(vec![
                relay.local_key_id(),
                b.local_key_id(),
                c.local_key_id(),
            ]),
            now,
        )
        .unwrap();
    for n in [&relay, &b, &c] {
        let verified = n
            .open_message(receive(forward(&clear)), Protection::Signed, now)
            .unwrap();
        assert_eq!(verified.header.origin.sender, a.local_key_id());
        assert_eq!(verified.header.id, clear.body.header.id);
        assert_eq!(verified.payload, request(group.clone()).payload);
    }
    let blue = b.recipient_key(scope(), now).unwrap();
    let green = c.recipient_key(scope(), now).unwrap();
    let seal = |keys| {
        a.encrypt_message(
            EncryptRequest {
                message: request(group.clone()),
                recipients: keys,
            },
            now,
        )
    };
    assert!(seal(vec![]).is_err());
    assert!(seal(vec![blue.clone(), blue.clone()]).is_err());
    let mut forged = green.clone();
    forged.body.public_key = blue.body.public_key.clone();
    assert!(seal(vec![blue.clone(), forged]).is_err());
    let confidential = seal(vec![green.clone(), blue.clone()]).unwrap();
    assert_ne!(confidential.body.data, request(group.clone()).payload);
    assert!(
        relay
            .open_message(
                receive(forward(&confidential)),
                Protection::Confidential,
                now
            )
            .is_err()
    );
    for n in [&b, &c] {
        let mut req = receive(forward(&forward(&confidential)));
        req.expected_sender = Some(a.local_key_id());
        req.expected_audience = Some(group.clone());
        let v = n.open_message(req, Protection::Confidential, now).unwrap();
        assert_eq!(v.header.origin.sender, a.local_key_id());
        assert_eq!(v.payload, request(group.clone()).payload);
        assert_eq!(v.header.id, confidential.body.header.id);
    }
    let reply = b
        .encrypt_message(
            EncryptRequest {
                message: request(vec![a.local_key_id()]),
                recipients: vec![a.recipient_key(scope(), now).unwrap()],
            },
            now,
        )
        .unwrap();
    assert!(
        c.open_message(receive(forward(&reply)), Protection::Confidential, now)
            .is_err()
    );
    let v = a
        .open_message(receive(forward(&reply)), Protection::Confidential, now)
        .unwrap();
    assert_eq!(v.header.origin.sender, b.local_key_id());
    assert_ne!(v.header.id, confidential.body.header.id);
    assert_eq!(v.header.correlation, confidential.body.header.correlation);

    assert!(
        b.open_message(receive(clear.clone()), Protection::Confidential, now)
            .is_err()
    );
    assert!(
        b.open_message(receive(confidential.clone()), Protection::Signed, now)
            .is_err()
    );
    assert!(
        b.open_message(receive(clear.clone()), Protection::Signed, now + 60_000)
            .is_err()
    );
    let mut invalid = receive(clear.clone());
    invalid.scope.purpose = "other".into();
    assert!(b.open_message(invalid, Protection::Signed, now).is_err());
    let mut invalid = receive(clear.clone());
    invalid.expected_correlation = Some("different".into());
    assert!(b.open_message(invalid, Protection::Signed, now).is_err());
    let mut invalid = receive(clear.clone());
    invalid.expected_sender = Some(relay.local_key_id());
    assert!(b.open_message(invalid, Protection::Signed, now).is_err());
    let mut invalid = receive(clear.clone());
    invalid.expected_audience = Some(group.clone());
    assert!(b.open_message(invalid, Protection::Signed, now).is_err());
    let mut invalid = clear.clone();
    invalid.body.data = B64.encode("changed");
    assert!(
        b.open_message(receive(invalid), Protection::Signed, now)
            .is_err()
    );
    let mut other = confidential.body.clone();
    other.header.origin.sender = relay.local_key_id();
    let relabeled = Membership::current(&relay)
        .unwrap()
        .sign(&relay, MESSAGE, other)
        .unwrap();
    assert!(
        b.open_message(receive(relabeled), Protection::Confidential, now)
            .is_err()
    );
    a.remove_member(RemoveMemberRequest {
        machine_key_id: c.local_key_id().0,
    })
    .unwrap();
    assert!(
        a.open_message(receive(reply), Protection::Confidential, now)
            .is_err()
    );
    assert!(a.sign_message(request(group.clone()), now).is_err());
    // The remaining peer is still authorized, but its old key statement
    // belongs to the previous roster.
    assert!(
        a.encrypt_message(
            EncryptRequest {
                message: request(vec![b.local_key_id()]),
                recipients: vec![blue.clone()],
            },
            now
        )
        .is_err()
    );
    assert!(seal(vec![blue, green]).is_err());
    b.sync_with_peer(a.peer_addr()).await.unwrap();
    assert!(
        b.open_message(receive(confidential), Protection::Confidential, now)
            .is_err()
    );
    for n in [relay, c, b, a] {
        n.shutdown().await;
    }
}
