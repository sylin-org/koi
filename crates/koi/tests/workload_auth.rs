use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey,
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Request, body::Bytes};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use koi::{
    certmesh::{CertmeshNode, FoundSpaceRequest, identity::JwtSvidState},
    kernel::{Kernel, clock::ManualClock, grant::CallerContext, persist::StateDir},
    surfaces::http::{self, BoundServer, HttpProviders},
};
use koi_wire::{ExposurePolicy, Lifetime, Locality, OfferSpec, ReadinessMode};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc};
const TOKENS: &str = "/v1/workloads/tokens";
const JWT: &str = "/v1/identity/jwt-svid";
const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

async fn request(
    server: &BoundServer,
    method: &str,
    path: &str,
    body: Value,
    token: &str,
    expected: u16,
) -> (HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{}{path}", server.addr))
        .header("content-type", "application/json");
    if let Some(raw) = token.strip_prefix("x:") {
        req = req.header("x-koi-token", raw);
    } else if !token.is_empty() {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let response = client
        .request(
            req.body(Full::new(Bytes::from(body.to_string())))
                .expect("headers"),
        )
        .await
        .expect("listener");
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.expect("body").to_bytes();
    assert_eq!(parts.status.as_u16(), expected, "{method} {path}");
    (
        parts.headers,
        serde_json::from_slice(&bytes).unwrap_or_default(),
    )
}

async fn listen(dir: &Arc<StateDir>) -> BoundServer {
    let kernel = Kernel::new();
    kernel.attach_state_dir(dir.clone()).expect("attach");
    http::bind_and_serve(LOCAL, kernel, CallerContext::local_operator())
        .await
        .expect("bind")
}

#[tokio::test]
async fn jwt_verifies_after_restart_and_rotation() {
    let tmp = tempfile::tempdir().expect("temp");
    let dir = Arc::new(StateDir::open(tmp.path()).expect("state"));
    let a = listen(&dir).await;
    let issued = request(&a, "POST", JWT, json!({"audience":["local"]}), "", 200)
        .await
        .1;
    a.shutdown().await;
    for rotate in [false, true] {
        if rotate {
            let service = JwtSvidState::open(dir.clone()).expect("load");
            service.rotate().expect("rotate");
            assert!(service.rotate().is_err());
        }
        let b = listen(&dir).await;
        let keys = request(&b, "GET", "/.well-known/jwks.json", Value::Null, "", 200)
            .await
            .1;
        let info = request(&b, "GET", "/v1/certmesh/https-info", Value::Null, "", 200)
            .await
            .1;
        assert_eq!(info["jwt_svid"]["jwk"], keys["keys"][0]);
        let jwk = &keys["keys"][usize::from(rotate)];
        assert_eq!(issued["kid"], jwk["kid"]);
        let mut public = vec![4];
        for coordinate in ["x", "y"] {
            public.extend(
                B64.decode(jwk[coordinate].as_str().expect("coordinate"))
                    .expect("base64"),
            );
        }
        let (signed, sig) = issued["token"]
            .as_str()
            .expect("JWT")
            .rsplit_once('.')
            .expect("signature");
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
            .verify(signed.as_bytes(), &B64.decode(sig).expect("base64"))
            .expect("verify");
        b.shutdown().await;
    }
    std::fs::write(dir.path("jwt_svid.json"), b"corrupt").expect("truncate");
    assert!(JwtSvidState::open(dir).is_err());
}

#[tokio::test]
async fn scoped_workload_never_inherits_operator_rights() {
    let clock = ManualClock::new(100);
    let kernel = Kernel::with_clock(clock.clone());
    let op = http::bind_and_serve(LOCAL, kernel.clone(), CallerContext::local_operator())
        .await
        .expect("op");
    let bridge = http::bind_and_serve(
        LOCAL,
        kernel.clone(),
        CallerContext::container_bridge("bridge"),
    )
    .await
    .expect("bridge");
    let issued = request(
        &op,
        "POST",
        TOKENS,
        json!({"owner_prefix":"billing","network_scope":"lan","expires_at_ms":200}),
        "",
        200,
    )
    .await
    .1;
    let token = issued["token"].as_str().expect("bearer");
    request(
        &op,
        "POST",
        "/v1/machine/invalidate",
        json!({"kind":"hostname"}),
        token,
        403,
    )
    .await;
    let offer = OfferSpec {
        stable_id: "demo-web".into(),
        generation: "cid-111".into(),
        service_name: "demo-web".into(),
        kind: "_http._tcp".into(),
        host: "devbox".into(),
        address: "172.17.0.8".into(),
        port: 8080,
        locality: Locality::Loopback,
        network_scope: "lan".into(),
        scheme: "http".into(),
        project: "demo".into(),
        exposure: ExposurePolicy::LocalOnly,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Http {
            path: "/healthz".into(),
        },
        origin: "app".into(),
    };
    let publish = |owner: &str| json!({"owner":owner,"offers":[offer]});
    request(&op, "PUT", "/v1/offers", publish("auth"), "", 200).await;
    request(&bridge, "GET", "/v1/status", Value::Null, "", 200).await;
    request(
        &bridge,
        "POST",
        JWT,
        json!({"audience":["a"],"workload":"auth"}),
        "",
        403,
    )
    .await;
    kernel.workload_tokens.set_strict(true);
    request(&bridge, "GET", "/v1/status", Value::Null, "", 401).await;
    for server in [&op, &bridge] {
        for owner in ["billing", "billing:worker", "billing/ui"] {
            request(server, "PUT", "/v1/offers", publish(owner), token, 200).await;
        }
        for owner in ["auth", "billing-admin", "mdns"] {
            request(server, "PUT", "/v1/offers", publish(owner), token, 403).await;
        }
        let mut foreign = publish("billing");
        foreign["offers"][0]["network_scope"] = json!("guest");
        request(server, "PUT", "/v1/offers", foreign, token, 403).await;
        let report = |owner: &str| json!({"endpoint_id":koi_wire::endpoint_id_for(owner,"demo-web","172.17.0.8",8080),"generation":"cid-111","observer":"app","kind":"ready","ok":true,"detail":"","ttl_ms":1000});
        request(
            server,
            "POST",
            "/v1/evidence/readiness",
            report("billing"),
            token,
            200,
        )
        .await;
        request(
            server,
            "POST",
            "/v1/evidence/readiness",
            report("auth"),
            token,
            403,
        )
        .await;
        request(
            server,
            "POST",
            "/v1/evidence/readiness/batch",
            json!([report("billing"), report("auth")]),
            token,
            403,
        )
        .await;
        request(server, "GET", TOKENS, Value::Null, token, 403).await;
        request(
            server,
            "POST",
            TOKENS,
            json!({"owner_prefix":"auth"}),
            token,
            403,
        )
        .await;
        for (name, status) in [
            ("billing", 200),
            ("billing:worker", 200),
            ("billing/ui", 403),
            ("auth", 403),
            ("", 403),
        ] {
            request(
                server,
                "POST",
                JWT,
                json!({"audience":["a"],"workload":name}),
                &format!("x:{token}"),
                status,
            )
            .await;
        }
    }
    clock.advance_ms(100);
    request(&op, "GET", TOKENS, Value::Null, token, 401).await;
    bridge.shutdown().await;
    op.shutdown().await;
}

#[tokio::test]
async fn only_digest_persists_and_revocation_survives_restart() {
    let tmp = tempfile::tempdir().expect("temp");
    let dir = Arc::new(StateDir::open(tmp.path()).expect("dir"));
    let a = listen(&dir).await;
    let grant = request(
        &a,
        "POST",
        TOKENS,
        json!({"owner_prefix":"billing"}),
        "",
        200,
    )
    .await
    .1;
    let token = grant["token"].as_str().expect("bearer");
    assert!(
        !std::fs::read_to_string(dir.path("workload_tokens.json"))
            .expect("journal")
            .contains(token)
    );
    a.shutdown().await;
    let b = listen(&dir).await;
    let list = request(&b, "GET", TOKENS, Value::Null, "", 200).await.1;
    assert_eq!(list["tokens"][0]["id"], grant["id"]);
    assert!(!list.to_string().contains(token));
    request(&b, "GET", "/v1/status", Value::Null, token, 200).await;
    let path = format!("{TOKENS}/{}", grant["id"].as_str().expect("id"));
    request(&b, "DELETE", &path, Value::Null, token, 403).await;
    request(&b, "DELETE", &path, Value::Null, "", 200).await;
    b.shutdown().await;
    let c = listen(&dir).await;
    request(&c, "GET", "/v1/status", Value::Null, token, 401).await;
    c.shutdown().await;
}

async fn acme(
    server: &BoundServer,
    path: &str,
    key: &EcdsaKeyPair,
    kid: Option<&str>,
    payload: Value,
    status: u16,
) -> (HeaderMap, Value) {
    let (headers, _) = request(server, "GET", "/v1/acme/new-nonce", Value::Null, "", 204).await;
    let mut header =
        json!({"alg":"ES256","nonce":headers["replay-nonce"].to_str().expect("nonce")});
    if let Some(id) = kid {
        header["kid"] = json!(id);
    } else {
        let p = key.public_key().as_ref();
        header["jwk"] =
            json!({"kty":"EC","crv":"P-256","x":B64.encode(&p[1..33]),"y":B64.encode(&p[33..])});
    }
    let protected = B64.encode(header.to_string());
    let payload = B64.encode(payload.to_string());
    let sig = key
        .sign(
            &SystemRandom::new(),
            format!("{protected}.{payload}").as_bytes(),
        )
        .expect("sign");
    request(
        server,
        "POST",
        &format!("/v1/acme/{path}"),
        json!({"protected":protected,"payload":payload,"signature":B64.encode(sig.as_ref())}),
        "",
        status,
    )
    .await
}

#[tokio::test]
async fn acme_account_and_issued_renewal_window_survive_restart() {
    let tmp = tempfile::tempdir().expect("temp");
    let dir = Arc::new(StateDir::open(tmp.path()).expect("dir"));
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .expect("key");
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref()).expect("parse");
    let mut account = String::new();
    let mut ari = String::new();
    let mut original = Value::Null;
    for restart in [false, true] {
        let kernel = Kernel::new();
        kernel.attach_state_dir(dir.clone()).expect("attach");
        let node = CertmeshNode::start(LOCAL, "lab-host", kernel.clone(), Some(dir.clone()))
            .expect("node");
        if !restart {
            node.found_space(FoundSpaceRequest {
                name: "lab".into(),
                suffix: "internal".into(),
                mode: koi_roster::RosterMode::Automatic,
                recovery_words: None,
                machine_name: Some("lab-host".into()),
            })
            .expect("found");
        }
        let server = http::bind_and_serve_with_providers(
            LOCAL,
            kernel,
            HttpProviders {
                certmesh_node: Some(node.clone()),
                ..Default::default()
            },
            CallerContext::local_operator(),
        )
        .await
        .expect("listener");
        if !restart {
            let (headers, _) = acme(&server, "new-account", &key, None, json!({}), 201).await;
            account = headers["location"].to_str().expect("kid").to_owned();
        }
        let name = "api.lab-host.internal";
        let (headers, _) = acme(
            &server,
            "new-order",
            &key,
            Some(&account),
            json!({"identifiers":[{"type":"dns","value":name}]}),
            201,
        )
        .await;
        if restart {
            assert_eq!(
                request(&server, "GET", &ari, Value::Null, "", 200).await.1,
                original
            );
        } else {
            let id = headers["location"]
                .to_str()
                .expect("order")
                .rsplit('/')
                .next()
                .expect("id");
            let csr = rcgen::CertificateParams::new(vec![name.to_owned()])
                .expect("params")
                .serialize_request(&rcgen::KeyPair::generate().expect("key"))
                .expect("CSR");
            acme(
                &server,
                &format!("order/{id}/finalize"),
                &key,
                Some(&account),
                json!({"csr":B64.encode(csr.der())}),
                200,
            )
            .await;
            ari = format!("/v1/acme/renewalInfo/{id}");
            original = request(&server, "GET", &ari, Value::Null, "", 200).await.1;
            assert!(original["suggestedWindow"]["start"].is_string());
        }
        server.shutdown().await;
        node.shutdown().await;
    }
}

#[tokio::test]
async fn messages_require_an_exact_grant_and_explicit_protection() {
    let kernel = Kernel::new();
    let node = CertmeshNode::start(LOCAL, "demo", kernel.clone(), None).unwrap();
    node.found_space(FoundSpaceRequest {
        name: "Lab".into(),
        suffix: "lab.internal".into(),
        mode: koi_roster::RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    let server = http::bind_and_serve_with_providers(
        LOCAL,
        kernel,
        HttpProviders {
            certmesh_node: Some(node.clone()),
            ..Default::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let grant = request(
        &server,
        "POST",
        TOKENS,
        json!({"owner_prefix":"demo","message_purposes":["query"]}),
        "",
        200,
    )
    .await
    .1;
    let token = grant["token"].as_str().unwrap();
    let scope = json!({"service":"demo","purpose":"query"});
    let card = "/v1/messages/recipient";
    request(&server, "POST", card, scope.clone(), "", 403).await;
    request(
        &server,
        "POST",
        card,
        json!({"service":"demo","purpose":"other"}),
        token,
        403,
    )
    .await;
    let recipient = request(&server, "POST", card, scope.clone(), token, 200)
        .await
        .1;
    let id = node.local_key_id().0;
    assert_eq!(recipient["body"]["origin"]["sender"], id);
    let message = json!({"scope":scope,"audience":[id],"correlation":"request-1","ttl_ms":60000,"payload":B64.encode([0,255])});
    for (send, body, open, deny) in [
        ("sign", message.clone(), "check", "decrypt"),
        (
            "encrypt",
            json!({"message":message,"recipients":[recipient]}),
            "decrypt",
            "check",
        ),
    ] {
        let packet = request(
            &server,
            "POST",
            &format!("/v1/messages/{send}"),
            body,
            token,
            200,
        )
        .await
        .1;
        let read = json!({"scope":scope,"packet":packet,"expected_sender":id,"expected_audience":[id],"expected_correlation":"request-1"});
        request(
            &server,
            "POST",
            &format!("/v1/messages/{deny}"),
            read.clone(),
            token,
            403,
        )
        .await;
        let (headers, verified) = request(
            &server,
            "POST",
            &format!("/v1/messages/{open}"),
            read,
            token,
            200,
        )
        .await;
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(verified["payload"], message["payload"]);
        assert_eq!(verified["header"]["origin"]["scope"], scope);
        assert_eq!(verified["header"]["id"].as_str().unwrap().len(), 32);
    }
    request(
        &server,
        "DELETE",
        &format!("{TOKENS}/{}", grant["id"].as_str().unwrap()),
        Value::Null,
        "",
        200,
    )
    .await;
    request(&server, "POST", card, scope, token, 401).await;
    server.shutdown().await;
    node.shutdown().await;
}

#[tokio::test]
async fn machine_invalidation_is_a_typed_operator_hint() {
    let path = "/v1/machine/invalidate";
    let kernel = Kernel::new();
    let op = http::bind_and_serve(LOCAL, kernel.clone(), CallerContext::local_operator())
        .await
        .unwrap();
    let pond = http::bind_and_serve(LOCAL, kernel, CallerContext::pond_read_only())
        .await
        .unwrap();
    let hint = json!({"kind":"hostname"});
    request(&pond, "POST", path, hint.clone(), "", 403).await;
    request(&op, "POST", path, hint.clone(), "invalid", 401).await;
    request(
        &op,
        "POST",
        path,
        json!({"kind":"hostname","value":"untrusted"}),
        "",
        422,
    )
    .await;
    request(&op, "POST", path, json!({"kind":"membership"}), "", 422).await;
    request(&op, "POST", path, hint, "", 202).await;
    op.shutdown().await;
    pond.shutdown().await;
}
