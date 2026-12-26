#![cfg(feature = "jwt")]
#![forbid(unsafe_code)]
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING as ALG, EcdsaKeyPair, KeyPair as _},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use koi_wire::{KoiClient, jwt::Verifier};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn verifies_signature_audience_time_and_identity_using_cached_jwks() {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).expect("generate");
    let key = EcdsaKeyPair::from_pkcs8(&ALG, der.as_ref()).expect("parse");
    let bytes = key.public_key().as_ref();
    let jwks = json!({"keys":[{"kty":"EC","alg":"ES256","crv":"P-256","kid":"one","use":"sig",
        "x":B64.encode(&bytes[1..33]),"y":B64.encode(&bytes[33..])}]})
    .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("server");
    let client = KoiClient::new(format!("http://{}", listener.local_addr().expect("addr")));
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let expected = b"GET /.well-known/jwks.json ";
        let mut req = vec![0; expected.len()];
        socket.read_exact(&mut req).await.expect("path");
        assert_eq!(req, expected);
        while !req.ends_with(b"\r\n\r\n") {
            req.push(socket.read_u8().await.expect("headers"));
        }
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{jwks}",
                    jwks.len()
                )
                .as_bytes(),
            )
            .await
            .expect("write");
    });
    let iss = "https://koi.box.internal";
    let verifier = Verifier::new(client, iss);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let claims = json!({"sub":"spiffe://internal/machine/box/workload/api/one","iss":iss,"exp":now+120,"nbf":now,
        "aud":["svc","other"],"koi_machine_key_id":"a".repeat(64)});
    let sign = |claims: &Value| {
        let header = B64.encode(br#"{"alg":"ES256","kid":"one"}"#);
        let msg = format!("{header}.{}", B64.encode(claims.to_string()));
        let sig = key.sign(&rng, msg.as_bytes()).expect("sign");
        format!("{msg}.{}", B64.encode(sig.as_ref()))
    };
    let token = sign(&claims);
    let svid = verifier.verify(&token, "svc").await.expect("valid");
    task.await.expect("JWKS");
    assert_eq!(svid.machine, "box");
    assert_eq!(svid.workload.as_deref(), Some("api:one"));
    assert_eq!(svid.machine_key_id, Some("a".repeat(64)));
    verifier.verify(&token, "other").await.expect("cached");
    assert!(verifier.verify(&token, "wrong").await.is_err());
    let (signed, _) = token.rsplit_once('.').expect("compact");
    assert!(
        verifier
            .verify(&format!("{signed}.{}", B64.encode([0u8; 64])), "svc")
            .await
            .is_err()
    );
    for (field, value) in [
        ("nbf", json!(now + 90)),
        ("exp", json!(now - 50)),
        ("iss", json!("wrong")),
        ("sub", json!("spiffe://internal/machine/else")),
        ("koi_machine_key_id", json!("bad")),
    ] {
        let mut bad = claims.clone();
        bad[field] = value;
        assert!(
            verifier.verify(&sign(&bad), "svc").await.is_err(),
            "{field}"
        );
    }
}
