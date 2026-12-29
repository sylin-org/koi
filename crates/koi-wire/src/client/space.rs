//! Certmesh operator API. Keep private recovery material out of diagnostics.
use super::{ClientError, KoiClient, Method, invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;

#[derive(Serialize)]
pub struct CreateSpace<'a> {
    pub name: &'a str,
    pub suffix: &'a str,
    pub machine_name: Option<&'a str>,
}
#[derive(Serialize, Deserialize)]
pub struct CreatedSpace {
    pub pin: String,
    pub space_name: String,
    pub suffix: String,
    pub machine_key_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_words: Vec<String>,
    pub spot_check_indices: [usize; 3],
    pub epoch: u64,
    pub number: u64,
}
#[derive(Serialize, Deserialize)]
pub struct Eligible {
    pub eligible: Vec<Candidate>,
    pub incoming_invites: Vec<Invitation>,
    #[serde(flatten)]
    pub posture: serde_json::Map<String, Value>,
}
#[derive(Serialize, Deserialize)]
pub struct Candidate {
    pub peer_addr: SocketAddr,
    #[serde(flatten)]
    pub details: serde_json::Map<String, Value>,
}
#[derive(Serialize, Deserialize)]
pub struct Invitation {
    pub offer_id: String,
    #[serde(flatten)]
    pub details: serde_json::Map<String, Value>,
}
impl KoiClient {
    pub async fn space_status(&self) -> Result<Value, ClientError> {
        self.request_json(Method::GET, "/v1/certmesh/https-info", None::<&()>)
            .await
    }
    pub async fn space_eligible(&self) -> Result<Eligible, ClientError> {
        self.request_json(Method::GET, "/v1/certmesh/eligible", None::<&()>)
            .await
    }
    pub async fn space_create(&self, req: &CreateSpace<'_>) -> Result<CreatedSpace, ClientError> {
        self.request_json(Method::POST, "/v1/certmesh/create", Some(req))
            .await
    }
    pub async fn space_admit(
        &self,
        targets: &[SocketAddr],
        keeper_hints: &[String],
    ) -> Result<Value, ClientError> {
        if targets.is_empty() {
            return Err(invalid("no eligible targets"));
        }
        self.space_post(
            "invite-fleet",
            json!({"targets":targets,"keeper_hints":keeper_hints}),
        )
        .await
    }
    pub async fn space_duties(&self, key: &str, keeper: bool) -> Result<Value, ClientError> {
        self.space_post("duties", json!({"machine_key_id":key,"keeper":keeper}))
            .await
    }
    pub async fn space_remove(&self, key: &str, apply: bool) -> Result<Value, ClientError> {
        if !crate::member::valid_key_id(key) {
            return Err(invalid("invalid machine key id"));
        }
        if apply {
            self.space_post("remove", json!({"machine_key_id":key}))
                .await
        } else {
            self.request_json(
                Method::GET,
                &format!("/v1/certmesh/remove-preview/{key}"),
                None::<&()>,
            )
            .await
        }
    }
    async fn space_post(&self, route: &str, body: Value) -> Result<Value, ClientError> {
        self.request_json(Method::POST, &format!("/v1/certmesh/{route}"), Some(&body))
            .await
    }
    pub async fn space_trust_network(&self) -> Result<Value, ClientError> {
        self.space_post("trust-network", json!({})).await
    }
    pub async fn space_invite(&self) -> Result<Value, ClientError> {
        self.space_post("invite", json!({})).await
    }
    pub async fn space_join(&self, join_string: &str) -> Result<Value, ClientError> {
        self.space_post("join", json!({"join_string":join_string}))
            .await
    }
    pub async fn space_respond(&self, id: &str, accept: bool) -> Result<Value, ClientError> {
        self.space_post(
            if accept {
                "incoming-invites/accept"
            } else {
                "incoming-invites/ignore"
            },
            json!({"offer_id":id}),
        )
        .await
    }
    pub async fn space_recover(&self, words: &str) -> Result<Value, ClientError> {
        self.space_recover_with_rotation(words, false).await
    }
    pub async fn space_recover_with_rotation(
        &self,
        words: &str,
        rotate: bool,
    ) -> Result<Value, ClientError> {
        self.space_post(
            "recover",
            json!({"recovery_input":words,"rotate_recovery":rotate}),
        )
        .await
    }
}
