use crate::offer::{
    DnsRecordSpec, OwnerCoverageUpdate, ReadinessReport, ReplaceOffersRequest, UdpDatagram,
    UdpListenRequest, UdpSendRequest,
};
use crate::rows::ActivityEvent;
use crate::schema::{
    Answer, DaemonLifecycle, DaemonStatus, Explanation, QueryRequest, StreamEvent,
};
use futures_util::Stream;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper::{Response, body::Incoming};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;
use tokio::time::{Duration, timeout};

mod sse;
#[cfg(feature = "tls")]
mod tls;

const BODY_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct ClientTimeouts {
    pub connect: Duration,
    pub request: Duration,
    pub body: Duration,
    pub sse_idle: Option<Duration>,
}

impl Default for ClientTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            request: Duration::from_secs(15),
            body: Duration::from_secs(15),
            sse_idle: None,
        }
    }
}

fn pool(timeouts: ClientTimeouts) -> Client<HttpConnector, Full<Bytes>> {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(timeouts.connect));
    Client::builder(TokioExecutor::new()).build(connector)
}
fn transport(err: impl std::fmt::Display) -> ClientError {
    ClientError::Transport(err.to_string())
}
fn invalid(err: impl std::fmt::Display) -> ClientError {
    ClientError::InvalidRequest(err.to_string())
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid URL or request: {0}")]
    InvalidRequest(String),
    #[error("transport error connecting to Koi daemon: {0}")]
    Transport(String),
    #[error("daemon returned HTTP {status}: {body}")]
    Api { status: u16, body: String },
    #[error("failed to decode daemon response: {0}")]
    Decode(String),
}

impl ClientError {
    /// Extracts the machine-readable `code` field from a structured Koi JSON error body.
    pub fn api_code(&self) -> Option<String> {
        let Self::Api { body, .. } = self else {
            return None;
        };
        serde_json::from_str::<Value>(body)
            .ok()?
            .get("code")?
            .as_str()
            .map(str::to_owned)
    }
}

/// Thin async HTTP/SSE client for Koi's versioned runtime API.
#[derive(Clone)]
pub struct KoiClient {
    base_url: String,
    token: Option<String>,
    http: Client<HttpConnector, Full<Bytes>>,
    timeouts: ClientTimeouts,
    #[cfg(feature = "tls")]
    tls: Option<tokio_rustls::TlsConnector>,
}

impl KoiClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let timeouts = ClientTimeouts::default();
        Self {
            base_url,
            token: None,
            http: pool(timeouts),
            timeouts,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }
    pub fn with_timeouts(mut self, timeouts: ClientTimeouts) -> Self {
        self.http = pool(timeouts);
        self.timeouts = timeouts;
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    #[cfg(feature = "jwt")]
    pub(crate) fn trusted_key_transport(&self) -> bool {
        let Ok(uri) = self.base_url.parse::<hyper::Uri>() else {
            return false;
        };
        uri.scheme_str() == Some("https")
            || (uri.scheme_str() == Some("http")
                && uri.host().is_some_and(|host| {
                    host.trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.to_canonical().is_loopback())
                }))
    }

    pub async fn mesh_peers(&self, prefix: &str) -> Result<crate::PeersResponse, ClientError> {
        if prefix.is_empty() || crate::sanitize_dns_label(prefix) != prefix {
            return Err(invalid("expected a canonical service prefix"));
        }
        self.request_json(
            Method::GET,
            &format!("/v1/peers/{prefix}"),
            Option::<&()>::None,
        )
        .await
    }

    pub async fn status(&self) -> Result<DaemonStatus, ClientError> {
        self.request_json(Method::GET, "/v1/status", Option::<&()>::None)
            .await
    }

    pub async fn ask(&self, req: &QueryRequest) -> Result<Answer<Value>, ClientError> {
        self.request_json(Method::POST, "/v1/query", Some(req))
            .await
    }

    pub async fn replace_offers(&self, req: &ReplaceOffersRequest) -> Result<u64, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        let resp: Resp = self
            .request_json(Method::PUT, "/v1/offers", Some(req))
            .await?;
        Ok(resp.revision)
    }

    /// Requires a daemon supporting atomic observations. Never downgrade
    /// to two independent requests if the daemon rejects the operation.
    pub async fn replace_observation(
        &self,
        req: &crate::ObservationRequest,
    ) -> Result<u64, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        let resp: Resp = self
            .request_json(Method::PUT, "/v1/offers/observation", Some(req))
            .await?;
        Ok(resp.revision)
    }

    pub async fn report_readiness(&self, report: &ReadinessReport) -> Result<u64, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        let resp: Resp = self
            .request_json(Method::POST, "/v1/evidence/readiness", Some(report))
            .await?;
        Ok(resp.revision)
    }

    /// Submits multiple readiness observations in bounded HTTP batches
    /// (`POST /v1/evidence/readiness/batch`), automatically chunking above
    /// [`crate::MAX_READINESS_BATCH_SIZE`] to respect daemon request limits.
    pub async fn report_readiness_batch(
        &self,
        reports: &[ReadinessReport],
    ) -> Result<u64, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        if reports.is_empty() {
            let empty: &[ReadinessReport] = &[];
            let resp: Resp = self
                .request_json(Method::POST, "/v1/evidence/readiness/batch", Some(&empty))
                .await?;
            return Ok(resp.revision);
        }
        let mut last_revision = 0;
        for chunk in reports.chunks(crate::MAX_READINESS_BATCH_SIZE) {
            let resp: Resp = self
                .request_json(Method::POST, "/v1/evidence/readiness/batch", Some(&chunk))
                .await?;
            last_revision = resp.revision;
        }
        Ok(last_revision)
    }

    pub async fn set_owner_coverage(
        &self,
        update: &OwnerCoverageUpdate,
    ) -> Result<u64, ClientError> {
        self.set_writer_coverage(update, None).await
    }

    pub async fn set_writer_coverage(
        &self,
        update: &OwnerCoverageUpdate,
        writer: Option<&str>,
    ) -> Result<u64, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        let body = serde_json::json!({"owner": update.owner, "coverage": update.coverage, "writer": writer});
        let resp: Resp = self
            .request_json(Method::PUT, "/v1/offers/coverage", Some(&body))
            .await?;
        Ok(resp.revision)
    }

    pub async fn explain(&self, target: &str) -> Result<Explanation, ClientError> {
        let encoded = percent_encode_segment(target);
        self.request_json(
            Method::GET,
            &format!("/v1/explain/{encoded}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Request a bounded diagnostic from a local Operator listener.
    pub async fn check_route(&self, target: &str) -> Result<Explanation, ClientError> {
        let encoded = percent_encode_segment(target);
        self.request_json(
            Method::POST,
            &format!("/v1/explain/{encoded}"),
            Some(&serde_json::json!({"active_check":true})),
        )
        .await
    }

    pub async fn put_dns_record(&self, spec: &DnsRecordSpec) -> Result<u64, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        let resp: Resp = self
            .request_json(Method::PUT, "/v1/dns/records", Some(spec))
            .await?;
        Ok(resp.revision)
    }

    pub async fn send_udp(&self, req: &UdpSendRequest) -> Result<usize, ClientError> {
        #[derive(serde::Deserialize)]
        struct Resp {
            sent: usize,
        }
        let resp: Resp = self
            .request_json(Method::POST, "/v1/udp/send", Some(req))
            .await?;
        Ok(resp.sent)
    }

    pub async fn listen_udp(
        &self,
        req: &UdpListenRequest,
    ) -> Result<
        impl Stream<Item = Result<StreamEvent<UdpDatagram>, ClientError>> + Unpin + use<>,
        ClientError,
    > {
        self.open_sse::<UdpListenRequest, StreamEvent<UdpDatagram>>(
            Method::POST,
            "/v1/udp/listen",
            Some(req),
        )
        .await
    }

    /// Opens a live SSE watch stream for any `linqr-wire` query.
    pub async fn watch(
        &self,
        req: &QueryRequest,
    ) -> Result<impl Stream<Item = Result<Answer<Value>, ClientError>> + Unpin + use<>, ClientError>
    {
        self.open_sse::<QueryRequest, Answer<Value>>(Method::POST, "/v1/watch", Some(req))
            .await
    }

    /// Receive the current instance immediately and a best-effort graceful stop.
    /// Reconnect on EOF or transport failure, even if Stopping was never received.
    pub async fn watch_lifecycle(
        &self,
    ) -> Result<impl Stream<Item = Result<DaemonLifecycle, ClientError>> + Unpin + use<>, ClientError>
    {
        self.open_sse::<(), DaemonLifecycle>(Method::GET, "/v1/lifecycle", None)
            .await
    }

    /// Opens the bounded operational activity occurrence stream.
    pub async fn watch_activity(
        &self,
    ) -> Result<
        impl Stream<Item = Result<StreamEvent<ActivityEvent>, ClientError>> + Unpin + use<>,
        ClientError,
    > {
        self.open_sse::<(), StreamEvent<ActivityEvent>>(
            Method::GET,
            "/v1/activity",
            Option::<&()>::None,
        )
        .await
    }

    async fn request_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<R, ClientError> {
        let req = self.build_request(method, path, body, "application/json")?;
        let bytes = self.bytes(req).await?;
        serde_json::from_slice(&bytes).map_err(|e| ClientError::Decode(e.to_string()))
    }

    async fn open_sse<B: Serialize, R: DeserializeOwned + Unpin + 'static>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<impl Stream<Item = Result<R, ClientError>> + Unpin + use<B, R>, ClientError> {
        let req = self.build_request(method, path, body, "text/event-stream")?;
        let response = self.send(req).await?;
        if response.status() != StatusCode::OK {
            let status = response.status().as_u16();
            let bytes = self.collect(response).await?;
            return Err(ClientError::Api {
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        Ok(sse::decode(response.into_body(), self.timeouts.sse_idle))
    }

    /// Fetch a non-streaming endpoint on this client’s origin. Optional request
    /// bytes are already-serialized JSON. The scope is the MCP scope header.
    pub async fn request_bytes(
        &self,
        method: &str,
        path: &str,
        json: Option<Vec<u8>>,
        scope: Option<&str>,
    ) -> Result<Vec<u8>, ClientError> {
        Ok(self
            .request_with_headers(method, path, json, scope)
            .await?
            .1)
    }

    /// As request_bytes, retaining protocol headers such as ACME Replay-Nonce.
    pub async fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        json: Option<Vec<u8>>,
        scope: Option<&str>,
    ) -> Result<(hyper::HeaderMap, Vec<u8>), ClientError> {
        let mut req = self.build_request::<()>(
            Method::from_bytes(method.as_bytes()).map_err(invalid)?,
            path,
            None,
            "*/*",
        )?;
        if let Some(bytes) = json {
            req.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/json"),
            );
            *req.body_mut() = Full::new(Bytes::from(bytes));
        }
        if let Some(scope) = scope {
            req.headers_mut()
                .insert("x-koi-scope", scope.parse().map_err(invalid)?);
        }
        self.response_parts(req).await
    }

    async fn send(&self, req: Request<Full<Bytes>>) -> Result<Response<Incoming>, ClientError> {
        timeout(self.timeouts.request, async {
            #[cfg(feature = "tls")]
            if req.uri().scheme_str() == Some("https") {
                return Box::pin(self.send_tls(req)).await;
            }
            self.http.request(req).await.map_err(transport)
        })
        .await
        .map_err(|_| transport("request timeout"))?
    }

    async fn collect(&self, resp: Response<Incoming>) -> Result<Vec<u8>, ClientError> {
        timeout(self.timeouts.body, async {
            let mut body = resp.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame.map_err(transport)?.into_data() {
                    if data.len() > BODY_LIMIT - bytes.len() {
                        return Err(transport("HTTP body limit exceeded"));
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            Ok(bytes)
        })
        .await
        .map_err(|_| transport("body timeout"))?
    }

    async fn bytes(&self, req: Request<Full<Bytes>>) -> Result<Vec<u8>, ClientError> {
        Ok(self.response_parts(req).await?.1)
    }

    async fn response_parts(
        &self,
        req: Request<Full<Bytes>>,
    ) -> Result<(hyper::HeaderMap, Vec<u8>), ClientError> {
        let mut resp = self.send(req).await?;
        let headers = std::mem::take(resp.headers_mut());
        let status = resp.status();
        let bytes = self.collect(resp).await?;
        if !status.is_success() {
            return Err(ClientError::Api {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        Ok((headers, bytes))
    }

    fn build_request<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        accept: &str,
    ) -> Result<Request<Full<Bytes>>, ClientError> {
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(invalid("expected an origin-relative API path"));
        }
        let url = format!("{}{}", self.base_url, path);
        let mut builder = Request::builder()
            .method(method)
            .uri(&url)
            .header(header::ACCEPT, accept);
        if let Some(token) = &self.token {
            let mut value =
                header::HeaderValue::from_str(&format!("Bearer {token}")).map_err(invalid)?;
            value.set_sensitive(true);
            builder = builder.header(header::AUTHORIZATION, value);
        }
        let payload = match body {
            Some(b) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(
                    serde_json::to_vec(b)
                        .map_err(|e| ClientError::InvalidRequest(e.to_string()))?,
                )
            }
            None => Bytes::new(),
        };
        builder
            .body(Full::new(payload))
            .map_err(|e| ClientError::InvalidRequest(e.to_string()))
    }
}

fn parse_sse_data(frame: &str) -> Option<String> {
    let mut data_lines = Vec::new();
    for raw_line in frame.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if data_lines.is_empty() {
        None
    } else {
        Some(data_lines.join("\n"))
    }
}

/// Escape one URL path segment without allowing separators.
pub fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            other => {
                out.push('%');
                out.push_str(&format!("{other:02X}"));
            }
        }
    }
    out
}

pub mod space;
