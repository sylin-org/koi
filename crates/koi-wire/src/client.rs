use crate::offer::{
    DnsRecordSpec, OwnerCoverageUpdate, ReadinessReport, ReplaceOffersRequest, UdpDatagram,
    UdpListenRequest, UdpSendRequest,
};
use crate::rows::ActivityEvent;
use crate::schema::{
    Answer, DaemonLifecycle, DaemonStatus, Explanation, QueryRequest, StreamEvent,
};
use futures_util::{Stream, StreamExt, stream};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;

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

/// Thin async HTTP/SSE client for Koi's versioned runtime API.
#[derive(Clone)]
pub struct KoiClient {
    base_url: String,
    token: Option<String>,
    http: Client<HttpConnector, Full<Bytes>>,
}

impl KoiClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let http = Client::builder(TokioExecutor::new()).build_http();
        Self {
            base_url,
            token: None,
            http,
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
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
        #[derive(serde::Deserialize)]
        struct Resp {
            revision: u64,
        }
        let resp: Resp = self
            .request_json(Method::PUT, "/v1/offers/coverage", Some(update))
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
        let resp = self
            .http
            .request(req)
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?
            .to_bytes();
        if !status.is_success() {
            return Err(ClientError::Api {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| ClientError::Decode(e.to_string()))
    }

    async fn open_sse<B: Serialize, R: DeserializeOwned + Unpin + 'static>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<impl Stream<Item = Result<R, ClientError>> + Unpin + use<B, R>, ClientError> {
        let req = self.build_request(method, path, body, "text/event-stream")?;
        let resp = self
            .http
            .request(req)
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = resp.status();
        if status != StatusCode::OK {
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| ClientError::Transport(e.to_string()))?
                .to_bytes();
            return Err(ClientError::Api {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }

        let body_stream = resp.into_body().into_data_stream();
        let sse = stream::unfold(
            (
                body_stream,
                String::new(),
                Vec::<Result<R, ClientError>>::new(),
            ),
            |(mut body_stream, mut buf, mut pending)| async move {
                loop {
                    if !pending.is_empty() {
                        let next = pending.remove(0);
                        return Some((next, (body_stream, buf, pending)));
                    }
                    match body_stream.next().await {
                        Some(Ok(chunk)) => {
                            buf.push_str(&String::from_utf8_lossy(&chunk));
                            while let Some(pos) = buf.find("\n\n") {
                                let frame = buf[..pos].to_owned();
                                buf.drain(..pos + 2);
                                if let Some(data) = parse_sse_data(&frame) {
                                    let parsed = serde_json::from_str::<R>(&data)
                                        .map_err(|e| ClientError::Decode(e.to_string()));
                                    pending.push(parsed);
                                }
                            }
                        }
                        Some(Err(e)) => {
                            return Some((
                                Err(ClientError::Transport(e.to_string())),
                                (body_stream, buf, pending),
                            ));
                        }
                        None => return None,
                    }
                }
            },
        );
        Ok(Box::pin(sse))
    }

    fn build_request<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        accept: &str,
    ) -> Result<Request<Full<Bytes>>, ClientError> {
        let url = format!("{}{}", self.base_url, path);
        let mut builder = Request::builder()
            .method(method)
            .uri(&url)
            .header(header::ACCEPT, accept);
        if let Some(token) = &self.token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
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

fn percent_encode_segment(input: &str) -> String {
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
