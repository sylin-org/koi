//! One listener owns its trust boundary and stream budget.
use super::*;
use axum::{body::Body, extract::Request, http::uri::Authority, middleware::Next};
use tokio::sync::Semaphore;

#[derive(Clone)]
pub(super) struct Boundary {
    addr: SocketAddr,
    role: Role,
    kernel: Arc<Kernel>,
    https: Option<watch::Receiver<HttpsInfoResponse>>,
    streams: Arc<Semaphore>,
    token: Option<Arc<token::Token>>,
}

impl Boundary {
    pub(super) fn new(addr: SocketAddr, state: &HttpState, token: Option<token::Token>) -> Self {
        Self {
            addr,
            role: state.default_caller.role(),
            kernel: state.kernel.clone(),
            https: state
                .providers
                .https_pond
                .as_ref()
                .map(|pond| pond.subscribe_info()),
            token: token.map(Arc::new),
            streams: Arc::new(Semaphore::new(64)),
        }
    }

    fn valid_authority(&self, host: &Authority, crl: bool) -> Option<&'static str> {
        let name = host.host();
        let port = host.port_u16();
        let literal = name
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok();
        let bound = self.addr.ip();
        let direct = name.eq_ignore_ascii_case("localhost")
            && (bound.is_loopback() || bound.is_unspecified())
            || literal.is_some_and(|ip| {
                if bound.is_unspecified() {
                    ip.is_loopback() || self.kernel.lan_ip().map(IpAddr::V4) == Some(ip)
                } else {
                    ip == bound
                }
            })
            || self.role == Role::Workload
                && ["host.docker.internal", "host.containers.internal"]
                    .iter()
                    .any(|alias| name.eq_ignore_ascii_case(alias));
        if direct && port.is_none_or(|p| p == self.addr.port()) {
            return Some("http");
        }
        if !matches!(self.role, Role::Operator | Role::PondReadOnly) {
            return None;
        }
        let pond_crl = crl && self.role == Role::PondReadOnly && port == Some(self.addr.port());
        let info = self.https.as_ref()?.borrow();
        (info.active
            && info.https_urls.iter().any(|url| {
                let Ok(uri) = url.parse::<axum::http::Uri>() else {
                    return false;
                };
                uri.host().is_some_and(|n| n.eq_ignore_ascii_case(name))
                    && (pond_crl || port.is_none_or(|p| p == uri.port_u16().unwrap_or(443)))
            }))
        .then_some(if pond_crl { "http" } else { "https" })
    }

    fn authenticate(&self, req: &mut Request) -> Result<(), ()> {
        let bearer = match (
            single(req.headers(), "authorization")?,
            single(req.headers(), "x-koi-token")?,
        ) {
            (Some(auth), None) => auth.strip_prefix("Bearer ").ok_or(())?,
            (None, Some(value)) => value,
            (None, None)
                if self.token.is_none()
                    && !(self.role == Role::Workload && self.kernel.workload_tokens.strict()) =>
            {
                return Ok(());
            }
            _ => return Err(()),
        };
        if bearer.starts_with("koi-wl-") && matches!(self.role, Role::Operator | Role::Workload) {
            let caller = self
                .kernel
                .workload_tokens
                .authenticate(bearer, self.kernel.now_ms())
                .ok_or(())?;
            req.extensions_mut().insert(caller);
            return Ok(());
        }
        self.token
            .as_ref()
            .filter(|t| t.matches(bearer))
            .map(|_| ())
            .ok_or(())
    }

    fn accepts(&self, req: &Request) -> bool {
        let Ok(Some(raw)) = single(req.headers(), "host") else {
            return false;
        };
        let Ok(host) = raw.parse::<Authority>() else {
            return false;
        };
        // Authority accepts userinfo and malformed ports. Require canonical host[:port].
        if raw.contains('@')
            || raw.len() != host.host().len() + host.port().map_or(0, |p| 1 + p.as_str().len())
            || req.uri().authority().is_some_and(|value| value != &host)
        {
            return false;
        }
        let crl = matches!(req.method().as_str(), "GET" | "HEAD")
            && req.uri().path().starts_with("/.well-known/koi/crl/");
        let Some(scheme) = self.valid_authority(&host, crl) else {
            return false;
        };
        if matches!(req.method().as_str(), "GET" | "HEAD" | "OPTIONS") {
            return true;
        }
        match single(req.headers(), "sec-fetch-site") {
            Ok(None | Some("none" | "same-origin")) => {}
            _ => return false,
        }
        match single(req.headers(), "origin") {
            Ok(None) => true,
            Ok(Some(origin)) => {
                let authority = match (scheme, host.port_u16()) {
                    ("https", Some(443)) | ("http", Some(80)) => host.host(),
                    _ => raw,
                };
                origin.eq_ignore_ascii_case(&format!("{scheme}://{authority}"))
            }
            Err(()) => false,
        }
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(HeaderValue::to_str)
        .transpose()
        .map_err(|_| ())?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(value)
}

pub(super) async fn guard(
    axum::extract::State(gate): axum::extract::State<Boundary>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let api = path.starts_with("/v1/");
    let stream = matches!(
        path,
        "/v1/lifecycle" | "/v1/activity" | "/v1/watch" | "/v1/watch/ui" | "/v1/udp/listen"
    );
    let mut res = if !gate.accepts(&req) {
        gate.kernel.metrics().inc_http_rejected();
        StatusCode::FORBIDDEN.into_response()
    } else if api && gate.authenticate(&mut req).is_err() {
        gate.kernel.metrics().inc_http_rejected();
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    } else if stream {
        match gate.streams.try_acquire_owned() {
            Err(_) => {
                gate.kernel.metrics().inc_http_rejected();
                StatusCode::TOO_MANY_REQUESTS.into_response()
            }
            Ok(permit) => next.run(req).await.map(|body| {
                Body::from_stream(body.into_data_stream().map(move |chunk| {
                    let _keep_alive = &permit;
                    chunk
                }))
            }),
        }
    } else {
        next.run(req).await
    };
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_origins_omit_only_the_matching_default_port() {
        let (_tx, rx) = watch::channel(HttpsInfoResponse {
            active: true,
            https_urls: vec!["https://koi.lab.internal/".into()],
            ..Default::default()
        });
        let gate = Boundary {
            addr: "127.0.0.1:80".parse().unwrap(),
            role: Role::Operator,
            kernel: Kernel::new(),
            https: Some(rx),
            streams: Arc::new(Semaphore::new(1)),
            token: None,
        };
        for (host, origin, ok) in [
            ("koi.lab.internal:443", "https://koi.lab.internal", true),
            (
                "koi.lab.internal:443",
                "https://koi.lab.internal:444",
                false,
            ),
            ("127.0.0.1:80", "http://127.0.0.1", true),
            ("127.0.0.1:80", "https://127.0.0.1", false),
        ] {
            let req = Request::builder()
                .method("POST")
                .header("host", host)
                .header("origin", origin)
                .body(Body::empty())
                .unwrap();
            assert_eq!(gate.accepts(&req), ok, "{host} {origin}");
        }
    }
}
