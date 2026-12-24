//! One listener owns its trust boundary and stream budget.
use super::*;
use axum::{body::Body, extract::Request, http::uri::Authority, middleware::Next};
use tokio::sync::Semaphore;

#[derive(Clone)]
pub(super) struct Boundary {
    addr: SocketAddr,
    role: Role,
    kernel: Arc<Kernel>,
    https: Option<Arc<HttpsPondHandle>>,
    streams: Arc<Semaphore>,
    token: Option<Arc<token::Token>>,
}

impl Boundary {
    pub(super) fn new(addr: SocketAddr, state: &HttpState, token: Option<token::Token>) -> Self {
        Self {
            addr,
            role: state.default_caller.role,
            kernel: state.kernel.clone(),
            https: state.providers.https_pond.clone(),
            token: token.map(Arc::new),
            streams: Arc::new(Semaphore::new(64)),
        }
    }

    fn valid_authority(&self, host: &Authority) -> Option<&'static str> {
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
        let info = self.https.as_ref()?.subscribe_info();
        let info = info.borrow();
        (info.active
            && info.https_urls.iter().any(|url| {
                let Ok(uri) = url.parse::<axum::http::Uri>() else {
                    return false;
                };
                uri.host().is_some_and(|n| n.eq_ignore_ascii_case(name))
                    && port.is_none_or(|p| p == uri.port_u16().unwrap_or(443))
            }))
        .then_some("https")
    }

    fn authenticated(&self, headers: &HeaderMap) -> bool {
        let Some(token) = &self.token else {
            return true;
        };
        match (
            single(headers, "authorization"),
            single(headers, "x-koi-token"),
        ) {
            (Ok(Some(auth)), Ok(None)) => auth
                .strip_prefix("Bearer ")
                .is_some_and(|v| token.matches(v)),
            (Ok(None), Ok(Some(v))) => token.matches(v),
            _ => false,
        }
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
        let Some(scheme) = self.valid_authority(&host) else {
            return false;
        };
        if matches!(req.method().as_str(), "GET" | "HEAD" | "OPTIONS") {
            return true;
        }
        match single(req.headers(), "sec-fetch-site") {
            Ok(None | Some("none" | "same-origin" | "same-site")) => {}
            _ => return false,
        }
        match single(req.headers(), "origin") {
            Ok(None) => true,
            Ok(Some(origin)) => origin.eq_ignore_ascii_case(&format!("{scheme}://{raw}")),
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

pub(super) async fn guard(State(gate): State<Boundary>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let api = path.starts_with("/v1/");
    let stream = matches!(
        path,
        "/v1/lifecycle" | "/v1/activity" | "/v1/watch" | "/v1/watch/ui" | "/v1/udp/listen"
    );
    let mut res = if !gate.accepts(&req) {
        StatusCode::FORBIDDEN.into_response()
    } else if api && !gate.authenticated(req.headers()) {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    } else if stream {
        match gate.streams.try_acquire_owned() {
            Err(_) => StatusCode::TOO_MANY_REQUESTS.into_response(),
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
