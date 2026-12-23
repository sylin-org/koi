//! Local HTTPS entry. Require a separate, random local capability on every
//! request so forwarding a loopback TCP connection never grants membership.
use super::*;
use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio_rustls::TlsConnector;

pub(super) struct Viewer {
    pub(super) id: MachineKeyId,
    pub(super) addr: SocketAddr,
    pub(super) access: String,
    pub(super) authority: String,
    pub(super) connector: TlsConnector,
}

fn authorize<B>(req: &Request<B>, viewer: &Viewer) -> Result<(), StatusCode> {
    let headers = req.headers();
    let forbidden = StatusCode::FORBIDDEN;
    if req.uri().authority().is_some()
        || !req.uri().path().starts_with('/')
        || req.method() == hyper::Method::CONNECT
        || headers.contains_key(header::UPGRADE)
        || headers.get_all(header::HOST).iter().count() != 1
        || headers
            .get(header::HOST)
            .is_none_or(|h| h != viewer.authority.as_str())
        || headers
            .get_all(header::ORIGIN)
            .iter()
            .any(|h| h != format!("https://{}", viewer.authority).as_str())
        || headers
            .get_all("sec-fetch-site")
            .iter()
            .any(|h| h != "none" && h != "same-origin")
    {
        return Err(forbidden);
    }
    let unauthorized = StatusCode::UNAUTHORIZED;
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(unauthorized);
    }
    let value = headers[header::AUTHORIZATION]
        .as_bytes()
        .strip_prefix(b"Basic ")
        .ok_or(unauthorized)?;
    let raw = STANDARD.decode(value).map_err(|_| unauthorized)?;
    let token = raw.strip_prefix(b"koi:").ok_or(unauthorized)?;
    if token.len() != 64
        || !token.iter().all(u8::is_ascii_hexdigit)
        || crate::platform::install::sha256_hex(token) != viewer.access
    {
        return Err(unauthorized);
    }
    Ok(())
}

fn strip_hop(headers: &mut hyper::HeaderMap) {
    let names: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(','))
        .filter_map(|name| header::HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in names {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn forward(route: &Route, mut req: Request<Incoming>) -> io::Result<Response<Body>> {
    let viewer = route.viewer.as_ref().ok_or_else(denied)?;
    if let Err(code) = authorize(&req, viewer) {
        let mut res = code.into_response();
        if code == StatusCode::UNAUTHORIZED {
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"Koi local viewer\""),
            );
        }
        return Ok(res);
    }
    let headers = req.headers_mut();
    strip_hop(headers);
    for key in [
        "authorization",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-koi-caller",
        "x-real-ip",
    ] {
        headers.remove(key);
    }
    headers.insert(header::HOST, route.name.parse().map_err(|_| denied())?);
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    if headers.contains_key(header::ORIGIN) {
        headers.insert(
            header::ORIGIN,
            format!("https://{}", route.name)
                .parse()
                .map_err(|_| denied())?,
        );
    }
    let tls = timeout(DEADLINE, route.dial(viewer)).await??;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    route.current()?;
    let res = sender.send_request(req).await.map_err(io::Error::other)?;
    let (mut parts, body) = res.into_parts();
    strip_hop(&mut parts.headers);
    parts.headers.remove(header::WWW_AUTHENTICATE);
    parts.headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    // Own the TLS driver for precisely the lifetime of the response stream.
    let stream = futures_util::stream::unfold((body, driver), |(mut body, driver)| async move {
        use http_body_util::BodyExt;
        loop {
            match body.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        return Some((Ok(data), (body, driver)));
                    }
                }
                Err(err) => return Some((Err(err), (body, driver))),
            }
        }
    });
    Ok(Response::from_parts(parts, Body::from_stream(stream)))
}

pub(super) async fn serve(
    route: Arc<Route>,
    tls: tokio_rustls::server::TlsStream<TcpStream>,
) -> io::Result<()> {
    let service = service_fn(move |req| {
        let route = route.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                forward(&route, req)
                    .await
                    .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response()),
            )
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .max_buf_size(32768)
        .serve_connection(TokioIo::new(tls), service)
        .await
        .map_err(io::Error::other)
}
