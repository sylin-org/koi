//! Direct HTTP ingress. The request selects an exact published name, never a
//! destination socket. Only the publication coordinator may supply sockets.
use crate::kernel::lan::Link;
use axum::body::Body;
use hyper::{
    Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderMap, HeaderName},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{collections::BTreeMap, convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::timeout,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub upstream: SocketAddr,
    pub local: bool,
    pub generation: String,
}
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    pub link: Option<Link>,
    pub names: BTreeMap<String, Target>,
}
type View = watch::Receiver<Table>;
const SETUP: Duration = Duration::from_secs(10);

fn failure(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = status;
    r
}

fn hostname(headers: &HeaderMap, port: u16) -> Option<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let raw = hosts.next()?.to_str().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    let (host, declared) = raw.split_once(':').unwrap_or((raw, "80"));
    if declared != port.to_string() {
        return None;
    }
    Some(host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase())
}

fn strip_hop(headers: &mut HeaderMap, websocket: bool) {
    let names: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse::<HeaderName>().ok())
        .collect();
    for n in names {
        headers.remove(n);
    }
    for n in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(n);
    }
    if websocket {
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("Upgrade"),
        );
        headers.insert(
            header::UPGRADE,
            header::HeaderValue::from_static("websocket"),
        );
    }
}

fn is_ws(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && h.get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
}

async fn relay(
    mut req: Request<Incoming>,
    target: Target,
    mut view: View,
    name: String,
    permit: Arc<OwnedSemaphorePermit>,
) -> Result<Response<Body>, StatusCode> {
    let ws = is_ws(req.headers()) && req.method() == hyper::Method::GET;
    let client_upgrade = ws.then(|| hyper::upgrade::on(&mut req));
    let h = req.headers_mut();
    strip_hop(h, ws);
    // The application is serving a LAN browser, not an authenticated Koi member.
    let untrusted: Vec<_> = h
        .keys()
        .filter(|key| {
            let key = key.as_str();
            key == "forwarded"
                || key == "x-real-ip"
                || key.starts_with("x-forwarded-")
                || key.starts_with("x-koi-")
        })
        .cloned()
        .collect();
    for key in untrusted {
        h.remove(key);
    }
    if !h.contains_key(header::HOST) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let socket = timeout(SETUP, TcpStream::connect(target.upstream))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let (mut tx, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let mut cancel = view.clone();
    let previous = target.clone();
    let host = name.clone();
    tokio::spawn(async move {
        tokio::select! {
            _=connection.with_upgrades()=>{},
            _=cancel.wait_for(|t|t.names.get(&host)!=Some(&previous))=>{},
        }
    });
    if view.borrow().names.get(&name) != Some(&target) {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut resp = timeout(Duration::from_secs(300), tx.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let switching = resp.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching {
        let Some(client) = client_upgrade.filter(|_| is_ws(resp.headers())) else {
            return Err(StatusCode::BAD_GATEWAY);
        };
        let upstream = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok((client, server))) =
                timeout(SETUP, async { tokio::try_join!(client, upstream) }).await
            else {
                return;
            };
            let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
            tokio::select! {
                _=tokio::io::copy_bidirectional(&mut client,&mut server)=>{},
                _=view.wait_for(|t|t.names.get(&name)!=Some(&target))=>{},
            }
        });
    }
    strip_hop(resp.headers_mut(), switching);
    Ok(resp.map(Body::new))
}

async fn serve(socket: TcpStream, peer: SocketAddr, view: View, permit: OwnedSemaphorePermit) {
    let Ok(local) = socket.local_addr() else {
        return;
    };
    let permit = Arc::new(permit);
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let view = view.clone();
        let permit = permit.clone();
        async move {
            let answer = async {
                if req.method() == hyper::Method::CONNECT
                    || req.uri().authority().is_some()
                    || !req.uri().path().starts_with('/')
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let name = hostname(req.headers(), local.port()).ok_or(StatusCode::BAD_REQUEST)?;
                let target = {
                    let table = view.borrow();
                    let route = table.names.get(&name).ok_or(StatusCode::NOT_FOUND)?;
                    if !peer.ip().is_loopback()
                        && (route.local
                            || !table.link.as_ref().is_some_and(|link| {
                                matches!(peer.ip(),std::net::IpAddr::V4(ip) if link.on_link(ip))
                                    && local.ip() == link.ip
                            }))
                    {
                        return Err(StatusCode::NOT_FOUND);
                    }
                    route.clone()
                };
                relay(req, target, view, name, permit).await
            }
            .await;
            Ok::<_, Infallible>(answer.unwrap_or_else(failure))
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(SETUP)
        .keep_alive(false)
        .serve_connection(TokioIo::new(socket), service)
        .with_upgrades()
        .await;
}

pub(crate) async fn listen(listener: TcpListener, view: View) {
    let capacity = Arc::new(Semaphore::new(256));
    let mut clients = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(_)=clients.join_next(),if !clients.is_empty()=>{},
            result=listener.accept()=>match result {
                Ok((socket,peer))=>if let Ok(permit)=capacity.clone().try_acquire_owned(){
                    clients.spawn(serve(socket,peer,view.clone(),permit));
                },
                Err(_)=>tokio::time::sleep(super::limited::ERROR_BACKOFF).await,
            }
        }
    }
}
