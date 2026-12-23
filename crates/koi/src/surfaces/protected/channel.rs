//! Linux handoff. Caller class comes from the ingress, never HTTP. The
//! consumer must check Koi's uid before acknowledging the route preface.
use super::*;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener as StdListener};
use tokio::net::{UnixListener, UnixStream};

pub(super) async fn open(route: &Route, origin: &str) -> io::Result<UnixStream> {
    let Endpoint::Target {
        socket,
        consumer_uid,
        ..
    } = &route.config.endpoint
    else {
        return Err(denied());
    };
    let mut upstream = UnixStream::connect(socket).await?;
    if upstream.peer_cred()?.uid() != *consumer_uid {
        return Err(denied());
    }
    let generation = hex_encode(&route.generation);
    let preface = format!("KOI/1 {origin} {} {generation}\n", route.name);
    upstream.write_all(preface.as_bytes()).await?;
    let expected = format!("READY {preface}");
    let mut ack = vec![0; expected.len()];
    upstream.read_exact(&mut ack).await?;
    if ack != expected.as_bytes() {
        return Err(denied());
    }
    route.current()?;
    Ok(upstream)
}

pub(super) async fn member(
    route: &Route,
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
) -> io::Result<()> {
    let mut upstream = timeout(DEADLINE, async {
        proof::accept(
            &mut tls,
            &route.node,
            &route.name,
            PROTOCOL,
            &route.generation,
            |peer| route.node.route_binding(Side::Target, peer, &route.name),
        )
        .await?;
        let upstream = open(route, "member").await?;
        tls.write_u8(1).await?;
        Ok::<_, io::Error>(upstream)
    })
    .await??;
    proof::relay(&mut tls, &mut upstream).await
}

// The abstract address disappears automatically on restart. Its name provides
// no authority. Clients must also check the listener uid before sending data.
pub(super) fn local_listener(route: &Route) -> io::Result<Option<UnixListener>> {
    if !matches!(
        route.config.endpoint,
        Endpoint::Target {
            local_uid: Some(_),
            ..
        }
    ) {
        return Ok(None);
    }
    let addr = UnixAddr::from_abstract_name(format!("koi-v1-{}", route.config.prefix).as_bytes())?;
    let listener = StdListener::bind_addr(&addr)?;
    listener.set_nonblocking(true)?;
    Ok(Some(UnixListener::from_std(listener)?))
}

pub(super) async fn local(route: Arc<Route>, mut socket: UnixStream) -> io::Result<()> {
    let Endpoint::Target {
        local_uid: Some(uid),
        ..
    } = route.config.endpoint
    else {
        return Err(denied());
    };
    if socket.peer_cred()?.uid() != uid {
        return Err(denied());
    }
    let mut upstream = timeout(DEADLINE, open(&route, "local")).await??;
    proof::relay(&mut socket, &mut upstream).await
}
