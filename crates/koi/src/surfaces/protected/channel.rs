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
        let conn = tls.get_ref().1;
        if conn.server_name() != Some(route.name.as_str()) || conn.alpn_protocol() != Some(PROTOCOL)
        {
            return Err(denied());
        }
        let cb = conn
            .export_keying_material([0; 32], EXPORTER, Some(&[]))
            .map_err(|_| denied())?;
        let mut id = [0; 64];
        tls.read_exact(&mut id).await?;
        let id = std::str::from_utf8(&id).map_err(|_| denied())?;
        if !digest(id) {
            return Err(denied());
        }
        let binding =
            route
                .node
                .route_binding(Side::Target, &MachineKeyId(id.into()), &route.name)?;
        let proof = binding.sign(&route.node, &cb, &route.generation)?;
        tls.write_all(&route.generation).await?;
        tls.write_all(proof.as_bytes()).await?;
        let mut other = [0; ML_DSA_65_SIGNATURE_LEN];
        tls.read_exact(&mut other).await?;
        binding.verify(&route.node, &cb, &route.generation, &other)?;
        let upstream = open(route, "member").await?;
        tls.write_u8(1).await?;
        Ok(upstream)
    })
    .await??;
    relay(&mut tls, &mut upstream).await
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
    relay(&mut socket, &mut upstream).await
}

// This is a full-duplex HTTP channel. Stop the response producer immediately
// on client EOF, including when the application has an idle event stream.
async fn relay<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut UnixStream,
) -> io::Result<()> {
    {
        let (mut client_read, mut client_write) = tokio::io::split(&mut *client);
        let (mut app_read, mut app_write) = upstream.split();
        tokio::select! {
            result=tokio::io::copy(&mut client_read,&mut app_write)=>{result?;}
            result=tokio::io::copy(&mut app_read,&mut client_write)=>{result?;}
        }
    }
    let _ = timeout(Duration::from_millis(100), client.shutdown()).await;
    Ok(())
}
