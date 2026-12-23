//! Shared mutually authenticated member handshake. Neither an HTTP request nor
//! an address can choose the peer identity. Callers bound the whole exchange.
use super::*;
use crate::certmesh::route::Binding;
use crate::network::tls_front::ServerStream;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) async fn dial(
    node: &CertmeshNode,
    binding: Binding,
    name: &str,
    addr: SocketAddr,
    connector: &tokio_rustls::TlsConnector,
    protocol: &[u8],
) -> io::Result<TlsStream<TcpStream>> {
    let socket = TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;
    let mut tls = connector
        .connect(
            ServerName::try_from(name.to_owned()).map_err(|_| denied())?,
            socket,
        )
        .await?;
    let conn = tls.get_ref().1;
    if conn.alpn_protocol() != Some(protocol) {
        return Err(denied());
    }
    let cb = conn
        .export_keying_material([0; 32], EXPORTER, Some(&[]))
        .map_err(|_| denied())?;
    tls.write_all(node.local_key_id().0.as_bytes()).await?;
    let mut generation = [0; 16];
    tls.read_exact(&mut generation).await?;
    let mut proof = [0; ML_DSA_65_SIGNATURE_LEN];
    tls.read_exact(&mut proof).await?;
    binding.verify(node, &cb, &generation, &proof)?;
    tls.write_all(binding.sign(node, &cb, &generation)?.as_bytes())
        .await?;
    if tls.read_u8().await? != 1 {
        return Err(denied());
    }

    Ok(tls)
}

pub(super) async fn accept(
    tls: &mut ServerStream,
    node: &CertmeshNode,
    name: &str,
    protocol: &[u8],
    generation: &[u8; 16],
    bind: impl FnOnce(&MachineKeyId) -> io::Result<Binding>,
) -> io::Result<MachineKeyId> {
    let conn = tls.get_ref().1;
    if conn.server_name() != Some(name) || conn.alpn_protocol() != Some(protocol) {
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
    let peer = MachineKeyId(id.into());
    let binding = bind(&peer)?;
    let proof = binding.sign(node, &cb, generation)?;
    tls.write_all(generation).await?;
    tls.write_all(proof.as_bytes()).await?;
    let mut other = [0; ML_DSA_65_SIGNATURE_LEN];
    tls.read_exact(&mut other).await?;
    binding.verify(node, &cb, generation, &other)?;

    Ok(peer)
}

// This is a full-duplex HTTP channel. Stop the response producer immediately
// on client EOF, including when the application has an idle event stream.
pub(super) async fn relay<S: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut U,
) -> io::Result<()> {
    {
        let (mut client_read, mut client_write) = tokio::io::split(&mut *client);
        let (mut app_read, mut app_write) = tokio::io::split(&mut *upstream);
        tokio::select! {
            result=tokio::io::copy(&mut client_read,&mut app_write)=>{result?;}
            result=tokio::io::copy(&mut app_read,&mut client_write)=>{result?;}
        }
    }
    let _ = timeout(Duration::from_millis(100), client.shutdown()).await;
    Ok(())
}
