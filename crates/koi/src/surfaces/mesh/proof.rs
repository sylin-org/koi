//! Mutually authenticated member handshake. Neither an HTTP request nor
//! an address can choose the peer identity. The router enforces the setup deadline.
use super::*;
use crate::certmesh::route::Binding;
use crate::network::route_tls::{self, EXPORTER, MESH_PROTOCOL};
use koi_roster::crypto::ML_DSA_65_SIGNATURE_LEN;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

pub(super) async fn dial(
    node: &Arc<CertmeshNode>,
    binding: Binding,
    name: &str,
    addr: SocketAddr,
) -> io::Result<TlsStream<TcpStream>> {
    let root = node.web_root_pem().ok_or_else(denied)?;
    let connector = route_tls::connector_for(&root, MESH_PROTOCOL)?;
    let socket = TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;
    let mut tls = connector
        .connect(
            ServerName::try_from(name.to_owned()).map_err(|_| denied())?,
            socket,
        )
        .await?;
    let conn = tls.get_ref().1;
    if conn.alpn_protocol() != Some(MESH_PROTOCOL) {
        return Err(denied());
    }
    let cb = zeroize::Zeroizing::new(
        conn.export_keying_material([0; 32], EXPORTER, Some(&[]))
            .map_err(|_| denied())?,
    );
    tls.write_all(node.local_key_id().0.as_bytes()).await?;
    let mut generation = [0; 16];
    tls.read_exact(&mut generation).await?;
    let mut proof = [0; ML_DSA_65_SIGNATURE_LEN];
    tls.read_exact(&mut proof).await?;
    let node = node.clone();
    let signature = tokio::task::spawn_blocking(move || {
        binding.verify(&node, &cb, &generation, &proof)?;
        binding.sign(&node, &cb, &generation)
    })
    .await
    .map_err(io::Error::other)??;
    tls.write_all(signature.as_bytes()).await?;
    if tls.read_u8().await? != 1 {
        return Err(denied());
    }

    Ok(tls)
}

pub(super) async fn accept(
    tls: &mut ServerStream,
    node: &Arc<CertmeshNode>,
    name: &str,
) -> io::Result<MachineKeyId> {
    let conn = tls.get_ref().1;
    if conn.server_name() != Some(name) || conn.alpn_protocol() != Some(MESH_PROTOCOL) {
        return Err(denied());
    }
    let cb = zeroize::Zeroizing::new(
        conn.export_keying_material([0; 32], EXPORTER, Some(&[]))
            .map_err(|_| denied())?,
    );
    let mut id = [0; 64];
    tls.read_exact(&mut id).await?;
    let id = std::str::from_utf8(&id).map_err(|_| denied())?;
    if !valid_key_id(id) {
        return Err(denied());
    }
    let peer = MachineKeyId(id.into());
    let binding = node.mesh_binding(Side::Target, &peer, name)?;
    let generation = rand::random();
    let node = node.clone();
    let (binding, node, cb, proof) = tokio::task::spawn_blocking(move || {
        let proof = binding.sign(&node, &cb, &generation)?;
        io::Result::Ok((binding, node, cb, proof))
    })
    .await
    .map_err(io::Error::other)??;
    tls.write_all(&generation).await?;
    tls.write_all(proof.as_bytes()).await?;
    let mut other = [0; ML_DSA_65_SIGNATURE_LEN];
    tls.read_exact(&mut other).await?;
    tokio::task::spawn_blocking(move || binding.verify(&node, &cb, &generation, &other))
        .await
        .map_err(io::Error::other)??;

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
