//! Explicit, bounded client diagnostics. Only the CLI runs these checks.
//! Never connect to an address that differs from the selected Koi route.
use super::fetch_local_http_get;
use crate::network::route_tls::connector_for;
use crate::surfaces::{explain, https::HttpsInfoResponse};
use http_body_util::Empty;
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpStream, lookup_host},
    time::timeout,
};

type Error = Box<dyn std::error::Error>;
const LIMIT: Duration = Duration::from_secs(5);

pub(super) async fn run(base: &str, name: &str) -> Result<(), Error> {
    let daemon = base
        .trim_end_matches('/')
        .strip_prefix("http://")
        .and_then(|addr| addr.parse::<SocketAddr>().ok());
    if !daemon.is_some_and(|addr| addr.ip().is_loopback()) {
        return Err("--check requires a local Koi daemon at a loopback IP.".into());
    }
    let info: HttpsInfoResponse = serde_json::from_slice(
        &timeout(LIMIT, fetch_local_http_get(base, "/v1/certmesh/https-info")).await??,
    )?;
    let route = explain::select(&info, name).ok_or(
        "--check requires an exact selected HTTPS hostname or URL with the configured port.",
    )?;
    let addr = SocketAddr::new(route.address, route.port);
    println!("  Koi route  {} via {addr}", route.host);
    let addresses = timeout(LIMIT, lookup_host((route.host, route.port)))
        .await
        .map_err(|_| "System DNS timed out.")?
        .map_err(|e| format!("System DNS lookup failed: {e}"))?
        .map(|addr| addr.ip())
        .collect::<Vec<_>>();
    println!(
        "  System DNS {}",
        addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    compare_addresses(&addresses, route.address)?;

    let pem = timeout(LIMIT, fetch_local_http_get(base, "/v1/certmesh/web-root")).await??;
    let tls = connector_for(std::str::from_utf8(&pem)?, b"http/1.1")?;
    let stream = timeout(LIMIT, TcpStream::connect(addr))
        .await
        .map_err(|_| "TCP connection timed out.")?
        .map_err(|e| format!("TCP connection failed: {e}"))?;
    let session = timeout(
        LIMIT,
        tls.connect(ServerName::try_from(route.host.to_owned())?, stream),
    )
    .await
    .map_err(|_| "TLS handshake timed out.")?
    .map_err(|e| format!("TLS verification failed: {e}"))?;
    println!("  TLS        Verified hostname against Koi Web Root");
    let host = if route.port == 443 {
        route.host.to_owned()
    } else {
        format!("{}:{}", route.host, route.port)
    };
    let request = Request::head("/")
        .header("host", host)
        .header("connection", "close")
        .body(Empty::<Bytes>::new())?;
    let status = timeout(LIMIT, async {
        let (mut sender, connection) = http1::handshake(TokioIo::new(session)).await?;
        // Drive the connection to completion even when the server closes
        // immediately after sending the HEAD response.
        tokio::spawn(connection);
        sender
            .send_request(request)
            .await
            .map(|reply| reply.status())
    })
    .await
    .map_err(|_| "HTTP HEAD / timed out.")??;
    println!("  HTTP       HEAD / returned {status} (ordinary HTTPS)");
    if status.is_server_error() {
        return Err("The route returned a server error.".into());
    }
    Ok(())
}

fn compare_addresses(addresses: &[IpAddr], expected: IpAddr) -> Result<(), Error> {
    if addresses.is_empty() {
        return Err("System DNS returned no addresses.".into());
    }
    if addresses
        .iter()
        .any(|ip| ip.to_canonical() != expected.to_canonical())
    {
        return Err("System DNS differs from the selected route. Check the managed hosts block and local DNS overrides. No connection attempted.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_and_mixed_system_addresses_stop_before_connect() {
        let current = IpAddr::from([192, 0, 2, 2]);
        let old = IpAddr::from([192, 0, 2, 1]);
        assert!(compare_addresses(&[current], current).is_ok());
        assert!(compare_addresses(&[old], current).is_err());
        assert!(compare_addresses(&[current, old], current).is_err());
        assert!(compare_addresses(&[], current).is_err());
    }
}
