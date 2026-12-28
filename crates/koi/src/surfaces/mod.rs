pub mod cli;
mod diagnosis;
mod explain;
pub mod http;
pub mod https;
pub mod logging;
pub mod mcp;
pub(crate) mod mesh;
pub mod ui;

use std::net::SocketAddr;

pub(super) fn normalize_loopback(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => {
            SocketAddr::from(([127, 0, 0, 1], addr.port()))
        }
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, addr.port()))
        }
        _ => addr,
    }
}
