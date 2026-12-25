//! Pure-Rust systemd `sd_notify(3)` readiness and watchdog client.
//!
//! Sends datagrams directly to `$NOTIFY_SOCKET` on Unix without FFI or `unsafe`
//! code, and compiles cleanly as a no-op on non-Unix platforms.

use std::time::Duration;

/// Parses `$WATCHDOG_USEC` (if set and valid) and returns the recommended
/// heartbeat interval (half the configured watchdog timeout, clamped to at
/// least 1 second).
pub fn watchdog_interval() -> Option<Duration> {
    parse_watchdog_usec(std::env::var("WATCHDOG_USEC").ok().as_deref()?)
}

/// Pure helper parsing a `WATCHDOG_USEC` string into a heartbeat interval.
pub fn parse_watchdog_usec(raw: &str) -> Option<Duration> {
    let usec: u64 = raw.trim().parse().ok()?;
    if usec == 0 {
        return None;
    }
    let half = (usec / 2).max(1_000_000);
    Some(Duration::from_micros(half))
}

/// Notifies the service supervisor that the daemon has bound its listeners and
/// is ready to serve traffic (`READY=1`).
pub fn notify_ready() -> bool {
    notify("READY=1\nSTATUS=Serving local network fabric")
}

/// Sends a periodic watchdog keepalive (`WATCHDOG=1`).
pub fn notify_watchdog() -> bool {
    notify("WATCHDOG=1")
}

/// Notifies the service supervisor that graceful shutdown has begun (`STOPPING=1`).
pub fn notify_stopping() -> bool {
    notify("STOPPING=1\nSTATUS=Draining listeners")
}

/// Sends an arbitrary `sd_notify` payload to `$NOTIFY_SOCKET`. Returns `false`
/// when `$NOTIFY_SOCKET` is unset or on non-Unix targets.
pub fn notify(state: &str) -> bool {
    #[cfg(unix)]
    {
        let Ok(socket_path) = std::env::var("NOTIFY_SOCKET") else {
            return false;
        };
        send_to_socket(&socket_path, state)
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        false
    }
}

#[cfg(unix)]
fn send_to_socket(socket_path: &str, payload: &str) -> bool {
    use std::os::unix::net::UnixDatagram;
    if socket_path.is_empty() || (!socket_path.starts_with('/') && !socket_path.starts_with('@')) {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(abstract_name) = socket_path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let Ok(addr) = SocketAddr::from_abstract_name(abstract_name.as_bytes()) else {
            return false;
        };
        return sock.send_to_addr(payload.as_bytes(), &addr).is_ok();
    }
    sock.send_to(payload.as_bytes(), socket_path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_interval_halves_and_clamps() {
        assert_eq!(
            parse_watchdog_usec("30000000"),
            Some(Duration::from_secs(15))
        );
        assert_eq!(parse_watchdog_usec("500000"), Some(Duration::from_secs(1)));
        assert_eq!(parse_watchdog_usec("0"), None);
        assert_eq!(parse_watchdog_usec("not-a-number"), None);
    }

    #[cfg(unix)]
    #[test]
    fn send_to_unix_datagram_socket_delivers_payload() {
        use std::os::unix::net::UnixDatagram;
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&sock_path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(send_to_socket(
            sock_path.to_str().unwrap(),
            "READY=1\nWATCHDOG=1"
        ));
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\nWATCHDOG=1");
    }
}
