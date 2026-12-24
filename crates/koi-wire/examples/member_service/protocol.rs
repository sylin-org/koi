//! The IPC transport must authenticate its peer *before* invoking these functions.
//! This demo implements only a bounded, one-request HTTP/1.1 GET endpoint.
use koi_wire::member::{MAX_LINE_BYTES, Preface};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

#[derive(Debug, PartialEq, Eq)]
pub enum Caller {
    Local,
    Lan,
    Member(String),
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

// Never read past the preface. A pipelined byte belongs to the HTTP parser.
async fn line(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    for _ in 0..limit {
        let byte = stream.read_u8().await?;
        bytes.push(byte);
        if byte == b'\n' {
            return String::from_utf8(bytes).map_err(|_| denied());
        }
    }
    Err(denied())
}

pub async fn accept(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    fqdn: &str,
    own: &str,
) -> io::Result<Caller> {
    timeout(Duration::from_secs(5), async {
        let raw = line(stream, MAX_LINE_BYTES).await?;
        let Some(Preface::Member {
            name,
            caller,
            target,
        }) = Preface::parse(&raw)
        else {
            return Err(denied());
        };
        if name != fqdn || target != own || caller == own {
            return Err(denied());
        }
        let identity = Caller::Member(caller.to_owned());
        stream.write_all(format!("READY {raw}").as_bytes()).await?;
        Ok(identity)
    })
    .await?
}

pub async fn connect(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    name: &str,
    target: &str,
) -> io::Result<()> {
    let expected = Preface::Connect { name, target };
    let raw = expected.line();
    if Preface::parse(&raw) != Some(expected) {
        return Err(denied());
    }
    timeout(Duration::from_secs(5), async {
        stream.write_all(raw.as_bytes()).await?;
        if line(stream, MAX_LINE_BYTES + 6).await? != format!("READY {raw}") {
            return Err(denied());
        }
        Ok(())
    })
    .await?
}

pub async fn serve_one(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    authority: &str,
    caller: Caller,
) -> io::Result<()> {
    timeout(Duration::from_secs(5), async {
        // Accept only a bodyless GET. No forwarding, upgrades or second request.
        if line(&mut stream, 128).await? != "GET / HTTP/1.1\r\n" {
            return Err(denied());
        }
        let mut host = false;
        let mut left = 8192;
        loop {
            let header = line(&mut stream, left).await?;
            left -= header.len();
            if header == "\r\n" {
                break;
            }
            let (key, value) = header
                .strip_suffix("\r\n")
                .and_then(|s| s.split_once(':'))
                .ok_or_else(denied)?;
            let name =
                hyper::header::HeaderName::from_bytes(key.as_bytes()).map_err(|_| denied())?;
            let value = hyper::header::HeaderValue::from_str(value.trim_matches([' ', '\t']))
                .map_err(|_| denied())?;
            match name.as_str() {
                "host" if !host && value == authority => host = true,
                "connection" if value.as_bytes().eq_ignore_ascii_case(b"close") => {}
                "accept" | "user-agent" => {}
                _ => return Err(denied()),
            }
        }
        if !host {
            return Err(denied());
        }
        // This is the application's policy decision. Never take a role from HTTP.
        let body = match caller {
            Caller::Local => "local".into(),
            Caller::Lan => "lan".into(),
            Caller::Member(id) => format!("member {id}"),
        };
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
        stream.shutdown().await
    })
    .await?
}
