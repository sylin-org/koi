//! The opening of every conversation and the knock (ADR-048 section 14).
//!
//! The handshake proves each side's machine key and nothing more: TLS
//! accepts any key, and acceptance is stated inside the conversation. Each
//! side writes its opening (its peer port, whether it accepts the other, the
//! versions it speaks) and reads the other's. If both accept and they share
//! a version, the conversation is a link. Otherwise it is a knock: each side
//! writes the evidence the other may see, ending with `Shown`, while it reads
//! the other's. Then each decides again. Writing and reading run at once, so
//! two sides that both show a large proof cannot block each other.

use std::{future::Future, io, net::SocketAddr};

use tokio::io::{AsyncWriteExt, split};
use tokio_rustls::TlsStream;

use crate::{
    document::{Hash, KeyId},
    link::Refusal,
    messages::{Message, Part, VERSIONS, common_version, encode, invalid, read},
    recovery::{self, Showing},
};

/// The one protocol name every conversation offers.
pub const ALPN: &[u8] = b"koi-roster/2";

pub type Tls = TlsStream<tokio::net::TcpStream>;

/// How a conversation ended.
pub enum End {
    /// Both sides accept: the stream carries the link from here.
    Link {
        tls: Box<Tls>,
        port: u16,
    },
    Refused(Refusal),
}

/// One side of a conversation: what it holds and decides.
pub trait Side: Sync {
    /// The pin proofs are checked from as they arrive, if this side holds one.
    fn pin(&self) -> Option<Hash>;
    /// This machine's peer port, stated in its opening.
    fn port(&self) -> u16;
    fn accepts(&self, key: &KeyId) -> bool;
    /// What this side shows `key` in a knock.
    fn evidence(&self, key: &KeyId, called: bool) -> Vec<Message>;
    fn take_proof(&self, key: &KeyId, frames: Vec<Vec<u8>>) -> impl Future<Output = ()> + Send;
    fn take_stamps(&self, stamps: Vec<Vec<u8>>);
    /// A join request, from the address its sender can be called at.
    fn take_request(&self, key: &KeyId, from: SocketAddr, frame: Vec<u8>);
    /// What this side shows the holder of a recovery-level key its roster
    /// names, after a knock in which the caller asked (`crate::recovery`).
    /// Nothing, for a side that holds no roster.
    fn recovery(&self) -> Option<Showing> {
        None
    }
}

async fn write<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, m: &Message) -> io::Result<()> {
    w.write_all(&encode(m)).await?;
    w.flush().await
}

/// Runs a conversation with `key`, whose handshake has finished. `source`
/// is the address the connection came from or went to.
pub async fn converse<S: Side>(
    side: &S,
    tls: Tls,
    key: KeyId,
    called: bool,
    source: SocketAddr,
) -> io::Result<End> {
    let pin = side.pin();
    let binding = recovery::binding(&tls)?;
    let (mut r, mut w) = split(tls);
    let accepts = side.accepts(&key);
    write(
        &mut w,
        &Message::Open {
            port: side.port(),
            accepts,
            versions: VERSIONS.to_vec(),
        },
    )
    .await?;
    let Some(Message::Open {
        port,
        accepts: they_accept,
        versions,
    }) = read(&mut r, Part::Opening, pin.as_ref()).await?
    else {
        return Err(invalid("no opening"));
    };
    if common_version(VERSIONS, &versions).is_none() {
        return Ok(End::Refused(Refusal::NoCommonVersion));
    }
    let callable = SocketAddr::new(source.ip(), port);
    let mut recover = false;
    let (accepts, they_accept) = if accepts && they_accept {
        (true, true)
    } else {
        let showing = async {
            for m in side.evidence(&key, called) {
                write(&mut w, &m).await?;
            }
            write(&mut w, &Message::Shown).await
        };
        let taking = async {
            let (mut proof, mut stamps, mut request) = (false, false, false);
            let recover = &mut recover;
            loop {
                match read(&mut r, Part::Knock, pin.as_ref()).await? {
                    Some(Message::Shown) => return Ok(()),
                    Some(Message::Proof(frames)) if !proof => {
                        proof = true;
                        side.take_proof(&key, frames).await;
                    }
                    Some(Message::Stamps(s)) if !stamps => {
                        stamps = true;
                        side.take_stamps(s);
                    }
                    Some(Message::Request(frame)) if !request => {
                        request = true;
                        side.take_request(&key, callable, frame);
                    }
                    Some(Message::Recover) if !*recover => *recover = true,
                    _ => return Err(invalid("knock out of order")),
                }
            }
        };
        tokio::try_join!(showing, taking)?;
        let accepts = side.accepts(&key);
        write(&mut w, &Message::Decide(accepts)).await?;
        let Some(Message::Decide(they_accept)) = read(&mut r, Part::Knock, pin.as_ref()).await?
        else {
            return Err(invalid("no decision"));
        };
        if recover
            && !(accepts && they_accept)
            && let Some(showing) = side.recovery()
        {
            recovery::answer(&mut r, &mut w, &binding, &key, showing).await?;
        }
        (accepts, they_accept)
    };
    Ok(match (accepts, they_accept) {
        (true, true) => End::Link {
            tls: Box::new(r.unsplit(w)),
            port,
        },
        (true, false) => End::Refused(Refusal::ByPeer),
        _ => End::Refused(Refusal::ByThis),
    })
}
