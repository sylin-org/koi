//! A machine that holds a pin and no roster (ADR-048 section 14, Asking).
//! It has no links. It calls the addresses it was given with its request,
//! and takes any roster it is shown. A conversation it answers shows
//! nothing. It accepts nobody, so every conversation is a knock.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsAcceptor, TlsStream,
    rustls::{ClientConfig, ServerConfig},
};

use super::{
    configs, connect,
    door::{DOOR_TIME, Door, unless_gave_way},
    talk::{self, Side},
};
use crate::{
    document::{Hash, KeyId},
    keycheck::{self, Identity},
    messages::Message,
};

/// What a knock showed: the proof frames and the stamps.
pub type Shown = (Vec<Vec<u8>>, Vec<Vec<u8>>);

pub struct Asker {
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    door: Door,
}

/// Owns its request rather than borrowing it: a borrowed request gave
/// `Asking` a lifetime, and newer nightly compilers could not prove the
/// `take_proof` future `Send` for every such lifetime ("higher-ranked
/// lifetime error" at the spawns in `node.rs`).
struct Asking {
    pin: Hash,
    port: u16,
    request: Option<Vec<u8>>,
    shown: Mutex<Shown>,
}

impl Side for Asking {
    fn pin(&self) -> Option<Hash> {
        Some(self.pin)
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn accepts(&self, _key: &KeyId) -> bool {
        false
    }

    fn evidence(&self, _key: &KeyId, called: bool) -> Vec<Message> {
        // The request goes with every call, so a keeper that restarts
        // loses nothing.
        match (called, &self.request) {
            (true, Some(r)) => vec![Message::Request(r.clone())],
            _ => Vec::new(),
        }
    }

    fn take_proof(
        &self,
        _key: &KeyId,
        frames: Vec<Vec<u8>>,
    ) -> impl std::future::Future<Output = ()> + Send {
        self.shown.lock().expect("shown").0 = frames;
        std::future::ready(())
    }

    fn take_stamps(&self, stamps: Vec<Vec<u8>>) {
        self.shown.lock().expect("shown").1 = stamps;
    }

    fn take_request(&self, _key: &KeyId, _from: SocketAddr, _frame: Vec<u8>) {}
}

impl Asker {
    pub fn new(identity: &Identity) -> crate::Result<Self> {
        let (server, client) = configs(identity)?;
        Ok(Self {
            server: Arc::new(server),
            client: Arc::new(client),
            door: Door::default(),
        })
    }

    /// Calls `to`, shows the request, and returns what it was shown. Each
    /// proof frame was checked from the pin as it arrived.
    pub async fn call(
        &self,
        to: SocketAddr,
        pin: Hash,
        port: u16,
        request: Option<&[u8]>,
    ) -> io::Result<Shown> {
        let side = Asking {
            pin,
            port,
            request: request.map(<[u8]>::to_vec),
            shown: Mutex::default(),
        };
        let work = async {
            let (key, tls) = connect(&self.client, to).await?;
            talk::converse(&side, TlsStream::from(tls), key, true, to).await
        };
        timeout(DOOR_TIME, work)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(side.shown.into_inner().expect("shown"))
    }

    /// Answers one inbound conversation at the door, showing nothing, and
    /// returns what it was shown.
    pub async fn serve(&self, tcp: TcpStream, pin: Hash, port: u16) -> Option<Shown> {
        let source = tcp.peer_addr().ok()?;
        let place = self.door.enter(source.ip(), false)?;
        let side = Asking {
            pin,
            port,
            request: None,
            shown: Mutex::default(),
        };
        let work = async {
            let tls = TlsAcceptor::from(self.server.clone()).accept(tcp).await?;
            let key = keycheck::peer_key(tls.get_ref().1)
                .ok_or_else(|| io::Error::other("no machine key"))?
                .id();
            talk::converse(&side, TlsStream::from(tls), key, false, source).await
        };
        unless_gave_way(&place.gave_way, timeout(DOOR_TIME, work))
            .await?
            .ok()?
            .ok()?;
        let shown = side.shown.into_inner().expect("shown");
        (!shown.0.is_empty()).then_some(shown)
    }
}
