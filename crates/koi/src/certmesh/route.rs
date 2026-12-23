//! Authorization snapshot for one protected connection. The machine key stays
//! inside the live peer runtime and only signs this protocol's statement.
use super::CertmeshNode;
use koi_roster::{MachineKeyId, PublicKey, Signature};
use std::io;

const LABEL: &[u8] = b"koi-certmesh/protected-route/v1\0";

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Side {
    Viewer,
    Target,
}

pub(crate) struct Binding {
    hash: String,
    viewer: MachineKeyId,
    target: MachineKeyId,
    peer: PublicKey,
    side: Side,
    route: String,
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

impl CertmeshNode {
    pub(crate) fn route_current(&self, hash: &str) -> bool {
        self.current_runtime()
            .route_state(|store, _| Some(store.current()?.hash == hash))
            .unwrap_or(false)
    }

    pub(crate) fn route_identity(&self) -> Option<(String, String, String)> {
        self.current_runtime().route_state(|store, key| {
            let signed = store.current()?;
            let name = &signed.body.member(&key.key_id())?.name;
            Some((
                signed.hash.clone(),
                koi_wire::sanitize_dns_label(name),
                signed.body.suffix.clone(),
            ))
        })
    }

    pub(crate) fn route_binding(
        &self,
        side: Side,
        other: &MachineKeyId,
        route: &str,
    ) -> io::Result<Binding> {
        self.bind_route(side, other, route, "protected.")
    }

    /// A member application on the ordinary service name uses a distinct
    /// ALPN and signs that exact name, never the v1 viewer alias.
    pub(crate) fn mesh_binding(
        &self,
        side: Side,
        other: &MachineKeyId,
        route: &str,
    ) -> io::Result<Binding> {
        self.bind_route(side, other, route, "")
    }

    fn bind_route(
        &self,
        side: Side,
        other: &MachineKeyId,
        route: &str,
        namespace: &str,
    ) -> io::Result<Binding> {
        self.current_runtime()
            .route_state(|store, key| {
                let own = key.key_id();
                if other == &own || !store.is_listed(other) {
                    return None;
                }
                let signed = store.current()?;
                let (viewer, target) = match side {
                    Side::Viewer => (own, other.clone()),
                    Side::Target => (other.clone(), own),
                };
                let label = koi_wire::sanitize_dns_label(&signed.body.member(&target)?.name);
                let (prefix, domain) = route.split_once('.')?;
                if label.is_empty()
                    || prefix.is_empty()
                    || domain != format!("{namespace}{label}.{}", signed.body.suffix)
                {
                    return None;
                }
                Some(Binding {
                    hash: signed.hash.clone(),
                    viewer,
                    target,
                    peer: signed.body.member(other)?.public_key.clone(),
                    side,
                    route: route.to_owned(),
                })
            })
            .ok_or_else(denied)
    }
}

impl Binding {
    fn statement(
        &self,
        signer: Side,
        exporter: &[u8; 32],
        generation: &[u8; 16],
    ) -> io::Result<Vec<u8>> {
        let role = if signer == Side::Viewer {
            "viewer"
        } else {
            "target"
        };
        Ok(serde_json::to_vec(&(
            role,
            &self.hash,
            &self.viewer,
            &self.target,
            &self.route,
            generation,
            exporter,
        ))?)
    }

    pub(crate) fn sign(
        &self,
        node: &CertmeshNode,
        exporter: &[u8; 32],
        generation: &[u8; 16],
    ) -> io::Result<Signature> {
        let statement = self.statement(self.side, exporter, generation)?;
        node.current_runtime()
            .route_state(|store, key| {
                let expected = if self.side == Side::Viewer {
                    &self.viewer
                } else {
                    &self.target
                };
                if store.current()?.hash != self.hash || &key.key_id() != expected {
                    return None;
                }
                key.sign_with_label(LABEL, &statement).ok()
            })
            .ok_or_else(denied)
    }

    pub(crate) fn verify(
        &self,
        node: &CertmeshNode,
        exporter: &[u8; 32],
        generation: &[u8; 16],
        proof: &[u8],
    ) -> io::Result<()> {
        let signer = if self.side == Side::Viewer {
            Side::Target
        } else {
            Side::Viewer
        };
        let statement = self.statement(signer, exporter, generation)?;
        let signature = Signature::from_bytes(proof).map_err(|_| denied())?;
        self.peer
            .verify_with_label(LABEL, &statement, &signature)
            .map_err(|_| denied())?;
        if !node.route_current(&self.hash) {
            return Err(denied());
        }
        Ok(())
    }
}
