//! Guests and appliances (ADR-048 sections 5 and 6, plan Phase 8).
//!
//! A guest is a roster entry with a name, an address and the route its
//! certificate takes, and no machine key: Koi cannot verify it by key, and
//! it holds no grant. Three routes, best first:
//!
//! - **ACME** with an external account binding, from the member that holds
//!   the guest-issuer duty, at the role name `acme.<suffix>`. The issuer's
//!   authority is limited to that role name and the ACME guests' names. The
//!   roster records each guest's account key, so the duty moves by one
//!   approval and the appliance renews against the new holder unchanged.
//! - **A signing request** the operator's computer signs.
//! - **A bundle** Koi makes, where the key crosses once. Its certificate
//!   carries [`super::pki::BUNDLE_LABEL`] in its subject, so the label shows
//!   wherever the certificate is shown.
//!
//! **The binding is the one secret that moves.** The issuer creates it and
//! releases it once, to a request an operator key signed, over the mesh's
//! own link. It admits one account, for one guest's name, within
//! [`BINDING`]; then it is spent (W6).
//!
//! **What row 0.9 decides lives in [`POLICY`]**: the challenges an order
//! offers and how long a guest's ACME certificate lasts. Both challenges are
//! checked against the guest's roster address, never a name a resolver
//! gives, so a forged DNS answer cannot pass one.

use std::{collections::BTreeMap, time::Duration};

use aws_lc_rs::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Point, host};
use crate::{
    Result,
    document::{
        self as doc, Duties, GUEST_ISSUER_ROLE, GuestRoute, Hash, KeyId, Member, Role, Roster,
    },
};

/// A challenge an order for a guest's name offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// The issuer fetches `http://<guest address>/.well-known/acme-challenge/<token>`.
    Http01,
    /// The issuer asks the guest's address on port 53 for
    /// `_acme-challenge.<name>` TXT: the appliance's own resolver answers.
    Dns01,
}

/// What row 0.9 decides for a real gateway, in one place.
pub struct Policy {
    /// The challenges each order offers, in this order. Any one proves the
    /// name.
    pub challenges: &'static [Challenge],
    /// How long a guest's ACME certificate lasts. The appliance's ACME
    /// client must renew before then on its own schedule.
    pub certificate: Duration,
}

/// Until row 0.9 answers on the gateway: both challenges, and certificates
/// of 30 days, which lego's default (renew below 30 days) renews on every
/// run and an appliance renewing every 10 days keeps fresh.
pub const POLICY: Policy = Policy {
    challenges: &[Challenge::Http01, Challenge::Dns01],
    certificate: Duration::from_secs(30 * 86_400),
};

/// How long a binding can be redeemed: one sitting at the appliance.
pub const BINDING: Duration = Duration::from_secs(3600);
/// How far a binding request's time may be from the issuer's clock (the
/// plan's clock tolerance).
pub const REQUEST_TOLERANCE_MS: u64 = 5 * 60 * 1000;
/// Bindings an issuer holds at once; the oldest goes first.
pub const MAX_BINDINGS: usize = 16;
/// A signing-request or bundle certificate: a person renews it, so it
/// lasts as long as a machine authority with a keeper.
pub const MANUAL_CERTIFICATE: Duration = Duration::from_secs(90 * 86_400);
/// The label a binding request is signed under.
pub const BINDING_LABEL: &[u8] = b"koi-certmesh/guest-binding/v1\0";

/// Why a binding is refused (W6). The same words for each, so a caller
/// learns nothing about which bindings exist.
pub const BINDING_REFUSED: &str = "no such binding: it is unknown, used or expired";

/// The issuer's role name under the suffix.
pub fn role_host(suffix: &str) -> String {
    host(GUEST_ISSUER_ROLE, suffix)
}

/// The member that holds the guest-issuer duty, if any serves.
pub fn issuer(roster: &Roster) -> Option<&Member> {
    roster
        .members
        .iter()
        .find(|m| m.duties.has(Duties::GUEST_ISSUER) && m.role == Role::Member)
}

/// The names the guest issuer's authority permits: its role name and each
/// ACME guest's name, sorted.
pub fn guest_names(roster: &Roster) -> Vec<String> {
    let suffix = &roster.authority.suffix;
    let mut names: Vec<String> = std::iter::once(role_host(suffix))
        .chain(
            roster
                .guests
                .iter()
                .filter(|g| g.route == GuestRoute::Acme)
                .map(|g| host(&g.name, suffix)),
        )
        .collect();
    names.sort();
    names
}

/// The route's word, with the bundle's label wherever it is shown.
pub fn route_word(route: GuestRoute) -> &'static str {
    match route {
        GuestRoute::Acme => "acme",
        GuestRoute::SigningRequest => "signing-request",
        GuestRoute::Bundle => "bundle (weakest route: the key was made by Koi and crossed once)",
    }
}

/// A route from its word.
pub fn route_of(word: &str) -> Option<GuestRoute> {
    match word {
        "acme" => Some(GuestRoute::Acme),
        "signing-request" | "csr" => Some(GuestRoute::SigningRequest),
        "bundle" => Some(GuestRoute::Bundle),
        _ => None,
    }
}

/// The RFC 7638 thumbprint of a P-256 account key, base64url: the ACME
/// account's id.
pub fn thumbprint(point: &Point) -> String {
    let canonical = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        URL_SAFE_NO_PAD.encode(&point[1..33]),
        URL_SAFE_NO_PAD.encode(&point[33..65])
    );
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, canonical.as_bytes()))
}

/// The point of a JWK's base64url coordinates.
pub fn point_of_jwk(x: &str, y: &str) -> Option<Point> {
    let (x, y) = (
        URL_SAFE_NO_PAD.decode(x).ok()?,
        URL_SAFE_NO_PAD.decode(y).ok()?,
    );
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut p = [0u8; doc::POINT];
    p[0] = 4;
    p[1..33].copy_from_slice(&x);
    p[33..].copy_from_slice(&y);
    Some(p)
}

/// The JWK coordinates of a point, base64url.
pub fn jwk_of(point: &Point) -> (String, String) {
    (
        URL_SAFE_NO_PAD.encode(&point[1..33]),
        URL_SAFE_NO_PAD.encode(&point[33..65]),
    )
}

fn binding_message(issuer: &KeyId, name: &str, at_ms: u64) -> Vec<u8> {
    let mut m = BINDING_LABEL.to_vec();
    m.extend_from_slice(issuer);
    m.extend_from_slice(&at_ms.to_be_bytes());
    m.extend_from_slice(name.as_bytes());
    m
}

/// The operator's request for a binding: the issuer's key, the guest's
/// name and the time, signed by an operator key. It travels on the link to
/// the issuer as the call `web-guest-binding`.
pub fn binding_request(
    key: &aws_lc_rs::signature::PqdsaKeyPair,
    issuer: &KeyId,
    name: &str,
    at_ms: u64,
) -> Result<Value> {
    use aws_lc_rs::signature::KeyPair;
    let public = doc::PublicKey::from_slice(key.public_key().as_ref())?;
    let mut signature = vec![0; doc::SIGNATURE];
    let n = key
        .sign(&binding_message(issuer, name, at_ms), &mut signature)
        .map_err(|_| "Could not sign the binding request")?;
    signature.truncate(n);
    Ok(json!({
        "op": "web-guest-binding",
        "name": name,
        "at_ms": at_ms,
        "signer": doc::hex(&public.id()),
        "signature": STANDARD.encode(&signature),
    }))
}

/// Checks a binding request on the issuer, `me`, against its current
/// roster: an operator or recovery key the roster names signed it, within
/// the clock tolerance, for an ACME guest the roster lists, while `me`
/// holds the duty. Returns the guest's name and the request's hash, which
/// the issuer remembers so the same request releases nothing twice.
pub fn check_binding_request(
    roster: &Roster,
    me: &KeyId,
    call: &Value,
    now_ms: u64,
) -> std::result::Result<(String, Hash), String> {
    if issuer(roster).map(|m| m.key) != Some(*me) {
        return Err("this machine does not hold the guest-issuer duty".into());
    }
    let name = call
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| n.len() <= doc::MAX_LABEL)
        .ok_or("name the guest")?;
    let at_ms = call.get("at_ms").and_then(Value::as_u64).ok_or("no time")?;
    if at_ms.abs_diff(now_ms) > REQUEST_TOLERANCE_MS {
        return Err("the binding request's time is not this machine's".into());
    }
    let signer = call
        .get("signer")
        .and_then(Value::as_str)
        .and_then(|h| crate::runtime::parse_pin(h).ok())
        .ok_or("name the signing key")?;
    let signature = call
        .get("signature")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 2 * doc::SIGNATURE)
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or("no signature")?;
    let key = roster
        .authority
        .operators
        .iter()
        .map(|o| &o.key)
        .chain(roster.authority.recovery.iter().map(|k| &k.key))
        .find(|k| k.id() == signer)
        .ok_or("no key this roster names signed the binding request")?;
    let message = binding_message(me, name, at_ms);
    crate::chain::verify_signature(key, &message, &signature)
        .map_err(|_| "the binding request's signature does not verify")?;
    let guest = roster
        .guests
        .iter()
        .find(|g| g.name == name)
        .ok_or("the roster lists no guest of that name")?;
    if guest.route != GuestRoute::Acme {
        return Err("that guest's route is not ACME".into());
    }
    let mut h = message;
    h.extend_from_slice(&signature);
    let hash: Hash = digest::digest(&digest::SHA256, &h)
        .as_ref()
        .try_into()
        .expect("SHA-256");
    Ok((name.to_owned(), hash))
}

struct Binding {
    kid: String,
    name: String,
    mac: Zeroizing<Vec<u8>>,
    until_ms: u64,
}

/// The issuer's bindings, the requests it already answered, and the
/// accounts bound here that no roster records yet.
#[derive(Default)]
pub struct Desk {
    bindings: Vec<Binding>,
    answered: BTreeMap<Hash, u64>,
    /// Accounts bound here, by guest name, until a roster records them.
    pub accounts: BTreeMap<String, Point>,
}

/// A binding as it is released, once.
pub struct Released {
    pub kid: String,
    pub mac: Zeroizing<Vec<u8>>,
    pub until_ms: u64,
}

impl Desk {
    /// Releases a new binding for `name` to a checked request, once: the
    /// same request is refused again. A binding not yet redeemed for the
    /// same name is replaced.
    pub fn release(
        &mut self,
        name: &str,
        request: Hash,
        now_ms: u64,
    ) -> std::result::Result<Released, String> {
        self.answered
            .retain(|_, t| *t + 2 * REQUEST_TOLERANCE_MS > now_ms);
        if self.answered.contains_key(&request) {
            return Err("this binding request was answered already".into());
        }
        let rng = SystemRandom::new();
        let mut id = [0u8; 16];
        let mut mac = Zeroizing::new(vec![0u8; 32]);
        rng.fill(&mut id).map_err(|_| "no random source")?;
        rng.fill(&mut mac).map_err(|_| "no random source")?;
        self.answered.insert(request, now_ms);
        self.bindings
            .retain(|b| b.name != name && b.until_ms > now_ms);
        if self.bindings.len() >= MAX_BINDINGS {
            self.bindings.remove(0);
        }
        let until_ms = now_ms + BINDING.as_millis() as u64;
        let kid = URL_SAFE_NO_PAD.encode(id);
        self.bindings.push(Binding {
            kid: kid.clone(),
            name: name.to_owned(),
            mac: mac.clone(),
            until_ms,
        });
        Ok(Released { kid, mac, until_ms })
    }

    /// Redeems the binding `kid` for `account`, when `mac_ok` accepts its
    /// key: the binding is spent and the account is tied to its guest's
    /// name. Unknown, spent and expired bindings are refused alike (W6).
    pub fn redeem(
        &mut self,
        kid: &str,
        account: Point,
        mac_ok: &dyn Fn(&[u8]) -> bool,
        now_ms: u64,
    ) -> std::result::Result<String, &'static str> {
        self.bindings.retain(|b| b.until_ms > now_ms);
        let i = self
            .bindings
            .iter()
            .position(|b| b.kid == kid)
            .ok_or(BINDING_REFUSED)?;
        if !mac_ok(&self.bindings[i].mac) {
            return Err(BINDING_REFUSED);
        }
        let b = self.bindings.remove(i);
        self.accounts.insert(b.name.clone(), account);
        Ok(b.name)
    }

    /// Forgets accounts the roster now records, and those of guests it no
    /// longer lists.
    pub fn settle(&mut self, roster: &Roster) {
        self.accounts.retain(|name, point| {
            roster
                .guests
                .iter()
                .find(|g| &g.name == name)
                .is_some_and(|g| g.account.as_ref() != Some(point))
        });
    }

    /// The guest whose account is `account_id`: recorded in the roster, or
    /// bound here and not recorded yet.
    pub fn guest_of<'r>(&self, roster: &'r Roster, account_id: &str) -> Option<&'r doc::Guest> {
        roster
            .guests
            .iter()
            .filter(|g| g.route == GuestRoute::Acme)
            .find(|g| {
                let bound = self.accounts.get(&g.name);
                g.account
                    .iter()
                    .chain(bound)
                    .any(|p| thumbprint(p) == account_id)
            })
    }

    /// The account key whose id is `account_id`, for a request signed by
    /// it on any issuer that held the duty.
    pub fn account(&self, roster: &Roster, account_id: &str) -> Option<Point> {
        roster
            .guests
            .iter()
            .filter_map(|g| g.account)
            .chain(self.accounts.values().copied())
            .find(|p| thumbprint(p) == account_id)
    }
}

/// The names `account_id` may hold now: only its own guest's name, under
/// the suffix (W6: a binding cannot obtain another name).
pub fn authorize(
    desk: &Desk,
    roster: &Roster,
    account_id: &str,
    asked: &[String],
) -> std::result::Result<Vec<String>, String> {
    let guest = desk
        .guest_of(roster, account_id)
        .ok_or("this account is bound to no guest the roster lists")?;
    let own = host(&guest.name, &roster.authority.suffix);
    match asked
        .iter()
        .find(|n| n.trim_end_matches('.').to_ascii_lowercase() != own)
    {
        Some(n) => Err(format!("{n} is not this guest's name ({own})")),
        None if asked.is_empty() => Err("name the guest's name".into()),
        None => Ok(vec![own]),
    }
}
