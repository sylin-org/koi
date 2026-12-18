//! Grants across the mesh (ADR-048 invariant 5, plan Phase 5).
//!
//! Membership grants nothing. A destination keeps, in its own journal, what
//! each member may do there, against that member's machine key. The member's
//! own Joined link carries each operation, so the handshake has already
//! proved the key, and setting a grant up moves no file and no token between
//! machines: the destination's local administrator names the member and the
//! operation, and the member asks.
//!
//! A record names the destination it was made on. A record copied to another
//! machine names a destination that is not that machine, and grants nothing
//! there (R13). A removed member has no link, so it has no connection that
//! could carry a call; a member whose roster is not fresh is not accepted.
//! Each call is checked at the moment it arrives, so removing the member or
//! the grant ends the access with the next call.
//!
//! The operations are the smallest set the Certmesh domain can answer from
//! its own state, with no other domain behind it: `status`, this machine's
//! Certmesh state and its attention list, which is what an operator needs to
//! look at a machine from another one. Every other operation would cross a
//! domain boundary and waits for a phase that names it.

use serde::{Deserialize, Serialize};

use crate::document::{self as doc, KeyId, MAX_MEMBERS};

/// The operations a destination can grant.
pub const OPERATIONS: [&str; 1] = ["status"];
/// The most grant records a machine keeps: one per member it could list.
pub const MAX_GRANTS: usize = MAX_MEMBERS;

/// What a destination lets one member do there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// The key id, in hex, of the machine that made the grant. It grants
    /// nothing on any other machine.
    pub at: String,
    /// The member's machine key id, in hex.
    pub key: String,
    /// The member's roster name when the grant was made, for people.
    pub name: String,
    /// What it may do here, from [`OPERATIONS`].
    pub operations: Vec<String>,
}

/// One call on a Joined link: `{"op": "status"}`. Nothing else is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    op: String,
}

/// The operation a member's call asks for, or why it is refused. Reads any
/// bytes a member sends, up to the link's call limit.
pub fn parse_call(body: &[u8]) -> Result<&'static str, &'static str> {
    let call: Call =
        serde_json::from_slice(body).map_err(|_| "A call is one JSON object naming an op")?;
    OPERATIONS
        .into_iter()
        .find(|o| *o == call.op)
        .ok_or("This machine grants no such operation")
}

/// A call's bytes, as a member sends them.
pub fn call(op: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "op": op })).unwrap_or_default()
}

/// Whether the machine `at` granted `op` to `key`.
pub fn allows(grants: &[Grant], at: &KeyId, key: &KeyId, op: &str) -> bool {
    let (at, key) = (doc::hex(at), doc::hex(key));
    grants
        .iter()
        .any(|g| g.at == at && g.key == key && g.operations.iter().any(|o| o == op))
}

/// Checks the asked operations: each named, each grantable.
pub fn operations(asked: &[String]) -> Result<Vec<String>, String> {
    if asked.is_empty() {
        return Err(format!(
            "Name an operation to grant: {}",
            OPERATIONS.join(", ")
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for a in asked {
        if !OPERATIONS.contains(&a.as_str()) {
            return Err(format!(
                "{a} is not an operation a machine grants. The operations are: {}",
                OPERATIONS.join(", ")
            ));
        }
        if !out.contains(a) {
            out.push(a.clone());
        }
    }
    Ok(out)
}
