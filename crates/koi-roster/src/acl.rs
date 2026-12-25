//! Pure sans-I/O capability-scoped Mesh ACL policy evaluated locally against
//! signed Certmesh roster member entries and tags.

use crate::roster::MemberEntry;
use serde::{Deserialize, Serialize};

/// Maximum number of tags permitted on a single roster member.
pub const MAX_MEMBER_TAGS: usize = 16;

/// Maximum length of a single member tag (`[a-z0-9-]`, no leading/trailing `-`).
pub const MAX_TAG_LEN: usize = 32;

/// Validates one normalized machine role/capability tag.
pub fn is_valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= MAX_TAG_LEN
        && !tag.starts_with('-')
        && !tag.ends_with('-')
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Declarative per-service mesh access control policy evaluated locally over
/// mutually authenticated `KOI/2` member identities.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshAclPolicy {
    /// If non-empty (together with `allow_machines`), caller must hold at least one
    /// matching signed tag or appear in `allow_machines`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_tags: Vec<String>,
    /// Explicit tag deny list; always overrides allow lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_tags: Vec<String>,
    /// Explicit machine names or 64-hex `MachineKeyId`s allowed access.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_machines: Vec<String>,
    /// Explicit machine names or 64-hex `MachineKeyId`s denied access (always wins).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_machines: Vec<String>,
}

/// Outcome of evaluating a [`MeshAclPolicy`] against a verified roster member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshAclDecision {
    Allowed,
    Denied(String),
}

impl MeshAclDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

impl MeshAclPolicy {
    /// Default policy permitting any active joined roster member.
    pub fn allow_all_members() -> Self {
        Self::default()
    }

    /// Evaluates whether `caller` (already authenticated via ML-DSA-65 and verified
    /// active in the signed roster) is permitted to access the protected resource.
    pub fn evaluate(&self, caller: &MemberEntry) -> MeshAclDecision {
        if self.matches_machine(&self.deny_machines, caller) {
            return MeshAclDecision::Denied(format!(
                "machine `{}` is explicitly denied by mesh ACL",
                caller.name
            ));
        }
        for denied in &self.deny_tags {
            if caller.has_tag(denied) {
                return MeshAclDecision::Denied(format!(
                    "machine `{}` carries denied tag `{denied}`",
                    caller.name
                ));
            }
        }
        if self.allow_tags.is_empty() && self.allow_machines.is_empty() {
            return MeshAclDecision::Allowed;
        }
        if self.matches_machine(&self.allow_machines, caller)
            || self.allow_tags.iter().any(|tag| caller.has_tag(tag))
        {
            return MeshAclDecision::Allowed;
        }
        MeshAclDecision::Denied(format!(
            "machine `{}` does not match any allowed mesh ACL tag or identity",
            caller.name
        ))
    }

    fn matches_machine(&self, list: &[String], caller: &MemberEntry) -> bool {
        list.iter().any(|item| {
            item.eq_ignore_ascii_case(&caller.name) || item.eq_ignore_ascii_case(&caller.key_id.0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::roster::AdmissionEvidence;

    fn member(name: &str, tags: &[&str]) -> MemberEntry {
        let kp = KeyPair::generate().unwrap();
        MemberEntry {
            key_id: kp.key_id(),
            public_key: kp.public_key().clone(),
            name: name.to_owned(),
            duties: Vec::new(),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            evidence: AdmissionEvidence::Invite,
            admitted_at_ms: 1_000,
        }
    }

    #[test]
    fn acl_enforces_deny_precedence_and_tag_allowlists() {
        let server = member("db-client", &["server", "gpu"]);
        let workstation = member("dev-box", &["workstation"]);
        let kiosk = member("lobby-kiosk", &["kiosk", "server"]);

        assert!(
            MeshAclPolicy::allow_all_members()
                .evaluate(&kiosk)
                .is_allowed()
        );

        let policy = MeshAclPolicy {
            allow_tags: vec!["server".into()],
            deny_tags: vec!["kiosk".into()],
            allow_machines: vec!["dev-box".into()],
            deny_machines: vec![],
        };
        assert!(policy.evaluate(&server).is_allowed());
        assert!(policy.evaluate(&workstation).is_allowed());
        // Deny always beats allow even if the member also holds an allowed tag.
        assert!(!policy.evaluate(&kiosk).is_allowed());
    }

    #[test]
    fn tag_validation_rejects_bad_characters_and_bounds_length() {
        assert!(is_valid_tag("server"));
        assert!(is_valid_tag("gpu-node-1"));
        assert!(!is_valid_tag(""));
        assert!(!is_valid_tag("-leading"));
        assert!(!is_valid_tag("trailing-"));
        assert!(!is_valid_tag("UPPER"));
        assert!(!is_valid_tag("bad_underscore"));
        assert!(!is_valid_tag(&"a".repeat(33)));
    }
}
