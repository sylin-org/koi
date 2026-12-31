use koi_wire::Source;
use linqr::guard::{AccessDecision, ColumnUsage, Guard, GuardContributor, Permit, Veil};
use linqr::ir::ColumnDef;
use linqr::prelude::*;

pub const KOI_DOOR_OWNER: &str = "koi-door";
pub const DIRECT_OWNER: &str = "koi-direct";
pub const KOI_ROUTE_OWNER: &str = "koi-routes";
pub const OPERATOR_ROUTE_OWNER: &str = "operator-route";
pub const HEALTH_OBSERVER: &str = "koi.health";

/// Internal host namespaces, including their colon/slash descendants.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Owner {
    Host(HostOwner),
    Workload(WorkloadName),
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct WorkloadName(String);
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct HostOwner {
    pub kind: HostKind,
    name: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum HostKind {
    Builtin,
    Operator,
    DropIn,
    Engine,
    Mdns,
}
impl Owner {
    pub fn parse(name: &str) -> Self {
        let normalized = name.trim().to_ascii_lowercase();
        let kind = match normalized.split([':', '/']).next().unwrap_or_default() {
            "mdns" => HostKind::Mdns,
            "oci" | "docker" | "podman" | "kubernetes" | "k8s" => HostKind::Engine,
            "dropin" => HostKind::DropIn,
            DIRECT_OWNER | KOI_ROUTE_OWNER | KOI_DOOR_OWNER => HostKind::Builtin,
            OPERATOR_ROUTE_OWNER | "operator" => HostKind::Operator,
            _ => return Self::Workload(WorkloadName(name.to_owned())),
        };
        Self::Host(HostOwner {
            kind,
            name: name.to_owned(),
        })
    }
    pub fn as_str(&self) -> &str {
        match self {
            Self::Host(host) => &host.name,
            Self::Workload(w) => &w.0,
        }
    }
}

const HOST_OBSERVERS: &[&str] = &[
    "http-probe",
    "tcp-probe",
    "intent-ledger",
    "mdns",
    HEALTH_OBSERVER,
];

/// One prefix convention for exact owners, descendants and grants already ending in a separator.
struct OwnerGrant<'a>(&'a str);

impl OwnerGrant<'_> {
    fn matches(&self, owner: &str) -> bool {
        !self.0.is_empty()
            && owner.strip_prefix(self.0).is_some_and(|tail| {
                tail.is_empty() || self.0.ends_with([':', '/']) || tail.starts_with([':', '/'])
            })
    }
}

struct RowGrant<'a> {
    scope: Option<&'a str>,
    origin: Option<&'static str>,
    owner: Option<OwnerGrant<'a>>,
}

/// Coarse role determining which sources and mutations a caller may access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Local operator with full read and mutation access.
    Operator,
    /// Scoped workload adapter or application (e.g., Docker/Podman/K8s bridge).
    Workload,
    /// Agent-facing read + explain + prepare surface (MCP). Never approves trust.
    AgentRead,
    /// Unauthenticated LAN read-only view (Pond): mDNS-derived public rows only.
    PondReadOnly,
}

/// Authenticated caller context constructed at the transport edge.
///
/// Every query, watch, stream, and mutation executes under a `CallerContext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerContext {
    principal: String,
    pub(super) workload_grant: Option<String>,
    role: Role,
    /// Optional mandatory `network_scope` restriction sealed onto all queries.
    network_scope: Option<String>,
    /// Optional owner prefix this caller is permitted to mutate via `replace_offers`.
    allowed_owner_prefix: Option<String>,
}

impl CallerContext {
    pub fn principal(&self) -> &str {
        &self.principal
    }
    pub fn role(&self) -> Role {
        self.role
    }
    pub fn network_scope(&self) -> Option<&str> {
        self.network_scope.as_deref()
    }
    pub fn allowed_owner_prefix(&self) -> Option<&str> {
        self.allowed_owner_prefix.as_deref()
    }
    pub fn narrow_for_mcp(&self, requested_scope: Option<String>) -> Option<Self> {
        let mut narrowed = self.clone();
        match self.role {
            Role::PondReadOnly => return None,
            Role::Operator => narrowed.role = Role::AgentRead,
            Role::AgentRead | Role::Workload => {}
        }
        narrowed.network_scope = narrowed.network_scope.or(requested_scope);
        Some(narrowed)
    }

    pub fn local_operator() -> Self {
        Self {
            workload_grant: None,
            principal: "local-operator".into(),
            role: Role::Operator,
            network_scope: None,
            allowed_owner_prefix: None,
        }
    }

    pub fn scoped_reader(principal: impl Into<String>, network_scope: impl Into<String>) -> Self {
        Self {
            workload_grant: None,
            principal: principal.into(),
            role: Role::AgentRead,
            network_scope: Some(network_scope.into()),
            allowed_owner_prefix: None,
        }
    }

    pub fn workload(
        principal: impl Into<String>,
        owner_prefix: impl Into<String>,
        network_scope: Option<String>,
    ) -> Self {
        Self {
            workload_grant: None,
            principal: principal.into(),
            role: Role::Workload,
            network_scope,
            allowed_owner_prefix: Some(owner_prefix.into()),
        }
    }

    /// Scoped `Role::Workload` caller for local container bridges (`docker0`, `podman0`,
    /// or `--workload-bind`). Permits querying services/DNS, streaming host UDP, and
    /// registering any non-reserved app owner while blocking Certmesh, durable DNS,
    /// and host-internal offer owners (`mdns`, `docker`, `podman`, `koi-routes`, etc.).
    pub fn container_bridge(principal: impl Into<String>) -> Self {
        Self {
            workload_grant: None,
            principal: principal.into(),
            role: Role::Workload,
            network_scope: None,
            allowed_owner_prefix: None,
        }
    }

    pub fn pond_read_only() -> Self {
        Self {
            workload_grant: None,
            principal: "pond-lan-viewer".into(),
            role: Role::PondReadOnly,
            network_scope: Some("lan".into()),
            allowed_owner_prefix: None,
        }
    }

    /// Returns whether this caller may read the given fact table at all.
    pub fn can_read(&self, source: Source) -> bool {
        match self.role {
            Role::Operator | Role::AgentRead => true,
            Role::Workload => matches!(
                source,
                Source::Services
                    | Source::Endpoints
                    | Source::Evidence
                    | Source::Offers
                    | Source::MdnsRecords
                    | Source::DnsRecords
                    | Source::UdpBindings
                    | Source::Views
            ),
            Role::PondReadOnly => matches!(
                source,
                Source::Services | Source::Endpoints | Source::MdnsRecords
            ),
        }
    }

    /// Returns whether this caller may mutate offers owned by `owner`.
    pub fn can_mutate_owner(&self, owner: &str) -> bool {
        match self.role {
            Role::Operator => true,
            Role::Workload => {
                let normalized = owner.trim().to_ascii_lowercase();
                !normalized.is_empty()
                    && owner == owner.trim()
                    && matches!(Owner::parse(owner), Owner::Workload(_))
                    && self
                        .allowed_owner_prefix
                        .as_deref()
                        .is_none_or(|prefix| OwnerGrant(prefix).matches(owner))
            }
            Role::AgentRead | Role::PondReadOnly => false,
        }
    }

    pub(super) fn can_report_evidence(&self, owner: &str, scope: &str, observer: &str) -> bool {
        self.can_mutate_owner(owner)
            && self
                .network_scope
                .as_deref()
                .is_none_or(|expected| expected == scope)
            && !observer.trim().is_empty()
            && !HOST_OBSERVERS
                .iter()
                .any(|name| name.eq_ignore_ascii_case(observer.trim()))
    }

    fn row_grant(&self, source: Source) -> RowGrant<'_> {
        let inventory = matches!(source, Source::Services | Source::Endpoints);
        RowGrant {
            scope: (if self.role == Role::PondReadOnly {
                Some("lan")
            } else {
                self.network_scope.as_deref()
            })
            .filter(|_| source_has_network_scope(source)),
            origin: (self.role == Role::PondReadOnly && inventory).then_some("mdns"),
            owner: self
                .allowed_owner_prefix
                .as_deref()
                .filter(|_| {
                    self.role == Role::Workload
                        && (inventory || matches!(source, Source::Offers | Source::Evidence))
                })
                .map(OwnerGrant),
        }
    }

    pub(super) fn sees_row(&self, source: Source, scope: &str, origin: &str, owner: &str) -> bool {
        let grant = self.row_grant(source);
        self.can_read(source)
            && grant.scope.is_none_or(|s| s == scope)
            && grant.origin.is_none_or(|s| s == origin)
            && grant.owner.is_none_or(|p| p.matches(owner))
    }
}

fn source_has_network_scope(source: Source) -> bool {
    matches!(
        source,
        Source::Services
            | Source::Endpoints
            | Source::Evidence
            | Source::Offers
            | Source::MdnsRecords
            | Source::UdpBindings
    )
}

/// Each row type fixes its own source so a scope cannot be attached to the wrong table.
pub trait Fact: Queryable + Send + Sync + 'static {
    const SOURCE: Source;
    fn row_rule(caller: &CallerContext) -> Rule<Self>;
}

macro_rules! fact {
    ($row:ident, $source:ident $(, scope: $scope:ident)? $(, origin: $origin:ident)? $(, owner: $owner:ident)?) => {
        impl Fact for koi_wire::$row {
            const SOURCE: Source = Source::$source;

            fn row_rule(caller: &CallerContext) -> Rule<Self> {
                if !caller.can_read(Self::SOURCE) {
                    return Self::rule(|_| false);
                }
                let rule = Self::rule(|_| true);
                $(
                    let rule = match caller.row_grant(Self::SOURCE).scope {
                        Some(scope) => rule.and(|r| r.$scope == scope),
                        None => rule,
                    };
                )?
                $(
                    let rule = match caller.row_grant(Self::SOURCE).origin {
                        Some(origin) => rule.and(|r| r.$origin == origin),
                        None => rule,
                    };
                )?
                $(
                    let rule = match caller.row_grant(Self::SOURCE).owner {
                        None => rule,
                        Some(OwnerGrant("")) => Self::rule(|_| false),
                        Some(OwnerGrant(prefix)) if prefix.ends_with([':', '/']) =>
                            rule.and(|r| r.$owner.starts_with(prefix)),
                        Some(OwnerGrant(prefix)) => {
                            let colon = format!("{prefix}:");
                            let slash = format!("{prefix}/");
                            rule.and(|r| r.$owner == prefix || r.$owner.starts_with(colon.as_str()) || r.$owner.starts_with(slash.as_str()))
                        }
                    };
                )?
                rule
            }
        }
    };
}

fact!(ServiceRow, Services, scope: network_scope, origin: origin, owner: owner);
fact!(EndpointRow, Endpoints, scope: network_scope, origin: origin, owner: owner);
fact!(EvidenceRow, Evidence, scope: network_scope, owner: owner);
fact!(OfferRow, Offers, scope: network_scope, owner: owner);
fact!(MdnsRecordRow, MdnsRecords, scope: network_scope);
fact!(DnsRecordRow, DnsRecords);
fact!(MachineRow, Machines);
fact!(LinkRow, Links);
fact!(KnockRow, Knocks);
fact!(UdpBindingRow, UdpBindings, scope: network_scope);
fact!(AttentionRow, Attention);
fact!(SavedViewRow, Views);

/// Discovery omits even projectable masks so tool clients cannot probe them.
struct DiscoveryColumns;

impl<T: Fact> GuardContributor<Permit<'static, T>> for DiscoveryColumns {
    fn check_column(
        &self,
        col: &ColumnDef,
        _: ColumnUsage,
        grant: &Permit<'static, T>,
    ) -> AccessDecision {
        if grant.columns().veils(col) {
            AccessDecision::Deny("masked column".into())
        } else {
            AccessDecision::Permit
        }
    }
}

pub(super) fn discovery_permit<T: Fact>(caller: &CallerContext) -> Permit<'static, T> {
    let grant = permit_for::<T>(caller);
    grant.and(&Permit::from_guard(
        Guard::new().with(DiscoveryColumns),
        grant.clone(),
    ))
}

struct RoleColumns;

impl GuardContributor<Role> for RoleColumns {
    fn check_column(&self, col: &ColumnDef, usage: ColumnUsage, role: &Role) -> AccessDecision {
        if *role == Role::PondReadOnly
            && (matches!(
                col.path.as_slice(),
                ["owner"
                    | "generation"
                    | "checked_at_ms"
                    | "interface"
                    | "project"
                    | "readiness_path"]
            ) || (col.path == ["observer"] && usage != ColumnUsage::Project))
        {
            return AccessDecision::Deny("private attribution".into());
        }
        AccessDecision::Permit
    }

    fn veil(&self, col: &ColumnDef, role: &Role) -> Option<Veil<Role>> {
        if *role == Role::PondReadOnly && col.path == ["observer"] {
            Some(|_, _| "redacted".into())
        } else {
            None
        }
    }
}

pub(super) fn permit_for<T: Fact>(caller: &CallerContext) -> Permit<'static, T> {
    Permit::new(
        T::row_rule(caller),
        Guard::new().with(RoleColumns),
        caller.role,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_bridge_allows_app_owners_and_blocks_reserved_and_certmesh() {
        let ctx = CallerContext::container_bridge("container-bridge:docker0");
        assert!(ctx.can_read(Source::Services));
        assert!(ctx.can_read(Source::DnsRecords));
        assert!(ctx.can_read(Source::UdpBindings));
        assert!(!ctx.can_read(Source::Machines));
        assert!(!ctx.can_read(Source::Knocks));
        assert!(!ctx.can_read(Source::Links));

        assert!(ctx.can_mutate_owner("my-game-server"));
        assert!(ctx.can_mutate_owner("container:worker"));
        assert!(!ctx.can_mutate_owner(""));
        assert!(!ctx.can_mutate_owner("   "));
        for reserved in [
            "mdns",
            "docker",
            "podman",
            "kubernetes",
            "k8s:",
            "dropin",
            "koi-routes",
            "koi-door",
            "operator-route",
        ] {
            assert!(
                !ctx.can_mutate_owner(reserved),
                "reserved owner `{reserved}` must be denied"
            );
        }
    }
}
