// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Permguard ID, each read in its one canonical spelling and never normalised.

use std::fmt;

/// The longest DNS name, in bytes (RFC 1035, section 2.3.4).
const ORG_LONGEST: usize = 253;

/// The longest label of a DNS name, and the longest segment of a Permguard ID.
pub(super) const SEGMENT_LONGEST: usize = 63;

/// The positions of the hyphens in a UUID's text: 8-4-4-4-12.
const UUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// Whether `text` has a UUID's shape: 36 characters with hyphens at 8, 13, 18 and 23.
pub(super) fn uuid_shaped(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36 && UUID_HYPHENS.iter().all(|at| bytes[*at] == b'-')
}

/// A UUID of any version in its one spelling: lower-case hexadecimal with hyphens, 8-4-4-4-12.
pub(crate) fn is_uuid(text: &str) -> bool {
    uuid_shaped(text)
        && text
            .bytes()
            .enumerate()
            .all(|(at, c)| UUID_HYPHENS.contains(&at) || matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// A UUID v7 with the RFC variant in its one spelling: the only UUID a name may be.
pub(super) fn is_uuid_v7(text: &str) -> bool {
    let bytes = text.as_bytes();
    is_uuid(text) && bytes[14] == b'7' && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

/// `[a-z0-9-]`, 1 to 63 characters, not starting with `-`; `ends` asks it not to end with `-`.
fn is_plain(text: &str, ends: bool) -> bool {
    (1..=SEGMENT_LONGEST).contains(&text.len())
        && !text.starts_with('-')
        && !(ends && text.ends_with('-'))
        && text
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The trust domain: a DNS name in lower-case ASCII, with no port, no user and no trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Org(String);

impl Org {
    /// Reads an org in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        // A name whose last label is all digits is an IPv4 address, never a DNS name
        // (RFC 1123, section 2.1).
        let address = text
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|c| c.is_ascii_digit()));
        (text.len() <= ORG_LONGEST
            && text.split('.').all(|label| is_plain(label, true))
            && !address)
            .then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Org {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A plain segment: `[a-z0-9-]`, 1 to 63 characters, not starting with `-`. A region is one, and
/// every segment of a [`super::PermguardIdPrefix`] after its partition.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Segment(String);

impl Segment {
    /// Reads a plain segment in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        is_plain(text, false).then(|| Self(text.to_owned()))
    }

    /// A segment written from a part already checked: a tenant, a kind, a name or an object kind.
    pub(super) fn of_checked(text: impl fmt::Display) -> Self {
        Self(text.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who owns the infrastructure: `global`, the operator's and the only one of Community, or a UUID
/// for a partition dedicated to one customer. `global` is a name, never a pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Partition {
    Global,
    /// A dedicated partition: a UUID in lower case with hyphens.
    Id(String),
}

impl Partition {
    /// Reads a partition in its one spelling: `global`, or a UUID in lower case.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "global" => Some(Self::Global),
            _ if is_uuid(text) => Some(Self::Id(text.to_owned())),
            _ => None,
        }
    }
}

impl fmt::Display for Partition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("global"),
            Self::Id(id) => f.write_str(id),
        }
    }
}

/// A tenant other than `platform`: exactly 16 decimal digits, the first not `0`, in that one
/// spelling. Which Account IDs exist is the Authority Plane's tenant directory, never the parser's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId(u64);

impl AccountId {
    /// Reads an Account ID: 16 decimal digits, the first not `0`; any other spelling is refused.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 16 || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        text.parse().ok().map(Self)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never shorter than 16 digits: the first is not `0`.
        write!(f, "{}", self.0)
    }
}

/// Who a resource is of: always the fourth segment of a Permguard ID, the value after `tenants/` in
/// a reference and after `tenant/` in a selector. `platform` is the installation's own tenant and
/// a name, never a pattern; any other is an Account ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tenant {
    Platform,
    Account(AccountId),
}

impl Tenant {
    /// Reads a tenant in its canonical form: `platform` or an Account ID; whether it exists is the
    /// tenant directory's.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "platform" => Some(Self::Platform),
            _ => AccountId::parse(text).map(Self::Account),
        }
    }
}

impl fmt::Display for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform => f.write_str("platform"),
            Self::Account(id) => id.fmt(f),
        }
    }
}

/// What an identity pool holds, the seventh segment, only after `identity-pool/{pool}/`. Every
/// object kind of the grammar is read, Enterprise's included; Community serves
/// [`ObjectKind::COMMUNITY`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// A person.
    Identity,
    /// Automation that no person runs: a script, a pipeline, the CLI or an SDK unattended.
    Workload,
    /// An application calling Planes through an SDK.
    Application,
    /// An Identity Source: what authenticates, named and recorded, never a caller.
    IdentitySource,
    /// Enterprise's: a group of a pool's principals.
    Group,
    /// Enterprise's: a role.
    Role,
    /// Enterprise's: a permission.
    Permission,
    /// Enterprise's: a service catalog.
    ServiceCatalog,
    /// Enterprise's: an AI gateway.
    AiGateway,
    /// Enterprise's: a model.
    Model,
    /// Enterprise's: an MCP gateway.
    McpGateway,
    /// Enterprise's: an MCP server.
    McpServer,
    /// Enterprise's: a tool.
    Tool,
}

impl ObjectKind {
    /// Every object kind of the grammar, Community's first.
    pub const ALL: [ObjectKind; 13] = [
        Self::Identity,
        Self::Workload,
        Self::Application,
        Self::IdentitySource,
        Self::Group,
        Self::Role,
        Self::Permission,
        Self::ServiceCatalog,
        Self::AiGateway,
        Self::Model,
        Self::McpGateway,
        Self::McpServer,
        Self::Tool,
    ];

    /// The object kinds Community serves.
    pub const COMMUNITY: [ObjectKind; 4] = [
        Self::Identity,
        Self::Workload,
        Self::Application,
        Self::IdentitySource,
    ];

    /// Reads an object kind in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Workload => "workload",
            Self::Application => "application",
            Self::IdentitySource => "identity-source",
            Self::Group => "group",
            Self::Role => "role",
            Self::Permission => "permission",
            Self::ServiceCatalog => "service-catalog",
            Self::AiGateway => "ai-gateway",
            Self::Model => "model",
            Self::McpGateway => "mcp-gateway",
            Self::McpServer => "mcp-server",
            Self::Tool => "tool",
        }
    }

    /// Whether Community serves objects of this kind.
    pub fn is_served_by_community(self) -> bool {
        Self::COMMUNITY.contains(&self)
    }

    /// Whether an object of this kind is a principal: a person or a workload. An application calls
    /// Planes too, but is never one; an Identity Source never calls.
    pub fn is_principal(self) -> bool {
        matches!(self, Self::Identity | Self::Workload)
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the identifier of a kind takes a name: there is no third rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// An instance: any number in each region, each named.
    Always,
    /// A singleton: one per partition, never named.
    Never,
}

/// What a resource is: always the fifth segment of its identifier, after the tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    PlatformPlane,
    AuthorityPlane,
    AuditPlane,
    InventoryPlane,
    ControlPlane,
    DataPlane,
    Host,
    /// A tenant's identity pool: its name is the pool, and below it its objects, each an
    /// [`ObjectKind`] with its id. A namespace, never a caller.
    IdentityPool,
    /// Enterprise's Tenant Plane: Community runs none.
    TenantPlane,
    /// An unfederated Host: named by its `host_id`, as a Host is, and admitted nowhere a Host is.
    InfrastructureHost,
}

impl Kind {
    /// Every kind of the grammar.
    pub const ALL: [Kind; 10] = [
        Self::PlatformPlane,
        Self::AuthorityPlane,
        Self::AuditPlane,
        Self::InventoryPlane,
        Self::ControlPlane,
        Self::DataPlane,
        Self::Host,
        Self::IdentityPool,
        Self::TenantPlane,
        Self::InfrastructureHost,
    ];

    /// Reads a kind in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlatformPlane => "platform-plane",
            Self::AuthorityPlane => "authority-plane",
            Self::AuditPlane => "audit-plane",
            Self::InventoryPlane => "inventory-plane",
            Self::ControlPlane => "control-plane",
            Self::DataPlane => "data-plane",
            Self::Host => "host",
            Self::IdentityPool => "identity-pool",
            Self::TenantPlane => "tenant-plane",
            Self::InfrastructureHost => "infrastructure-host",
        }
    }

    /// Whether this kind's identifier takes a name: a singleton never, an instance always.
    pub fn naming(self) -> Naming {
        match self {
            Self::PlatformPlane | Self::AuthorityPlane | Self::TenantPlane => Naming::Never,
            Self::ControlPlane
            | Self::DataPlane
            | Self::AuditPlane
            | Self::InventoryPlane
            | Self::Host
            | Self::InfrastructureHost
            | Self::IdentityPool => Naming::Always,
        }
    }

    /// Whether this kind is only ever the tenant `platform`'s: a Control Plane, a Data Plane and an
    /// identity pool are of their tenant, every other kind is `platform`'s.
    pub fn platform_only(self) -> bool {
        !matches!(
            self,
            Self::ControlPlane | Self::DataPlane | Self::IdentityPool
        )
    }

    /// Whether this kind's name is its `host_id`, a UUID v7: a Host's, federated or not.
    pub fn named_by_host_id(self) -> bool {
        matches!(self, Self::Host | Self::InfrastructureHost)
    }

    /// The port a Plane of the kind owns when an address names none; `None` for the kinds a
    /// client never reaches by resolution.
    pub fn port(self) -> Option<u16> {
        match self {
            Self::AuthorityPlane => Some(8443),
            Self::ControlPlane => Some(6443),
            Self::DataPlane => Some(7443),
            Self::AuditPlane => Some(9443),
            Self::InventoryPlane => Some(10443),
            Self::PlatformPlane => Some(11443),
            Self::Host | Self::InfrastructureHost | Self::IdentityPool | Self::TenantPlane => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
