// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Workload identifiers, their prefixes and the references below a Plane, in their one canonical
//! form: `permguard://{org}/{partition}/{region}/{kind}[/{name}]`. Any other spelling is refused
//! `invalid_argument`, never normalised; every accepted text writes back unchanged.
//!
//! The three forms are apart: an identifier names a workload, a prefix ends with `/` and covers
//! the identifiers under it segment by segment, and a reference names a tenant, a zone or a ledger
//! of a Plane, always under `profile/native`. A text of one form is refused as the other two.

use std::fmt;
use std::str::FromStr;

use crate::error::Refusal;

pub(crate) const SCHEME: &str = "permguard://";
/// The longest text of any form, in bytes, as a SPIFFE ID.
pub const MAX_BYTES: usize = 2048;

/// What a workload is: always the fourth segment of its identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    PlatformPlane,
    AuthorityPlane,
    AuditPlane,
    InventoryPlane,
    ControlPlane,
    DataPlane,
    Host,
    Application,
    TenantPlane,
    /// An unfederated Host: named by its `host_id`, as a Host is, and admitted nowhere a Host is.
    InfrastructureHost,
}

/// Whether a kind's identifiers take a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// Many of the kind run: each is named.
    Always,
    /// One per partition: never named.
    Never,
    /// One active per partition: named only as a successor of the one before it.
    Successor,
}

impl Kind {
    const ALL: [Kind; 10] = [
        Kind::PlatformPlane,
        Kind::AuthorityPlane,
        Kind::AuditPlane,
        Kind::InventoryPlane,
        Kind::ControlPlane,
        Kind::DataPlane,
        Kind::Host,
        Kind::Application,
        Kind::TenantPlane,
        Kind::InfrastructureHost,
    ];

    /// The kind's segment.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::PlatformPlane => "platform-plane",
            Kind::AuthorityPlane => "authority-plane",
            Kind::AuditPlane => "audit-plane",
            Kind::InventoryPlane => "inventory-plane",
            Kind::ControlPlane => "control-plane",
            Kind::DataPlane => "data-plane",
            Kind::Host => "host",
            Kind::Application => "application",
            Kind::TenantPlane => "tenant-plane",
            Kind::InfrastructureHost => "infrastructure-host",
        }
    }

    /// Whether its identifiers take a name.
    pub fn naming(self) -> Naming {
        match self {
            Kind::PlatformPlane | Kind::AuthorityPlane | Kind::TenantPlane => Naming::Never,
            Kind::AuditPlane | Kind::InventoryPlane => Naming::Successor,
            Kind::ControlPlane
            | Kind::DataPlane
            | Kind::Host
            | Kind::InfrastructureHost
            | Kind::Application => Naming::Always,
        }
    }

    /// The port a Plane of the kind owns when an address names none.
    pub fn port(self) -> Option<u16> {
        match self {
            Kind::PlatformPlane => Some(11443),
            Kind::AuthorityPlane => Some(8443),
            Kind::AuditPlane => Some(9443),
            Kind::InventoryPlane => Some(10443),
            Kind::ControlPlane => Some(6443),
            Kind::DataPlane => Some(7443),
            Kind::Host | Kind::InfrastructureHost | Kind::Application | Kind::TenantPlane => None,
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who owns the infrastructure: `global`, the operator's, or a UUID dedicated to one customer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Partition {
    Global,
    Id(String),
}

impl Partition {
    fn parse(text: &str) -> Option<Self> {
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

/// Who uses the infrastructure: `administration`, who runs it, `application`, or a UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Tenant {
    Administration,
    Application,
    Id(String),
}

impl Tenant {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "administration" => Some(Self::Administration),
            "application" => Some(Self::Application),
            _ if is_uuid(text) => Some(Self::Id(text.to_owned())),
            _ => None,
        }
    }
}

impl fmt::Display for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Administration => f.write_str("administration"),
            Self::Application => f.write_str("application"),
            Self::Id(id) => f.write_str(id),
        }
    }
}

/// A principal of a tenant at the Authority Plane: a person, or a tenant's automation that no
/// person runs, a script, a pipeline, a client run unattended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Principal {
    /// `identity`: a person.
    Identity,
    /// `workload`: a tenant's automation.
    Workload,
}

impl Principal {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "identity" => Some(Self::Identity),
            "workload" => Some(Self::Workload),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Workload => "workload",
        }
    }
}

/// A workload's identifier: a Plane, a Host, an application or a principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Identifier {
    org: String,
    partition: Partition,
    region: String,
    kind: Kind,
    tenant: Option<Tenant>,
    principal: Option<Principal>,
    name: Option<String>,
}

impl Identifier {
    /// Reads `text`, refused `invalid_argument` unless it is an identifier in its canonical form.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let refused = || invalid_argument("identifier", text);
        let (org, path) = front(text).ok_or_else(refused)?;
        let path = path
            .filter(|path| !path.ends_with('/'))
            .ok_or_else(refused)?;
        let segments: Vec<&str> = path.split('/').collect();
        identifier_of(org, &segments).ok_or_else(refused)
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn partition(&self) -> &Partition {
        &self.partition
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The tenant of a principal, or of a tenant's application.
    pub fn tenant(&self) -> Option<&Tenant> {
        self.tenant.as_ref()
    }

    pub fn principal(&self) -> Option<Principal> {
        self.principal
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The segments after the partition, as a prefix compares them.
    fn path(&self) -> Vec<String> {
        let mut path = vec![self.region.clone(), self.kind.as_str().to_owned()];
        if let Some(tenant) = &self.tenant {
            path.push("tenants".to_owned());
            path.push(tenant.to_string());
        }
        if let Some(principal) = self.principal {
            path.push(principal.as_str().to_owned());
        }
        if let Some(name) = &self.name {
            path.push(name.clone());
        }
        path
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SCHEME}{}/{}/{}",
            self.org,
            self.partition,
            self.path().join("/")
        )
    }
}

impl FromStr for Identifier {
    type Err = Refusal;

    fn from_str(text: &str) -> Result<Self, Refusal> {
        Self::parse(text)
    }
}

/// An identifier prefix: whole segments ending with `/`, covering every identifier under it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Prefix {
    org: String,
    partition: Partition,
    segments: Vec<String>,
}

impl Prefix {
    /// Reads `text`, refused `invalid_argument` unless it is a prefix in its canonical form.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        Self::read(text).ok_or_else(|| invalid_argument("prefix", text))
    }

    fn read(text: &str) -> Option<Self> {
        let (org, path) = front(text)?;
        let path = path?.strip_suffix('/')?;
        let segments: Vec<&str> = path.split('/').collect();
        let (partition, rest) = segments.split_first()?;
        let partition = Partition::parse(partition)?;
        if !rest.iter().all(|segment| is_segment(segment)) {
            return None;
        }
        if let [_, kind, tail @ ..] = rest {
            let kind = Kind::parse(kind)?;
            // Some identifier of the kind must be longer than the prefix and start with it.
            if matches!(kind, Kind::PlatformPlane | Kind::TenantPlane) {
                return None;
            }
            if let [first, below @ ..] = tail {
                let tenants = *first == "tenants";
                if !(tenants && matches!(kind, Kind::Application | Kind::AuthorityPlane)) {
                    return None;
                }
                if let [tenant, after @ ..] = below {
                    let tenant = Tenant::parse(tenant)?;
                    let fits = match kind {
                        Kind::Application => after.is_empty() && tenant != Tenant::Administration,
                        _ => match after {
                            [] => true,
                            [principal] => Principal::parse(principal).is_some(),
                            _ => false,
                        },
                    };
                    if !fits {
                        return None;
                    }
                }
            }
        }
        Some(Self {
            org: org.to_owned(),
            partition,
            segments: rest.iter().map(|segment| (*segment).to_owned()).collect(),
        })
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn partition(&self) -> &Partition {
        &self.partition
    }

    /// The segments after the partition.
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Whether `identifier` is under this prefix, compared segment by segment.
    pub fn covers(&self, identifier: &Identifier) -> bool {
        let path = identifier.path();
        self.org == identifier.org
            && self.partition == identifier.partition
            && path.len() > self.segments.len()
            && path[..self.segments.len()] == self.segments[..]
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}/", self.org, self.partition)?;
        for segment in &self.segments {
            write!(f, "{segment}/")?;
        }
        Ok(())
    }
}

impl FromStr for Prefix {
    type Err = Refusal;

    fn from_str(text: &str) -> Result<Self, Refusal> {
        Self::parse(text)
    }
}

/// A tenant, a zone or a ledger of a Plane: the Plane's identifier, `tenants/{tenant}`, then, on a
/// Control or Data Plane, `profile/native` and `zones/{zone}`, then, on a Control Plane only,
/// `ledgers/{ledger}` and an optional `@{ref}`. Never an identifier: a token's `resource` is its
/// [`Reference::identifier`] alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    identifier: Identifier,
    tenant: Tenant,
    zone: Option<String>,
    ledger: Option<String>,
    at: Option<String>,
}

impl Reference {
    /// Reads `text`, refused `invalid_argument` unless it is a reference in its canonical form:
    /// another resource profile than `native`, or none where a zone follows, is refused.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        Self::read(text).ok_or_else(|| invalid_argument("reference", text))
    }

    /// The tenant `tenant` of the Plane `identifier`.
    pub fn tenant_of(identifier: Identifier, tenant: Tenant) -> Result<Self, Refusal> {
        let reference = Self {
            identifier,
            tenant,
            zone: None,
            ledger: None,
            at: None,
        };
        Self::parse(&reference.to_string())
    }

    /// The zone `zone` of `tenant`, on the Control or Data Plane `identifier`, in the native form.
    pub fn zone_of(identifier: Identifier, tenant: Tenant, zone: &str) -> Result<Self, Refusal> {
        let reference = Self {
            identifier,
            tenant,
            zone: Some(zone.to_owned()),
            ledger: None,
            at: None,
        };
        Self::parse(&reference.to_string())
    }

    /// The ledger `ledger` of this zone reference, on a Control Plane, at `at` when given.
    pub fn ledger(&self, ledger: &str, at: Option<&str>) -> Result<Self, Refusal> {
        let reference = Self {
            ledger: Some(ledger.to_owned()),
            at: at.map(str::to_owned),
            ..self.clone()
        };
        Self::parse(&reference.to_string())
    }

    fn read(text: &str) -> Option<Self> {
        let (org, path) = front(text)?;
        let (path, at) = match path?.split_once('@') {
            Some((path, at)) => (path, Some(at)),
            None => (path?, None),
        };
        if path.ends_with('/') {
            return None;
        }
        let segments: Vec<&str> = path.split('/').collect();
        let kind = Kind::parse(segments.get(2)?)?;
        let named = match kind {
            Kind::ControlPlane | Kind::DataPlane => 1,
            Kind::AuthorityPlane => 0,
            Kind::AuditPlane | Kind::InventoryPlane => {
                usize::from(segments.len() > 3 && segments[3] != "tenants")
            }
            _ => return None,
        };
        let (plane, below) = segments.split_at_checked(3 + named)?;
        let identifier = identifier_of(org, plane)?;
        let [tenants, tenant, after @ ..] = below else {
            return None;
        };
        if *tenants != "tenants" {
            return None;
        }
        let tenant = Tenant::parse(tenant)?;
        let (zone, ledger) = match after {
            [] => (None, None),
            ["profile", "native", "zones", zone, rest @ ..]
                if matches!(kind, Kind::ControlPlane | Kind::DataPlane) =>
            {
                let zone = catalog(zone)?;
                match rest {
                    [] => (Some(zone), None),
                    ["ledgers", ledger] if kind == Kind::ControlPlane => {
                        (Some(zone), Some(catalog(ledger)?))
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        if let Some(at) = at {
            let fits = ledger.is_some()
                && !at.is_empty()
                && at.len() <= 255
                && at.split('/').all(is_ref_segment);
            if !fits {
                return None;
            }
        }
        Some(Self {
            identifier,
            tenant,
            zone,
            ledger,
            at: at.map(str::to_owned),
        })
    }

    /// The Plane that holds it: the `resource` a token toward it is asked for.
    pub fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    pub fn tenant(&self) -> &Tenant {
        &self.tenant
    }

    /// The zone, by name or id.
    pub fn zone(&self) -> Option<&str> {
        self.zone.as_deref()
    }

    /// The ledger, by name or id.
    pub fn ledger_name(&self) -> Option<&str> {
        self.ledger.as_deref()
    }

    /// The ref after `@`.
    pub fn at(&self) -> Option<&str> {
        self.at.as_deref()
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/tenants/{}", self.identifier, self.tenant)?;
        if let Some(zone) = &self.zone {
            write!(f, "/profile/native/zones/{zone}")?;
        }
        if let Some(ledger) = &self.ledger {
            write!(f, "/ledgers/{ledger}")?;
        }
        if let Some(at) = &self.at {
            write!(f, "@{at}")?;
        }
        Ok(())
    }
}

impl FromStr for Reference {
    type Err = Refusal;

    fn from_str(text: &str) -> Result<Self, Refusal> {
        Self::parse(text)
    }
}

fn invalid_argument(form: &str, text: &str) -> Refusal {
    Refusal::validation(
        Refusal::INVALID_ARGUMENT,
        format!("{text:?} is not a {form} in its canonical form"),
    )
}

/// The org and the path after it: the checks every form shares.
fn front(text: &str) -> Option<(&str, Option<&str>)> {
    if text.len() > MAX_BYTES {
        return None;
    }
    let rest = text.strip_prefix(SCHEME)?;
    if rest.contains(['%', '*', '?', '#']) {
        return None;
    }
    let (org, path) = match rest.split_once('/') {
        Some((org, path)) => (org, Some(path)),
        None => (rest, None),
    };
    is_org(org).then_some((org, path))
}

/// The identifier of `org` whose segments after it are `segments`.
fn identifier_of(org: &str, segments: &[&str]) -> Option<Identifier> {
    let [partition, region, kind, tail @ ..] = segments else {
        return None;
    };
    if segments.contains(&"") || !is_segment(region) {
        return None;
    }
    let partition = Partition::parse(partition)?;
    let kind = Kind::parse(kind)?;
    let (tenant, principal, name) = match (kind, tail) {
        (Kind::AuthorityPlane, ["tenants", tenant, principal, name]) => (
            Some(Tenant::parse(tenant)?),
            Some(Principal::parse(principal)?),
            name,
        ),
        (Kind::Application, ["tenants", tenant, name]) => {
            let tenant = Tenant::parse(tenant).filter(|t| *t != Tenant::Administration)?;
            (Some(tenant), None, name)
        }
        (_, []) => {
            return (kind.naming() != Naming::Always).then(|| Identifier {
                org: org.to_owned(),
                partition,
                region: (*region).to_owned(),
                kind,
                tenant: None,
                principal: None,
                name: None,
            });
        }
        (_, [name]) => {
            if kind.naming() == Naming::Never
                || (matches!(kind, Kind::Host | Kind::InfrastructureHost) && !is_uuid(name))
            {
                return None;
            }
            (None, None, name)
        }
        _ => return None,
    };
    is_name(name).then(|| Identifier {
        org: org.to_owned(),
        partition,
        region: (*region).to_owned(),
        kind,
        tenant,
        principal,
        name: Some((*name).to_owned()),
    })
}

/// A DNS name in lower case ASCII, whose last label is not all digits.
fn is_org(text: &str) -> bool {
    let is_label = |label: &str| {
        let bytes = label.as_bytes();
        (1..=63).contains(&bytes.len())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-'
    };
    let last_all_digits = text
        .rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()));
    text.len() <= 253 && text.split('.').all(is_label) && !last_all_digits
}

/// `[a-z0-9-]`, 1 to 63 characters, not starting with `-`.
fn is_segment(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_name(text: &str) -> bool {
    text != "tenants" && is_segment(text)
}

/// A UUID in lower case with hyphens, 8-4-4-4-12.
pub(crate) fn is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        })
}

/// A zone or a ledger: an id, a UUID in lower case, or a catalog name, `[a-z][a-z0-9_-]{1,61}[a-z0-9]`.
fn catalog(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let name = (3..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit());
    (name || is_uuid(text)).then(|| text.to_owned())
}

/// One segment of a ref: `[a-z]([a-z0-9_-]{0,61}[a-z0-9])?`.
fn is_ref_segment(text: &str) -> bool {
    let bytes = text.as_bytes();
    let last = bytes.last().copied().unwrap_or(b'-');
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
        && (last.is_ascii_lowercase() || last.is_ascii_digit())
}
