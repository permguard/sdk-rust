// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Permguard ID: what a Plane, a Host, an identity pool or a pool's object is named by, and
//! the scope it was created in.

use std::fmt;
use std::str::FromStr;

use super::name::Name;
use super::parts::{Kind, Naming, ObjectKind, Org, Partition, Segment, Tenant};
use super::{
    Expected, ParseError, Reason, SCHEME, SPIFFE_SCHEME, kind_of, segments, split, tenant_segment,
};

/// `{org}/{partition}/{region}`: the trust domain, the partition the Planes cooperate within, and
/// the region a resource was created in. A scope alone names nothing, so it has no text of its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope {
    org: Org,
    partition: Partition,
    region: Segment,
}

impl Scope {
    /// The scope of its three parts, each already read in its one spelling.
    pub fn new(org: Org, partition: Partition, region: Segment) -> Self {
        Self {
            org,
            partition,
            region,
        }
    }

    pub fn org(&self) -> &Org {
        &self.org
    }

    pub fn partition(&self) -> &Partition {
        &self.partition
    }

    pub fn region(&self) -> &Segment {
        &self.region
    }
}

/// A Plane, a Host, an identity pool, or an identity, a workload, an application, an Identity
/// Source or another object of a pool:
///
/// ```text
/// permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]
/// ```
///
/// Valid by construction: it is read by [`PermguardId::parse`] or made by a constructor that checks
/// what the parser checks. It keeps its canonical text, the only one written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PermguardId {
    text: String,
    scope: Scope,
    /// Always present: the fourth segment.
    tenant: Tenant,
    kind: Kind,
    /// `None` for a singleton; an instance's name; the pool under `identity-pool`.
    name: Option<Name>,
    /// Only under `identity-pool/{pool}`: the object kind and its id.
    object: Option<(ObjectKind, Name)>,
}

impl PermguardId {
    /// Reads a Permguard ID in its canonical form, refusing every other spelling.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::Identifier, text, reason);
        let (org, path) = split(text).map_err(refused)?;
        let path = path.ok_or(Reason::Shape).map_err(refused)?;
        if path.ends_with('/') {
            return Err(refused(Reason::TrailingSlash));
        }
        let segments = segments(path).map_err(refused)?;
        Self::from_segments(org, &segments).map_err(refused)
    }

    /// Reads the Permguard ID `text` starts with, and returns what follows it: nothing, or `/` and
    /// more. The identifier ends where its kind says: after the kind for a singleton, after the
    /// name for an instance or a pool. A reference below a Plane is read this way.
    pub(super) fn parse_leading(
        text: &str,
        expected: Expected,
    ) -> Result<(Self, &str), ParseError> {
        let refused = |reason| ParseError::new(expected, text, reason);
        let (org, path) = split(text).map_err(refused)?;
        let path = path.ok_or(Reason::Shape).map_err(refused)?;
        let all: Vec<&str> = path.split('/').collect();
        let [_partition, _region, tenant, kind, ..] = all.as_slice() else {
            return Err(refused(Reason::Shape));
        };
        // The tenant first, so that a text of the form before Permguard IDs is refused for its
        // missing tenant.
        tenant_segment(tenant).map_err(refused)?;
        let kind = Kind::parse(kind).ok_or(Reason::Kind).map_err(refused)?;
        let length = match kind.naming() {
            Naming::Never => 4,
            Naming::Always => 5,
        };
        let own = &all[..length.min(all.len())];
        if own.iter().any(|segment| segment.is_empty()) {
            return Err(refused(Reason::EmptySegment));
        }
        let identifier = Self::from_segments(org, own).map_err(refused)?;
        // The segments read and the `/` between them.
        let read = own.iter().map(|segment| segment.len()).sum::<usize>() + own.len() - 1;
        Ok((identifier, &path[read..]))
    }

    /// The identifier `segments` spell after the org, or why they spell none.
    fn from_segments(org: Org, segments: &[&str]) -> Result<Self, Reason> {
        let [partition, region, tenant, rest @ ..] = segments else {
            return Err(Reason::Shape);
        };
        let partition = Partition::parse(partition).ok_or(Reason::Partition)?;
        let region = Segment::parse(region).ok_or(Reason::Segment)?;
        let tenant = tenant_segment(tenant)?;
        let [kind, tail @ ..] = rest else {
            return Err(Reason::Shape);
        };
        let kind = kind_of(kind, tenant)?;
        let (name, object) = match (kind, tail) {
            (Kind::IdentityPool, []) => return Err(Reason::PoolRequired),
            (Kind::IdentityPool, [pool]) => (Some(Name::read(pool)?), None),
            (Kind::IdentityPool, [_, object_kind]) => {
                return Err(match ObjectKind::parse(object_kind) {
                    Some(_) => Reason::ObjectIdRequired,
                    None => Reason::ObjectKind,
                });
            }
            (Kind::IdentityPool, [pool, object_kind, id]) => {
                let pool = Name::read(pool)?;
                let object_kind = ObjectKind::parse(object_kind).ok_or(Reason::ObjectKind)?;
                (Some(pool), Some((object_kind, Name::read(id)?)))
            }
            (Kind::IdentityPool, _) => return Err(Reason::Shape),
            (kind, []) if kind.naming() == Naming::Always => return Err(Reason::NameRequired),
            (kind, [_, ..]) if kind.naming() == Naming::Never => return Err(Reason::NameRefused),
            (_, []) => (None, None),
            (kind, [name]) if kind.named_by_host_id() => {
                // A Host's name is its `host_id`: refused as that, whatever else is wrong with it.
                let name = Name::read(name).map_err(|_| Reason::HostName)?;
                (Some(name), None)
            }
            (_, [name]) => (Some(Name::read(name)?), None),
            (_, [_, object_kind, ..]) if ObjectKind::parse(object_kind).is_some() => {
                return Err(Reason::ObjectOutsidePool);
            }
            _ => return Err(Reason::Shape),
        };
        Self::assemble(
            Scope::new(org, partition, region),
            tenant,
            kind,
            name,
            object,
        )
    }

    /// A singleton: the Platform, Authority or Tenant Plane of `scope`, the tenant `platform`'s.
    /// Refused for a kind that is an instance.
    pub fn singleton(scope: &Scope, kind: Kind) -> Result<Self, ParseError> {
        Self::assemble(scope.clone(), Tenant::Platform, kind, None, None)
            .map_err(|reason| refused(scope, Tenant::Platform, kind, None, reason))
    }

    /// An instance: a Control, Data, Audit or Inventory Plane, a Host or an identity pool, of
    /// `tenant`, named `name`. Refused for a singleton, for a kind only `platform` has under an
    /// Account ID, and for a Host's name that is not a UUID v7.
    pub fn instance(
        scope: &Scope,
        tenant: Tenant,
        kind: Kind,
        name: &Name,
    ) -> Result<Self, ParseError> {
        Self::assemble(scope.clone(), tenant, kind, Some(name.clone()), None)
            .map_err(|reason| refused(scope, tenant, kind, Some(name), reason))
    }

    /// The identity pool `pool` of `tenant`: every tenant has pools, so it is never refused.
    pub fn identity_pool(scope: &Scope, tenant: Tenant, pool: &Name) -> Self {
        Self::write(
            scope.clone(),
            tenant,
            Kind::IdentityPool,
            Some(pool.clone()),
            None,
        )
    }

    /// The object `id` of kind `object_kind` in the pool `pool` of `tenant`: every pool holds every
    /// object kind of the grammar, so it is never refused.
    pub fn pool_object(
        scope: &Scope,
        tenant: Tenant,
        pool: &Name,
        object_kind: ObjectKind,
        id: &Name,
    ) -> Self {
        Self::write(
            scope.clone(),
            tenant,
            Kind::IdentityPool,
            Some(pool.clone()),
            Some((object_kind, id.clone())),
        )
    }

    /// The identifier of these parts, once the rules of the grammar hold for them: the one place
    /// that checks them, for the parser and the constructors alike.
    fn assemble(
        scope: Scope,
        tenant: Tenant,
        kind: Kind,
        name: Option<Name>,
        object: Option<(ObjectKind, Name)>,
    ) -> Result<Self, Reason> {
        if kind.platform_only() && tenant != Tenant::Platform {
            return Err(Reason::PlatformKind);
        }
        match (kind.naming(), &name) {
            (Naming::Never, Some(_)) => return Err(Reason::NameRefused),
            (Naming::Always, None) if kind == Kind::IdentityPool => {
                return Err(Reason::PoolRequired);
            }
            (Naming::Always, None) => return Err(Reason::NameRequired),
            _ => {}
        }
        if kind.named_by_host_id() && !name.as_ref().is_some_and(Name::is_uuid) {
            return Err(Reason::HostName);
        }
        if object.is_some() && kind != Kind::IdentityPool {
            return Err(Reason::ObjectOutsidePool);
        }
        Ok(Self::write(scope, tenant, kind, name, object))
    }

    /// The identifier of parts that hold the rules of the grammar, with its canonical text.
    fn write(
        scope: Scope,
        tenant: Tenant,
        kind: Kind,
        name: Option<Name>,
        object: Option<(ObjectKind, Name)>,
    ) -> Self {
        Self {
            text: canonical(&scope, tenant, kind, name.as_ref(), object.as_ref()),
            scope,
            tenant,
            kind,
            name,
            object,
        }
    }

    /// Reads the SPIFFE ID of a Permguard ID: `spiffe://{org}/{partition}/{region}/{tenant}/…`, the
    /// Permguard ID's path under the trust domain `{org}`. Any other SPIFFE ID is refused: it maps
    /// to a Permguard ID only through an Identity Source's rules.
    pub fn from_spiffe(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::SpiffeId, text, reason);
        if text.len() > super::MAX_BYTES {
            return Err(refused(Reason::TooLong));
        }
        let rest = text
            .strip_prefix(SPIFFE_SCHEME)
            .ok_or(Reason::SpiffeScheme)
            .map_err(refused)?;
        Self::parse(&format!("{SCHEME}{rest}")).map_err(|error| refused(error.reason()))
    }

    /// The SPIFFE ID of this Permguard ID: its path under the trust domain `{org}`.
    pub fn to_spiffe(&self) -> String {
        let rest = self.text.strip_prefix(SCHEME).unwrap_or(&self.text);
        format!("{SPIFFE_SCHEME}{rest}")
    }

    /// The canonical text, the only spelling written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// `{org}/{partition}/{region}`: where the resource was created.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn org(&self) -> &Org {
        self.scope.org()
    }

    pub fn partition(&self) -> &Partition {
        self.scope.partition()
    }

    pub fn region(&self) -> &Segment {
        self.scope.region()
    }

    /// Who the resource is of: always present, the fourth segment.
    pub fn tenant(&self) -> Tenant {
        self.tenant
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The sixth segment, when there is one: an instance's name, or the pool of an
    /// `identity-pool`. A singleton has none.
    pub fn name(&self) -> Option<&Name> {
        self.name.as_ref()
    }

    /// The pool, only under `identity-pool`.
    pub fn pool(&self) -> Option<&Name> {
        match self.kind {
            Kind::IdentityPool => self.name.as_ref(),
            _ => None,
        }
    }

    /// The object kind, only below `identity-pool/{pool}`.
    pub fn object_kind(&self) -> Option<ObjectKind> {
        self.object.as_ref().map(|(kind, _)| *kind)
    }

    /// The object's id, only below `identity-pool/{pool}`.
    pub fn object_id(&self) -> Option<&Name> {
        self.object.as_ref().map(|(_, id)| id)
    }

    /// The identifier this one lies below: a pool object's pool. A Plane, a Host and a pool lie
    /// below no other identifier.
    pub fn parent(&self) -> Option<PermguardId> {
        self.object.as_ref()?;
        Some(Self::identity_pool(
            &self.scope,
            self.tenant,
            self.name.as_ref()?,
        ))
    }
}

/// The refusal of a constructor, quoting the text the parts would have been written as.
fn refused(
    scope: &Scope,
    tenant: Tenant,
    kind: Kind,
    name: Option<&Name>,
    reason: Reason,
) -> ParseError {
    let text = canonical(scope, tenant, kind, name, None);
    ParseError::new(Expected::Identifier, &text, reason)
}

/// The canonical text of these parts.
fn canonical(
    scope: &Scope,
    tenant: Tenant,
    kind: Kind,
    name: Option<&Name>,
    object: Option<&(ObjectKind, Name)>,
) -> String {
    let mut text = format!(
        "{SCHEME}{}/{}/{}/{tenant}/{kind}",
        scope.org(),
        scope.partition(),
        scope.region()
    );
    if let Some(name) = name {
        text.push('/');
        text.push_str(name.as_str());
    }
    if let Some((object_kind, id)) = object {
        text.push('/');
        text.push_str(object_kind.as_str());
        text.push('/');
        text.push_str(id.as_str());
    }
    text
}

impl fmt::Display for PermguardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for PermguardId {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}
