// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane holds, named below its identifier.
//!
//! ```text
//! {plane identifier}/tenants/{tenant}
//! {control or data plane}/tenants/{tenant}/profile/native/zones/{zone}
//! {control plane}/tenants/{tenant}/profile/native/zones/{zone}/ledgers/{ledger}[@{ref}]
//! ```

use std::fmt;
use std::str::FromStr;

use super::id::PermguardId;
use super::parts::{Kind, Tenant, is_uuid};
use super::{Expected, ParseError, Reason, TENANTS};

/// The one resource profile: required, never configured.
const NATIVE: &str = "native";

/// A tenant of a Plane, and on a Control or Data Plane a zone of it, and on a Control Plane a
/// ledger of that zone and a ref. Never a [`PermguardId`]: a token's `resource` is its
/// [`Reference::identifier`] alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    plane: PermguardId,
    tenant: Tenant,
    zone: Option<String>,
    ledger: Option<String>,
    ref_name: Option<String>,
}

impl Reference {
    /// Reads a reference in its canonical form, refusing every other spelling: another profile
    /// than `native`, or none where a zone follows, among them.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let (plane, below) = PermguardId::parse_leading(text, Expected::Reference)?;
        Self::below(plane, below)
            .map_err(|reason| ParseError::new(Expected::Reference, text, reason))
    }

    /// The tenant `tenant` of the Plane `plane`.
    pub fn tenant_of(plane: &PermguardId, tenant: Tenant) -> Result<Self, ParseError> {
        Self::parse(&format!("{plane}/{TENANTS}/{tenant}"))
    }

    /// The zone `zone` of `tenant`, on the Control or Data Plane `plane`, in the native form; a
    /// zone that would read back as more parts, such as `delivery/ledgers/main`, is refused
    /// [`Reason::CatalogName`].
    pub fn zone_of(plane: &PermguardId, tenant: Tenant, zone: &str) -> Result<Self, ParseError> {
        Self::built(
            format!("{plane}/{TENANTS}/{tenant}/profile/{NATIVE}/zones/{zone}"),
            Some(zone),
            None,
            None,
        )
    }

    /// The ledger `ledger` of the zone `zone` of `tenant`, on the Control Plane `plane`, at
    /// `ref_name` when given; a part that would read back as another part is refused,
    /// [`Reason::CatalogName`] for a zone or a ledger, such as a ledger `main@v1`, and
    /// [`Reason::RefName`] for a ref.
    pub fn ledger_of(
        plane: &PermguardId,
        tenant: Tenant,
        zone: &str,
        ledger: &str,
        ref_name: Option<&str>,
    ) -> Result<Self, ParseError> {
        let at = ref_name.map(|name| format!("@{name}")).unwrap_or_default();
        Self::built(
            format!(
                "{plane}/{TENANTS}/{tenant}/profile/{NATIVE}/zones/{zone}/ledgers/{ledger}{at}"
            ),
            Some(zone),
            Some(ledger),
            ref_name,
        )
    }

    /// The reference `text` writes, its parts read back as given: a part holding `/` or `@` could
    /// be read as another part, so a difference is refused, [`Reason::CatalogName`] for a zone or
    /// a ledger and [`Reason::RefName`] for a ref, the reasons [`Reference::parse`] gives a part
    /// that is not one.
    fn built(
        text: String,
        zone: Option<&str>,
        ledger: Option<&str>,
        ref_name: Option<&str>,
    ) -> Result<Self, ParseError> {
        let reference = Self::parse(&text)?;
        let reason = if reference.zone() != zone || reference.ledger() != ledger {
            Reason::CatalogName
        } else if reference.ref_name() != ref_name {
            Reason::RefName
        } else {
            return Ok(reference);
        };
        Err(ParseError::new(Expected::Reference, &text, reason))
    }

    /// The reference whose Plane is `plane` and whose text after it is `below`, `/` first.
    fn below(plane: PermguardId, below: &str) -> Result<Self, Reason> {
        let (path, ref_name) = match below.split_once('@') {
            Some((path, ref_name)) => (path, Some(ref_name)),
            None => (below, None),
        };
        if path.ends_with('/') {
            return Err(Reason::TrailingSlash);
        }
        if !matches!(
            plane.kind(),
            Kind::AuthorityPlane
                | Kind::AuditPlane
                | Kind::InventoryPlane
                | Kind::ControlPlane
                | Kind::DataPlane
        ) {
            return Err(Reason::NotAPlane);
        }
        let path = path.strip_prefix('/').ok_or(Reason::Shape)?;
        let parts: Vec<&str> = path.split('/').collect();
        if parts.iter().any(|part| part.is_empty()) {
            return Err(Reason::EmptySegment);
        }
        let [TENANTS, tenant, after @ ..] = parts.as_slice() else {
            return Err(Reason::Shape);
        };
        let tenant = Tenant::parse(tenant).ok_or(Reason::Tenant)?;
        let holds_zones = matches!(plane.kind(), Kind::ControlPlane | Kind::DataPlane);
        let holds_ledgers = plane.kind() == Kind::ControlPlane;
        let (zone, ledger) = match after {
            [] => (None, None),
            [first, ..] if !holds_zones && *first == "profile" => {
                return Err(Reason::ProfileNotHere);
            }
            ["zones", ..] if holds_zones => return Err(Reason::ProfileRequired),
            ["profile", profile, ..] if *profile != NATIVE => return Err(Reason::ProfileOther),
            ["profile", NATIVE, "zones", zone] if holds_zones => (Some(catalog_part(zone)?), None),
            ["profile", NATIVE, "zones", zone, "ledgers", ledger] if holds_ledgers => {
                (Some(catalog_part(zone)?), Some(catalog_part(ledger)?))
            }
            _ => return Err(Reason::Shape),
        };
        let ref_name = match ref_name {
            None => None,
            Some(_) if ledger.is_none() => return Err(Reason::Shape),
            Some(ref_name) if is_ref_name(ref_name) => Some(ref_name.to_owned()),
            Some(_) => return Err(Reason::RefName),
        };
        Ok(Self {
            plane,
            tenant,
            zone,
            ledger,
            ref_name,
        })
    }

    /// The Plane that holds what the reference names: the `resource` a token toward it is asked
    /// for.
    pub fn identifier(&self) -> &PermguardId {
        &self.plane
    }

    pub fn tenant(&self) -> Tenant {
        self.tenant
    }

    /// The zone, by name or id; only below a Control or Data Plane.
    pub fn zone(&self) -> Option<&str> {
        self.zone.as_deref()
    }

    /// The ledger, by name or id; only below a Control Plane.
    pub fn ledger(&self) -> Option<&str> {
        self.ledger.as_deref()
    }

    /// The ref after `@`, when the reference names one; only with a ledger.
    pub fn ref_name(&self) -> Option<&str> {
        self.ref_name.as_deref()
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{TENANTS}/{}", self.plane, self.tenant)?;
        if let Some(zone) = &self.zone {
            write!(f, "/profile/{NATIVE}/zones/{zone}")?;
        }
        if let Some(ledger) = &self.ledger {
            write!(f, "/ledgers/{ledger}")?;
        }
        if let Some(ref_name) = &self.ref_name {
            write!(f, "@{ref_name}")?;
        }
        Ok(())
    }
}

impl FromStr for Reference {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// A zone or a ledger: its id, a UUID in lower case, or a catalog name,
/// `[a-z][a-z0-9_-]{1,61}[a-z0-9]`.
fn catalog_part(text: &str) -> Result<String, Reason> {
    let bytes = text.as_bytes();
    let name = (3..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit());
    if name || is_uuid(text) {
        Ok(text.to_owned())
    } else {
        Err(Reason::CatalogName)
    }
}

/// A ref: `/`-separated segments of `[a-z]([a-z0-9_-]{0,61}[a-z0-9])?`, 255 bytes at most.
fn is_ref_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && text.split('/').all(|segment| {
            let bytes = segment.as_bytes();
            let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
                return false;
            };
            bytes.len() <= 63
                && first.is_ascii_lowercase()
                && (last.is_ascii_lowercase() || last.is_ascii_digit())
                && bytes
                    .iter()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
}
