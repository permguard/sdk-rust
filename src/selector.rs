// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The resources a Plane authorizes and the selectors of a token's `authorization_details`, in
//! the native form: `plane/<plane>/tenant/<tenant>/profile/native/zone/<zone>[/ledger/<ledger>]`.
//!
//! Only a Control or Data Plane takes a profile, a zone and a ledger, and the profile is always
//! `native`: another one, none where a zone follows, or `profile/*` is refused (`invalid_argument`
//! for a resource, `invalid_selector` for a selector), never read as native. The profile is checked
//! and kept in none of the types: [`Resource`] and [`Selector`] write it back.

use std::fmt;
use std::str::FromStr;

use crate::error::Refusal;
use crate::identifier::Tenant;

/// The Planes whose resources go down to the zone.
const ZONE_PLANES: [&str; 2] = ["control", "data"];

/// What a Plane authorizes an operation on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Resource {
    /// A Host's own resources.
    Host,
    /// A whole Plane, `plane/<plane>`.
    Plane { plane: String },
    /// A tenant's resources on a Plane.
    Tenant { plane: String, tenant: Tenant },
    /// A zone of a tenant, on a Control or Data Plane.
    Zone {
        plane: String,
        tenant: Tenant,
        zone: String,
    },
    /// A ledger of a zone, on a Control or Data Plane.
    Ledger {
        plane: String,
        tenant: Tenant,
        zone: String,
        ledger: String,
    },
}

impl Resource {
    /// Reads `text`, refused `invalid_argument` unless it is a resource in its native form.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        read_resource(text).ok_or_else(|| {
            Refusal::validation(
                Refusal::INVALID_ARGUMENT,
                format!("{text:?} is not a resource in its native form"),
            )
        })
    }

    /// The zone `zone` of `tenant` on the Control or Data Plane `plane`.
    pub fn zone(plane: &str, tenant: Tenant, zone: &str) -> Result<Self, Refusal> {
        Self::parse(&format!(
            "plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}"
        ))
    }

    /// The ledger `ledger` of the zone `zone` of `tenant` on the Control or Data Plane `plane`.
    pub fn ledger(plane: &str, tenant: Tenant, zone: &str, ledger: &str) -> Result<Self, Refusal> {
        Self::parse(&format!(
            "plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}/ledger/{ledger}"
        ))
    }

    /// The Plane's name, none for a Host's resource.
    pub fn plane(&self) -> Option<&str> {
        match self {
            Self::Host => None,
            Self::Plane { plane }
            | Self::Tenant { plane, .. }
            | Self::Zone { plane, .. }
            | Self::Ledger { plane, .. } => Some(plane),
        }
    }

    pub fn tenant(&self) -> Option<&Tenant> {
        match self {
            Self::Host | Self::Plane { .. } => None,
            Self::Tenant { tenant, .. }
            | Self::Zone { tenant, .. }
            | Self::Ledger { tenant, .. } => Some(tenant),
        }
    }

    /// The parts from the Plane down, as compared segment by segment.
    fn parts(&self) -> Vec<String> {
        match self {
            Self::Host => vec!["host".to_owned()],
            Self::Plane { plane } => vec![plane.clone()],
            Self::Tenant { plane, tenant } => vec![plane.clone(), tenant.to_string()],
            Self::Zone {
                plane,
                tenant,
                zone,
            } => vec![plane.clone(), tenant.to_string(), zone.clone()],
            Self::Ledger {
                plane,
                tenant,
                zone,
                ledger,
            } => vec![
                plane.clone(),
                tenant.to_string(),
                zone.clone(),
                ledger.clone(),
            ],
        }
    }

    /// Whether `self` is `lower` or lies above it.
    fn at_or_above(&self, lower: &Resource) -> bool {
        if *self == Resource::Host || *lower == Resource::Host {
            return self == lower;
        }
        let (upper, lower) = (self.parts(), lower.parts());
        upper.len() <= lower.len() && lower[..upper.len()] == upper[..]
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("host"),
            Self::Plane { plane } => write!(f, "plane/{plane}"),
            Self::Tenant { plane, tenant } => write!(f, "plane/{plane}/tenant/{tenant}"),
            Self::Zone {
                plane,
                tenant,
                zone,
            } => write!(
                f,
                "plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}"
            ),
            Self::Ledger {
                plane,
                tenant,
                zone,
                ledger,
            } => write!(
                f,
                "plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}/ledger/{ledger}"
            ),
        }
    }
}

impl FromStr for Resource {
    type Err = Refusal;

    fn from_str(text: &str) -> Result<Self, Refusal> {
        Self::parse(text)
    }
}

/// The selector of one element of a token's `authorization_details`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Selector {
    /// Exactly one resource; `plane/authority` alone is the whole Authority Plane.
    Exactly(Resource),
    /// A resource and everything below it: `…/*`.
    Under(Resource),
    /// Every native resource of a tenant on a Control or Data Plane: `…/profile/native/*`.
    Native { plane: String, tenant: Tenant },
    /// Every tenant but `administration` on a Plane: `plane/<plane>/tenant/*`.
    EveryTenant { plane: String },
}

impl Selector {
    /// Reads `text`, refused `invalid_selector` unless it is a selector in its native form.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        read_selector(text).ok_or_else(|| {
            Refusal::validation(
                Refusal::INVALID_SELECTOR,
                format!("{text:?} is not a selector in its native form"),
            )
        })
    }

    /// Whether the selector covers `resource`, compared segment by segment.
    pub fn covers(&self, resource: &Resource) -> bool {
        match self {
            Self::Exactly(at @ Resource::Plane { plane }) if plane == "authority" => {
                at.at_or_above(resource)
            }
            Self::Exactly(at) => at == resource,
            Self::Under(at) => at.at_or_above(resource),
            Self::Native { plane, tenant } => match resource {
                Resource::Zone {
                    plane: p,
                    tenant: t,
                    ..
                }
                | Resource::Ledger {
                    plane: p,
                    tenant: t,
                    ..
                } => p == plane && t == tenant,
                _ => false,
            },
            Self::EveryTenant { plane } => {
                resource.plane() == Some(plane)
                    && resource
                        .tenant()
                        .is_some_and(|tenant| *tenant != Tenant::Administration)
            }
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exactly(resource) => write!(f, "{resource}"),
            Self::Under(resource) => write!(f, "{resource}/*"),
            Self::Native { plane, tenant } => {
                write!(f, "plane/{plane}/tenant/{tenant}/profile/native/*")
            }
            Self::EveryTenant { plane } => write!(f, "plane/{plane}/tenant/*"),
        }
    }
}

impl FromStr for Selector {
    type Err = Refusal;

    fn from_str(text: &str) -> Result<Self, Refusal> {
        Self::parse(text)
    }
}

/// `[A-Za-z0-9._:-]`, 1 to 128 characters.
fn is_component(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn read_resource(text: &str) -> Option<Resource> {
    let parts: Vec<&str> = text.split('/').collect();
    if !parts.iter().all(|part| is_component(part)) {
        return None;
    }
    let ["plane", plane, rest @ ..] = parts.as_slice() else {
        return (parts == ["host"]).then_some(Resource::Host);
    };
    let plane = (*plane).to_owned();
    let [tenant_word, tenant, below @ ..] = rest else {
        return rest.is_empty().then_some(Resource::Plane { plane });
    };
    if *tenant_word != "tenant" {
        return None;
    }
    let tenant = Tenant::parse(tenant)?;
    // Below the tenant: `profile/native`, then a zone and maybe its ledger, on a Control or Data
    // Plane only; no zone without the profile first, no profile without a zone after it.
    let zone_plane = ZONE_PLANES.contains(&plane.as_str());
    match below {
        [] => Some(Resource::Tenant { plane, tenant }),
        ["profile", "native", "zone", zone] if zone_plane => Some(Resource::Zone {
            plane,
            tenant,
            zone: (*zone).to_owned(),
        }),
        ["profile", "native", "zone", zone, "ledger", ledger] if zone_plane => {
            Some(Resource::Ledger {
                plane,
                tenant,
                zone: (*zone).to_owned(),
                ledger: (*ledger).to_owned(),
            })
        }
        _ => None,
    }
}

fn read_selector(text: &str) -> Option<Selector> {
    let Some(above) = text.strip_suffix("/*") else {
        return read_resource(text).map(Selector::Exactly);
    };
    let parts: Vec<&str> = above.split('/').collect();
    if !parts.iter().all(|part| is_component(part)) {
        return None;
    }
    match parts.as_slice() {
        ["plane", plane, "tenant"] => Some(Selector::EveryTenant {
            plane: (*plane).to_owned(),
        }),
        ["plane", plane, "tenant", tenant, "profile", profile] => {
            if !ZONE_PLANES.contains(plane) || *profile != "native" {
                return None;
            }
            Some(Selector::Native {
                plane: (*plane).to_owned(),
                tenant: Tenant::parse(tenant)?,
            })
        }
        _ => {
            let resource = read_resource(above)?;
            // `plane/authority/tenant/<tenant>` never takes `/*`: `plane/authority` covers it.
            let authority_tenant = matches!(
                &resource,
                Resource::Tenant { plane, .. } if plane == "authority"
            );
            (!authority_tenant).then_some(Selector::Under(resource))
        }
    }
}
