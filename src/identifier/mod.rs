// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Permguard IDs, their prefixes and the references below a Plane, in their one canonical form, as
//! Permguard's crate `permguard-id` reads them (`contracts/vectors/identifiers.json`):
//!
//! ```text
//! permguard://{org}/{partition}/{region}/{tenant}/{kind}                      a singleton
//! permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}               an instance
//! permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id}
//! ```
//!
//! Every position is fixed: the tenant is always the fourth segment, `platform` or an Account ID,
//! the kind the fifth, and an object kind the seventh, only under `identity-pool/{pool}`. A kind is
//! a singleton, never named, or an instance, always named. A name, a pool and an object's id are a
//! [`Name`]: a UUID v7, or a name an operator chose.
//!
//! | Type                  | What it is                                                               |
//! | --------------------- | ------------------------------------------------------------------------ |
//! | [`PermguardId`]       | an identifier: a Plane, a Host, an identity pool, or an object of a pool |
//! | [`PermguardIdPrefix`] | whole segments ending with `/`, covering every identifier strictly below |
//! | [`Reference`]         | a tenant, a zone or a ledger of a Plane, below the Plane's identifier    |
//! | [`Scope`]             | `{org}/{partition}/{region}`: where a resource was created               |
//! | [`Tenant`]            | `platform` or an [`AccountId`]: always the fourth segment                |
//! | [`Kind`]              | the fifth segment, with its [`Naming`]                                   |
//! | [`ObjectKind`]        | the seventh segment, what an identity pool holds                         |
//! | [`Name`]              | a `{name}`, `{pool}` or `{id}`: a UUID v7 or a chosen name               |
//! | [`ParseError`]        | a refusal, always `invalid_argument`, with its [`Reason`]                |
//!
//! Every type is valid by construction: its fields are private and every constructor checks what
//! the parser checks. Any other spelling is refused, never normalised; every accepted text writes
//! back unchanged. The three forms are apart: a text of one is refused as the other two. The whole
//! grammar is read, Enterprise's kinds and object kinds included. A client never makes a name: the
//! server that creates a resource does.

mod error;
mod id;
mod name;
mod parts;
mod prefix;
mod reference;

pub use error::{Expected, ParseError, Reason};
pub use id::{PermguardId, Scope};
pub use name::Name;
pub use parts::{AccountId, Kind, Naming, ObjectKind, Org, Partition, Segment, Tenant};
pub use prefix::PermguardIdPrefix;
pub use reference::Reference;

/// The scheme every Permguard ID starts with, in lower case.
pub const SCHEME: &str = "permguard://";

/// The scheme of the SPIFFE ID a Permguard ID maps to.
pub const SPIFFE_SCHEME: &str = "spiffe://";

/// The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.
pub const MAX_BYTES: usize = 2048;

/// The segment that opens what a Plane holds of a tenant: never a name.
const TENANTS: &str = "tenants";

/// The kind of the form before Permguard IDs that is no kind any more: an application.
const KIND_BEFORE: &str = "application";

/// The org and the path after it, once the checks every form shares have passed: the length,
/// `scheme`, and no `%`, `*`, query or fragment anywhere.
fn split(text: &str) -> Result<(Org, Option<&str>), Reason> {
    if text.len() > MAX_BYTES {
        return Err(Reason::TooLong);
    }
    let rest = text.strip_prefix(SCHEME).ok_or(Reason::Scheme)?;
    if rest.contains('%') {
        return Err(Reason::Encoded);
    }
    if rest.contains('*') {
        return Err(Reason::Wildcard);
    }
    if rest.contains(['?', '#']) {
        return Err(Reason::QueryOrFragment);
    }
    let (org, path) = match rest.split_once('/') {
        Some((org, path)) => (org, Some(path)),
        None => (rest, None),
    };
    Ok((Org::parse(org).ok_or(Reason::Org)?, path))
}

/// The `/`-separated segments of `path`, none empty.
fn segments(path: &str) -> Result<Vec<&str>, Reason> {
    let segments: Vec<&str> = path.split('/').collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return Err(Reason::EmptySegment);
    }
    Ok(segments)
}

/// The fourth segment: a tenant. A kind there, or the kind `application` of before, is the form
/// before Permguard IDs, refused for that.
fn tenant_segment(text: &str) -> Result<Tenant, Reason> {
    Tenant::parse(text).ok_or(if Kind::parse(text).is_some() || text == KIND_BEFORE {
        Reason::NoTenant
    } else {
        Reason::Tenant
    })
}

/// The fifth segment: a kind, of `tenant` when the kind is only ever `platform`'s.
fn kind_of(text: &str, tenant: Tenant) -> Result<Kind, Reason> {
    let kind = Kind::parse(text).ok_or(Reason::Kind)?;
    if kind.platform_only() && tenant != Tenant::Platform {
        return Err(Reason::PlatformKind);
    }
    Ok(kind)
}
