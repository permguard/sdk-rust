// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A name: the `{name}` of an instance, the `{pool}` of an identity pool, the `{id}` of a pool's
//! object.

use std::fmt;
use std::str::FromStr;

use super::parts::{SEGMENT_LONGEST, is_uuid_v7, uuid_shaped};
use super::{Expected, MAX_BYTES, ParseError, Reason, TENANTS};

/// A name, in one of two forms:
///
/// - a **UUID v7**, in its one spelling: lower-case hexadecimal, 8-4-4-4-12, version 7, the RFC
///   variant; what a server generates when nobody names the resource;
/// - a **chosen name**: `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a
///   digit, never shaped as a UUID.
///
/// `tenants` is never a name. A name is immutable: another name is another resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(String);

impl Name {
    /// Reads a name in its one spelling, refusing every other.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        Self::read(text).map_err(|reason| ParseError::new(Expected::Name, text, reason))
    }

    /// The name `text` is, or why it is none.
    pub(super) fn read(text: &str) -> Result<Self, Reason> {
        if text.len() > MAX_BYTES {
            return Err(Reason::TooLong);
        }
        if text == TENANTS {
            return Err(Reason::TenantsName);
        }
        if uuid_shaped(text) {
            return if is_uuid_v7(text) {
                Ok(Self(text.to_owned()))
            } else {
                Err(Reason::NameUuid)
            };
        }
        let chosen = (1..=SEGMENT_LONGEST).contains(&text.len())
            && !text.starts_with('-')
            && !text.ends_with('-')
            && text
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        if chosen {
            Ok(Self(text.to_owned()))
        } else {
            Err(Reason::Name)
        }
    }

    /// Whether the name is a UUID v7, rather than a chosen name.
    pub fn is_uuid(&self) -> bool {
        uuid_shaped(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Name {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}
