// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;
use thiserror::Error;

/// A structured Permguard error, its code one of Permguard's stable codes (`codes.json`). A deny
/// is a successful response, not a refusal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Error)]
#[error("{code}: {message}")]
pub struct Refusal {
    /// The error class. A denial (`unauthenticated`, `forbidden`) carries none on the wire: it is
    /// filled from the HTTP status, and the body's `code` is kept.
    #[serde(rename = "class", default)]
    pub error_class: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(skip)]
    pub http_status: Option<u16>,
    #[serde(skip)]
    pub grpc_status: Option<tonic::Code>,
}

impl Refusal {
    /// The class of a call that failed in the client, the same on HTTP and gRPC and in every
    /// Permguard SDK.
    pub const UNAVAILABLE: &'static str = "unavailable";
    /// The class of a request the client refuses before sending it.
    pub const VALIDATION: &'static str = "validation";
    /// The class of a token the client refuses, or a Plane's denial for its credential.
    pub const AUTHORIZATION: &'static str = "authorization";
    /// The class of a server that is reached but is not the one the client expects.
    pub const CONFLICT: &'static str = "conflict";
    /// A call whose timeout passed before the server answered.
    pub const TIMEOUT: &'static str = "timeout";
    /// A call that could not reach the server, or whose answer never arrived.
    pub const CONNECT_FAILED: &'static str = "connect_failed";
    /// An answer that does not read as the contract's: a Data Plane's answer, the Platform Plane's
    /// document or the Authority Plane's token answer (`client.MALFORMED_RESPONSE`).
    pub const MALFORMED_RESPONSE: &'static str = "malformed_response";
    /// An answer that is not the contract's, with its HTTP status.
    pub const HTTP_STATUS: &'static str = "http_status";
    /// A text that is not an identifier, a prefix, a reference or a resource in its canonical form.
    pub const INVALID_ARGUMENT: &'static str = "invalid_argument";
    /// A text that is not a selector in its native form.
    pub const INVALID_SELECTOR: &'static str = "invalid_selector";
    /// A client configured or called wrongly, refused before anything is sent: a credential that
    /// cannot reach the listener, or a certificate that has expired (`client.USAGE`).
    pub const USAGE: &'static str = "usage";
    /// A listener asks for a client certificate, and the credential has none to show.
    pub const TLS_CLIENT_CERTIFICATE_REQUIRED: &'static str = "tls_client_certificate_required";
    /// A server whose certificate names another identifier than the one the client expects.
    pub const IDENTITY_MISMATCH: &'static str = "identity_mismatch";
    /// A token the client did not ask for, or one a Plane does not accept.
    pub const UNAUTHENTICATED: &'static str = "unauthenticated";
    /// A DPoP proof without the server's current nonce (RFC 9449, section 8).
    pub const USE_DPOP_NONCE: &'static str = "use_dpop_nonce";
    /// A DPoP proof that does not verify, or a token the Authority Plane binds only to a key.
    pub const INVALID_DPOP_PROOF: &'static str = "invalid_dpop_proof";

    pub(crate) fn client_failure(code: &str, message: String) -> Self {
        Self {
            error_class: Self::UNAVAILABLE.to_owned(),
            code: code.to_owned(),
            message,
            http_status: None,
            grpc_status: None,
        }
    }

    /// An answer that does not read as the contract's: class `unavailable`, `malformed_response`.
    pub(crate) fn malformed(message: String) -> Self {
        Self::client_failure(Self::MALFORMED_RESPONSE, message)
    }

    pub(crate) fn validation(code: &str, message: String) -> Self {
        Self {
            error_class: Self::VALIDATION.to_owned(),
            ..Self::client_failure(code, message)
        }
    }

    /// A call the client refuses before sending it, the caller's to fix: class `validation`,
    /// `usage`.
    pub(crate) fn usage(message: String) -> Self {
        Self::validation(Self::USAGE, message)
    }

    pub(crate) fn unauthenticated(message: String) -> Self {
        Self {
            error_class: Self::AUTHORIZATION.to_owned(),
            ..Self::client_failure(Self::UNAUTHENTICATED, message)
        }
    }
}

/// Error returned by the SDK.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid Permguard endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("invalid client option: {0}")]
    InvalidOption(String),
    #[error("invalid Permguard credential: {0}")]
    Credential(String),
    #[error("invalid JSON value for gRPC: {0}")]
    InvalidValue(String),
    #[error("Permguard HTTP transport failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid Permguard JSON response: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Permguard gRPC transport failed: {0}")]
    GrpcTransport(#[from] tonic::transport::Error),
    #[error(transparent)]
    Refusal(#[from] Refusal),
}
