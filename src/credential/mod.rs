// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a client proves who it is with: one [`Credential`], an open abstraction the client asks
//! three questions (`req1-iam-community.md` SDKs, D31 of iteration 2).
//!
//! | Question         | Answer                                                                                     |
//! | ---------------- | ------------------------------------------------------------------------------------------ |
//! | `certificate()`  | The certificate to show on every TLS handshake, read each time it is asked; none for a JWT |
//! | `proof_key()`    | The key DPoP proofs are signed with: the certificate's own, or a key of the credential     |
//! | `token(request)` | A token for `request.resource()`, bound as `request.binding()` asks                        |
//!
//! Built in, each named by what it is:
//!
//! | Built-in                                                            | Environment                                                                           | At `/token`                                             |
//! | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------------- |
//! | [`from_files`]: a certificate and its key                           | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`, `PERMGUARD_CREDENTIAL_CHAIN` | `tls_client_auth`, the certificate shown                |
//! | [`from_spiffe`]: an X.509-SVID                                      | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, `PERMGUARD_CREDENTIAL_SPIFFE_ID`                | `tls_client_auth`, the SVID shown                       |
//! | [`from_jwt_file`], [`from_jwt_provider`]: a JWT of an `oidc` source | `PERMGUARD_CREDENTIAL_JWT_FILE`                                                       | `private_key_jwt`, a client assertion with a DPoP proof |
//! | [`from_token`], [`from_token_with_certificate`]: a token given      | None                                                                                  | None: itself until it expires, never renewed            |
//!
//! [`from_env`] takes the one credential the environment names. A credential of another kind, for
//! an Authority Plane of another product or a cloud, implements [`Credential`] in its own crate and
//! may reuse the Authority Plane's token endpoint the client gives it, [`TokenRequest::endpoint`].
//! Nothing here prints a key, a JWT or a token: `Debug` masks them.

mod certificate;
mod given;
mod jwt;
mod secret;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use zeroize::Zeroizing;

pub use self::certificate::Certificate;
pub(crate) use self::certificate::uri_sans;
#[cfg(test)]
pub(crate) use self::secret::{read_secret, secret_file_refusal};
pub use crate::dpop::ProofKey;
pub use crate::endpoint::TokenEndpoint;
use crate::error::{Error, Refusal};
use crate::identifier::PermguardId;
use crate::spiffe::WorkloadApi;

/// The variable naming a certificate's file, the credential with its key.
pub const CERT: &str = "PERMGUARD_CREDENTIAL_CERT";
/// The variable naming the certificate's private key.
pub const KEY: &str = "PERMGUARD_CREDENTIAL_KEY";
/// The variable naming the intermediates between the certificate and its source's CA.
pub const CHAIN: &str = "PERMGUARD_CREDENTIAL_CHAIN";
/// The variable naming the SPIFFE Workload API whose X.509-SVID is the credential.
pub const SPIFFE_SOCKET: &str = "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET";
/// The variable naming the SVID to take, when the Workload API gives several.
pub const SPIFFE_ID: &str = "PERMGUARD_CREDENTIAL_SPIFFE_ID";
/// The variable naming a file holding one JWT of an `oidc` source, the credential.
pub const JWT_FILE: &str = "PERMGUARD_CREDENTIAL_JWT_FILE";
/// The variable every SPIFFE library reads the Workload API's address from: where [`from_spiffe`]
/// looks when it is given no socket, never a credential by itself.
pub const SPIFFE_ENDPOINT_SOCKET: &str = "SPIFFE_ENDPOINT_SOCKET";

/// A future a [`Credential`] answers with.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a client proves who it is with: the client asks it for the certificate to show, the key
/// its DPoP proofs are signed with, and a token for the Plane it calls, bound as the listener's
/// profile asks. The client holds the token while it serves and asks again when a third of its
/// lifetime is left; it checks every token it is given is bound as it asked.
pub trait Credential: Send + Sync + std::fmt::Debug {
    /// The certificate to show on the connection, with its key and chain, read each time it is
    /// asked; `None` for a credential without one, which reaches no listener with mutual TLS.
    fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>>;

    /// The key DPoP proofs are signed with: a certificate's own key, or a key of the credential.
    fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>>;

    /// A token for `request.resource()`, bound as `request.binding()` asks.
    fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>>;
}

/// How a token is bound, as the listener's profile asks (`req1-iam-community.md` Token profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Binding {
    /// To the certificate shown, by `cnf.x5t#S256`: toward a listener with mutual TLS.
    Certificate,
    /// To the proof key, by `cnf.jkt`, sent with a DPoP proof: toward a TLS listener.
    Dpop,
}

/// What the client asks its credential for: a token toward one Plane, bound one way.
#[derive(Debug)]
pub struct TokenRequest {
    resource: PermguardId,
    binding: Binding,
    endpoint: TokenEndpoint,
}

impl TokenRequest {
    pub(crate) fn new(resource: PermguardId, binding: Binding, endpoint: TokenEndpoint) -> Self {
        Self {
            resource,
            binding,
            endpoint,
        }
    }

    /// The Plane the token is for, the identifier the caller named: its `aud`.
    pub fn resource(&self) -> &PermguardId {
        &self.resource
    }

    /// How the token is bound.
    pub fn binding(&self) -> Binding {
        self.binding
    }

    /// The token endpoint of the Authority Plane the Platform Plane names, showing the certificate
    /// and signing with the proof key of this request.
    pub fn endpoint(&self) -> &TokenEndpoint {
        &self.endpoint
    }
}

/// A token's scheme: `DPoP`, bound to a key, or the certificate-bound `Bearer` of RFC 8705.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    /// `Authorization: DPoP`, bound by `cnf.jkt`, with a proof on every request.
    Dpop,
    /// `Authorization: Bearer`, bound by `cnf.x5t#S256` to the certificate on the connection.
    Bearer,
}

/// A token and what it is bound to. `Debug` never shows it.
#[derive(Clone)]
pub struct Token {
    value: Zeroizing<String>,
    token_type: TokenType,
    expires_at: u64,
    bound: String,
}

impl Token {
    /// `value`, of `token_type`, valid until `expires_at` (seconds since the epoch), bound to the
    /// thumbprint `bound`: the proof key's `jkt` for `DPoP`, the certificate's `x5t#S256` for
    /// `Bearer`.
    pub fn new(
        value: impl Into<String>,
        token_type: TokenType,
        expires_at: u64,
        bound: impl Into<String>,
    ) -> Self {
        Self {
            value: Zeroizing::new(value.into()),
            token_type,
            expires_at,
            bound: bound.into(),
        }
    }

    /// The token itself.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Its scheme.
    pub fn token_type(&self) -> TokenType {
        self.token_type
    }

    /// When it stops serving, in seconds since the epoch.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The thumbprint it is bound to.
    pub fn bound(&self) -> &str {
        &self.bound
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("value", &"***")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("bound", &self.bound)
            .finish()
    }
}

/// A certificate and its private key, the certificate's intermediates from `chain` when they are
/// in a file of their own: read now, so a missing or wrong file is refused here, and again whenever
/// they change. Its one `permguard://` URI SAN, when it has one, is the Permguard ID it proves; a
/// certificate an external PKI names by its own names has none, and its source's rules map it.
pub fn from_files(
    certificate: impl Into<PathBuf>,
    key: impl Into<PathBuf>,
    chain: Option<PathBuf>,
) -> Result<Arc<dyn Credential>, Error> {
    Ok(Arc::new(certificate::CertificateFiles::new(
        certificate.into(),
        key.into(),
        chain,
    )?))
}

/// The X.509-SVID of the SPIFFE Workload API at `socket`, `unix:///…` or `tcp://<ip>:<port>`,
/// `SPIFFE_ENDPOINT_SOCKET` when none is given: the one of `spiffe_id` when it gives several.
pub fn from_spiffe(
    socket: Option<&str>,
    spiffe_id: Option<&str>,
) -> Result<Arc<dyn Credential>, Error> {
    let standard = std::env::var(SPIFFE_ENDPOINT_SOCKET).ok();
    let socket = socket
        .or(standard.as_deref())
        .filter(|socket| !socket.is_empty())
        .ok_or_else(|| {
            Error::Credential(format!(
                "an SVID is read from the Workload API: its socket, or {SPIFFE_ENDPOINT_SOCKET}"
            ))
        })?;
    let api = WorkloadApi::new(socket, spiffe_id).map_err(Error::Credential)?;
    Ok(Arc::new(certificate::Svid::new(api)))
}

/// A JWT of an `oidc` source in the file `path`, read again for every token by the owner-only
/// rule, so the agent that writes it keeps it fresh; its tokens are bound to a key the credential
/// makes now, in memory.
pub fn from_jwt_file(path: impl Into<PathBuf>) -> Result<Arc<dyn Credential>, Error> {
    Ok(Arc::new(jwt::Jwt::new(jwt::Source::File(path.into()))?))
}

/// A JWT of an `oidc` source that `provider`, a function of the application, gives each time a
/// token is asked; its tokens are bound to a key the credential makes now, in memory.
pub fn from_jwt_provider<F, Fut>(provider: F) -> Result<Arc<dyn Credential>, Error>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, Error>> + Send + 'static,
{
    let provider = move || -> BoxFuture<'static, Result<String, Error>> { Box::pin(provider()) };
    Ok(Arc::new(jwt::Jwt::new(jwt::Source::Provider(Box::new(
        provider,
    )))?))
}

/// A `DPoP` token given by the caller with `key`, the private key of its `cnf.jkt`: sent with
/// proofs of that key toward TLS listeners until it expires, never renewed.
pub fn from_token(token: impl Into<String>, key: ProofKey) -> Result<Arc<dyn Credential>, Error> {
    Ok(Arc::new(given::Given::with_key(token.into(), key)?))
}

/// A certificate-bound token given by the caller with `certificate`, the certificate of its
/// `cnf.x5t#S256`: sent beside it toward listeners with mutual TLS until it expires, never renewed.
pub fn from_token_with_certificate(
    token: impl Into<String>,
    certificate: Certificate,
) -> Result<Arc<dyn Credential>, Error> {
    Ok(Arc::new(given::Given::with_certificate(
        token.into(),
        certificate,
    )?))
}

/// The one credential the environment names: a certificate and its key ([`CERT`], [`KEY`], and
/// [`CHAIN`] for its intermediates), an SVID ([`SPIFFE_SOCKET`], and [`SPIFFE_ID`] when the socket
/// gives several), or a JWT ([`JWT_FILE`]). None, or more than one, is refused naming the
/// variables; `SPIFFE_ENDPOINT_SOCKET` alone is no credential.
pub fn from_env() -> Result<Arc<dyn Credential>, Error> {
    from_lookup(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

pub(crate) fn from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Arc<dyn Credential>, Error> {
    let [cert, key, chain, socket, spiffe_id, jwt] =
        [CERT, KEY, CHAIN, SPIFFE_SOCKET, SPIFFE_ID, JWT_FILE].map(&lookup);
    let groups: [&[(&str, &Option<String>)]; 3] = [
        &[(CERT, &cert), (KEY, &key), (CHAIN, &chain)],
        &[(SPIFFE_SOCKET, &socket), (SPIFFE_ID, &spiffe_id)],
        &[(JWT_FILE, &jwt)],
    ];
    let named: Vec<&[(&str, &Option<String>)]> = groups
        .into_iter()
        .filter(|group| group.iter().any(|(_, value)| value.is_some()))
        .collect();
    match named.len() {
        0 => {
            return Err(Error::Credential(format!(
                "the environment names no credential: a certificate, {CERT} and {KEY} ({CHAIN} \
                 for its intermediates); an SVID, {SPIFFE_SOCKET} ({SPIFFE_ID} when it gives \
                 several); or a JWT, {JWT_FILE}. {SPIFFE_ENDPOINT_SOCKET} alone names none"
            )));
        }
        1 => {}
        _ => {
            let set: Vec<&str> = named
                .iter()
                .flat_map(|group| group.iter())
                .filter(|(_, value)| value.is_some())
                .map(|(name, _)| *name)
                .collect();
            return Err(Error::Credential(format!(
                "the environment names more than one credential ({}): a client has one",
                set.join(", ")
            )));
        }
    }
    if let Some(jwt) = jwt {
        return from_jwt_file(jwt);
    }
    if socket.is_some() || spiffe_id.is_some() {
        let socket = socket.ok_or_else(|| {
            Error::Credential(format!(
                "an SVID is read from the Workload API {SPIFFE_SOCKET} names: {SPIFFE_ID} alone \
                 names none"
            ))
        })?;
        return from_spiffe(Some(&socket), spiffe_id.as_deref());
    }
    match (cert, key) {
        (Some(cert), Some(key)) => from_files(cert, key, chain.map(PathBuf::from)),
        _ => Err(Error::Credential(format!(
            "a certificate is named by both {CERT} and {KEY}"
        ))),
    }
}

/// Whether `text` is one compact JWS: three parts of base64url, the first two not empty.
pub(crate) fn compact_jws(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// A listener asks for a client certificate, and the credential has none to show: refused before
/// anything is sent. `why` says what the credential is.
pub(crate) fn certificate_required(why: &str) -> Error {
    Error::Refusal(Refusal::validation(
        Refusal::TLS_CLIENT_CERTIFICATE_REQUIRED,
        format!(
            "the Plane asks for a client certificate, and {why}, which shows none: use a \
             certificate ({CERT}, {KEY}) or an SVID ({SPIFFE_SOCKET}), or a listener without \
             mutual TLS"
        ),
    ))
}
