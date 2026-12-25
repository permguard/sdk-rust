// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The token endpoint of the Authority Plane the Platform Plane names, `/authority/v1/token`, as the
//! client gives it to its credential (`req1-iam-community.md` Exchange a credential for a token,
//! Authority Plane and OIDC).
//!
//! | Exchange               | Client authentication                                                  | Token                                                |
//! | ---------------------- | ---------------------------------------------------------------------- | ---------------------------------------------------- |
//! | `exchange_certificate` | `tls_client_auth`: the certificate shown, `client_id` its Permguard ID | `cnf.x5t#S256`; with a DPoP proof, `cnf.jkt`, `DPoP` |
//! | `exchange_assertion`   | `private_key_jwt`: the JWT as a client assertion, no certificate shown | `cnf.jkt`, `DPoP`, always with a proof               |
//!
//! A certificate's `client_id` is the Permguard ID its one `permguard://` URI SAN names, or an
//! SVID's SPIFFE ID; a certificate an external PKI names by its own names sends none, and its
//! Identity Source's rules map it (`req1-iam-community.md` 5. Exchange it for a token, step 4).
//!
//! The Authority Plane's address and the `iss` of its tokens are read in the Platform Plane's
//! document at `PERMGUARD_PLATFORM_ENDPOINT`, again every `platform.refresh`; while it cannot be
//! read, the document held serves. The client checks of the document what the specification asks
//! a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the
//! Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and
//! `issuer`; every other member, the Platform Plane's identifier, the Audit and Inventory Planes,
//! the infrastructure's sources and the digest, is a Host's and is ignored. The client holds the
//! Authority Plane it read first: a new address or issuer of that one applies at once, and a
//! document that names another is another installation, never followed: the one held stays and
//! nothing, no certificate, assertion or token, is sent toward the other. A token is asked only
//! toward a `resource` of the Authority Plane's org and partition. A token is kept only when it is
//! what was asked: an access token of the scheme asked, bound as asked, for the destination asked,
//! from the issuer the Platform Plane publishes; none outlives the certificate shown. Nothing here
//! prints a token or a JWT.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::auth::now;
use crate::credential::{Binding, Certificate, ProofKey, Token, TokenType, compact_jws};
use crate::error::{Error, Refusal};
use crate::identifier::{Kind, PermguardId};
use crate::tls::Roots;

/// The Platform Plane's discovery document.
const PLATFORM_PATH: &str = "/.well-known/permguard-platform";
/// The Authority Plane's token endpoint.
const TOKEN_PATH: &str = "/authority/v1/token";
/// How often the Platform Plane's document is read again (`platform.refresh`).
const PLATFORM_REFRESH: Duration = Duration::from_secs(300);
/// RFC 7523, section 2.2: a JWT as the client's authentication.
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The variable naming the Platform Plane's address.
pub const PLATFORM_ENDPOINT: &str = "PERMGUARD_PLATFORM_ENDPOINT";

/// The Authority Plane the Platform Plane names: which one it is, of which org and partition,
/// where it answers, and the `iss` of its tokens.
#[derive(Clone)]
struct AuthorityPlane {
    identifier: PermguardId,
    org: String,
    partition: String,
    url: String,
    issuer: String,
    read_at: u64,
}

/// The members of the Platform Plane's document a client checks; every other is ignored.
#[derive(Deserialize)]
struct Platform {
    version: u64,
    org: String,
    partition: String,
    authority: PlatformAuthority,
}

#[derive(Deserialize)]
struct PlatformAuthority {
    identifier: String,
    url: String,
    issuer: String,
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

/// The Platform Plane a client reads, and what it holds of it: the Authority Plane's document and
/// the token endpoint's last `DPoP-Nonce`. One for each client, shared by every exchange.
pub(crate) struct Authority {
    platform: Option<String>,
    roots: Roots,
    timeout: Duration,
    state: Mutex<AuthorityState>,
}

#[derive(Default)]
struct AuthorityState {
    authority: Option<AuthorityPlane>,
    nonce: Option<String>,
}

impl Authority {
    /// The Authority Plane the Platform Plane at `platform`, an `https://` address, names; without
    /// one, no exchange is made, and a credential that asks one is refused naming the variable.
    pub(crate) fn new(
        platform: Option<String>,
        roots: Roots,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let platform = platform
            .map(|platform| https_base("the Platform Plane's endpoint", &platform))
            .transpose()?;
        Ok(Self {
            platform,
            roots,
            timeout,
            state: Mutex::new(AuthorityState::default()),
        })
    }

    /// The Authority Plane the Platform Plane names: the document held, read again every
    /// `platform.refresh`; while the Platform Plane cannot be read, the one held serves. A document
    /// that names another Authority Plane than the one held is another installation, never
    /// followed: the one held stays, read again at the next refresh.
    async fn authority(
        &self,
        state: &mut AuthorityState,
        now: u64,
    ) -> Result<AuthorityPlane, Error> {
        if let Some(held) = &state.authority {
            if now.saturating_sub(held.read_at) < PLATFORM_REFRESH.as_secs() {
                return Ok(held.clone());
            }
        }
        match self.read_platform(now).await {
            Ok(read) => match &mut state.authority {
                // Another Authority Plane is another installation: never followed.
                Some(held) if held.identifier != read.identifier => {
                    held.read_at = now;
                    Ok(held.clone())
                }
                _ => {
                    state.authority = Some(read.clone());
                    Ok(read)
                }
            },
            Err(Error::InvalidOption(why)) => Err(Error::InvalidOption(why)),
            Err(_) if state.authority.is_some() => Ok(state
                .authority
                .clone()
                .unwrap_or_else(|| unreachable!("checked above"))),
            Err(error) => Err(error),
        }
    }

    async fn read_platform(&self, now: u64) -> Result<AuthorityPlane, Error> {
        let platform = self.platform.as_deref().ok_or_else(|| {
            Error::InvalidOption(format!(
                "a credential that exchanges at the token endpoint needs the Platform Plane, \
                 where the Authority Plane is read: ClientOptions::with_platform_endpoint or \
                 {PLATFORM_ENDPOINT}"
            ))
        })?;
        let client = self.roots.http_client(None, self.timeout)?;
        let response = client
            .get(format!("{platform}{PLATFORM_PATH}"))
            .header("accept", "application/json")
            .send()
            .await
            .map_err(crate::client::http_failure)?;
        let document: Platform = crate::client::decode_http(response).await?;
        let wrong = |why: String| {
            Error::Refusal(Refusal::malformed(format!(
                "the Platform Plane's document at {platform}: {why}"
            )))
        };
        if document.version != 1 {
            return Err(wrong(format!(
                "document version {} is not 1",
                document.version
            )));
        }
        if document.org.is_empty() || document.partition.is_empty() {
            return Err(wrong("the document names no org or partition".to_owned()));
        }
        let identifier = PermguardId::parse(&document.authority.identifier)
            .map_err(|error| wrong(error.to_string()))?;
        // An Authority Plane is a singleton: its identifier takes no name.
        if identifier.kind() != Kind::AuthorityPlane
            || identifier.org().as_str() != document.org
            || identifier.partition().to_string() != document.partition
        {
            return Err(wrong(format!(
                "{identifier} is not the Authority Plane of {}/{}",
                document.org, document.partition
            )));
        }
        if document.authority.issuer.is_empty() {
            return Err(wrong("the Authority Plane has no issuer".to_owned()));
        }
        Ok(AuthorityPlane {
            identifier,
            org: document.org,
            partition: document.partition,
            url: authority_base(&document.authority.url).ok_or_else(|| {
                wrong(format!(
                    "the Authority Plane's url {:?} is not an https:// address",
                    document.authority.url
                ))
            })?,
            issuer: document.authority.issuer,
            read_at: now,
        })
    }
}

#[cfg(test)]
impl Authority {
    /// The document held made due to be read again, as it is `platform.refresh` after its read.
    pub(crate) async fn refresh_due(&self) {
        if let Some(held) = self.state.lock().await.authority.as_mut() {
            held.read_at = 0;
        }
    }
}

/// The token endpoint of the Authority Plane the Platform Plane names, for one request: its
/// destination, its binding, the certificate the connection shows and the key its proofs are
/// signed with. A credential exchanges itself there for a token, and every answer is checked to be
/// the token asked.
#[derive(Clone)]
pub struct TokenEndpoint {
    authority: Arc<Authority>,
    resource: PermguardId,
    binding: Binding,
    certificate: Option<Arc<Certificate>>,
    proof_key: Option<Arc<ProofKey>>,
}

impl std::fmt::Debug for TokenEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenEndpoint")
            .field("platform", &self.authority.platform)
            .field("resource", &self.resource.to_string())
            .field("binding", &self.binding)
            .field("certificate", &self.certificate)
            .field("proof_key", &self.proof_key)
            .finish()
    }
}

impl TokenEndpoint {
    pub(crate) fn new(
        authority: Arc<Authority>,
        resource: PermguardId,
        binding: Binding,
        certificate: Option<Arc<Certificate>>,
        proof_key: Option<Arc<ProofKey>>,
    ) -> Self {
        Self {
            authority,
            resource,
            binding,
            certificate,
            proof_key,
        }
    }

    /// A token for the certificate shown (RFC 8705, `tls_client_auth`): asked over a connection
    /// that shows it, `client_id` its Permguard ID or SPIFFE ID when it names one, none when its
    /// Identity Source's rules map it; bound to it, or with a DPoP proof to the proof key, as the
    /// binding asks.
    pub async fn exchange_certificate(&self) -> Result<Token, Error> {
        let certificate = self.certificate.as_deref().ok_or_else(|| {
            Error::Credential(
                "the credential shows no certificate: nothing to exchange at the token endpoint"
                    .to_owned(),
            )
        })?;
        if certificate.not_after() <= now() {
            return Err(crate::auth::certificate_expired(certificate));
        }
        let form = certificate
            .client_id()
            .map(|client_id| vec![("client_id", client_id.to_owned())])
            .unwrap_or_default();
        self.exchange(form, Some(certificate)).await
    }

    /// A token for `jwt`, a JWT of an `oidc` source, presented as a client assertion (RFC 7523,
    /// `private_key_jwt`) with a DPoP proof of the proof key, over a connection that shows no
    /// certificate: always bound to that key, so toward TLS listeners only.
    pub async fn exchange_assertion(&self, jwt: &str) -> Result<Token, Error> {
        if self.binding != Binding::Dpop {
            return Err(crate::credential::certificate_required(
                "the credential is a JWT of an issuer",
            ));
        }
        let jwt = jwt.trim();
        if !compact_jws(jwt) {
            return Err(Error::Credential(
                "the JWT is no compact JWS, header.payload.signature, of base64url".to_owned(),
            ));
        }
        let form = vec![
            ("client_assertion_type", JWT_BEARER.to_owned()),
            ("client_assertion", jwt.to_owned()),
        ];
        self.exchange(form, None).await
    }

    /// A token asked with `form`, over a connection showing `shown`, checked to be what was asked.
    async fn exchange(
        &self,
        mut form: Vec<(&'static str, String)>,
        shown: Option<&Certificate>,
    ) -> Result<Token, Error> {
        let authority = &self.authority;
        let mut state = authority.state.lock().await;
        let now = now();
        let plane = authority.authority(&mut state, now).await?;
        // Planes work together only inside one partition: no credential goes toward another's.
        if self.resource.org().as_str() != plane.org
            || self.resource.partition().to_string() != plane.partition
        {
            return Err(Error::Refusal(Refusal::usage(format!(
                "the resource {} is not of the Platform Plane's partition, {}/{}: its tokens would \
                 be asked of another installation",
                self.resource, plane.org, plane.partition
            ))));
        }
        let url = token_url(&plane.url);
        form.insert(0, ("grant_type", "client_credentials".to_owned()));
        form.push(("resource", self.resource.to_string()));
        let proof_key = match self.binding {
            Binding::Dpop => Some(self.proof_key.as_deref().ok_or_else(|| {
                Error::Credential("a DPoP token is asked with a proof key".to_owned())
            })?),
            Binding::Certificate => None,
        };
        let client = authority.roots.http_client(shown, authority.timeout)?;
        let mut retried = false;
        let body = loop {
            let mut request = client
                .post(&url)
                .header("accept", "application/json")
                .form(&form);
            if let Some(key) = proof_key {
                let proof = key
                    .proof("POST", &url, None, state.nonce.as_deref(), now)
                    .map_err(Error::Credential)?;
                request = request.header("dpop", proof);
            }
            let response = request.send().await.map_err(crate::client::http_failure)?;
            let given = response
                .headers()
                .get("dpop-nonce")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let asked = given.is_some() && given != state.nonce;
            if given.is_some() {
                state.nonce = given;
            }
            let status = response.status().as_u16();
            let bytes = response
                .bytes()
                .await
                .map_err(crate::client::http_failure)?;
            if status != 200 {
                let refusal = token_refusal(status, &bytes);
                if refusal.code == Refusal::USE_DPOP_NONCE
                    && proof_key.is_some()
                    && asked
                    && !retried
                {
                    retried = true;
                    continue;
                }
                return Err(refusal.into());
            }
            break bytes;
        };
        let answer: TokenAnswer = serde_json::from_slice(&body).map_err(|error| {
            Refusal::malformed(format!(
                "the Authority Plane's token answer does not read: {error}"
            ))
        })?;
        let (token_type, bound) = self.check(&answer, &plane, shown, proof_key)?;
        let ends = shown.map_or(u64::MAX, Certificate::not_after);
        Ok(Token::new(
            answer.access_token,
            token_type,
            now.saturating_add(answer.expires_in).min(ends),
            bound,
        ))
    }

    /// Refuses a token that is not what was asked: an access token of the scheme asked, bound as
    /// asked, toward the resource asked, from the issuer the Platform Plane publishes.
    fn check(
        &self,
        answer: &TokenAnswer,
        plane: &AuthorityPlane,
        shown: Option<&Certificate>,
        proof_key: Option<&ProofKey>,
    ) -> Result<(TokenType, String), Error> {
        let refused = |why: String| Error::Refusal(Refusal::unauthenticated(why));
        let claims = access_token_claims(&answer.access_token).ok_or_else(|| {
            refused("the token endpoint issued something other than an access token".to_owned())
        })?;
        let (token_type, member, bound) = match (self.binding, shown, proof_key) {
            (Binding::Dpop, _, Some(key)) => (TokenType::Dpop, "jkt", key.jkt().to_owned()),
            (Binding::Certificate, Some(certificate), _) => {
                (TokenType::Bearer, "x5t#S256", certificate.x5t().to_owned())
            }
            _ => {
                return Err(refused(
                    "the token endpoint was asked a token bound to nothing".to_owned(),
                ));
            }
        };
        let expected = scheme(token_type);
        if !answer.token_type.eq_ignore_ascii_case(expected) {
            return Err(refused(format!(
                "the token endpoint issued a {} token where a {expected} one was asked",
                answer.token_type
            )));
        }
        if claims["cnf"] != serde_json::json!({ member: bound }) {
            return Err(refused(
                "the token endpoint bound the token to another confirmation than the one asked"
                    .to_owned(),
            ));
        }
        if claims["iss"].as_str() != Some(plane.issuer.as_str()) {
            return Err(refused(format!(
                "the token was issued by another issuer than {}",
                plane.issuer
            )));
        }
        if claims["aud"].as_str() != Some(self.resource.to_string().as_str()) {
            return Err(refused(format!("the token is not for {}", self.resource)));
        }
        Ok((token_type, bound))
    }
}

/// The Authority Plane's token endpoint at `base`, an address `https_base` wrote: the URL a token
/// request's DPoP proof names.
pub(crate) fn token_url(base: &str) -> String {
    format!("{base}{TOKEN_PATH}")
}

/// The `Authorization` scheme of a token type.
pub(crate) fn scheme(token_type: TokenType) -> &'static str {
    match token_type {
        TokenType::Dpop => "DPoP",
        TokenType::Bearer => "Bearer",
    }
}

/// The claims of an access token (a JWT whose `typ` is `at+jwt`), unverified: what the client
/// checks it asked for or was given, never what it trusts.
pub(crate) fn access_token_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (header, payload, _signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let decode = |part: &str| -> Option<Value> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let header = decode(header)?;
    let typ = header["typ"].as_str()?;
    if !typ.eq_ignore_ascii_case("at+jwt") && !typ.eq_ignore_ascii_case("application/at+jwt") {
        return None;
    }
    decode(payload).filter(Value::is_object)
}

/// RFC 6749's refusal of the token endpoint: its `error` as the code, its description as the
/// message; a refusal in Permguard's envelope keeps its code and message.
fn token_refusal(status: u16, body: &[u8]) -> Refusal {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let text = |names: [&str; 2]| {
        parsed.as_ref().and_then(|value| {
            names
                .iter()
                .find_map(|name| value[name].as_str())
                .map(|text| text.chars().filter(|c| !c.is_control()).take(256).collect())
        })
    };
    let code: Option<String> = text(["error", "code"]);
    let message: Option<String> = text(["error_description", "message"]);
    // The token endpoint refuses a request with 400 and a credential with 401 or 403; any other
    // answer is an Authority Plane that could not answer, as a call that never reached it.
    let error_class = match status {
        400 => Refusal::VALIDATION,
        401 | 403 => Refusal::AUTHORIZATION,
        _ => Refusal::UNAVAILABLE,
    };
    Refusal {
        error_class: error_class.to_owned(),
        code: code.unwrap_or_else(|| Refusal::HTTP_STATUS.to_owned()),
        message: message.unwrap_or_else(|| "the Authority Plane issued no token".to_owned()),
        http_status: Some(status),
        grpc_status: None,
    }
}

/// An `https://` address with no path, query or credentials, written without a trailing `/`.
/// The Authority Plane's address as the Platform Plane's document gives it, an `https://` address
/// with a host, without its trailing `/`; `None` for anything else.
fn authority_base(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    (parsed.scheme() == "https" && parsed.host_str().is_some_and(|host| !host.is_empty()))
        .then(|| url.trim_end_matches('/').to_owned())
}

pub(crate) fn https_base(what: &str, url: &str) -> Result<String, Error> {
    let parsed = reqwest::Url::parse(url).map_err(|_| {
        Error::InvalidOption(format!(
            "{what} is an https:// address with no path, query, fragment or user: not {url:?}"
        ))
    })?;
    let bare = parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && matches!(parsed.path(), "" | "/")
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none();
    if !bare {
        return Err(Error::InvalidOption(format!(
            "{what} is an https:// address with no path, query, fragment or user: not {url:?}"
        )));
    }
    Ok(url.trim_end_matches('/').to_owned())
}
