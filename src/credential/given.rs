// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A token given by the caller with the key it is bound to, never renewed (`req1-iam-community.md`
//! SDKs: Token): a `DPoP` token with the private key of its `cnf.jkt`, sent with proofs of that key
//! toward TLS listeners; or a certificate-bound one with its certificate and key, sent beside that
//! certificate toward mTLS listeners. No token is issued without `cnf`, so none is sent without its
//! key: a token bound to anything else than what comes with it is refused when the credential is
//! made.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{Binding, BoxFuture, Certificate, Credential, Token, TokenRequest, TokenType};
use crate::auth::{now, utc};
use crate::dpop::ProofKey;
use crate::endpoint::access_token_claims;
use crate::error::{Error, Refusal};

/// What a token given is bound to, and comes with.
enum Bound {
    /// The private key of its `cnf.jkt`.
    Key(Arc<ProofKey>),
    /// The certificate of its `cnf.x5t#S256`, with its key.
    Certificate(Arc<Certificate>),
}

/// A token given, its destination and its end, read from its claims.
pub(super) struct Given {
    token: Zeroizing<String>,
    audience: String,
    expires_at: u64,
    bound: Bound,
}

impl Given {
    /// `token`, bound to `key` by its `cnf.jkt`.
    pub(super) fn with_key(token: String, key: ProofKey) -> Result<Self, Error> {
        let (token, audience, expires_at) = read(token, ("jkt", key.jkt()))?;
        Ok(Self {
            token,
            audience,
            expires_at,
            bound: Bound::Key(Arc::new(key)),
        })
    }

    /// `token`, bound to `certificate` by its `cnf.x5t#S256`.
    pub(super) fn with_certificate(token: String, certificate: Certificate) -> Result<Self, Error> {
        let (token, audience, expires_at) = read(token, ("x5t#S256", certificate.x5t()))?;
        Ok(Self {
            token,
            audience,
            expires_at,
            bound: Bound::Certificate(Arc::new(certificate)),
        })
    }
}

/// The token, its `aud` and its `exp`, refused unless it is an access token whose one confirmation
/// is `confirmation`.
fn read(
    token: String,
    confirmation: (&str, &str),
) -> Result<(Zeroizing<String>, String, u64), Error> {
    let token = Zeroizing::new(token.trim().to_owned());
    let refused = |why: &str| Error::Credential(format!("the token given {why}"));
    let claims = access_token_claims(&token)
        .ok_or_else(|| refused("is not an access token (a JWT of type at+jwt)"))?;
    let (member, thumbprint) = confirmation;
    let expected = serde_json::json!({ member: thumbprint });
    if claims["cnf"] != expected {
        return Err(refused(&format!(
            "is not bound to what it is given with: its `cnf` names no other than `{member}` {thumbprint}"
        )));
    }
    // RFC 7519: `aud` is a string, or an array of them; a token given is for one Plane.
    let audience = match &claims["aud"] {
        serde_json::Value::String(audience) => Some(audience.clone()),
        serde_json::Value::Array(audiences) => match audiences.as_slice() {
            [serde_json::Value::String(audience)] => Some(audience.clone()),
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| {
        refused("names no `aud`, the one Plane it is for: a string, or an array of one")
    })?;
    let expires_at = claims["exp"]
        .as_u64()
        .ok_or_else(|| refused("names no `exp`"))?;
    Ok((token, audience, expires_at))
}

impl std::fmt::Debug for Given {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("Given");
        debug
            .field("token", &"***")
            .field("audience", &self.audience)
            .field("expires_at", &self.expires_at);
        match &self.bound {
            Bound::Key(key) => debug.field("jkt", &key.jkt()),
            Bound::Certificate(certificate) => debug.field("x5t", &certificate.x5t()),
        };
        debug.finish()
    }
}

impl Credential for Given {
    fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>> {
        Box::pin(async move {
            Ok(match &self.bound {
                Bound::Key(_) => None,
                Bound::Certificate(certificate) => Some(Arc::clone(certificate)),
            })
        })
    }

    fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>> {
        Box::pin(async move {
            Ok(match &self.bound {
                Bound::Key(key) => Arc::clone(key),
                Bound::Certificate(certificate) => certificate.proof_key(),
            })
        })
    }

    /// Itself until it expires, toward the Plane it is for and the listener its binding reaches:
    /// refused, before anything is sent, toward another Plane (`usage`), toward a listener its
    /// binding does not reach (`usage`, or `tls_client_certificate_required` toward mTLS), and
    /// once it has expired (`unauthenticated`).
    fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>> {
        Box::pin(async move {
            let resource = request.resource().to_string();
            if self.audience != resource {
                return Err(Error::Refusal(Refusal::usage(format!(
                    "the token given is not for {resource}: its `aud` names another destination"
                ))));
            }
            let (token_type, bound) = match (&self.bound, request.binding()) {
                (Bound::Key(key), Binding::Dpop) => (TokenType::Dpop, key.jkt().to_owned()),
                (Bound::Certificate(certificate), Binding::Certificate) => {
                    (TokenType::Bearer, certificate.x5t().to_owned())
                }
                (Bound::Key(_), Binding::Certificate) => {
                    return Err(super::certificate_required(
                        "the credential is a token bound to a key",
                    ));
                }
                (Bound::Certificate(_), Binding::Dpop) => {
                    return Err(Error::Refusal(Refusal::usage(
                        "the token given is bound to its certificate (cnf.x5t#S256) and is sent \
                         beside it to listeners with mutual TLS only: this listener asks for no \
                         client certificate"
                            .to_owned(),
                    )));
                }
            };
            if self.expires_at <= now() {
                return Err(Error::Refusal(Refusal::unauthenticated(format!(
                    "the token given expired at {}: a token given is never renewed",
                    utc(self.expires_at)
                ))));
            }
            Ok(Token::new(
                self.token.as_str(),
                token_type,
                self.expires_at,
                bound,
            ))
        })
    }
}
