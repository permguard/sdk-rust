// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens a client sends toward the one Plane the caller names (`resource`): asked of its
//! credential, held while they serve and asked again when a third of their lifetime is left.
//!
//! | Listener | The credential is asked                                 | Sent as                                         |
//! | -------- | ------------------------------------------------------- | ----------------------------------------------- |
//! | mTLS     | Its certificate, shown; a token bound to it, `x5t#S256` | `Authorization: Bearer`, beside the certificate |
//! | TLS      | Its proof key; a token bound to it, `jkt`               | `Authorization: DPoP` and a `DPoP` proof        |
//!
//! A credential that shows no certificate never reaches a listener that asks for one: the client
//! refuses before sending anything. Tokens are held by binding, by the certificate shown and by the
//! thumbprint of the proof key, so a token is never sent on a listener of another profile, beside a
//! certificate it does not name, or with proofs of a key it is not bound to. A token is held only when it is bound as asked and has not
//! expired; none outlives the certificate shown, none is asked with an expired one, and while the
//! Authority Plane is unavailable (a refusal of class `unavailable`) the one held serves until it
//! ends; any other failure, a refusal above all, drops it. Nothing here prints a token.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;

use crate::credential::{
    Binding, Certificate, Credential, ProofKey, Token, TokenEndpoint, TokenRequest, TokenType,
};
use crate::endpoint::{Authority, PLATFORM_ENDPOINT};
use crate::error::{Error, Refusal};
use crate::identifier::{Identifier, Kind};
use crate::tls::{Listener, Roots};

/// A token held, and how long before its end it is asked again: a third of its lifetime.
struct Held {
    token: Token,
    ahead: u64,
}

impl Held {
    fn serves(&self, now: u64) -> bool {
        self.token.expires_at() > now.saturating_add(self.ahead)
    }

    fn valid(&self, now: u64) -> bool {
        self.token.expires_at() > now
    }
}

/// What a token is held under: its binding, the `x5t#S256` of the certificate shown, and the `jkt`
/// of the proof key toward a TLS listener.
type HeldKey = (Binding, Option<String>, Option<String>);

/// What a client's credential sends, toward one Plane.
pub(crate) struct Auth {
    credential: Arc<dyn Credential>,
    resource: Identifier,
    authority: Arc<Authority>,
    /// By binding, the certificate shown and the thumbprint of the key it is bound to, so a
    /// certificate or a proof key that changes never meets a token of the one before.
    tokens: Mutex<HashMap<HeldKey, Held>>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("credential", &self.credential)
            .field("resource", &self.resource.to_string())
            .finish_non_exhaustive()
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// `seconds` since the epoch as RFC 3339 in UTC, to the second: how a refusal names a time.
pub(crate) fn utc(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX / 2);
    let of_day = seconds % 86_400;
    // Howard Hinnant's civil_from_days: the proleptic Gregorian date of a day since 1970-01-01.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3_600,
        of_day % 3_600 / 60,
        of_day % 60
    )
}

/// The refusal of a token asked with a certificate that has expired: the caller's to renew.
pub(crate) fn certificate_expired(certificate: &Certificate) -> Error {
    Error::Refusal(Refusal::usage(format!(
        "the certificate of {} expired at {}: no new token is asked with it; renew the certificate",
        certificate.identifier(),
        utc(certificate.not_after())
    )))
}

/// Whether `error` says the Authority Plane, or the Platform Plane that names it, could not answer:
/// a refusal of class `unavailable`, while the token held serves until it ends.
fn unavailable(error: &Error) -> bool {
    matches!(error, Error::Refusal(refusal) if refusal.error_class == Refusal::UNAVAILABLE)
}

impl Auth {
    /// The credential's requests toward the Data Plane `resource`, the tokens it exchanges asked
    /// at the Authority Plane the Platform Plane at `platform` names.
    pub(crate) fn new(
        credential: Arc<dyn Credential>,
        resource: &str,
        platform: Option<String>,
        roots: Roots,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let resource = Identifier::parse(resource)
            .map_err(|refusal| Error::InvalidOption(format!("resource: {}", refusal.message)))?;
        if resource.kind() != Kind::DataPlane {
            return Err(Error::InvalidOption(format!(
                "resource: {resource} is a {}, and decisions are a Data Plane's",
                resource.kind()
            )));
        }
        let platform = platform
            .or_else(|| std::env::var(PLATFORM_ENDPOINT).ok())
            .filter(|platform| !platform.is_empty());
        Ok(Self {
            credential,
            resource,
            authority: Arc::new(Authority::new(platform, roots, timeout)?),
            tokens: Mutex::new(HashMap::new()),
        })
    }

    /// The certificate the credential shows now: the one a new connection shows.
    pub(crate) async fn certificate(&self) -> Result<Option<Arc<Certificate>>, Error> {
        self.credential.certificate().await
    }

    /// The headers of one request of `method` to `url` toward a `listener` on a connection that
    /// shows `certificate`, with the `nonce` the Plane gave: `authorization`, and toward a TLS
    /// listener its `dpop` proof.
    pub(crate) async fn headers(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Error> {
        let (binding, proof_key) = match listener {
            Listener::Mtls if certificate.is_none() => {
                return Err(crate::credential::certificate_required(
                    "the credential is not a certificate or an SVID",
                ));
            }
            Listener::Mtls => (Binding::Certificate, None),
            Listener::Tls => (Binding::Dpop, Some(self.credential.proof_key().await?)),
        };
        let token = self.token(binding, certificate, proof_key.as_ref()).await?;
        let authorization = format!(
            "{} {}",
            crate::endpoint::scheme(token.token_type()),
            token.value()
        );
        match proof_key {
            Some(key) => {
                let proof = key
                    .proof(method, url, Some(token.value()), nonce, now())
                    .map_err(Error::Credential)?;
                Ok(vec![("authorization", authorization), ("dpop", proof)])
            }
            None => Ok(vec![("authorization", authorization)]),
        }
    }

    /// The Plane refused the token: the next request asks another.
    pub(crate) async fn forget(&self) {
        self.tokens.lock().await.clear();
    }

    /// The token toward the resource bound as `binding` asks: the one held while it serves, else a
    /// new one; while the Authority Plane is unavailable, the one held serves until it ends, and a
    /// refusal drops it.
    async fn token(
        &self,
        binding: Binding,
        certificate: Option<&Arc<Certificate>>,
        proof_key: Option<&Arc<ProofKey>>,
    ) -> Result<Token, Error> {
        let key = (
            binding,
            certificate.map(|certificate| certificate.x5t().to_owned()),
            proof_key.map(|key| key.jkt().to_owned()),
        );
        let mut tokens = self.tokens.lock().await;
        let now = now();
        if let Some(held) = tokens.get(&key).filter(|held| held.serves(now)) {
            return Ok(held.token.clone());
        }
        let obtained = self.obtain(binding, certificate, proof_key, now).await;
        match obtained {
            Ok(token) => {
                let lifetime = token.expires_at().saturating_sub(now);
                tokens.retain(|_, held| held.valid(now));
                tokens.insert(
                    key,
                    Held {
                        token: token.clone(),
                        ahead: lifetime / 3,
                    },
                );
                Ok(token)
            }
            Err(error) => match tokens.get(&key).filter(|held| held.valid(now)) {
                Some(held) if unavailable(&error) => Ok(held.token.clone()),
                _ => {
                    // Refused, not unreachable: the credential is no longer admitted, so the token
                    // held is not sent again.
                    tokens.remove(&key);
                    Err(error)
                }
            },
        }
    }

    /// A new token of the credential, checked to be bound as asked: never asked with an expired
    /// certificate, and never past its end.
    async fn obtain(
        &self,
        binding: Binding,
        certificate: Option<&Arc<Certificate>>,
        proof_key: Option<&Arc<ProofKey>>,
        now: u64,
    ) -> Result<Token, Error> {
        if let Some(certificate) = certificate {
            if certificate.not_after() <= now {
                return Err(certificate_expired(certificate));
            }
        }
        let endpoint = TokenEndpoint::new(
            Arc::clone(&self.authority),
            self.resource.clone(),
            binding,
            certificate.cloned(),
            proof_key.cloned(),
        );
        let request = TokenRequest::new(self.resource.clone(), binding, endpoint);
        let token = self.credential.token(&request).await?;
        let refused = |why: &str| Error::Refusal(Refusal::unauthenticated(why.to_owned()));
        let bound = match (binding, proof_key, certificate) {
            (Binding::Dpop, Some(key), _) => {
                token.token_type() == TokenType::Dpop && token.bound() == key.jkt()
            }
            (Binding::Certificate, _, Some(certificate)) => {
                token.token_type() == TokenType::Bearer && token.bound() == certificate.x5t()
            }
            _ => false,
        };
        if !bound {
            return Err(refused(
                "the credential gave a token bound to another confirmation than the one asked",
            ));
        }
        let printable = !token.value().is_empty()
            && token
                .value()
                .bytes()
                .all(|byte| (0x21..0x7f).contains(&byte));
        if !printable {
            return Err(refused("the credential gave a token that is not one word"));
        }
        if token.expires_at() <= now {
            return Err(refused("the credential gave a token that has expired"));
        }
        let ends = certificate.map_or(u64::MAX, |certificate| certificate.not_after());
        Ok(Token::new(
            token.value(),
            token.token_type(),
            token.expires_at().min(ends),
            token.bound(),
        ))
    }
}
