// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A JWT of an `oidc` Identity Source, the credential of a workload its issuer proves
//! (`req1-iam-community.md` Authority Plane and OIDC, SDKs): read from a file the issuer's agent
//! keeps fresh, again for every token, or asked of a provider, a function of the application. A JWT
//! is spent at `/token`, presented as a client assertion with a DPoP proof of a key the credential
//! makes once, in memory: its tokens are bound to that key, and reach TLS listeners only, since it
//! has no certificate to show.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroizing;

use super::secret::read_secret;
use super::{Binding, BoxFuture, Certificate, Credential, Token, TokenRequest};
use crate::dpop::ProofKey;
use crate::error::Error;

/// Where the JWT comes from.
pub(super) enum Source {
    /// A file holding one JWT, read again for every token by the owner-only rule.
    File(PathBuf),
    /// A function of the application, asked for every token.
    Provider(Box<dyn Fn() -> BoxFuture<'static, Result<String, Error>> + Send + Sync>),
}

/// A JWT of an `oidc` source, and the key its tokens are bound to.
pub(super) struct Jwt {
    source: Source,
    key: Arc<ProofKey>,
}

impl Jwt {
    /// The JWTs of `source`, the tokens bound to a key made now: a file is read once here, so a
    /// path that holds no JWT is refused when the credential is made.
    pub(super) fn new(source: Source) -> Result<Self, Error> {
        if let Source::File(path) = &source {
            read_jwt_file(path)?;
        }
        Ok(Self {
            source,
            key: Arc::new(ProofKey::generate()?),
        })
    }
}

impl std::fmt::Debug for Jwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("Jwt");
        match &self.source {
            Source::File(path) => debug.field("file", path),
            Source::Provider(_) => debug.field("provider", &"…"),
        };
        debug.field("jkt", &self.key.jkt()).finish()
    }
}

impl Credential for Jwt {
    fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>> {
        Box::pin(async { Ok(None) })
    }

    fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>> {
        Box::pin(async { Ok(Arc::clone(&self.key)) })
    }

    fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>> {
        Box::pin(async move {
            if request.binding() != Binding::Dpop {
                return Err(super::certificate_required(
                    "the credential is a JWT of an issuer",
                ));
            }
            let jwt = match &self.source {
                Source::File(path) => read_jwt_file(path)?,
                Source::Provider(provider) => Zeroizing::new(provider().await?),
            };
            request.endpoint().exchange_assertion(&jwt).await
        })
    }
}

/// The JWT a file holds, read by the owner-only rule: one compact JWS, the file's whitespace
/// around it left out.
fn read_jwt_file(path: &Path) -> Result<Zeroizing<String>, Error> {
    let bytes = read_secret(path, "the JWT file")?;
    let text = std::str::from_utf8(&bytes)
        .map(|text| Zeroizing::new(text.trim().to_owned()))
        .map_err(|_| Error::Credential(format!("the JWT file {} is not text", path.display())))?;
    if !super::compact_jws(&text) {
        return Err(Error::Credential(format!(
            "the JWT file {} holds no JWT: one compact JWS, header.payload.signature, of base64url",
            path.display()
        )));
    }
    Ok(text)
}
