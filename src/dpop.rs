// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! DPoP on the client's side (RFC 9449): the proof a client signs with its credential's proof key
//! for every request to a TLS listener, and for `/token` when it asks a token bound to that key.
//!
//! | Member       | Value                                                                            |
//! | ------------ | -------------------------------------------------------------------------------- |
//! | `typ`        | `dpop+jwt`                                                                       |
//! | `alg`        | `ES256`, `ES384`, `EdDSA` or `PS256`, the key's                                  |
//! | `jwk`        | The public half of the key                                                       |
//! | `htm`        | The request's method; `POST` on gRPC                                             |
//! | `htu`        | The URL called, without query; on gRPC `https://<host>:<port>/<service>/<method>` |
//! | `iat`, `jti` | Now, and 128 random bits                                                         |
//! | `nonce`      | The replica's `DPoP-Nonce`, once one was given                                   |
//! | `ath`        | The SHA-256 of the access token, beside a token; none at the token endpoint      |

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::rsa::PublicKeyComponents;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use x509_parser::prelude::{FromDer as _, X509Certificate};

use crate::error::Error;

/// The `typ` of a proof (RFC 9449, section 4.2).
const PROOF_TYPE: &str = "dpop+jwt";

/// The key DPoP proofs are signed with (RFC 9449): a certificate's own key, a key a credential makes
/// in memory, or the key a token given is bound to. Its thumbprint is what `cnf.jkt` names. Nothing
/// prints it: `Debug` shows its algorithm and thumbprint only.
pub struct ProofKey {
    alg: &'static str,
    signer: Signer,
    jwk: Value,
    jkt: String,
}

enum Signer {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

impl std::fmt::Debug for ProofKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofKey")
            .field("alg", &self.alg)
            .field("jkt", &self.jkt)
            .finish_non_exhaustive()
    }
}

impl ProofKey {
    /// A new EC P-256 key, kept in memory only.
    pub fn generate() -> Result<Self, Error> {
        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &random)
                .map_err(|_| {
                    Error::Credential("the system's random source refused a key".to_owned())
                })?;
        let pair = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &random,
        )
        .map_err(|_| Error::Credential("the key generated does not read".to_owned()))?;
        let jwk = point_jwk(pair.public_key().as_ref(), "P-256", 32);
        Self::of(("ES256", Signer::Ecdsa(pair), jwk)).map_err(Error::Credential)
    }

    /// The private key `key_pem` holds, PKCS#8 (EC P-256 or P-384, Ed25519, RSA) or PKCS#1 (RSA):
    /// the key a token given is bound to by its `cnf.jkt`.
    pub fn from_pem(key_pem: &[u8]) -> Result<Self, Error> {
        Self::read(key_pem)
            .map(|(key, _)| key)
            .map_err(Error::Credential)
    }

    /// The key of `key_pem`, refused unless it is the key of the certificate `certificate_der`:
    /// `cnf.jkt` then names the key the certificate names.
    pub(crate) fn of_certificate(certificate_der: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let (_, certificate) = X509Certificate::from_der(certificate_der)
            .map_err(|error| format!("the certificate does not read: {error}"))?;
        let (key, public) = Self::read(key_pem)?;
        if public != certificate.public_key().subject_public_key.data.as_ref() {
            return Err("the key is not the key of its certificate".to_owned());
        }
        Ok(key)
    }

    /// The key of `key_pem`, and its public key as a certificate's `subjectPublicKey` holds it.
    fn read(key_pem: &[u8]) -> Result<(Self, Vec<u8>), String> {
        let random = SystemRandom::new();
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| "the key is not a PEM private key".to_owned())?;
        let (alg, signer, jwk, public) = match &key {
            PrivateKeyDer::Pkcs8(pkcs8) => {
                let der = pkcs8.secret_pkcs8_der();
                if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
                    let public = pair.public_key().as_ref().to_vec();
                    let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(&public) });
                    ("EdDSA", Signer::Ed25519(pair), jwk, public)
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    let public = pair.public_key().as_ref().to_vec();
                    let jwk = point_jwk(&public, "P-256", 32);
                    ("ES256", Signer::Ecdsa(pair), jwk, public)
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    let public = pair.public_key().as_ref().to_vec();
                    let jwk = point_jwk(&public, "P-384", 48);
                    ("ES384", Signer::Ecdsa(pair), jwk, public)
                } else {
                    let pair = RsaKeyPair::from_pkcs8(der).map_err(|error| {
                        format!(
                            "the key is none a proof is signed with (EC P-256, P-384, Ed25519 \
                             or RSA): {error}"
                        )
                    })?;
                    rsa(pair)
                }
            }
            PrivateKeyDer::Pkcs1(pkcs1) => rsa(RsaKeyPair::from_der(pkcs1.secret_pkcs1_der())
                .map_err(|error| format!("the RSA key does not read: {error}"))?),
            _ => {
                return Err(
                    "the key is a SEC1 key: write it as PKCS#8 (`openssl pkcs8 -topk8 \
                            -nocrypt`)"
                        .to_owned(),
                );
            }
        };
        Ok((Self::of((alg, signer, jwk))?, public))
    }

    fn of((alg, signer, jwk): (&'static str, Signer, Value)) -> Result<Self, String> {
        let jkt = thumbprint(&jwk).ok_or_else(|| "the key has no thumbprint".to_owned())?;
        Ok(Self {
            alg,
            signer,
            jwk,
            jkt,
        })
    }

    /// The RFC 7638 thumbprint of the public key: what `cnf.jkt` names.
    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    /// A proof of a request of `method` to `url`, beside `access_token` when there is one, and
    /// carrying `nonce` once the server gave one.
    pub(crate) fn proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        now: u64,
    ) -> Result<String, String> {
        let mut jti = [0u8; 16];
        SystemRandom::new()
            .fill(&mut jti)
            .map_err(|_| "the system's random source refused".to_owned())?;
        self.proof_with_jti(
            &URL_SAFE_NO_PAD.encode(jti),
            method,
            url,
            access_token,
            nonce,
            now,
        )
    }

    /// The proof of `proof` with its `jti` given: what the DPoP vectors fix. Its header and
    /// claims are written in the order of the specification's example, so an Ed25519 proof is
    /// the vectors' to the byte.
    fn proof_with_jti(
        &self,
        jti: &str,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        now: u64,
    ) -> Result<String, String> {
        let text = |value: &str| Value::from(value).to_string();
        let htu = url.split(['?', '#']).next().unwrap_or(url);
        let mut claims = format!(
            r#"{{"jti":{},"htm":{},"htu":{},"iat":{now}"#,
            text(jti),
            text(method),
            text(htu)
        );
        if let Some(nonce) = nonce {
            claims.push_str(&format!(r#","nonce":{}"#, text(nonce)));
        }
        if let Some(token) = access_token {
            claims.push_str(&format!(r#","ath":{}"#, text(&token_hash(token))));
        }
        claims.push('}');
        let header = format!(
            r#"{{"typ":{},"alg":{},"jwk":{}}}"#,
            text(PROOF_TYPE),
            text(self.alg),
            written_jwk(&self.jwk)
        );
        let signing = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let random = SystemRandom::new();
        let signature = match &self.signer {
            Signer::Ecdsa(pair) => pair
                .sign(&random, signing.as_bytes())
                .map(|signature| signature.as_ref().to_vec()),
            Signer::Ed25519(pair) => Ok(pair.sign(signing.as_bytes()).as_ref().to_vec()),
            Signer::Rsa(pair) => {
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(
                    &signature::RSA_PSS_SHA256,
                    &random,
                    signing.as_bytes(),
                    &mut signature,
                )
                .map(|()| signature)
            }
        }
        .map_err(|_| "the proof could not be signed".to_owned())?;
        Ok(format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// A public JWK as a proof's header carries it: `kty` first, then the members of its type in
/// the order RFC 7518 lists them.
fn written_jwk(jwk: &Value) -> String {
    let names: &[&str] = match jwk.get("kty").and_then(Value::as_str) {
        Some("EC") => &["kty", "crv", "x", "y"],
        Some("OKP") => &["kty", "crv", "x"],
        _ => &["kty", "n", "e"],
    };
    let members: Vec<String> = names
        .iter()
        .map(|name| format!("{}:{}", Value::from(*name), jwk[*name]))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// The RFC 7638 thumbprint of a public JWK: the SHA-256 of its required members, in
/// lexicographic order, with no spaces.
pub(crate) fn thumbprint(jwk: &Value) -> Option<String> {
    let member = |name: &str| jwk.get(name).and_then(Value::as_str);
    let canonical = match member("kty")? {
        "EC" => format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            member("crv")?,
            member("x")?,
            member("y")?
        ),
        "OKP" => format!(
            r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#,
            member("crv")?,
            member("x")?
        ),
        "RSA" => format!(
            r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
            member("e")?,
            member("n")?
        ),
        _ => return None,
    };
    Some(sha256_base64url(canonical.as_bytes()))
}

/// The `ath` of a proof: the SHA-256 of the access token.
pub(crate) fn token_hash(token: &str) -> String {
    sha256_base64url(token.as_bytes())
}

pub(crate) fn sha256_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

fn point_jwk(point: &[u8], curve: &str, size: usize) -> Value {
    json!({
        "kty": "EC", "crv": curve,
        "x": URL_SAFE_NO_PAD.encode(&point[1..=size]),
        "y": URL_SAFE_NO_PAD.encode(&point[1 + size..]),
    })
}

/// An RSA key, its JWK written from its public key's modulus and exponent.
fn rsa(pair: RsaKeyPair) -> (&'static str, Signer, Value, Vec<u8>) {
    let components = PublicKeyComponents::<Vec<u8>>::from(pair.public());
    let unsigned = |bytes: &[u8]| {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        URL_SAFE_NO_PAD.encode(&bytes[first..])
    };
    let jwk = json!({ "kty": "RSA", "n": unsigned(&components.n), "e": unsigned(&components.e) });
    let public = pair.public().as_ref().to_vec();
    ("PS256", Signer::Rsa(pair), jwk, public)
}

#[cfg(test)]
#[path = "dpop_vectors_tests.rs"]
mod dpop_vectors_tests;
