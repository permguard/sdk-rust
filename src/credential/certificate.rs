// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A certificate with its key and chain, and the two built-ins that show one: the certificate kept
//! in files, read when the credential is made, and the X.509-SVID of the SPIFFE Workload API. Each
//! is read again whenever the client asks for it, so a certificate replaced on disk or an SVID rotated is the one the next connection
//! shows and the next token is bound to; while what is read does not hold a certificate and its
//! key, as halfway through a replacement, the one held serves until it expires.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};
use zeroize::Zeroizing;

use super::secret::read_secret;
use super::{BoxFuture, Credential, Token, TokenRequest};
use crate::auth::now;
use crate::dpop::{ProofKey, sha256_base64url};
use crate::error::Error;
use crate::spiffe::WorkloadApi;

/// A certificate with its key and chain: the client certificate a connection shows, and what a
/// token toward an mTLS listener is bound to. Its `client_id` at the token endpoint is the
/// Permguard ID its one `permguard://` URI SAN names, or an X.509-SVID's SPIFFE ID; a certificate
/// an external PKI names by its own names, a URI or a DNS name its Identity Source's rules map,
/// names none and is sent without one (`req1-iam-community.md` An external PKI, 5. Exchange it
/// for a token, step 4). Nothing prints its key: `Debug` shows its `client_id`, its thumbprint and
/// its end of validity.
pub struct Certificate {
    client_id: Option<String>,
    chain_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
    chain: Vec<CertificateDer<'static>>,
    x5t: String,
    proof_key: Arc<ProofKey>,
    not_after: u64,
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("client_id", &self.client_id)
            .field("x5t", &self.x5t)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Certificate {
    /// The certificate of the PEM texts `chain_pem`, the certificate first and its intermediates
    /// after it, and `key_pem`, its private key: refused when the certificate names two Permguard
    /// IDs as URI SANs, or the key is not the certificate's.
    pub fn from_pem(
        chain_pem: impl Into<Vec<u8>>,
        key_pem: impl Into<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::read(chain_pem.into(), Zeroizing::new(key_pem.into())).map_err(Error::Credential)
    }

    fn read(chain_pem: Vec<u8>, key_pem: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        let chain = CertificateDer::pem_slice_iter(&chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "the certificate's PEM does not read".to_owned())?;
        let leaf = chain
            .first()
            .ok_or_else(|| "the file holds no certificate".to_owned())?;
        let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|error| format!("the certificate does not read: {error}"))?;
        let client_id = client_id_of(&uri_sans(&parsed))?;
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
        let proof_key = ProofKey::of_certificate(leaf.as_ref(), &key_pem)?;
        Ok(Self {
            client_id,
            x5t: sha256_base64url(leaf.as_ref()),
            chain,
            chain_pem,
            key_pem,
            proof_key: Arc::new(proof_key),
            not_after,
        })
    }

    /// The `client_id` at the token endpoint: the Permguard ID its one `permguard://` URI SAN
    /// names, or an X.509-SVID's SPIFFE ID; none for a certificate an external PKI names by its own
    /// names, which its Identity Source's rules map.
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// What a message names the certificate by: its `client_id`, else its thumbprint.
    pub(crate) fn named(&self) -> String {
        self.client_id
            .clone()
            .unwrap_or_else(|| format!("the certificate x5t#S256 {}", self.x5t))
    }

    /// The SHA-256 of the certificate in DER, base64url: what `cnf.x5t#S256` names.
    pub fn x5t(&self) -> &str {
        &self.x5t
    }

    /// When the certificate stops being valid, in seconds since the epoch: no token outlives it.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Its own key, the one DPoP proofs are signed with when it is the credential's.
    pub fn proof_key(&self) -> Arc<ProofKey> {
        Arc::clone(&self.proof_key)
    }

    /// Whether `other` holds the same certificates and key.
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.chain_pem == other.chain_pem && self.key_pem == other.key_pem
    }

    /// The certificate chain and key as PEM, as an HTTP client's identity takes them.
    pub(crate) fn identity_pem(&self) -> Zeroizing<Vec<u8>> {
        let mut pem = Zeroizing::new(self.chain_pem.clone());
        pem.extend_from_slice(&self.key_pem);
        pem
    }

    /// The certificate and key as a TLS client presents them.
    pub(crate) fn certified(&self) -> Result<Arc<CertifiedKey>, String> {
        let key = PrivateKeyDer::from_pem_slice(&self.key_pem)
            .map_err(|_| "the key is not a PEM private key".to_owned())?;
        let signing = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|error| format!("the key: {error}"))?;
        Ok(Arc::new(CertifiedKey::new(self.chain.clone(), signing)))
    }
}

/// The `client_id` a certificate whose URI SANs are `uris` is asked a token with: its one
/// `permguard://` URI SAN, the Permguard ID it names; an X.509-SVID's SPIFFE ID, its one URI SAN;
/// none for a certificate an external PKI names by its own names, a URI or a DNS name the rules of
/// its Identity Source map. Two Permguard IDs are refused: a credential proves one.
fn client_id_of(uris: &[&str]) -> Result<Option<String>, String> {
    let named: Vec<&str> = uris
        .iter()
        .copied()
        .filter(|uri| uri.starts_with(crate::identifier::SCHEME))
        .collect();
    match (named.as_slice(), uris) {
        ([one], _) => Ok(Some((*one).to_owned())),
        ([], [svid]) if svid.starts_with(SPIFFE_SCHEME) => Ok(Some((*svid).to_owned())),
        ([], _) => Ok(None),
        (many, _) => Err(format!(
            "the certificate names {} Permguard IDs as URI SANs: a credential proves one",
            many.len()
        )),
    }
}

/// The scheme of a SPIFFE ID.
const SPIFFE_SCHEME: &str = "spiffe://";

/// The URI SANs of a certificate.
pub(crate) fn uri_sans<'a>(certificate: &'a X509Certificate<'_>) -> Vec<&'a str> {
    certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(*uri),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The certificate a source holds now: a new one only when what is read changed, and the one held
/// while what is read cannot be used and it has not expired.
#[derive(Default)]
struct Held(Mutex<Option<Arc<Certificate>>>);

impl Held {
    /// The certificate of `read`, the chain and key read now from `named`.
    fn current(
        &self,
        read: Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error>,
        named: &str,
    ) -> Result<Arc<Certificate>, Error> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let usable = || {
            held.clone()
                .filter(|certificate| certificate.not_after > now())
        };
        let (chain_pem, key_pem) = match read {
            Ok(read) => read,
            Err(error) => return usable().ok_or(error),
        };
        if let Some(kept) = held.as_ref() {
            if kept.chain_pem == chain_pem && kept.key_pem == key_pem {
                return Ok(Arc::clone(kept));
            }
        }
        match Certificate::read(chain_pem, key_pem) {
            Ok(certificate) => {
                let certificate = Arc::new(certificate);
                *held = Some(Arc::clone(&certificate));
                Ok(certificate)
            }
            Err(error) => usable().ok_or_else(|| Error::Credential(format!("{named}: {error}"))),
        }
    }
}

/// A certificate, its intermediates and its key kept in files, read whenever the client asks for
/// the certificate: the certificate and the chain as any file, the key by the owner-only rule.
pub(super) struct CertificateFiles {
    pub(super) certificate: PathBuf,
    pub(super) key: PathBuf,
    pub(super) chain: Option<PathBuf>,
    held: Held,
}

impl CertificateFiles {
    /// The files, read now: a missing, unreadable or wrong file is refused when the credential is
    /// made, not at its first call.
    pub(super) fn new(
        certificate: PathBuf,
        key: PathBuf,
        chain: Option<PathBuf>,
    ) -> Result<Self, Error> {
        let files = Self {
            certificate,
            key,
            chain,
            held: Held::default(),
        };
        files
            .held
            .current(files.read(), &files.certificate.display().to_string())?;
        Ok(files)
    }

    fn read(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let read = |file: &PathBuf| {
            std::fs::read(file)
                .map_err(|error| Error::Credential(format!("reading {}: {error}", file.display())))
        };
        let mut chain_pem = read(&self.certificate)?;
        if let Some(chain) = &self.chain {
            if !chain_pem.ends_with(b"\n") {
                chain_pem.push(b'\n');
            }
            chain_pem.extend(read(chain)?);
        }
        Ok((chain_pem, read_secret(&self.key, "the private key")?))
    }
}

impl std::fmt::Debug for CertificateFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateFiles")
            .field("certificate", &self.certificate)
            .field("key", &self.key)
            .field("chain", &self.chain)
            .finish_non_exhaustive()
    }
}

impl Credential for CertificateFiles {
    fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>> {
        Box::pin(async move {
            let named = self.certificate.display().to_string();
            self.held.current(self.read(), &named).map(Some)
        })
    }

    fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>> {
        Box::pin(async move {
            let named = self.certificate.display().to_string();
            Ok(self.held.current(self.read(), &named)?.proof_key())
        })
    }

    fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>> {
        Box::pin(request.endpoint().exchange_certificate())
    }
}

/// The X.509-SVID the SPIFFE Workload API gives, the one of its SPIFFE ID when it gives several.
pub(super) struct Svid {
    api: WorkloadApi,
    held: Held,
}

impl Svid {
    pub(super) fn new(api: WorkloadApi) -> Self {
        Self {
            api,
            held: Held::default(),
        }
    }

    async fn current(&self) -> Result<Arc<Certificate>, Error> {
        let read = self.api.fetch(now()).await.map_err(Error::Credential);
        self.held.current(read, &self.api.describe())
    }
}

impl std::fmt::Debug for Svid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Svid").field(&self.api).finish()
    }
}

impl Credential for Svid {
    fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>> {
        Box::pin(async move { self.current().await.map(Some) })
    }

    fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>> {
        Box::pin(async move { Ok(self.current().await?.proof_key()) })
    }

    fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>> {
        Box::pin(request.endpoint().exchange_certificate())
    }
}
