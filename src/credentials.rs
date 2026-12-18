// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a client proves who it is with: one credential, never two.
//!
//! | Credential   | From                                                   | Token                            |
//! | ------------ | ------------------------------------------------------ | -------------------------------- |
//! | Access key   | `PERMGUARD_SECRET_KEY_FILE`, the key file `authority keys create` wrote | Asked and renewed by the client |
//! | Certificate  | `PERMGUARD_TLS_CERT_FILE`, `PERMGUARD_TLS_KEY_FILE`     | Asked and renewed by the client  |
//! | SPIFFE       | `SPIFFE_ENDPOINT_SOCKET`, the Workload API             | Asked and renewed by the client  |
//! | Token        | Given by the caller                                    | Never renewed: a bearer          |
//!
//! Files are read again whenever the client needs them, so a certificate or a key file replaced on
//! disk is the one the next token is asked with. Nothing here prints a key, a secret or a token:
//! `Debug` masks them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};
use zeroize::Zeroizing;

use crate::dpop::{ProofKey, sha256_base64url};
use crate::error::Error;
use crate::spiffe::WorkloadApi;

/// The variable naming an access key's key file.
pub const SECRET_KEY_FILE: &str = "PERMGUARD_SECRET_KEY_FILE";
/// The variable naming an attestation's certificate.
pub const TLS_CERT_FILE: &str = "PERMGUARD_TLS_CERT_FILE";
/// The variable naming an attestation's private key.
pub const TLS_KEY_FILE: &str = "PERMGUARD_TLS_KEY_FILE";
/// The variable naming the SPIFFE Workload API, as every SPIFFE library reads it.
pub const SPIFFE_ENDPOINT_SOCKET: &str = "SPIFFE_ENDPOINT_SOCKET";

/// The one credential a client proves who it is with.
#[derive(Clone)]
pub struct Credentials(pub(crate) Credential);

#[derive(Clone)]
pub(crate) enum Credential {
    /// A service account's key file: its access key and its secret key, read when a token is asked.
    AccessKey(PathBuf),
    /// An attestation: a certificate whose one URI SAN is the client's identifier, and its key.
    Certificate { certificate: PathBuf, key: PathBuf },
    /// The X.509-SVID the SPIFFE Workload API gives, the one of `id` when it gives several.
    Spiffe(Arc<WorkloadApi>),
    /// A token the caller obtained: an access key's bearer, never renewed.
    Token(Zeroizing<String>),
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Credential::AccessKey(file) => f.debug_tuple("AccessKey").field(file).finish(),
            Credential::Certificate { certificate, key } => f
                .debug_struct("Certificate")
                .field("certificate", certificate)
                .field("key", key)
                .finish(),
            Credential::Spiffe(api) => f.debug_tuple("Spiffe").field(api).finish(),
            Credential::Token(_) => f.write_str("Token(***)"),
        }
    }
}

impl Credentials {
    /// The one credential the environment names: an access key's key file
    /// (`PERMGUARD_SECRET_KEY_FILE`), a certificate and its key (`PERMGUARD_TLS_CERT_FILE`,
    /// `PERMGUARD_TLS_KEY_FILE`), or the SPIFFE Workload API (`SPIFFE_ENDPOINT_SOCKET`). None, or
    /// more than one, is refused.
    pub fn from_env() -> Result<Self, Error> {
        Self::from_lookup(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
    }

    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let secret = lookup(SECRET_KEY_FILE);
        let certificate = lookup(TLS_CERT_FILE);
        let key = lookup(TLS_KEY_FILE);
        let socket = lookup(SPIFFE_ENDPOINT_SOCKET);
        let named = [
            secret.is_some(),
            certificate.is_some() || key.is_some(),
            socket.is_some(),
        ]
        .into_iter()
        .filter(|named| *named)
        .count();
        if named != 1 {
            return Err(Error::Credential(format!(
                "the environment names {named} credentials: name exactly one, {SECRET_KEY_FILE}, \
                 {TLS_CERT_FILE} with {TLS_KEY_FILE}, or {SPIFFE_ENDPOINT_SOCKET}"
            )));
        }
        match (secret, certificate, key, socket) {
            (Some(secret), ..) => Ok(Self::from_secret_key_file(secret)),
            (_, Some(certificate), Some(key), _) => Ok(Self::from_files(certificate, key)),
            (_, Some(_), None, _) | (_, None, Some(_), _) => Err(Error::Credential(format!(
                "a certificate is named with its key: {TLS_CERT_FILE} and {TLS_KEY_FILE} together"
            ))),
            (.., Some(socket)) => Self::from_spiffe(&socket, None),
            _ => unreachable!("exactly one credential is named"),
        }
    }

    /// A certificate and its private key, read from their files whenever a token is asked: the
    /// certificate's one URI SAN is the client's identifier.
    pub fn from_files(certificate: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Self {
        Self(Credential::Certificate {
            certificate: certificate.into(),
            key: key.into(),
        })
    }

    /// A service account's key file, as `permguard authority keys create` wrote it: an
    /// `access_key:` line and a `secret_key:` line.
    pub fn from_secret_key_file(file: impl Into<PathBuf>) -> Self {
        Self(Credential::AccessKey(file.into()))
    }

    /// The X.509-SVID of the SPIFFE Workload API at `socket`, `unix:///…` or `tcp://<ip>:<port>`:
    /// the one of `id` when the socket gives several.
    pub fn from_spiffe(socket: &str, id: Option<&str>) -> Result<Self, Error> {
        WorkloadApi::new(socket, id)
            .map(|api| Self(Credential::Spiffe(Arc::new(api))))
            .map_err(Error::Credential)
    }

    /// A token the caller obtained elsewhere, sent as it is and never renewed: an access key's
    /// bearer, toward a TLS listener only.
    pub fn from_token(token: impl Into<String>) -> Self {
        Self(Credential::Token(Zeroizing::new(token.into())))
    }
}

/// An access key and its secret, as a key file holds them.
pub(crate) struct AccessKey {
    pub(crate) access_key: String,
    pub(crate) secret_key: Zeroizing<String>,
}

impl AccessKey {
    /// The access key and the secret key `file` holds, read now.
    pub(crate) fn read(file: &Path) -> Result<Self, Error> {
        let bytes = read_secret(file, "the secret key file")?;
        let text = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| {
            Error::Credential(format!(
                "the secret key file {} is not UTF-8",
                file.display()
            ))
        })?);
        let line = |name: &str| {
            text.lines()
                .find_map(|line| line.trim().strip_prefix(name))
                .map(|value| value.trim().to_owned())
        };
        let access_key = line("access_key:").filter(|key| key.starts_with("pgak_"));
        let secret_key = line("secret_key:")
            .filter(|key| key.starts_with("pgsk_"))
            .map(Zeroizing::new);
        match (access_key, secret_key) {
            (Some(access_key), Some(secret_key)) => Ok(Self {
                access_key,
                secret_key,
            }),
            _ => Err(Error::Credential(format!(
                "{} is no key file: an `access_key: pgak_…` line and a `secret_key: pgsk_…` line",
                file.display()
            ))),
        }
    }
}

/// An attestation as read now: the certificate chain, its key, and what a token is bound to.
pub(crate) struct Attested {
    /// The certificate's one URI SAN: the `client_id` at the token endpoint.
    pub(crate) identifier: String,
    pub(crate) chain_pem: Vec<u8>,
    pub(crate) key_pem: Zeroizing<Vec<u8>>,
    chain: Vec<CertificateDer<'static>>,
    /// The SHA-256 of the certificate in DER: what `cnf.x5t#S256` names.
    pub(crate) x5t: String,
    /// The key a DPoP proof is signed with: what `cnf.jkt` names.
    pub(crate) proof_key: ProofKey,
    /// When the certificate stops being valid, in seconds since the epoch: no token outlives it.
    pub(crate) not_after: u64,
}

impl std::fmt::Debug for Attested {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attested")
            .field("identifier", &self.identifier)
            .field("x5t", &self.x5t)
            .field("jkt", &self.proof_key.jkt())
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Attested {
    /// The attestation of the PEM texts `chain_pem` and `key_pem`: the certificate's one URI SAN,
    /// its end of validity, its thumbprint, and the key, refused unless it is the certificate's.
    pub(crate) fn of(chain_pem: Vec<u8>, key_pem: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        let chain = CertificateDer::pem_slice_iter(&chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "the certificate's PEM does not read".to_owned())?;
        let leaf = chain
            .first()
            .ok_or_else(|| "the file holds no certificate".to_owned())?;
        let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|error| format!("the certificate does not read: {error}"))?;
        let uris = uri_sans(&parsed);
        let [identifier] = uris.as_slice() else {
            return Err(format!(
                "the certificate holds {} URI SANs: an attestation holds exactly one, the \
                 workload's identifier",
                uris.len()
            ));
        };
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
        let proof_key = ProofKey::of_certificate(leaf.as_ref(), &key_pem)?;
        Ok(Self {
            identifier: (*identifier).to_owned(),
            x5t: sha256_base64url(leaf.as_ref()),
            chain,
            chain_pem,
            key_pem,
            proof_key,
            not_after,
        })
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

/// The most a secret's file may hold.
const SECRET_FILE_MAX: u64 = 64 * 1024;

/// The bytes of a secret's file, `what` naming it in a refusal, read as the Permguard CLI reads its
/// secret key file (The key is the identity: owner-only): the reader's own file, named, not linked
/// to, which nobody else may read (`chmod 600`); or a file root owns that its group may only read
/// (`chmod 440`), as an orchestrator mounts a secret for a process that is not root, reached
/// through the mount's own links. The file read is the file checked. On Windows no access list is
/// read: the Rust standard library reads none, and the README says so.
pub(crate) fn read_secret(file: &Path, what: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    use std::io::Read as _;

    let refused = |why: String| Error::Credential(format!("{what} {}: {why}", file.display()));
    let named = std::fs::symlink_metadata(file).map_err(|error| refused(error.to_string()))?;
    let linked = named.file_type().is_symlink();
    let opened_file = std::fs::File::open(file).map_err(|error| refused(error.to_string()))?;
    let opened = opened_file
        .metadata()
        .map_err(|error| refused(error.to_string()))?;
    if !opened.is_file() || opened.len() > SECRET_FILE_MAX {
        return Err(refused("is not a file of at most 64 KiB".to_owned()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let reader = rustix::process::getuid().as_raw();
        if let Some(why) = secret_file_refusal(opened.uid(), opened.mode(), reader, linked) {
            return Err(refused(why.to_owned()));
        }
    }
    #[cfg(not(unix))]
    let _ = linked;
    let mut bytes = Zeroizing::new(Vec::new());
    opened_file
        .take(SECRET_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refused(error.to_string()))?;
    Ok(bytes)
}

/// Why a secret's file is refused, by its owner, its mode, the reader's user and whether the path
/// named a link; `None` when it is read. The Permguard CLI's rule and words.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn secret_file_refusal(
    owner: u32,
    mode: u32,
    reader: u32,
    linked: bool,
) -> Option<&'static str> {
    if owner == reader {
        if linked {
            return Some("is a link: name the file itself");
        }
        if mode & 0o077 != 0 {
            return Some("may be read by others than its owner: chmod 600 it");
        }
        return None;
    }
    if owner == 0 {
        if mode & 0o037 != 0 {
            return Some(
                "is root's and may be written by its group or read by others: chmod 440 it",
            );
        }
        return None;
    }
    Some("belongs to another user")
}
