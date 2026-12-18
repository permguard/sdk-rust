// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The TLS a client speaks: the authorities it checks servers against, and what a listener's
//! handshake says of it. A listener that asks for a client certificate runs mTLS and takes the
//! token bound to the certificate; one that asks for none runs TLS and takes the token bound to
//! the key, with a DPoP proof. The client learns which from a handshake of its own, showing its
//! attestation, made once per connection it opens toward the Plane. Asked to, it also refuses a
//! Data Plane whose certificate's URI SAN is not the identifier the caller named (`resource`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::ResolvesClientCert;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, RootCertStore};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

use crate::credentials::Attested;
use crate::error::{Error, Refusal};

/// How a listener authenticates its callers, as its handshake showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listener {
    /// It asked for no client certificate: a token bound to a key travels with a DPoP proof.
    Tls,
    /// It asked for a client certificate: a token bound to it travels with it.
    Mtls,
}

/// The authorities a client checks every server against: the PEM certificates given, or, when
/// none is, the system's trusted authorities, as every Permguard SDK trusts by default.
#[derive(Debug, Clone)]
pub(crate) struct Roots {
    certificates: Vec<CertificateDer<'static>>,
}

impl Roots {
    /// The authorities of `pem`, each a PEM text of one or more certificates; the system's when
    /// `pem` is empty.
    pub(crate) fn of(pem: Vec<Vec<u8>>) -> Result<Self, Error> {
        let mut certificates = Vec::new();
        for pem in &pem {
            let read = CertificateDer::pem_slice_iter(pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    Error::InvalidOption("a CA certificate's PEM does not read".to_owned())
                })?;
            if read.is_empty() {
                return Err(Error::InvalidOption(
                    "a CA certificate's PEM holds no certificate".to_owned(),
                ));
            }
            certificates.extend(read);
        }
        if pem.is_empty() {
            // The platform's store: a certificate it holds that does not read is skipped, as
            // every TLS client of the platform skips it; a store with none at all is refused.
            certificates = rustls_native_certs::load_native_certs().certs;
            if certificates.is_empty() {
                return Err(Error::InvalidOption(
                    "the system holds no trusted authority: name the CA file with with_ca_file"
                        .to_owned(),
                ));
            }
        }
        let roots = Self { certificates };
        roots.store()?;
        Ok(roots)
    }

    /// Refuses, in the CA file `file` whose text is `pem`, a certificate that does not read and an
    /// authority whose name constraints state a URI subtree, permitted or excluded
    /// (`req1-iam-community.md` Attestation, 1. Create the CA, as the server's own check): rustls
    /// refuses every certificate with a URI SAN under a URI subtree (`NameConstraintViolation`),
    /// so no Plane serving its attestation could be reached. Never stripped, never skipped.
    pub(crate) fn check_no_uri_subtree(file: &std::path::Path, pem: &[u8]) -> Result<(), Error> {
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let Ok(certificate) = certificate else {
                // `of` refuses a PEM that does not read.
                continue;
            };
            let (_, read) = X509Certificate::from_der(certificate.as_ref()).map_err(|error| {
                Error::InvalidOption(format!(
                    "the CA file {} holds a certificate that does not read: {error}",
                    file.display()
                ))
            })?;
            let constraints = read.name_constraints().map_err(|error| {
                Error::InvalidOption(format!(
                    "the CA file {}: the name constraints of `{}` do not read: {error}",
                    file.display(),
                    read.subject()
                ))
            })?;
            let names_a_uri = constraints.is_some_and(|constraints| {
                constraints
                    .value
                    .permitted_subtrees
                    .iter()
                    .chain(&constraints.value.excluded_subtrees)
                    .flatten()
                    .any(|subtree| matches!(subtree.base, GeneralName::URI(_)))
            });
            if names_a_uri {
                return Err(Error::InvalidOption(format!(
                    "the CA file {}: `{}` constrains URI names, which TLS clients cannot verify: \
                     every certificate with a URI SAN under it is refused, so no Plane serving its \
                     attestation could be reached; limit the CA with a DNS subtree, \
                     `nameConstraints=critical,permitted;DNS:<domain>`",
                    file.display(),
                    read.subject()
                )));
            }
        }
        Ok(())
    }

    fn store(&self) -> Result<RootCertStore, Error> {
        let mut store = RootCertStore::empty();
        let (added, _) = store.add_parsable_certificates(self.certificates.iter().cloned());
        if added == 0 {
            return Err(Error::InvalidOption(
                "no CA certificate is usable as a trust anchor".to_owned(),
            ));
        }
        Ok(store)
    }

    /// An HTTP client trusting these authorities only, showing `attested` when a server asks.
    pub(crate) fn http_client(
        &self,
        attested: Option<&Attested>,
        timeout: Duration,
    ) -> Result<reqwest::Client, Error> {
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            // The client connects to each Plane itself: no proxy of the environment.
            .no_proxy()
            .tls_built_in_root_certs(false);
        for certificate in &self.certificates {
            if let Ok(certificate) = reqwest::Certificate::from_der(certificate.as_ref()) {
                builder = builder.add_root_certificate(certificate);
            }
        }
        if let Some(attested) = attested {
            let mut pem = attested.chain_pem.clone();
            pem.extend_from_slice(&attested.key_pem);
            let identity = reqwest::Identity::from_pem(&zeroize::Zeroizing::new(pem))?;
            builder = builder.identity(identity);
        }
        Ok(builder.build()?)
    }

    /// The TLS of a connection to the Data Plane: these authorities only, `attested` shown when
    /// the server asks, and, with `expected`, a server whose certificate does not name that
    /// identifier refused in the handshake, before anything is sent.
    pub(crate) fn plane(
        &self,
        attested: Option<&Attested>,
        expected: Option<&Expected>,
    ) -> Result<(Arc<rustls::ClientConfig>, Arc<Showing>), Error> {
        let showing = Arc::new(Showing {
            certified: attested
                .map(Attested::certified)
                .transpose()
                .map_err(Error::Credential)?,
            asked: AtomicBool::new(false),
        });
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki = WebPkiServerVerifier::builder_with_provider(
            Arc::new(self.store()?),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|error| Error::InvalidOption(format!("TLS: {error}")))?;
        let verifier: Arc<dyn ServerCertVerifier> = match expected {
            Some(expected) => Arc::new(Expecting {
                webpki,
                expected: expected.clone(),
            }),
            None => webpki,
        };
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| Error::InvalidOption(format!("TLS: {error}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(Arc::clone(&showing) as Arc<dyn ResolvesClientCert>);
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok((Arc::new(config), showing))
    }
}

/// The identifier a Data Plane's certificate must name, its one URI SAN, and the refusal of the
/// last server that named another.
#[derive(Debug, Clone)]
pub(crate) struct Expected {
    identifier: String,
    refused: Arc<Mutex<Option<String>>>,
}

impl Expected {
    pub(crate) fn new(identifier: String) -> Self {
        Self {
            identifier,
            refused: Arc::new(Mutex::new(None)),
        }
    }

    /// The refusal of a server whose certificate named another identifier, when one did.
    pub(crate) fn refusal(&self) -> Option<Error> {
        let refused = self
            .refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        Some(
            Refusal {
                error_class: Refusal::CONFLICT.to_owned(),
                ..Refusal::validation(Refusal::IDENTITY_MISMATCH, refused)
            }
            .into(),
        )
    }
}

/// The webpki checks, then the identifier: a certificate whose URI SANs are not exactly the one
/// expected is refused.
#[derive(Debug)]
struct Expecting {
    webpki: Arc<WebPkiServerVerifier>,
    expected: Expected,
}

impl ServerCertVerifier for Expecting {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let named = X509Certificate::from_der(end_entity.as_ref())
            .map(|(_, certificate)| {
                crate::credentials::uri_sans(&certificate)
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if named == [self.expected.identifier.as_str()] {
            return Ok(verified);
        }
        let why = format!(
            "the server is not {}: its certificate names {}",
            self.expected.identifier,
            if named.is_empty() {
                "no identifier".to_owned()
            } else {
                named.join(", ")
            }
        );
        *self
            .expected
            .refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(why.clone());
        Err(rustls::Error::General(why))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// A host as a TLS server name and a socket address take it: an IPv6 literal without brackets.
pub(crate) fn bare(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

/// A TLS connection to `host` and `port` with `config`.
pub(crate) async fn connect(
    config: Arc<rustls::ClientConfig>,
    host: &str,
    port: u16,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let host = bare(host);
    let name = ServerName::try_from(host.to_owned())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let stream = tokio::net::TcpStream::connect((host, port)).await?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
}

/// The client certificate a handshake shows, and whether its server asked for one.
#[derive(Debug)]
pub(crate) struct Showing {
    certified: Option<Arc<CertifiedKey>>,
    asked: AtomicBool,
}

impl ResolvesClientCert for Showing {
    fn resolve(&self, _: &[&[u8]], _: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.asked.store(true, Ordering::SeqCst);
        self.certified.clone()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The profile of the listener at `host` and `port`: a handshake of `config`, whose server did or
/// did not ask `showing` for a client certificate. A server that asks for one and then refuses the
/// handshake, as an mTLS listener refuses a client without one, is an mTLS listener all the same;
/// a server that names another identifier than the one expected is refused.
pub(crate) async fn listener(
    (config, showing): (Arc<rustls::ClientConfig>, Arc<Showing>),
    expected: Option<&Expected>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Listener, Error> {
    let shaken = tokio::time::timeout(timeout, connect(config, host, port)).await;
    if let Some(refusal) = expected.and_then(Expected::refusal) {
        return Err(refusal);
    }
    if showing.asked.load(Ordering::SeqCst) {
        return Ok(Listener::Mtls);
    }
    match shaken {
        Ok(Ok(_)) => Ok(Listener::Tls),
        Ok(Err(error)) => Err(Refusal::client_failure(
            Refusal::CONNECT_FAILED,
            format!("the data plane could not be reached: {error}"),
        )
        .into()),
        Err(_) => Err(Refusal::client_failure(
            Refusal::TIMEOUT,
            "the data plane did not answer in time".to_owned(),
        )
        .into()),
    }
}
