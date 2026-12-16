// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The TLS a client speaks: the authorities it checks servers against, and what a listener's
//! handshake says of it. A listener that asks for a client certificate runs mTLS and takes the
//! token bound to the certificate; one that asks for none runs TLS and takes the token bound to
//! the key, with a DPoP proof. The client learns which from a handshake of its own, showing its
//! attestation, made once per connection it opens toward the Plane.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustls::RootCertStore;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;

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
/// none is, the webpki roots.
#[derive(Debug, Clone, Default)]
pub(crate) struct Roots {
    pem: Vec<Vec<u8>>,
}

impl Roots {
    /// The authorities of `pem`, each a PEM text of one or more certificates.
    pub(crate) fn of(pem: Vec<Vec<u8>>) -> Result<Self, Error> {
        let roots = Self { pem };
        roots.store()?;
        Ok(roots)
    }

    /// The certificates given, in DER.
    fn certificates(&self) -> Result<Vec<CertificateDer<'static>>, Error> {
        let mut certificates = Vec::new();
        for pem in &self.pem {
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
        Ok(certificates)
    }

    fn store(&self) -> Result<RootCertStore, Error> {
        if self.pem.is_empty() {
            return Ok(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            });
        }
        let mut store = RootCertStore::empty();
        for certificate in self.certificates()? {
            store
                .add(certificate)
                .map_err(|error| Error::InvalidOption(format!("a CA certificate: {error}")))?;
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
            .redirect(reqwest::redirect::Policy::none());
        if !self.pem.is_empty() {
            builder = builder.tls_built_in_root_certs(false);
            for certificate in self.certificates()? {
                let certificate = reqwest::Certificate::from_der(certificate.as_ref())?;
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

    /// The TLS of a `grpcs://` channel trusting these authorities only, showing `attested` when
    /// the server asks.
    pub(crate) fn grpc_tls(
        &self,
        attested: Option<&Attested>,
    ) -> tonic::transport::ClientTlsConfig {
        let mut tls = tonic::transport::ClientTlsConfig::new();
        if self.pem.is_empty() {
            tls = tls.with_webpki_roots();
        }
        for pem in &self.pem {
            tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(pem));
        }
        if let Some(attested) = attested {
            tls = tls.identity(tonic::transport::Identity::from_pem(
                &attested.chain_pem,
                attested.key_pem.as_slice(),
            ));
        }
        tls
    }
}

/// The client certificate a handshake shows, and whether its server asked for one.
#[derive(Debug)]
struct Showing {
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

/// The profile of the listener at `host` and `port`: a handshake showing `attested`, whose server
/// did or did not ask for a client certificate. A server that asks for one and then refuses the
/// handshake, as an mTLS listener refuses a client without one, is an mTLS listener all the same.
pub(crate) async fn listener(
    roots: &Roots,
    host: &str,
    port: u16,
    attested: Option<&Attested>,
    timeout: Duration,
) -> Result<Listener, Error> {
    let showing = Arc::new(Showing {
        certified: attested
            .map(Attested::certified)
            .transpose()
            .map_err(Error::Credential)?,
        asked: AtomicBool::new(false),
    });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::InvalidOption(format!("TLS: {error}")))?
        .with_root_certificates(roots.store()?)
        .with_client_cert_resolver(Arc::clone(&showing) as Arc<dyn ResolvesClientCert>);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_owned())
        .map_err(|error| Error::InvalidEndpoint(format!("{host}: {error}")))?;
    let handshake = async {
        let stream = tokio::net::TcpStream::connect((host, port)).await?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map(drop)
    };
    let shaken = tokio::time::timeout(timeout, handshake).await;
    if showing.asked.load(Ordering::SeqCst) {
        return Ok(Listener::Mtls);
    }
    match shaken {
        Ok(Ok(())) => Ok(Listener::Tls),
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
