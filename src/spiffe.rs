// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The SPIFFE Workload API, read for an X.509-SVID: the local socket a workload reads its SVIDs
//! from, `unix://` and an absolute path, or `tcp://` and an IP address with its port.
//!
//! | Step   | Here                                                                                    |
//! | ------ | --------------------------------------------------------------------------------------- |
//! | ask    | `SpiffeWorkloadAPI/FetchX509SVID`, with the `workload.spiffe.io: true` metadata         |
//! | answer | the first message of the stream: every SVID the workload is entitled to                 |
//! | choose | the one whose SPIFFE ID `id` names; without `id`, the only one                          |
//! | read   | the SVID's certificates, DER one after the other, and its key, PKCS#8 DER               |
//! | again  | once half its validity has passed, as SPIRE rotates it: a new SVID is a new certificate |
//!
//! Only the X.509-SVID is read: a `spiffe` Identity Source reads X.509-SVIDs, and a JWT is
//! admitted only from an `oidc` source.

use std::time::Duration;

use base64::Engine as _;
use tokio::sync::Mutex;
use x509_parser::prelude::{FromDer as _, X509Certificate};
use zeroize::Zeroizing;

/// How long the socket may take to answer.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The metadata every Workload API request carries (SPIFFE Workload API, section 5.1).
const SECURITY_HEADER: &str = "workload.spiffe.io";

/// `X509SVIDRequest`: empty.
#[derive(Clone, PartialEq, prost::Message)]
struct X509SvidRequest {}

/// `X509SVIDResponse`: the SVIDs; its CRLs and federated bundles are not a client's to read.
#[derive(Clone, PartialEq, prost::Message)]
struct X509SvidResponse {
    #[prost(message, repeated, tag = "1")]
    svids: Vec<X509Svid>,
}

/// `X509SVID`: one SVID.
#[derive(Clone, PartialEq, prost::Message)]
struct X509Svid {
    #[prost(string, tag = "1")]
    spiffe_id: String,
    /// The certificates, ASN.1 DER one after the other, the SVID first.
    #[prost(bytes = "vec", tag = "2")]
    x509_svid: Vec<u8>,
    /// The key, PKCS#8 DER.
    #[prost(bytes = "vec", tag = "3")]
    x509_svid_key: Vec<u8>,
}

/// The Workload API at one socket, and the SVID taken from it.
pub(crate) struct WorkloadApi {
    socket: String,
    id: Option<String>,
    held: Mutex<Option<Held>>,
}

struct Held {
    chain_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
    renew_at: u64,
}

impl std::fmt::Debug for WorkloadApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadApi")
            .field("socket", &self.socket)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl WorkloadApi {
    /// The Workload API at `socket`, taking the SVID of `id`, or the only one it gives.
    pub(crate) fn new(socket: &str, id: Option<&str>) -> Result<Self, String> {
        let reachable = socket
            .strip_prefix("unix://")
            .is_some_and(|path| path.starts_with('/'))
            || socket
                .strip_prefix("tcp://")
                .and_then(|address| address.parse::<std::net::SocketAddr>().ok())
                .is_some();
        if !reachable {
            return Err(format!(
                "{socket:?} is no Workload API socket: `unix://` and an absolute path, or \
                 `tcp://` and an IP address with its port"
            ));
        }
        if let Some(id) = id {
            let path = id
                .strip_prefix("spiffe://")
                .and_then(|rest| rest.split_once('/'));
            if !path.is_some_and(|(domain, path)| !domain.is_empty() && !path.is_empty()) {
                return Err(format!(
                    "{id:?} is no SPIFFE ID: `spiffe://`, a trust domain and a path"
                ));
            }
        }
        Ok(Self {
            socket: socket.to_owned(),
            id: id.map(str::to_owned),
            held: Mutex::new(None),
        })
    }

    /// The SVID's chain and key, as PEM: the one held until half its validity has passed, else
    /// read from the socket now.
    pub(crate) async fn fetch(&self, now: u64) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        let mut held = self.held.lock().await;
        if let Some(kept) = held.as_ref().filter(|kept| now < kept.renew_at) {
            return Ok((kept.chain_pem.clone(), kept.key_pem.clone()));
        }
        let read = read_svid(&self.choose(self.ask().await?)?)?;
        let answer = (read.chain_pem.clone(), read.key_pem.clone());
        *held = Some(read);
        Ok(answer)
    }

    /// The socket, and the SPIFFE ID taken, as an error names them.
    pub(crate) fn describe(&self) -> String {
        match &self.id {
            Some(id) => format!("the SVID {id} of the Workload API at {}", self.socket),
            None => format!("the SVID of the Workload API at {}", self.socket),
        }
    }

    /// The one SVID this client takes of `svids`.
    fn choose(&self, svids: Vec<X509Svid>) -> Result<X509Svid, String> {
        let given = svids.len();
        match &self.id {
            Some(id) => svids
                .into_iter()
                .find(|svid| svid.spiffe_id == *id)
                .ok_or_else(|| format!("the Workload API at {} gives no SVID {id}", self.socket)),
            None if given == 1 => Ok(svids.into_iter().next().unwrap_or_default()),
            None if given == 0 => Err(format!("the Workload API at {} gives no SVID", self.socket)),
            None => Err(format!(
                "the Workload API at {} gives {given} SVIDs: name the one to take",
                self.socket
            )),
        }
    }

    /// Every SVID the socket gives now: the first message of `FetchX509SVID`.
    async fn ask(&self) -> Result<Vec<X509Svid>, String> {
        let exchange = async {
            let channel = connect(&self.socket).await?;
            let mut grpc = tonic::client::Grpc::new(channel);
            grpc.ready()
                .await
                .map_err(|error| format!("the connection: {error}"))?;
            let mut request = tonic::Request::new(X509SvidRequest {});
            request.metadata_mut().insert(
                SECURITY_HEADER,
                tonic::metadata::MetadataValue::from_static("true"),
            );
            let codec = tonic_prost::ProstCodec::<X509SvidRequest, X509SvidResponse>::default();
            let mut stream = grpc
                .server_streaming(
                    request,
                    http::uri::PathAndQuery::from_static("/SpiffeWorkloadAPI/FetchX509SVID"),
                    codec,
                )
                .await
                .map_err(|status| format!("FetchX509SVID: {}", status.message()))?
                .into_inner();
            stream
                .message()
                .await
                .map_err(|status| format!("FetchX509SVID: {}", status.message()))?
                .map(|answer| answer.svids)
                .ok_or_else(|| "FetchX509SVID answered nothing".to_owned())
        };
        tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|_| format!("no answer within {}s", TIMEOUT.as_secs()))?
            .map_err(|error| format!("the Workload API at {}: {error}", self.socket))
    }
}

/// A channel to the socket: a Unix domain socket, or TCP to an IP address.
async fn connect(socket: &str) -> Result<tonic::transport::Channel, String> {
    if let Some(address) = socket.strip_prefix("tcp://") {
        return tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .map_err(|error| error.to_string())?
            .connect_timeout(TIMEOUT)
            .connect()
            .await
            .map_err(|error| format!("connecting: {error}"));
    }
    #[cfg(unix)]
    if let Some(path) = socket.strip_prefix("unix://") {
        let path = path.to_owned();
        // The URI names no address: the connector reaches the socket whatever it says.
        return tonic::transport::Endpoint::from_static("http://localhost")
            .connect_timeout(TIMEOUT)
            .connect_with_connector(tower::service_fn(move |_: http::Uri| {
                let path = path.clone();
                async move {
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
            .map_err(|error| format!("connecting: {error}"));
    }
    Err(format!(
        "{socket:?} is not a Workload API this platform reaches: `unix://` sockets on Unix only, \
         `tcp://` everywhere"
    ))
}

/// The chain and key of `svid` as PEM, and when to read the next one: once half its validity
/// has passed.
fn read_svid(svid: &X509Svid) -> Result<Held, String> {
    let pem = |label: &str, der: &[u8]| {
        let body = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
        let mut text = Zeroizing::new(Vec::with_capacity(body.len() + body.len() / 64 + 64));
        text.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
        for line in body.as_bytes().chunks(64) {
            text.extend_from_slice(line);
            text.push(b'\n');
        }
        text.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
        text
    };
    let mut rest = svid.x509_svid.as_slice();
    let mut chain_pem = Vec::new();
    let mut validity = None;
    while !rest.is_empty() {
        let (after, certificate) = X509Certificate::from_der(rest).map_err(|error| {
            format!(
                "the SVID {} holds a certificate that does not read: {error}",
                svid.spiffe_id
            )
        })?;
        let der = &rest[..rest.len() - after.len()];
        if validity.is_none() {
            let seconds =
                |time: &x509_parser::time::ASN1Time| u64::try_from(time.timestamp()).unwrap_or(0);
            validity = Some((
                seconds(&certificate.validity().not_before),
                seconds(&certificate.validity().not_after),
            ));
        }
        chain_pem.extend_from_slice(&pem("CERTIFICATE", der));
        rest = after;
    }
    let (not_before, not_after) =
        validity.ok_or_else(|| format!("the SVID {} holds no certificate", svid.spiffe_id))?;
    if svid.x509_svid_key.is_empty() {
        return Err(format!("the SVID {} comes with no key", svid.spiffe_id));
    }
    Ok(Held {
        chain_pem,
        key_pem: pem("PRIVATE KEY", &svid.x509_svid_key),
        renew_at: not_before.saturating_add(not_after.saturating_sub(not_before) / 2),
    })
}
