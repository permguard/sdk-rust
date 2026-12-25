// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::Mutex;
use tonic::metadata::{Ascii, MetadataKey, MetadataValue};
use tonic::transport::{Channel, Endpoint};

use crate::auth::Auth;
use crate::credential::{Certificate, Credential};
use crate::error::{Error, Refusal};
use crate::mapper::{configuration_from_proto, request_to_proto, response_from_proto};
use crate::model::{Configuration, EvaluateRequest, EvaluateResponse};
use crate::proto;
use crate::proto::policy_decision_point_client::PolicyDecisionPointClient;
use crate::tls::{Expected, Listener, Roots};

const EVALUATION_PATH: &str = "/access/v1/evaluation";
const EVALUATIONS_PATH: &str = "/access/v1/evaluations";
const CONFIGURATION_PATH: &str = "/.well-known/permguard-pdp-v1-configuration";
const GRPC_SERVICE: &str = "/permguard.data.v1.PolicyDecisionPoint";
const MAXIMUM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// The headers a credential sends: never a static header beside it.
const CREDENTIAL_HEADERS: [&str; 2] = ["authorization", "dpop"];

type GrpcHeader = (MetadataKey<Ascii>, MetadataValue<Ascii>);

/// Options shared by the HTTP and gRPC transports.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// Per-call timeout.
    pub timeout: Duration,
    /// Static HTTP headers or ASCII gRPC metadata; never `authorization` or `dpop`, which only a
    /// credential sends.
    pub headers: BTreeMap<String, String>,
    /// A PEM file of the authorities every server is checked against, the Data Plane, the
    /// Platform Plane and the Authority Plane alike; the system's authorities when none is given.
    pub ca_file: Option<PathBuf>,
    /// The identifier of the Data Plane the endpoint reaches: the destination of every token.
    pub resource: Option<String>,
    /// The credential the client proves who it is with.
    pub credential: Option<Arc<dyn Credential>>,
    /// The Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when unset.
    pub platform_endpoint: Option<String>,
    /// Refuses a Data Plane whose certificate's URI SAN is not the `resource`.
    pub expect_identifier: bool,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            headers: BTreeMap::new(),
            ca_file: None,
            resource: None,
            credential: None,
            platform_endpoint: None,
            expect_identifier: false,
        }
    }
}

impl ClientOptions {
    /// Sets the per-call timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Adds a static header or metadata value.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Trusts the authorities whose PEM certificates `file` holds, and only those, for every
    /// server the client reaches. The file is read when the client is built; a certificate that
    /// does not read, or an authority that constrains URI names, which TLS clients cannot verify,
    /// is refused then, naming the DNS form to use.
    #[must_use]
    pub fn with_ca_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.ca_file = Some(file.into());
        self
    }

    /// Names the Data Plane the endpoint reaches by its identifier,
    /// `permguard://{org}/{partition}/{region}/{tenant}/data-plane/{name}`: the destination every token is
    /// asked for. The client never takes it from what the server says.
    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Proves who the client is with `credential`, whose tokens are asked for the
    /// [`Self::with_resource`].
    #[must_use]
    pub fn with_credential(mut self, credential: Arc<dyn Credential>) -> Self {
        self.credential = Some(credential);
        self
    }

    /// Proves that a decision comes from the Data Plane the client named: every connection
    /// refuses, in its handshake, a server whose certificate's one URI SAN is not the
    /// [`Self::with_resource`], `identity_mismatch`, before anything is sent.
    #[must_use]
    pub fn with_expect_identifier(mut self) -> Self {
        self.expect_identifier = true;
        self
    }

    /// The Platform Plane's address, where the client reads which Authority Plane gives its
    /// tokens; `PERMGUARD_PLATFORM_ENDPOINT` when unset.
    #[must_use]
    pub fn with_platform_endpoint(mut self, url: impl Into<String>) -> Self {
        self.platform_endpoint = Some(url.into());
        self
    }
}

/// Where the client sends its calls.
#[derive(Debug)]
struct Target {
    grpc: bool,
    secure: bool,
    host: String,
    port: u16,
    /// The host and port as the endpoint names them.
    authority: String,
    /// The path an HTTP endpoint names, without its trailing `/`: where a gateway serves the
    /// Data Plane, its `public_url`; empty for a gRPC endpoint, which names none.
    path: String,
}

/// One connection's worth of state: the transport showing one certificate, the listener profile
/// its handshake told, and the nonce the Plane last gave.
struct Session {
    certificate: Option<Arc<Certificate>>,
    /// The identifier its server's certificate must name, when the client expects one.
    expected: Option<Expected>,
    listener: Listener,
    transport: Transport,
    nonce: std::sync::Mutex<Option<String>>,
}

impl Session {
    /// The refusal of a server that named another identifier than the one expected.
    fn mismatch(&self) -> Option<Error> {
        self.expected.as_ref().and_then(Expected::refusal)
    }

    fn nonce(&self) -> Option<String> {
        self.nonce
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Keeps the nonce the Plane gave: `true` when it is a new one.
    fn given(&self, nonce: Option<&str>) -> bool {
        let Some(nonce) = nonce else {
            return false;
        };
        let mut held = self
            .nonce
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let new = held.as_deref() != Some(nonce);
        *held = Some(nonce.to_owned());
        new
    }
}

enum Transport {
    Http {
        base: String,
        client: reqwest::Client,
    },
    Grpc {
        channel: Channel,
    },
}

struct Inner {
    target: Target,
    timeout: Duration,
    http_headers: HeaderMap,
    grpc_headers: Vec<GrpcHeader>,
    roots: Roots,
    auth: Option<Auth>,
    /// The identifier every Data Plane connection's certificate must name.
    expect_identifier: Option<String>,
    session: Mutex<Option<Arc<Session>>>,
}

/// Client for the native, stateless Permguard PDP v1 interface.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("target", &self.inner.target)
            .field("auth", &self.inner.auth)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Creates a client without a credential. `http(s)://` selects JSON; `grpc(s)://` selects gRPC.
    pub fn new(endpoint: impl AsRef<str>) -> Result<Self, Error> {
        Self::with_options(endpoint, ClientOptions::default())
    }

    /// Creates a client with transport options and, optionally, a credential.
    pub fn with_options(endpoint: impl AsRef<str>, options: ClientOptions) -> Result<Self, Error> {
        let timeout = options.timeout;
        if timeout.is_zero() {
            return Err(Error::InvalidOption(
                "timeout must be greater than zero".to_owned(),
            ));
        }
        let target = target(endpoint.as_ref())?;
        if let Some(name) = options
            .headers
            .keys()
            .find(|name| CREDENTIAL_HEADERS.contains(&name.to_ascii_lowercase().as_str()))
        {
            return Err(Error::InvalidOption(format!(
                "{name} is a credential's header: give the credential with with_credential"
            )));
        }
        let ca = match &options.ca_file {
            Some(file) => {
                let pem = std::fs::read(file).map_err(|error| {
                    Error::InvalidOption(format!("reading the CA file {}: {error}", file.display()))
                })?;
                Roots::check_no_uri_subtree(file, &pem)?;
                vec![pem]
            }
            None => Vec::new(),
        };
        let roots = Roots::of(ca)?;
        let expect_identifier = match (&options.resource, options.expect_identifier) {
            (Some(resource), true) => Some(resource.clone()),
            (None, true) => {
                return Err(Error::InvalidOption(
                    "the identifier expected is the resource: give it with with_resource"
                        .to_owned(),
                ));
            }
            (_, false) => None,
        };
        let auth = match (options.credential, options.resource) {
            (Some(credential), Some(resource)) => {
                if !target.secure {
                    return Err(Error::InvalidOption(
                        "a credential is sent only over TLS: an https:// or grpcs:// endpoint"
                            .to_owned(),
                    ));
                }
                Some(Auth::new(
                    credential,
                    &resource,
                    options.platform_endpoint,
                    roots.clone(),
                    timeout,
                )?)
            }
            (Some(_), None) => {
                return Err(Error::InvalidOption(
                    "a credential's tokens are asked for the Data Plane's identifier: give it \
                     with with_resource"
                        .to_owned(),
                ));
            }
            (None, _) => None,
        };
        Ok(Self {
            inner: Arc::new(Inner {
                timeout,
                http_headers: http_headers(&options.headers)?,
                grpc_headers: grpc_headers(&options.headers)?,
                target,
                roots,
                auth,
                expect_identifier,
                session: Mutex::new(None),
            }),
        })
    }

    /// Evaluates one access request.
    pub async fn evaluate(&self, request: &EvaluateRequest) -> Result<EvaluateResponse, Error> {
        self.evaluate_inner(request, false).await
    }

    /// Evaluates a boxcarred request.
    pub async fn evaluate_many(
        &self,
        request: &EvaluateRequest,
    ) -> Result<EvaluateResponse, Error> {
        self.evaluate_inner(request, true).await
    }

    async fn evaluate_inner(
        &self,
        request: &EvaluateRequest,
        many: bool,
    ) -> Result<EvaluateResponse, Error> {
        let session = self.session().await?;
        match &session.transport {
            Transport::Http { .. } => {
                let path = if many {
                    EVALUATIONS_PATH
                } else {
                    EVALUATION_PATH
                };
                let body = serde_json::to_vec(request)?;
                let response = self
                    .http(&session, reqwest::Method::POST, path, Some(body))
                    .await?;
                decode_http(response).await
            }
            Transport::Grpc { .. } => {
                let body = request_to_proto(request)?;
                let response =
                    if many {
                        self.grpc(&session, "EvaluateMany", body, |mut client, request| async move {
                        client.evaluate_many(request).await
                    })
                    .await?
                    } else {
                        self.grpc(
                            &session,
                            "Evaluate",
                            body,
                            |mut client, request| async move { client.evaluate(request).await },
                        )
                        .await?
                    };
                Ok(response_from_proto(response))
            }
        }
    }

    /// Returns the native PDP v1 discovery document.
    pub async fn get_configuration(&self) -> Result<Configuration, Error> {
        let session = self.session().await?;
        match &session.transport {
            Transport::Http { .. } => {
                let response = self
                    .http(&session, reqwest::Method::GET, CONFIGURATION_PATH, None)
                    .await?;
                decode_http(response).await
            }
            Transport::Grpc { .. } => {
                let response = self
                    .grpc(
                        &session,
                        "GetConfiguration",
                        proto::GetConfigurationRequest {},
                        |mut client, request| async move { client.get_configuration(request).await },
                    )
                    .await?;
                Ok(configuration_from_proto(response))
            }
        }
    }

    /// The session of the next call: the one held while the credential's certificate is the one
    /// it shows, else a new connection showing the certificate as read now, with its listener's
    /// profile, so a certificate, its token and the connection that shows them rotate together.
    async fn session(&self) -> Result<Arc<Session>, Error> {
        let inner = &self.inner;
        let certificate = match &inner.auth {
            Some(auth) => auth.certificate().await?,
            None => None,
        };
        let mut held = inner.session.lock().await;
        if let Some(session) = held.as_ref() {
            let same = match (&session.certificate, &certificate) {
                (Some(shown), Some(read)) => Arc::ptr_eq(shown, read) || shown.same(read),
                (None, None) => true,
                _ => false,
            };
            if same {
                return Ok(Arc::clone(session));
            }
        }
        let target = &inner.target;
        let expected = inner.expect_identifier.clone().map(Expected::new);
        let tls = if target.secure {
            Some(
                inner
                    .roots
                    .plane(certificate.as_deref(), expected.as_ref())?,
            )
        } else {
            None
        };
        let listener = match (&inner.auth, &tls) {
            (Some(_), Some(tls)) => {
                crate::tls::listener(
                    tls.clone(),
                    expected.as_ref(),
                    &target.host,
                    target.port,
                    inner.timeout,
                )
                .await?
            }
            _ => Listener::Tls,
        };
        let transport = match (target.grpc, tls) {
            (true, Some((config, _))) => {
                let (host, port) = (target.host.clone(), target.port);
                // The channel's connections are made with the client's own TLS, so each checks
                // what the client checks of its server; tonic speaks HTTP/2 over them.
                let connector = tower::service_fn(move |_: http::Uri| {
                    let (config, host) = (Arc::clone(&config), host.clone());
                    async move {
                        crate::tls::connect(config, &host, port)
                            .await
                            .map(hyper_util::rt::TokioIo::new)
                    }
                });
                let endpoint = Endpoint::from_shared(format!("http://{}", target.authority))?
                    .connect_timeout(inner.timeout);
                Transport::Grpc {
                    channel: endpoint.connect_with_connector_lazy(connector),
                }
            }
            (true, None) => Transport::Grpc {
                channel: Endpoint::from_shared(format!("http://{}", target.authority))?
                    .connect_lazy(),
            },
            (false, tls) => {
                let builder = reqwest::Client::builder()
                    .timeout(inner.timeout)
                    .redirect(reqwest::redirect::Policy::none())
                    // The client connects to each Plane itself: no proxy of the environment.
                    .no_proxy();
                let builder = match tls {
                    Some((config, _)) => builder.use_preconfigured_tls((*config).clone()),
                    None => builder,
                };
                Transport::Http {
                    base: http_base(target),
                    client: builder.build()?,
                }
            }
        };
        let session = Arc::new(Session {
            certificate,
            expected,
            listener,
            transport,
            nonce: std::sync::Mutex::new(None),
        });
        *held = Some(Arc::clone(&session));
        Ok(session)
    }

    /// One HTTP call, with the credential's headers; refused `use_dpop_nonce` with a new nonce,
    /// it is signed again and sent once more, never a second time.
    async fn http(
        &self,
        session: &Session,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, Error> {
        let Transport::Http { base, client } = &session.transport else {
            unreachable!("an HTTP call on an HTTP session");
        };
        let url = http_url(base, path);
        let mut retried = false;
        loop {
            let mut request = client
                .request(method.clone(), &url)
                .headers(self.inner.http_headers.clone())
                .timeout(self.inner.timeout);
            if let Some(body) = &body {
                request = request
                    .header("content-type", "application/json")
                    .body(body.clone());
            }
            if let Some(auth) = &self.inner.auth {
                let headers = auth
                    .headers(
                        session.listener,
                        session.certificate.as_ref(),
                        method.as_str(),
                        &url,
                        session.nonce().as_deref(),
                    )
                    .await?;
                for (name, value) in headers {
                    request = request.header(name, value);
                }
            }
            let response = request
                .send()
                .await
                .map_err(|error| session.mismatch().unwrap_or_else(|| http_failure(error)))?;
            let nonce = response
                .headers()
                .get("dpop-nonce")
                .and_then(|value| value.to_str().ok());
            let new_nonce = session.given(nonce);
            if response.status() == reqwest::StatusCode::UNAUTHORIZED {
                if let Some(auth) = &self.inner.auth {
                    let asks_nonce = response
                        .headers()
                        .get_all("www-authenticate")
                        .iter()
                        .filter_map(|value| value.to_str().ok())
                        .any(|value| value.contains(Refusal::USE_DPOP_NONCE));
                    if asks_nonce && new_nonce && !retried {
                        retried = true;
                        continue;
                    }
                    auth.forget().await;
                }
            }
            return Ok(response);
        }
    }

    /// One gRPC call of `method`, with the credential's metadata; refused `use_dpop_nonce` with a
    /// new nonce, it is signed again and sent once more, never a second time.
    async fn grpc<T, R, F, Fut>(
        &self,
        session: &Session,
        method: &str,
        body: T,
        call: F,
    ) -> Result<R, Error>
    where
        T: Clone,
        F: Fn(PolicyDecisionPointClient<Channel>, tonic::Request<T>) -> Fut,
        Fut: Future<Output = Result<tonic::Response<R>, tonic::Status>>,
    {
        let Transport::Grpc { channel } = &session.transport else {
            unreachable!("a gRPC call on a gRPC session");
        };
        let url = grpc_url(
            &self.inner.target.authority,
            &format!("{GRPC_SERVICE}/{method}"),
        );
        let mut retried = false;
        loop {
            let mut request = tonic::Request::new(body.clone());
            request.set_timeout(self.inner.timeout);
            for (name, value) in &self.inner.grpc_headers {
                request.metadata_mut().insert(name.clone(), value.clone());
            }
            if let Some(auth) = &self.inner.auth {
                let headers = auth
                    .headers(
                        session.listener,
                        session.certificate.as_ref(),
                        "POST",
                        &url,
                        session.nonce().as_deref(),
                    )
                    .await?;
                for (name, value) in headers {
                    let value = MetadataValue::try_from(value.as_str())
                        .map_err(|error| Error::Credential(error.to_string()))?;
                    request
                        .metadata_mut()
                        .insert(MetadataKey::from_static(name), value);
                }
            }
            let client = PolicyDecisionPointClient::new(channel.clone());
            match call(client, request).await {
                Ok(response) => {
                    session.given(metadata(response.metadata(), "dpop-nonce"));
                    return Ok(response.into_inner());
                }
                Err(status) => {
                    let new_nonce = session.given(metadata(status.metadata(), "dpop-nonce"));
                    if status.code() == tonic::Code::Unauthenticated {
                        if let Some(auth) = &self.inner.auth {
                            let asks_nonce = metadata(status.metadata(), "permguard-error-code")
                                == Some(Refusal::USE_DPOP_NONCE);
                            if asks_nonce && new_nonce && !retried {
                                retried = true;
                                continue;
                            }
                            auth.forget().await;
                        }
                    }
                    return Err(session
                        .mismatch()
                        .unwrap_or_else(|| refusal_from_grpc(status)));
                }
            }
        }
    }
}

fn metadata<'a>(map: &'a tonic::metadata::MetadataMap, name: &str) -> Option<&'a str> {
    map.get(name).and_then(|value| value.to_str().ok())
}

fn target(endpoint: &str) -> Result<Target, Error> {
    let parsed =
        reqwest::Url::parse(endpoint).map_err(|error| Error::InvalidEndpoint(error.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::InvalidEndpoint("host is required".to_owned()))?
        .to_owned();
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(Error::InvalidEndpoint(
            "query and fragment are not allowed".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidEndpoint(
            "embedded credentials are not allowed".to_owned(),
        ));
    }
    let (grpc, secure) = match parsed.scheme() {
        "http" => (false, false),
        "https" => (false, true),
        "grpc" => (true, false),
        "grpcs" => (true, true),
        scheme => {
            return Err(Error::InvalidEndpoint(format!(
                "unsupported scheme {scheme:?}"
            )));
        }
    };
    // `host_str` writes an IPv6 literal in its brackets already: bracketing it again made
    // `[[::1]]`, which neither transport parses.
    let authority = parsed
        .port()
        .map_or(host.clone(), |port| format!("{host}:{port}"));
    let port = parsed.port().unwrap_or(if secure { 443 } else { 80 });
    // An HTTP endpoint may name the path a gateway serves the Data Plane under; a gRPC service's
    // path is its own, so a gRPC endpoint names none.
    let path = parsed.path().trim_end_matches('/').to_owned();
    if grpc && !path.is_empty() {
        return Err(Error::InvalidEndpoint(
            "a gRPC endpoint names no path".to_owned(),
        ));
    }
    Ok(Target {
        grpc,
        secure,
        host,
        port,
        authority,
        path,
    })
}

/// Where an HTTP endpoint's calls go: its scheme, its host and port, and its path.
fn http_base(target: &Target) -> String {
    let scheme = if target.secure { "https" } else { "http" };
    format!("{scheme}://{}{}", target.authority, target.path)
}

/// The URL the client calls for the operation at `path` of `endpoint`, as its session builds it:
/// what the DPoP vectors' `htu.url_of` checks.
#[cfg(test)]
pub(crate) fn call_url(endpoint: &str, path: &str) -> Result<String, Error> {
    let target = target(endpoint)?;
    Ok(if target.grpc {
        grpc_url(&target.authority, path)
    } else {
        http_url(&http_base(&target), path)
    })
}

/// The URL of an HTTP call, the one its DPoP proof's `htu` names: the endpoint, its path
/// included and written without a trailing `/`, then the operation's path.
fn http_url(base: &str, path: &str) -> String {
    format!("{base}{path}")
}

/// The URL a gRPC call's DPoP proof names, the Planes' gRPC profile of RFC 9449:
/// `https://<host>:<port>/<service>/<method>`, on TLS whatever the endpoint's scheme says.
fn grpc_url(authority: &str, path: &str) -> String {
    format!("https://{authority}{path}")
}

fn http_headers(source: &BTreeMap<String, String>) -> Result<HeaderMap, Error> {
    source
        .iter()
        .map(|(name, value)| {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| Error::InvalidOption(error.to_string()))?;
            let value = HeaderValue::from_str(value)
                .map_err(|error| Error::InvalidOption(error.to_string()))?;
            Ok((name, value))
        })
        .collect()
}

fn grpc_headers(source: &BTreeMap<String, String>) -> Result<Vec<GrpcHeader>, Error> {
    source
        .iter()
        .map(|(name, value)| {
            let name = MetadataKey::from_bytes(name.as_bytes())
                .map_err(|error| Error::InvalidOption(error.to_string()))?;
            let value = MetadataValue::try_from(value.as_str())
                .map_err(|error| Error::InvalidOption(error.to_string()))?;
            Ok((name, value))
        })
        .collect()
}

pub(crate) async fn decode_http<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, Error> {
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAXIMUM_RESPONSE_BYTES as u64)
    {
        return Err(Refusal::malformed(format!(
            "the answer exceeds {MAXIMUM_RESPONSE_BYTES} bytes"
        ))
        .into());
    }
    let bytes = response.bytes().await.map_err(http_failure)?;
    if bytes.len() > MAXIMUM_RESPONSE_BYTES {
        return Err(Refusal::malformed(format!(
            "the answer exceeds {MAXIMUM_RESPONSE_BYTES} bytes"
        ))
        .into());
    }
    if !status.is_success() {
        let mut refusal = serde_json::from_slice::<Refusal>(&bytes).unwrap_or_else(|_| Refusal {
            error_class: http_class(status.as_u16()).to_owned(),
            code: Refusal::HTTP_STATUS.to_owned(),
            message: String::from_utf8_lossy(&bytes).trim().to_owned(),
            http_status: None,
            grpc_status: None,
        });
        if refusal.error_class.is_empty() {
            refusal.error_class = http_class(status.as_u16()).to_owned();
        }
        if refusal.code.is_empty() {
            refusal.code = Refusal::HTTP_STATUS.to_owned();
        }
        if refusal.message.is_empty() {
            refusal.message = status
                .canonical_reason()
                .unwrap_or("Permguard HTTP request failed")
                .to_owned();
        }
        refusal.http_status = Some(status.as_u16());
        return Err(refusal.into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| Refusal::malformed(format!("the answer does not read: {error}")).into())
}

/// A call that failed in the client, said as over gRPC and in every Permguard SDK (BUG-0284).
pub(crate) fn http_failure(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        return Refusal::client_failure(
            Refusal::TIMEOUT,
            format!("the server did not answer in time: {error}"),
        )
        .into();
    }
    // A request that could not be built, or a redirect a Plane never sends, is not the server
    // unreached. Anything else is an answer it never gave: a refused, reset or closed connection,
    // an answer cut short, a name that does not resolve, a TLS handshake that fails.
    if error.is_builder() || error.is_redirect() {
        return Error::Http(error);
    }
    Refusal::client_failure(
        Refusal::CONNECT_FAILED,
        format!("the server could not be reached: {error}"),
    )
    .into()
}

fn refusal_from_grpc(status: tonic::Status) -> Error {
    // A status the data plane did not name is the transport's: the call's timeout, which tonic
    // reports as `Cancelled` "Timeout expired", or a plane never reached, said as over HTTP and
    // in every Permguard SDK (BUG-0284).
    let metadata = status.metadata();
    if !metadata.contains_key("permguard-error-class")
        && !metadata.contains_key("permguard-error-code")
    {
        let timed_out = status.code() == tonic::Code::DeadlineExceeded
            || (status.code() == tonic::Code::Cancelled
                && status.message() == tonic::TimeoutExpired(()).to_string());
        // tonic reports a connection the peer closed as `Cancelled`, and other failures of its
        // own transport under other codes: the source says it was the transport.
        let transport_failed = std::error::Error::source(&status)
            .is_some_and(|source| source.is::<tonic::transport::Error>());
        let code = if timed_out {
            Some(Refusal::TIMEOUT)
        } else if status.code() == tonic::Code::Unavailable || transport_failed {
            Some(Refusal::CONNECT_FAILED)
        } else {
            None
        };
        if let Some(code) = code {
            let mut refusal = Refusal::client_failure(code, status.message().to_owned());
            refusal.grpc_status = Some(status.code());
            return refusal.into();
        }
    }
    let error_class = status
        .metadata()
        .get("permguard-error-class")
        .and_then(|value| value.to_str().ok())
        .map_or_else(|| grpc_class(status.code()).to_owned(), str::to_owned);
    let code = status
        .metadata()
        .get("permguard-error-code")
        .and_then(|value| value.to_str().ok())
        .map_or_else(
            || format!("{:?}", status.code()).to_lowercase(),
            str::to_owned,
        );
    Refusal {
        error_class,
        code,
        message: status.message().to_owned(),
        http_status: None,
        grpc_status: Some(status.code()),
    }
    .into()
}

pub(crate) fn http_class(status: u16) -> &'static str {
    match status {
        400 | 422 => "validation",
        409 => "conflict",
        401 | 403 => "authorization",
        404 => "not_found",
        503 | 504 => "unavailable",
        _ => "internal",
    }
}

fn grpc_class(status: tonic::Code) -> &'static str {
    match status {
        tonic::Code::InvalidArgument | tonic::Code::OutOfRange => "validation",
        tonic::Code::FailedPrecondition | tonic::Code::AlreadyExists | tonic::Code::Aborted => {
            "conflict"
        }
        tonic::Code::Unauthenticated | tonic::Code::PermissionDenied => "authorization",
        tonic::Code::NotFound => "not_found",
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded => "unavailable",
        _ => "internal",
    }
}
