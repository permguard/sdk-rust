// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The built-in credentials, a credential of the application's own, the tokens and DPoP against a
//! Platform Plane, an Authority Plane and a Data Plane that check what the specification says they
//! check: the token endpoint admits a certificate or a JWT's client assertion and binds a token as
//! asked, and the Data Plane accepts it only with its proof, a DPoP proof on TLS and the
//! certificate on mTLS, over HTTP and gRPC.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Extension, Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType, SignatureAlgorithm,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Status};

use crate::credential::{
    self, BoxFuture, Certificate, Credential, ProofKey, Token, TokenRequest, TokenType,
};
use crate::dpop::{sha256_base64url, thumbprint, token_hash};
use crate::proto;
use crate::{Action, Client, ClientOptions, Entity, Error, EvaluateRequest, Refusal};

pub(crate) const DATA_PLANE: &str =
    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
const ORDERS: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";
const AUTHORITY: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
const ISSUER: &str = "https://ap.acme.com:8443";
/// `billing`, a workload of the tenant `platform`, as an `oidc` source's rules map its JWTs.
const BILLING: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
/// RFC 7523's client assertion type.
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// An access token as a client sees it: a JWT of type `at+jwt`, its signature not the client's
/// to check.
pub(crate) fn access_token(claims: &Value) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "at+jwt" });
    format!(
        "{}.{}.c2lnbmF0dXJl",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// A JWT an `oidc` source's issuer signs for `sub`, its `jti` naming it: a compact JWS, its
/// signature not the client's to check.
fn issuer_jwt(sub: &str, jti: &str) -> String {
    let header = json!({ "alg": "ES256", "kid": "k1", "typ": "JWT" });
    let claims = json!({
        "iss": "https://idp.acme.com", "aud": "permguard", "sub": sub, "jti": jti,
        "exp": 4_000_000_000_u64,
    });
    format!(
        "{}.{}.c2lnbmF0dXJl",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// A CA, and the certificates it signs.
struct Ca {
    params: CertificateParams,
    key: KeyPair,
    pem: String,
}

/// A certificate and its key, as files hold them.
struct Issued {
    pem: String,
    key: String,
    der: Vec<u8>,
}

impl Ca {
    fn new() -> Self {
        Self::shaped(|_| {})
    }

    /// A CA whose parameters `shape` changes first: the name constraints it states.
    fn shaped(shape: impl FnOnce(&mut CertificateParams)) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        shape(&mut params);
        let key = KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        Self { params, key, pem }
    }

    /// An intermediate CA this one signs.
    fn intermediate(&self) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let pem = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .pem();
        Self { params, key, pem }
    }

    fn issue(
        &self,
        dns: &[&str],
        uri: Option<&str>,
        algorithm: &'static SignatureAlgorithm,
        expired: bool,
    ) -> Issued {
        self.issue_named(dns, uri.as_slice(), algorithm, expired)
    }

    /// A certificate naming `dns` and `uris` as its SANs.
    fn issue_named(
        &self,
        dns: &[&str],
        uris: &[&str],
        algorithm: &'static SignatureAlgorithm,
        expired: bool,
    ) -> Issued {
        let mut params = CertificateParams::new(
            dns.iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().unwrap()));
        }
        if expired {
            params.not_before = rcgen::date_time_ymd(2019, 1, 1);
            params.not_after = rcgen::date_time_ymd(2020, 1, 1);
        }
        let key = KeyPair::generate_for(algorithm).unwrap();
        let certificate = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap();
        Issued {
            pem: certificate.pem(),
            key: key.serialize_pem(),
            der: certificate.der().to_vec(),
        }
    }
}

/// A secret's file, readable by its owner alone, as the client reads one.
fn write_private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// A directory of its own for a test's files.
pub(crate) fn directory(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "permguard-sdk-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// The client certificate a connection showed, by its `x5t#S256`.
#[derive(Clone)]
struct Peer(Option<String>);

/// Which client certificates a listener asks for.
#[derive(Clone, Copy, PartialEq)]
enum ClientAuth {
    /// TLS: none.
    None,
    /// The Authority Plane's: asked, not required.
    Optional,
    /// mTLS: required.
    Required,
}

fn server_tls(ca: &Ca, server: &Issued, client_auth: ClientAuth) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if client_auth == ClientAuth::None {
        builder.with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.pem.as_bytes()).unwrap())
            .unwrap();
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let verifier = if client_auth == ClientAuth::Optional {
            verifier.allow_unauthenticated()
        } else {
            verifier
        };
        builder.with_client_cert_verifier(verifier.build().unwrap())
    };
    let mut config = builder
        .with_single_cert(
            vec![CertificateDer::from(server.der.clone())],
            rustls::pki_types::PrivateKeyDer::from_pem_slice(server.key.as_bytes()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Serves `router` on `listener` over TLS, each request carrying the certificate its connection
/// showed; every connection's certificate is recorded in `connections`.
fn serve_https(
    listener: TcpListener,
    router: Router,
    tls: Arc<rustls::ServerConfig>,
    connections: Arc<Mutex<Vec<Option<String>>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, router, connections) =
                (acceptor.clone(), router.clone(), Arc::clone(&connections));
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let peer = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .map(|leaf| sha256_base64url(leaf.as_ref()));
                connections.lock().unwrap().push(peer.clone());
                let service = hyper_util::service::TowerToHyperService::new(
                    router.layer(Extension(Peer(peer))),
                );
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
            });
        }
    })
}

/// A DPoP proof's header and claims, its signature verified with its `jwk`.
fn verify_proof(proof: &str) -> (Value, Value) {
    let parts: Vec<&str> = proof.split('.').collect();
    let decode = |part: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    let (header, claims) = (decode(parts[0]), decode(parts[1]));
    assert_eq!(header["typ"], "dpop+jwt");
    let jwk = &header["jwk"];
    let field = |name: &str| URL_SAFE_NO_PAD.decode(jwk[name].as_str().unwrap()).unwrap();
    let (algorithm, public): (&dyn ring::signature::VerificationAlgorithm, Vec<u8>) =
        match header["alg"].as_str().unwrap() {
            "ES256" => (
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                [vec![4], field("x"), field("y")].concat(),
            ),
            "ES384" => (
                &ring::signature::ECDSA_P384_SHA384_FIXED,
                [vec![4], field("x"), field("y")].concat(),
            ),
            "EdDSA" => (&ring::signature::ED25519, field("x")),
            other => panic!("no verifier for {other}"),
        };
    ring::signature::UnparsedPublicKey::new(algorithm, public)
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &URL_SAFE_NO_PAD.decode(parts[2]).unwrap(),
        )
        .expect("the proof's signature verifies with its jwk");
    (header, claims)
}

/// What the fake Authority Plane does and saw.
#[derive(Default)]
struct AuthorityState {
    url: String,
    nonce: String,
    /// Every token issued: its claims.
    issued: Vec<Value>,
    /// Every client assertion presented, in order.
    assertions: Vec<String>,
    /// The `client_id` of every certificate's token request, in order: none when the
    /// certificate's Identity Source's rules map it.
    client_ids: Vec<Option<String>>,
    /// Every proof refused for its nonce.
    nonce_refusals: usize,
    expires_in: u64,
    /// An `aud` other than the one asked.
    audience: Option<String>,
    issuer: Option<String>,
    /// A status every token request is answered with, `invalid_client` for a 401.
    refuse: Option<StatusCode>,
    /// The Platform Plane's document served in place of the lab's, `{url}` its Authority Plane.
    document: Option<Value>,
}

type Shared<T> = Arc<Mutex<T>>;

async fn platform(State(state): State<Shared<AuthorityState>>) -> Json<Value> {
    let (url, document) = {
        let state = state.lock().unwrap();
        (state.url.clone(), state.document.clone())
    };
    if let Some(document) = document {
        return Json(
            serde_json::from_str(&document.to_string().replace("{url}", &url))
                .expect("the document served"),
        );
    }
    Json(json!({
        "version": 1,
        "platform": "permguard://acme.com/global/eu-west-1/platform/platform-plane",
        "org": "acme.com",
        "partition": "global",
        // Required by the contract, of no use to a client, which reads past it, as it reads past
        // a member it does not know (D-G6.s-7).
        "infrastructure": { "sources": [{ "name": "acme-ca", "kind": "x509" }] },
        "later": { "a member": "of a later minor version" },
        "authority": { "identifier": AUTHORITY, "url": url, "issuer": ISSUER },
        "audit": { "identifier": "permguard://acme.com/global/eu-west-1/platform/audit-plane/default", "peer": "https://a", "url": "https://a", "history": [] },
        "inventory": { "identifier": "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default", "peer": "https://i", "url": "https://i", "history": [] },
        "digest": "sha256:0"
    }))
}

fn oauth_error(status: StatusCode, error: &str, nonce: Option<&str>) -> Response {
    let mut headers = HeaderMap::new();
    if let Some(nonce) = nonce {
        headers.insert("dpop-nonce", nonce.parse().unwrap());
    }
    (
        status,
        headers,
        Json(json!({ "error": error, "error_description": error })),
    )
        .into_response()
}

/// The token endpoint: a certificate shown with its `client_id` (`tls_client_auth`), or a JWT's
/// client assertion (`private_key_jwt`) over a connection that shows none, always with a DPoP
/// proof; the token bound to the proof's key, else to the certificate.
async fn token(
    State(state): State<Shared<AuthorityState>>,
    Extension(Peer(peer)): Extension<Peer>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut state = state.lock().unwrap();
    assert_eq!(form["grant_type"], "client_credentials");
    if let Some(status) = state.refuse {
        let error = if status == StatusCode::UNAUTHORIZED {
            "invalid_client"
        } else {
            "server_error"
        };
        return oauth_error(status, error, None);
    }
    assert!(
        headers.get("authorization").is_none(),
        "no secret is sent at /token"
    );
    let (sub, certificate) = match form.get("client_assertion") {
        Some(assertion) => {
            assert_eq!(form["client_assertion_type"], JWT_BEARER);
            assert!(!form.contains_key("client_id"), "a JWT names the caller");
            if peer.is_some() {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", None);
            }
            if headers.get("dpop").is_none() {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_dpop_proof", None);
            }
            if state.assertions.contains(assertion) {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", None);
            }
            state.assertions.push(assertion.clone());
            let payload = assertion.split('.').nth(1).unwrap();
            let claims: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
            (claims["sub"].as_str().unwrap().to_owned(), None)
        }
        None => {
            let Some(peer) = peer else {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", None);
            };
            let client_id = form.get("client_id").cloned();
            state.client_ids.push(client_id.clone());
            // Without a `client_id`, the lab's source maps the PKI's own names to `orders`.
            (client_id.unwrap_or_else(|| ORDERS.to_owned()), Some(peer))
        }
    };
    let cnf = match (headers.get("dpop"), certificate) {
        (Some(proof), _) => {
            let (header, claims) = verify_proof(proof.to_str().unwrap());
            assert_eq!(claims["htm"], "POST");
            assert_eq!(claims["htu"], format!("{}/authority/v1/token", state.url));
            assert!(
                claims.get("ath").is_none(),
                "no token at the token endpoint"
            );
            if claims["nonce"].as_str() != Some(state.nonce.as_str()) {
                state.nonce_refusals += 1;
                let nonce = state.nonce.clone();
                if let Some(assertion) = form.get("client_assertion") {
                    state.assertions.retain(|seen| seen != assertion);
                }
                return oauth_error(StatusCode::BAD_REQUEST, "use_dpop_nonce", Some(&nonce));
            }
            json!({ "jkt": thumbprint(&header["jwk"]).unwrap() })
        }
        (None, Some(x5t)) => json!({ "x5t#S256": x5t }),
        (None, None) => unreachable!("a certificate or a proof"),
    };
    let token_type = if cnf.get("jkt").is_some() {
        "DPoP"
    } else {
        "Bearer"
    };
    let claims = json!({
        "iss": state.issuer.clone().unwrap_or_else(|| ISSUER.to_owned()),
        "sub": sub,
        "aud": state.audience.clone().unwrap_or_else(|| form["resource"].clone()),
        "cnf": cnf,
    });
    state.issued.push(claims.clone());
    let expires_in = if state.expires_in == 0 {
        600
    } else {
        state.expires_in
    };
    Json(json!({
        "access_token": access_token(&claims),
        "token_type": token_type,
        "expires_in": expires_in,
    }))
    .into_response()
}

/// What the fake Data Plane saw, and its nonce.
#[derive(Default)]
struct PlaneState {
    url: String,
    nonce: String,
    /// Each call it served: the scheme of its `authorization` and its token's `cnf`.
    served: Vec<(String, Value)>,
    nonce_refusals: usize,
    /// Refuses every proof for its nonce, giving a new one each time.
    nonce_always: bool,
}

/// The Data Plane's checks: a `jkt` token with a proof of its key for this request and the
/// replica's nonce; an `x5t#S256` token with the certificate it names on the connection. `Err`
/// carries the nonce a refusal gives.
fn check_call(
    state: &mut PlaneState,
    method_url: &str,
    authorization: Option<&str>,
    dpop: Option<&str>,
    peer: Option<&str>,
) -> Result<(), String> {
    let (scheme, token) = authorization
        .and_then(|value| value.split_once(' '))
        .expect("a credential is sent");
    let payload = token.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    assert_eq!(
        claims["aud"], DATA_PLANE,
        "the token is for this Data Plane"
    );
    let cnf = claims.get("cnf").cloned().unwrap_or(Value::Null);
    match scheme {
        "DPoP" => {
            let (header, proof) = verify_proof(dpop.expect("a DPoP token comes with its proof"));
            assert_eq!(cnf["jkt"], thumbprint(&header["jwk"]).unwrap());
            assert_eq!(proof["htu"], method_url);
            assert_eq!(proof["ath"], token_hash(token));
            if state.nonce_always || proof["nonce"].as_str() != Some(state.nonce.as_str()) {
                state.nonce_refusals += 1;
                if state.nonce_always {
                    state.nonce = format!("n{}", state.nonce_refusals);
                }
                return Err(state.nonce.clone());
            }
        }
        "Bearer" => {
            assert!(
                dpop.is_none(),
                "a certificate-bound token comes with no proof"
            );
            assert_eq!(cnf["x5t#S256"].as_str(), peer, "beside its certificate");
        }
        other => panic!("no scheme {other}"),
    }
    state.served.push((scheme.to_owned(), cnf));
    Ok(())
}

async fn http_evaluation(
    State(state): State<Shared<PlaneState>>,
    Extension(Peer(peer)): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    let mut state = state.lock().unwrap();
    let url = format!("{}/access/v1/evaluation", state.url);
    let value = |name: &str| headers.get(name).map(|value| value.to_str().unwrap());
    match check_call(
        &mut state,
        &url,
        value("authorization"),
        value("dpop"),
        peer.as_deref(),
    ) {
        Ok(()) => {
            let mut answer = HeaderMap::new();
            answer.insert("dpop-nonce", state.nonce.parse().unwrap());
            (answer, Json(json!({ "decision": true }))).into_response()
        }
        Err(nonce) => {
            let mut answer = HeaderMap::new();
            answer.insert("dpop-nonce", nonce.parse().unwrap());
            answer.insert(
                "www-authenticate",
                "DPoP error=\"use_dpop_nonce\"".parse().unwrap(),
            );
            (
                StatusCode::UNAUTHORIZED,
                answer,
                Json(json!({ "code": "use_dpop_nonce", "message": "use the nonce" })),
            )
                .into_response()
        }
    }
}

#[derive(Clone)]
struct GrpcPlane(Shared<PlaneState>);

#[tonic::async_trait]
impl proto::policy_decision_point_server::PolicyDecisionPoint for GrpcPlane {
    async fn evaluate(
        &self,
        request: Request<proto::EvaluateRequest>,
    ) -> Result<tonic::Response<proto::EvaluateResponse>, Status> {
        let peer = request
            .peer_certs()
            .and_then(|chain| chain.first().map(|leaf| sha256_base64url(leaf.as_ref())));
        let value = |name: &str| {
            request
                .metadata()
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let mut state = self.0.lock().unwrap();
        let url = format!(
            "{}/permguard.data.v1.PolicyDecisionPoint/Evaluate",
            state.url
        );
        match check_call(
            &mut state,
            &url,
            value("authorization").as_deref(),
            value("dpop").as_deref(),
            peer.as_deref(),
        ) {
            Ok(()) => Ok(tonic::Response::new(proto::EvaluateResponse {
                decision: true,
                ..Default::default()
            })),
            Err(nonce) => {
                let mut status = Status::unauthenticated("use the nonce");
                status
                    .metadata_mut()
                    .insert("permguard-error-code", "use_dpop_nonce".parse().unwrap());
                status
                    .metadata_mut()
                    .insert("dpop-nonce", nonce.parse().unwrap());
                Err(status)
            }
        }
    }

    async fn evaluate_many(
        &self,
        request: Request<proto::EvaluateRequest>,
    ) -> Result<tonic::Response<proto::EvaluateResponse>, Status> {
        self.evaluate(request).await
    }

    async fn get_configuration(
        &self,
        _: Request<proto::GetConfigurationRequest>,
    ) -> Result<tonic::Response<proto::GetConfigurationResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }
}

/// A Platform Plane and an Authority Plane on one listener, a Data Plane over HTTP and one over
/// gRPC, each listener asking for client certificates as `data_plane` says.
struct Lab {
    ca: Ca,
    files: PathBuf,
    authority: Shared<AuthorityState>,
    authority_url: String,
    plane: Shared<PlaneState>,
    grpc_plane: Shared<PlaneState>,
    http: String,
    grpc: String,
    connections: Arc<Mutex<Vec<Option<String>>>>,
    servers: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
        let _ = std::fs::remove_dir_all(&self.files);
    }
}

impl Lab {
    async fn start(name: &str, data_plane: ClientAuth) -> Self {
        Self::serving(name, data_plane, Some(DATA_PLANE)).await
    }

    /// The same, the Planes' certificate naming `identifier` as its URI SAN, or none.
    async fn serving(name: &str, data_plane: ClientAuth, identifier: Option<&str>) -> Self {
        Self::serving_under(name, data_plane, identifier, Ca::new()).await
    }

    /// The same, under `ca`.
    async fn serving_under(
        name: &str,
        data_plane: ClientAuth,
        identifier: Option<&str>,
        ca: Ca,
    ) -> Self {
        let server = ca.issue(
            &["localhost"],
            identifier,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            false,
        );
        let files = directory(name);
        std::fs::write(files.join("ca.pem"), &ca.pem).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority_url = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let authority = Arc::new(Mutex::new(AuthorityState {
            url: authority_url.clone(),
            nonce: "authority-nonce".to_owned(),
            ..AuthorityState::default()
        }));
        let router = Router::new()
            .route("/.well-known/permguard-platform", get(platform))
            .route("/authority/v1/token", post(token))
            .with_state(Arc::clone(&authority));
        let mut servers = vec![serve_https(
            listener,
            router,
            server_tls(&ca, &server, ClientAuth::Optional),
            Arc::new(Mutex::new(Vec::new())),
        )];

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let plane = Arc::new(Mutex::new(PlaneState {
            url: http.clone(),
            nonce: "plane-nonce".to_owned(),
            ..PlaneState::default()
        }));
        let connections = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/access/v1/evaluation", post(http_evaluation))
            .with_state(Arc::clone(&plane));
        servers.push(serve_https(
            listener,
            router,
            server_tls(&ca, &server, data_plane),
            Arc::clone(&connections),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc = format!("localhost:{}", listener.local_addr().unwrap().port());
        let mut tls = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(&server.pem, &server.key),
        );
        if data_plane == ClientAuth::Required {
            tls = tls.client_ca_root(tonic::transport::Certificate::from_pem(&ca.pem));
        }
        let grpc_plane = GrpcPlane(Arc::new(Mutex::new(PlaneState {
            url: format!("https://{grpc}"),
            nonce: "plane-nonce".to_owned(),
            ..PlaneState::default()
        })));
        let grpc_state = Arc::clone(&grpc_plane.0);

        servers.push(tokio::spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(
                    proto::policy_decision_point_server::PolicyDecisionPointServer::new(grpc_plane),
                )
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        }));
        Self {
            ca,
            files,
            authority,
            authority_url,
            plane,
            grpc_plane: grpc_state,
            http,
            grpc: format!("grpcs://{grpc}"),
            connections,
            servers,
        }
    }

    /// The certificate of `orders` and its key, written to their files.
    fn certificate(
        &self,
        algorithm: &'static SignatureAlgorithm,
        expired: bool,
    ) -> Arc<dyn Credential> {
        let issued = self.ca.issue(&[], Some(ORDERS), algorithm, expired);
        let (certificate, key) = (self.files.join("orders.pem"), self.files.join("orders.key"));
        std::fs::write(&certificate, &issued.pem).unwrap();
        write_private(&key, issued.key.as_bytes());
        credential::from_files(certificate, key, None).unwrap()
    }

    /// A JWT of `billing` in its file, owner-only, as an issuer's agent writes it.
    fn write_jwt(&self, jti: &str) -> PathBuf {
        let file = self.files.join("billing.jwt");
        write_private(&file, format!("{}\n", issuer_jwt(BILLING, jti)).as_bytes());
        file
    }

    fn client(&self, endpoint: &str, credential: Arc<dyn Credential>) -> Client {
        Client::with_options(
            endpoint,
            ClientOptions::default()
                .with_ca_file(self.files.join("ca.pem"))
                .with_platform_endpoint(&self.authority_url)
                .with_resource(DATA_PLANE)
                .with_credential(credential),
        )
        .unwrap()
    }

    fn issued(&self) -> Vec<Value> {
        self.authority.lock().unwrap().issued.clone()
    }
}

fn ask() -> EvaluateRequest {
    let mut request = EvaluateRequest::new("acme", "main-ledger");
    request.subject = Some(Entity::new("User", "alice"));
    request.resource = Some(Entity::new("Document", "d"));
    request.action = Some(Action::new("read"));
    request
}

fn refusal(error: Error) -> Refusal {
    match error {
        Error::Refusal(refusal) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A refusal names a time in RFC 3339, UTC, to the second.
#[test]
fn a_time_is_named_in_rfc_3339_utc() {
    for (seconds, named) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_798_761_599, "2026-12-31T23:59:59Z"),
        (4_102_531_199, "2100-01-01T23:59:59Z"),
    ] {
        assert_eq!(crate::auth::utc(seconds), named);
    }
}

/// RFC 7638's thumbprint, on its own example (section 3.1) and on RFC 9449's (section 6.1).
#[test]
fn rfc_7638_thumbprints_are_the_rfcs() {
    let rsa = json!({
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29"
    });
    assert_eq!(
        thumbprint(&rsa).unwrap(),
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
    let ec = json!({
        "kty": "EC",
        "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
        "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
        "crv": "P-256"
    });
    assert_eq!(
        thumbprint(&ec).unwrap(),
        "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    );
}

/// A proof is signed with the certificate's key, of each kind a proof may use, and carries what
/// RFC 9449 asks: the method, the URL without its query, `iat`, a fresh `jti`, the token's `ath`
/// and the nonce once given; a key that is not the certificate's is refused before signing.
#[test]
fn a_proof_names_the_request_and_is_signed_with_the_certificates_key() {
    let ca = Ca::new();
    for algorithm in [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ED25519,
    ] {
        let issued = ca.issue(&[], Some(ORDERS), algorithm, false);
        let key = ProofKey::of_certificate(&issued.der, issued.key.as_bytes()).unwrap();
        let proof = key
            .proof(
                "POST",
                "https://dp.acme.com:7443/access/v1/evaluation?x=1",
                Some("t.o.k"),
                Some("n1"),
                1_800_000_000,
            )
            .unwrap();
        let (header, claims) = verify_proof(&proof);
        assert_eq!(thumbprint(&header["jwk"]).unwrap(), key.jkt());
        assert_eq!(claims["htm"], "POST");
        assert_eq!(
            claims["htu"],
            "https://dp.acme.com:7443/access/v1/evaluation"
        );
        assert_eq!(claims["iat"], 1_800_000_000);
        assert_eq!(claims["ath"], token_hash("t.o.k"));
        assert_eq!(claims["nonce"], "n1");
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(claims["jti"].as_str().unwrap())
                .unwrap()
                .len(),
            16
        );
        let other = ca.issue(&[], Some(ORDERS), algorithm, false);
        assert!(ProofKey::of_certificate(&issued.der, other.key.as_bytes()).is_err());
    }
}

/// `credential::from_env` takes the one credential the environment names, a certificate and its
/// key (and its chain), an SVID, or a JWT; none, two, `SPIFFE_ENDPOINT_SOCKET` alone, a certificate
/// without its key or an SVID's id without its socket is refused, naming the variables.
#[test]
fn the_environment_names_exactly_one_credential() {
    let files = directory("env");
    let jwt = files.join("billing.jwt");
    write_private(&jwt, issuer_jwt(BILLING, "j1").as_bytes());
    let jwt = jwt.display().to_string();
    let issued = Ca::new().issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, false);
    let (cert, key, chain) = (
        files.join("c.pem"),
        files.join("c.key"),
        files.join("chain.pem"),
    );
    std::fs::write(&cert, &issued.pem).unwrap();
    std::fs::write(&chain, "").unwrap();
    write_private(&key, issued.key.as_bytes());
    let (cert, key, chain) = (
        cert.display().to_string(),
        key.display().to_string(),
        chain.display().to_string(),
    );
    let read = |pairs: &[(&str, &str)]| {
        credential::from_lookup(|name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
    };
    for (pairs, built) in [
        (
            &[
                ("PERMGUARD_CREDENTIAL_CERT", cert.as_str()),
                ("PERMGUARD_CREDENTIAL_KEY", key.as_str()),
            ][..],
            "CertificateFiles",
        ),
        (
            &[
                ("PERMGUARD_CREDENTIAL_CERT", cert.as_str()),
                ("PERMGUARD_CREDENTIAL_KEY", key.as_str()),
                ("PERMGUARD_CREDENTIAL_CHAIN", chain.as_str()),
            ][..],
            "chain: Some(",
        ),
        (
            &[(
                "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET",
                "unix:///run/spire/sockets/agent.sock",
            )][..],
            "Svid",
        ),
        (
            &[
                (
                    "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET",
                    "unix:///run/spire/sockets/agent.sock",
                ),
                (
                    "PERMGUARD_CREDENTIAL_SPIFFE_ID",
                    "spiffe://acme.com/ns/checkout/sa/checkout",
                ),
            ][..],
            "spiffe://acme.com/ns/checkout/sa/checkout",
        ),
        (
            &[("PERMGUARD_CREDENTIAL_JWT_FILE", jwt.as_str())][..],
            "Jwt",
        ),
    ] {
        let credential = read(pairs).unwrap();
        assert!(
            format!("{credential:?}").contains(built),
            "{pairs:?}: {credential:?}"
        );
    }
    // D-G6.s-8: the same words in the six SDKs.
    let none = [
        "the environment names no credential: a certificate, PERMGUARD_CREDENTIAL_CERT and \
         PERMGUARD_CREDENTIAL_KEY (PERMGUARD_CREDENTIAL_CHAIN for its intermediates); an SVID, \
         PERMGUARD_CREDENTIAL_SPIFFE_SOCKET (PERMGUARD_CREDENTIAL_SPIFFE_ID when it gives \
         several); or a JWT, PERMGUARD_CREDENTIAL_JWT_FILE. SPIFFE_ENDPOINT_SOCKET alone names \
         none",
    ];
    let both = &[
        "the environment names more than one credential (PERMGUARD_CREDENTIAL_CERT, \
         PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one",
    ][..];
    let pair = &[
        "a certificate is named by both PERMGUARD_CREDENTIAL_CERT and \
         PERMGUARD_CREDENTIAL_KEY",
    ][..];
    let missing = format!("the JWT file {}", files.join("none.jwt").display());
    for (pairs, says) in [
        (&[][..], &none[..]),
        (
            &[(
                "SPIFFE_ENDPOINT_SOCKET",
                "unix:///run/spire/sockets/agent.sock",
            )][..],
            &none[..],
        ),
        (&[("PERMGUARD_CREDENTIAL_CERT", "/c.pem")][..], pair),
        (&[("PERMGUARD_CREDENTIAL_CHAIN", "/chain.pem")][..], pair),
        (
            &[(
                "PERMGUARD_CREDENTIAL_SPIFFE_ID",
                "spiffe://acme.com/ns/checkout/sa/checkout",
            )][..],
            &[
                "an SVID is read from the Workload API PERMGUARD_CREDENTIAL_SPIFFE_SOCKET names: \
               PERMGUARD_CREDENTIAL_SPIFFE_ID alone names none",
            ][..],
        ),
        (
            &[
                ("PERMGUARD_CREDENTIAL_CERT", "/c.pem"),
                ("PERMGUARD_CREDENTIAL_KEY", "/c.key"),
                ("PERMGUARD_CREDENTIAL_JWT_FILE", jwt.as_str()),
            ][..],
            both,
        ),
        (
            &[
                ("PERMGUARD_CREDENTIAL_KEY", "/c.key"),
                ("PERMGUARD_CREDENTIAL_JWT_FILE", jwt.as_str()),
            ][..],
            &[
                "the environment names more than one credential (PERMGUARD_CREDENTIAL_KEY, \
               PERMGUARD_CREDENTIAL_JWT_FILE): a client has one",
            ][..],
        ),
        (
            &[("PERMGUARD_CREDENTIAL_SPIFFE_SOCKET", "unix://relative")][..],
            &["is no Workload API socket"][..],
        ),
    ] {
        let Err(Error::Credential(why)) = read(pairs) else {
            panic!("{pairs:?} is refused");
        };
        for said in says {
            assert!(why.contains(said), "{pairs:?}: {why}");
        }
    }
    let unread = files.join("none.jwt").display().to_string();
    let Err(Error::Credential(why)) = read(&[("PERMGUARD_CREDENTIAL_JWT_FILE", unread.as_str())])
    else {
        panic!("a JWT file that does not exist is refused");
    };
    assert!(why.contains(&missing), "{why}");
    let _ = std::fs::remove_dir_all(&files);
}

/// SEC-017, SEC-004: toward an mTLS listener a certificate gets a token bound to it
/// (`cnf.x5t#S256`), sent as `Bearer` beside that certificate, over HTTP and gRPC; the token is
/// asked for the `resource` the caller named, with the certificate's identifier as `client_id`,
/// and held while it serves.
#[tokio::test]
async fn sec_017_a_certificate_gets_a_certificate_bound_token_toward_an_mtls_listener() {
    let lab = Lab::start("mtls", ClientAuth::Required).await;
    let credential = lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, Arc::clone(&credential));
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
    }
    let issued = lab.issued();
    assert_eq!(
        issued.len(),
        2,
        "one token per client, held for its second call"
    );
    for claims in &issued {
        assert_eq!(claims["sub"], ORDERS);
        assert_eq!(claims["aud"], DATA_PLANE);
        assert!(claims["cnf"].get("x5t#S256").is_some(), "{claims}");
    }
    for plane in [&lab.plane, &lab.grpc_plane] {
        let served = plane.lock().unwrap().served.clone();
        assert_eq!(served.len(), 2);
        assert!(served.iter().all(|(scheme, _)| scheme == "Bearer"));
    }
}

/// SEC-017, SEC-004: toward a TLS listener a certificate gets a token bound to its key
/// (`cnf.jkt`, `token_type` `DPoP`), with a proof at `/token`, and sends it as `DPoP` with a
/// proof of the request; a proof without the replica's nonce is signed again with it once, on
/// both the token endpoint and the Plane, over HTTP and gRPC.
#[tokio::test]
async fn sec_017_a_certificate_gets_a_key_bound_token_with_dpop_toward_a_tls_listener() {
    let lab = Lab::start("tls", ClientAuth::None).await;
    for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ED25519] {
        let credential = lab.certificate(algorithm, false);
        let client = lab.client(&lab.http, Arc::clone(&credential));
        assert!(client.evaluate(&ask()).await.unwrap().decision);
        assert!(client.evaluate(&ask()).await.unwrap().decision);
        let grpc = lab.client(&lab.grpc, credential);
        assert!(grpc.evaluate(&ask()).await.unwrap().decision);
    }
    let issued = lab.issued();
    assert!(
        issued
            .iter()
            .all(|claims| claims["cnf"].get("jkt").is_some())
    );
    let authority = lab.authority.lock().unwrap();
    assert_eq!(
        authority.nonce_refusals, 4,
        "each client's first proof at /token meets the nonce once"
    );
    drop(authority);
    let plane = lab.plane.lock().unwrap();
    assert_eq!(
        plane.nonce_refusals, 2,
        "once per HTTP client, its nonce then kept"
    );
    assert_eq!(plane.served.len(), 4);
    assert!(plane.served.iter().all(|(scheme, _)| scheme == "DPoP"));
    let grpc = lab.grpc_plane.lock().unwrap();
    assert_eq!(grpc.nonce_refusals, 2, "once per gRPC client");
    assert_eq!(grpc.served.len(), 2);
    assert!(grpc.served.iter().all(|(scheme, _)| scheme == "DPoP"));
}

/// The second `use_dpop_nonce` refusal is the answer, never a loop.
#[tokio::test]
async fn a_second_use_dpop_nonce_refusal_is_returned() {
    let lab = Lab::start("nonce", ClientAuth::None).await;
    lab.plane.lock().unwrap().nonce_always = true;
    let client = lab.client(
        &lab.http,
        lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
    );
    let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
    assert_eq!(refused.code, Refusal::USE_DPOP_NONCE);
    assert_eq!(lab.plane.lock().unwrap().nonce_refusals, 2);
}

/// D34: a JWT of an `oidc` source is presented at `/token` as a client assertion
/// (`private_key_jwt`), with no `client_id` and over a connection that shows no certificate, with a
/// DPoP proof of the key the credential made; the token is bound to that key (`cnf.jkt`, `DPoP`),
/// and every call carries a proof of it, over HTTP and gRPC. The file is read again for each token.
#[tokio::test]
async fn a_jwt_is_exchanged_as_a_client_assertion_and_bound_to_the_credentials_key() {
    let lab = Lab::start("jwt", ClientAuth::None).await;
    lab.authority.lock().unwrap().expires_in = 3;
    let credential = credential::from_jwt_file(lab.write_jwt("j1")).unwrap();
    let jkt = credential.proof_key().await.unwrap().jkt().to_owned();
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, Arc::clone(&credential));
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
        lab.write_jwt(&format!("j{}", lab.issued().len() + 1));
    }
    let issued = lab.issued();
    assert_eq!(issued.len(), 2, "one token a client");
    for claims in &issued {
        assert_eq!(
            claims["sub"], BILLING,
            "the subject the JWT's claim maps to"
        );
        assert_eq!(claims["aud"], DATA_PLANE);
        assert_eq!(
            claims["cnf"],
            json!({ "jkt": jkt }),
            "bound to the credential's key"
        );
    }
    assert_eq!(
        lab.authority.lock().unwrap().assertions,
        [issuer_jwt(BILLING, "j1"), issuer_jwt(BILLING, "j2")],
        "the file read again for each token, each JWT presented once"
    );
    for plane in [&lab.plane, &lab.grpc_plane] {
        let served = plane.lock().unwrap().served.clone();
        assert_eq!(served, [("DPoP".to_owned(), json!({ "jkt": jkt }))]);
    }

    // Renewed with a third of its lifetime left: the file, read again, holds a new JWT.
    let client = lab.client(&lab.http, Arc::clone(&credential));
    lab.write_jwt("j4");
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    lab.write_jwt("j5");
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    let assertions = lab.authority.lock().unwrap().assertions.clone();
    assert_eq!(
        assertions[2..],
        [issuer_jwt(BILLING, "j4"), issuer_jwt(BILLING, "j5")]
    );
}

/// A JWT's provider, a function of the application, is asked for a JWT each time a token is
/// asked, never when the credential is made; what it gives must be a compact JWS.
#[tokio::test]
async fn a_jwt_provider_is_asked_for_every_token() {
    let lab = Lab::start("jwt-provider", ClientAuth::None).await;
    lab.authority.lock().unwrap().expires_in = 3;
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    let credential = credential::from_jwt_provider(move || {
        let jti = format!("p{}", counted.fetch_add(1, Ordering::SeqCst) + 1);
        async move { Ok(issuer_jwt(BILLING, &jti)) }
    })
    .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 0, "not asked when made");
    let client = lab.client(&lab.http, credential);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the token held serves");
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "asked again for the next token"
    );
    assert_eq!(
        lab.authority.lock().unwrap().assertions,
        [issuer_jwt(BILLING, "p1"), issuer_jwt(BILLING, "p2")]
    );

    let malformed = credential::from_jwt_provider(|| async { Ok("not a jwt".to_owned()) }).unwrap();
    let issued = lab.issued().len();
    let refused = lab
        .client(&lab.http, malformed)
        .evaluate(&ask())
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, Error::Credential(why) if why.contains("no compact JWS")),
        "{refused}"
    );
    assert_eq!(lab.issued().len(), issued);
}

/// A credential that shows no certificate, a JWT or a token given with its key, never reaches a
/// listener that asks for one: the client refuses before it asks a token or sends a request,
/// `tls_client_certificate_required`, over HTTP and gRPC.
#[tokio::test]
async fn a_credential_without_a_certificate_never_reaches_an_mtls_listener() {
    let lab = Lab::start("no-certificate", ClientAuth::Required).await;
    let key = ProofKey::generate().unwrap();
    let given = access_token(&json!({
        "aud": DATA_PLANE, "exp": crate::auth::now() + 600, "cnf": { "jkt": key.jkt() },
    }));
    let credentials = [
        credential::from_jwt_file(lab.write_jwt("j1")).unwrap(),
        credential::from_token(given, key).unwrap(),
    ];
    for credential in credentials {
        for endpoint in [lab.http.clone(), lab.grpc.clone()] {
            let client = lab.client(&endpoint, Arc::clone(&credential));
            let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
            assert_eq!(refused.code, Refusal::TLS_CLIENT_CERTIFICATE_REQUIRED);
            assert_eq!(refused.error_class, Refusal::VALIDATION);
            assert!(
                refused.message.contains("asks for a client certificate")
                    && refused.message.contains("PERMGUARD_CREDENTIAL_CERT"),
                "{}",
                refused.message
            );
        }
    }
    assert!(lab.issued().is_empty(), "no token is asked");
    assert!(lab.authority.lock().unwrap().assertions.is_empty());
    assert!(lab.plane.lock().unwrap().served.is_empty());
    assert!(lab.grpc_plane.lock().unwrap().served.is_empty());
}

/// SEC-020: a certificate replaced on disk is the one the next call shows, on a new connection,
/// with a new token bound to it; while the files hold no certificate and its key, as halfway
/// through a replacement, the one held serves.
#[tokio::test]
async fn sec_020_a_rotated_certificate_gets_a_new_token_and_a_new_connection() {
    let lab = Lab::start("rotation", ClientAuth::Required).await;
    let client = lab.client(
        &lab.http,
        lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
    );
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    let other = lab
        .ca
        .issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, false);
    write_private(&lab.files.join("orders.key"), other.key.as_bytes());
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert_eq!(
        lab.issued().len(),
        1,
        "a key that is not the certificate's is no rotation"
    );
    lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    let issued = lab.issued();
    assert_eq!(issued.len(), 2);
    assert_ne!(issued[0]["cnf"], issued[1]["cnf"]);
    let shown: Vec<String> = lab
        .connections
        .lock()
        .unwrap()
        .iter()
        .flatten()
        .cloned()
        .collect();
    for claims in &issued {
        let x5t = claims["cnf"]["x5t#S256"].as_str().unwrap().to_owned();
        assert!(shown.contains(&x5t), "a connection showed {x5t}");
    }
}

/// A workload's token is asked again once a third of its lifetime is left.
#[tokio::test]
async fn a_token_is_renewed_when_a_third_of_its_lifetime_is_left() {
    let lab = Lab::start("renewal", ClientAuth::Required).await;
    lab.authority.lock().unwrap().expires_in = 3;
    let client = lab.client(
        &lab.http,
        lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
    );
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert_eq!(
        lab.issued().len(),
        1,
        "held while more than a third is left"
    );
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert_eq!(lab.issued().len(), 2, "asked again with a third left");
}

/// D-G6.s-2: while the Authority Plane cannot answer (a 5xx, class `unavailable`) the token held
/// serves until it ends; a refusal (`invalid_client`) drops it, so nothing is sent with it again.
#[tokio::test]
async fn a_held_token_serves_while_the_authority_plane_is_unavailable_and_a_refusal_drops_it() {
    let lab = Lab::start("unavailable", ClientAuth::Required).await;
    lab.authority.lock().unwrap().expires_in = 6;
    let client = lab.client(
        &lab.http,
        lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
    );
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    tokio::time::sleep(std::time::Duration::from_millis(4_100)).await;
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        lab.authority.lock().unwrap().refuse = Some(status);
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{status}: the token held serves"
        );
    }
    assert_eq!(lab.plane.lock().unwrap().served.len(), 3);
    lab.authority.lock().unwrap().refuse = Some(StatusCode::UNAUTHORIZED);
    let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
    assert_eq!(
        (refused.error_class.as_str(), refused.code.as_str()),
        (Refusal::AUTHORIZATION, "invalid_client")
    );
    lab.authority.lock().unwrap().refuse = Some(StatusCode::SERVICE_UNAVAILABLE);
    let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
    assert_eq!(
        refused.error_class,
        Refusal::UNAVAILABLE,
        "the refusal dropped the token held"
    );
    assert_eq!(lab.plane.lock().unwrap().served.len(), 3);
    assert_eq!(lab.issued().len(), 1);
}

/// D-G6.s-3: the files are read when the credential is made, a missing one refused then, and again
/// when they change; while what is read is no certificate, as halfway through a replacement, the
/// one held serves until it expires.
#[tokio::test]
async fn certificate_files_are_read_when_made_and_again_when_they_change() {
    let files = directory("files");
    let (certificate, key) = (files.join("orders.pem"), files.join("orders.key"));
    let Err(Error::Credential(why)) = credential::from_files(&certificate, &key, None) else {
        panic!("a certificate that is not there is refused when the credential is made");
    };
    assert!(why.contains(&certificate.display().to_string()), "{why}");
    let ca = Ca::new();
    for expired in [false, true] {
        let issued = ca.issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, expired);
        std::fs::write(&certificate, &issued.pem).unwrap();
        write_private(&key, issued.key.as_bytes());
        let credential = credential::from_files(&certificate, &key, None).unwrap();
        let held = credential.certificate().await.unwrap().unwrap();
        assert_eq!(held.x5t(), sha256_base64url(&issued.der));
        std::fs::write(&certificate, "-----BEGIN CERT").unwrap();
        let read = credential.certificate().await;
        if expired {
            assert!(
                matches!(&read, Err(Error::Credential(why)) if why.contains("orders.pem")),
                "{read:?}"
            );
            continue;
        }
        assert_eq!(read.unwrap().unwrap().x5t(), held.x5t(), "the one held");
        let renewed = ca.issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, false);
        std::fs::write(&certificate, &renewed.pem).unwrap();
        write_private(&key, renewed.key.as_bytes());
        assert_eq!(
            credential.certificate().await.unwrap().unwrap().x5t(),
            sha256_base64url(&renewed.der),
            "a replaced certificate is read again"
        );
    }
    let _ = std::fs::remove_dir_all(&files);
}

/// An external PKI, 5. Exchange it for a token (step 4): a certificate an external PKI names by its
/// own names, DNS names or a URI of its own, is read and asks its token with no `client_id`, its
/// source's rules naming it; one with its `permguard://` URI SAN among them sends that Permguard
/// ID; one naming two Permguard IDs is refused when the credential is made.
#[tokio::test]
async fn a_certificate_sends_a_client_id_only_when_it_names_a_permguard_id() {
    let lab = Lab::start("external-pki", ClientAuth::Required).await;
    let cases: [(&[&str], &[&str], Option<&str>); 4] = [
        (&["orders.apps.acme.internal"], &[], None),
        (&[], &["https://id.acme.internal/app/orders"], None),
        (
            &["orders.acme.com"],
            &["https://id.acme.internal/app/orders", ORDERS],
            Some(ORDERS),
        ),
        (&[], &[ORDERS], Some(ORDERS)),
    ];
    for (stem, (dns, uris, client_id)) in cases.into_iter().enumerate() {
        let issued = lab
            .ca
            .issue_named(dns, uris, &rcgen::PKCS_ECDSA_P256_SHA256, false);
        let (certificate, key) = (
            lab.files.join(format!("{stem}.pem")),
            lab.files.join(format!("{stem}.key")),
        );
        std::fs::write(&certificate, &issued.pem).unwrap();
        write_private(&key, issued.key.as_bytes());
        let credential = credential::from_files(certificate, key, None).unwrap();
        let shown = credential.certificate().await.unwrap().unwrap();
        assert_eq!(shown.client_id(), client_id, "{dns:?} {uris:?}");
        let client = lab.client(&lab.http, credential);
        assert!(client.evaluate(&ask()).await.unwrap().decision);
        let sent = lab.authority.lock().unwrap().client_ids.clone();
        assert_eq!(
            sent.last().cloned().flatten().as_deref(),
            client_id,
            "{dns:?} {uris:?}"
        );
        assert_eq!(sent.len(), stem + 1, "one token request per certificate");
    }
    let two = lab.ca.issue_named(
        &[],
        &[
            ORDERS,
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices",
        ],
        &rcgen::PKCS_ECDSA_P256_SHA256,
        false,
    );
    let (certificate, key) = (lab.files.join("two.pem"), lab.files.join("two.key"));
    std::fs::write(&certificate, &two.pem).unwrap();
    write_private(&key, two.key.as_bytes());
    let Err(Error::Credential(why)) = credential::from_files(&certificate, &key, None) else {
        panic!("a certificate naming two Permguard IDs is refused");
    };
    assert!(why.contains("2 Permguard IDs"), "{why}");
    let Err(Error::Credential(why)) = Certificate::from_pem(two.pem.clone(), two.key.clone())
    else {
        panic!("a certificate given with a token naming two Permguard IDs is refused");
    };
    assert!(why.contains("2 Permguard IDs"), "{why}");
}

/// A token that is not what was asked, for another Plane or from another issuer than the one the
/// Platform Plane publishes, is refused and never sent; so is any token asked with an expired
/// certificate, which asks none.
#[tokio::test]
async fn a_token_not_asked_for_is_refused_and_an_expired_certificate_asks_none() {
    let lab = Lab::start("checks", ClientAuth::Required).await;
    lab.authority.lock().unwrap().audience =
        Some("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02".to_owned());
    let client = lab.client(
        &lab.http,
        lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
    );
    assert_eq!(
        refusal(client.evaluate(&ask()).await.unwrap_err()).code,
        Refusal::UNAUTHENTICATED
    );
    {
        let mut authority = lab.authority.lock().unwrap();
        authority.audience = None;
        authority.issuer = Some("https://elsewhere.acme.com".to_owned());
    }
    assert_eq!(
        refusal(client.evaluate(&ask()).await.unwrap_err()).code,
        Refusal::UNAUTHENTICATED
    );
    assert!(lab.plane.lock().unwrap().served.is_empty());

    let expired = lab.client(
        &lab.http,
        lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, true),
    );
    let issued = lab.issued().len();
    let refused = refusal(expired.evaluate(&ask()).await.unwrap_err());
    assert_eq!(
        (refused.error_class.as_str(), refused.code.as_str()),
        (Refusal::VALIDATION, Refusal::USAGE)
    );
    assert!(
        refused
            .message
            .starts_with(&format!("the certificate of {ORDERS} expired at "))
            && refused
                .message
                .ends_with("Z: no new token is asked with it; renew the certificate"),
        "{}",
        refused.message
    );
    assert_eq!(lab.issued().len(), issued);
}

/// SDKs, Platform Plane, Version: a client checks of the Platform Plane's document what the
/// specification asks a client, the same in every SDK: its `version`, 1, its `org` and
/// `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an
/// `https://` address, and `issuer`. Every other member is a Host's, or unknown, and is ignored:
/// the Platform Plane's identifier, the Audit and Inventory Planes, the infrastructure's sources
/// and the digest.
#[tokio::test]
async fn the_platform_planes_document_is_checked_as_the_specification_asks_a_client() {
    let lab = Lab::start("platform", ClientAuth::Required).await;
    let checked = |org: Value, partition: Value, authority: Value| json!({ "version": 1, "org": org, "partition": partition, "authority": authority });
    let read = [
        checked(
            json!("acme.com"),
            json!("global"),
            json!({ "identifier": AUTHORITY, "url": "{url}", "issuer": ISSUER }),
        ),
        json!({
            "version": 1,
            "platform": "permguard://other.org/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/audit-plane/default",
            "org": "acme.com",
            "partition": "global",
            "infrastructure": { "sources": "none" },
            "authority": { "identifier": AUTHORITY, "url": "{url}/", "issuer": ISSUER, "history": 7 },
            "audit": { "identifier": 7, "url": "http://audit", "history": "none" },
            "inventory": { "identifier": "not an identifier", "peer": "http://inventory" },
            "digest": "sha256:not-the-digest",
            "later": { "added": "by a later minor version" }
        }),
    ];
    for document in read {
        lab.authority.lock().unwrap().document = Some(document.clone());
        let client = lab.client(
            &lab.http,
            lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
        );
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{document}"
        );
    }
    let issued = lab.issued().len();
    let plane = json!({ "identifier": AUTHORITY, "url": "{url}", "issuer": ISSUER });
    let named =
        |identifier: &str| json!({ "identifier": identifier, "url": "{url}", "issuer": ISSUER });
    let refused = [
        (
            json!({ "org": "acme.com", "partition": "global", "authority": plane }),
            "missing field `version`",
        ),
        (
            json!({ "version": 2, "org": "acme.com", "partition": "global", "authority": plane }),
            "document version 2 is not 1",
        ),
        (
            json!({ "version": 1, "partition": "global", "authority": plane }),
            "missing field `org`",
        ),
        (
            json!({ "version": 1, "org": "acme.com", "authority": plane }),
            "missing field `partition`",
        ),
        (
            checked(json!(""), json!("global"), plane.clone()),
            "the document names no org or partition",
        ),
        (
            checked(json!("acme.com"), json!(7), plane.clone()),
            "invalid type",
        ),
        (
            json!({ "version": 1, "org": "acme.com", "partition": "global" }),
            "missing field `authority`",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                json!({ "url": "{url}", "issuer": ISSUER }),
            ),
            "missing field `identifier`",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                named("not an identifier"),
            ),
            "not an identifier",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                named("permguard://acme.com/global/eu-west-1/platform/audit-plane/default"),
            ),
            "is not the Authority Plane of acme.com/global",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                named(
                    "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/authority-plane",
                ),
            ),
            "is not the Authority Plane of acme.com/global",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                named("permguard://other.org/global/eu-west-1/platform/authority-plane"),
            ),
            "is not the Authority Plane of acme.com/global",
        ),
        (
            checked(json!("other.org"), json!("global"), plane.clone()),
            "is not the Authority Plane of other.org/global",
        ),
        (
            checked(
                json!("acme.com"),
                json!("0198f2aa-0000-7000-8000-000000000010"),
                plane.clone(),
            ),
            "is not the Authority Plane of acme.com/0198f2aa-0000-7000-8000-000000000010",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                json!({ "identifier": AUTHORITY, "url": "http://ap.acme.com", "issuer": ISSUER }),
            ),
            "is not an https:// address",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                json!({ "identifier": AUTHORITY, "url": "not a url", "issuer": ISSUER }),
            ),
            "is not an https:// address",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                json!({ "identifier": AUTHORITY, "url": "{url}" }),
            ),
            "missing field `issuer`",
        ),
        (
            checked(
                json!("acme.com"),
                json!("global"),
                json!({ "identifier": AUTHORITY, "url": "{url}", "issuer": "" }),
            ),
            "the Authority Plane has no issuer",
        ),
    ];
    for (document, says) in refused {
        lab.authority.lock().unwrap().document = Some(document.clone());
        let client = lab.client(
            &lab.http,
            lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
        );
        let refusal = refusal(client.evaluate(&ask()).await.unwrap_err());
        assert_eq!(
            (refusal.error_class.as_str(), refusal.code.as_str()),
            (Refusal::UNAVAILABLE, Refusal::MALFORMED_RESPONSE),
            "{document}: {}",
            refusal.message
        );
        assert!(
            refusal.message.contains(says),
            "{document}: {}",
            refusal.message
        );
    }
    assert_eq!(
        lab.issued().len(),
        issued,
        "no token asked without a document"
    );
}

/// Platform Plane, Refresh; SDKs: the client holds the Authority Plane it read first. A document
/// read again that names another Authority Plane is another installation, never followed: the one
/// held stays and nothing, no connection, assertion or token, goes toward the other, of the same
/// org and partition or of another; a new address of the one held applies at once.
#[tokio::test]
async fn a_refresh_naming_another_authority_plane_sends_nothing_toward_it() {
    let lab = Lab::start("another-installation", ClientAuth::None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let reached = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reached);
    let served = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(tcp);
        }
    });
    let roots = crate::tls::Roots::of(vec![lab.ca.pem.clone().into_bytes()]).unwrap();
    let authority = Arc::new(
        crate::endpoint::Authority::new(
            Some(lab.authority_url.clone()),
            roots,
            std::time::Duration::from_secs(10),
        )
        .unwrap(),
    );
    let endpoint = crate::endpoint::TokenEndpoint::new(
        Arc::clone(&authority),
        crate::identifier::PermguardId::parse(DATA_PLANE).unwrap(),
        crate::credential::Binding::Dpop,
        None,
        Some(Arc::new(ProofKey::generate().unwrap())),
    );
    endpoint
        .exchange_assertion(&issuer_jwt(BILLING, "first"))
        .await
        .unwrap();
    assert_eq!(lab.issued().len(), 1);
    let others = [
        "permguard://acme.com/global/us-east-1/platform/authority-plane",
        "permguard://other.org/global/eu-west-1/platform/authority-plane",
    ];
    for (index, identifier) in others.into_iter().enumerate() {
        let (org, partition) = if identifier.contains("other.org") {
            ("other.org", "global")
        } else {
            ("acme.com", "global")
        };
        lab.authority.lock().unwrap().document = Some(json!({
            "version": 1,
            "org": org,
            "partition": partition,
            "authority": { "identifier": identifier, "url": other, "issuer": "https://other.example" }
        }));
        authority.refresh_due().await;
        let token = endpoint
            .exchange_assertion(&issuer_jwt(BILLING, &format!("again-{index}")))
            .await
            .unwrap();
        assert_eq!(lab.issued().len(), index + 2, "{identifier}");
        assert!(!token.value().is_empty());
        assert_eq!(
            reached.load(Ordering::SeqCst),
            0,
            "{identifier}: nothing goes toward another installation"
        );
    }
    lab.authority.lock().unwrap().document = Some(json!({
        "version": 1,
        "org": "acme.com",
        "partition": "global",
        "authority": { "identifier": AUTHORITY, "url": other, "issuer": ISSUER }
    }));
    authority.refresh_due().await;
    assert!(
        endpoint
            .exchange_assertion(&issuer_jwt(BILLING, "moved"))
            .await
            .is_err()
    );
    assert!(
        reached.load(Ordering::SeqCst) > 0,
        "a new address of the Authority Plane held applies at once"
    );
    served.abort();
}

/// Architecture, SDKs: Planes work together only inside one partition. A Data Plane of another
/// partition or org than the Authority Plane's is refused `usage` before any token is asked: no
/// credential is shown toward another installation, and the Data Plane gets no call.
#[tokio::test]
async fn a_resource_outside_the_platforms_partition_is_refused() {
    let lab = Lab::start("partition", ClientAuth::Required).await;
    for (resource, org, partition) in [
        (
            "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/data-plane/dp",
            "acme.com",
            "global",
        ),
        (
            "permguard://other.org/global/eu-west-1/platform/data-plane/dp",
            "acme.com",
            "global",
        ),
    ] {
        let client = Client::with_options(
            &lab.http,
            ClientOptions::default()
                .with_ca_file(lab.files.join("ca.pem"))
                .with_platform_endpoint(&lab.authority_url)
                .with_resource(resource)
                .with_credential(lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false)),
        )
        .unwrap();
        let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
        assert_eq!(
            (
                refused.error_class.as_str(),
                refused.code.as_str(),
                refused.message.as_str()
            ),
            (
                Refusal::VALIDATION,
                Refusal::USAGE,
                format!(
                    "the resource {resource} is not of the Platform Plane's partition, \
                     {org}/{partition}: its tokens would be asked of another installation"
                )
                .as_str()
            )
        );
    }
    assert!(lab.issued().is_empty(), "no token asked");
    assert!(
        lab.authority.lock().unwrap().assertions.is_empty(),
        "no assertion shown"
    );
    assert!(lab.plane.lock().unwrap().served.is_empty(), "no call");
}

/// `resource` is a Data Plane's identifier, given by the caller: a reference, another kind or
/// another spelling is refused when the client is built; so is a Platform Plane that is not an
/// `https://` address, and a credential without the Data Plane its tokens are for.
#[test]
fn the_resource_and_the_platform_are_checked_when_the_client_is_built() {
    let credential = || {
        credential::from_jwt_provider(|| async { Ok(String::new()) })
            .expect("a provider is read only when a token is asked")
    };
    let build = |resource: &str, platform: Option<&str>| {
        let mut options = ClientOptions::default()
            .with_resource(resource)
            .with_credential(credential());
        options.platform_endpoint = platform.map(str::to_owned);
        Client::with_options("https://dp.acme.com:7443", options)
    };
    for resource in [
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
        "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01/tenants/platform",
        "permguard://ACME.com/global/eu-west-1/platform/data-plane/billing-dp-01",
    ] {
        assert!(
            matches!(
                build(resource, Some("https://p.acme.com")),
                Err(Error::InvalidOption(_))
            ),
            "{resource}"
        );
    }
    assert!(matches!(
        build(DATA_PLANE, Some("http://p.acme.com")),
        Err(Error::InvalidOption(_))
    ));
    // D-G6.s-10: the same words in the six SDKs.
    let Err(Error::InvalidOption(why)) = build(DATA_PLANE, Some("https://p.acme.com/platform"))
    else {
        panic!("a Platform Plane with a path is refused");
    };
    assert_eq!(
        why,
        "the Platform Plane's endpoint is an https:// address with no path, query, fragment or \
         user: not \"https://p.acme.com/platform\""
    );
    assert!(build(DATA_PLANE, Some("https://p.acme.com")).is_ok());
    // A credential's tokens need the Data Plane they are for.
    assert!(matches!(
        Client::with_options(
            "https://dp.acme.com:7443",
            ClientOptions::default().with_credential(credential()),
        ),
        Err(Error::InvalidOption(_))
    ));
}

/// A token given comes with what it is bound to: refused when it is made unless it is an access
/// token whose one `cnf` names the key or the certificate given with it, with its `aud` and `exp`.
#[test]
fn a_token_given_is_bound_to_what_it_comes_with() {
    let exp = crate::auth::now() + 600;
    let token = |claims: Value| access_token(&claims);
    let held = ProofKey::generate().unwrap();
    let jkt = held.jkt().to_owned();
    assert!(
        credential::from_token(
            token(json!({ "aud": DATA_PLANE, "exp": exp, "cnf": { "jkt": jkt } })),
            held,
        )
        .is_ok()
    );
    // RFC 7519: an `aud` of one element is the same `aud`.
    let key = ProofKey::generate().unwrap();
    let listed = token(json!({ "aud": [DATA_PLANE], "exp": exp, "cnf": { "jkt": key.jkt() } }));
    assert!(credential::from_token(listed, key).is_ok());
    type Claims = fn(&str, u64) -> Value;
    let cases: [(Claims, &str); 7] = [
        (
            |_, exp| json!({ "aud": DATA_PLANE, "exp": exp }),
            "is not bound to what it is given with",
        ),
        (
            |_, exp| json!({ "aud": DATA_PLANE, "exp": exp, "cnf": { "jkt": "another" } }),
            "is not bound to what it is given with",
        ),
        (
            |jkt, exp| json!({ "aud": DATA_PLANE, "exp": exp, "cnf": { "x5t#S256": jkt } }),
            "is not bound to what it is given with",
        ),
        (
            |jkt, exp| json!({ "aud": DATA_PLANE, "exp": exp, "cnf": { "jkt": jkt, "x5t#S256": jkt } }),
            "is not bound to what it is given with",
        ),
        (
            |jkt, exp| json!({ "exp": exp, "cnf": { "jkt": jkt } }),
            "names no `aud`",
        ),
        (
            |jkt, exp| json!({ "aud": [DATA_PLANE, AUTHORITY], "exp": exp, "cnf": { "jkt": jkt } }),
            "names no `aud`, the one Plane it is for",
        ),
        (
            |jkt, _| json!({ "aud": DATA_PLANE, "cnf": { "jkt": jkt } }),
            "names no `exp`",
        ),
    ];
    for (claims, says) in cases {
        let key = ProofKey::generate().unwrap();
        let given = token(claims(key.jkt(), exp));
        let Err(Error::Credential(refused)) = credential::from_token(given, key) else {
            panic!("refused: {says}");
        };
        assert!(refused.contains(says), "{refused}");
    }
    let Err(Error::Credential(refused)) =
        credential::from_token("not.a-token", ProofKey::generate().unwrap())
    else {
        panic!("not an access token");
    };
    assert!(refused.contains("is not an access token"), "{refused}");

    let ca = Ca::new();
    let issued = ca.issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, false);
    let certificate = || Certificate::from_pem(issued.pem.clone(), issued.key.clone()).unwrap();
    let x5t = sha256_base64url(&issued.der);
    assert!(
        credential::from_token_with_certificate(
            token(json!({ "aud": DATA_PLANE, "exp": exp, "cnf": { "x5t#S256": x5t } })),
            certificate(),
        )
        .is_ok()
    );
    assert!(matches!(
        credential::from_token_with_certificate(
            token(json!({ "aud": DATA_PLANE, "exp": exp, "cnf": { "jkt": certificate().proof_key().jkt() } })),
            certificate(),
        ),
        Err(Error::Credential(why)) if why.contains("is not bound to what it is given with")
    ));
}

/// A `DPoP` token given with the private key of its `cnf.jkt` travels with proofs of that key, over
/// HTTP and gRPC, with no Platform Plane and no token asked; it is never renewed, and is refused
/// toward another Plane and once it has expired.
#[tokio::test]
async fn a_token_given_with_its_key_goes_with_proofs_of_it_and_is_never_renewed() {
    let lab = Lab::start("given-key", ClientAuth::None).await;
    let pem = KeyPair::generate().unwrap().serialize_pem();
    let key = ProofKey::from_pem(pem.as_bytes()).unwrap();
    let jkt = key.jkt().to_owned();
    let given = |aud: &str, exp: u64| {
        access_token(&json!({ "aud": aud, "exp": exp, "cnf": { "jkt": jkt } }))
    };
    let client = |resource: &str, token: String| {
        Client::with_options(
            &lab.http,
            ClientOptions::default()
                .with_ca_file(lab.files.join("ca.pem"))
                .with_resource(resource)
                .with_credential(
                    credential::from_token(token, ProofKey::from_pem(pem.as_bytes()).unwrap())
                        .unwrap(),
                ),
        )
        .unwrap()
    };
    let token = given(DATA_PLANE, crate::auth::now() + 600);
    let http = client(DATA_PLANE, token.clone());
    assert!(http.evaluate(&ask()).await.unwrap().decision);
    assert!(http.evaluate(&ask()).await.unwrap().decision);
    let grpc = Client::with_options(
        &lab.grpc,
        ClientOptions::default()
            .with_ca_file(lab.files.join("ca.pem"))
            .with_resource(DATA_PLANE)
            .with_credential(
                credential::from_token(token, ProofKey::from_pem(pem.as_bytes()).unwrap()).unwrap(),
            ),
    )
    .unwrap();
    assert!(grpc.evaluate(&ask()).await.unwrap().decision);
    for plane in [&lab.plane, &lab.grpc_plane] {
        let served = plane.lock().unwrap().served.clone();
        assert!(!served.is_empty());
        assert!(
            served
                .iter()
                .all(|served| *served == ("DPoP".to_owned(), json!({ "jkt": jkt }))),
            "{served:?}"
        );
    }
    assert!(
        lab.issued().is_empty(),
        "nothing asked of the Authority Plane"
    );

    let elsewhere = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02";
    let refused = refusal(
        client(elsewhere, given(DATA_PLANE, crate::auth::now() + 600))
            .evaluate(&ask())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        (refused.error_class.as_str(), refused.code.as_str()),
        (Refusal::VALIDATION, Refusal::USAGE)
    );
    assert_eq!(
        refused.message,
        format!("the token given is not for {elsewhere}: its `aud` names another destination")
    );
    let ended = crate::auth::now() - 1;
    let refused = refusal(
        client(DATA_PLANE, given(DATA_PLANE, ended))
            .evaluate(&ask())
            .await
            .unwrap_err(),
    );
    assert_eq!(
        (refused.error_class.as_str(), refused.code.as_str()),
        (Refusal::AUTHORIZATION, Refusal::UNAUTHENTICATED)
    );
    assert_eq!(
        refused.message,
        format!(
            "the token given expired at {}: a token given is never renewed",
            crate::auth::utc(ended)
        )
    );
}

/// A certificate-bound token given with its certificate goes beside it toward a listener with
/// mutual TLS, the certificate shown on the connection; toward a TLS listener it is refused, never
/// sent.
#[tokio::test]
async fn a_token_given_with_its_certificate_goes_beside_it_on_mtls_only() {
    for (client_auth, reaches) in [(ClientAuth::Required, true), (ClientAuth::None, false)] {
        let lab = Lab::start("given-certificate", client_auth).await;
        let issued = lab
            .ca
            .issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, false);
        let x5t = sha256_base64url(&issued.der);
        let token = access_token(&json!({
            "aud": DATA_PLANE, "exp": crate::auth::now() + 600, "cnf": { "x5t#S256": x5t },
        }));
        let certificate = Certificate::from_pem(issued.pem.clone(), issued.key.clone()).unwrap();
        let credential = credential::from_token_with_certificate(token, certificate).unwrap();
        for endpoint in [lab.http.clone(), lab.grpc.clone()] {
            let client = Client::with_options(
                &endpoint,
                ClientOptions::default()
                    .with_ca_file(lab.files.join("ca.pem"))
                    .with_resource(DATA_PLANE)
                    .with_credential(Arc::clone(&credential)),
            )
            .unwrap();
            let answer = client.evaluate(&ask()).await;
            if reaches {
                assert!(answer.unwrap().decision, "{endpoint}");
            } else {
                // D-G6.s-1: the same code and words in the six SDKs.
                let refused = refusal(answer.unwrap_err());
                assert_eq!(
                    (refused.error_class.as_str(), refused.code.as_str()),
                    (Refusal::VALIDATION, Refusal::USAGE)
                );
                assert_eq!(
                    refused.message,
                    "the token given is bound to its certificate (cnf.x5t#S256) and is sent \
                     beside it to listeners with mutual TLS only: this listener asks for no \
                     client certificate"
                );
            }
        }
        for plane in [&lab.plane, &lab.grpc_plane] {
            let served = plane.lock().unwrap().served.clone();
            let expected = if reaches {
                vec![("Bearer".to_owned(), json!({ "x5t#S256": x5t }))]
            } else {
                Vec::new()
            };
            assert_eq!(served, expected);
        }
        assert!(lab.issued().is_empty());
    }
}

/// The critical name constraints extension of one URI subtree, permitted (`[0]`) or excluded
/// (`[1]`), of `host`: rcgen states no URI subtree, so its DER is written here, every length below
/// 128.
fn uri_subtree(list: u8, host: &str) -> rcgen::CustomExtension {
    let tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
        [&[tag, u8::try_from(content.len()).unwrap()][..], content].concat()
    };
    let constraints = tlv(0x30, &tlv(list, &tlv(0x30, &tlv(0x86, host.as_bytes()))));
    let mut extension = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 30], constraints);
    extension.set_criticality(true);
    extension
}

/// Credentials, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI
/// names, permitted or excluded, is refused before any connection, naming the file and the DNS
/// form; a CA constrained to DNS names is trusted as any other, and a call goes through it.
#[tokio::test]
async fn a_ca_file_that_constrains_uri_names_is_refused() {
    for list in [0xa0, 0xa1] {
        let ca = Ca::shaped(|params| params.custom_extensions.push(uri_subtree(list, "acme.com")));
        let file = directory("uri-ca").join("ca.pem");
        std::fs::write(&file, &ca.pem).unwrap();
        for endpoint in ["https://localhost:7443", "grpcs://localhost:7443"] {
            let Err(refused) =
                Client::with_options(endpoint, ClientOptions::default().with_ca_file(&file))
            else {
                panic!("{endpoint}: a CA constraining URI names is refused");
            };
            assert!(matches!(refused, Error::InvalidOption(_)), "{refused}");
            let message = refused.to_string();
            for says in [
                file.display().to_string().as_str(),
                "constrains URI names",
                "DNS:<domain>",
            ] {
                assert!(message.contains(says), "{message}");
            }
        }
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }
    // The listeners' certificate names `localhost`, inside the DNS subtree, and the data plane's
    // identifier as its URI SAN, which a DNS subtree leaves alone: proved with the identifier
    // expected, over HTTP and gRPC.
    let ca = Ca::shaped(|params| {
        params.name_constraints = Some(rcgen::NameConstraints {
            permitted_subtrees: vec![rcgen::GeneralSubtree::DnsName("localhost".to_owned())],
            excluded_subtrees: Vec::new(),
        });
    });
    let lab = Lab::serving_under("dns-ca", ClientAuth::None, Some(DATA_PLANE), ca).await;
    let credential = lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = Client::with_options(
            &endpoint,
            ClientOptions::default()
                .with_ca_file(lab.files.join("ca.pem"))
                .with_platform_endpoint(&lab.authority_url)
                .with_resource(DATA_PLANE)
                .with_credential(Arc::clone(&credential))
                .with_expect_identifier(),
        )
        .unwrap();
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
    }
}

/// SDKs (`expect_identifier`): a client that expects its Data Plane's identifier reaches it only
/// when the server's certificate names exactly `resource` as its URI SAN, on mTLS and TLS
/// listeners, over HTTP and gRPC; another identifier, or none, is refused `identity_mismatch` in
/// the handshake, before any token is asked or any request sent.
#[tokio::test]
async fn a_client_expecting_the_identifier_reaches_only_the_plane_it_named() {
    let expecting = |lab: &Lab, endpoint: &str, resource: &str, credential: Arc<dyn Credential>| {
        Client::with_options(
            endpoint,
            ClientOptions::default()
                .with_ca_file(lab.files.join("ca.pem"))
                .with_platform_endpoint(&lab.authority_url)
                .with_resource(resource)
                .with_credential(credential)
                .with_expect_identifier(),
        )
        .unwrap()
    };
    for client_auth in [ClientAuth::Required, ClientAuth::None] {
        let lab = Lab::start("expect", client_auth).await;
        let credential = lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false);
        for endpoint in [lab.http.clone(), lab.grpc.clone()] {
            let client = expecting(&lab, &endpoint, DATA_PLANE, Arc::clone(&credential));
            assert!(
                client.evaluate(&ask()).await.unwrap().decision,
                "{endpoint}"
            );
        }
        let issued = lab.issued().len();
        for endpoint in [lab.http.clone(), lab.grpc.clone()] {
            let other = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02";
            let client = expecting(&lab, &endpoint, other, Arc::clone(&credential));
            let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
            assert_eq!(refused.code, Refusal::IDENTITY_MISMATCH, "{endpoint}");
            assert!(refused.message.contains(DATA_PLANE), "{}", refused.message);
        }
        assert_eq!(
            lab.issued().len(),
            issued,
            "no token asked of a Plane refused"
        );
    }

    let lab = Lab::serving("expect-none", ClientAuth::None, None).await;
    let served = lab.plane.lock().unwrap().served.len();
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = expecting(
            &lab,
            &endpoint,
            DATA_PLANE,
            lab.certificate(&rcgen::PKCS_ECDSA_P256_SHA256, false),
        );
        let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
        assert_eq!(refused.code, Refusal::IDENTITY_MISMATCH, "{endpoint}");
    }
    assert!(lab.issued().is_empty());
    assert_eq!(lab.plane.lock().unwrap().served.len(), served);
}

/// The identifier expected is the credential's `resource`: expecting one without a credential
/// is refused when the client is built.
#[test]
fn expecting_an_identifier_needs_the_credentials_resource() {
    assert!(matches!(
        Client::with_options(
            "https://dp.acme.com:7443",
            ClientOptions::default().with_expect_identifier()
        ),
        Err(Error::InvalidOption(_))
    ));
}

/// The key is the identity (SEC-015): a private key or a JWT file that anybody but its owner may
/// read is refused, with the Permguard CLI's rule and words; so is one the path reaches through a
/// link, and one of another user. A file of root's its group may only read passes.
#[cfg(unix)]
#[test]
fn sec_015_a_secret_file_others_may_read_is_refused() {
    use crate::credential::{read_secret, secret_file_refusal};
    use std::os::unix::fs::PermissionsExt as _;

    let files = directory("secret");
    let key = files.join("orders.key");
    write_private(
        &key,
        KeyPair::generate().unwrap().serialize_pem().as_bytes(),
    );
    assert!(read_secret(&key, "the private key").is_ok());
    let jwt = files.join("billing.jwt");
    write_private(&jwt, issuer_jwt(BILLING, "j1").as_bytes());
    assert!(credential::from_jwt_file(&jwt).is_ok());
    for mode in [0o640, 0o604, 0o644] {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        let refused = read_secret(&key, "the private key")
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("may be read by others than its owner: chmod 600 it"),
            "{refused}"
        );
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(mode)).unwrap();
        let refused = credential::from_jwt_file(&jwt).unwrap_err().to_string();
        assert!(
            refused.contains("the JWT file")
                && refused.contains("may be read by others than its owner: chmod 600 it"),
            "{refused}"
        );
    }
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = files.join("linked.key");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    let refused = read_secret(&link, "the private key")
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("is a link: name the file itself"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(&files);

    const READER: u32 = 1000;
    assert_eq!(secret_file_refusal(0, 0o100_440, READER, true), None);
    assert_eq!(secret_file_refusal(0, 0o100_400, READER, false), None);
    assert!(secret_file_refusal(0, 0o100_460, READER, false).is_some());
    assert!(secret_file_refusal(0, 0o100_444, READER, false).is_some());
    assert_eq!(
        secret_file_refusal(1001, 0o100_400, READER, false),
        Some("belongs to another user")
    );
}

/// The SVIDs a fake SPIFFE Workload API gives, and the security header of every request it
/// received: `FetchX509SVID`, its messages as the Workload API's protocol writes them.
mod workload {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    /// `X509SVIDRequest`.
    #[derive(Clone, PartialEq, prost::Message)]
    pub(super) struct X509SvidRequest {}

    /// `X509SVIDResponse`: its SVIDs.
    #[derive(Clone, PartialEq, prost::Message)]
    pub(super) struct X509SvidResponse {
        #[prost(message, repeated, tag = "1")]
        pub(super) svids: Vec<X509Svid>,
    }

    /// `X509SVID`: its SPIFFE ID, its certificates in DER and its PKCS#8 key.
    #[derive(Clone, PartialEq, prost::Message)]
    pub(super) struct X509Svid {
        #[prost(string, tag = "1")]
        pub(super) spiffe_id: String,
        #[prost(bytes = "vec", tag = "2")]
        pub(super) x509_svid: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub(super) x509_svid_key: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub(super) bundle: Vec<u8>,
    }

    #[derive(Clone)]
    pub(super) struct Workload {
        pub(super) svids: Vec<X509Svid>,
        pub(super) headers: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl tonic::server::NamedService for Workload {
        const NAME: &'static str = "SpiffeWorkloadAPI";
    }

    type Answers =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<X509SvidResponse, tonic::Status>> + Send>>;

    struct Fetch(Vec<X509Svid>, Arc<Mutex<Vec<Option<String>>>>);

    impl tonic::server::ServerStreamingService<X509SvidRequest> for Fetch {
        type Response = X509SvidResponse;
        type ResponseStream = Answers;
        type Future = Pin<
            Box<
                dyn std::future::Future<Output = Result<tonic::Response<Answers>, tonic::Status>>
                    + Send,
            >,
        >;

        fn call(&mut self, request: tonic::Request<X509SvidRequest>) -> Self::Future {
            self.1.lock().unwrap().push(
                request
                    .metadata()
                    .get("workload.spiffe.io")
                    .and_then(|value| value.to_str().ok())
                    .map(ToOwned::to_owned),
            );
            let svids = self.0.clone();
            Box::pin(async move {
                let answers: Answers = Box::pin(tokio_stream::once(Ok(X509SvidResponse { svids })));
                Ok(tonic::Response::new(answers))
            })
        }
    }

    impl tower::Service<http::Request<tonic::body::Body>> for Workload {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future =
            Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
            let fetch = Fetch(self.svids.clone(), Arc::clone(&self.headers));
            Box::pin(async move {
                let codec = tonic_prost::ProstCodec::<X509SvidResponse, X509SvidRequest>::default();
                Ok(tonic::server::Grpc::new(codec)
                    .server_streaming(fetch, request)
                    .await)
            })
        }
    }
}

/// `req1-iam-community.md` SDKs (SPIFFE: `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, and
/// `PERMGUARD_CREDENTIAL_SPIFFE_ID` when it gives more than one SVID), as the five other SDKs test
/// theirs: a Workload API on a Unix socket gives two SVIDs. The one the client names is its
/// credential, asked with the security header: its SPIFFE ID the `client_id`, the token bound to
/// its certificate toward an mTLS listener, which it shows over HTTP and gRPC. Without an id the
/// two are refused, naming the choice to make, and an id the socket does not give is refused too:
/// neither asks a token. Without a socket, `SPIFFE_ENDPOINT_SOCKET` names it.
#[cfg(unix)]
#[tokio::test]
async fn an_svid_from_the_workload_api_is_the_credential() {
    const CHECKOUT: &str = "spiffe://acme.com/ns/checkout/sa/checkout";
    const OTHER: &str = "spiffe://acme.com/ns/checkout/sa/other";
    let lab = Lab::start("svid", ClientAuth::Required).await;
    let svid = |id: &str| {
        let issued = lab
            .ca
            .issue(&[], Some(id), &rcgen::PKCS_ECDSA_P256_SHA256, false);
        let key = KeyPair::from_pem(&issued.key).unwrap();
        (
            workload::X509Svid {
                spiffe_id: id.to_owned(),
                x509_svid: issued.der.clone(),
                x509_svid_key: key.serialize_der(),
                bundle: CertificateDer::from_pem_slice(lab.ca.pem.as_bytes())
                    .unwrap()
                    .to_vec(),
            },
            issued.der,
        )
    };
    let (checkout, checkout_der) = svid(CHECKOUT);
    let (other, _) = svid(OTHER);
    let headers = Arc::new(Mutex::new(Vec::new()));
    let socket = lab.files.join("workload.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let service = workload::Workload {
        svids: vec![other, checkout],
        headers: Arc::clone(&headers),
    };
    let served = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
            .await
            .unwrap();
    });
    let socket = format!("unix://{}", socket.display());

    let credential = credential::from_spiffe(Some(&socket), Some(CHECKOUT)).unwrap();
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, Arc::clone(&credential));
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
    }
    let issued = lab.issued();
    assert_eq!(issued.len(), 2, "one token a client: {issued:?}");
    for claims in &issued {
        assert_eq!(claims["sub"], CHECKOUT, "its SPIFFE ID is the client_id");
        assert_eq!(claims["aud"], DATA_PLANE);
        assert_eq!(
            claims["cnf"]["x5t#S256"],
            sha256_base64url(&checkout_der),
            "bound to the SVID named: {claims}"
        );
    }
    for plane in [&lab.plane, &lab.grpc_plane] {
        let served = plane.lock().unwrap().served.clone();
        assert_eq!(served.len(), 1);
        assert!(served.iter().all(|(scheme, _)| scheme == "Bearer"));
    }
    assert!(
        headers
            .lock()
            .unwrap()
            .iter()
            .all(|header| header.as_deref() == Some("true")),
        "every request carries the Workload API's security header"
    );

    for (id, said) in [
        (None, "gives 2 SVIDs: name the one to take"),
        (
            Some("spiffe://acme.com/ns/payments/sa/payments"),
            "gives no SVID spiffe://acme.com/ns/payments/sa/payments",
        ),
    ] {
        let credential = credential::from_spiffe(Some(&socket), id).unwrap();
        let client = lab.client(&lab.http, credential);
        let refused = client.evaluate(&ask()).await.unwrap_err();
        assert!(format!("{refused}").contains(said), "{refused}");
    }
    assert_eq!(lab.issued().len(), 2, "no token asked without the one SVID");
    if std::env::var(credential::SPIFFE_ENDPOINT_SOCKET).is_err() {
        let refused = credential::from_spiffe(None, None).unwrap_err().to_string();
        assert!(refused.contains("SPIFFE_ENDPOINT_SOCKET"), "{refused}");
    }
    served.abort();
}

/// D31: a credential outside the built-ins implements [`Credential`] and goes through the client
/// as they do: one presents a JWT its platform hands it at the token endpoint the client gives it,
/// and its token is bound to its own key; one that gives a token bound to another key than its own
/// is refused before anything is sent.
#[tokio::test]
async fn a_credential_of_the_applications_own_implements_the_abstraction() {
    #[derive(Debug)]
    struct HandedJwt {
        key: Arc<ProofKey>,
        handed: AtomicUsize,
        /// Gives its own token, bound to `bound`, rather than exchanging the JWT.
        bound: Option<String>,
    }

    impl Credential for HandedJwt {
        fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>> {
            Box::pin(async { Ok(None) })
        }

        fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>> {
            Box::pin(async { Ok(Arc::clone(&self.key)) })
        }

        fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>> {
            Box::pin(async move {
                if let Some(bound) = &self.bound {
                    let value = access_token(&json!({ "aud": request.resource().to_string() }));
                    return Ok(Token::new(
                        value,
                        TokenType::Dpop,
                        crate::auth::now() + 600,
                        bound,
                    ));
                }
                let jti = format!("h{}", self.handed.fetch_add(1, Ordering::SeqCst) + 1);
                request
                    .endpoint()
                    .exchange_assertion(&issuer_jwt(BILLING, &jti))
                    .await
            })
        }
    }

    let lab = Lab::start("extension", ClientAuth::None).await;
    let key = Arc::new(ProofKey::generate().unwrap());
    let own = Arc::new(HandedJwt {
        key: Arc::clone(&key),
        handed: AtomicUsize::new(0),
        bound: None,
    });
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, Arc::clone(&own) as Arc<dyn Credential>);
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
    }
    assert_eq!(own.handed.load(Ordering::SeqCst), 2);
    let issued = lab.issued();
    assert_eq!(issued.len(), 2);
    for claims in &issued {
        assert_eq!(claims["sub"], BILLING);
        assert_eq!(claims["cnf"], json!({ "jkt": key.jkt() }));
    }
    for plane in [&lab.plane, &lab.grpc_plane] {
        let served = plane.lock().unwrap().served.clone();
        assert_eq!(served, [("DPoP".to_owned(), json!({ "jkt": key.jkt() }))]);
    }

    let astray = Arc::new(HandedJwt {
        key,
        handed: AtomicUsize::new(0),
        bound: Some("another-key".to_owned()),
    });
    let refused = refusal(
        lab.client(&lab.http, astray)
            .evaluate(&ask())
            .await
            .unwrap_err(),
    );
    assert_eq!(refused.code, Refusal::UNAUTHENTICATED);
    assert!(
        refused.message.contains("bound to another confirmation"),
        "{}",
        refused.message
    );
    assert_eq!(lab.plane.lock().unwrap().served.len(), 1, "nothing sent");
}

/// A certificate that chains to its source's CA through an intermediate is shown with it, the
/// intermediate read from its own file (`PERMGUARD_CREDENTIAL_CHAIN`): an mTLS listener that trusts
/// the root alone verifies it, and the token is bound to the certificate.
#[tokio::test]
async fn a_certificate_is_shown_with_its_chain() {
    let lab = Lab::start("chain", ClientAuth::Required).await;
    let intermediate = lab.ca.intermediate();
    let issued = intermediate.issue(&[], Some(ORDERS), &rcgen::PKCS_ECDSA_P256_SHA256, false);
    let (certificate, key, chain) = (
        lab.files.join("orders.pem"),
        lab.files.join("orders.key"),
        lab.files.join("chain.pem"),
    );
    std::fs::write(&certificate, &issued.pem).unwrap();
    write_private(&key, issued.key.as_bytes());
    std::fs::write(&chain, &intermediate.pem).unwrap();
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(
            &endpoint,
            credential::from_files(&certificate, &key, Some(chain.clone())).unwrap(),
        );
        assert!(
            client.evaluate(&ask()).await.unwrap().decision,
            "{endpoint}"
        );
    }
    let x5t = sha256_base64url(&issued.der);
    assert!(
        lab.issued()
            .iter()
            .all(|claims| claims["cnf"] == json!({ "x5t#S256": x5t }))
    );
    let without = lab.client(
        &lab.http,
        credential::from_files(&certificate, &key, None).unwrap(),
    );
    assert!(
        without.evaluate(&ask()).await.is_err(),
        "without its intermediate the listener refuses the certificate"
    );
}

/// A token is held under its binding, the certificate shown and its proof key's thumbprint: a
/// credential that rotates its proof key gets a new token bound to the new key, never one bound to
/// the key before.
#[tokio::test]
async fn a_rotated_proof_key_gets_a_new_token() {
    #[derive(Debug)]
    struct Rotating {
        key: Mutex<Arc<ProofKey>>,
        handed: AtomicUsize,
    }

    impl Credential for Rotating {
        fn certificate(&self) -> BoxFuture<'_, Result<Option<Arc<Certificate>>, Error>> {
            Box::pin(async { Ok(None) })
        }

        fn proof_key(&self) -> BoxFuture<'_, Result<Arc<ProofKey>, Error>> {
            Box::pin(async { Ok(Arc::clone(&self.key.lock().unwrap())) })
        }

        fn token<'a>(&'a self, request: &'a TokenRequest) -> BoxFuture<'a, Result<Token, Error>> {
            Box::pin(async move {
                let jti = format!("r{}", self.handed.fetch_add(1, Ordering::SeqCst) + 1);
                request
                    .endpoint()
                    .exchange_assertion(&issuer_jwt(BILLING, &jti))
                    .await
            })
        }
    }

    let lab = Lab::start("rotating-key", ClientAuth::None).await;
    let first = Arc::new(ProofKey::generate().unwrap());
    let rotating = Arc::new(Rotating {
        key: Mutex::new(Arc::clone(&first)),
        handed: AtomicUsize::new(0),
    });
    let client = lab.client(&lab.http, Arc::clone(&rotating) as Arc<dyn Credential>);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    assert_eq!(lab.issued().len(), 1, "held while the key is the same");
    let second = Arc::new(ProofKey::generate().unwrap());
    *rotating.key.lock().unwrap() = Arc::clone(&second);
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    let issued = lab.issued();
    assert_eq!(issued.len(), 2, "a new token for the new key");
    assert_eq!(issued[1]["cnf"], json!({ "jkt": second.jkt() }));
    let served = lab.plane.lock().unwrap().served.clone();
    assert_eq!(
        served,
        [
            ("DPoP".to_owned(), json!({ "jkt": first.jkt() })),
            ("DPoP".to_owned(), json!({ "jkt": first.jkt() })),
            ("DPoP".to_owned(), json!({ "jkt": second.jkt() })),
        ]
    );
}
