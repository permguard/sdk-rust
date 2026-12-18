// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The credentials, the tokens and DPoP against a Platform Plane, an Authority Plane and a Data
//! Plane that check what the specification says they check: the token endpoint binds a token as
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
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType, SignatureAlgorithm,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Status};

use crate::dpop::{ProofKey, sha256_base64url, thumbprint, token_hash};
use crate::proto;
use crate::{Action, Client, ClientOptions, Credentials, Entity, Error, EvaluateRequest, Refusal};

pub(crate) const DATA_PLANE: &str =
    "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
const ORDERS: &str = "permguard://acme.com/global/eu-west-1/application/orders";
const AUTHORITY: &str = "permguard://acme.com/global/eu-west-1/authority-plane";
const ISSUER: &str = "https://ap.acme.com:8443";
const ACCESS_KEY: &str = "pgak_AAAAAAAAAAAAAAAAAAAA";
const SECRET_KEY: &str = "pgsk_BBBBBBBBBBBBBBBBBBBB";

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

    fn issue(
        &self,
        dns: &[&str],
        uri: Option<&str>,
        algorithm: &'static SignatureAlgorithm,
        expired: bool,
    ) -> Issued {
        let mut params = CertificateParams::new(
            dns.iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        if let Some(uri) = uri {
            params
                .subject_alt_names
                .push(SanType::URI(uri.try_into().unwrap()));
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
    /// Every proof refused for its nonce.
    nonce_refusals: usize,
    /// Binds every token to a key, as under `regulated`.
    bound_only: bool,
    expires_in: u64,
    /// An `aud` other than the one asked.
    audience: Option<String>,
    issuer: Option<String>,
}

type Shared<T> = Arc<Mutex<T>>;

async fn platform(State(state): State<Shared<AuthorityState>>) -> Json<Value> {
    let url = state.lock().unwrap().url.clone();
    Json(json!({
        "version": 1,
        "platform": "permguard://acme.com/global/eu-west-1/platform-plane",
        "org": "acme.com",
        "partition": "global",
        "authority": { "identifier": AUTHORITY, "url": url, "issuer": ISSUER },
        "audit": { "identifier": "permguard://acme.com/global/eu-west-1/audit-plane", "peer": "https://a", "url": "https://a", "history": [] },
        "inventory": { "identifier": "permguard://acme.com/global/eu-west-1/inventory-plane", "peer": "https://i", "url": "https://i", "history": [] },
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

async fn token(
    State(state): State<Shared<AuthorityState>>,
    Extension(Peer(peer)): Extension<Peer>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut state = state.lock().unwrap();
    assert_eq!(form["grant_type"], "client_credentials");
    let (sub, certificate) = match headers.get("authorization") {
        Some(basic) => {
            let encoded = basic.to_str().unwrap().strip_prefix("Basic ").unwrap();
            let pair = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
            if pair != format!("{ACCESS_KEY}:{SECRET_KEY}") {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", None);
            }
            assert!(!form.contains_key("client_id"), "an access key is in Basic");
            (
                "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing".to_owned(),
                None,
            )
        }
        None => {
            let Some(peer) = peer else {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", None);
            };
            (form["client_id"].clone(), Some(peer))
        }
    };
    let cnf = match headers.get("dpop") {
        Some(proof) => {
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
                return oauth_error(StatusCode::BAD_REQUEST, "use_dpop_nonce", Some(&nonce));
            }
            json!({ "jkt": thumbprint(&header["jwk"]).unwrap() })
        }
        None if state.bound_only && certificate.is_none() => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_dpop_proof", None);
        }
        None => match certificate {
            Some(x5t) => json!({ "x5t#S256": x5t }),
            None => Value::Null,
        },
    };
    let mut claims = json!({
        "iss": state.issuer.clone().unwrap_or_else(|| ISSUER.to_owned()),
        "sub": sub,
        "aud": state.audience.clone().unwrap_or_else(|| form["resource"].clone()),
    });
    let token_type = if cnf.is_null() {
        "Bearer"
    } else {
        claims["cnf"] = cnf.clone();
        if cnf.get("jkt").is_some() {
            "DPoP"
        } else {
            "Bearer"
        }
    };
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
/// replica's nonce; an `x5t#S256` token with the certificate it names on the connection; a bearer
/// with no `cnf`. `Err` carries the nonce a refusal gives.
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
            assert!(dpop.is_none(), "a bearer comes with no proof");
            match cnf.get("x5t#S256") {
                Some(x5t) => assert_eq!(Some(x5t.as_str().unwrap()), peer),
                None => assert!(cnf.is_null()),
            }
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

    /// The attestation of `orders`, written to its files.
    fn attestation(&self, algorithm: &'static SignatureAlgorithm, expired: bool) -> Credentials {
        let issued = self.ca.issue(&[], Some(ORDERS), algorithm, expired);
        let (certificate, key) = (self.files.join("orders.pem"), self.files.join("orders.key"));
        std::fs::write(&certificate, &issued.pem).unwrap();
        write_private(&key, issued.key.as_bytes());
        Credentials::from_files(certificate, key)
    }

    fn access_key(&self) -> Credentials {
        let file = self.files.join("billing.key");
        write_private(
            &file,
            format!("access_key: {ACCESS_KEY}\nsecret_key: {SECRET_KEY}\n").as_bytes(),
        );
        Credentials::from_secret_key_file(file)
    }

    fn client(&self, endpoint: &str, credentials: Credentials) -> Client {
        Client::with_options(
            endpoint,
            ClientOptions::default()
                .with_ca_file(self.files.join("ca.pem"))
                .with_platform_endpoint(&self.authority_url)
                .with_resource(DATA_PLANE)
                .with_credentials(credentials),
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

/// A proof is signed with the attestation's key, of each kind a proof may use, and carries what
/// RFC 9449 asks: the method, the URL without its query, `iat`, a fresh `jti`, the token's `ath`
/// and the nonce once given; a key that is not the certificate's is refused before signing.
#[test]
fn a_proof_names_the_request_and_is_signed_with_the_attestation_key() {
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

/// `Credentials::from_env` takes the one credential the environment names: none, two, or a
/// certificate without its key is refused.
#[test]
fn the_environment_names_exactly_one_credential() {
    let lookup = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    let read = |pairs| Credentials::from_lookup(lookup(pairs));
    assert!(matches!(
        read(&[("PERMGUARD_SECRET_KEY_FILE", "/k")]).map(|c| c.0),
        Ok(crate::credentials::Credential::AccessKey(_))
    ));
    assert!(matches!(
        read(&[
            ("PERMGUARD_TLS_CERT_FILE", "/c"),
            ("PERMGUARD_TLS_KEY_FILE", "/k")
        ])
        .map(|c| c.0),
        Ok(crate::credentials::Credential::Certificate { .. })
    ));
    assert!(matches!(
        read(&[(
            "SPIFFE_ENDPOINT_SOCKET",
            "unix:///run/spire/sockets/agent.sock"
        )])
        .map(|c| c.0),
        Ok(crate::credentials::Credential::Spiffe(_))
    ));
    for refused in [
        &[][..],
        &[("PERMGUARD_TLS_CERT_FILE", "/c")][..],
        &[
            ("PERMGUARD_SECRET_KEY_FILE", "/k"),
            ("SPIFFE_ENDPOINT_SOCKET", "unix:///s"),
        ][..],
        &[("SPIFFE_ENDPOINT_SOCKET", "unix://relative")][..],
    ] {
        assert!(
            matches!(read(refused), Err(Error::Credential(_))),
            "{refused:?}"
        );
    }
}

/// SEC-017, SEC-004: toward an mTLS listener a certificate gets a token bound to it
/// (`cnf.x5t#S256`), sent as `Bearer` beside that certificate, over HTTP and gRPC; the token is
/// asked for the `resource` the caller named, with the certificate's identifier as `client_id`,
/// and held while it serves.
#[tokio::test]
async fn sec_017_a_certificate_gets_a_certificate_bound_token_toward_an_mtls_listener() {
    let lab = Lab::start("mtls", ClientAuth::Required).await;
    let credentials = lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, credentials.clone());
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
        let credentials = lab.attestation(algorithm, false);
        let client = lab.client(&lab.http, credentials.clone());
        assert!(client.evaluate(&ask()).await.unwrap().decision);
        assert!(client.evaluate(&ask()).await.unwrap().decision);
        let grpc = lab.client(&lab.grpc, credentials);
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
        lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false),
    );
    let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
    assert_eq!(refused.code, Refusal::USE_DPOP_NONCE);
    assert_eq!(lab.plane.lock().unwrap().nonce_refusals, 2);
}

/// SEC-004: an access key's token is a bearer toward a TLS listener, asked with the key file's
/// access key and secret in Basic; toward an mTLS listener the client asks no token and refuses,
/// `tls_client_certificate_required`: it has no certificate to show.
#[tokio::test]
async fn sec_004_an_access_key_is_a_bearer_on_tls_and_never_reaches_an_mtls_listener() {
    let lab = Lab::start("key-tls", ClientAuth::None).await;
    let client = lab.client(&lab.http, lab.access_key());
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    let served = lab.plane.lock().unwrap().served.clone();
    assert_eq!(served, [("Bearer".to_owned(), Value::Null)]);

    let lab = Lab::start("key-mtls", ClientAuth::Required).await;
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, lab.access_key());
        let refused = refusal(client.evaluate(&ask()).await.unwrap_err());
        assert_eq!(refused.code, Refusal::TLS_CLIENT_CERTIFICATE_REQUIRED);
    }
    assert!(
        lab.issued().is_empty(),
        "no token is asked for a listener it cannot reach"
    );
}

/// An Authority Plane that binds every token, as under `regulated`, refuses the access key's
/// bearer ask `invalid_dpop_proof`: the client binds a key of its own, asks once more, and sends
/// the token as `DPoP` with proofs of that key.
#[tokio::test]
async fn an_access_key_binds_a_key_when_the_authority_plane_requires_it() {
    let lab = Lab::start("bound", ClientAuth::None).await;
    lab.authority.lock().unwrap().bound_only = true;
    let client = lab.client(&lab.http, lab.access_key());
    assert!(client.evaluate(&ask()).await.unwrap().decision);
    let issued = lab.issued();
    assert_eq!(issued.len(), 1);
    assert!(issued[0]["cnf"].get("jkt").is_some());
    assert_eq!(lab.plane.lock().unwrap().served[0].0, "DPoP");
}

/// SEC-020: a certificate replaced on disk is the one the next call shows, on a new connection,
/// with a new token bound to it; while the files hold no certificate and its key, as halfway
/// through a replacement, the one held serves.
#[tokio::test]
async fn sec_020_a_rotated_certificate_gets_a_new_token_and_a_new_connection() {
    let lab = Lab::start("rotation", ClientAuth::Required).await;
    let client = lab.client(
        &lab.http,
        lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false),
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
    lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false);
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
        lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false),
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

/// A token that is not what was asked, for another Plane or from another issuer than the one the
/// Platform Plane publishes, is refused and never sent; so is any token asked with an expired
/// attestation, which asks none.
#[tokio::test]
async fn a_token_not_asked_for_is_refused_and_an_expired_attestation_asks_none() {
    let lab = Lab::start("checks", ClientAuth::Required).await;
    lab.authority.lock().unwrap().audience =
        Some("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02".to_owned());
    let client = lab.client(
        &lab.http,
        lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false),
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
        lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, true),
    );
    let issued = lab.issued().len();
    assert!(matches!(
        expired.evaluate(&ask()).await,
        Err(Error::Credential(why)) if why.contains("expired")
    ));
    assert_eq!(lab.issued().len(), issued);
}

/// A Data Plane of another partition than the Platform Plane's is refused before any token.
#[tokio::test]
async fn a_resource_outside_the_platforms_partition_is_refused() {
    let lab = Lab::start("partition", ClientAuth::Required).await;
    let client = Client::with_options(
        &lab.http,
        ClientOptions::default()
            .with_ca_file(lab.files.join("ca.pem"))
            .with_platform_endpoint(&lab.authority_url)
            .with_resource(
                "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/data-plane/dp",
            )
            .with_credentials(lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false)),
    )
    .unwrap();
    assert!(matches!(
        client.evaluate(&ask()).await.unwrap_err(),
        Error::InvalidOption(_)
    ));
    assert!(lab.issued().is_empty());
}

/// `resource` is a Data Plane's identifier, given by the caller: a reference, another kind or
/// another spelling is refused when the client is built; so is a credential without the Platform
/// Plane, or a given token bound to a key or for another Plane.
#[test]
fn the_resource_and_the_given_token_are_checked_when_the_client_is_built() {
    let build = |resource: &str, credentials: Credentials, platform: Option<&str>| {
        let mut options = ClientOptions::default()
            .with_resource(resource)
            .with_credentials(credentials);
        options.platform_endpoint = platform.map(str::to_owned);
        Client::with_options("https://dp.acme.com:7443", options)
    };
    let key = || Credentials::from_secret_key_file("/billing.key");
    for resource in [
        "permguard://acme.com/global/eu-west-1/control-plane/billing",
        "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/tenants/application",
        "permguard://ACME.com/global/eu-west-1/data-plane/billing-dp-01",
    ] {
        assert!(
            matches!(
                build(resource, key(), Some("https://p.acme.com")),
                Err(Error::InvalidOption(_))
            ),
            "{resource}"
        );
    }
    assert!(matches!(
        build(DATA_PLANE, key(), Some("http://p.acme.com")),
        Err(Error::InvalidOption(_))
    ));
    // A credential's tokens need the Data Plane they are for.
    assert!(matches!(
        Client::with_options(
            "https://dp.acme.com:7443",
            ClientOptions::default().with_credentials(key()),
        ),
        Err(Error::InvalidOption(_))
    ));
    let bound = access_token(&json!({ "aud": DATA_PLANE, "cnf": { "jkt": "x" } }));
    let elsewhere =
        access_token(&json!({ "aud": "permguard://acme.com/global/eu-west-1/data-plane/x" }));
    for token in [bound, elsewhere, "not.a-token".to_owned()] {
        assert!(matches!(
            build(DATA_PLANE, Credentials::from_token(token), None),
            Err(Error::Credential(_))
        ));
    }
    assert!(
        build(
            DATA_PLANE,
            Credentials::from_token(access_token(&json!({ "aud": DATA_PLANE }))),
            None
        )
        .is_ok()
    );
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

/// Attestation, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI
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
    let credentials = lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = Client::with_options(
            &endpoint,
            ClientOptions::default()
                .with_ca_file(lab.files.join("ca.pem"))
                .with_platform_endpoint(&lab.authority_url)
                .with_resource(DATA_PLANE)
                .with_credentials(credentials.clone())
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
    let expecting = |lab: &Lab, endpoint: &str, resource: &str, credentials: Credentials| {
        Client::with_options(
            endpoint,
            ClientOptions::default()
                .with_ca_file(lab.files.join("ca.pem"))
                .with_platform_endpoint(&lab.authority_url)
                .with_resource(resource)
                .with_credentials(credentials)
                .with_expect_identifier(),
        )
        .unwrap()
    };
    for client_auth in [ClientAuth::Required, ClientAuth::None] {
        let lab = Lab::start("expect", client_auth).await;
        let credentials = lab.attestation(&rcgen::PKCS_ECDSA_P256_SHA256, false);
        for endpoint in [lab.http.clone(), lab.grpc.clone()] {
            let client = expecting(&lab, &endpoint, DATA_PLANE, credentials.clone());
            assert!(
                client.evaluate(&ask()).await.unwrap().decision,
                "{endpoint}"
            );
        }
        let issued = lab.issued().len();
        for endpoint in [lab.http.clone(), lab.grpc.clone()] {
            let other = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02";
            let client = expecting(&lab, &endpoint, other, credentials.clone());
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
        let client = expecting(&lab, &endpoint, DATA_PLANE, lab.access_key());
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

/// The key is the identity (SEC-015): a secret key file or a private key that anybody but its
/// owner may read is refused, with the Permguard CLI's rule and words; so is one the path reaches
/// through a link, and one of another user. A file of root's its group may only read passes.
#[cfg(unix)]
#[test]
fn sec_015_a_secret_file_others_may_read_is_refused() {
    use crate::credentials::{read_secret, secret_file_refusal};
    use std::os::unix::fs::PermissionsExt as _;

    let files = directory("secret");
    let key = files.join("billing.key");
    write_private(&key, b"access_key: pgak_x\nsecret_key: pgsk_y\n");
    assert!(read_secret(&key, "the secret key file").is_ok());
    for mode in [0o640, 0o604, 0o644] {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        let refused = read_secret(&key, "the secret key file")
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("may be read by others than its owner: chmod 600 it"),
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

/// `req1-iam-community.md` SDKs ("Add a credential from files: an access key file, a certificate
/// and key, or the SPIFFE Workload API"; `SPIFFE_ENDPOINT_SOCKET`), as the five other SDKs test
/// theirs: a Workload API on a Unix socket gives two SVIDs. The one the client names is its
/// attestation, asked with the security header: its SPIFFE ID the `client_id`, the token bound to
/// its certificate toward an mTLS listener, which it shows over HTTP and gRPC. Without an id the
/// two are refused, naming the choice to make, and an id the socket does not give is refused too:
/// neither asks a token.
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

    let credentials = Credentials::from_spiffe(&socket, Some(CHECKOUT)).unwrap();
    for endpoint in [lab.http.clone(), lab.grpc.clone()] {
        let client = lab.client(&endpoint, credentials.clone());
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
        let credentials = Credentials::from_spiffe(&socket, id).unwrap();
        let client = lab.client(&lab.http, credentials);
        let refused = client.evaluate(&ask()).await.unwrap_err();
        assert!(format!("{refused}").contains(said), "{refused}");
    }
    assert_eq!(lab.issued().len(), 2, "no token asked without the one SVID");
    served.abort();
}
