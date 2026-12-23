// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

use crate::proto;
use crate::{
    Action, Client, ClientOptions, Entity, Error, EvaluateRequest, Evaluation, EvaluationOptions,
    EvaluationsSemantic, credential,
};

#[derive(Clone, Default)]
struct HttpState {
    paths: Arc<Mutex<Vec<String>>>,
    body: Arc<Mutex<Option<Value>>>,
    tenant: Arc<Mutex<Option<String>>>,
}

#[tokio::test]
async fn http_uses_native_paths_and_preserves_empty_partition_inputs() {
    let state = HttpState::default();
    let router = Router::new()
        .route("/access/v1/evaluations", post(http_evaluate))
        .route(
            "/.well-known/permguard-pdp-v1-configuration",
            get(http_configuration),
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let client = Client::with_options(
        format!("http://{address}"),
        ClientOptions::default().with_header("x-tenant", "acme"),
    )
    .unwrap();
    let response = client.evaluate_many(&sample_request()).await.unwrap();
    let configuration = client.get_configuration().await.unwrap();

    assert!(response.decision);
    assert_eq!(response.request_id.as_deref(), Some("req-1"));
    assert_eq!(configuration.interface, "permguard.api.pdp.native.v1");
    assert_eq!(
        *state.paths.lock().unwrap(),
        [
            "/access/v1/evaluations",
            "/.well-known/permguard-pdp-v1-configuration"
        ]
    );
    assert_eq!(state.tenant.lock().unwrap().as_deref(), Some("acme"));
    assert_eq!(
        state.body.lock().unwrap().as_ref().unwrap()["evaluations"][0]["partition_inputs"],
        json!({})
    );
    assert_eq!(
        state.body.lock().unwrap().as_ref().unwrap()["options"]["evaluations_semantic"],
        "execute_all"
    );

    let mut refused = sample_request();
    refused.ledger = "refuse".to_owned();
    let Error::Refusal(refusal) = client.evaluate_many(&refused).await.unwrap_err() else {
        panic!("expected refusal");
    };
    assert_eq!(refusal.error_class, "validation");
    assert_eq!(refusal.code, "invalid_ledger");
    assert_eq!(refusal.http_status, Some(422));

    let mut conflict = sample_request();
    conflict.ledger = "conflict".to_owned();
    let Error::Refusal(refusal) = client.evaluate_many(&conflict).await.unwrap_err() else {
        panic!("expected conflict refusal");
    };
    assert_eq!(refusal.error_class, "conflict");
    assert_eq!(refusal.http_status, Some(409));

    // BUG-0281: a denial's code is kept, its class filled from the status.
    for (ledger, status, code, message) in [
        ("unauthenticated", 401, "unauthenticated", "no token"),
        ("forbidden", 403, "forbidden", "no grant"),
    ] {
        let mut denied = sample_request();
        denied.ledger = ledger.to_owned();
        let Error::Refusal(refusal) = client.evaluate_many(&denied).await.unwrap_err() else {
            panic!("expected a denial");
        };
        assert_eq!(
            (
                refusal.error_class.as_str(),
                refusal.code.as_str(),
                refusal.message.as_str(),
                refusal.http_status
            ),
            ("authorization", code, message, Some(status))
        );
    }

    let _ = shutdown_tx.send(());
    server.await.unwrap();
}

async fn http_evaluate(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    state
        .paths
        .lock()
        .unwrap()
        .push("/access/v1/evaluations".to_owned());
    let ledger = body["ledger"].as_str().unwrap_or_default().to_owned();
    let refuse = body["ledger"] == "refuse";
    let conflict = body["ledger"] == "conflict";
    *state.body.lock().unwrap() = Some(body);
    *state.tenant.lock().unwrap() = headers
        .get("x-tenant")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if refuse {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "class": "validation",
                "code": "invalid_ledger",
                "message": "bad ledger"
            })),
        );
    }
    if conflict {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "code": "ledger_conflict", "message": "ledger changed" })),
        );
    }
    // A denial carries no class on the wire (BUG-0281).
    if ledger == "unauthenticated" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "code": "unauthenticated", "message": "no token" })),
        );
    }
    if ledger == "forbidden" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "code": "forbidden", "message": "no grant" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "decision": true,
            "request_id": "req-1",
            "evaluations": [{ "decision": true, "request_id": "item-1" }]
        })),
    )
}

async fn http_configuration(State(state): State<HttpState>) -> Json<Value> {
    state
        .paths
        .lock()
        .unwrap()
        .push("/.well-known/permguard-pdp-v1-configuration".to_owned());
    Json(configuration_json())
}

#[tokio::test]
async fn grpc_uses_native_service_and_maps_refusal_metadata() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                proto::policy_decision_point_server::PolicyDecisionPointServer::new(TestPdp),
            )
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let client = Client::new(format!("grpc://{address}")).unwrap();
    let response = client.evaluate_many(&sample_request()).await.unwrap();
    let configuration = client.get_configuration().await.unwrap();
    assert!(response.decision);
    assert_eq!(response.request_id.as_deref(), Some("req-1"));
    assert_eq!(configuration.interface, "permguard.api.pdp.native.v1");

    let mut refused = sample_request();
    refused.ledger = "refuse".to_owned();
    let error = client.evaluate(&refused).await.unwrap_err();
    let Error::Refusal(refusal) = error else {
        panic!("expected refusal");
    };
    assert_eq!(refusal.error_class, "validation");
    assert_eq!(refusal.code, "invalid_ledger");
    assert_eq!(refusal.grpc_status, Some(tonic::Code::InvalidArgument));

    let mut conflict = sample_request();
    conflict.ledger = "conflict".to_owned();
    let Error::Refusal(refusal) = client.evaluate(&conflict).await.unwrap_err() else {
        panic!("expected conflict refusal");
    };
    assert_eq!(refusal.error_class, "conflict");
    assert_eq!(refusal.grpc_status, Some(tonic::Code::FailedPrecondition));

    let _ = shutdown_tx.send(());
    server.await.unwrap();
}

#[derive(Debug)]
struct TestPdp;

#[tonic::async_trait]
impl proto::policy_decision_point_server::PolicyDecisionPoint for TestPdp {
    async fn evaluate(
        &self,
        request: Request<proto::EvaluateRequest>,
    ) -> Result<Response<proto::EvaluateResponse>, Status> {
        respond(request.into_inner())
    }

    async fn evaluate_many(
        &self,
        request: Request<proto::EvaluateRequest>,
    ) -> Result<Response<proto::EvaluateResponse>, Status> {
        respond(request.into_inner())
    }

    async fn get_configuration(
        &self,
        _request: Request<proto::GetConfigurationRequest>,
    ) -> Result<Response<proto::GetConfigurationResponse>, Status> {
        Ok(Response::new(proto::GetConfigurationResponse {
            interface: "permguard.api.pdp.native.v1".to_owned(),
            pdp: "test".to_owned(),
            endpoints: Some(proto::Endpoints {
                evaluation: "/access/v1/evaluation".to_owned(),
                evaluations: "/access/v1/evaluations".to_owned(),
            }),
            capabilities: vec!["http".to_owned(), "grpc".to_owned()],
            store_scope: Some(proto::StoreScope {
                r#in: "request".to_owned(),
                zone: "zone".to_owned(),
                ledger: "ledger".to_owned(),
                profile: "profile".to_owned(),
            }),
            ..proto::GetConfigurationResponse::default()
        }))
    }
}

fn respond(request: proto::EvaluateRequest) -> Result<Response<proto::EvaluateResponse>, Status> {
    assert_eq!(
        request.evaluations_semantic,
        proto::EvaluationsSemantic::ExecuteAll as i32
    );
    assert!(request.evaluations[0].partition_inputs.is_some());
    if request.ledger == "refuse" {
        let mut status = Status::invalid_argument("bad ledger");
        status
            .metadata_mut()
            .insert("permguard-error-class", "validation".parse().unwrap());
        status
            .metadata_mut()
            .insert("permguard-error-code", "invalid_ledger".parse().unwrap());
        return Err(status);
    }
    if request.ledger == "conflict" {
        return Err(Status::failed_precondition("ledger changed"));
    }
    Ok(Response::new(proto::EvaluateResponse {
        decision: true,
        request_id: request.request_id,
        context: None,
        evaluations: Vec::new(),
        attestation: None,
    }))
}

fn sample_request() -> EvaluateRequest {
    let mut request = EvaluateRequest::new("acme", "main");
    request.profile = Some("default".to_owned());
    request.subject = Some(Entity::new("user", "amy"));
    request.resource = Some(Entity::new("document", "report"));
    request.action = Some(Action::new("read"));
    request.request_id = Some("req-1".to_owned());
    request.evaluations.push(Evaluation {
        request_id: Some("item-1".to_owned()),
        partition_inputs: Some(BTreeMap::new()),
        ..Evaluation::default()
    });
    request.options = Some(EvaluationOptions {
        evaluations_semantic: EvaluationsSemantic::ExecuteAll,
    });
    request
}

fn configuration_json() -> Value {
    json!({
        "interface": "permguard.api.pdp.native.v1",
        "pdp": "test",
        "endpoints": {
            "evaluation": "/access/v1/evaluation",
            "evaluations": "/access/v1/evaluations"
        },
        "capabilities": ["http", "grpc"],
        "store_scope": {
            "in": "request",
            "zone": "zone",
            "ledger": "ledger",
            "profile": "profile"
        }
    })
}

/// BUG-0311: an IPv6 literal endpoint reaches its listener over HTTP and gRPC.
#[tokio::test]
async fn an_ipv6_literal_endpoint_reaches_its_listener() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        eprintln!("no IPv6 loopback here: skipped");
        return;
    };
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/access/v1/evaluation", post(http_evaluate))
        .with_state(HttpState::default());
    let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = Client::new(format!("http://[::1]:{}", address.port())).unwrap();
    assert!(client.evaluate(&sample_request()).await.unwrap().decision);
    http.abort();

    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let grpc = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                proto::policy_decision_point_server::PolicyDecisionPointServer::new(TestPdp),
            )
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    let client = Client::new(format!("grpc://[::1]:{}", address.port())).unwrap();
    assert!(client.evaluate(&sample_request()).await.unwrap().decision);
    grpc.abort();
}

/// A PDP that answers with the token it was sent.
#[derive(Debug, Default)]
struct TokenPdp(Arc<Mutex<Option<String>>>);

#[tonic::async_trait]
impl proto::policy_decision_point_server::PolicyDecisionPoint for TokenPdp {
    async fn evaluate(
        &self,
        request: Request<proto::EvaluateRequest>,
    ) -> Result<Response<proto::EvaluateResponse>, Status> {
        *self.0.lock().unwrap() = request
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        respond(request.into_inner())
    }

    async fn evaluate_many(
        &self,
        request: Request<proto::EvaluateRequest>,
    ) -> Result<Response<proto::EvaluateResponse>, Status> {
        respond(request.into_inner())
    }

    async fn get_configuration(
        &self,
        request: Request<proto::GetConfigurationRequest>,
    ) -> Result<Response<proto::GetConfigurationResponse>, Status> {
        TestPdp.get_configuration(request).await
    }
}

/// BUG-0275: `grpcs://` is TLS: a PDP whose certificate chains to the CA the options name is
/// reached, and a token given with its key travels to it under the `DPoP` scheme; without a CA the
/// system's authorities are used, so a private CA is refused at the handshake rather than never
/// attempted. A credential is never a static header, and never crosses a plaintext endpoint.
#[tokio::test]
async fn grpcs_completes_a_tls_handshake_and_carries_the_given_token() {
    use tonic::transport::{Identity, ServerTlsConfig};

    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let identity = Identity::from_pem(cert.pem(), signing_key.serialize_pem());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let token = Arc::new(Mutex::new(None));
    let pdp = TokenPdp(Arc::clone(&token));
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(ServerTlsConfig::new().identity(identity))
            .unwrap()
            .add_service(proto::policy_decision_point_server::PolicyDecisionPointServer::new(pdp))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let endpoint = format!("grpcs://localhost:{}", address.port());
    let key = || credential::ProofKey::from_pem(signing_key.serialize_pem().as_bytes()).unwrap();
    let given = crate::auth_tests::access_token(&json!({
        "aud": crate::auth_tests::DATA_PLANE,
        "exp": crate::auth::now() + 600,
        "cnf": { "jkt": key().jkt() },
    }));
    let ca_file = crate::auth_tests::directory("grpcs").join("ca.pem");
    std::fs::write(&ca_file, cert.pem()).unwrap();
    let client = Client::with_options(
        &endpoint,
        ClientOptions::default()
            .with_ca_file(&ca_file)
            .with_resource(crate::auth_tests::DATA_PLANE)
            .with_credential(credential::from_token(given.clone(), key()).unwrap()),
    )
    .unwrap();
    assert!(client.evaluate(&sample_request()).await.unwrap().decision);
    assert_eq!(token.lock().unwrap().clone(), Some(format!("DPoP {given}")));

    // The system's authorities do not hold the private CA: refused at the handshake.
    let refused = Client::new(&endpoint)
        .unwrap()
        .evaluate(&sample_request())
        .await
        .unwrap_err();
    assert!(
        !refused.to_string().contains("without TLS enabled"),
        "{refused}"
    );
    // A credential is never a static header, and never crosses a plaintext endpoint.
    for header in ["authorization", "DPoP"] {
        assert!(matches!(
            Client::with_options(
                &endpoint,
                ClientOptions::default().with_header(header, "Bearer t1"),
            ),
            Err(Error::InvalidOption(_))
        ));
    }
    assert!(matches!(
        Client::with_options(
            format!("grpc://localhost:{}", address.port()),
            ClientOptions::default()
                .with_resource(crate::auth_tests::DATA_PLANE)
                .with_credential(credential::from_token(given, key()).unwrap()),
        ),
        Err(Error::InvalidOption(_))
    ));
    server.abort();
    let _ = std::fs::remove_dir_all(ca_file.parent().unwrap());
}

/// BUG-0306, BUG-0307: 2^53 crosses gRPC, as the server takes it; an integer past it is the
/// `Error::Refusal` the server answers over HTTP, class `validation`, code `value_unrepresentable`.
/// The tenant beside the zone goes on both transports as written, and is left out when absent.
#[test]
fn the_tenant_beside_the_zone_is_sent_on_both_transports() {
    const TENANT: &str = "0198f2aa-0000-7000-8000-000000000077";
    let mut named = sample_request();
    named.tenant = Some(TENANT.to_owned());
    assert_eq!(
        serde_json::to_value(&named).unwrap()["tenant"],
        json!(TENANT)
    );
    assert_eq!(
        crate::mapper::request_to_proto(&named).unwrap().tenant,
        TENANT
    );
    let left = sample_request();
    assert!(serde_json::to_value(&left).unwrap().get("tenant").is_none());
    assert_eq!(crate::mapper::request_to_proto(&left).unwrap().tenant, "");
}

#[test]
fn grpc_values_follow_the_servers_rule() {
    let ask = |value: serde_json::Value| {
        let mut request = sample_request();
        request.context = Some(json!({ "n": value }).as_object().unwrap().clone());
        crate::mapper::request_to_proto(&request)
    };
    for value in [
        json!(9_007_199_254_740_992_u64),
        json!(-9_007_199_254_740_992_i64),
        json!(0.5),
    ] {
        assert!(ask(value.clone()).is_ok(), "{value}");
    }
    for value in [
        json!(9_007_199_254_740_993_u64),
        json!(-9_007_199_254_740_993_i64),
        json!(u64::MAX),
    ] {
        let Err(Error::Refusal(refusal)) = ask(value.clone()) else {
            panic!("{value}: expected a refusal");
        };
        assert_eq!(
            (refusal.error_class.as_str(), refusal.code.as_str()),
            ("validation", "value_unrepresentable"),
            "{value}"
        );
    }
}

#[tokio::test]
async fn a_timeout_and_an_unreachable_plane_are_the_same_refusal_on_both_transports() {
    // BUG-0284: a client-side failure is `unavailable` with one code, whatever the scheme.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held = silent.local_addr().unwrap().port();
    let gone = {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        closed.local_addr().unwrap().port()
    };
    for scheme in ["http", "grpc"] {
        for (port, code) in [
            (held, crate::Refusal::TIMEOUT),
            (gone, crate::Refusal::CONNECT_FAILED),
        ] {
            let client = Client::with_options(
                format!("{scheme}://127.0.0.1:{port}"),
                ClientOptions::default().with_timeout(std::time::Duration::from_millis(500)),
            )
            .unwrap();
            let started = std::time::Instant::now();
            let error = client.evaluate(&sample_request()).await.unwrap_err();
            let Error::Refusal(refusal) = error else {
                panic!("{scheme}:{code}: not a refusal: {error:?}");
            };
            assert_eq!(
                (scheme, refusal.error_class.as_str(), refusal.code.as_str()),
                (scheme, crate::Refusal::UNAVAILABLE, code),
                "{refusal:?}"
            );
            assert!(started.elapsed() < std::time::Duration::from_secs(3));
        }
    }
    drop(silent);
}

/// A loopback listener that hands every connection it accepts to `serve`, for the rest of the test.
fn misbehaving(serve: fn(std::net::TcpStream)) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for connection in listener.incoming().flatten() {
            std::thread::spawn(move || serve(connection));
        }
    });
    port
}

/// Reads what the client sends first, answers `answer` and closes.
fn answer_and_close(mut connection: std::net::TcpStream, answer: &[u8]) {
    use std::io::{Read, Write};
    let _ = connection.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = connection.read(&mut [0; 4096]);
    let _ = connection.write_all(answer);
}

#[tokio::test]
async fn a_peer_that_closes_or_speaks_no_tls_is_the_same_refusal_on_both_transports() {
    // BUG-0284: a peer that accepts and closes, cuts its answer short, or speaks plaintext to a
    // TLS call never answers: the same refusal as a data plane that cannot be reached, on both
    // transports.
    let closing = misbehaving(drop);
    let plaintext = misbehaving(|connection| {
        answer_and_close(
            connection,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    });
    let cut = misbehaving(|connection| {
        answer_and_close(
            connection,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"deci",
        );
    });
    for endpoint in [
        format!("http://127.0.0.1:{closing}"),
        format!("grpc://127.0.0.1:{closing}"),
        format!("https://127.0.0.1:{plaintext}"),
        format!("grpcs://127.0.0.1:{plaintext}"),
        format!("http://127.0.0.1:{cut}"),
    ] {
        let client = Client::with_options(
            endpoint.clone(),
            ClientOptions::default().with_timeout(std::time::Duration::from_secs(5)),
        )
        .unwrap();
        let error = client.evaluate(&sample_request()).await.unwrap_err();
        let Error::Refusal(refusal) = error else {
            panic!("{endpoint}: not a refusal: {error:?}");
        };
        assert_eq!(
            (
                endpoint.as_str(),
                refusal.error_class.as_str(),
                refusal.code.as_str()
            ),
            (
                endpoint.as_str(),
                crate::Refusal::UNAVAILABLE,
                crate::Refusal::CONNECT_FAILED
            ),
            "{refusal:?}"
        );
    }
}

/// An answer that does not read as the contract's is `malformed_response`, class `unavailable`,
/// as in every Permguard SDK.
#[tokio::test]
async fn an_answer_that_does_not_read_is_a_malformed_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new().route(
        "/access/v1/evaluation",
        post(|| async { "not the contract's answer" }),
    );
    let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = Client::new(format!("http://127.0.0.1:{}", address.port())).unwrap();
    let Error::Refusal(refusal) = client.evaluate(&sample_request()).await.unwrap_err() else {
        panic!("a malformed answer is a refusal");
    };
    assert_eq!(
        (refusal.error_class.as_str(), refusal.code.as_str()),
        (
            crate::Refusal::UNAVAILABLE,
            crate::Refusal::MALFORMED_RESPONSE
        )
    );
    http.abort();
}

/// An HTTP endpoint may name the path a gateway serves the Data Plane under: every call goes
/// below it, its trailing `/` left out. A gRPC endpoint names no path.
#[tokio::test]
async fn an_http_endpoint_path_is_where_its_calls_go() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = HttpState::default();
    let router = Router::new()
        .route("/billing/access/v1/evaluation", post(http_evaluate))
        .with_state(state.clone());
    let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = Client::new(format!("http://127.0.0.1:{}/billing/", address.port())).unwrap();
    assert!(client.evaluate(&sample_request()).await.unwrap().decision);
    http.abort();
    assert!(matches!(
        Client::new("grpc://127.0.0.1:7443/billing"),
        Err(Error::InvalidEndpoint(_))
    ));
    assert!(matches!(
        Client::new("https://127.0.0.1:7443/billing?x=1"),
        Err(Error::InvalidEndpoint(_))
    ));
}
