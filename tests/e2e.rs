// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Against a real Permguard: `scripts/e2e-server.sh` starts it from the source `PERMGUARD_CONTRACT`
//! pins, its Data Plane listening in mTLS (`client_auth: credential`) or in TLS, and
//! `scripts/e2e-ledger.sh` serves a ledger `e2e/policies` that permits `User:alice` to `read`. The
//! client proves itself with the development `developer` certificate, which the Identity Source
//! `local` vouches for, asks its token at the Authority Plane the Platform Plane names, and sends it
//! as the listener's profile asks: `cnf.x5t#S256` beside the certificate on mTLS, `cnf.jkt` with a
//! DPoP proof on TLS. It expects the Data Plane's certificate, its credential, to name its
//! identifier. Run with `cargo test --test e2e -- --ignored`.
//!
//! | Variable       | What it names                                            |
//! | -------------- | -------------------------------------------------------- |
//! | `E2E_HTTP`     | The Data Plane over HTTPS, `https://localhost:<port>`     |
//! | `E2E_GRPC`     | The Data Plane over gRPC, `grpcs://localhost:<port>`      |
//! | `E2E_RESOURCE` | The Data Plane's identifier                               |
//! | `E2E_PLATFORM` | The Platform Plane's address                              |
//! | `E2E_TLS`      | The volume's `tls/` directory: `ca.pem`, `developer.pem`, `developer.key` |
//! | `E2E_LISTENER` | `mtls` or `tls`: how the Data Plane's listener authenticates its callers |

use std::sync::Arc;

use permguard::credential::{self, Credential};
use permguard::{Action, Client, ClientOptions, Entity, Error, EvaluateRequest, Evaluation};

fn variable(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} names what scripts/e2e-server.sh started"))
}

fn options() -> ClientOptions {
    let tls = variable("E2E_TLS");
    ClientOptions::default()
        .with_ca_file(format!("{tls}/ca.pem"))
        .with_platform_endpoint(variable("E2E_PLATFORM"))
}

/// A client of the Data Plane: with a credential, one that also expects the Data Plane's
/// certificate to name its identifier.
fn client(endpoint: &str, credential: Option<Arc<dyn Credential>>) -> Client {
    let mut options = options();
    if let Some(credential) = credential {
        options = options
            .with_resource(variable("E2E_RESOURCE"))
            .with_credential(credential)
            .with_expect_identifier();
    }
    Client::with_options(endpoint, options).unwrap()
}

fn developer() -> Arc<dyn Credential> {
    let tls = variable("E2E_TLS");
    credential::from_files(
        format!("{tls}/developer.pem"),
        format!("{tls}/developer.key"),
        None,
    )
    .expect("the developer's certificate and key are read")
}

fn ask(id: &str) -> EvaluateRequest {
    let mut request = EvaluateRequest::new("e2e", "policies");
    request.subject = Some(Entity::new("User", id));
    request.resource = Some(Entity::new("Document", "d"));
    request.action = Some(Action::new("read"));
    request
}

fn refusal_code(error: Error) -> String {
    match error {
        Error::Refusal(refusal) => refusal.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Over both transports, with the developer's certificate and the Data Plane's identifier
/// expected: a permit with its decision evidence, a deny, a batch, a refusal of an unknown ledger,
/// a signed response, and the discovery document.
#[tokio::test]
#[ignore = "needs the Permguard scripts/e2e-server.sh starts"]
async fn against_a_real_permguard() {
    for (name, endpoint) in [
        ("HTTP", variable("E2E_HTTP")),
        ("gRPC", variable("E2E_GRPC")),
    ] {
        let client = client(&endpoint, Some(developer()));

        let permit = client.evaluate(&ask("alice")).await.unwrap();
        assert!(permit.decision, "{name}: alice reads");
        let evidence = permit.context.and_then(|context| context.evidence);
        assert!(
            evidence.is_some_and(|evidence| !evidence.status.is_empty()),
            "{name}: the decision's evidence"
        );
        assert!(
            !client.evaluate(&ask("bob")).await.unwrap().decision,
            "{name}: bob reads"
        );

        let mut batch = ask("alice");
        batch.evaluations = ["alice", "bob"]
            .into_iter()
            .map(|id| Evaluation {
                subject: Some(Entity::new("User", id)),
                ..Evaluation::default()
            })
            .collect();
        let many = client.evaluate_many(&batch).await.unwrap();
        let decisions: Vec<bool> = many.evaluations.iter().map(|item| item.decision).collect();
        assert_eq!(decisions, [true, false], "{name}: the batch");

        let mut missing = ask("alice");
        missing.ledger = "nope".to_owned();
        let code = refusal_code(client.evaluate(&missing).await.unwrap_err());
        assert!(
            matches!(code.as_str(), "ledger_not_served" | "forbidden"),
            "{name}: an unknown ledger, {code}"
        );

        // The tenant beside the zone: `platform`, the zone's own, decides as when left out;
        // another tenant, an Account ID, holds no such zone, so the request is refused, never
        // decided.
        let mut named = ask("alice");
        named.tenant = Some("platform".to_owned());
        assert!(
            client.evaluate(&named).await.unwrap().decision,
            "{name}: alice reads, the tenant named"
        );
        let mut elsewhere = ask("alice");
        elsewhere.tenant = Some("1048293746102938".to_owned());
        let code = refusal_code(client.evaluate(&elsewhere).await.unwrap_err());
        assert!(
            matches!(code.as_str(), "ledger_not_served" | "forbidden"),
            "{name}: a zone of another tenant, {code}"
        );

        // A signed response is addressed to an authenticated caller: this one is.
        let mut signed = ask("alice");
        signed.request_nonce = Some("ZTJlLW5vbmNlLTE2LWJ5dGVz".to_owned());
        let answer = client.evaluate(&signed).await.unwrap();
        assert!(answer.attestation.is_some(), "{name}: a signed response");

        let configuration = client.get_configuration().await.unwrap();
        assert!(
            !configuration.version.is_empty()
                && configuration
                    .limits
                    .get("max_evaluations")
                    .copied()
                    .unwrap_or(0)
                    > 0,
            "{name}: the discovery document {configuration:?}"
        );
    }
}

/// Without a credential: an mTLS listener refuses a client with no certificate in the handshake;
/// a TLS one answers it only because the development configuration grants `decision.evaluate` to
/// whoever asks (`host.authz.public`), which a production configuration grants to nobody.
#[tokio::test]
#[ignore = "needs the Permguard scripts/e2e-server.sh starts"]
async fn without_a_credential() {
    let mtls = variable("E2E_LISTENER") == "mtls";
    for endpoint in [variable("E2E_HTTP"), variable("E2E_GRPC")] {
        let answer = client(&endpoint, None).evaluate(&ask("alice")).await;
        if mtls {
            assert_eq!(
                refusal_code(answer.unwrap_err()),
                "connect_failed",
                "{endpoint}"
            );
        } else {
            assert!(answer.unwrap().decision, "{endpoint}");
        }
    }
}

/// A client that expects another Data Plane than the one answering is refused in the handshake,
/// `identity_mismatch`, before any token is asked.
#[tokio::test]
#[ignore = "needs the Permguard scripts/e2e-server.sh starts"]
async fn another_data_plane_is_refused() {
    let resource = variable("E2E_RESOURCE");
    let other = format!("{}-other", resource);
    for endpoint in [variable("E2E_HTTP"), variable("E2E_GRPC")] {
        let client = Client::with_options(
            &endpoint,
            options()
                .with_resource(&other)
                .with_credential(developer())
                .with_expect_identifier(),
        )
        .unwrap();
        let code = refusal_code(client.evaluate(&ask("alice")).await.unwrap_err());
        assert_eq!(code, "identity_mismatch", "{endpoint}");
    }
}

/// A JWT of an issuer no `oidc` source of this Permguard names: toward an mTLS listener the client
/// refuses before anything is sent, it has no certificate to show; toward a TLS one the Authority
/// Plane refuses the client assertion, `invalid_client`, naming no source (SEC-063).
#[tokio::test]
#[ignore = "needs the Permguard scripts/e2e-server.sh starts"]
async fn a_jwt_of_an_unknown_issuer_is_refused() {
    use base64::Engine as _;
    let encode = |value: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
    };
    let directory = std::env::temp_dir().join(format!("permguard-e2e-jwt-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("e2e.jwt");
    let jwt = format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(serde_json::json!({ "alg": "ES256", "kid": "k1", "typ": "JWT" })),
        encode(serde_json::json!({
            "iss": "https://unknown-issuer.invalid", "aud": "permguard", "sub": "e2e",
            "jti": format!("e2e-{}", std::process::id()), "exp": 4_000_000_000_u64,
        }))
    );
    std::fs::write(&file, jwt).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let expected = if variable("E2E_LISTENER") == "mtls" {
        "tls_client_certificate_required"
    } else {
        "invalid_client"
    };
    for endpoint in [variable("E2E_HTTP"), variable("E2E_GRPC")] {
        let jwt = credential::from_jwt_file(&file).unwrap();
        let code = refusal_code(
            client(&endpoint, Some(jwt))
                .evaluate(&ask("alice"))
                .await
                .unwrap_err(),
        );
        assert_eq!(code, expected, "{endpoint}");
    }
    let _ = std::fs::remove_dir_all(&directory);
}
