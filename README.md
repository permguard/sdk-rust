<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Permguard Rust SDK

[![crates.io](https://img.shields.io/crates/v/permguard)](https://crates.io/crates/permguard)
[![docs.rs](https://img.shields.io/docsrs/permguard)](https://docs.rs/permguard)
[![ci](https://github.com/permguard/sdk-rust/actions/workflows/sdk-rust-ci.yml/badge.svg)](https://github.com/permguard/sdk-rust/actions/workflows/sdk-rust-ci.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-rust/main/assets/readme/hero.png?v=2" alt="Permguard SDK for Rust. Ask Permguard, from Rust: the official Rust client of the Permguard Policy Decision Point, Rust 1.85 or newer, over HTTP or gRPC, Apache-2.0. Beside it, a Rust window creates a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
</p>

<p align="center">
  <a href="https://github.com/permguard/permguard"><b>Permguard</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#develop"><b>Develop</b></a>
</p>

**The official Rust client of the Permguard Policy Decision Point.**

Before your code acts, it asks Permguard whether a subject may perform an action on a resource, and Permguard answers from the policies of a ledger.
This crate is how Rust code asks: one async client for the native, stateless PDP interface `permguard.api.pdp.native.v1`, over HTTP/JSON or gRPC, with the same request and the same answer on both.

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-rust/main/assets/readme/flow.png?v=2" alt="How a decision is asked. Your Rust code asks before it acts: who, User alice; does what, read; on what, Document budget-2026. The Permguard Rust SDK, one client with evaluate and evaluate_many, sends it as JSON to an http or https endpoint or over gRPC to a grpc or grpcs endpoint. The Permguard data plane, the PDP of the native v1 interface, decides with the policies of the ledger main-ledger in the zone acme, under the profile gateway, on Cedar, Rego or Dogwood. The answer is a permit, a deny, which is a normal answer, or an Error::Refusal with its class and code." width="820">
</p>

<p align="center"><sub>Your code asks, the SDK carries the question, the data plane decides with the ledger's policies.</sub></p>

## Install

The crate needs Rust 1.85 or newer, and nothing else to build: its gRPC bindings are part of the crate, so no `protoc` is needed.
Its client is async and runs on Tokio, so an application adds both:

```console
cargo add permguard
cargo add tokio --features macros,rt-multi-thread
```

It needs a Permguard data plane to ask: by default it listens on port `7443`, for HTTP and gRPC alike.
See the [Permguard repository](https://github.com/permguard/permguard) to run one.

## Quick start

```rust
use permguard::{Action, Client, Entity, Error, EvaluateRequest};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // grpc:// or grpcs:// speaks gRPC; http:// or https:// speaks JSON.
    let client = Client::new("grpc://localhost:7443")?;

    let mut request = EvaluateRequest::new("acme", "main-ledger");
    request.subject = Some(Entity::new("User", "alice"));
    request.resource = Some(Entity::new("Document", "budget-2026"));
    request.action = Some(Action::new("read"));
    request.request_id = Some("example-1".to_owned());

    match client.evaluate(&request).await {
        Ok(response) => println!("{}", if response.decision { "PERMIT" } else { "DENY" }),
        Err(Error::Refusal(refusal)) => eprintln!(
            "refused: class={} code={} message={}",
            refusal.error_class, refusal.code, refusal.message
        ),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
```

The same program is in [examples/main.rs](examples/main.rs): `cargo run --example main -- grpc://localhost:7443`.

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Field                                | What it says                                                            |
| ------------------------------------ | ----------------------------------------------------------------------- |
| `EvaluateRequest::new(zone, ledger)` | the ledger whose policies decide, in its zone                           |
| `profile`                            | the profile of the ledger's manifest that selects the partitions to run |
| `subject`                            | who asks: a type and an id, with optional `properties`                  |
| `resource`                           | what is acted on: a type and an id, with optional `properties`          |
| `action`                             | what is done: a name, with optional `properties`                        |
| `context`                            | any other fact the policies read                                        |
| `partition_inputs`                   | runtime data for the partitions of the profile, see below               |
| `request_id`                         | your id for the call, given back in the answer                          |
| `request_nonce`                      | asks for a signed response, see below                                   |

### The answer

A deny is not an error: it is a successful response whose `decision` is `false`.
Validation, authorization, availability and server failures are `Error::Refusal`, with their stable `error_class` and `code`, and the HTTP or gRPC status they came with.
A data plane that does not answer in time is class `unavailable` and code `timeout` (`Refusal::TIMEOUT`), one that cannot be reached class `unavailable` and code `unreachable` (`Refusal::UNREACHABLE`), the same on HTTP and gRPC.
Cannot be reached means it never answered: a refused, reset or closed connection, an answer cut short, a name that does not resolve, or a TLS handshake that fails.
Every other `Error` variant says the endpoint, an option or the transport failed before Permguard answered.

Each decision's `context.evidence` says how the plane recorded it: its `mode`, its `status` and, once recorded, its `record_id` and `position`.
A request that sets `request_nonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `attestation`: the plane signs only for an authenticated caller, and refuses with `unauthenticated` rather than answer unsigned.
A set nonce is sent as it is on both transports, even an empty one, which the plane refuses rather than take for none; so are an empty `profile` and an empty evaluation `request_id`.

## Partition inputs

Runtime data is addressed to the partition name the ledger's profile declares.
The data is a `serde_json::Value`, so the `json!` macro below needs `serde_json` in your own dependencies, as Tokio does: `cargo add serde_json`.

```rust
use permguard::PartitionInput;
use serde_json::json;

request.partition_inputs.insert(
    "cedar".to_owned(),
    PartitionInput::new(
        "permguard.cedar.entities.v1",
        json!([{
            "uid": { "type": "Team", "id": "engineering" },
            "attrs": { "active": true },
            "parents": [],
        }]),
    ),
);
```

The key is a partition name from the selected profile.
The input type asserts the partition's input contract; it does not select a policy runtime.

## Many evaluations at once

Set the defaults on the request, list the `evaluations`, and call `evaluate_many`:

```rust
use permguard::{Evaluation, EvaluationOptions, EvaluationsSemantic};

let mut request = EvaluateRequest::new("acme", "main-ledger");
request.subject = Some(Entity::new("User", "alice"));
for name in ["read", "update"] {
    request.evaluations.push(Evaluation {
        resource: Some(Entity::new("Document", "budget-2026")),
        action: Some(Action::new(name)),
        request_id: Some(name.to_owned()),
        ..Evaluation::default()
    });
}
request.options = Some(EvaluationOptions {
    evaluations_semantic: EvaluationsSemantic::ExecuteAll,
});

let response = client.evaluate_many(&request).await?;
for result in &response.evaluations {
    println!("{:?}: {}", result.request_id, result.decision);
}
```

An evaluation whose `partition_inputs` is `None` inherits the request's.
`Some` of an empty map replaces them with no inputs.

## Endpoints and options

| Endpoint   | Transport                                      |
| ---------- | ---------------------------------------------- |
| `http://`  | JSON over HTTP                                 |
| `https://` | JSON over HTTPS                                |
| `grpc://`  | `permguard.data.v1.PolicyDecisionPoint`        |
| `grpcs://` | `permguard.data.v1.PolicyDecisionPoint` on TLS |

```rust
use std::time::Duration;
use permguard::ClientOptions;

let client = Client::with_options(
    "https://pdp.example.com",
    ClientOptions::default()
        .with_timeout(Duration::from_secs(5))
        .with_header("authorization", format!("Bearer {token}")),
)?;

let configuration = client.get_configuration().await?;
```

| Option             | Sets                                                                             |
| ------------------ | -------------------------------------------------------------------------------- |
| `with_timeout`     | the timeout of every call                                                        |
| `with_header`      | a static header, also sent as gRPC metadata                                      |
| `with_http_client` | a preconfigured `reqwest::Client` for HTTP                                       |
| `with_grpc_tls`    | the TLS of a `grpcs://` endpoint: a private CA, a server name, a client identity |

A `grpcs://` endpoint verifies the data plane's certificate against the webpki roots unless `with_grpc_tls` names a CA:

```rust
use permguard::{Certificate, ClientOptions, ClientTlsConfig};

let client = Client::with_options(
    "grpcs://pdp.example.com:7443",
    ClientOptions::default().with_grpc_tls(
        ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(std::fs::read("ca.pem")?))
            .domain_name("pdp.example.com"),
    ),
)?;
```

An endpoint's host may be a name, an IPv4 address, or an IPv6 address in brackets: `grpc://[::1]:7443`.

`get_configuration` reads the data plane's discovery document.
The client is cheap to clone and reuses its HTTP pool or gRPC channel: create it once and share it.

## Credentials

In production a data plane admits a call only with an access token of its cluster's Authority Plane, issued to a service account whose scopes include `decision.evaluate` on that data plane.
Obtain one with the account's access key and secret key, then send it on every call as `authorization: Bearer <token>`, with the header option above.

```sh
curl -s -u "$PERMGUARD_ACCESS_KEY:$PERMGUARD_SECRET_KEY" \
  -d grant_type=client_credentials \
  https://permguard.example:8443/authority/v1/token | jq -r .access_token
```

A token lasts an hour unless asked shorter: obtain another before it expires.
The development configurations Permguard ships grant `decision.evaluate` to everybody, so the quick start needs no token.
See the [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane) for service accounts, their scopes and keys.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the `pdp.proto` of Permguard `v0.1.34`, the tag [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names: CI fails when the copy in `proto/` differs from it, and runs the tests against a data plane of that release over HTTP and gRPC.
It covers the decision interface: a request may ask for a signed response with `request_nonce`, and the answer carries the plane's `attestation` and each decision's `context.evidence`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

## Develop

```console
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --locked
cargo package --locked
```

The gRPC bindings in `src/generated/` are generated from `proto/pdp.proto`; after changing it, regenerate them, which needs `protoc`:

```console
PERMGUARD_REGENERATE_PROTO=1 cargo build
```

`proto/pdp.proto` is the canonical contract of the Permguard release `PERMGUARD_CONTRACT` names; `bash scripts/check-contract.sh proto/pdp.proto` checks it.
`bash scripts/e2e-server.sh` starts that release with a ledger the end-to-end tests ask (`E2E_HTTP=http://127.0.0.1:7443 E2E_GRPC=grpc://127.0.0.1:7443 cargo test --test e2e -- --ignored`); `E2E_PORT_OFFSET` moves its ports when another server holds them.

The published crate includes `LICENSE`, `NOTICE.md`, `THIRD_PARTY_NOTICES.md` and `TRADEMARKS.md`.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Rust and the Rust logo are trademarks of the Rust Foundation, shown only to name the language this SDK is for.
