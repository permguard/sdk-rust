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
It proves itself with a credential, a certificate, a SPIFFE SVID, a JWT of an issuer, a token given with its key or one of your own, and gets and renews its own tokens; it also reads and writes Permguard IDs, their prefixes, references and selectors.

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
The quick start asks a development data plane, which answers anyone; [Credential](#credential) proves the client to any other.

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
Given a data plane's identifier after the endpoint, it proves itself with the credential the environment names.

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
That profile is the ledger's, from its manifest: it is not the resource profile `profile/native` of [Identifiers and selectors](#identifiers-and-selectors).
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Field                                | What it says                                                            |
| ------------------------------------ | ----------------------------------------------------------------------- |
| `EvaluateRequest::new(zone, ledger)` | the ledger whose policies decide, in its zone                           |
| `tenant`                             | the tenant the zone belongs to; `platform` when `None`                  |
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
A data plane that does not answer in time is class `unavailable` and code `timeout` (`Refusal::TIMEOUT`), one that cannot be reached class `unavailable` and code `connect_failed` (`Refusal::CONNECT_FAILED`), the same on HTTP and gRPC.
Cannot be reached means it never answered: a refused, reset or closed connection, an answer cut short, a name that does not resolve, or a TLS handshake that fails.
Every code is one of Permguard's stable codes.
`Error::Credential` says a credential could not be read or used, and every other `Error` variant says the endpoint, an option or the transport failed before Permguard answered.

Each decision's `context.evidence` says how the plane recorded it: its `mode`, its `status` and, once recorded, its `record_id` and `position`.
A request that sets `request_nonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `attestation`: the plane signs only for a caller with a credential, and refuses with `unauthenticated` rather than answer unsigned.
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
use permguard::{ClientOptions, credential};

let client = Client::with_options(
    "grpcs://dp-01.billing.acme.internal:7443",
    ClientOptions::default()
        .with_resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
        .with_credential(credential::from_env()?)
        .with_ca_file("/etc/acme/ca.pem")
        .with_timeout(Duration::from_secs(5)),
)?;

let configuration = client.get_configuration().await?;
```

| Option                   | Sets                                                                                                                   |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `with_resource`          | the data plane's identifier, the destination of every token; required with a credential, never taken from the server   |
| `with_credential`        | the one credential the client proves itself with, see Credential                                                       |
| `with_platform_endpoint` | the Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                               |
| `with_ca_file`           | a PEM file of the authorities every server is checked against, read when the client is built; the system's otherwise   |
| `with_expect_identifier` | the data plane's certificate must name `resource` as its one URI SAN, else `identity_mismatch` before anything is sent |
| `with_timeout`           | the timeout of every call, five seconds by default                                                                     |
| `with_header`            | a static header, also sent as gRPC metadata; never `authorization` or `dpop`                                           |

An endpoint's host may be a name, an IPv4 address, or an IPv6 address in brackets: `grpc://[::1]:7443`.
An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.

`with_ca_file` refuses, with `InvalidOption` when the client is built, a file holding a certificate that does not read or an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of a credential's CA.

`get_configuration` reads the data plane's discovery document.
The client is cheap to clone and reuses its HTTP pool or gRPC channel: create it once and share it.

## Credential

A data plane admits a call with an access token of its partition's Authority Plane, for that data plane alone, whose permissions include `decision.evaluate` on the zone asked.
The client gets that token itself, with its credential, and renews it when a third of its lifetime is left:

```rust
use permguard::{Client, ClientOptions, credential};

let client = Client::with_options(
    "grpcs://dp-01.billing.acme.internal:7443",
    ClientOptions::default()
        .with_resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
        .with_credential(credential::from_env()?),
)?;
```

A credential is a `credential::Credential`, an open abstraction the client asks three questions:

| Question         | Answer                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------ |
| `certificate()`  | the certificate to show on every TLS handshake, with its key and chain, read each time; none for a JWT |
| `proof_key()`    | the key DPoP proofs are signed with: the certificate's own, or a key of the credential                 |
| `token(request)` | a token for `request.resource()`, bound as `request.binding()` asks                                    |

Four are built in, each named by what it is:

| Credential  | Environment                                                                                 | In code                                                                                 |
| ----------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Certificate | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`, and `PERMGUARD_CREDENTIAL_CHAIN`   | `credential::from_files(cert, key, chain)`                                              |
| SPIFFE      | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, and `PERMGUARD_CREDENTIAL_SPIFFE_ID`                  | `credential::from_spiffe(socket, spiffe_id)`                                            |
| JWT         | `PERMGUARD_CREDENTIAL_JWT_FILE`: one JWT of an `oidc` Identity Source, read for every token | `credential::from_jwt_file(path)`, `from_jwt_provider(provider)`                        |
| Token       | none: a token given by the caller with the key it is bound to, never renewed                | `credential::from_token(token, key)`, `from_token_with_certificate(token, certificate)` |

`credential::from_env` takes the one credential the environment names, and refuses none or more than one, naming the variables; these are the variables a Host and the Permguard CLI read for theirs.
`PERMGUARD_CREDENTIAL_CHAIN` names the intermediates when the certificate chains to its source's CA through them, and `PERMGUARD_CREDENTIAL_SPIFFE_ID` the SVID to take when the Workload API gives more than one.
`SPIFFE_ENDPOINT_SOCKET` alone is no credential: `credential::from_spiffe(None, …)` reads the Workload API's address there once the code has chosen an SVID, and `from_env` never does.
A JWT's provider is a function of the application that gives one JWT each time a token is asked, `credential::from_jwt_provider(|| async { … })`.
A private key and a JWT file are read only as the Permguard CLI reads its own: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A token given comes with what its one `cnf` names, `credential::ProofKey::from_pem(key)` for a `DPoP` token's `jkt`, `credential::Certificate::from_pem(chain, key)` for a certificate-bound one's `x5t#S256`; any other, or one that is no access token (`typ` `at+jwt`) with its `exp` and its `aud`, a string or an array of one, is refused when the credential is made.
It is sent only to its own `aud`, refused `usage` toward another, and until it expires, refused `unauthenticated` after.
A credential that exchanges itself for a token also needs `PERMGUARD_PLATFORM_ENDPOINT`, the Platform Plane's address: there the client reads the Authority Plane's address and issuer, and reads them again every five minutes; a token given needs none.
Of the Platform Plane's document the SDK checks what the specification asks a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and `issuer`; it ignores every other member.
It holds the Authority Plane it read first: a later document that names another is another installation, never followed, and nothing is sent toward it; a new address or issuer of the one held applies at once.
Before it asks a token, the SDK refuses with `usage` a `resource` outside the Authority Plane's org and partition, so no credential is ever shown to another installation.

`with_resource` names the data plane's identifier, the token's `resource`: the client never takes it from what the server says, and trusts the server by its DNS name.
Where a decision must be proved to come from that data plane, `with_expect_identifier` also asks every connection's server certificate to name that identifier as its one URI SAN, as a data plane's credential does: any other server is refused in the handshake, `identity_mismatch`, before a token is asked or a request sent.
A credential is sent only over `https://` or `grpcs://`.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`): a connection is what its listener's profile, its certificate and its DPoP nonce belong to.

How a token is asked and travels depends on the data plane's listener, which the client learns from its TLS handshake:

| Credential                       | At the token endpoint                                                   | Listener in TLS                                          | Listener in mTLS                                |
| -------------------------------- | ----------------------------------------------------------------------- | -------------------------------------------------------- | ----------------------------------------------- |
| Certificate, SVID                | `tls_client_auth`, the certificate shown, `client_id` when it names one | a token bound to its key (`cnf.jkt`), with a DPoP proof  | a token bound to it (`cnf.x5t#S256`), beside it |
| JWT                              | `private_key_jwt`, the JWT a client assertion with a DPoP proof         | a token bound to the credential's key, with a DPoP proof | refused: `tls_client_certificate_required`      |
| Token given with its key         | none                                                                    | itself, with proofs of its key                           | refused: `tls_client_certificate_required`      |
| Token given with its certificate | none                                                                    | refused, `usage`: it reaches mTLS listeners only         | itself, beside its certificate                  |

A certificate's `client_id` is the Permguard ID its one `permguard://` URI SAN names, and an SVID's its SPIFFE ID.
A certificate an external PKI names by its own names alone, DNS names or a URI of its own, carries no Permguard ID: it is sent without a `client_id`, and its Identity Source's mapping rules name it at the Authority Plane.
A certificate naming two Permguard IDs is refused when the credential is made: a credential proves one.

Every token is bound to a key: none is sent without `cnf`, and the client checks every token its credential gives is bound as it asked before it sends it.
A certificate or an SVID is always offered on the wire.
A certificate, its key and its chain are read when the credential is made, so a missing or wrong file is refused then, and again when they change; an SVID once half its validity has passed: a new certificate gets a new token and a new connection.
While what is read holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.
A JWT is spent at the token endpoint: its file is read again, or its provider asked again, for every token, and its tokens are bound to an EC P-256 key the credential makes once, in memory.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, in [tests/vectors](tests/vectors): an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.
No token is asked with an expired certificate, refused `usage`, and none outlives it.
While the Authority Plane cannot answer, a refusal of class `unavailable`, the token held serves until it ends; any other failure to get a new one, such as `invalid_client` for an identity suspended, drops it.
A credential misconfigured when it is made is an `Error::Credential` naming what to fix; a call the client refuses before anything is sent is an `Error::Refusal` with its code, `usage`, `tls_client_certificate_required` or `unauthenticated`, as in every Permguard SDK.

### A credential of your own

A workload proved some other way, by an Authority Plane of another product or by the platform it runs on, implements `Credential` in its own crate: nothing in the SDK changes.
It may reuse the token endpoint the client gives it, `request.endpoint()`, which exchanges a certificate (`exchange_certificate`) or a JWT (`exchange_assertion`) at the Authority Plane the Platform Plane names, or answer a token of its own.
This one is a workload whose platform hands it a JWT of an `oidc` source over a local endpoint:

```rust
use std::sync::Arc;

use permguard::Error;
use permguard::credential::{BoxFuture, Certificate, Credential, ProofKey, Token, TokenRequest};

/// A JWT the platform hands this workload, exchanged at the Authority Plane for a token bound to a
/// key it makes once.
#[derive(Debug)]
struct HandedJwt {
    url: String,
    key: Arc<ProofKey>,
}

impl HandedJwt {
    fn new(url: &str) -> Result<Self, Error> {
        Ok(Self { url: url.to_owned(), key: Arc::new(ProofKey::generate()?) })
    }

    /// The JWT the platform hands at `self.url` now: its own call, with its own client.
    async fn handed(&self) -> Result<String, Error> {
        let jwt = reqwest::get(&self.url).await?.error_for_status()?.text().await?;
        Ok(jwt.trim().to_owned())
    }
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
            // A JWT is spent at the token endpoint: one asked of the platform for each token.
            let jwt = self.handed().await?;
            request.endpoint().exchange_assertion(&jwt).await
        })
    }
}

let client = Client::with_options(
    "https://dp-01.billing.acme.internal:7443",
    ClientOptions::default()
        .with_resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
        .with_credential(Arc::new(HandedJwt::new("http://127.0.0.1:8080/jwt")?)),
)?;
```

`with_credential` takes it as it takes a built-in; with no certificate to show, it reaches TLS listeners only, as a built-in JWT does.

## Identifiers and selectors

A Permguard ID is `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`: the tenant is `platform` or an Account ID, 16 decimal digits, and a name is a UUID v7 or a chosen name.

```rust
use permguard::{Kind, Name, ObjectKind, PermguardId, PermguardIdPrefix, Reference, Selector, Tenant};

let billing: PermguardId = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing".parse()?;
let ledger = Reference::ledger_of(&billing, Tenant::Platform, "delivery", "release-pipeline", Some("main"))?;
// permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main

let data = PermguardId::instance(billing.scope(), Tenant::Platform, Kind::DataPlane, &Name::parse("billing-dp-01")?)?;
// permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01, spiffe://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
assert_eq!(PermguardId::from_spiffe(&data.to_spiffe())?, data);

let people = PermguardIdPrefix::for_pool_objects(billing.scope(), Tenant::Platform, &Name::parse("default")?, ObjectKind::Identity);
// permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/
let control_planes = PermguardIdPrefix::for_instances(billing.scope(), Tenant::Platform, Kind::ControlPlane)?;
// permguard://acme.com/global/eu-west-1/platform/control-plane/
assert!(control_planes.covers(&billing));
let selector: Selector = "plane/data/tenant/platform/profile/native/*".parse()?;
```

`PermguardId`, `PermguardIdPrefix`, `Reference`, `Name`, `Resource` and `Selector` read and write Permguard's canonical form only: any other spelling is refused, `invalid_argument`, or `invalid_selector` for a selector, never normalised.
A refused text is a `ParseError` whose `reason()` says why, with the token Permguard's crate `permguard-id` names it by; it converts into a `Refusal` of class `validation`.
`PermguardId::singleton`, `instance`, `identity_pool` and `pool_object` build an identifier from typed parts and refuse what the parser refuses; `to_spiffe` and `from_spiffe` map it to its SPIFFE ID and back.
`PermguardIdPrefix::for_scope`, `for_tenant`, `for_instances`, `for_pool` and `for_pool_objects` build a prefix from the same typed parts, so a prefix is never written by hand; `for_instances` refuses a singleton's kind, below which nothing lies, `covers_nothing`, and a kind only `platform` has under an Account ID, `platform_kind`.
A prefix's `region`, `tenant`, `kind`, `pool` and `object_kind` are `None` where it stops before them.
`Reference::tenant_of`, `zone_of` and `ledger_of` build a reference from its Plane's identifier and a typed tenant, and refuse what the parser refuses, a ledger on a Data Plane among them.
Each part reads back as given, or is refused: a zone `delivery/ledgers/main` or a ledger `main@v1` is refused `catalog_name`, never read as a zone and a ledger, or a ledger and a ref.
Every kind and object kind of the grammar is read, Enterprise's included; Community serves the object kinds `identity`, `workload`, `application` and `identity-source`.
The client never makes a name: the server that creates a resource does.
A zone or a ledger of a control or data plane is always under the resource profile `profile/native`: another profile, none, or `profile/*` is refused.
They follow Permguard's shared vectors, in [tests/vectors](tests/vectors).

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `proto/`, its shared vectors of identifiers, selectors and DPoP proofs, in `tests/vectors/`, and its registry of stable codes, in `tests/contracts/`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane, built from its source, over HTTP and gRPC, on TLS and mutual TLS.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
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

`proto/pdp.proto`, `tests/vectors/` and `tests/contracts/` are copies of the contracts of the Permguard commit `PERMGUARD_CONTRACT` names; `bash scripts/check-contract.sh` checks them.

The end-to-end tests ask a Permguard all-in-one built from that commit: `E2E_SOURCE` names its checkout, and `E2E_BIN` the directory holding the `permguard-all-in-one` and `permguard` built there.
`bash scripts/e2e-server.sh mtls <directory>` runs it in the foreground with its development configuration, its data plane in mTLS (`tls` for TLS); `E2E_PORT_OFFSET` moves its ports when another server holds them.
`bash scripts/e2e-ledger.sh <directory>` then publishes the ledger the tests ask and prints the variables they read: export them and run `cargo test --test e2e -- --ignored`.

The published crate includes `LICENSE`, `NOTICE.md`, `THIRD_PARTY_NOTICES.md` and `TRADEMARKS.md`.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Rust and the Rust logo are trademarks of the Rust Foundation, shown only to name the language this SDK is for.
