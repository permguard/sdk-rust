// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `cargo run --example main -- <endpoint> [<data plane identifier>]`: with an identifier, the
//! client proves itself with the credential the environment names and asks its own tokens for that
//! Data Plane; without one, it asks a development Data Plane that answers anyone.

use permguard::{Action, Client, ClientOptions, Entity, EvaluateRequest, credential};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let endpoint = args
        .next()
        .or_else(|| std::env::var("PERMGUARD_PDP_URL").ok())
        .unwrap_or_else(|| "grpc://localhost:7443".to_owned());
    let client = match args.next() {
        // PERMGUARD_PLATFORM_ENDPOINT, and one credential: PERMGUARD_CREDENTIAL_CERT with
        // PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, or
        // PERMGUARD_CREDENTIAL_JWT_FILE.
        Some(resource) => Client::with_options(
            endpoint,
            ClientOptions::default()
                .with_resource(resource)
                .with_credential(credential::from_env()?),
        )?,
        None => Client::new(endpoint)?,
    };

    let mut request = EvaluateRequest::new("acme", "main-ledger");
    request.subject = Some(Entity::new("User", "alice"));
    request.resource = Some(Entity::new("Document", "budget-2026"));
    request.action = Some(Action::new("read"));
    request.request_id = Some("example-1".to_owned());

    let response = client.evaluate(&request).await?;
    println!("{}", if response.decision { "PERMIT" } else { "DENY" });
    Ok(())
}
