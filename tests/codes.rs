// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The registry of stable codes, `tests/contracts/codes.json`, a copy of the one of the Permguard
//! `PERMGUARD_CONTRACT` names (`scripts/check-contract.sh` checks it): every code and class the
//! SDK refuses with is the registry's.

use permguard::Refusal;
use serde_json::Value;

#[test]
fn the_sdks_codes_are_the_registrys() {
    let path = format!("{}/tests/contracts/codes.json", env!("CARGO_MANIFEST_DIR"));
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let class_of = |code: &str| {
        registry["codes"]
            .as_object()
            .unwrap()
            .values()
            .find(|entry| entry["code"] == code)
            .map(|entry| entry["class"].as_str().map(str::to_owned))
    };
    for (code, class) in [
        (Refusal::TIMEOUT, Some(Refusal::UNAVAILABLE)),
        (Refusal::CONNECT_FAILED, Some(Refusal::UNAVAILABLE)),
        (
            Refusal::TLS_CLIENT_CERTIFICATE_REQUIRED,
            Some(Refusal::VALIDATION),
        ),
        (Refusal::IDENTITY_MISMATCH, Some(Refusal::CONFLICT)),
        (Refusal::INVALID_ARGUMENT, Some(Refusal::VALIDATION)),
        (Refusal::INVALID_SELECTOR, Some(Refusal::VALIDATION)),
        (Refusal::MALFORMED_RESPONSE, Some(Refusal::UNAVAILABLE)),
        (Refusal::HTTP_STATUS, None),
        (Refusal::UNAUTHENTICATED, None),
        (Refusal::USE_DPOP_NONCE, None),
        (Refusal::INVALID_DPOP_PROOF, None),
    ] {
        assert_eq!(
            class_of(code),
            Some(class.map(str::to_owned)),
            "{code} is not a code of the registry with that class"
        );
    }
}
