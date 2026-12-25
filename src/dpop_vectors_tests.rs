// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The DPoP vectors of Permguard's contracts, `tests/vectors/dpop.json`, a copy of the one of the
//! commit `PERMGUARD_CONTRACT` names (`scripts/check-contract.sh` checks it), run whole: the keys
//! load as the client's proof keys with their RFC 7638 thumbprints, every thumbprint, `ath` and
//! `htu` is computed exactly, and for every proof the client builds the proof of the same key,
//! request, token, `jti`, `iat` and nonce. An accepted proof's header and claims are the
//! vector's, and its signature verifies with the key's public JWK; an Ed25519 proof is the
//! vector's to the byte. A proof of an algorithm the client does not offer, `RS256`, is never
//! produced: its key signs `PS256`. A refused proof differs from the client's at the member its
//! check names, where the client decides that member; `htu.compare` is the Planes' comparison,
//! which the client never makes.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::rsa::{KeyPairComponents, PublicKeyComponents};
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use serde_json::{Value, json};

use super::{ProofKey, Signer, point_jwk, thumbprint, token_hash};

fn vectors() -> Value {
    let path = format!("{}/tests/vectors/dpop.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn bytes(jwk: &Value, name: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(
            jwk[name]
                .as_str()
                .unwrap_or_else(|| panic!("{name} in {jwk}")),
        )
        .unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// The algorithms the client signs, one for each key type: an RSA key signs `PS256`.
const OFFERED: [&str; 4] = ["ES256", "ES384", "EdDSA", "PS256"];

/// The vector key `entry` as the client's proof key, signing its type's algorithm: its public
/// JWK is the one the client writes from the key pair, never the vector's.
fn proof_key(entry: &Value) -> ProofKey {
    let private = &entry["private_jwk"];
    let (alg, signer, jwk): (&'static str, Signer, Value) = match text(&private["kty"]) {
        "EC" => {
            let (algorithm, size, name) = match text(&private["crv"]) {
                "P-256" => (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, 32, "ES256"),
                "P-384" => (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, 48, "ES384"),
                other => panic!("no curve {other}"),
            };
            let point = [vec![4], bytes(private, "x"), bytes(private, "y")].concat();
            let pair = EcdsaKeyPair::from_private_key_and_public_key(
                algorithm,
                &bytes(private, "d"),
                &point,
                &SystemRandom::new(),
            )
            .unwrap();
            let jwk = point_jwk(pair.public_key().as_ref(), text(&private["crv"]), size);
            (name, Signer::Ecdsa(pair), jwk)
        }
        "OKP" => {
            let pair = Ed25519KeyPair::from_seed_and_public_key(
                &bytes(private, "d"),
                &bytes(private, "x"),
            )
            .unwrap();
            let jwk = json!({
                "kty": "OKP", "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            });
            ("EdDSA", Signer::Ed25519(pair), jwk)
        }
        "RSA" => {
            let pair = RsaKeyPair::from_components(&KeyPairComponents {
                public_key: PublicKeyComponents {
                    n: bytes(private, "n"),
                    e: bytes(private, "e"),
                },
                d: bytes(private, "d"),
                p: bytes(private, "p"),
                q: bytes(private, "q"),
                dP: bytes(private, "dp"),
                dQ: bytes(private, "dq"),
                qInv: bytes(private, "qi"),
            })
            .unwrap();
            let public = PublicKeyComponents::<Vec<u8>>::from(pair.public());
            let jwk = json!({
                "kty": "RSA",
                "n": URL_SAFE_NO_PAD.encode(&public.n),
                "e": URL_SAFE_NO_PAD.encode(&public.e),
            });
            ("PS256", Signer::Rsa(pair), jwk)
        }
        other => panic!("no key type {other}"),
    };
    let jkt = thumbprint(&jwk).unwrap();
    ProofKey {
        alg,
        signer,
        jwk,
        jkt,
    }
}

/// `proof`'s header and claims, its signature verified with `public`, the vector key's public
/// JWK, under `alg`.
fn verified(proof: &str, public: &Value) -> (Value, Value) {
    let parts: Vec<&str> = proof.split('.').collect();
    assert_eq!(parts.len(), 3, "{proof}");
    let decode = |part: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    let (header, claims) = (decode(parts[0]), decode(parts[1]));
    let input = format!("{}.{}", parts[0], parts[1]);
    let signed = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let point = || [vec![4], bytes(public, "x"), bytes(public, "y")].concat();
    let rsa = |padding: &'static signature::RsaParameters| {
        signature::RsaPublicKeyComponents {
            n: bytes(public, "n"),
            e: bytes(public, "e"),
        }
        .verify(padding, input.as_bytes(), &signed)
    };
    let verified = match text(&header["alg"]) {
        "ES256" => signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point())
            .verify(input.as_bytes(), &signed),
        "ES384" => signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point())
            .verify(input.as_bytes(), &signed),
        "EdDSA" => signature::UnparsedPublicKey::new(&signature::ED25519, bytes(public, "x"))
            .verify(input.as_bytes(), &signed),
        "PS256" => rsa(&signature::RSA_PSS_2048_8192_SHA256),
        "RS256" => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
        other => panic!("no verifier for {other}"),
    };
    verified.unwrap_or_else(|_| panic!("the proof verifies with its key: {proof}"));
    (header, claims)
}

/// The URL the client calls for `path` at `public_url`: a gRPC method over `grpcs://`, the token
/// endpoint at the Authority Plane's address, any other path at the Data Plane's HTTPS endpoint.
fn url_of(public_url: &str, path: &str) -> String {
    if path.starts_with("/permguard.") {
        let endpoint = public_url.replacen("https://", "grpcs://", 1);
        crate::client::call_url(endpoint.trim_end_matches('/'), path).unwrap()
    } else if path == "/authority/v1/token" {
        crate::endpoint::token_url(&crate::endpoint::https_base("the vector", public_url).unwrap())
    } else {
        crate::client::call_url(public_url, path).unwrap()
    }
}

#[test]
fn dpop_vectors_keys_load_as_proof_keys_with_their_thumbprints() {
    let vectors = vectors();
    assert_eq!(vectors["version"], 1);
    let mut algorithms = BTreeMap::new();
    for entry in vectors["keys"].as_array().unwrap() {
        assert_eq!(entry["test_key"], true);
        let key = proof_key(entry);
        assert_eq!(key.alg, text(&entry["alg"]), "{}", entry["name"]);
        assert_eq!(key.jwk, entry["public_jwk"], "{}", entry["name"]);
        assert_eq!(key.jkt(), text(&entry["thumbprint"]), "{}", entry["name"]);
        *algorithms.entry(key.alg).or_insert(0) += 1;
    }
    assert_eq!(
        algorithms,
        BTreeMap::from([("ES256", 1), ("ES384", 1), ("EdDSA", 1), ("PS256", 1)])
    );
}

#[test]
fn dpop_vectors_thumbprints_ath_and_htu_are_computed_exactly() {
    let vectors = vectors();
    let thumbprints = vectors["thumbprints"].as_array().unwrap();
    assert_eq!(thumbprints.len(), 7);
    for entry in thumbprints {
        assert_eq!(
            thumbprint(&entry["jwk"]).as_deref(),
            entry["thumbprint"].as_str(),
            "{}",
            entry["name"]
        );
    }
    let hashes = vectors["ath"].as_array().unwrap();
    assert_eq!(hashes.len(), 3);
    for entry in hashes {
        assert_eq!(
            token_hash(text(&entry["access_token"])),
            text(&entry["ath"])
        );
    }
    let urls = vectors["htu"]["url_of"].as_array().unwrap();
    assert_eq!(urls.len(), 5);
    for entry in urls {
        assert_eq!(
            url_of(text(&entry["public_url"]), text(&entry["path"])),
            text(&entry["htu"]),
            "{entry}"
        );
    }
}

/// The member of a proof a refusal's check names, as the client writes it; `None` for a check
/// the builder does not decide (the clock's `iat`, the replica's `jti` cache).
fn checked<'a>(check: &str, header: &'a Value, claims: &'a Value) -> Option<&'a Value> {
    match check {
        "htm" | "htu" | "ath" | "jti" | "nonce" => Some(&claims[check]),
        "typ" | "alg" | "jwk" => Some(&header[check]),
        "nonce_type" => Some(&claims["nonce"]),
        "private_key" => Some(&header["jwk"]),
        _ => None,
    }
}

#[test]
fn dpop_vectors_proofs_are_the_ones_the_client_builds() {
    let vectors = vectors();
    let keys: BTreeMap<&str, &Value> = vectors["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (text(&entry["name"]), entry))
        .collect();
    let now = vectors["now"].as_u64().unwrap();
    let nonce = text(&vectors["nonce"]);
    let (mut accepted, mut refused, mut asserted, mut bytes_equal) = (0, 0, 0, 0);
    let mut by_algorithm: BTreeMap<String, usize> = BTreeMap::new();
    let mut not_produced: BTreeMap<String, usize> = BTreeMap::new();
    for vector in vectors["proofs"].as_array().unwrap() {
        let name = text(&vector["name"]);
        let entry = keys[text(&vector["key"])];
        let public = &entry["public_jwk"];
        let alg = text(&vector["header"]["alg"]);
        let key = proof_key(entry);
        let request = &vector["request"];
        let url = url_of(text(&vector["public_url"]), text(&vector["path"]));
        assert_eq!(url, text(&request["url"]), "{name}");
        let token = vector["access_token"].as_str();
        assert_eq!(
            token.is_some(),
            vector["plane"] == "data-plane",
            "{name}: a token with a Data Plane's request only"
        );
        let claims = &vector["claims"];
        let jti = claims["jti"].as_str().unwrap_or("a-jti-of-the-client");
        let iat = claims["iat"].as_u64().unwrap_or(now);
        let built = key
            .proof_with_jti(jti, text(&request["method"]), &url, token, Some(nonce), iat)
            .unwrap();
        let (header, written) = verified(&built, public);
        assert_eq!(header["typ"], "dpop+jwt", "{name}");
        assert_eq!(header["jwk"], *public, "{name}");
        assert_eq!(
            thumbprint(&header["jwk"]).as_deref(),
            entry["thumbprint"].as_str()
        );
        assert_eq!(written["htm"], request["method"], "{name}");
        assert_eq!(written["htu"], request["url"], "{name}");
        assert_eq!(written["nonce"], nonce, "{name}");
        assert_eq!(
            written.get("ath").and_then(Value::as_str),
            token.map(token_hash).as_deref(),
            "{name}"
        );
        let outcome = &vector["outcomes"][0];
        let listed = vectors["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .any(|listed| listed == alg);
        if listed && !OFFERED.contains(&alg) {
            // An algorithm the client does not offer: given the vector's key, it signs its own,
            // `PS256` for this RSA key, never the vector's, and the rest of the proof is the same.
            assert_eq!((alg, key.alg), ("RS256", "PS256"), "{name}");
            assert_eq!(header["alg"], "PS256", "{name}");
            let mut theirs = vector["header"].clone();
            theirs["alg"] = "PS256".into();
            assert_eq!(header, theirs, "{name}");
            assert_eq!(written, *claims, "{name}");
            assert_ne!(built, text(&vector["proof"]), "{name}");
            // The vector's own proof verifies with the key: it is the Planes' to accept.
            assert_eq!(verified(text(&vector["proof"]), public).0, vector["header"]);
            *not_produced.entry(alg.to_owned()).or_insert(0) += 1;
            continue;
        }
        if outcome["accepted"] == true {
            accepted += 1;
            *by_algorithm.entry(alg.to_owned()).or_insert(0) += 1;
            assert_eq!(outcome["jkt"], entry["thumbprint"], "{name}");
            if let Some(jkt) = vector["jkt"].as_str() {
                assert_eq!(jkt, key.jkt(), "{name}");
            }
            assert_eq!(header, vector["header"], "{name}");
            // The vector's own proof verifies with the key too, and decodes to its header.
            assert_eq!(verified(text(&vector["proof"]), public).0, vector["header"]);
            if written["htu"] == claims["htu"] {
                assert_eq!(written, *claims, "{name}");
                if alg == "EdDSA" {
                    assert_eq!(built, text(&vector["proof"]), "{name}: the same bytes");
                    bytes_equal += 1;
                }
            } else {
                // A client that sent the query, the fragment or another case: the client sends the
                // URL it calls, which the Planes compare the same.
                let mut sent = claims.clone();
                sent["htu"] = request["url"].clone();
                assert_eq!(written, sent, "{name}");
            }
            // A replay: the client's next proof of the same request carries a new `jti`.
            if vector["outcomes"].as_array().unwrap().len() > 1 {
                let again = key
                    .proof(text(&request["method"]), &url, token, Some(nonce), iat)
                    .unwrap();
                let next = key
                    .proof(text(&request["method"]), &url, token, Some(nonce), iat)
                    .unwrap();
                assert_ne!(
                    verified(&again, public).1["jti"],
                    verified(&next, public).1["jti"]
                );
                assert_eq!(vector["outcomes"][1]["check"], "jti_replayed");
                asserted += 1;
            }
        } else {
            refused += 1;
            let check = text(&outcome["check"]);
            if check == "signature" {
                // Signed with another key type's algorithm, or altered after signing: the client's
                // proof is signed under its key's algorithm and verifies.
                assert_ne!(vector["header"]["alg"], "none");
                assert_eq!(header["alg"], key.alg, "{name}");
                asserted += 1;
            } else if check == "jkt" {
                // Proved with another key than the token's: the client proves the key it holds.
                assert_ne!(vector["jkt"], entry["thumbprint"], "{name}");
                assert_eq!(key.jkt(), text(&entry["thumbprint"]));
                asserted += 1;
            } else if let Some(member) = checked(check, &header, &written) {
                let theirs = checked(check, &vector["header"], claims);
                assert_ne!(
                    Some(member),
                    theirs,
                    "{name}: the client writes {check} otherwise"
                );
                assert!(!member.is_null(), "{name}: the client writes {check}");
                if check == "private_key" {
                    assert!(member.get("d").is_none());
                }
                if check == "nonce_type" {
                    assert!(member.is_string());
                }
                asserted += 1;
            } else if check == "iat" && !claims["iat"].is_u64() {
                // An `iat` that is not a number: the client writes the time as one.
                assert!(written["iat"].is_u64(), "{name}");
                asserted += 1;
            } else {
                // An `iat` outside the window: the client's clock decides it, not the builder.
                assert_eq!(check, "iat", "{name}");
            }
        }
    }
    assert_eq!((accepted, refused), (10, 27));
    assert_eq!(bytes_equal, 2);
    // The replay, and every refusal but the two of an `iat` outside the window.
    assert_eq!(asserted, 1 + 25);
    assert_eq!(
        by_algorithm,
        BTreeMap::from([
            ("EdDSA".to_owned(), 2),
            ("ES256".to_owned(), 6),
            ("ES384".to_owned(), 1),
            ("PS256".to_owned(), 1),
        ])
    );
    assert_eq!(not_produced, BTreeMap::from([("RS256".to_owned(), 1)]));
}
