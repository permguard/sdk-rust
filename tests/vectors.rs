// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The shared vectors of Permguard's contracts, `tests/vectors/identifiers.json` and
//! `tests/vectors/selectors.json`, copies of the release `PERMGUARD_CONTRACT` names
//! (`scripts/check-contract.sh` checks them): every accepted text reads as its parts and writes
//! back unchanged, every refused one is refused with its code, a text of one form is refused as
//! the others, and prefixes and selectors cover exactly what the vectors say.

use permguard::{Identifier, Kind, Naming, Prefix, Reference, Resource, Selector};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn text(entry: &Value) -> &str {
    entry["text"].as_str().unwrap()
}

/// A part of a vector: a string, or `None` for JSON null.
fn part(entry: &Value, name: &str) -> Option<String> {
    entry[name].as_str().map(str::to_owned)
}

#[test]
fn sec_048_identifiers_prefixes_and_references_follow_the_shared_vectors() {
    let vectors = vectors("identifiers.json");
    assert_eq!(vectors["max_bytes"], permguard::MAX_BYTES);
    for kind in vectors["kinds"].as_array().unwrap() {
        let identifier = format!(
            "permguard://acme.com/global/eu-west-1/{}",
            kind["kind"].as_str().unwrap()
        );
        let naming = match kind["naming"].as_str().unwrap() {
            "always" => Naming::Always,
            "never" => Naming::Never,
            _ => Naming::Successor,
        };
        let read = Identifier::parse(&identifier).map(|identifier| identifier.kind());
        match read {
            Ok(read) => {
                assert_eq!(read.naming(), naming, "{identifier}");
                assert_eq!(read.port(), kind["port"].as_u64().map(|port| port as u16));
            }
            Err(_) => assert_eq!(naming, Naming::Always, "{identifier}: a name is needed"),
        }
    }

    for entry in vectors["identifiers"]["accepted"].as_array().unwrap() {
        let identifier = Identifier::parse(text(entry))
            .unwrap_or_else(|error| panic!("{}: {error}", text(entry)));
        assert_eq!(identifier.to_string(), text(entry));
        assert_eq!(identifier.org(), entry["org"]);
        assert_eq!(identifier.partition().to_string(), entry["partition"]);
        assert_eq!(identifier.region(), entry["region"]);
        assert_eq!(identifier.kind().as_str(), entry["kind"]);
        assert_eq!(
            identifier.tenant().map(ToString::to_string),
            part(entry, "tenant")
        );
        assert_eq!(
            identifier
                .principal()
                .map(|principal| principal.as_str().to_owned()),
            part(entry, "principal")
        );
        assert_eq!(identifier.name().map(str::to_owned), part(entry, "name"));
        assert!(Prefix::parse(text(entry)).is_err() && Reference::parse(text(entry)).is_err());
    }
    for entry in vectors["identifiers"]["refused"].as_array().unwrap() {
        let refused = Identifier::parse(text(entry)).expect_err(text(entry));
        assert_eq!(
            refused.code,
            entry["code"].as_str().unwrap(),
            "{}",
            text(entry)
        );
    }

    for entry in vectors["prefixes"]["accepted"].as_array().unwrap() {
        let prefix =
            Prefix::parse(text(entry)).unwrap_or_else(|error| panic!("{}: {error}", text(entry)));
        assert_eq!(prefix.to_string(), text(entry));
        assert_eq!(prefix.org(), entry["org"]);
        assert_eq!(prefix.partition().to_string(), entry["partition"]);
        let segments: Vec<&str> = entry["segments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert_eq!(prefix.segments(), segments);
        for (list, covers) in [("covers", true), ("covers_not", false)] {
            for identifier in entry[list].as_array().unwrap() {
                let identifier = Identifier::parse(identifier.as_str().unwrap()).unwrap();
                assert_eq!(
                    prefix.covers(&identifier),
                    covers,
                    "{prefix} and {identifier}"
                );
            }
        }
        assert!(Identifier::parse(text(entry)).is_err() && Reference::parse(text(entry)).is_err());
    }
    for entry in vectors["prefixes"]["refused"].as_array().unwrap() {
        let refused = Prefix::parse(text(entry)).expect_err(text(entry));
        assert_eq!(
            refused.code,
            entry["code"].as_str().unwrap(),
            "{}",
            text(entry)
        );
    }

    for entry in vectors["references"]["accepted"].as_array().unwrap() {
        let reference = Reference::parse(text(entry))
            .unwrap_or_else(|error| panic!("{}: {error}", text(entry)));
        assert_eq!(reference.to_string(), text(entry));
        assert_eq!(reference.identifier().to_string(), entry["identifier"]);
        assert_eq!(reference.tenant().to_string(), entry["tenant"]);
        assert_eq!(reference.zone().map(str::to_owned), part(entry, "zone"));
        assert_eq!(
            reference.ledger_name().map(str::to_owned),
            part(entry, "ledger")
        );
        assert_eq!(reference.at().map(str::to_owned), part(entry, "ref"));
        assert!(Identifier::parse(text(entry)).is_err() && Prefix::parse(text(entry)).is_err());
    }
    for entry in vectors["references"]["refused"].as_array().unwrap() {
        let refused = Reference::parse(text(entry)).expect_err(text(entry));
        assert_eq!(
            refused.code,
            entry["code"].as_str().unwrap(),
            "{}",
            text(entry)
        );
    }
}

#[test]
fn sec_048_references_are_written_in_the_native_form() {
    let control =
        Identifier::parse("permguard://acme.com/global/eu-west-1/control-plane/billing").unwrap();
    let zone =
        Reference::zone_of(control.clone(), permguard::Tenant::Application, "delivery").unwrap();
    assert_eq!(
        zone.ledger("release-pipeline", Some("main"))
            .unwrap()
            .to_string(),
        "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@main"
    );
    let data = Identifier::parse("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
        .unwrap();
    let zone = Reference::zone_of(data, permguard::Tenant::Application, "delivery").unwrap();
    assert!(
        zone.ledger("main", None).is_err(),
        "a Data Plane holds no ledger reference"
    );
    assert_eq!(
        Resource::zone("data", permguard::Tenant::Application, "z1")
            .unwrap()
            .to_string(),
        "plane/data/tenant/application/profile/native/zone/z1"
    );
    assert!(Resource::zone("audit", permguard::Tenant::Application, "z1").is_err());
    assert_eq!(Kind::DataPlane.port(), Some(7443));
}

fn resource_parts(resource: &Resource) -> [Option<String>; 5] {
    let (kind, zone, ledger) = match resource {
        Resource::Host => ("host", None, None),
        Resource::Plane { .. } => ("plane", None, None),
        Resource::Tenant { .. } => ("tenant", None, None),
        Resource::Zone { zone, .. } => ("zone", Some(zone.clone()), None),
        Resource::Ledger { zone, ledger, .. } => {
            ("ledger", Some(zone.clone()), Some(ledger.clone()))
        }
    };
    [
        Some(kind.to_owned()),
        resource.plane().map(str::to_owned),
        resource.tenant().map(ToString::to_string),
        zone,
        ledger,
    ]
}

fn vector_parts(entry: &Value, kind: &str) -> [Option<String>; 5] {
    [
        part(entry, kind),
        part(entry, "plane"),
        part(entry, "tenant"),
        part(entry, "zone"),
        part(entry, "ledger"),
    ]
}

#[test]
fn sec_048_resources_and_selectors_follow_the_shared_vectors() {
    let vectors = vectors("selectors.json");
    for entry in vectors["resources"]["accepted"].as_array().unwrap() {
        let resource =
            Resource::parse(text(entry)).unwrap_or_else(|error| panic!("{}: {error}", text(entry)));
        assert_eq!(resource.to_string(), text(entry));
        assert_eq!(
            resource_parts(&resource),
            vector_parts(entry, "type"),
            "{}",
            text(entry)
        );
    }
    for entry in vectors["resources"]["refused"].as_array().unwrap() {
        let refused = Resource::parse(text(entry)).expect_err(text(entry));
        assert_eq!(
            refused.code,
            entry["code"].as_str().unwrap(),
            "{}",
            text(entry)
        );
    }
    for entry in vectors["selectors"]["accepted"].as_array().unwrap() {
        let selector =
            Selector::parse(text(entry)).unwrap_or_else(|error| panic!("{}: {error}", text(entry)));
        assert_eq!(selector.to_string(), text(entry));
        let (form, parts) = match &selector {
            Selector::Exactly(resource) => ("exactly", resource_parts(resource)),
            Selector::Under(resource) => ("under", resource_parts(resource)),
            Selector::Native { plane, tenant } => (
                "native",
                [
                    None,
                    Some(plane.clone()),
                    Some(tenant.to_string()),
                    None,
                    None,
                ],
            ),
            Selector::EveryTenant { plane } => (
                "every_tenant",
                [None, Some(plane.clone()), None, None, None],
            ),
        };
        assert_eq!(form, entry["form"], "{}", text(entry));
        assert_eq!(
            parts[1..],
            vector_parts(entry, "form")[1..],
            "{}",
            text(entry)
        );
        for (list, covers) in [("covers", true), ("covers_not", false)] {
            for resource in entry[list].as_array().unwrap() {
                let resource = Resource::parse(resource.as_str().unwrap()).unwrap();
                assert_eq!(
                    selector.covers(&resource),
                    covers,
                    "{selector} and {resource}"
                );
            }
        }
    }
    for entry in vectors["selectors"]["refused"].as_array().unwrap() {
        let refused = Selector::parse(text(entry)).expect_err(text(entry));
        assert_eq!(
            refused.code,
            entry["code"].as_str().unwrap(),
            "{}",
            text(entry)
        );
    }
}
