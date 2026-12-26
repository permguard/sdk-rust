// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The shared vectors of Permguard's contracts, `tests/vectors/identifiers.json` and
//! `tests/vectors/selectors.json`, copies of the commit `PERMGUARD_CONTRACT` names
//! (`scripts/check-contract.sh` checks them): every accepted name, identifier, prefix and reference
//! reads as its parts and writes back unchanged, every refused one is refused `invalid_argument`
//! for the reason the vector names, a text of one form is refused as the others, every
//! identifier's SPIFFE ID maps both ways, every construction and prefix construction makes what
//! the parser reads, every generated UUID v7 is a name kept as written, and prefixes and selectors
//! cover exactly what the vectors say.

use permguard::identifier::{Expected, Reason};
use permguard::{
    Kind, MAX_BYTES, Name, Naming, ObjectKind, Org, ParseError, Partition, PermguardId,
    PermguardIdPrefix, Reference, Resource, Scope, Segment, Selector, Tenant,
};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn entries<'a>(vectors: &'a Value, section: &str, outcome: &str) -> &'a [Value] {
    let entries = vectors[section][outcome].as_array().unwrap();
    assert!(!entries.is_empty(), "{section}.{outcome} holds vectors");
    entries
}

fn text(entry: &Value) -> &str {
    entry["text"].as_str().unwrap()
}

fn field<'a>(entry: &'a Value, name: &str) -> &'a str {
    entry[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} of {entry}"))
}

/// A part of a vector: a string, or `None` for JSON null.
fn part(entry: &Value, name: &str) -> Option<String> {
    entry[name].as_str().map(str::to_owned)
}

/// Every refused text of `section` is refused by `parse` as `expected`, `invalid_argument`, for
/// the reason the vector names.
fn refused<T: std::fmt::Debug>(
    section: &str,
    expected: Expected,
    parse: impl Fn(&str) -> Result<T, ParseError>,
) {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, section, "refused") {
        let input = text(entry);
        let error = parse(input).expect_err(input);
        assert_eq!(error.code(), field(entry, "code"), "{input}");
        assert_eq!(error.expected(), expected, "{input}");
        assert_eq!(
            error.reason().as_str(),
            field(entry, "reason"),
            "{input} ({})",
            entry["why"]
        );
    }
}

#[test]
fn every_kind_and_object_kind_is_the_vectors() {
    let vectors = vectors("identifiers.json");
    assert_eq!(vectors["max_bytes"], MAX_BYTES);
    let kinds = vectors["kinds"].as_array().unwrap();
    assert_eq!(kinds.len(), Kind::ALL.len());
    for entry in kinds {
        let kind = Kind::parse(field(entry, "kind")).unwrap();
        let naming = match kind.naming() {
            Naming::Always => "always",
            Naming::Never => "never",
        };
        assert_eq!(naming, field(entry, "naming"), "{kind}");
        assert_eq!(
            kind.port(),
            entry["port"].as_u64().map(|port| port as u16),
            "{kind}"
        );
        assert_eq!(
            Some(kind.platform_only()),
            entry["platform_only"].as_bool(),
            "{kind}"
        );
    }
    let listed = |name: &str| -> Vec<&str> {
        vectors[name]
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| kind.as_str().unwrap())
            .collect()
    };
    let all: Vec<&str> = ObjectKind::ALL.iter().map(|kind| kind.as_str()).collect();
    assert_eq!(listed("object_kinds"), all);
    let community: Vec<&str> = ObjectKind::ALL
        .into_iter()
        .filter(|kind| kind.is_served_by_community())
        .map(ObjectKind::as_str)
        .collect();
    assert_eq!(listed("community_object_kinds"), community);
}

#[test]
fn names_read_in_their_two_forms_or_are_refused_for_their_reason() {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, "names", "accepted") {
        let name = Name::parse(text(entry)).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(Some(name.is_uuid()), entry["uuid"].as_bool(), "{name}");
        assert_eq!(name.to_string(), text(entry));
    }
    refused("names", Expected::Name, Name::parse);
}

#[test]
fn identifiers_read_as_their_parts_and_map_to_their_spiffe_id_both_ways() {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, "identifiers", "accepted") {
        let input = text(entry);
        let id = PermguardId::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(id.to_string(), input);
        assert_eq!(id.org().as_str(), field(entry, "org"), "{input}");
        assert_eq!(id.partition().to_string(), field(entry, "partition"));
        assert_eq!(id.region().as_str(), field(entry, "region"), "{input}");
        assert_eq!(id.tenant().to_string(), field(entry, "tenant"), "{input}");
        assert_eq!(id.kind().as_str(), field(entry, "kind"), "{input}");
        assert_eq!(id.name().map(Name::to_string), part(entry, "name"));
        assert_eq!(id.pool().map(Name::to_string), part(entry, "pool"));
        assert_eq!(
            id.object_kind().map(|kind| kind.as_str().to_owned()),
            part(entry, "object_kind"),
            "{input}"
        );
        assert_eq!(
            id.object_id().map(Name::to_string),
            part(entry, "object_id")
        );
        assert_eq!(
            id.parent().map(|parent| parent.to_string()),
            part(entry, "parent")
        );
        let spiffe = field(entry, "spiffe");
        assert_eq!(id.to_spiffe(), spiffe, "{input}");
        assert_eq!(
            PermguardId::from_spiffe(spiffe).as_ref(),
            Ok(&id),
            "{spiffe}"
        );
    }
    refused("identifiers", Expected::Identifier, PermguardId::parse);
    refused("spiffe", Expected::SpiffeId, PermguardId::from_spiffe);
}

#[test]
fn prefixes_cover_exactly_what_the_vectors_say() {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, "prefixes", "accepted") {
        let input = text(entry);
        let prefix = PermguardIdPrefix::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(prefix.to_string(), input);
        assert_eq!(prefix.org().as_str(), field(entry, "org"), "{input}");
        assert_eq!(prefix.partition().to_string(), field(entry, "partition"));
        // Its parts, read through the typed accessors, are the segments the vector splits.
        let segments: Vec<String> = [
            prefix.region().map(Segment::to_string),
            prefix.tenant().map(|tenant| tenant.to_string()),
            prefix.kind().map(|kind| kind.to_string()),
            prefix.pool().map(|pool| pool.to_string()),
            prefix.object_kind().map(|kind| kind.to_string()),
        ]
        .into_iter()
        .flatten()
        .collect();
        let expected: Vec<&str> = entry["segments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|segment| segment.as_str().unwrap())
            .collect();
        assert_eq!(segments, expected, "{input}");
        assert_eq!(prefix.depth(), expected.len(), "{input}");
        for (list, covers) in [("covers", true), ("covers_not", false)] {
            for id in entry[list].as_array().unwrap() {
                let id = PermguardId::parse(id.as_str().unwrap()).unwrap();
                assert_eq!(prefix.covers(&id), covers, "{prefix} and {id}");
            }
        }
    }
    refused("prefixes", Expected::Prefix, PermguardIdPrefix::parse);
}

#[test]
fn references_read_as_their_parts() {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, "references", "accepted") {
        let input = text(entry);
        let reference = Reference::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(reference.to_string(), input);
        assert_eq!(
            reference.identifier().to_string(),
            field(entry, "identifier")
        );
        assert_eq!(reference.tenant().to_string(), field(entry, "tenant"));
        assert_eq!(reference.zone().map(str::to_owned), part(entry, "zone"));
        assert_eq!(reference.ledger().map(str::to_owned), part(entry, "ledger"));
        assert_eq!(reference.ref_name().map(str::to_owned), part(entry, "ref"));
    }
    refused("references", Expected::Reference, Reference::parse);
}

/// An identifier is never a prefix nor a reference, and so on for each form.
#[test]
fn each_form_refuses_the_texts_of_the_others() {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, "identifiers", "accepted") {
        assert!(
            PermguardIdPrefix::parse(text(entry)).is_err(),
            "{}",
            text(entry)
        );
        assert!(Reference::parse(text(entry)).is_err(), "{}", text(entry));
    }
    for entry in entries(&vectors, "prefixes", "accepted") {
        assert!(PermguardId::parse(text(entry)).is_err(), "{}", text(entry));
        assert!(Reference::parse(text(entry)).is_err(), "{}", text(entry));
    }
    for entry in entries(&vectors, "references", "accepted") {
        assert!(PermguardId::parse(text(entry)).is_err(), "{}", text(entry));
        assert!(
            PermguardIdPrefix::parse(text(entry)).is_err(),
            "{}",
            text(entry)
        );
    }
}

/// What the constructor a construction vector names makes of its parts.
fn construct(entry: &Value, scope: &Scope) -> Result<PermguardId, ParseError> {
    let tenant = || Tenant::parse(entry["tenant"].as_str().unwrap_or("platform")).unwrap();
    let kind = || Kind::parse(field(entry, "kind")).unwrap();
    let name = |name: &str| Name::parse(field(entry, name)).unwrap();
    match field(entry, "constructor") {
        "singleton" => PermguardId::singleton(scope, kind()),
        "instance" => PermguardId::instance(scope, tenant(), kind(), &name("name")),
        "identity_pool" => Ok(PermguardId::identity_pool(scope, tenant(), &name("pool"))),
        "pool_object" => Ok(PermguardId::pool_object(
            scope,
            tenant(),
            &name("pool"),
            ObjectKind::parse(field(entry, "object_kind")).unwrap(),
            &name("id"),
        )),
        other => panic!("{other} is no constructor"),
    }
}

#[test]
fn a_constructor_makes_what_the_parser_reads_and_refuses_what_it_refuses() {
    let vectors = vectors("identifiers.json");
    let scope = &vectors["construction"]["scope"];
    let scope = Scope::new(
        Org::parse(field(scope, "org")).unwrap(),
        Partition::parse(field(scope, "partition")).unwrap(),
        Segment::parse(field(scope, "region")).unwrap(),
    );
    for entry in entries(&vectors, "construction", "accepted") {
        let made = construct(entry, &scope).unwrap_or_else(|error| panic!("{entry}: {error}"));
        assert_eq!(made.to_string(), text(entry), "{entry}");
        assert_eq!(PermguardId::parse(text(entry)).as_ref(), Ok(&made));
    }
    for entry in entries(&vectors, "construction", "refused") {
        let error = construct(entry, &scope).expect_err(&entry.to_string());
        assert_eq!(error.code(), field(entry, "code"), "{entry}");
        assert_eq!(error.reason().as_str(), field(entry, "reason"), "{entry}");
        assert_eq!(error.expected(), Expected::Identifier, "{entry}");
    }
}

/// What the prefix constructor a prefix construction vector names makes of its parts.
fn construct_prefix(entry: &Value, scope: &Scope) -> Result<PermguardIdPrefix, ParseError> {
    let tenant = || Tenant::parse(field(entry, "tenant")).unwrap();
    let pool = || Name::parse(field(entry, "pool")).unwrap();
    match field(entry, "constructor") {
        "for_scope" => Ok(PermguardIdPrefix::for_scope(scope)),
        "for_tenant" => Ok(PermguardIdPrefix::for_tenant(scope, tenant())),
        "for_instances" => PermguardIdPrefix::for_instances(
            scope,
            tenant(),
            Kind::parse(field(entry, "kind")).unwrap(),
        ),
        "for_pool" => Ok(PermguardIdPrefix::for_pool(scope, tenant(), &pool())),
        "for_pool_objects" => Ok(PermguardIdPrefix::for_pool_objects(
            scope,
            tenant(),
            &pool(),
            ObjectKind::parse(field(entry, "object_kind")).unwrap(),
        )),
        other => panic!("{other} is no prefix constructor"),
    }
}

/// WP-11: a prefix constructor makes exactly the text of its vector, a prefix the parser reads as
/// the same, and `for_instances` refuses a singleton's kind and a kind only `platform` has under
/// an Account ID, `invalid_argument`, for the reason the vector names.
#[test]
fn a_prefix_constructor_makes_what_the_parser_reads_and_refuses_what_it_refuses() {
    let vectors = vectors("identifiers.json");
    let scope = &vectors["prefix_construction"]["scope"];
    let scope = Scope::new(
        Org::parse(field(scope, "org")).unwrap(),
        Partition::parse(field(scope, "partition")).unwrap(),
        Segment::parse(field(scope, "region")).unwrap(),
    );
    for entry in entries(&vectors, "prefix_construction", "accepted") {
        let made =
            construct_prefix(entry, &scope).unwrap_or_else(|error| panic!("{entry}: {error}"));
        assert_eq!(made.as_str(), text(entry), "{entry}");
        assert_eq!(PermguardIdPrefix::parse(text(entry)).as_ref(), Ok(&made));
    }
    for entry in entries(&vectors, "prefix_construction", "refused") {
        let error = construct_prefix(entry, &scope).expect_err(&entry.to_string());
        assert_eq!(error.code(), field(entry, "code"), "{entry}");
        assert_eq!(error.reason().as_str(), field(entry, "reason"), "{entry}");
        assert_eq!(error.expected(), Expected::Prefix, "{entry}");
    }
}

/// WP-11: a client never generates a name, the server that creates the resource does (D-020); every
/// UUID v7 the vectors lay out is a name this SDK reads as a UUID and keeps as written.
#[test]
fn every_generated_uuid_v7_is_a_name_kept_as_written() {
    let vectors = vectors("identifiers.json");
    let cases = vectors["uuid_v7"].as_array().unwrap();
    assert!(!cases.is_empty(), "uuid_v7 holds vectors");
    for case in cases {
        let name = Name::parse(text(case)).unwrap_or_else(|error| panic!("{case}: {error}"));
        assert!(name.is_uuid(), "{case}");
        assert_eq!(name.as_str(), text(case), "{case}");
    }
}

/// WP-11: every accepted reference is built again from its vector's parts, so no valid reference is
/// refused; a part that would read back as another part is refused `invalid_argument`,
/// `catalog_name` for a zone or a ledger and `ref_name` for a ref, never read as the part it names.
#[test]
fn a_reference_is_built_from_its_parts_and_no_part_carries_another() {
    let vectors = vectors("identifiers.json");
    for entry in entries(&vectors, "references", "accepted") {
        let plane = PermguardId::parse(field(entry, "identifier")).unwrap();
        let tenant = Tenant::parse(field(entry, "tenant")).unwrap();
        let built = match (part(entry, "zone"), part(entry, "ledger")) {
            (None, _) => Reference::tenant_of(&plane, tenant),
            (Some(zone), None) => Reference::zone_of(&plane, tenant, &zone),
            (Some(zone), Some(ledger)) => Reference::ledger_of(
                &plane,
                tenant,
                &zone,
                &ledger,
                part(entry, "ref").as_deref(),
            ),
        }
        .unwrap_or_else(|error| panic!("{entry}: {error}"));
        assert_eq!(built.to_string(), text(entry));
        assert_eq!(Reference::parse(text(entry)).as_ref(), Ok(&built));
    }
    let billing =
        PermguardId::parse("permguard://acme.com/global/eu-west-1/platform/control-plane/billing")
            .unwrap();
    let cases = [
        (
            "a zone that names a ledger",
            Reference::zone_of(&billing, Tenant::Platform, "delivery/ledgers/x"),
            Reason::CatalogName,
        ),
        (
            "a zone that names a ledger of a valid name",
            Reference::zone_of(
                &billing,
                Tenant::Platform,
                "delivery/ledgers/release-pipeline",
            ),
            Reason::CatalogName,
        ),
        (
            "a ledger that names a ref",
            Reference::ledger_of(&billing, Tenant::Platform, "delivery", "x@main", None),
            Reason::CatalogName,
        ),
        (
            "a ledger of a valid name that names a ref",
            Reference::ledger_of(
                &billing,
                Tenant::Platform,
                "delivery",
                "release-pipeline@main",
                None,
            ),
            Reason::CatalogName,
        ),
        (
            "a ref carrying a trailing `/`",
            Reference::ledger_of(
                &billing,
                Tenant::Platform,
                "delivery",
                "release-pipeline",
                Some("main/"),
            ),
            Reason::RefName,
        ),
    ];
    for (why, built, reason) in cases {
        let error = built.expect_err(why);
        assert_eq!(error.code(), "invalid_argument", "{why}");
        assert_eq!(error.expected(), Expected::Reference, "{why}");
        assert_eq!(error.reason(), reason, "{why}");
    }
}

#[test]
fn references_and_prefixes_are_built_from_typed_parts() {
    let scope = Scope::new(
        Org::parse("acme.com").unwrap(),
        Partition::Global,
        Segment::parse("eu-west-1").unwrap(),
    );
    let billing = Name::parse("billing").unwrap();
    let control =
        PermguardId::instance(&scope, Tenant::Platform, Kind::ControlPlane, &billing).unwrap();
    assert_eq!(
        Reference::ledger_of(
            &control,
            Tenant::Platform,
            "delivery",
            "release-pipeline",
            Some("main")
        )
        .unwrap()
        .to_string(),
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main"
    );
    let data = PermguardId::instance(&scope, Tenant::Platform, Kind::DataPlane, &billing).unwrap();
    let refused = Reference::ledger_of(&data, Tenant::Platform, "delivery", "main", None)
        .expect_err("a Data Plane holds no ledger reference");
    assert_eq!(refused.reason(), Reason::Shape);
    assert_eq!(
        Reference::zone_of(&data, Tenant::Platform, "delivery")
            .unwrap()
            .identifier(),
        &data
    );

    let people = PermguardIdPrefix::for_pool_objects(
        &scope,
        Tenant::Platform,
        &Name::parse("default").unwrap(),
        ObjectKind::Identity,
    );
    assert_eq!(
        people.as_str(),
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/"
    );
    let mario = PermguardId::parse(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario",
    )
    .unwrap();
    assert!(people.covers(&mario));
    let singleton =
        PermguardIdPrefix::for_instances(&scope, Tenant::Platform, Kind::AuthorityPlane)
            .expect_err("nothing lies below a singleton");
    assert_eq!(singleton.reason(), Reason::CoversNothing);

    // The refusal becomes the client's own: class `validation`, `invalid_argument`.
    let refusal: permguard::Refusal =
        PermguardId::parse("permguard://acme.com/global/eu-west-1/control-plane/billing")
            .expect_err("the form before Permguard IDs")
            .into();
    assert_eq!(refusal.code, permguard::Refusal::INVALID_ARGUMENT);
    assert_eq!(refusal.error_class, permguard::Refusal::VALIDATION);

    assert_eq!(
        Resource::zone("data", Tenant::Platform, "z1")
            .unwrap()
            .to_string(),
        "plane/data/tenant/platform/profile/native/zone/z1"
    );
    assert!(Resource::zone("audit", Tenant::Platform, "z1").is_err());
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
        assert_eq!(refused.code, field(entry, "code"), "{}", text(entry));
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
        assert_eq!(refused.code, field(entry, "code"), "{}", text(entry));
    }
}
