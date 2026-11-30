use aegis::{geo::*, qos, storage};
use std::fs;

fn interfaces() -> Vec<String> {
    vec!["wan0".into(), "lan0".into()]
}

fn csv() -> &'static [u8] {
    b"\"0\",\"99\",\"-\",\"-\"\r\n\"100\",\"199\",\"US\",\"United States\"\r\n\"200\",\"299\",\"CA\",\"Canada\"\r\n\"300\",\"399\",\"US\",\"United States\"\r\n"
}

fn active_geo(db: &GeoDatabase) -> GeoConfig {
    GeoConfig {
        enabled: true,
        database_sha256: Some(db.summary.sha256.clone()),
        ipv6_database_sha256: None,
        blocked_countries: vec!["US".into()],
        unknown_action: UnknownAction::Allow,
        scopes: vec![
            GeoScope {
                id: "wan-in".into(),
                enabled: true,
                chain: GeoChain::Forward,
                direction: GeoDirection::Inbound,
                interfaces: vec!["wan0".into()],
            },
            GeoScope {
                id: "wan-out".into(),
                enabled: true,
                chain: GeoChain::Forward,
                direction: GeoDirection::Outbound,
                interfaces: vec!["wan0".into()],
            },
        ],
    }
}

#[test]
fn protected_management_returns_are_exact_and_leave_forward_enforcement_intact() {
    let db = parse_csv(csv(), None).unwrap();
    let bundle = GeoBundle {
        ipv4: Some(db.clone()),
        ipv6: None,
    };
    let mut policy = aegis::policy::Policy::example();
    policy.interfaces.push(aegis::policy::Interface {
        name: "dmz0".into(),
        zone: "dmz".into(),
        addresses: vec!["198.51.100.1/24".into()],
        dhcp_client: false,
    });
    policy.geo = active_geo(&db);
    policy.geo.unknown_action = UnknownAction::Block;
    policy.management.networks = vec!["192.168.50.2/32".into(), "fd00:50::2/128".into()];
    policy.management.additional_interfaces.push("dmz0".into());
    for (id, chain, direction) in [
        ("management-in", GeoChain::Input, GeoDirection::Inbound),
        ("management-out", GeoChain::Output, GeoDirection::Outbound),
    ] {
        policy.geo.scopes.push(GeoScope {
            id: id.into(),
            enabled: true,
            chain,
            direction,
            interfaces: vec!["lan0".into(), "dmz0".into()],
        });
    }
    let text = compile_policy(&policy, &bundle).unwrap();
    assert!(text.contains("iifname \"lan0\" ip saddr 192.168.50.2/32 tcp dport 8443 counter return comment \"geo:protected-management\""));
    assert!(text.contains("oifname \"dmz0\" ip6 daddr fd00:50::2/128 ct direction reply tcp sport 8443 counter return"));
    assert!(!text.contains("tcp dport 22"));
    assert!(!text.contains("tcp sport 22"));
    assert!(text.contains("ip6 hoplimit 255 meta l4proto 58 icmpv6 code 0 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } counter return"));
    assert!(!text.contains("nd-router-advert"));
    assert!(!text.contains("counter accept"));
    let forward = text
        .split("  chain forward {")
        .nth(1)
        .unwrap()
        .split("  chain output {")
        .next()
        .unwrap();
    assert!(!forward.contains("protected-management"));
    assert!(forward.contains("geo:wan-in:unknown:ipv6:uncovered"));
    policy.management.ssh_enabled = true;
    policy.management.ssh.authorized_keys = vec![
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea aegis-public-test-fixture".into(),
    ];
    let ssh = compile_policy(&policy, &bundle).unwrap();
    assert!(ssh.contains("tcp dport { 22, 8443 } counter return"));
    assert!(ssh.contains("ct direction reply tcp sport { 22, 8443 } counter return"));
    policy.management.networks = vec!["192.168.50.2/32".into()];
    assert!(!compile_policy(&policy, &bundle)
        .unwrap()
        .contains("protected-management-nd"));
    policy.management.additional_interfaces.push("lan0".into());
    assert!(compile_policy(&policy, &bundle).is_err());
}

#[test]
fn protected_management_recovery_binds_every_permission_and_rejects_pure_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), Some(GeoFamily::Ipv4)).unwrap();
    let db = load_database(dir.path(), &summary.sha256).unwrap();
    let mut policy = aegis::policy::Policy::example();
    policy.interfaces.push(aegis::policy::Interface {
        name: "dmz0".into(),
        zone: "dmz".into(),
        addresses: vec!["198.51.100.1/24".into()],
        dhcp_client: false,
    });
    policy.geo = active_geo(&db);
    let names = policy
        .effective_interfaces()
        .iter()
        .map(|i| i.name.clone())
        .collect::<Vec<_>>();
    let compiled = compile_policy_or_recover(dir.path(), &policy).unwrap();
    assert!(!compiled.recovered);
    let pure = compile_nft(&policy.geo, Some(&db), &names).unwrap();
    assert!(remember_policy_compiled(dir.path(), &policy, &pure).is_err());
    assert!(remember_compiled(dir.path(), &policy.geo, &names, &compiled.nft).is_err());
    remember_policy_compiled(dir.path(), &policy, &compiled.nft).unwrap();
    fs::remove_file(
        dir.path()
            .join("geo/databases")
            .join(format!("{}.csv", summary.sha256)),
    )
    .unwrap();
    assert!(
        compile_policy_or_recover(dir.path(), &policy)
            .unwrap()
            .recovered
    );
    for variant in 0..5 {
        let mut changed = policy.clone();
        match variant {
            0 => changed.management.networks = vec!["192.168.50.2/32".into()],
            1 => changed.management.https_port = 9443,
            2 => {
                changed.management.ssh_enabled = true;
                changed.management.ssh.authorized_keys = vec![
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea aegis-public-test-fixture".into(),
                ];
            }
            3 => changed.management.additional_interfaces.push("dmz0".into()),
            _ => changed.management.interface = "dmz0".into(),
        }
        assert!(
            compile_policy_or_recover(dir.path(), &changed).is_err(),
            "stale exemption reused for changed management field {variant}"
        );
    }
}

#[test]
fn retained_uploads_can_be_removed_and_interrupted_imports_are_not_published_by_listing() {
    let dir = tempfile::tempdir().unwrap();
    let mut uploads = Vec::new();
    for value in 0..8 {
        uploads.push(
            import_csv(
                dir.path(),
                format!("{value},{value},US,United States\n").as_bytes(),
                None,
            )
            .unwrap(),
        );
    }
    assert_eq!(stored_databases(dir.path()).unwrap().len(), 8);
    assert!(import_csv(dir.path(), b"20,20,US,United States\n", None).is_err());
    remove_database(dir.path(), &uploads[0].sha256).unwrap();
    remove_database(dir.path(), &uploads[0].sha256).unwrap();
    assert_eq!(stored_databases(dir.path()).unwrap().len(), 7);
    assert!(remove_database(dir.path(), "../outside").is_err());
    let new = import_csv(dir.path(), b"20,20,US,United States\n", None).unwrap();
    let metadata = dir
        .path()
        .join("geo/databases")
        .join(format!("{}.json", new.sha256));
    fs::remove_file(&metadata).unwrap();
    assert!(stored_databases(dir.path())
        .unwrap()
        .iter()
        .any(|s| s.sha256 == new.sha256));
    assert!(
        !metadata.exists(),
        "catalog must not silently publish an interrupted upload"
    );
    remove_database(dir.path(), &new.sha256).unwrap();
    assert_eq!(stored_databases(dir.path()).unwrap().len(), 7);
}

#[cfg(unix)]
#[test]
fn retained_deletion_rejects_symlinks_before_removing_either_file() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), None).unwrap();
    let root = dir.path().join("geo/databases");
    let metadata = root.join(format!("{}.json", summary.sha256));
    let outside = dir.path().join("outside");
    fs::write(&outside, "retain this file").unwrap();
    fs::remove_file(&metadata).unwrap();
    std::os::unix::fs::symlink(&outside, &metadata).unwrap();
    assert!(stored_databases(dir.path()).is_err());
    assert!(remove_database(dir.path(), &summary.sha256).is_err());
    assert!(root.join(format!("{}.csv", summary.sha256)).is_file());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "retain this file");
}

#[test]
fn compiled_retention_protects_active_and_rollback_permissions_plus_two_recent_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), None).unwrap();
    let db = load_database(dir.path(), &summary.sha256).unwrap();
    let mut policies = Vec::new();
    for port in 8443..8451 {
        let mut policy = aegis::policy::Policy::example();
        policy.geo = active_geo(&db);
        policy.management.https_port = port;
        let compiled = compile_policy_or_recover(dir.path(), &policy).unwrap();
        remember_policy_compiled(dir.path(), &policy, &compiled.nft).unwrap();
        policies.push(policy);
    }
    let report = prune_policy_compiled(dir.path(), &[&policies[0], &policies[3]]).unwrap();
    assert_eq!(report["kept_count"], 4);
    assert_eq!(report["removed_count"], 4);
    assert!(report["removed_bytes"].as_u64().unwrap() > 0);
    fs::remove_file(
        dir.path()
            .join("geo/databases")
            .join(format!("{}.csv", summary.sha256)),
    )
    .unwrap();
    assert!(
        compile_policy_or_recover(dir.path(), &policies[0])
            .unwrap()
            .recovered
    );
    assert!(
        compile_policy_or_recover(dir.path(), &policies[3])
            .unwrap()
            .recovered
    );
    #[cfg(unix)]
    {
        let root = dir.path().join("geo/compiled");
        let outside = dir.path().join("outside");
        fs::write(&outside, "retain").unwrap();
        std::os::unix::fs::symlink(&outside, root.join(format!("{}.json", "f".repeat(64))))
            .unwrap();
        assert!(prune_policy_compiled(dir.path(), &[&policies[0], &policies[3]]).is_err());
        assert_eq!(fs::read_dir(root).unwrap().count(), 5);
        assert_eq!(fs::read_to_string(outside).unwrap(), "retain");
    }
}

#[test]
fn dual_family_bundle_enforces_shared_country_selection_without_partial_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let primary = import_csv(dir.path(), csv(), Some(GeoFamily::Ipv4)).unwrap();
    let start = u128::from("2001:db8::".parse::<std::net::Ipv6Addr>().unwrap());
    let bytes=format!("\"{start}\",\"{}\",\"US\",\"United States of America\"\n\"{}\",\"{}\",\"DE\",\"Germany\"\n",start+99,start+100,start+199);
    let secondary = import_csv(dir.path(), bytes.as_bytes(), Some(GeoFamily::Ipv6)).unwrap();
    let db4 = load_database(dir.path(), &primary.sha256).unwrap();
    let mut config = active_geo(&db4);
    config.ipv6_database_sha256 = Some(secondary.sha256.clone());
    config.blocked_countries.push("DE".into());
    config.unknown_action = UnknownAction::Block;
    let bundle = load_bundle(dir.path(), &config).unwrap();
    let coverage = bundle_coverage(&bundle);
    assert!(coverage.ipv4 && coverage.ipv6);
    assert_eq!(coverage.ipv6_sha256, Some(secondary.sha256.clone()));
    let catalog = bundle_countries(&config, &bundle);
    let us = catalog.iter().find(|c| c.code == "US").unwrap();
    assert_eq!(us.name, "United States");
    assert_eq!(us.range_count, 3);
    assert!(us.blocked);
    assert!(catalog.iter().find(|c| c.code == "DE").unwrap().blocked);
    let nft = compile_bundle(&config, &bundle, &interfaces()).unwrap();
    assert!(nft.contains("ip saddr @blocked4 counter drop"));
    assert!(nft.contains("ip6 saddr @blocked6 counter drop"));
    assert!(nft.contains("ip saddr != @known4"));
    assert!(nft.contains("ip6 saddr != @known6"));
    assert!(compile_nft(&config, Some(&db4), &interfaces()).is_err());
    remember_compiled(dir.path(), &config, &interfaces(), &nft).unwrap();
    fs::remove_file(
        dir.path()
            .join("geo/databases")
            .join(format!("{}.csv", secondary.sha256)),
    )
    .unwrap();
    assert!(load_bundle(dir.path(), &config).is_err());
    let recovery = compile_or_recover(dir.path(), &config, &interfaces()).unwrap();
    assert!(recovery.recovered);
    assert_eq!(recovery.nft, nft);
    config.blocked_countries.clear();
    assert!(compile_or_recover(dir.path(), &config, &interfaces()).is_err());
}

#[test]
fn ipv6_only_secondary_slot_and_wrong_family_assignments_are_explicit() {
    let dir = tempfile::tempdir().unwrap();
    let v4 = import_csv(dir.path(), csv(), Some(GeoFamily::Ipv4)).unwrap();
    let v6 = import_csv(
        dir.path(),
        b"\"4294967296\",\"4294967395\",\"US\",\"United States\"\n",
        Some(GeoFamily::Ipv6),
    )
    .unwrap();
    let db4 = load_database(dir.path(), &v4.sha256).unwrap();
    let mut config = active_geo(&db4);
    config.database_sha256 = None;
    config.ipv6_database_sha256 = Some(v6.sha256.clone());
    let bundle = load_bundle(dir.path(), &config).unwrap();
    assert!(!bundle_coverage(&bundle).ipv4);
    assert!(bundle_coverage(&bundle).ipv6);
    let text = compile_bundle(&config, &bundle, &interfaces()).unwrap();
    assert!(text.contains("ip6 saddr @blocked"));
    assert!(!text.contains(" ip saddr "));
    config.ipv6_database_sha256 = Some(v4.sha256.clone());
    assert!(load_bundle(dir.path(), &config).is_err());
    config.database_sha256 = Some(v6.sha256.clone());
    config.ipv6_database_sha256 = Some(v6.sha256.clone());
    assert!(validate(&config, &interfaces()).is_err());
    assert!(load_bundle(dir.path(), &config).is_err());
    config.ipv6_database_sha256 = None;
    let legacy = load_bundle(dir.path(), &config).unwrap();
    assert!(compile_bundle(&config, &legacy, &interfaces()).is_ok());
    let malformed = GeoBundle {
        ipv4: legacy.ipv6.clone(),
        ipv6: None,
    };
    assert!(compile_bundle(&config, &malformed, &interfaces()).is_err());
}

#[test]
fn country_catalog_is_derived_from_upload_and_defaults_allow() {
    let db = parse_csv(csv(), None).unwrap();
    assert_eq!(db.summary.family, GeoFamily::Ipv4);
    assert_eq!(db.summary.row_count, 4);
    assert_eq!(db.summary.country_count, 2);
    assert_eq!(db.summary.unknown_range_count, 1);
    let values = countries(&GeoConfig::default(), &db);
    assert_eq!(values.len(), 2);
    assert!(values.iter().all(|c| !c.blocked && c.status == "allowed"));
    assert_eq!(
        values.iter().find(|c| c.code == "US").unwrap().name,
        "United States"
    );
    let mut config = active_geo(&db);
    assert_eq!(
        countries(&config, &db)
            .iter()
            .find(|c| c.code == "US")
            .unwrap()
            .status,
        "blocked"
    );
    config.enabled = false;
    let us = countries(&config, &db)
        .into_iter()
        .find(|c| c.code == "US")
        .unwrap();
    assert!(us.blocked);
    assert_eq!(us.status, "allowed");
}

#[test]
fn csv_handles_bom_crlf_quoted_names_and_exact_ipv6_endpoints() {
    let data = "\u{feff}ip_from,ip_to,country_code,country_name\r\n\"340282366920938463463374607431768211450\",\"340282366920938463463374607431768211455\",\"ZZ\",\"A, \"\"Quoted\"\" Place\"\r\n";
    let db = parse_csv(data.as_bytes(), None).unwrap();
    assert_eq!(db.summary.family, GeoFamily::Ipv6);
    assert_eq!(db.ranges[0].end, u128::MAX);
    assert_eq!(db.summary.countries[0].name, "A, \"Quoted\" Place");
    assert!(parse_csv(data.as_bytes(), Some(GeoFamily::Ipv4)).is_err());
    let db = parse_csv(b"0,4294967295,ZZ,Example", Some(GeoFamily::Ipv6)).unwrap();
    assert_eq!(db.summary.family, GeoFamily::Ipv6);
}

#[test]
fn malformed_ambiguous_or_conflicting_geo_data_is_rejected() {
    for data in [
        "20,10,US,United States",
        "-1,10,US,United States",
        "0,340282366920938463463374607431768211456,US,United States",
        "0,10,US,United States\n10,20,CA,Canada",
        "0,10,US,United States\n0,10,US,United States",
        "0,10,US,United States\n11,20,US,Other Name",
        "0,10,us,United States",
        "0,10,-,Unknown",
        "0,10,US,\"Unterminated",
        "0,10,US,\"Name\"junk",
        "0,10,US,\"New\nLine\"",
        "0,10,US,Name\n11,20,CA,Canada,extra",
        "ip_from,ip_to,country_code,country_name\n",
    ] {
        assert!(
            parse_csv(data.as_bytes(), None).is_err(),
            "accepted {data:?}"
        );
    }
}

#[test]
fn extended_csv_columns_are_bounded_and_country_ranges_sort_safely() {
    let db = parse_csv(
        b"20,30,CA,Canada,unused\n0,19,US,United States,unused",
        None,
    )
    .unwrap();
    assert_eq!(db.ranges[0].start, 0);
    assert_eq!(db.ranges[1].start, 20);
    assert_eq!(db.summary.countries[0].code, "CA");
    let oversized = format!("0,1,US,{}", "a".repeat(257));
    assert!(parse_csv(oversized.as_bytes(), None).is_err());
}

#[test]
fn geo_enforcement_is_an_independent_scoped_deny_stage() {
    let db = parse_csv(csv(), None).unwrap();
    let config = active_geo(&db);
    let nft = compile_nft(&config, Some(&db), &interfaces()).unwrap();
    assert!(nft.contains("hook forward priority -20"));
    assert!(nft.contains("iifname { \"wan0\" } ip saddr @blocked counter drop"));
    assert!(nft.contains("oifname { \"wan0\" } ip daddr @blocked counter drop"));
    assert!(nft.contains("0.0.0.100-0.0.0.199"));
    assert!(nft.contains("0.0.1.44-0.0.1.143"));
    assert!(!nft.contains("ct state established"));
    assert!(!nft.contains("geo:wan-in:blocked\" accept"));
    assert!(!nft.contains("flush ruleset"));
    assert!(!nft.contains("lan0\" }"));
}

#[test]
fn unknown_policy_never_treats_reserved_rows_as_countries() {
    let db = parse_csv(csv(), None).unwrap();
    let mut config = active_geo(&db);
    config.unknown_action = UnknownAction::Block;
    let nft = compile_nft(&config, Some(&db), &interfaces()).unwrap();
    assert!(nft.contains("set known"));
    assert!(nft.contains("ip saddr != @known counter drop"));
    assert!(nft.contains("0.0.0.100-0.0.1.143"));
    assert!(nft.contains("iifname { \"wan0\" } meta nfproto ipv6 counter drop"));
    assert!(nft.contains("geo:wan-in:unknown:ipv6:uncovered"));
    assert!(!compile_nft(&active_geo(&db), Some(&db), &interfaces())
        .unwrap()
        .contains("uncovered"));
    config.blocked_countries.push("-".into());
    assert!(validate(&config, &interfaces()).is_err());
}

#[test]
fn geo_scope_and_database_references_are_validated_before_compilation() {
    let db = parse_csv(csv(), None).unwrap();
    let mut config = active_geo(&db);
    config.scopes[0].interfaces = vec!["wan0\" accept".into()];
    assert!(compile_nft(&config, Some(&db), &interfaces()).is_err());
    let mut config = active_geo(&db);
    config.scopes[0].chain = GeoChain::Output;
    assert!(validate(&config, &interfaces()).is_err());
    let mut config = active_geo(&db);
    config.blocked_countries.push("ZZ".into());
    assert!(compile_nft(&config, Some(&db), &interfaces()).is_err());
    let mut config = active_geo(&db);
    config.database_sha256 = Some("../other".into());
    assert!(validate(&config, &interfaces()).is_err());
    assert!(compile_nft(&active_geo(&db), None, &interfaces()).is_err());
    assert!(compile_nft(&GeoConfig::default(), None, &interfaces())
        .unwrap()
        .contains("table inet aegis_geo"));
}

#[test]
fn import_is_immutable_and_invalid_candidates_preserve_previous_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), None).unwrap();
    assert_eq!(summary, import_csv(dir.path(), csv(), None).unwrap());
    assert!(import_csv(dir.path(), csv(), Some(GeoFamily::Ipv6)).is_err());
    assert!(import_csv(dir.path(), b"broken", None).is_err());
    let loaded = load_database(dir.path(), &summary.sha256).unwrap();
    assert_eq!(loaded.summary, summary);
    assert_eq!(
        fs::read(
            dir.path()
                .join(format!("geo/databases/{}.csv", summary.sha256))
        )
        .unwrap(),
        csv()
    );
}

#[test]
fn exact_committed_geo_artifact_recovers_when_database_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), None).unwrap();
    let db = load_database(dir.path(), &summary.sha256).unwrap();
    let config = active_geo(&db);
    let compiled = compile_or_recover(dir.path(), &config, &interfaces()).unwrap();
    assert!(!compiled.recovered);
    remember_compiled(dir.path(), &config, &interfaces(), &compiled.nft).unwrap();
    fs::write(
        dir.path()
            .join(format!("geo/databases/{}.csv", summary.sha256)),
        b"corrupt",
    )
    .unwrap();
    assert!(load_database(dir.path(), &summary.sha256).is_err());
    let recovered = compile_or_recover(dir.path(), &config, &interfaces()).unwrap();
    assert!(recovered.recovered && recovered.database_error.is_some());
    assert_eq!(compiled.nft, recovered.nft);
    let mut changed = config.clone();
    changed.blocked_countries = vec!["CA".into()];
    assert!(compile_or_recover(dir.path(), &changed, &interfaces()).is_err());
    assert!(compile_or_recover(
        dir.path(),
        &config,
        &vec!["wan0".into(), "lan0".into(), "other0".into()]
    )
    .is_err());
}

#[test]
fn corrupt_geo_recovery_is_not_accepted_as_working_policy() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), None).unwrap();
    let db = load_database(dir.path(), &summary.sha256).unwrap();
    let config = active_geo(&db);
    let compiled = compile_or_recover(dir.path(), &config, &interfaces()).unwrap();
    remember_compiled(dir.path(), &config, &interfaces(), &compiled.nft).unwrap();
    let receipt = fs::read_dir(dir.path().join("geo/compiled"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    value["nft"] = "tampered".into();
    fs::write(receipt, serde_json::to_vec(&value).unwrap()).unwrap();
    fs::remove_file(
        dir.path()
            .join(format!("geo/databases/{}.csv", summary.sha256)),
    )
    .unwrap();
    assert!(compile_or_recover(dir.path(), &config, &interfaces()).is_err());
}

#[cfg(unix)]
#[test]
fn geo_database_symlinks_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let summary = import_csv(dir.path(), csv(), None).unwrap();
    let path = dir
        .path()
        .join(format!("geo/databases/{}.csv", summary.sha256));
    let saved = dir.path().join("saved.csv");
    fs::rename(&path, &saved).unwrap();
    std::os::unix::fs::symlink(saved, path).unwrap();
    assert!(load_database(dir.path(), &summary.sha256).is_err());
}

fn queue_class(id: u16, rate: u64, ceil: u64) -> qos::QosClass {
    qos::QosClass {
        id,
        parent: None,
        rate_kbit: rate,
        ceil_kbit: ceil,
        priority: 4,
        burst_bytes: 65536,
        quantum: 1514,
        fq_codel: qos::FqCodelConfig::default(),
        tx_queue: None,
    }
}

fn qos_config(direction: qos::Direction) -> qos::QosConfig {
    qos::QosConfig {
        enabled: true,
        vlan_priority_maps: vec![],
        links: vec![qos::QosLink {
            interface: "wan0".into(),
            direction,
            bandwidth_kbit: 10000,
            default_class: 20,
            classes: vec![queue_class(10, 2000, 10000), queue_class(20, 8000, 10000)],
        }],
        rules: vec![qos::QosRule {
            id: "voice".into(),
            enabled: true,
            interface: "wan0".into(),
            direction,
            family: qos::Family::Any,
            source: String::new(),
            destination: String::new(),
            protocol: qos::Protocol::Udp,
            source_port: None,
            destination_port: Some(5060),
            dscp_match: None,
            class_id: 10,
            set_dscp: Some(46),
            set_priority: Some(6),
            save_connection_mark: direction == qos::Direction::Egress,
        }],
    }
}

#[test]
fn vlan_pcp_maps_have_distinct_ingress_and_egress_bounds() {
    let mut config = qos::QosConfig::default();
    config.enabled = true;
    config.vlan_priority_maps.push(qos::VlanPriorityMap {
        interface: "wan0".into(),
        ingress: vec![qos::PriorityPair { from: 6, to: 9 }],
        egress: vec![qos::PriorityPair { from: 9, to: 6 }],
    });
    assert!(qos::validate(&config, &interfaces()).is_ok());
    assert!(qos::plan(&config, &interfaces()).unwrap().links.is_empty());
    assert_eq!(
        qos::plan(&config, &interfaces())
            .unwrap()
            .vlan_priority_maps
            .len(),
        1
    );
    config.vlan_priority_maps[0].ingress[0].from = 8;
    assert!(qos::validate(&config, &interfaces()).is_err());
    config.vlan_priority_maps[0].ingress[0].from = 6;
    config.vlan_priority_maps[0].egress[0].to = 8;
    assert!(qos::validate(&config, &interfaces()).is_err());
    config.vlan_priority_maps[0].egress[0].to = 6;
    config.vlan_priority_maps[0]
        .egress
        .push(qos::PriorityPair { from: 9, to: 2 });
    assert!(qos::validate(&config, &interfaces()).is_err());
}

#[test]
fn transmit_queue_selection_is_an_egress_leaf_action() {
    let mut config = qos_config(qos::Direction::Egress);
    config.links[0].classes[0].tx_queue = Some(1);
    let native = qos::plan(&config, &interfaces()).unwrap();
    assert!(native.links[0].commands.iter().any(|c| c
        .args
        .windows(3)
        .any(|a| a == ["skbedit", "queue_mapping", "1"])));
    config.links[0].classes[0].tx_queue = Some(4096);
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut ingress = qos_config(qos::Direction::Ingress);
    ingress.links[0].classes[0].tx_queue = Some(0);
    assert!(qos::validate(&ingress, &interfaces()).is_err());
}

#[test]
fn qos_egress_preserves_other_marks_and_ecns_and_has_bounded_default() {
    let config = qos_config(qos::Direction::Egress);
    let nft = qos::compile_nft(&config, &interfaces()).unwrap();
    assert!(nft.contains("meta mark & 0xf000ffff"));
    assert!(nft.contains("ct mark & 0xf000ffff"));
    assert!(nft.contains("ip dscp set 46"));
    assert!(nft.contains("ip6 dscp set 46"));
    assert!(!nft.contains("ip tos set"));
    assert!(nft.contains("hook postrouting priority -140"));
    assert!(nft.contains("0x00140000"));
    assert!(!nft.contains("queue num"));
    let plan = qos::plan(&config, &interfaces()).unwrap();
    let commands = &plan.links[0].commands;
    assert!(commands
        .iter()
        .any(|c| c.args.windows(2).any(|p| p == ["htb", "default"])));
    assert!(
        commands
            .iter()
            .filter(|c| c.args.contains(&"fq_codel".to_string()))
            .count()
            == 2
    );
    assert!(commands
        .iter()
        .any(|c| c.args.contains(&"0x000a0000/0x0fff0000".to_string())));
    assert!(commands
        .iter()
        .all(|c| !c.args.iter().any(|a| a.contains(';') || a.contains('$'))));
}

#[test]
fn ingress_classifies_before_ifb_and_preserves_ecn() {
    let config = qos_config(qos::Direction::Ingress);
    let plan = qos::plan(&config, &interfaces()).unwrap();
    let link = &plan.links[0];
    assert_eq!(link.device, qos::ifb_name("wan0"));
    assert!(link.device.len() <= 15);
    let strings: Vec<_> = link.commands.iter().map(|c| c.args.join(" ")).collect();
    assert!(strings
        .iter()
        .any(|s| s.contains("flower skip_hw ip_proto udp dst_port 5060 action skbedit mark")));
    assert!(strings
        .iter()
        .any(|s| s
            .contains("ip dsfield set 184 retain 0xfc pipe action csum ip4h pipe action mirred")));
    assert!(strings
        .iter()
        .any(|s| s.contains("ip6 traffic_class set 184 retain 0xfc pipe action mirred")));
    assert!(strings
        .iter()
        .any(|s| s.contains("matchall skip_hw action skbedit mark 0x00140000/0x0fff0000")));
    assert!(strings
        .iter()
        .any(|s| s.ends_with(&format!("mirred egress redirect dev {}", link.device))));
    assert!(!qos::compile_nft(&config, &interfaces())
        .unwrap()
        .contains("jump classify_"));
}

#[test]
fn qos_rejects_overcommit_cycles_and_class_handle_bypasses() {
    let mut config = qos_config(qos::Direction::Egress);
    config.links[0].classes[1].rate_kbit = 9000;
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut config = qos_config(qos::Direction::Egress);
    config.links[0].classes[0].parent = Some(20);
    config.links[0].classes[1].parent = Some(10);
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut config = qos_config(qos::Direction::Egress);
    config.rules[0].set_priority = Some(0xae610001);
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut config = qos_config(qos::Direction::Egress);
    config.links[0].default_class = 999;
    assert!(qos::validate(&config, &interfaces()).is_err());
}

#[test]
fn qos_rejects_ambiguous_classifiers_and_unknown_resources() {
    let mut config = qos_config(qos::Direction::Ingress);
    config.rules[0].save_connection_mark = true;
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut config = qos_config(qos::Direction::Egress);
    config.rules[0].protocol = qos::Protocol::Any;
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut config = qos_config(qos::Direction::Egress);
    config.rules[0].source = "10.0.0.0/8".into();
    config.rules[0].destination = "2001:db8::/32".into();
    assert!(qos::validate(&config, &interfaces()).is_err());
    let mut config = qos_config(qos::Direction::Egress);
    config.links[0].interface = "wan0;rm".into();
    assert!(qos::validate(&config, &interfaces()).is_err());
    assert!(qos::plan(&qos::QosConfig::default(), &interfaces())
        .unwrap()
        .links
        .is_empty());
}

#[test]
fn hierarchical_qos_plan_orders_parents_and_only_classifies_leaves() {
    let mut config = qos_config(qos::Direction::Egress);
    config.links[0]
        .classes
        .insert(0, queue_class(30, 10000, 10000));
    config.links[0].classes[1].parent = Some(30);
    config.links[0].classes[2].parent = Some(30);
    let plan = qos::plan(&config, &interfaces()).unwrap();
    let commands: Vec<_> = plan.links[0]
        .commands
        .iter()
        .map(|c| c.args.join(" "))
        .collect();
    let parent = commands
        .iter()
        .position(|s| s.contains("classid ae61:1e"))
        .unwrap();
    let child = commands
        .iter()
        .position(|s| s.contains("classid ae61:a"))
        .unwrap();
    assert!(parent < child);
    assert!(commands.iter().filter(|s| s.contains("fq_codel")).count() == 2);
    config.rules[0].class_id = 30;
    assert!(qos::validate(&config, &interfaces()).is_err());
}

#[test]
fn native_apply_requires_the_dedicated_appliance_boundary() {
    if unsafe { libc::geteuid() } != 0 {
        let dir = tempfile::tempdir().unwrap();
        assert!(qos::apply(
            dir.path(),
            &qos_config(qos::Direction::Egress),
            &interfaces()
        )
        .is_err());
    }
}

#[test]
#[ignore = "requires explicitly supplied uploaded IP2Location CSV path"]
fn supplied_ip2location_database_full_import() {
    let input = std::env::var("AEGIS_GEO_CSV").expect("set AEGIS_GEO_CSV to a supplied CSV");
    let bytes =
        storage::read_bounded(std::path::Path::new(&input), MAX_UPLOAD_BYTES as u64).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let imported = import_csv(dir.path(), &bytes, None).unwrap();
    let db = load_database(dir.path(), &imported.sha256).unwrap();
    assert!(db.summary.row_count > 100_000 && db.summary.country_count > 200);
    let mut config = active_geo(&db);
    config.blocked_countries = db
        .summary
        .countries
        .iter()
        .map(|c| c.code.clone())
        .collect();
    let nft = compile_nft(&config, Some(&db), &interfaces()).unwrap();
    assert!(nft.len() < MAX_COMPILED_BYTES);
    remember_compiled(dir.path(), &config, &interfaces(), &nft).unwrap();
    eprintln!(
        "uploaded Geo database: {} rows, {} countries, {} bytes, SHA256 {}",
        db.summary.row_count, db.summary.country_count, db.summary.bytes, db.summary.sha256
    );
}
