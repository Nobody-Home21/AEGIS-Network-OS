use aegis::{
    content_scan::{self, EngineIdentity, Verdict},
    utm::{self, UtmConfig, UtmPaths},
};

#[test]
fn defaults_are_disabled_and_validate() {
    let config = UtmConfig::default();
    assert!(!config.enabled);
    assert!(config.antivirus.enabled);
    assert!(!config.antivirus.automatic_updates);
    assert!(!config.cache.enabled);
    assert!(utm::validate(&config).is_ok());
    assert_eq!(serde_json::from_str::<UtmConfig>("{}").unwrap(), config);
    assert!(serde_json::from_str::<UtmConfig>(r#"{"shell_command":"id"}"#).is_err());
}

#[test]
fn legacy_ca_preference_becomes_an_explicit_generation_default() {
    let legacy = r#"{"proxy":{"tls":{"certificate_validity_days":180}}}"#;
    let mut config: UtmConfig = serde_json::from_str(legacy).unwrap();
    assert_eq!(config.proxy.tls.ca_default_validity_days, 180);
    assert_eq!(
        utm::ca_generation_days(&config.proxy.tls, None).unwrap(),
        180
    );
    assert_eq!(
        utm::ca_generation_days(&config.proxy.tls, Some(30)).unwrap(),
        30
    );
    for days in [0, 826] {
        assert!(utm::ca_generation_days(&config.proxy.tls, Some(days)).is_err());
    }
    let normalized = serde_json::to_value(&config).unwrap();
    assert_eq!(normalized["proxy"]["tls"]["ca_default_validity_days"], 180);
    assert!(normalized["proxy"]["tls"]
        .get("certificate_validity_days")
        .is_none());
    assert_eq!(
        serde_json::from_value::<UtmConfig>(normalized).unwrap(),
        config
    );
    assert!(serde_json::from_str::<UtmConfig>(
        r#"{"proxy":{"tls":{"certificate_validity_days":180,"ca_default_validity_days":180}}}"#
    )
    .is_err());

    let paths = UtmPaths::new(std::path::Path::new("/tmp/utm-ca-preference"));
    config.proxy.tls.enabled = true;
    let before = utm::compile(&config, &paths).unwrap();
    config.proxy.tls.ca_default_validity_days = 90;
    let after = utm::compile(&config, &paths).unwrap();
    // Editing a creation preference cannot rewrite active native TLS behavior
    // or masquerade as a generated-leaf lifetime cap.
    assert_eq!(before.squid, after.squid);
    assert!(!after.squid.contains("sslproxy_cert_adapt"));
    let status = utm::status(&config, &paths, false);
    assert_eq!(status["ca_generation"]["default_validity_days"], 90);
    assert_eq!(status["ca_generation"]["changes_current_ca"], false);
    assert_eq!(status["ca_generation"]["caps_bumped_leaf_lifetime"], false);
}

#[test]
fn optional_signature_updater_requires_explicit_enable_and_preserves_scan_controls() {
    let mut config = UtmConfig::default();
    assert!(utm::enabled_service_names(&config).is_empty());
    config.enabled = true;
    assert_eq!(
        utm::enabled_service_names(&config),
        ["clamd", "icap", "squid"]
    );
    config.antivirus.automatic_updates = true;
    config.antivirus.update_checks_per_day = 24;
    assert_eq!(
        utm::enabled_service_names(&config),
        ["clamd", "freshclam", "icap", "squid"]
    );
    let paths = UtmPaths::new(std::path::Path::new("/tmp/utm-update-policy"));
    let compiled = utm::compile(&config, &paths).unwrap();
    assert!(compiled.freshclam.contains("\nChecks 24\n"));
    assert!(compiled.freshclam.contains("\nNotifyClamd "));
    assert!(compiled.squid.contains("bypass=off"));

    config.antivirus.automatic_updates = false;
    assert_eq!(
        utm::enabled_service_names(&config),
        ["clamd", "icap", "squid"]
    );
    // A retained schedule is still used for a manual update configuration;
    // disabling its daemon neither deletes it nor bypasses mandatory scans.
    let manual = utm::compile(&config, &paths).unwrap();
    assert_eq!(manual.freshclam, compiled.freshclam);
    assert_eq!(manual.squid, compiled.squid);

    config.redis.enabled = true;
    config.antivirus.enabled = false;
    config.antivirus.automatic_updates = true;
    assert_eq!(utm::enabled_service_names(&config), ["redis", "squid"]);
    let retained =
        serde_json::from_str::<UtmConfig>(&serde_json::to_string(&config).unwrap()).unwrap();
    assert!(retained.antivirus.automatic_updates);
    assert_eq!(retained.antivirus.update_checks_per_day, 24);
    config.enabled = false;
    assert!(utm::enabled_service_names(&config).is_empty());
    let status = utm::status(&config, &paths, false);
    assert_eq!(status["automatic_signature_updates"]["configured"], true);
    assert_eq!(status["automatic_signature_updates"]["enabled"], false);
    assert!(status["automatic_signature_updates"]["owned_running"].is_null());
    assert_eq!(
        status["automatic_signature_updates"]["manual_update_requires_this_switch"],
        false
    );
}

#[test]
fn updater_schedule_is_bounded_and_absence_never_enables_network_updates() {
    let legacy: UtmConfig =
        serde_json::from_str(r#"{"enabled":true,"antivirus":{"enabled":true}}"#).unwrap();
    assert!(!legacy.antivirus.automatic_updates);
    assert_eq!(legacy.antivirus.update_checks_per_day, 12);
    assert!(!utm::enabled_service_names(&legacy).contains(&"freshclam"));
    for checks in [0, 51, 255] {
        let mut invalid = legacy.clone();
        invalid.antivirus.update_checks_per_day = checks;
        assert!(utm::validate(&invalid).is_err());
    }
    for checks in [1, 50] {
        let mut valid = legacy.clone();
        valid.antivirus.update_checks_per_day = checks;
        assert!(utm::validate(&valid).is_ok());
    }
}

#[cfg(unix)]
#[test]
fn native_zero_exit_with_fatal_diagnostic_is_rejected() {
    let result = utm::run_native(
        std::path::Path::new("/bin/sh"),
        &[
            "-c".into(),
            "printf 'FATAL: unavailable support file\\n' >&2; exit 0".into(),
        ],
        2,
    );
    assert!(result.is_err());
}

#[test]
fn user_input_cannot_become_squid_syntax() {
    let mut config = UtmConfig::default();
    config.proxy.listen_address = "127.0.0.1\nhttp_access allow all".into();
    assert!(utm::validate(&config).is_err());
    config = UtmConfig::default();
    config.proxy.tls.enabled = true;
    config.proxy.tls.splice_domains = vec!["example.com\nhttp_access allow all".into()];
    assert!(utm::validate(&config).is_err());
    config.proxy.tls.splice_domains = vec![".example.com".into()];
    assert!(utm::validate(&config).is_err());
    config.proxy.tls.splice_domains = vec!["example.com".into()];
    assert!(utm::validate(&config).is_ok());
}

#[test]
fn open_proxy_and_noncanonical_networks_are_rejected() {
    for network in ["0.0.0.0/0", "::/0", "192.168.1.2/24", "224.0.0.0/4"] {
        let mut config = UtmConfig::default();
        config.proxy.allowed_networks = vec![network.into()];
        assert!(utm::validate(&config).is_err(), "{network}");
    }
    for address in [
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "255.255.255.255",
        "proxy.example",
    ] {
        let mut config = UtmConfig::default();
        config.proxy.listen_address = address.into();
        assert!(utm::validate(&config).is_err(), "{address}");
    }
}

#[test]
fn strict_inspection_rejects_http_object_cache_but_allows_redis() {
    let mut config = UtmConfig::default();
    config.enabled = true;
    config.cache.enabled = true;
    assert!(utm::validate(&config).is_err());
    config.cache.enabled = false;
    config.redis.enabled = true;
    let compiled = utm::compile(&config, &UtmPaths::new(std::path::Path::new("/tmp/utm"))).unwrap();
    assert!(compiled.mandatory_scan && !compiled.http_cache_active);
    assert!(compiled.squid.contains("bypass=off"));
    assert!(compiled.squid.contains("icap_preview_enable off"));
    assert!(compiled.squid.contains("cache deny all"));
    assert!(!compiled.squid.contains("cache_dir "));
    assert!(compiled.redis.contains("port 0\n"));
    assert!(compiled.redis.contains("-@all +get +set +ping"));
    assert!(!compiled.redis.contains("+@all"));
}

#[test]
fn optional_http_cache_is_real_rock_configuration() {
    let mut config = UtmConfig::default();
    config.antivirus.enabled = false;
    config.cache.enabled = true;
    let compiled = utm::compile(&config, &UtmPaths::new(std::path::Path::new("/tmp/utm"))).unwrap();
    assert!(compiled.http_cache_active && !compiled.mandatory_scan);
    assert!(compiled.squid.contains("cache_dir rock "));
    assert!(!compiled.squid.contains("icap_service "));
}

#[test]
fn tls_compiler_keeps_upstream_verification_and_records_exemptions() {
    let mut config = UtmConfig::default();
    config.proxy.tls.enabled = true;
    config.proxy.tls.splice_domains = vec!["mtls.example".into()];
    let compiled = utm::compile(&config, &UtmPaths::new(std::path::Path::new("/tmp/utm"))).unwrap();
    assert!(compiled.squid.contains("sslproxy_cert_error deny all"));
    assert!(!compiled.squid.contains("DONT_VERIFY_PEER"));
    assert!(compiled.squid.contains("ssl_bump splice aegis_tls_exempt"));
    assert!(compiled.squid.contains("ssl_bump bump all"));
    assert!(
        compiled.squid.find("ai-acls.conf").unwrap()
            < compiled
                .squid
                .find("http_access allow aegis_clients")
                .unwrap()
    );
}

#[test]
fn upstream_ca_bundle_is_public_bounded_and_additive() {
    let certificate = include_str!("ai_test_ca.pem");
    let mut config = UtmConfig::default();
    config.proxy.tls.enabled = true;
    config.proxy.tls.upstream_ca_certificates_pem = vec![certificate.into()];
    let compiled = utm::compile(&config, &UtmPaths::new(std::path::Path::new("/tmp/utm"))).unwrap();
    assert!(compiled
        .squid
        .contains("default-ca=on cafile=/tmp/utm/utm-run/upstream-ca-bundle.pem"));
    assert!(!compiled.squid.contains("DONT_VERIFY"));
    config
        .proxy
        .tls
        .upstream_ca_certificates_pem
        .push(certificate.trim().into());
    assert!(utm::validate(&config).is_err());
    config.proxy.tls.upstream_ca_certificates_pem = vec![format!(
        "{certificate}\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
    )];
    assert!(utm::validate(&config).is_err());
    config.proxy.tls.upstream_ca_certificates_pem =
        vec!["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into()];
    assert!(utm::validate(&config).is_err());
}

#[test]
fn clamd_limits_are_blocking_not_clean() {
    let compiled = utm::compile(
        &UtmConfig::default(),
        &UtmPaths::new(std::path::Path::new("/tmp/utm")),
    )
    .unwrap();
    assert!(compiled.clamd.contains("AlertExceedsMax yes"));
    assert!(compiled.clamd.contains("AlertEncrypted yes"));
    assert!(compiled.clamd.contains("MaxRecursion 12"));
    assert!(compiled.clamd.contains("StreamMaxLength 33554432"));
    assert!(!compiled.clamd.contains("TCPSocket"));
}

#[test]
fn content_verdicts_do_not_fail_open() {
    assert_eq!(
        content_scan::parse_clamd_verdict("stream: OK\0").unwrap().0,
        Verdict::Clean
    );
    assert_eq!(
        content_scan::parse_clamd_verdict("stream: Eicar-Signature FOUND\0")
            .unwrap()
            .0,
        Verdict::Malware
    );
    assert_eq!(
        content_scan::parse_clamd_verdict("stream: Heuristics.Encrypted.Zip FOUND")
            .unwrap()
            .0,
        Verdict::Unscannable
    );
    assert_eq!(
        content_scan::parse_clamd_verdict("stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND")
            .unwrap()
            .0,
        Verdict::LimitExceeded
    );
    assert_eq!(
        content_scan::parse_clamd_verdict("INSTREAM size limit exceeded. ERROR")
            .unwrap()
            .0,
        Verdict::LimitExceeded
    );
    assert_eq!(
        content_scan::parse_clamd_verdict("stream: scan failed ERROR")
            .unwrap()
            .0,
        Verdict::ScannerUnavailable
    );
    for text in [
        "OK",
        "",
        "stream: OK but failed",
        "stream: FOUND",
        "unknown: OK",
    ] {
        assert!(content_scan::parse_clamd_verdict(text).is_err(), "{text}");
    }
}

#[test]
fn verdict_cache_identity_changes_with_every_security_epoch() {
    let identity = EngineIdentity {
        version: "ClamAV 1.4".into(),
        signature_generation: 1,
        signature_timestamp: 1,
        identity_digest: "a".repeat(64),
    };
    let first =
        content_scan::verdict_cache_key(&"b".repeat(64), &identity, &"c".repeat(64)).unwrap();
    let mut newer = identity.clone();
    newer.identity_digest = "d".repeat(64);
    assert_ne!(
        first,
        content_scan::verdict_cache_key(&"b".repeat(64), &newer, &"c".repeat(64)).unwrap()
    );
    assert_ne!(
        first,
        content_scan::verdict_cache_key(&"b".repeat(64), &identity, &"e".repeat(64)).unwrap()
    );
    assert_ne!(
        first,
        content_scan::verdict_cache_key(&"f".repeat(64), &identity, &"c".repeat(64)).unwrap()
    );
    assert!(content_scan::verdict_cache_key("bogus", &identity, &"c".repeat(64)).is_err());
}

#[test]
fn scanner_identity_requires_fresh_valid_database() {
    let date = chrono::NaiveDateTime::parse_from_str("2026-11-25 00:00:00", "%Y-%m-%d %H:%M:%S")
        .unwrap()
        .and_utc()
        .timestamp() as u64;
    let reply = "ClamAV 1.4.3/27845/Wed Nov 25 00:00:00 2026";
    assert!(content_scan::parse_engine_identity(reply, date + 600, 72).is_ok());
    assert!(content_scan::parse_engine_identity(reply, date + 73 * 3600, 72).is_err());
    assert!(content_scan::parse_engine_identity(reply, date - 600, 72).is_err());
    assert!(content_scan::parse_engine_identity("ClamAV 1.4.3", date, 72).is_err());
    assert!(content_scan::parse_engine_identity(
        "ClamAV 1.4.3/0/Wed Nov 25 00:00:00 2026",
        date,
        72
    )
    .is_err());
}

#[test]
fn proxy_firewall_rules_are_scoped_and_disabled_by_default() {
    let mut config = UtmConfig::default();
    assert!(utm::firewall_input_rules(&config).unwrap().is_empty());
    config.enabled = true;
    config.proxy.listen_address = "192.168.10.1".into();
    config.proxy.allowed_networks = vec!["192.168.10.0/24".into()];
    let input = utm::firewall_input_rules(&config).unwrap();
    assert!(input.contains("ip saddr 192.168.10.0/24 ip daddr 192.168.10.1 tcp dport 3128"));
    let forward = utm::firewall_forward_rules(&config).unwrap();
    assert!(forward.contains("tcp dport { 80, 443 }"));
    assert!(forward.contains("udp dport 443"));
    config.proxy.enforce_proxy = false;
    assert!(utm::firewall_forward_rules(&config).unwrap().is_empty());
}

#[test]
fn compiled_paths_cannot_inject_native_directives() {
    let paths = UtmPaths {
        data: "/tmp/utm\ncache allow all".into(),
        run: "/tmp/run".into(),
    };
    assert!(utm::compile(&UtmConfig::default(), &paths).is_err());
}

#[test]
fn ca_generation_and_mismatch_rejection_preserve_original() {
    if !std::path::Path::new("/usr/bin/openssl").is_file() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let paths = UtmPaths::new(dir.path());
    let generated = utm::generate_ca(&paths, 2).unwrap();
    assert_eq!(generated["available"], true);
    let cert = std::fs::read(paths.ca_cert()).unwrap();
    let key = std::fs::read(paths.ca_key()).unwrap();
    assert!(utm::import_ca(&paths, &cert, b"not a private key").is_err());
    assert_eq!(std::fs::read(paths.ca_cert()).unwrap(), cert);
    assert_eq!(std::fs::read(paths.ca_key()).unwrap(), key);
    assert!(utm::verify_ca(&paths).is_ok());
}

#[test]
fn a_subject_string_cannot_impersonate_ca_extensions() {
    if !std::path::Path::new("/usr/bin/openssl").is_file() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let certificate = dir.path().join("not-ca.pem");
    let key = dir.path().join("not-ca.key");
    let output = std::process::Command::new("/usr/bin/openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=CA:TRUE Certificate Sign",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=digitalSignature",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(utm::verify_public_ca_certificate(&certificate).is_err());
    let paths = UtmPaths::new(dir.path());
    assert!(utm::import_ca(
        &paths,
        &std::fs::read(certificate).unwrap(),
        &std::fs::read(key).unwrap()
    )
    .is_err());
}

#[test]
fn containment_expiry_restores_proxy_acl() {
    let dir = tempfile::tempdir().unwrap();
    let paths = UtmPaths::new(dir.path());
    let action = aegis::policy::ActiveAction {
        proposal: aegis::policy::Proposal {
            id: "block-1".into(),
            policy_revision: 1,
            action: "block_host".into(),
            target: "192.168.10.20".into(),
            duration_seconds: 60,
            reason: "test".into(),
            evidence_ids: vec![],
            zone: "lan".into(),
        },
        created_at: 100,
        expires_at: 160,
    };
    utm::sync_actions(&paths, &[], &[action.clone()], 120, false).unwrap();
    assert!(std::fs::read_to_string(paths.run.join("ai-acls.conf"))
        .unwrap()
        .contains("192.168.10.20"));
    utm::sync_actions(&paths, &[], &[action], 161, false).unwrap();
    assert!(!std::fs::read_to_string(paths.run.join("ai-acls.conf"))
        .unwrap()
        .contains("192.168.10.20"));
    // Expiry refreshes must be repeatable on the same lifecycle lock inode.
    // No lingering File descriptor may prevent a subsequent expiration check.
    for _ in 0..32 {
        utm::sync_actions(&paths, &[], &[], 162, false).unwrap();
    }
}


#[cfg(unix)]
#[test]
fn expiry_does_not_weaken_a_previous_acl_during_a_real_lock_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let paths = UtmPaths::new(dir.path());
    let active = aegis::policy::ActiveAction {
        proposal: aegis::policy::Proposal {
            id: "lock-expiry".into(),
            policy_revision: 1,
            action: "block_host".into(),
            target: "192.168.10.20".into(),
            duration_seconds: 60,
            reason: "lock test".into(),
            evidence_ids: vec![],
            zone: "lan".into(),
        },
        created_at: 100,
        expires_at: 160,
    };
    utm::sync_actions(&paths, &[], &[active.clone()], 120, false).unwrap();
    let acl_path = paths.run.join("ai-acls.conf");
    let previous = std::fs::read(&acl_path).unwrap();
    // A completed refresh must relinquish its lifecycle lock. On busy CI
    // filesystems, a just-closed flock can briefly report EAGAIN: retry only
    // this transient result for a bounded interval, and fail with a useful
    // diagnostic if the lock is actually leaked. The second sync below must
    // still fail closed while this independent descriptor owns the lock.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(paths.run.join("operation.lock"))
        .unwrap();
    let started = std::time::Instant::now();
    loop {
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => break,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && started.elapsed() < std::time::Duration::from_secs(2) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!(
                "UTM lifecycle lock was not available after sync_actions: {error}"
            ),
        }
    }
    let error = utm::sync_actions(&paths, &[], &[active.clone()], 161, false)
        .expect_err("expiry must never bypass a busy lifecycle lock");
    assert!(error.to_string().contains("another UTM lifecycle operation"));
    assert_eq!(std::fs::read(&acl_path).unwrap(), previous);
    drop(lock);
    utm::sync_actions(&paths, &[], &[active], 161, false).unwrap();
    assert!(!std::fs::read_to_string(acl_path).unwrap().contains("192.168.10.20"));
}

#[test]
fn destination_containment_is_scoped_to_the_requested_zone() {
    let dir = tempfile::tempdir().unwrap();
    let paths = UtmPaths::new(dir.path());
    let interfaces = vec![
        aegis::policy::Interface {
            name: "lan0".into(),
            zone: "lan".into(),
            addresses: vec!["192.168.10.1/24".into()],
            dhcp_client: false,
        },
        aegis::policy::Interface {
            name: "guest0".into(),
            zone: "guest".into(),
            addresses: vec!["192.168.20.1/24".into()],
            dhcp_client: false,
        },
    ];
    let action = aegis::policy::ActiveAction {
        proposal: aegis::policy::Proposal {
            id: "destination-1".into(),
            policy_revision: 1,
            action: "block_destination".into(),
            target: "203.0.113.20".into(),
            duration_seconds: 60,
            reason: "test".into(),
            evidence_ids: vec![],
            zone: "lan".into(),
        },
        created_at: 100,
        expires_at: 160,
    };
    utm::sync_actions(&paths, &interfaces, &[action.clone()], 120, false).unwrap();
    let acl = std::fs::read_to_string(paths.run.join("ai-acls.conf")).unwrap();
    assert!(acl.contains("acl aegis_ai_zone_0 src 192.168.10.0/24"));
    assert!(acl.contains("http_access deny aegis_ai_zone_0 aegis_ai_dst_0"));
    assert!(!acl.contains("192.168.20.0/24"));
    let target = Some("203.0.113.20".parse().unwrap());
    let client = Some("192.168.10.5".parse().unwrap());
    assert!(utm::content_containment(&paths, client, target, 120)
        .unwrap()
        .is_some());
    assert!(
        utm::content_containment(&paths, Some("192.168.20.5".parse().unwrap()), target, 120)
            .unwrap()
            .is_none()
    );
    assert!(
        utm::content_containment(&paths, client, Some("203.0.113.21".parse().unwrap()), 120)
            .unwrap()
            .is_none()
    );
    assert!(utm::content_containment(&paths, client, None, 120).is_err());
    assert!(utm::content_containment(&paths, client, target, 161)
        .unwrap()
        .is_none());
    let mut ambiguous = interfaces;
    ambiguous[1].addresses = vec!["192.168.10.2/24".into()];
    assert!(utm::sync_actions(&paths, &ambiguous, &[action], 120, false).is_err());
    assert_eq!(
        std::fs::read_to_string(paths.run.join("ai-acls.conf")).unwrap(),
        acl
    );
}

#[tokio::test]
async fn incomplete_or_unsupported_objects_block_before_scanner_access() {
    let dir = tempfile::tempdir().unwrap();
    let paths = UtmPaths::new(dir.path());
    let input = dir.path().join("object");
    std::fs::write(&input, b"plain test content").unwrap();
    let config = UtmConfig::default();
    for context in [
        content_scan::ObjectContext {
            complete: false,
            ..Default::default()
        },
        content_scan::ObjectContext {
            http_status: 206,
            ..Default::default()
        },
        content_scan::ObjectContext {
            content_encoding: "br".into(),
            ..Default::default()
        },
        content_scan::ObjectContext {
            declared_length: Some(999),
            ..Default::default()
        },
    ] {
        let verdict = content_scan::scan_file(&config, &paths, &input, &context)
            .await
            .unwrap();
        assert_eq!(verdict.verdict, Verdict::Unscannable);
        assert!(!verdict.allowed());
    }
    let verdict = content_scan::scan_file(&config, &paths, &input, &Default::default())
        .await
        .unwrap();
    assert_eq!(verdict.verdict, Verdict::ScannerUnavailable);
}

#[cfg(unix)]
#[tokio::test]
async fn scan_refuses_symlink_source() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("object");
    let link = dir.path().join("link");
    std::fs::write(&input, b"test").unwrap();
    std::os::unix::fs::symlink(&input, &link).unwrap();
    assert!(content_scan::scan_file(
        &UtmConfig::default(),
        &UtmPaths::new(dir.path()),
        &link,
        &Default::default()
    )
    .await
    .is_err());
}

/// A reproducible fixture for checking the actual generated files with native
/// packaged engines. This is deliberately separate from a native pass claim.
#[test]
#[ignore = "exports a native QA fixture; requires AEGIS_UTM_QA_DIR"]
fn export_native_qa_fixture() {
    let root = std::path::PathBuf::from(std::env::var("AEGIS_UTM_QA_DIR").unwrap());
    assert!(root.is_absolute());
    let paths = UtmPaths::new(&root);
    let mut config = UtmConfig::default();
    config.enabled = true;
    config.proxy.tls.enabled = true;
    config.proxy.tls.splice_domains = vec!["mtls.example".into()];
    config.redis.enabled = true;
    utm::generate_ca(&paths, 30).unwrap();
    config.proxy.tls.upstream_ca_certificates_pem =
        vec![std::fs::read_to_string(paths.ca_cert()).unwrap()];
    utm::write_compiled(&config, &paths).unwrap();
    let mut cache_config = config;
    cache_config.antivirus.enabled = false;
    cache_config.cache.enabled = true;
    std::fs::write(
        paths.run.join("squid-cache.conf"),
        utm::compile(&cache_config, &paths).unwrap().squid,
    )
    .unwrap();
}

#[test]
fn all_proxy_modes_pin_the_packaged_mime_support_path() {
    let paths = UtmPaths::new(std::path::Path::new("/tmp/aegis-mime-contract"));
    for (antivirus, cache, tls) in [
        (true, false, true),
        (false, true, true),
        (false, false, true),
        (false, false, false),
    ] {
        let mut config = UtmConfig::default();
        config.enabled = true;
        config.antivirus.enabled = antivirus;
        config.cache.enabled = cache;
        config.proxy.tls.enabled = tls;
        let compiled = utm::compile(&config, &paths).unwrap();
        assert_eq!(
            compiled
                .squid
                .lines()
                .filter(|line| line.starts_with("mime_table "))
                .collect::<Vec<_>>(),
            vec![format!("mime_table {}", utm::SQUID_MIME_TABLE)]
        );
        assert!(!compiled.squid.contains("mime_table /etc/squid/"));
        assert_eq!(
            compiled
                .squid
                .lines()
                .filter(|line| line.starts_with("pinger_enable "))
                .collect::<Vec<_>>(),
            vec!["pinger_enable off"]
        );
    }
}
