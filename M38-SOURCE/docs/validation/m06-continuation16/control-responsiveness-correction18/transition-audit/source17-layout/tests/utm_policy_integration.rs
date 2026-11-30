use aegis::{
    control::{self, Operation},
    geo, policy,
    runtime::{self, Runtime},
    server::{self, AppState},
};
use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn setup() -> (tempfile::TempDir, Runtime, Router, String) {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(dir.path()).unwrap();
    let app = server::router(Arc::new(AppState::new(rt.clone(), &token)));
    (dir, rt, app, token)
}
async fn call(app: &Router, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let r = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = r.status().as_u16();
    let bytes = axum::body::to_bytes(r.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn bounded_ca_call(
    app: &Router,
    token: &str,
    method: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    tokio::time::timeout(
        std::time::Duration::from_secs(75),
        call(app, token, method, path, body),
    )
    .await
    .expect("CA API request exceeded its bounded test deadline")
}

fn generated_ca_days(value: &Value) -> i64 {
    let details = value["details"].as_str().unwrap();
    let date = |prefix: &str| {
        let text = details
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap();
        chrono::NaiveDateTime::parse_from_str(text, "%b %e %H:%M:%S %Y GMT")
            .unwrap()
            .and_utc()
            .timestamp()
    };
    let seconds = date("notAfter=") - date("notBefore=");
    assert_eq!(seconds % 86_400, 0);
    seconds / 86_400
}

async fn ca_api_scenario(directory: &std::path::Path) {
    // The parent owns this empty temporary directory and removes it even if
    // the child is terminated. Native OpenSSL writes only below this root.
    let metadata = std::fs::symlink_metadata(directory).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert!(std::fs::read_dir(directory).unwrap().next().is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }
    let rt = Runtime::open(directory, false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(directory).unwrap();
    let app = server::router(Arc::new(AppState::new(rt.clone(), &token)));
    let paths = aegis::extensions::utm_authority(directory);

    assert_eq!(
        bounded_ca_call(&app, "", "POST", "/api/utm/ca/generate", json!({}))
            .await
            .0,
        401
    );
    let mut config = rt.snapshot().unwrap().policy.utm;
    config.proxy.tls.ca_default_validity_days = 47;
    let (status, staged) = bounded_ca_call(
        &app,
        &token,
        "PUT",
        "/api/utm",
        json!({"expected_revision":1,"config":config}),
    )
    .await;
    assert_eq!(status, 200, "{staged}");
    // A policy that has not been confirmed cannot authorize CA replacement.
    assert_eq!(
        bounded_ca_call(&app, &token, "POST", "/api/utm/ca/generate", json!({}))
            .await
            .0,
        422
    );
    assert!(!paths.ca_cert().exists());
    assert_eq!(
        bounded_ca_call(
            &app,
            &token,
            "POST",
            "/api/policy/confirm",
            json!({"id":staged["commit_id"]})
        )
        .await
        .0,
        200
    );

    let (status, generated) =
        bounded_ca_call(&app, &token, "POST", "/api/utm/ca/generate", json!({})).await;
    assert_eq!(status, 200, "{generated}");
    assert_eq!(generated_ca_days(&generated), 47);
    assert_eq!(generated["private_key_exported"], false);
    let first = std::fs::read(paths.ca_cert()).unwrap();
    assert_eq!(generated["sha256"], aegis::storage::digest(&first));

    let (status, generated) = bounded_ca_call(
        &app,
        &token,
        "POST",
        "/api/utm/ca/generate",
        json!({"validity_days":30}),
    )
    .await;
    assert_eq!(status, 200, "{generated}");
    assert_eq!(generated_ca_days(&generated), 30);
    assert_eq!(generated["private_key_exported"], false);
    let replacement = std::fs::read(paths.ca_cert()).unwrap();
    assert_ne!(first, replacement);
    assert_eq!(generated["sha256"], aegis::storage::digest(&replacement));
    assert_eq!(
        rt.snapshot()
            .unwrap()
            .policy
            .utm
            .proxy
            .tls
            .ca_default_validity_days,
        47,
        "an explicit generation request must not rewrite the retained default"
    );

    let snapshot = rt.snapshot().unwrap();
    let mut config = snapshot.policy.utm;
    config.enabled = true;
    config.antivirus.enabled = false;
    config.proxy.listen_address = "192.168.50.1".into();
    let (status, staged) = bounded_ca_call(
        &app,
        &token,
        "PUT",
        "/api/utm",
        json!({"expected_revision":snapshot.policy.revision,"config":config}),
    )
    .await;
    assert_eq!(status, 200, "{staged}");
    assert_eq!(
        bounded_ca_call(
            &app,
            &token,
            "POST",
            "/api/policy/confirm",
            json!({"id":staged["commit_id"]})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        bounded_ca_call(
            &app,
            &token,
            "POST",
            "/api/utm/ca/generate",
            json!({"validity_days":60})
        )
        .await
        .0,
        422
    );
    assert_eq!(std::fs::read(paths.ca_cert()).unwrap(), replacement);
}

#[test]
fn ca_generation_api_uses_current_default_and_explicit_override() {
    const CHILD_DIRECTORY: &str = "AEGIS_CA_API_TEST_CHILD_DIRECTORY";
    if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
        let executor = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.block_on(ca_api_scenario(std::path::Path::new(&directory)))
        }));
        // A regression may leave a spawn_blocking task waiting on a mutex.
        // Never let Tokio's default blocking-pool drop hang this test process.
        executor.shutdown_timeout(std::time::Duration::from_secs(1));
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
        return;
    }

    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            match self.0.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => {}
            }
            #[cfg(unix)]
            unsafe {
                let pid = self.0.id() as libc::pid_t;
                if libc::getpgid(pid) == pid {
                    // This group was created for this still-owned child; it
                    // also contains any bounded OpenSSL helper it launched.
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory = tempfile::Builder::new()
        .prefix("aegis-ca-api-test-")
        .tempdir()
        .unwrap();
    let state = directory.path().join("state");
    std::fs::create_dir(&state).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    // Keep the nested harness output out of the outer test count. Its bounded
    // diagnostics are surfaced only on failure and contain no credential or
    // private-key reads from this test.
    let log_path = directory.path().join("child.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let diagnostics = || {
        use std::io::Read;
        let mut bytes = Vec::new();
        if let Ok(file) = std::fs::File::open(&log_path) {
            let _ = file.take(64 * 1024).read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "ca_generation_api_uses_current_default_and_explicit_override",
            "--nocapture",
        ])
        .env(CHILD_DIRECTORY, &state)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log.try_clone().unwrap()))
        .stderr(std::process::Stdio::from(log));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = OwnedChild(command.spawn().unwrap());
    let started = std::time::Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "bounded authenticated CA API child failed: {}",
                diagnostics()
            );
            break;
        }
        if started.elapsed() >= std::time::Duration::from_secs(210) {
            drop(child);
            panic!(
                "authenticated CA API child exceeded its hard deadline: {}",
                diagnostics()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
const CSV:&[u8]=b"\"0\",\"16777215\",\"-\",\"-\"\n\"16777216\",\"16777471\",\"US\",\"United States of America\"\n\"16777472\",\"16777727\",\"GB\",\"United Kingdom\"\n";

#[tokio::test]
async fn extension_routes_are_authenticated_and_closed_across_both_boundaries() {
    let (_dir, _rt, app, _token) = setup();
    for (method, path) in [
        ("GET", "/api/extensions"),
        ("GET", "/api/geo"),
        ("PUT", "/api/geo"),
        ("POST", "/api/geo/import"),
        ("POST", "/api/geo/delete"),
        ("GET", "/api/qos"),
        ("PUT", "/api/qos"),
        ("GET", "/api/utm"),
        ("PUT", "/api/utm"),
        ("GET", "/api/utm/ca"),
        ("POST", "/api/utm/ca/generate"),
        ("POST", "/api/utm/ca/import"),
        ("POST", "/api/utm/signatures/update"),
        ("GET", "/api/advanced"),
        ("PUT", "/api/advanced"),
        ("POST", "/api/advanced/secret"),
    ] {
        let op = Operation::from_route(method, path).expect(path);
        assert_eq!(op.route().unwrap(), (method, path.into()));
        let serialized = serde_json::to_value(&op).unwrap();
        let round: Operation = serde_json::from_value(serialized.clone()).unwrap();
        assert_eq!(round.route().unwrap(), op.route().unwrap());
        let mut hostile = serialized;
        hostile["command"] = json!("arbitrary");
        assert!(serde_json::from_value::<Operation>(hostile).is_err());
        assert_eq!(
            call(&app, "", method, path, json!({})).await.0,
            401,
            "{path}"
        );
        let response = control::dispatch(
            app.clone(),
            control::ControlRequest {
                version: 1,
                credential: String::new(),
                client_ip: "127.0.0.1".parse().unwrap(),
                operation: op,
                body: json!({}),
            },
        )
        .await
        .unwrap();
        assert_eq!(response.status, 401, "{path}");
    }
}

#[tokio::test]
async fn uploaded_csv_country_decisions_commit_and_recover_without_firewall_bypass() {
    let (dir, rt, app, token) = setup();
    let (status, upload) = call(
        &app,
        &token,
        "POST",
        "/api/updates/upload",
        json!({"expected_bytes":CSV.len()}),
    )
    .await;
    assert_eq!(status, 200);
    let id = upload["id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/updates/chunk",
            json!({"id":id,"offset":0,"data_hex":hex::encode(CSV)})
        )
        .await
        .0,
        200
    );
    let (status, result) = call(
        &app,
        &token,
        "POST",
        "/api/geo/import",
        json!({"upload_id":id,"family":"ipv4"}),
    )
    .await;
    assert_eq!(status, 200, "{result}");
    assert_eq!(result["activated"], false);
    assert_eq!(result["database"]["country_count"], 2);
    assert_eq!(rt.snapshot().unwrap().policy.geo, geo::GeoConfig::default());
    let digest = result["database"]["sha256"].as_str().unwrap();
    let config = json!({"enabled":true,"database_sha256":digest,"blocked_countries":["US"],"scopes":[{"id":"wan","enabled":true,"chain":"forward","direction":"inbound","interfaces":["wan0"]}],"unknown_action":"allow"});
    let (status, staged) = call(
        &app,
        &token,
        "PUT",
        "/api/geo",
        json!({"expected_revision":1,"config":config}),
    )
    .await;
    assert_eq!(status, 200, "{staged}");
    let rules = rt.export_nft().unwrap();
    assert!(rules.contains("aegis_geo"));
    assert!(rules.contains("priority -20"));
    assert!(rules.contains("ct state established accept"));
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/policy/confirm",
            json!({"id":staged["commit_id"]})
        )
        .await
        .0,
        200
    );
    let (_, observed) = call(&app, &token, "GET", "/api/geo", json!({})).await;
    let countries = observed["countries"].as_array().unwrap();
    assert_eq!(
        countries.iter().find(|c| c["code"] == "US").unwrap()["status"],
        "blocked"
    );
    assert_eq!(
        countries.iter().find(|c| c["code"] == "GB").unwrap()["status"],
        "allowed"
    );
    std::fs::remove_file(dir.path().join(format!("geo/databases/{digest}.csv"))).unwrap();
    assert_eq!(rt.export_nft().unwrap(), rules);
    let mut changed = rt.snapshot().unwrap().policy;
    changed.geo.blocked_countries = vec!["GB".into()];
    assert!(rt.replace_policy(changed, 2).is_err());
    assert_eq!(
        rt.snapshot().unwrap().policy.geo.blocked_countries,
        vec!["US"]
    );
}

#[test]
fn proxy_guards_precede_forward_accept_and_qos_marks_survive_mangle() {
    let mut p = policy::Policy::example();
    p.utm.enabled = true;
    p.utm.proxy.listen_address = "192.168.50.1".into();
    p.utm.proxy.allowed_networks = vec!["192.168.50.0/24".into()];
    let rules = policy::compile_nft(&p, &[], runtime::now()).unwrap();
    let enforce = rules.find("AEGIS require explicit web proxy").unwrap();
    let allow = rules
        .find("comment \"rule:lan-internet\"")
        .unwrap_or_else(|| {
            rules[enforce..]
                .find("counter accept")
                .map(|n| enforce + n)
                .unwrap()
        });
    assert!(enforce < allow);
    assert!(rules.contains("udp dport 443 counter drop"));
    assert!(rules.contains(&format!(
        "meta skuid {} fib daddr type local tcp dport {{ 22, {} }} counter drop",
        aegis::utm::PROXY_UID,
        p.management.https_port
    )));
    p.granular_rules.push(serde_json::from_value(json!({"id":"broad-output","name":"Allow output","chain":"output","action":"accept","enabled":true})).unwrap());
    let guarded = policy::compile_nft(&p, &[], runtime::now()).unwrap();
    assert!(
        guarded.find("protected:proxy-management-boundary").unwrap()
            < guarded.rfind("broad-output").unwrap()
    );
    p.utm.cache.enabled = true;
    assert!(p.validate().is_err());
    p.utm.cache.enabled = false;
    p.qos.enabled = true;
    p.qos.links=vec![serde_json::from_value(json!({"interface":"wan0","direction":"egress","bandwidth_kbit":10000,"default_class":2,"classes":[{"id":2,"rate_kbit":10000,"ceil_kbit":10000}]})).unwrap()];
    p.mangle.push(policy::MangleRule {
        id: "manual-mark".into(),
        family: "ip".into(),
        chain: "prerouting".into(),
        interface: "lan0".into(),
        source: String::new(),
        destination: String::new(),
        protocol: "any".into(),
        action: "mark".into(),
        value: 0xffffffff,
        enabled: true,
    });
    let compiled = policy::compile_nft(&p, &[], runtime::now()).unwrap();
    assert!(compiled.contains("meta mark set (meta mark & 0x0fff0000)"));
}

#[test]
fn proxy_geographic_coverage_requires_an_actual_output_scope() {
    let mut p = policy::Policy::example();
    p.utm.enabled = true;
    p.geo.enabled = true;
    p.geo.scopes=vec![serde_json::from_value(json!({"id":"routed","enabled":true,"chain":"forward","direction":"outbound","interfaces":["wan0"]})).unwrap()];
    let covered = aegis::extensions::protection_coverage(&p);
    assert_eq!(covered["geo_covers_configured_wan_output"], false);
    assert_eq!(covered["suricata_decrypted_proxy_http"], false);
    p.geo.scopes.push(serde_json::from_value(json!({"id":"origins","enabled":true,"chain":"output","direction":"outbound","interfaces":["wan0"]})).unwrap());
    assert_eq!(
        aegis::extensions::protection_coverage(&p)["geo_covers_configured_wan_output"],
        true
    );
    p.geo.enabled = false;
    assert_eq!(
        aegis::extensions::protection_coverage(&p)["geo_covers_configured_wan_output"],
        false
    );
}

#[test]
fn managed_listener_conflicts_are_rejected_before_activation() {
    let mut p = policy::Policy::example();
    p.management.https_port = 53;
    assert!(p.validate().unwrap_err().contains("TCP port 53"));
    p = policy::Policy::example();
    p.utm.enabled = true;
    p.management.https_port = aegis::utm::ICAP_PORT;
    assert!(p.validate().unwrap_err().contains("Content inspection"));
    p = policy::Policy::example();
    p.advanced.wireguard=vec![serde_json::from_value(json!({
        "name":"wg-check","zone":"vpn","private_key_id":"vpn-private","listen_port":8443,
        "addresses":["10.77.0.1/24"],"mtu":1420,"enabled":true,
        "peers":[{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["10.77.0.2/32"]}]
    })).unwrap()];
    p.validate().unwrap(); // Independent UDP and TCP listeners may share a number.
    p.advanced.wireguard[0].listen_port = 53;
    assert!(p.validate().unwrap_err().contains("UDP port 53"));
}

#[tokio::test]
async fn separately_uploaded_country_files_enforce_both_address_families_together() {
    let (_dir, rt, app, token) = setup();
    let start = u128::from("2001:db8::".parse::<std::net::Ipv6Addr>().unwrap());
    let csv6 = format!("{start},{},US,United States of America\n", start + 255);
    let mut digests = Vec::new();
    for (csv, family) in [(CSV, "ipv4"), (csv6.as_bytes(), "ipv6")] {
        let (status, upload) = call(
            &app,
            &token,
            "POST",
            "/api/updates/upload",
            json!({"expected_bytes":csv.len()}),
        )
        .await;
        assert_eq!(status, 200);
        let id = upload["id"].as_str().unwrap();
        assert_eq!(
            call(
                &app,
                &token,
                "POST",
                "/api/updates/chunk",
                json!({"id":id,"offset":0,"data_hex":hex::encode(csv)})
            )
            .await
            .0,
            200
        );
        let (status, result) = call(
            &app,
            &token,
            "POST",
            "/api/geo/import",
            json!({"upload_id":id,"family":family}),
        )
        .await;
        assert_eq!(status, 200, "{result}");
        digests.push(result["database"]["sha256"].clone());
    }
    let config = json!({"enabled":true,"database_sha256":digests[0],"ipv6_database_sha256":digests[1],"blocked_countries":["US"],"scopes":[{"id":"wan","enabled":true,"chain":"forward","direction":"inbound","interfaces":["wan0"]}],"unknown_action":"allow"});
    let (status, staged) = call(
        &app,
        &token,
        "PUT",
        "/api/geo",
        json!({"expected_revision":1,"config":config}),
    )
    .await;
    assert_eq!(status, 200, "{staged}");
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/policy/confirm",
            json!({"id":staged["commit_id"]})
        )
        .await
        .0,
        200
    );
    let (status, observed) = call(&app, &token, "GET", "/api/geo", json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(observed["coverage"]["ipv4"], true);
    assert_eq!(observed["coverage"]["ipv6"], true);
    assert_eq!(observed["databases"].as_array().unwrap().len(), 2);
    assert_eq!(
        observed["countries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["code"] == "US")
            .unwrap()["range_count"],
        2
    );
    let rules = rt.export_nft().unwrap();
    assert!(
        rules.contains("ip saddr") && rules.contains("ip6 saddr") && rules.contains("2001:db8::")
    );
}

#[test]
fn ipv6_service_startup_and_forwarding_do_not_depend_on_ipv4_dns_or_dhcp() {
    let mut p = policy::Policy::example();
    p.dns.enabled = false;
    p.dns.client_enabled = Some(false);
    p.dhcp.clear();
    p.advanced.ipv6=vec![serde_json::from_value(json!({"interface":"lan0","mode":"slaac","lease_seconds":43200,"ra_interval":200,"router_lifetime":1800,"enabled":true})).unwrap()];
    p.advanced.prefix_delegation=vec![serde_json::from_value(json!({"uplink":"wan0","iaid":1,"downstream":[{"interface":"lan0","subnet_id":0,"prefix_length":64}],"enabled":true})).unwrap()];
    p.advanced.router_advertisements_enabled = Some(true);
    p.validate().unwrap();
    let plan = runtime::network_plan(&p).unwrap();
    assert!(plan.contains("dnsmasq 0\n"));
    assert!(plan.contains("dhcpv6 1\n"));
    assert!(plan.contains("ipv6_forwarding 1\n"));
    assert_eq!(
        aegis::services::status(&p, false)["dnsmasq"]["enabled"],
        false
    );
    assert_eq!(
        aegis::services::status(&p, false)["router_advertisements"]["enabled"],
        true
    );
    assert_eq!(
        aegis::services::status(&p, false)["dhcpv6"]["enabled"],
        false
    );
    assert!(aegis::extensions::ipv6_forwarding_required(
        &p, false, false
    ));
    assert!(!aegis::extensions::ipv6_forwarding_required(&p, true, true));
    let compiled = policy::compile_dhcpv6(&p).unwrap();
    assert!(compiled.contains("port=0") && compiled.contains("enable-ra"));
    assert!(!policy::compile_dnsmasq(&p).unwrap().contains("enable-ra"));
}

#[tokio::test]
async fn malformed_upload_and_secret_path_cannot_change_policy_or_write_arbitrary_files() {
    let (dir, rt, app, token) = setup();
    let (_, upload) = call(
        &app,
        &token,
        "POST",
        "/api/updates/upload",
        json!({"expected_bytes":6}),
    )
    .await;
    let id = &upload["id"];
    call(
        &app,
        &token,
        "POST",
        "/api/updates/chunk",
        json!({"id":id,"offset":0,"data_hex":hex::encode(b"1,2,XX")}),
    )
    .await;
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/geo/import",
            json!({"upload_id":id})
        )
        .await
        .0,
        422
    );
    assert_eq!(rt.snapshot().unwrap().policy.revision, 1);
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/advanced/secret",
            json!({"id":"../../escape","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="})
        )
        .await
        .0,
        422
    );
    assert!(!dir.path().parent().unwrap().join("escape.key").exists());
}

#[tokio::test]
async fn stored_country_database_removal_is_serialized_and_preserves_selected_recovery_inputs() {
    let (dir, rt, app, token) = setup();
    let first = geo::import_csv(dir.path(), CSV, Some(geo::GeoFamily::Ipv4)).unwrap();
    let second = geo::import_csv(
        dir.path(),
        b"100,199,CA,Canada\n",
        Some(geo::GeoFamily::Ipv4),
    )
    .unwrap();
    let mut config = geo::GeoConfig::default();
    config.database_sha256 = Some(first.sha256.clone());
    let (status, staged) = call(
        &app,
        &token,
        "PUT",
        "/api/geo",
        json!({"expected_revision":1,"config":config}),
    )
    .await;
    assert_eq!(status, 200, "{staged}");
    let revision = rt.snapshot().unwrap().policy.revision;
    let remove = json!({"sha256":second.sha256,"expected_revision":revision});
    assert_eq!(
        call(&app, &token, "POST", "/api/geo/delete", remove.clone())
            .await
            .0,
        422,
        "pending recovery must protect all inputs"
    );
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/policy/confirm",
            json!({"id":staged["commit_id"]})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/geo/delete",
            json!({"sha256":first.sha256,"expected_revision":revision})
        )
        .await
        .0,
        422
    );
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/geo/delete",
            json!({"sha256":second.sha256,"expected_revision":revision-1})
        )
        .await
        .0,
        422
    );
    assert_eq!(
        call(
            &app,
            &token,
            "POST",
            "/api/geo/delete",
            json!({"sha256":"../../state","expected_revision":revision})
        )
        .await
        .0,
        422
    );
    let (status, removed) = call(&app, &token, "POST", "/api/geo/delete", remove).await;
    assert_eq!(status, 200, "{removed}");
    assert_eq!(removed["removed"], true);
    assert!(geo::load_database(dir.path(), &first.sha256).is_ok());
    assert!(geo::load_database(dir.path(), &second.sha256).is_err());
    let (status, observed) = call(&app, &token, "GET", "/api/geo", json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(observed["stored_databases"].as_array().unwrap().len(), 1);
    assert_eq!(observed["stored_databases"][0]["sha256"], first.sha256);
}

#[test]
fn geographic_management_exemptions_refresh_with_access_policy_but_not_hot_containment() {
    let dir = tempfile::tempdir().unwrap();
    let summary = geo::import_csv(dir.path(), CSV, Some(geo::GeoFamily::Ipv4)).unwrap();
    let mut original = policy::Policy::example();
    original.geo=serde_json::from_value(json!({"enabled":true,"database_sha256":summary.sha256,"blocked_countries":["US"],"unknown_action":"block","scopes":[{"id":"admin-lan","enabled":true,"chain":"input","direction":"inbound","interfaces":["lan0"]}]})).unwrap();
    let unchanged =
        aegis::extensions::compile_delta(dir.path(), &original, &original, &[], runtime::now())
            .unwrap();
    assert!(!unchanged.contains("table inet aegis_geo"));
    let mut changed = original.clone();
    changed.management.networks = vec!["192.168.50.64/27".into()];
    let delta =
        aegis::extensions::compile_delta(dir.path(), &changed, &original, &[], runtime::now())
            .unwrap();
    assert!(delta.contains("table inet aegis_geo"));
    assert!(delta.contains("192.168.50.64/27"));
    aegis::extensions::remember(dir.path(), &original).unwrap();
    std::fs::remove_file(
        dir.path()
            .join(format!("geo/databases/{}.csv", summary.sha256)),
    )
    .unwrap();
    assert!(aegis::extensions::compile_nft(dir.path(), &original, &[], runtime::now()).is_ok());
    assert!(
        aegis::extensions::compile_nft(dir.path(), &changed, &[], runtime::now()).is_err(),
        "changed access policy must not recover stale exemptions"
    );
}
