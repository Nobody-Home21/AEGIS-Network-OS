use aegis::{
    advanced::{AdvancedConfig, DhcpRelay, Ipv6Lan, RaMode},
    policy::{self, Policy},
    runtime::Runtime,
    services,
};

fn policy6(mode: RaMode) -> Policy {
    let mut p = Policy::example();
    p.interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses
        .push("2001:db8:50::1/64".into());
    p.advanced.ipv6.push(Ipv6Lan {
        interface: "lan0".into(),
        mode,
        lease_seconds: 3600,
        ra_interval: 30,
        router_lifetime: 1800,
        dns_servers: vec!["2001:db8:50::1".into()],
        enabled: true,
    });
    p
}

#[test]
fn empty_ipv6_dns_default_requires_core_dns_on_the_same_interface() {
    for mode in [RaMode::Slaac, RaMode::Stateless, RaMode::Stateful] {
        for dns_enabled in [false, true] {
            for listed in [false, true] {
                for client_enabled in [false, true] {
                    for v6 in [false, true] {
                        for ra in [false, true] {
                            let mut p = policy6(mode.clone());
                            p.dhcpv4_enabled = Some(false);
                            p.interfaces.push(aegis::policy::Interface {
                                name: "dmz0".into(),
                                zone: "dmz".into(),
                                addresses: vec!["192.0.2.1/24".into()],
                                dhcp_client: false,
                            });
                            p.dns.enabled = dns_enabled;
                            p.dns.client_enabled = Some(client_enabled);
                            p.dns.listen_mode = "manual".into();
                            p.dns.listen_interfaces =
                                vec![if listed { "lan0" } else { "dmz0" }.into()];
                            p.advanced.ipv6[0].dns_servers.clear();
                            p.advanced.dhcpv6_enabled = Some(v6);
                            p.advanced.router_advertisements_enabled = Some(ra);
                            let before = p.clone();
                            let rendered = policy::compile_dhcpv6(&p).unwrap();
                            let expected =
                                dns_enabled && listed && (ra || (v6 && mode != RaMode::Slaac));
                            let options = rendered
                                .lines()
                                .filter(|line| line.contains("option6:dns-server"))
                                .collect::<Vec<_>>();
                            assert_eq!(
                                options,
                                if expected {
                                    vec!["dhcp-option=tag:av6_0,option6:dns-server,[fe80::]"]
                                } else {
                                    vec![]
                                }
                            );
                            assert!(rendered.contains("\nport=0\n"));
                            assert_eq!(p, before);
                            p.advanced.ipv6[0].enabled = false;
                            assert!(!policy::compile_dhcpv6(&p)
                                .unwrap()
                                .contains("option6:dns-server"));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn explicit_ipv6_dns_is_preserved_when_router_dns_is_off_or_unlisted() {
    for dns_enabled in [false, true] {
        for listed in [false, true] {
            let mut p = policy6(RaMode::Stateful);
            p.dhcpv4_enabled = Some(false);
            p.interfaces.push(aegis::policy::Interface {
                name: "dmz0".into(),
                zone: "dmz".into(),
                addresses: vec!["192.0.2.1/24".into()],
                dhcp_client: false,
            });
            p.dns.enabled = dns_enabled;
            p.dns.listen_mode = "manual".into();
            p.dns.listen_interfaces = vec![if listed { "lan0" } else { "dmz0" }.into()];
            p.advanced.dhcpv6_enabled = Some(true);
            p.advanced.router_advertisements_enabled = Some(true);
            p.advanced.ipv6[0].dns_servers =
                vec!["2001:4860:4860::8888".into(), "2606:4700:4700::1111".into()];
            let rendered = policy::compile_dhcpv6(&p).unwrap();
            assert_eq!(
                rendered.lines().filter(|line| line.contains("option6:dns-server")).collect::<Vec<_>>(),
                vec!["dhcp-option=tag:av6_0,option6:dns-server,[2001:4860:4860::8888],[2606:4700:4700::1111]"]
            );
            assert!(!rendered.contains("[fe80::]"));
        }
    }
}

#[test]
fn automatic_ipv6_dns_stays_scoped_to_each_tagged_interface() {
    let mut p = policy6(RaMode::Stateless);
    p.interfaces.push(aegis::policy::Interface {
        name: "dmz0".into(),
        zone: "dmz".into(),
        addresses: vec!["fd7a:ae61:51::1/64".into()],
        dhcp_client: false,
    });
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.router_advertisements_enabled = Some(true);
    p.advanced.ipv6[0].dns_servers.clear();
    let mut other = p.advanced.ipv6[0].clone();
    other.interface = "dmz0".into();
    p.advanced.ipv6.push(other);
    p.dns.listen_mode = "manual".into();
    p.dns.listen_interfaces = vec!["lan0".into()];
    let rendered = policy::compile_dhcpv6(&p).unwrap();
    assert!(rendered.contains("dhcp-option=tag:av6_0,option6:dns-server,[fe80::]"));
    assert!(!rendered.contains("dhcp-option=tag:av6_1,option6:dns-server"));
    p.advanced.ipv6[1].dns_servers = vec!["2606:4700:4700::1111".into()];
    p.dns.enabled = false;
    let rendered = policy::compile_dhcpv6(&p).unwrap();
    assert!(!rendered.contains("dhcp-option=tag:av6_0,option6:dns-server"));
    assert!(rendered.contains("dhcp-option=tag:av6_1,option6:dns-server,[2606:4700:4700::1111]"));
}

#[test]
fn factory_optional_services_are_explicitly_off_and_legacy_rows_keep_intent() {
    let p = policy6(RaMode::Stateful);
    assert_eq!(p.dhcpv4_enabled, Some(true));
    assert_eq!(p.advanced.dhcpv6_enabled, Some(false));
    assert_eq!(p.advanced.router_advertisements_enabled, Some(false));
    assert!(!aegis::extensions::dhcpv6_required(&p));
    let mut legacy = serde_json::to_value(&p).unwrap();
    legacy.as_object_mut().unwrap().remove("dhcpv4_enabled");
    legacy["advanced"]
        .as_object_mut()
        .unwrap()
        .remove("dhcpv6_enabled");
    legacy["advanced"]
        .as_object_mut()
        .unwrap()
        .remove("router_advertisements_enabled");
    let decoded: Policy = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.dhcpv4_enabled, None);
    assert_eq!(decoded.advanced.dhcpv6_enabled, None);
    assert_eq!(decoded.advanced.router_advertisements_enabled, None);
    assert!(decoded.dhcpv4_server_enabled());
    assert!(decoded.advanced.dhcpv6_server_enabled());
    assert!(decoded.advanced.router_advertisements_enabled());
    let mut slaac = decoded;
    slaac.advanced.ipv6[0].mode = RaMode::Slaac;
    assert!(!slaac.advanced.dhcpv6_server_enabled());
    assert!(slaac.advanced.router_advertisements_enabled());
}

#[test]
fn every_family_dns_ra_switch_combination_compiles_without_cross_activation() {
    for mode in [RaMode::Slaac, RaMode::Stateless, RaMode::Stateful] {
        for dns in [false, true] {
            for v4 in [false, true] {
                for v6 in [false, true] {
                    for ra in [false, true] {
                        let mut p = policy6(mode.clone());
                        p.dns.enabled = dns;
                        p.dns.client_enabled = Some(false);
                        p.dhcpv4_enabled = Some(v4);
                        p.advanced.dhcpv6_enabled = Some(v6);
                        p.advanced.router_advertisements_enabled = Some(ra);
                        let pools = p.dhcp.clone();
                        let rows = p.advanced.ipv6.clone();
                        let core = policy::compile_dnsmasq(&p).unwrap();
                        let ipv6 = policy::compile_dhcpv6(&p).unwrap();
                        assert_eq!(core.contains("dhcp-range="), v4);
                        assert!(!core.contains("enable-ra") && !core.contains("constructor:"));
                        assert_eq!(core.contains("port=0"), !dns);
                        assert!(!ipv6.contains("192.168.50") && !ipv6.contains("server=1.1.1.1"));
                        assert!(ipv6.contains("port=0"));
                        assert_eq!(ipv6.contains("enable-ra"), ra);
                        let allocates = v6 && mode != RaMode::Slaac;
                        assert_eq!(ipv6.contains("dhcp-range="), ra || allocates);
                        let nft = policy::compile_nft(&p, &[], 0).unwrap();
                        assert_eq!(nft.contains("udp sport 68 udp dport 67 accept"), v4);
                        assert_eq!(nft.contains("comment \"service:dhcpv6\""), allocates);
                        assert_eq!(aegis::extensions::dnsmasq_required(&p), dns || v4);
                        assert_eq!(aegis::extensions::dhcpv6_required(&p), ra || allocates);
                        if mode == RaMode::Stateless && v6 && !ra {
                            assert!(ipv6.contains(",static,64"));
                            assert!(!ipv6.contains("ra-stateless"));
                        }
                        if ra && !allocates {
                            assert!(ipv6.contains(",ra-only,64"));
                        }
                        assert_eq!(p.dhcp, pools);
                        assert_eq!(p.advanced.ipv6, rows);
                    }
                }
            }
        }
    }
}

#[test]
fn relay_listener_cannot_enable_server_or_cross_address_family_artifacts() {
    let mut p = policy6(RaMode::Slaac);
    p.dhcpv4_enabled = Some(false);
    p.advanced.router_advertisements_enabled = Some(true);
    p.advanced.dhcp_relay = vec![
        DhcpRelay {
            interface: "lan0".into(),
            local_address: "192.168.50.1".into(),
            servers: vec!["192.0.2.2".into()],
            server_interface: "wan0".into(),
            enabled: true,
        },
        DhcpRelay {
            interface: "lan0".into(),
            local_address: "2001:db8:50::1".into(),
            servers: vec!["2001:db8:80::2".into()],
            server_interface: "wan0".into(),
            enabled: true,
        },
    ];
    p.validate().unwrap();
    let core = policy::compile_dnsmasq(&p).unwrap();
    let v6 = policy::compile_dhcpv6(&p).unwrap();
    assert!(core.contains("dhcp-relay=192.168.50.1,192.0.2.2,wan0"));
    assert!(!core.contains("dhcp-relay=2001:"));
    assert!(!v6.contains("dhcp-relay=192."));
    assert!(v6.contains("dhcp-relay=2001:db8:50::1,2001:db8:80::2,wan0"));
    let view = services::status(&p, false);
    assert_eq!(view["dhcpv4"]["state"], "disabled");
    assert_eq!(view["dhcpv6"]["state"], "disabled");
    assert_eq!(view["dhcpv4_relay"]["enabled"], true);
    assert_eq!(view["dhcpv6_relay"]["enabled"], true);
    p.dhcpv4_enabled = Some(true);
    assert!(p.validate().is_err());
    p.dhcpv4_enabled = Some(false);
    p.advanced.ipv6[0].mode = RaMode::Stateful;
    p.advanced.dhcpv6_enabled = Some(true);
    assert!(p.validate().is_err());
}

#[test]
fn disabled_service_keeps_custom_pool_across_confirmation_restart_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let mut before = rt.snapshot().unwrap().policy;
    before.dhcp[0].start = "192.168.50.120".into();
    before.dhcp[0].end = "192.168.50.149".into();
    before.dhcp[0].lease_seconds = 7200;
    let result = rt
        .configure_services_with_switch(
            before.dns.clone(),
            before.dhcp.clone(),
            before.dhcp_reservations.clone(),
            Some(false),
            before.revision,
        )
        .unwrap();
    rt.confirm_network(result["commit_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(rt.snapshot().unwrap().policy.dhcp, before.dhcp);
    assert!(
        !std::fs::read_to_string(dir.path().join("generated/dnsmasq.conf"))
            .unwrap()
            .contains("dhcp-range=")
    );
    drop(rt);
    let rt = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let disabled = rt.snapshot().unwrap().policy;
    assert_eq!(disabled.dhcpv4_enabled, Some(false));
    assert_eq!(disabled.dhcp, before.dhcp);
    // An older client that omits the new flag cannot re-enable a disabled server.
    let mut dns = disabled.dns.clone();
    dns.cache_size = 2048;
    let result = rt
        .configure_services(
            dns,
            disabled.dhcp.clone(),
            disabled.dhcp_reservations.clone(),
            disabled.revision,
        )
        .unwrap();
    rt.confirm_network(result["commit_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(rt.snapshot().unwrap().policy.dhcpv4_enabled, Some(false));
    let p = rt.snapshot().unwrap().policy;
    rt.configure_services_with_switch(p.dns, p.dhcp, p.dhcp_reservations, Some(true), p.revision)
        .unwrap();
    assert!(
        std::fs::read_to_string(dir.path().join("generated/dnsmasq.conf"))
            .unwrap()
            .contains("192.168.50.120,192.168.50.149,7200s")
    );
    rt.rollback_network().unwrap();
    let restored = rt.snapshot().unwrap().policy;
    assert_eq!(restored.dhcpv4_enabled, Some(false));
    assert_eq!(restored.dhcp, before.dhcp);
}

#[test]
fn ipv6_lease_parser_cannot_confuse_v4_duid_metadata_or_malformed_records_with_leases() {
    let p = policy6(RaMode::Stateful);
    let data=b"duid 00:01:00:01:aa:bb\n1000 42 2001:db8:50::100 host 00:01:aa:bb\n1000 02:11:22:33:44:55 192.168.50.120 v4 *\n1000 x 2001:db8:50::101 bad 00:01:aa:bb\n1000 42 :: bad 00:01:aa:bb\n";
    let view = services::parse_ipv6_leases(data, &p, 999);
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    assert_eq!(view["skipped"], 3);
    assert_eq!(view["entries"][0]["interface"], "lan0");
    assert_eq!(view["entries"][0]["iaid"], 42);
    assert_eq!(services::status(&p, false)["dhcpv6"]["running"], false);
}

#[test]
fn explicit_disabled_ipv6_configuration_roundtrips_without_erasing_values() {
    let p = policy6(RaMode::Stateful);
    let encoded = serde_json::to_vec(&p.advanced).unwrap();
    let decoded: AdvancedConfig = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, p.advanced);
    assert_eq!(decoded.ipv6.len(), 1);
    assert!(!decoded.dhcpv6_server_enabled());
    assert!(!decoded.router_advertisements_enabled());
}

#[test]
fn status_explains_ra_fallback_and_never_labels_stateless_settings_as_address_leases() {
    let mut p = policy6(RaMode::Stateful);
    p.advanced.router_advertisements_enabled = Some(true);
    let view = services::status(&p, false);
    assert_eq!(
        view["dhcpv6"]["effective_modes"][0]["configured_mode"],
        "stateful"
    );
    assert_eq!(
        view["dhcpv6"]["effective_modes"][0]["dhcpv6_mode"],
        "disabled"
    );
    assert_eq!(
        view["router_advertisements"]["effective_modes"][0]["ra_mode"],
        "slaac"
    );
    assert_eq!(view["router_advertisements"]["slaac_fallback"], true);
    assert_eq!(view["dhcpv6"]["running"], false);
    assert_eq!(view["dhcpv6"]["prefix_delegation_server"], false);
    assert_eq!(view["dhcpv6"]["dynamic_dns_lease_name_sharing"], false);
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.ipv6[0].mode = RaMode::Stateless;
    let view = services::status(&p, false);
    assert_eq!(
        view["dhcpv6"]["effective_modes"][0]["dhcpv6_mode"],
        "stateless_information"
    );
    assert_eq!(
        view["router_advertisements"]["effective_modes"][0]["ra_mode"],
        "stateless"
    );
    assert_eq!(view["router_advertisements"]["slaac_fallback"], false);
    p.advanced.ipv6[0].enabled = false;
    let view = services::status(&p, false);
    assert_eq!(
        view["dhcpv6"]["effective_modes"][0]["dhcpv6_mode"],
        "disabled"
    );
    assert_eq!(
        view["router_advertisements"]["effective_modes"][0]["ra_mode"],
        "disabled"
    );
    assert_eq!(view["router_advertisements"]["slaac_fallback"], false);
}

#[test]
fn interface_disable_keeps_custom_pool_for_reenable_after_restart() {
    use aegis::network::NetworkConfig;
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let result = rt.stage_network(c.clone(), c.revision).unwrap();
    rt.confirm_network(result["commit_id"].as_str().unwrap())
        .unwrap();
    let mut p = rt.snapshot().unwrap().policy;
    p.dhcp[0].start = "192.168.0.40".into();
    p.dhcp[0].end = "192.168.0.59".into();
    p.dhcp[0].lease_seconds = 7200;
    let custom = p.dhcp[0].clone();
    let result = rt
        .configure_services(p.dns, p.dhcp, p.dhcp_reservations, p.revision)
        .unwrap();
    rt.confirm_network(result["commit_id"].as_str().unwrap())
        .unwrap();
    let mut c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    c.interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .dhcp_server = false;
    let result = rt.stage_network(c.clone(), c.revision).unwrap();
    rt.confirm_network(result["commit_id"].as_str().unwrap())
        .unwrap();
    assert!(rt.snapshot().unwrap().policy.dhcp.is_empty());
    assert_eq!(
        rt.network_status().unwrap()["retained_dhcp"][0]["pool"]["start"],
        custom.start
    );
    drop(rt);
    let rt = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let mut c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    c.interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .dhcp_server = true;
    let result = rt.stage_network(c.clone(), c.revision).unwrap();
    rt.confirm_network(result["commit_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(rt.snapshot().unwrap().policy.dhcp, vec![custom]);
}
