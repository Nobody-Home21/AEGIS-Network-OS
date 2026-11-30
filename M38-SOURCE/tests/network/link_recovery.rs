use super::*;

fn kernel_link(
    name: &str,
    id: Option<&str>,
    kind: &str,
    parent: Option<&str>,
    master: Option<&str>,
) -> Value {
    json!({"ifindex":4,"ifname":name,"address":id.map(logical_mac).unwrap_or_else(||"52:54:00:12:34:01".into()),
        "mtu":1500,"operstate":"UP","flags":["UP","LOWER_UP"],"ifalias":id.map(|id|format!("{LINK_ALIAS_PREFIX}{id}")).unwrap_or_default(),
        "link":parent,"master":master,"linkinfo":{"info_kind":kind,"info_data":if kind=="vlan" {json!({"id":20})} else {json!({})}},
        "addr_info":[{"local":"192.168.0.1","prefixlen":24,"scope":"global"},{"local":"fe80::1","prefixlen":64,"scope":"link"}]})
}
fn parse(values: Vec<Value>) -> Vec<KernelLink> {
    parse_kernel_links(&serde_json::to_vec(&values).unwrap()).unwrap()
}

fn temporary_kernel_link(id: &str, kind: &str, parent: Option<&str>) -> Value {
    let mut link = kernel_link(
        &temporary_link_name(&logical_mac(id)),
        Some(id),
        kind,
        parent,
        None,
    );
    link["ifalias"] = "".into();
    link["group"] = LINK_GROUP.into();
    link
}

#[test]
fn interrupted_create_before_alias_recovers_only_the_atomic_name_mac_group_type_identity() {
    let bridge = temporary_kernel_link("bridge-new", "bridge", None);
    let bridge_name = bridge["ifname"].as_str().unwrap();
    let vlan = temporary_kernel_link("vlan-new", "vlan", Some(bridge_name));
    let vlan_name = vlan["ifname"].as_str().unwrap();
    let links = parse(vec![
        bridge.clone(),
        vlan.clone(),
        kernel_link("foreign0", None, "bridge", None, None),
    ]);
    assert_eq!(
        detach_commands(&links).unwrap(),
        vec![
            vec!["link", "delete", "dev", vlan_name],
            vec!["link", "delete", "dev", bridge_name]
        ]
    );
    assert!(links[0].owned_id().is_none());
    assert!(links[0].owned_temporary());

    for (field, value) in [
        ("ifname", json!("br-new")),
        ("address", json!("02:12:34:56:78:90")),
        ("group", json!(0)),
        ("group", json!("unrelated-group")),
        ("group", json!(u64::MAX)),
        ("ifalias", json!("foreign owner")),
    ] {
        let mut foreign = bridge.clone();
        foreign[field] = value;
        assert!(detach_commands(&parse(vec![foreign])).unwrap().is_empty());
    }
    let mut foreign = bridge;
    foreign["linkinfo"]["info_kind"] = "dummy".into();
    assert!(detach_commands(&parse(vec![foreign])).unwrap().is_empty());
}

#[test]
fn numeric_and_decimal_string_groups_recover_both_bridge_and_vlan_creation() {
    for kind in ["bridge", "vlan"] {
        let id = format!("{kind}-interrupted");
        for group in [json!(LINK_GROUP), json!(LINK_GROUP.to_string())] {
            let mut link = temporary_kernel_link(&id, kind, None);
            link["group"] = group;
            let links = parse(vec![link]);
            assert_eq!(links[0].group, Some(LINK_GROUP));
            assert!(links[0].owned_temporary());
            assert_eq!(detach_commands(&links).unwrap().len(), 1);
        }
    }
}

#[test]
fn interrupted_alias_and_rename_steps_remain_recoverable_without_saved_candidate_config() {
    for renamed in [false, true] {
        let mut bridge = temporary_kernel_link("bridge-new", "bridge", None);
        bridge["ifalias"] = format!("{LINK_ALIAS_PREFIX}bridge-new").into();
        if renamed {
            bridge["ifname"] = "br-new".into();
        }
        let name = bridge["ifname"].as_str().unwrap().to_owned();
        let links = parse(vec![
            bridge,
            kernel_link("lan0", None, "ethernet", None, Some(&name)),
        ]);
        assert_eq!(
            detach_commands(&links).unwrap(),
            vec![
                vec!["link", "set", "dev", "lan0", "nomaster"],
                vec!["link", "delete", "dev", name.as_str()]
            ]
        );
    }
}

#[test]
fn interrupted_bridge_migration_detaches_members_and_deletes_only_owned_children_before_parent() {
    let links = parse(vec![
        kernel_link("lan0", None, "ethernet", None, Some("br-old")),
        kernel_link("br-old", Some("bridge-old"), "bridge", None, None),
        kernel_link("vlan20", Some("vlan-old"), "vlan", Some("br-old"), None),
        kernel_link("foreign0", None, "bridge", None, None),
    ]);
    let commands = detach_commands(&links).unwrap();
    assert_eq!(
        commands,
        vec![
            vec!["link", "set", "dev", "lan0", "nomaster"],
            vec!["link", "delete", "dev", "vlan20"],
            vec!["link", "delete", "dev", "br-old"]
        ]
    );
    assert!(!commands.iter().any(|c| c.iter().any(|s| s == "foreign0")));
}

#[test]
fn recovery_finds_partial_candidates_without_saved_candidate_configuration() {
    let links = parse(vec![kernel_link(
        "br-new",
        Some("bridge-new"),
        "bridge",
        None,
        None,
    )]);
    assert_eq!(
        detach_commands(&links).unwrap(),
        vec![vec!["link", "delete", "dev", "br-new"]]
    );
    assert!(detach_commands(&[]).unwrap().is_empty());
}

#[test]
fn mismatched_ownership_or_unmanaged_dependent_links_refuse_cleanup_before_mutating() {
    let bridge = kernel_link("br-owned", Some("bridge-owned"), "bridge", None, None);
    let mut forged = bridge.clone();
    forged["address"] = "52:54:00:ab:cd:01".into();
    assert!(detach_commands(&parse(vec![forged])).is_err());
    let child = kernel_link("foreign20", None, "vlan", Some("br-owned"), None);
    assert!(detach_commands(&parse(vec![bridge.clone(), child])).is_err());
    let mut enslaved = bridge;
    enslaved["master"] = "foreign0".into();
    assert!(detach_commands(&parse(vec![enslaved])).is_err());
}

#[test]
fn kernel_readback_retains_kind_parent_tag_master_carrier_and_only_global_addresses() {
    let links = parse(vec![kernel_link(
        "vlan20",
        Some("vlan-users"),
        "vlan",
        Some("trunk0"),
        Some("br-office"),
    )]);
    let link = &links[0];
    assert_eq!(link.owned_id(), Some("vlan-users"));
    assert_eq!(link.kind, "vlan");
    assert_eq!(link.parent.as_deref(), Some("trunk0"));
    assert_eq!(link.vlan_id, Some(20));
    assert_eq!(link.master.as_deref(), Some("br-office"));
    assert!(link.carrier);
    assert_eq!(link.operstate, "up");
    assert_eq!(link.addresses, vec!["192.168.0.1/24"]);
}

fn config() -> NetworkConfig {
    serde_json::from_value(json!({"schema_version":1,"revision":1,
        "interfaces":[{"id":"52:54:00:12:34:01","mac":"52:54:00:12:34:01","name":"lan0","label":"LAN","role":"lan",
            "enabled":true,"mtu":1500,"ipv4_mode":"dhcp_fallback","addresses":[],"fallback_address":"192.168.0.1/24","dhcp_server":true}],
        "management":{"interfaces":["52:54:00:12:34:01"],"allow_wan":false,"allowed_networks":["0.0.0.0/0"],"https_port":8443}})).unwrap()
}

fn topology_plan_fixture() -> (NetworkConfig, Vec<InventoryInterface>) {
    let mut config = config();
    let physical = config.interfaces[0].clone();
    let inventory = vec![InventoryInterface {
        id: physical.id.clone(),
        mac: physical.mac.clone(),
        name: physical.name.clone(),
        ifindex: 2,
        device_path: "/devices/pci/0".into(),
        carrier: true,
        mtu: 1500,
        addresses: vec![],
        kind: "ethernet".into(),
        parent: None,
        vlan_id: None,
        master: None,
        operstate: "up".into(),
    }];
    let mut bridge = physical.clone();
    bridge.id = "bridge-test".into();
    bridge.mac.clear();
    bridge.kind = "bridge".into();
    bridge.name = "br-test".into();
    bridge.members = vec![physical.id];
    config.interfaces[0].ipv4_mode = "disabled".into();
    config.interfaces[0].fallback_address = None;
    config.interfaces[0].dhcp_server = false;
    config.management.interfaces = vec![bridge.id.clone()];
    let mut vlan = bridge.clone();
    vlan.id = "vlan-test".into();
    vlan.kind = "vlan".into();
    vlan.name = "vlan20".into();
    vlan.members.clear();
    vlan.parent = Some(bridge.id.clone());
    vlan.vlan_id = Some(20);
    vlan.ipv4_mode = "disabled".into();
    vlan.fallback_address = None;
    vlan.dhcp_server = false;
    config.interfaces.extend([bridge, vlan]);
    config.canonicalize();
    config.validate().unwrap();
    (config, inventory)
}

#[test]
fn generated_bridge_and_vlan_group_arguments_fit_pinned_iproute2_signed_range() {
    let (config, inventory) = topology_plan_fixture();
    let commands = link_commands(&config, &inventory).unwrap();
    let creates = commands
        .iter()
        .filter(|command| {
            command.first().map(String::as_str) == Some("link")
                && command.get(1).map(String::as_str) == Some("add")
        })
        .collect::<Vec<_>>();
    assert_eq!(creates.len(), 2, "exercise both bridge and VLAN creation");
    for command in creates {
        let group = &command
            .windows(2)
            .find(|pair| pair[0] == "group")
            .expect("every provisional link needs its atomic ownership group")[1];
        let parsed = group
            .parse::<i32>()
            .expect("pinned iproute2 rejects group values above i32::MAX");
        assert!(parsed > 0, "group zero cannot mark an owned logical link");
        assert_eq!(parsed as u32, LINK_GROUP);
    }
}

fn plan_readbacks(steps: &[LinkStep]) -> Vec<Vec<KernelLink>> {
    steps
        .iter()
        .filter_map(|step| match step {
            LinkStep::Command(_) | LinkStep::ConfigureVlans(_) | LinkStep::VerifyPhysicalMac { .. } => None,
            LinkStep::Verify(expected) => Some(parse(
                expected
                    .iter()
                    .enumerate()
                    .map(|(index, expected)| {
                        let mut value = kernel_link(
                            &expected.name,
                            Some(&expected.id),
                            &expected.kind,
                            expected.parent.as_deref(),
                            None,
                        );
                        value["ifindex"] = json!(index + 4);
                        value["group"] = json!(LINK_GROUP.to_string());
                        value
                    })
                    .collect(),
            )),
        })
        .collect()
}

#[test]
fn a_successful_alias_command_without_actual_alias_stops_before_rename_or_member_attachment() {
    let (config, inventory) = topology_plan_fixture();
    let steps = link_steps(&config, &inventory).unwrap();
    let mut readbacks = plan_readbacks(&steps);
    for link in &mut readbacks[0] {
        link.alias.clear();
    }
    let observed = readbacks.remove(0);
    let mut commands = Vec::new();
    let result = run_link_steps(
        steps,
        |command| {
            commands.push(command.to_vec());
            Ok(()) // Reproduce a kernel accepting argv without storing alias.
        },
        || Ok(observed.clone()),
    );
    assert!(result.unwrap_err().to_string().contains("readback"));
    assert!(!commands.iter().any(|command| {
        command.iter().any(|v| v == "master" || v == "up")
            || (command.get(1).is_some_and(|v| v == "set")
                && command.get(4).is_some_and(|v| v == "name"))
    }));
    let cleanup = detach_commands(&observed).unwrap();
    assert_eq!(cleanup.len(), 2);
    assert_eq!(
        cleanup[0][3],
        temporary_link_name(&logical_mac("vlan-test"))
    );
    assert_eq!(
        cleanup[1][3],
        temporary_link_name(&logical_mac("bridge-test"))
    );
}

#[test]
fn final_identity_readback_failure_never_attaches_ports_or_raises_logical_links() {
    let (config, inventory) = topology_plan_fixture();
    let steps = link_steps(&config, &inventory).unwrap();
    let mut readbacks = plan_readbacks(&steps);
    readbacks[1][0].group = None;
    let mut observations = readbacks.into_iter();
    let mut commands = Vec::new();
    let result = run_link_steps(
        steps,
        |command| {
            commands.push(command.to_vec());
            Ok(())
        },
        || Ok(observations.next().unwrap()),
    );
    assert!(result.unwrap_err().to_string().contains("readback"));
    assert!(commands
        .iter()
        .any(|c| c.last().is_some_and(|v| v == "br-test")));
    assert!(!commands
        .iter()
        .flatten()
        .any(|v| v == "master" || v == "up"));
}

#[test]
fn complete_temporary_and_final_graphs_are_verified_before_activation() {
    use std::cell::Cell;
    let (config, inventory) = topology_plan_fixture();
    let steps = link_steps(&config, &inventory).unwrap();
    let readbacks = plan_readbacks(&steps);
    assert_eq!(readbacks.len(), 2);
    assert!(readbacks.iter().all(|links| links.len() == 2));
    assert_eq!(
        readbacks[0][1].parent.as_deref(),
        Some(temporary_link_name(&logical_mac("bridge-test")).as_str())
    );
    assert_eq!(readbacks[1][1].parent.as_deref(), Some("br-test"));
    let observations = Cell::new(0);
    let mut snapshots = readbacks.into_iter();
    let mut activated = false;
    run_link_steps(
        steps,
        |command| {
            if command.iter().any(|v| v == "master" || v == "up") {
                assert_eq!(observations.get(), 2);
                activated = true;
            }
            if command.get(1).is_some_and(|v| v == "set")
                && command.get(4).is_some_and(|v| v == "name")
            {
                assert_eq!(observations.get(), 1);
            }
            Ok(())
        },
        || {
            observations.set(observations.get() + 1);
            Ok(snapshots.next().unwrap())
        },
    )
    .unwrap();
    assert!(activated);
}

#[test]
fn failed_vlan_membership_verification_keeps_the_complete_bridge_member_graph_down() {
    use std::cell::Cell;
    let (config, inventory) = topology_plan_fixture();
    let steps = link_steps(&config, &inventory).unwrap();
    let mut readbacks = plan_readbacks(&steps).into_iter();
    let observed = Cell::new(0);
    let mut commands = Vec::new();
    let failure = run_link_steps_with_vlans(
        steps,
        |command| {
            commands.push(command.to_vec());
            Ok(())
        },
        || {
            observed.set(observed.get() + 1);
            Ok(readbacks.next().unwrap())
        },
        |_| {
            assert_eq!(observed.get(), 2);
            bail!("fixture: kernel lacks VLAN filtering")
        },
    );
    assert!(failure.is_err());
    assert!(commands
        .iter()
        .any(|c| c.last().is_some_and(|v| v == "down")));
    assert!(commands.iter().any(|c| c.contains(&"master".into())));
    assert!(!commands.iter().any(|c| c.last().is_some_and(|v| v == "up")));
}

fn custom_pool() -> DhcpPool {
    DhcpPool {
        interface: "lan0".into(),
        start: "192.168.0.40".into(),
        end: "192.168.0.59".into(),
        gateway: "192.168.0.1".into(),
        dns_servers: vec!["192.168.0.1".into()],
        lease_seconds: 7200,
        domain_name: None,
        ntp_servers: vec![],
        classless_routes: vec![],
    }
}

#[test]
fn retained_pool_backup_validation_rejects_unknown_fields_duplicate_ids_and_stale_subnets() {
    let config = config();
    let value = json!([{"interface_id":config.interfaces[0].id,"pool":custom_pool()}]);
    validate_saved_dhcp_json(&config, &value).unwrap();
    let mut bad = value.clone();
    bad[0]["untrusted"] = true.into();
    assert!(validate_saved_dhcp_json(&config, &bad).is_err());
    let bad = json!([value[0], value[0]]);
    assert!(validate_saved_dhcp_json(&config, &bad).is_err());
    let mut bad = value.clone();
    bad[0]["pool"]["start"] = "192.168.8.40".into();
    assert!(validate_saved_dhcp_json(&config, &bad).is_err());
    let mut bad = value.clone();
    bad[0]["pool"]["interface"] = "other0".into();
    assert!(validate_saved_dhcp_json(&config, &bad).is_err());
    let mut bad = value;
    bad[0]["interface_id"] = "bridge-missing".into();
    assert!(validate_saved_dhcp_json(&config, &bad).is_err());
}

#[test]
fn retained_pool_survives_disable_but_clears_on_readdress_and_renames_by_stable_identity() {
    let original = config();
    let mut saved = vec![];
    refresh_saved_pools(&mut saved, &original, &[custom_pool()]).unwrap();
    assert_eq!(saved.len(), 1);
    let mut renamed = original.clone();
    renamed.interfaces[0].name = "office0".into();
    let transferred = transfer_saved_pools(&saved, &original, &renamed).unwrap();
    let mut renamed_pool = custom_pool();
    renamed_pool.interface = "office0".into();
    assert_eq!(transferred[0].interface_id, original.interfaces[0].id);
    assert_eq!(transferred[0].pool, renamed_pool);
    let mut readdressed = original.clone();
    readdressed.interfaces[0].fallback_address = Some("192.168.8.1/24".into());
    assert!(transfer_saved_pools(&saved, &original, &readdressed)
        .unwrap()
        .is_empty());
    let mut disabled = original.clone();
    disabled.interfaces[0].dhcp_server = false;
    let retained = transfer_saved_pools(&saved, &original, &disabled).unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].interface_id, original.interfaces[0].id);
    assert_eq!(retained[0].pool, custom_pool());
    validate_saved_dhcp_json(&disabled, &serde_json::to_value(&retained).unwrap()).unwrap();
    let reenabled = transfer_saved_pools(&retained, &disabled, &original).unwrap();
    assert_eq!(reenabled.len(), 1);
    assert_eq!(reenabled[0].pool, custom_pool());
    let automatic = automatic_pool("lan0", "192.168.0.1/24").unwrap().unwrap();
    refresh_saved_pools(&mut saved, &original, &[automatic]).unwrap();
    assert!(
        saved.is_empty(),
        "automatic default does not require extra state"
    );
}

#[test]
fn explicit_service_pool_removal_clears_retained_configuration_after_restart() {
    // Exercise the supported service transaction, not an empty active-inventory
    // shortcut: a disabled server retains configuration until explicit removal.
    let directory = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    let network: NetworkConfig =
        serde_json::from_value(runtime.network_status().unwrap()["config"].clone()).unwrap();
    let staged = runtime
        .stage_network(network.clone(), network.revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let mut policy = runtime.snapshot().unwrap().policy;
    assert_eq!(policy.dhcp.len(), 1);
    policy.dhcp[0].start = "192.168.0.40".into();
    policy.dhcp[0].end = "192.168.0.59".into();
    policy.dhcp[0].lease_seconds = 7200;
    let expected = policy.dhcp.clone();
    let staged = runtime
        .configure_services_with_switch(
            policy.dns,
            policy.dhcp,
            policy.dhcp_reservations,
            Some(false),
            policy.revision,
        )
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(runtime.snapshot().unwrap().policy.dhcp, expected);
    assert_eq!(
        runtime.network_status().unwrap()["retained_dhcp"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(runtime);

    let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    let policy = runtime.snapshot().unwrap().policy;
    assert_eq!(policy.dhcpv4_enabled, Some(false));
    assert_eq!(policy.dhcp, expected);
    let staged = runtime
        .configure_services_with_switch(
            policy.dns,
            vec![],
            policy.dhcp_reservations,
            Some(false),
            policy.revision,
        )
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    assert!(runtime.snapshot().unwrap().policy.dhcp.is_empty());
    assert!(runtime.network_status().unwrap()["retained_dhcp"]
        .as_array()
        .unwrap()
        .is_empty());
    drop(runtime);

    let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    assert_eq!(
        runtime.snapshot().unwrap().policy.dhcpv4_enabled,
        Some(false)
    );
    assert!(runtime.snapshot().unwrap().policy.dhcp.is_empty());
    assert!(runtime.network_status().unwrap()["retained_dhcp"]
        .as_array()
        .unwrap()
        .is_empty());
}
