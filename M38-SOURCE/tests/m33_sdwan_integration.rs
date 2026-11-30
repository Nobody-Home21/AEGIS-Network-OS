//! M33 native compiler and invariant tests. Run with `cargo test --test
//! m33_sdwan_integration` on the pinned appliance Rust toolchain. These tests
//! are included in source; they do NOT imply Rust was built in the authoring CI.
use aegis::{policy::{compile_nft, Interface, Policy}, sdwan::{self, Probe, SdwanConfig, Uplink}};

fn fixture() -> Policy {
    let mut p=Policy::example();
    let wan=p.interfaces.iter_mut().find(|i| i.name=="wan0").unwrap();
    wan.addresses=vec!["192.0.2.2/24".into()];wan.dhcp_client=false;
    p.interfaces.push(Interface{name:"wan1".into(),zone:"wan".into(),
        addresses:vec!["198.51.100.2/24".into()],dhcp_client:false});
    p.sdwan=SdwanConfig{enabled:true,lan:vec!["lan0".into()],wireguard_overlays:vec![],ipv6_enabled:false,egress_anchor:None,uplinks:vec![
        Uplink{name:"wan0".into(),device:"wan0".into(),gateway4:"192.0.2.1".into(),
            source4:"192.0.2.2/24".into(),table:2100,weight:3,
            probes4:vec![Probe{host:"1.1.1.1".into(),port:443}, Probe{host:"9.9.9.9".into(),port:443}],ipv6:None},
        Uplink{name:"wan1".into(),device:"wan1".into(),gateway4:"198.51.100.1".into(),
            source4:"198.51.100.2/24".into(),table:2101,weight:1,
            probes4:vec![Probe{host:"1.0.0.1".into(),port:443}, Probe{host:"8.8.8.8".into(),port:53}],ipv6:None}
    ]};
    p
}
#[test]
fn enabled_policy_compiles_in_the_single_native_nft_transaction() {
    let p=fixture();p.validate().unwrap();
    let rules=compile_nft(&p,&[],1).unwrap();
    assert!(rules.contains("map sdwan_choice"));
    assert!(rules.contains("sdwan:restore"));
    assert!(rules.contains("ct mark set (ct mark &"));
    assert!(rules.contains("vmap @sdwan_choice"));
    assert!(!rules.contains("(numgen random mod"));
    assert!(rules.contains("sdwan:new"));
    assert!(rules.contains("sdwan:anti-leak"));
    assert!(rules.contains("sdwan:unclassified-egress"));
    assert!(rules.contains("sdwan:ipv6-not-yet-steered"));
    assert!(rules.contains("sdwan:nat"));
    assert!(rules.contains("chain ips") == p.ips.enabled);
    let fwd=&rules[rules.find("chain forward {").unwrap()..];
    assert!(fwd.find("sdwan:anti-leak").unwrap()<fwd.find("ct state established accept").unwrap_or(usize::MAX));
    assert!(rules.find("sdwan:nat").unwrap()<rules.find("nat:wan-masquerade").unwrap_or(usize::MAX));
    // Full policy reload must not self-enable internet paths before health requalification.
    let map=sdwan::nft_map(&p);
    assert!(map.contains("0 : jump sdwan_quarantine"));
    assert!(!map.contains("0 : jump sdwan_wan_0"));
}
#[test]
fn unhealthy_circuits_receive_no_new_flow_selection() {
    let p=fixture();
    let down=sdwan::healthy_map(&p.sdwan,&[false,false]).unwrap();
    assert!(down.iter().all(|(_,mark)|*mark==sdwan::QUARANTINE_MARK));
    let only_second=sdwan::healthy_map(&p.sdwan,&[false,true]).unwrap();
    assert!(only_second.iter().all(|(_,mark)|*mark==0x20));
    let both=sdwan::healthy_map(&p.sdwan,&[true,true]).unwrap();
    assert_eq!(both.iter().filter(|(_,mark)|*mark==0x10).count(),3);
    assert_eq!(both.iter().filter(|(_,mark)|*mark==0x20).count(),1);
    assert_eq!(sdwan::OWNED_MARK_MASK&0x0fff0000,0);
}
#[test]
fn rejects_unsafe_sources_and_table_collisions() {
    let mut p=fixture();p.sdwan.uplinks[1].table=2100;
    assert!(p.validate().unwrap_err().contains("invalid/duplicated"));
    let mut p=fixture();p.sdwan.uplinks[1].gateway4="198.51.101.1".into();
    assert!(p.validate().unwrap_err().contains("gateway"));
    let mut p=fixture();p.sdwan.uplinks[0].source4="192.0.2.60/24".into();
    assert!(p.validate().unwrap_err().contains("source4"));
    let mut p=fixture();p.sdwan.uplinks[1].weight=101;
    assert!(p.validate().is_err());
    let mut p=fixture();p.sdwan.uplinks[1].probes4.pop();
    assert!(p.validate().is_err());
}
#[test]
fn management_and_untracked_flow_bypasses_are_rejected() {
    let mut p=fixture();p.sdwan.uplinks[0].device="lan0".into();
    assert!(p.validate().is_err());
    let mut p=fixture();p.interfaces.iter_mut().find(|i|i.name=="wan1").unwrap().dhcp_client=true;
    assert!(p.validate().is_err());
}
#[test]
fn disabled_migration_preserves_legacy_serialization() {
    let p=Policy::example();
    let output=serde_json::to_value(&p).unwrap();
    assert!(output.get("sdwan").is_none());
    assert!(sdwan::nft_map(&p).is_empty());
    assert!(sdwan::nft_nat(&p).is_empty());
    assert!(sdwan::nft_forward_guard(&p).is_empty());
}
