//! M34 IPv6 and fixed-egress anchor compiler/runtime contract tests.
//! These tests need the actual Rust toolchain and are not runnable in the
//! source-only authoring container. See docs/M34-SDWAN-QUALIFICATION.md.
use aegis::{policy::{compile_nft, Interface, Policy}, sdwan::{self, EgressAnchor, Ipv6Path, Probe, SdwanConfig, Uplink}};
fn probes4()->Vec<Probe>{vec![Probe{host:"1.1.1.1".into(),port:443},Probe{host:"9.9.9.9".into(),port:443}]}
fn probes6()->Vec<Probe>{vec![Probe{host:"2606:4700:4700::1111".into(),port:443},Probe{host:"2620:fe::fe".into(),port:443}]}
fn fixture()->Policy {
    let mut p=Policy::example();
    let lan=p.interfaces.iter_mut().find(|i|i.name=="lan0").unwrap();
    lan.addresses.push("fd30:7::1/64".into());
    let wan=p.interfaces.iter_mut().find(|i|i.name=="wan0").unwrap();
    wan.addresses=vec!["192.0.2.2/24".into(),"2001:db8:1::2/64".into()];wan.dhcp_client=false;
    p.interfaces.push(Interface{name:"wan1".into(),zone:"wan".into(),addresses:
        vec!["198.51.100.2/24".into(),"2001:db8:2::2/64".into()],dhcp_client:false});
    p.sdwan=SdwanConfig{enabled:true,ipv6_enabled:true,egress_anchor:None,lan:vec!["lan0".into()],wireguard_overlays:vec![],uplinks:vec![
        Uplink{name:"wan0".into(),device:"wan0".into(),source4:"192.0.2.2/24".into(),gateway4:"192.0.2.1".into(),table:2100,weight:2,probes4:probes4(),ipv6:Some(Ipv6Path{source6:"2001:db8:1::2/64".into(),gateway6:"fe80::1".into(),probes6:probes6()})},
        Uplink{name:"wan1".into(),device:"wan1".into(),source4:"198.51.100.2/24".into(),gateway4:"198.51.100.1".into(),table:2101,weight:1,probes4:probes4(),ipv6:Some(Ipv6Path{source6:"2001:db8:2::2/64".into(),gateway6:"fe80::1".into(),probes6:probes6()})},
    ]};p
}
#[test]
fn dual_stack_is_compiled_as_separately_health_owned_family_routes_and_nat(){
    let p=fixture();p.validate().unwrap();
    let nft=compile_nft(&p,&[],1).unwrap();
    assert!(nft.contains("map sdwan_choice6"));
    assert!(nft.contains("vmap @sdwan_choice6"));
    assert!(nft.contains("table ip6 aegis_nat6"));
    assert!(nft.contains("sdwan:nat6"));
    assert!(nft.contains("sdwan:ipv6-unclassified-egress"));
    assert!(!nft.contains("sdwan:ipv6-not-yet-steered"));
    assert!(nft.contains("sdwan:nat"));
    let ruleplans=sdwan::routing_plan6(&p.sdwan);
    assert_eq!(ruleplans.len(),2);
    assert_eq!(ruleplans[0].0[0],"-6");
    assert!(ruleplans[0].0.contains(&"fe80::1".to_string()));
    assert_eq!(ruleplans[1].1[0],"-6");
    assert_eq!(sdwan::healthy_map(&p.sdwan,&[false,true]).unwrap()[0].1,0x20);
}
#[test]
fn ipv6_requires_every_uplink_qualified_and_on_link_gateway(){
    let mut p=fixture();p.sdwan.uplinks[1].ipv6=None;
    assert!(p.validate().is_err());
    let mut p=fixture();p.sdwan.uplinks[1].ipv6.as_mut().unwrap().gateway6="2001:db8:abcd::1".into();
    assert!(p.validate().is_err());
    let mut p=fixture();p.sdwan.uplinks[1].ipv6.as_mut().unwrap().probes6[1].host="example.org".into();
    assert!(p.validate().is_err());
    let mut p=fixture();p.sdwan.ipv6_enabled=false;
    assert!(p.validate().is_err());
}
#[test]
fn anchor_uses_one_stable_tunnel_mark_and_forbids_physical_egress(){
    let mut p=fixture();
    p.sdwan.egress_anchor=Some(EgressAnchor{tunnel:"wg-anchor".into(),source4:"10.250.0.2/30".into(),source6:"fd30:250::2/64".into(),peer4:"10.250.0.1".into(),peer6:"fd30:250::1".into(),probe_port:15443});
    let m=sdwan::nft_mangle(&p);
    let f=sdwan::nft_forward_guard(&p);
    assert!(m.contains("jump sdwan_anchor"));
    assert!(!m.contains("vmap @sdwan_choice6"));
    assert!(f.contains("sdwan:anchor-no-direct-isp"));
    assert!(f.contains("sdwan:anchor-antileak"));
    assert!(sdwan::nft_nat(&p).contains("snat to 10.250.0.2"));
    assert!(sdwan::nft_nat6(&p).contains("snat to fd30:250::2"));
    assert_eq!(sdwan::ANCHOR_MARK&sdwan::MARK_MASK,sdwan::ANCHOR_MARK);
    assert_eq!(sdwan::ANCHOR_MARK&0x0fff0000,0);
}
#[test]
fn legacy_serialization_is_unchanged_when_new_fields_omitted(){
    let old=serde_json::json!({"enabled":false,"lan":[],"uplinks":[]});
    let new: SdwanConfig=serde_json::from_value(old).unwrap();
    assert!(!new.ipv6_enabled);
    assert!(new.egress_anchor.is_none());
    assert!(sdwan::is_disabled(&new));
}
