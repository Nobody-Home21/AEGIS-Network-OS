# Typed configuration structures: source field index

**Important:** this is an index of Rust **source declarations**, not a complete executable JSON schema. Rust field names may use Serde rename/default rules and nested validators. Use the matching GUI and API round-trip procedures for authoritative JSON shapes. Do **not** submit a generated field table as a full configuration object.

## `src/network.rs`
### `NetworkInterface`
| Rust field | Declared type |
|---|---|
| `id` | `String` |
| `mac` | `String` |
| `mac_override` | `Option<String>` |
| `name` | `String` |
| `label` | `String` |
| `role` | `String` |
| `enabled` | `bool` |
| `mtu` | `u16` |
| `ipv4_mode` | `String` |
| `addresses` | `Vec<String>` |
| `fallback_address` | `Option<String>` |
| `dhcp_server` | `bool` |
| `dhcp_route_distance` | `Option<u32>` |
| `dhcp_use_peer_dns` | `bool` |
| `kind` | `String` |
| `parent` | `Option<String>` |
| `vlan_id` | `Option<u16>` |
| `members` | `Vec<String>` |
| `stp` | `bool` |
| `bridge_vlan` | `Option<BridgeVlanConfig>` |
| `bond` | `Option<bonding::BondConfig>` |

### `NetworkConfig`
| Rust field | Declared type |
|---|---|
| `schema_version` | `u32` |
| `revision` | `u64` |
| `interfaces` | `Vec<NetworkInterface>` |
| `management` | `NetworkManagement` |
| `routes` | `Vec<StaticRoute>` |
| `sdwan` | `crate::sdwan::SdwanConfig` |

### `NetworkManagement`
| Rust field | Declared type |
|---|---|
| `interfaces` | `Vec<String>` |
| `allow_wan` | `bool` |
| `allowed_networks` | `Vec<String>` |
| `https_port` | `u16` |

## `src/network_routing.rs`
### `StaticRoute`
| Rust field | Declared type |
|---|---|
| `id` | `String` |
| `enabled` | `bool` |
| `destination` | `String` |
| `interface_id` | `Option<String>` |
| `gateway` | `Option<String>` |
| `metric` | `u32` |
| `kind` | `String` |
| `onlink` | `bool` |

## `src/sdwan.rs`
### `SdwanConfig`
| Rust field | Declared type |
|---|---|
| `enabled` | `bool` |
| `lan` | `Vec<String>` |
| `uplinks` | `Vec<Uplink>` |
| `ipv6_enabled` | `bool` |
| `egress_anchor` | `Option<EgressAnchor>` |
| `wireguard_overlays` | `Vec<String>` |

## `src/policy.rs`
### `Policy`
| Rust field | Declared type |
|---|---|
| `schema_version` | `u32` |
| `revision` | `u64` |
| `hostname` | `String` |
| `interfaces` | `Vec<Interface>` |
| `management` | `Management` |
| `rules` | `Vec<Rule>` |
| `granular_rules` | `Vec<crate::granular_firewall::Rule>` |
| `nat` | `Vec<NatRule>` |
| `address_lists` | `Vec<AddressList>` |
| `raw` | `Vec<RawRule>` |
| `mangle` | `Vec<MangleRule>` |
| `service_ports` | `Vec<ServicePort>` |
| `ai` | `AutonomyPolicy` |
| `dns` | `DnsConfig` |
| `dhcpv4_enabled` | `Option<bool>` |
| `dhcp` | `Vec<DhcpPool>` |
| `dhcp_reservations` | `Vec<DhcpReservation>` |
| `ips` | `IpsConfig` |
| `geo` | `crate::geo::GeoConfig` |
| `qos` | `crate::qos::QosConfig` |
| `utm` | `crate::utm::UtmConfig` |
| `advanced` | `crate::advanced::AdvancedConfig` |
| `adaptive` | `crate::adaptive::AdaptiveConfig` |
| `sdwan` | `crate::sdwan::SdwanConfig` |

### `NatRule`
| Rust field | Declared type |
|---|---|
| `id` | `String` |
| `kind` | `String` |
| `source` | `String` |
| `destination` | `String` |
| `in_interface` | `String` |
| `out_interface` | `String` |
| `protocol` | `String` |
| `destination_port` | `Option<u16>` |
| `to_address` | `String` |
| `to_port` | `Option<u16>` |
| `enabled` | `bool` |

### `DnsConfig`
| Rust field | Declared type |
|---|---|
| `enabled` | `bool` |
| `client_enabled` | `Option<bool>` |
| `listen_interfaces` | `Vec<String>` |
| `upstream_servers` | `Vec<String>` |
| `local_domain` | `String` |
| `local_records` | `Vec<DnsRecord>` |
| `dnssec` | `bool` |
| `cache_size` | `u32` |
| `local_ttl` | `u32` |
| `listen_mode` | `String` |
| `upstream_mode` | `String` |
| `aliases` | `Vec<DnsAlias>` |
| `ptr_records` | `Vec<DnsPtrRecord>` |
| `srv_records` | `Vec<DnsSrvRecord>` |
| `txt_records` | `Vec<DnsTxtRecord>` |
| `forward_zones` | `Vec<DnsForwardZone>` |

### `DhcpReservation`
| Rust field | Declared type |
|---|---|
| `interface` | `String` |
| `mac` | `String` |
| `address` | `String` |
| `hostname` | `String` |

## `src/advanced.rs`
### `AdvancedConfig`
| Rust field | Declared type |
|---|---|
| `time` | `TimeConfig` |
| `dhcp_relay` | `Vec<DhcpRelay>` |
| `dhcpv6_enabled` | `Option<bool>` |
| `router_advertisements_enabled` | `Option<bool>` |
| `ipv6` | `Vec<Ipv6Lan>` |
| `prefix_delegation` | `Vec<PrefixDelegation>` |
| `wireguard` | `Vec<WireGuard>` |
| `tunnels` | `Vec<Tunnel>` |
| `vrfs` | `Vec<Vrf>` |
| `routing` | `DynamicRouting` |
| `ha` | `HaConfig` |
| `logging` | `RemoteLogging` |

### `TimeConfig`
| Rust field | Declared type |
|---|---|
| `enabled` | `bool` |
| `servers` | `Vec<TimeServer>` |
| `require_nts` | `bool` |
| `serve_networks` | `Vec<String>` |
| `max_step_seconds` | `u32` |
| `trusted_ca_certificates_pem` | `Vec<String>` |

### `BgpPeer`
| Rust field | Declared type |
|---|---|
| `address` | `String` |
| `remote_as` | `u32` |
| `import_prefixes` | `Vec<String>` |
| `export_prefixes` | `Vec<String>` |
| `maximum_prefix` | `u32` |
| `multihop` | `u8` |

## `src/ai.rs`
### `ProviderConfig`
| Rust field | Declared type |
|---|---|
| `task` | `crate::routing::Task` |
| `id` | `String` |
| `kind` | `ProviderKind` |
| `base_url` | `String` |
| `model` | `String` |
| `api_key_env` | `Option<String>` |
| `allow_insecure_http` | `bool` |
| `ca_certificate` | `Option<String>` |
| `timeout_seconds` | `u64` |
| `max_response_bytes` | `usize` |
| `max_evidence_items` | `usize` |
| `max_output_tokens` | `u32` |
| `structured_output` | `bool` |
| `openai_token_parameter` | `OpenAiTokenParameter` |

## `src/utm.rs`
### `UtmConfig`
| Rust field | Declared type |
|---|---|
| `enabled` | `bool` |
| `proxy` | `ProxyConfig` |
| `antivirus` | `AntivirusConfig` |
| `cache` | `CacheConfig` |
| `redis` | `RedisConfig` |

## `src/qos.rs`
### `QosConfig`
| Rust field | Declared type |
|---|---|
| `enabled` | `bool` |
| `links` | `Vec<QosLink>` |
| `rules` | `Vec<QosRule>` |
| `vlan_priority_maps` | `Vec<VlanPriorityMap>` |

## `src/geo.rs`
### `GeoConfig`
| Rust field | Declared type |
|---|---|
| `enabled` | `bool` |
| `database_sha256` | `Option<String>` |
| `ipv6_database_sha256` | `Option<String>` |
| `blocked_countries` | `Vec<String>` |
| `scopes` | `Vec<GeoScope>` |
| `unknown_action` | `UnknownAction` |

## `src/ssh.rs`
### `SshConfig`
| Rust field | Declared type |
|---|---|
| `authorized_keys` | `Vec<String>` |
| `password_authentication` | `bool` |
| `login_grace_seconds` | `u16` |
| `max_auth_tries` | `u8` |
| `max_sessions` | `u8` |
| `max_startups` | `u16` |
| `client_alive_interval_seconds` | `u16` |
| `client_alive_count_max` | `u8` |

## Safely discovering complete live DTOs
```sh
curl --fail-with-body --cacert /path/to/verified-ca.pem \
  -H "Authorization: Bearer $AEGIS_TOKEN" "https://192.168.50.1:8443/api/network"
```

Read the returned `config`, `revision` and `pending` fields, and send a deep-cloned complete DTO only to a supported endpoint. Use the exact matching revision and confirm the pending ID. Unknown nested fields, insecure addresses, and forbidden combinations are rejected by backend validators.

---

**UX7 implementation references:** `src/network.rs`, `src/policy.rs`, `src/advanced.rs`, `src/sdwan.rs`.
