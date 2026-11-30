# Firewall policy model, chains and default safeguards

AEGIS uses typed rules compiled into AEGIS-owned nftables tables. Input from AI, telemetry, user-supplied strings and browser forms cannot directly become arbitrary shell commands or nftables fragments. Its firewall also includes the configured management restrictions, connection states and optional NAT/IPS/Geo/UTM components.

### Model

A filter rule has `id`, `name`, chain (`input`, `forward`, `output` as validated for a given context), action, address family, optional source/destination CIDR, in/out interface, protocol, ports/ranges, states, log and enabled flag. A policy revision and explicit confirmation protect changes.

### GUI procedure

1. **Firewall > Filter rules**. Review existing rules and effective direction before adding anything.
2. Create an explicit rule ID, chain, action, family, address selectors, protocol and port constraints.
3. Choose exact interface names as surfaced by the GUI; do not confuse WAN/LAN roles with particular kernel names.
4. Stage and confirm the policy. Inspect the compiled view and test both allowed and denied traffic.
5. Keep administrative access restricted to trusted management source networks and interfaces.

### Basic direct CLI example

```sh
sudo aegis cli --execute '/ip/firewall/filter print'
sudo aegis cli --execute '/ip/firewall/filter add id=deny-telnet chain=forward action=drop protocol=tcp dst-port=23'
sudo aegis cli --execute '/system/policy print'
sudo aegis cli --execute '/system/policy confirm id=<POLICY-PENDING-ID>'
```

The native filter CLI supports simple fields only. Rich connection predicates, multiple port ranges, logging flags and granular filters are GUI/API capabilities, not unrestricted RouterOS CLI syntax.

### Validation principles

- Prefer explicit allow of trusted LAN outbound and stateful return traffic plus restrictive inbound policy.
- A rule is not sufficient without routes and NAT on the actual path.
- Protect DNS/DHCP and necessary ICMPv6 rather than treating every control-plane packet as hostile.
- Check the NAT and full policy compilations after edits; account for enabled/disabled state and rule ordering.
- Logs are evidence, not a substitute for packet counters or negative testing.

```sh
aegis check --config /secure/policy.json
aegis compile --config /secure/policy.json --output /tmp/aegis.nft
sudo aegis cli --execute '/ip/firewall print'
```

---

**UX7 implementation references:** `src/policy.rs`, `src/runtime.rs`, `src/router_cli.rs`, `web/app.js`.
