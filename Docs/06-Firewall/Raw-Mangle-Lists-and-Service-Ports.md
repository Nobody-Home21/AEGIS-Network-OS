# Raw, mangle, address lists and service ports

## What they do

AEGIS exposes separate **Firewall > Raw**, **Mangle**, **Address lists** and **Service ports** editors. Raw/mangle operate on specific packet-processing hooks and marks, with typed validators and ownership checks. Address lists provide grouped network selectors; service ports provide reusable protocol/port definitions. These are lower-level components and can affect IPS, NAT, QoS and SD-WAN interactions.

### GUI workflow

1. Select the relevant Firewall tab and inspect existing entries and ordering.
2. For Raw/Mangle, set action, hook/chain, address/port predicates and marks only as supported by the form.
3. For Address lists, create a unique list name, CIDR or IP entries and confirm intended family/size limits.
4. For Service ports, define explicit protocol and ports; avoid broad protocol-any rules.
5. Stage/confirm the policy, inspect compiled rules and test the intended and negative paths.

### API workflow

`GET /api/policy` returns policy arrays `raw`, `mangle`, `address_lists`, `service_ports`. Update a complete copied policy object under `{expected_revision,policy}`; do not replace the whole policy with only the array being edited. Invalid or conflicting mark ownership is rejected by the native compiler.

### CLI limitation

The native parser supports `/ip/firewall/filter` and `/ip/firewall/nat` add/remove, but **not** `/ip/firewall/raw add`, `/ip/firewall/mangle add` or direct address-list/service-port setters. Read compiled state with:

```sh
sudo aegis cli --execute '/ip/firewall print'
aegis compile --config /secure/policy.json --output /tmp/aegis.nft
```

### Security caution

Do not adopt arbitrary nftables rule snippets or unvalidated numeric mark ranges. AEGIS reserves distinct mark bits for SD-WAN and QoS; overlapping manually injected marks can silently break routing, queue classification or existing sessions.

---

**UX7 implementation references:** `src/policy.rs`, `src/granular_firewall.rs`, `src/qos.rs`, `src/sdwan.rs`, `web/security-ui.js`.
