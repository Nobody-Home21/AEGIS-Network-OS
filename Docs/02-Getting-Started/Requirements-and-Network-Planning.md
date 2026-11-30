# System requirements and deployment planning

## Platform and image constraints

The UX7 appliance is built for x86_64 Linux on an ISO supporting BIOS and UEFI boot. The installer targets fixed, nonremovable whole-disk devices with 512-byte logical sectors in the source-supported range of roughly 4 GiB to under 2 TiB. It excludes removable media, optical media, active/held/mounted devices and ambiguous AEGIS-labelled disks. A single-NIC test VM may boot, but internet gateway and isolation scenarios need at least separate WAN and LAN interfaces; the dual-WAN quickstart needs **three distinct physical NICs**.

Production sizing depends on enabled UTM, signature databases, IDS inspection, traffic volume, SSL decryption, backup retention and number of clients. The source does not certify a universal CPU/RAM/throughput minimum; size with measured pilot load and reserve disk space for two immutable OS roots, state, updates and logs.

## Plan the network before installation

| Item | Sample | Action |
|---|---|---|
| Management LAN | `192.168.50.0/24` | Decide allowed administrator subnets |
| LAN gateway | `192.168.50.1/24` | Assign to dedicated LAN interface |
| Primary WAN | ISP DHCP or static `198.51.100.2/24` | Verify carrier, gateway, DNS and contractual MAC |
| Secondary WAN | Static `203.0.113.2/24` | Only needed for dual WAN / SD-WAN |
| DNS | Upstream `1.1.1.1`, internal `home.arpa` | Decide DNSSEC and split-horizon needs |
| DHCPv4 | `192.168.50.100-199` | Exclude static and reserved addresses |
| Management HTTPS | TCP `8443` (source default) | Restrict reachability to management LAN |
| UTM proxy | TCP `3128` default proxy config | Use deliberate TLS client trust if decryption enabled |
| Updates/recovery | Separate encrypted backup and restore test | Preserve offline recovery path |

**Example diagram**

```text
ISP router / modem -- [wan0] AEGIS [lan0] -- managed switch -- clients
                                           |
                                           +-- management PC (LAN only)
Optional ISP B -------- [wan1] AEGIS (for SD-WAN)
```

## Hardware and WAN checklist

- Record permanent MAC, device name, PCI path, driver, link speed and interface `id` as discovered by AEGIS.
- If ISP service requires cloning another MAC, arrange for service provisioning and configure the *override* on the designated physical WAN only; do not change the stable device ID.
- Check ISP PPPoE/802.1X or other special access requirements separately. The DHCPv4 client functionality is not a promise that every ISP access protocol is implemented.
- Decide whether IPv6 is delegated by the ISP, statically assigned or not used. SLAAC and DHCPv6 server are distinct switches.
- For bonded ports, confirm the switch supports the selected 802.3ad / balancing mode and matching member configuration.
- Reserve a safe remote management fallback and a powered local console before applying a new network policy.

## Prepare a pilot

Use a nonproduction VM with snapshot and at least two NICs. For a dual-WAN test, create three isolated networks and verify the WANs have independent upstream routers. Baseline expected behaviors: management restriction, outbound forwarding, NAT, DHCP lease, DNS, valid static route, policy confirmation, and rollback after an intentionally unconfirmed change.

---

**UX7 implementation references:** `appliance/validation/INSTALL.md`, `src/network.rs`, `src/sdwan.rs`, `web/quickstart.js`.
