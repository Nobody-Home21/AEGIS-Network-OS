# Ethernet interfaces, identity, MTU and MAC override

## Core model

A `NetworkInterface` has stable `id`, permanent `mac`, optional `mac_override`, logical `name`, `label`, `role`, `enabled`, `mtu`, `ipv4_mode`, `addresses`, DHCP preferences and optional VLAN/bridge/bond topology fields. A MAC override is the **effective source MAC on the physical link**, not a replacement for stable hardware identity.

### GUI procedure

1. **Network > Interfaces**, locate the correct physical NIC by observed MAC/path/name.
2. Choose **Manage** and set label, WAN/LAN role, enabled state, MTU and addressing.
3. For a MAC-clone requirement, set the optional manual MAC override only on the intended physical WAN.
4. Stage and confirm the network transaction. Verify effective MAC on the NIC and the new DHCP lease if applicable.
5. Check that management interface, old addressing and firewall interface references still point to the intended stable NIC ID.

### CLI (supported metadata fields)

```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/interface set id=<REAL-ID> label="ISP primary" mtu=1500 role=wan enabled=yes'
sudo aegis cli --execute '/system/network print'
sudo aegis cli --execute '/system/network confirm id=<PENDING-ID>'
```

Supported set fields include `id` as selector; `name`, `label`, `role`, `mtu`, `disabled`/`enabled`. The CLI **does not** implement `mac-override=`; use GUI or an authenticated `PUT /api/network` full config edit (the exact JSON field is `mac_override`).

### API: persist a MAC override

Start with `GET /api/network`, select the physical interface by its stable ID and change only `.mac_override`. Do not replace `.mac`. Stage with the full `{expected_revision,config}` body and confirm only after live readback. Example diff (not a complete API payload):

```json
{"id":"<STABLE-PHYSICAL-ID>","mac":"aa:bb:cc:dd:ee:01","mac_override":"02:11:22:33:44:55"}
```

The validator enforces locally administered address and interface eligibility; a provider may require a particular actual MAC. Test upstream DHCP identity and service contracts. Never copy another live LAN node's MAC onto the same broadcast segment.

### Diagnostics

```sh
sudo aegis cli --execute '/interface/ethernet print'
# Linux read-only observations, if available:
ip -d link show
ip -brief link
```

NIC hardware offload is a separate bounded feature; see `NIC-Offload-and-Performance.md`. Disabling a DHCP client is **not** equivalent to disabling the entire interface; use Services > DHCPv4 client.

---

**UX7 implementation references:** `src/network.rs`, `src/router_cli.rs`, `web/app.js`, `src/offload.rs`.
