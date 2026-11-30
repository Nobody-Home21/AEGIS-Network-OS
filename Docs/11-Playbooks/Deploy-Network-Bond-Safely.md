# Example: active-backup or LACP bond with address transfer

## Example topology

Two physical LAN ports `ether1` and `ether2`, downstream managed switch, optional VLANs; active LAN address initially on `ether1`. Use the actual interface names/IDs shown by the appliance, not the example strings.

## Preparation

- Ensure two physical enabled Ethernet interfaces share the same role and can both be detached from any other logical topology.
- For `802.3ad`, configure the switch ports as one LACP group first. For `active-backup`, normally no switch-side LACP is needed; verify switch restrictions and avoid duplicates.
- Have out-of-band/VM console access; transferring an IP may interrupt browser access.
- Snapshot existing routes and management interface membership before modifications.

## CLI option — new bond

```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/interface/bonding add name=bond1 slaves=ether1,ether2 mode=active-backup miimon=100'
# For LACP, use mode=802.3ad only when switch configuration and the kernel support it.
sudo aegis cli --execute '/interface/bonding print'
sudo aegis cli --execute '/system/network print'
```

The bond-add operation rejects addressing on members unless a valid `transfer=<source>` is specified. To migrate the existing static address, supported bond-add arguments include `transfer=ether1` when the source is an eligible member. Review how the controller moves routes and the management identity before confirming.

```sh
sudo aegis cli --execute '/interface/bonding add name=bond1 slaves=ether1,ether2 mode=802.3ad transfer=ether1 miimon=100 lacp-rate=slow xmit-hash-policy=layer2+3'
```

This second command is an **alternative** to the first, not a sequential step on the same bond name. If already created, use `/interface/bonding set id=bond-bond1 ...` where supported by the native parser.

## GUI option

**Network → Interfaces → Bond** (or bonding editor), select mode and members, choose transfer source where applicable, inspect affected management/routing settings, save pending change, then verify/confirm. Configure tagged VLANs on the new logical interface using the GUI. Do not leave the network transaction unconfirmed.

## Verification

```sh
sudo aegis cli --execute '/interface/bonding print'
sudo aegis cli --execute '/ip/address print'
sudo aegis cli --execute '/ip/route print'
```

Test a physical member failure and recovery, link carrier, kernel-selected active member and client traffic. LACP negotiation and switch behavior must be verified on the actual hardware or VM/switch combination.

---

**UX7 implementation references:** `src/router_cli.rs`, `src/bonding.rs`, `web/app.js`, `src/network.rs`.
