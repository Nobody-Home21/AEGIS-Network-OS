# Preproduction acceptance: complete evidence checklist

A deployment can be promoted only after the operator has completed and archived the following evidence for the **exact** ISO SHA-256 and build ID.

## System/install

- [ ] Source inventory verified; Rust and host source checks fully completed.
- [ ] BIOS and UEFI guest boot both verified.
- [ ] Used disk installation after ERASE completes; expected GPT, EFI/BOOT/STATE labels verified.
- [ ] Installed disk boots without ISO.
- [ ] Compatible REINSTALL and UPGRADE preserve filesystem geometry, state data and provider secrets.
- [ ] Unsupported state generation rejected without altering disk.
- [ ] Encrypted off-appliance backup and recovery drill completed.

## Network

- [ ] Every physical port identified with permanent MAC, driver, role and stable ID.
- [ ] WAN DHCP and/or static default route verified with genuine upstream traffic.
- [ ] LAN DHCPv4 lease/router/DNS server correct; Renew/Release tested on nonmanagement WAN.
- [ ] IPv6 RA/DHCPv6 and real upstream routing tested if enabled.
- [ ] NAT and firewall positive/negative tests passed.
- [ ] VLAN bridge/tagging, LACP, guest isolation and management ACL tested if configured.
- [ ] Dual WAN health, new-session failover, restoration and public-IP continuity limitations recorded.

## Security and operational services

- [ ] Initial admin password rotated; TLS certificate validated; no WAN-wide management exposure.
- [ ] UTM signature freshness/ICAP/proxy and TLS interception exceptions tested.
- [ ] Suricata sensor packet/queue status, rule validation and fail-policy tests completed.
- [ ] AI model discovery/test and save/readback confirmed using the **real provider**.
- [ ] Provider credential value stored only in protected vault; no URLs/logs contain secrets.
- [ ] All optional services observed as running or deliberately disabled.
- [ ] Audit timestamps, remote logs/NTS if enabled, and event hash chain reviewed.
- [ ] Power interruption, unconfirmed transaction, network rollback and failed update recovery tested.

## Evidence to archive

ISO hash, source bundle and builder hashes, full build log, actual firmware/hardware inventory, deployment topology, configuration JSON export (protected), test results, screenshots without secrets, current backups and rollback runbook. Any unmet item must be documented as an acceptance exception with an owner and mitigation, not silently marked passed.

---

**UX7 implementation references:** `README-M38-UX7.md`, `scripts/release-sanity.py`, `appliance/validation/INSTALL.md`.
