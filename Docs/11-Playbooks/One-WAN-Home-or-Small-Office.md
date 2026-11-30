# Example: one WAN, one LAN, DHCPv4 and DNS

## Goal and topology

A single WAN obtains IP via DHCP, one LAN has a static IPv4 gateway, DNS and a DHCPv4 server. Example:

```text
ISP modem -- WAN0 [AEGIS] LAN0 -- switch -- PC/laptops
             DHCP            192.168.50.1/24
```

**Requirements:** two physical ports, lab/console access, approved current source image, trusted Web UI certificate.

### GUI procedure

1. **System > First-time setup** -> Simple.
2. Choose distinct physical WAN0 and LAN0 by actual stable IDs. LAN address `192.168.50.1/24`. Leave WAN1 static address empty for DHCP.
3. Choose optional DHCPv4 and DNS; upstream e.g. `1.1.1.1` and local domain `home.arpa`.
4. Stage network, verify reachable management IP, **confirm network**.
5. Stage LAN-forward and masquerade; **confirm policy**.
6. Stage services; **confirm service/network transaction**.
7. Verify PC lease `192.168.50.100-199`, default gateway `.1`, DNS resolution and outbound NAT to ISP source.

### CLI verification

```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/ip/address print'
sudo aegis cli --execute '/ip/route print'
sudo aegis cli --execute '/ip/firewall/nat print'
sudo aegis cli --execute '/ip/dns print'
sudo aegis cli --execute '/system/service print'
```

### Acceptance

PC can reach AEGIS by HTTPS only from an allowed LAN, gets one correct DHCP offer, can resolve `router.home.arpa` and a public name, accesses allowed public sites, and unsolicited WAN input is rejected. If static WAN routing is selected instead of DHCP, explicitly verify or create the default route using **Network > Routes** and retest.

---

**UX7 implementation references:** `web/quickstart.js`, `src/services.rs`, `src/router_cli.rs`.
