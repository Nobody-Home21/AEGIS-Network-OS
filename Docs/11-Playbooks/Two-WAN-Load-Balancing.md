# Example: two WANs with weighted SD-WAN

## Goal

Use two independent static WAN uplinks for new-session weighted routing, with one isolated LAN. Three distinct physical ports are required.

| Port | Example address | Gateway |
|---|---|---|
| WAN1 | `198.51.100.2/24` | `198.51.100.1` |
| WAN2 | `203.0.113.2/24` | `203.0.113.1` |
| LAN | `192.168.50.1/24` | LAN gateway is AEGIS |

### GUI steps

1. Go to **System > First-time setup** -> Load balancing, map three different physical NICs.
2. Enter both WAN CIDRs and gateways and a primary preference such as 3:1.
3. Stage/confirm network; inspect **Network > SD-WAN** for probe status and route readiness.
4. Stage/confirm firewall forward + NAT for *both* WANs.
5. Configure DNS/DHCP if needed, confirm and observe client traffic.
6. Generate many **new** TCP connections to see weighted distribution; established flow stickiness means a single bulk connection cannot prove the weight ratio.

### CLI observations

```sh
sudo aegis cli --execute '/routing/sdwan print'
sudo aegis cli --execute '/ip/route print'
sudo aegis cli --execute '/ip/firewall/nat print'
```

The native CLI cannot directly create the multi-uplink array; use **Network > SD-WAN** for later editing. If either WAN is DHCP rather than static, do not assume the wizard can build valid per-WAN SD-WAN tables.

### Test matrix

Healthy WAN1 + WAN2, WAN1 disconnected, WAN1 restored, WAN2 disconnected, DNS failure on one probe, packet-loss/timeout behavior, network pending rollback. Verify that new sessions use remaining eligible links and understand established public NAT flows may reset after WAN loss.

---

**UX7 implementation references:** `web/quickstart.js`, `src/sdwan.rs`, `web/sdwan-ui.js`.
