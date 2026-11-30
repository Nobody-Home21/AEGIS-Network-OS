# Dashboard, interface traffic and health troubleshooting

## Dashboard behavior

**Workspace > Dashboard** displays current service, policy and interface telemetry. The **Internet traffic** card allows interface selection. UX4 onward retains the most recent choice in the browser's localStorage under `aegis.dashboard.traffic-interface.v1`, rather than always picking the first interface (often `bond0`). This preference is browser-profile-specific, not synchronized to the appliance or all accounts.

### Review procedure

1. Select the intended actual WAN from the card's interface selector.
2. Observe inbound/outbound rates and packet/error counters over time.
3. Check the configured versus observed interface, VLAN/bond path, carrier and address.
4. Look for unrelated live traffic or test traffic to determine whether a flat chart means inactivity, no route, or unavailable telemetry.
5. After an update or login, verify the selection still points to the intended current interface; old device names may have changed.

### CLI and API

```sh
sudo aegis cli --execute '/system/resource print'
sudo aegis cli --execute '/system/health print'
sudo aegis cli --execute '/interface print'
# Authenticated API observations:
# GET /api/dashboard, GET /api/status, GET /api/network
```

### Common problems

| Symptom | Meaning/check |
|---|---|
| Traffic card always resets | Browser localStorage blocked/cleared, renamed NIC, older UI assets |
| RX zero with active clients | Wrong interface selected, route/NAT out another WAN, observation absent |
| Service healthy but no internet | Validate actual routes, DHCP gateway, firewall/NAT and upstream reachability |
| Stale service graph | Snapshot polling or session expired, API unreachable |
| Bond shows traffic but no WAN | Bond L2 link does not replace L3 IP/gateway/NAT |

Do not use one dashboard counter alone to conclude an IPS/UTM engine is seeing and scanning that traffic. Use dedicated sensor/service status and negative packet tests.

---

**UX7 implementation references:** `src/dashboard.rs`, `web/app.js`, `src/server.rs`.
