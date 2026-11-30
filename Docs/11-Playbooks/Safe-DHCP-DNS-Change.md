# Example: adjust WAN DHCP metric, peer DNS and LAN resolver

## Goal

Lower WAN route preference and prevent ISP resolver addresses from overriding a designated internal resolver while keeping management reachable.

## Workflow

1. **Services → DHCPv4 client:** identify the WAN by its stable interface ID, active IPv4 address and actual default route. Check that it is not the management interface.
2. Open the client settings. Set **Route distance** to an appropriate bounded value (for example `200`), and turn **Use peer DNS** off. Leave the entire interface enabled.
3. Save the staged network change and confirm it from a reachable local management console during the 120-second confirmation window.
4. **Services → DNS server & client:** select DNS forwarding/authoritative behavior and supply an appropriate trusted upstream resolver. Save with the service revision.
5. **Services → DHCPv4 server:** confirm LAN pool, router and DNS options given to clients. Review current leases; renew a nonproduction client before mass deployment.
6. If a WAN lease is invalid, choose **Renew** on the DHCPv4 client page. **Release** intentionally pauses reacquisition until Renew or reboot; it should not be used casually on the management path.

## API example — action only

```sh
curl --fail-with-body --cacert /path/to/verified-ca.pem \
  -H "Authorization: Bearer $AEGIS_TOKEN" \
  -H 'Content-Type: application/json' \
  -X POST --data '{"interface_id":"ACTUAL_WAN_ID","action":"renew"}' \
  "https://192.168.50.1:8443/api/network/dhcp-client/action"
```

Per-client route-distance and peer-DNS changes are fields of the **full network DTO** and must use `PUT /api/network` with `expected_revision`, not the Renew endpoint. The native router-style CLI does not expose those two settings in UX7.

## Verification

```sh
sudo aegis cli --execute '/ip/route print'
sudo aegis cli --execute '/ip/dns print'
# Optional local runtime observations if commands exist on this image:
ip route show default
```

Verify DNS responses and routing through real client requests. A configured metric does not prove upstream reachability or correct resolver behavior until the live network is tested.

---

**UX7 implementation references:** `web/app.js`, `src/network.rs`, `src/control.rs`, `src/services.rs`.
