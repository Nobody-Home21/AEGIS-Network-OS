# Revision control, confirmations and rollback

## Why confirmations exist

AEGIS makes risky configuration changes in guarded, serialized transactions. A network change can alter the management interface, route, DHCP client, VLAN, bridge or firewall interconnection. The controller therefore stages the new intent and requires confirmation after readback. A timeout or failed validation can roll back an unconfirmed operation. **Do not deliberately bypass the transactional API for convenience.**

| Area | Stage | Confirm | Rollback |
|---|---|---|---|
| Network / managed interface | `PUT /api/network` or native CLI set/add | `POST /api/network/confirm {id}` or `/system/network confirm id=` | `POST /api/network/rollback {}` or `/system/network rollback` |
| Firewall/general policy | `PUT /api/policy`, native filter/NAT/toggle | `POST /api/policy/confirm {id}` or `/system/policy confirm id=` | Native pending-policy lifecycle/expiry; inspect status before retry |
| DNS/DHCP services | `PUT /api/services` | Confirm the corresponding staged service/network transaction as indicated by response | Follow the pending banner/API status |
| Operational services | `PUT /api/advanced` | Transaction-specific confirmation if returned | See actual status and backup before rollback |
| Updates/restore | Separate update/backup staging | Activation + health-specific confirmation | Update/restore-specific cancel/rollback; not same as network ID |

The UX7 `NetworkConfig` confirmation budget is **120 seconds**. Do not assume other workflows share this budget or response shape. Read the status's pending ID and deadline.

## Operator procedure

1. Save a fresh backup and record original policy/network revision.
2. Stage change, **record the returned ID** and expected deadline.
3. Test management from a second authenticated connection and verify observed interfaces/routes.
4. Confirm using the matching operation before deadline.
5. Refresh and compare the resulting configuration and observed state.
6. If validation fails, rollback the *pending* transaction; verify the old route and management IP reappear.

## CLI example: toggle UTM

```sh
sudo aegis cli --execute '/security/utm print'
sudo aegis cli --execute '/security/utm set enabled=yes'
sudo aegis cli --execute '/system/policy print'
# Extract pending ID from returned JSON, then:
sudo aegis cli --execute '/system/policy confirm id=<ID>'
```

## API example: explicit rollback

```sh
curl -fsS --cacert "$CA" -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data '{}' \
  "$BASE/api/network/rollback" | jq .
```

**Never** try a second concurrent network edit while `pending` is set. A 409/422/503/validation rejection requires inspecting the exact response and current revision; do not repeat unsafe changes in a loop.

---

**UX7 implementation references:** `src/network.rs`, `src/runtime.rs`, `src/server.rs`, `src/router_cli.rs`.
