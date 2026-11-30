# Quick operator command and API reference

The following are **UX7-supported operations**, ordinary Linux diagnostics, or verified REST API calls, as indicated. Invoke commands on the appliance's local administrator console with privileges appropriate for the operation.

## AEGIS CLI: read-only inspection

```sh
sudo aegis cli --execute '/system/resource print'
sudo aegis cli --execute '/system/health print'
sudo aegis cli --execute '/system/service print'
sudo aegis cli --execute '/system/log print'
sudo aegis cli --execute '/interface print detail'
sudo aegis cli --execute '/interface/ethernet print'
sudo aegis cli --execute '/interface/bonding print'
sudo aegis cli --execute '/ip/address print'
sudo aegis cli --execute '/ipv6/address print'
sudo aegis cli --execute '/ip/route print'
sudo aegis cli --execute '/ipv6/route print'
sudo aegis cli --execute '/routing/sdwan print'
sudo aegis cli --execute '/ip/firewall/filter print'
sudo aegis cli --execute '/ip/firewall/nat print'
sudo aegis cli --execute '/ip/firewall/connection print'
sudo aegis cli --execute '/ip/dns print'
sudo aegis cli --execute '/queue/simple print'
sudo aegis cli --execute '/ai/providers print'
sudo aegis cli --execute '/ai/credentials print'
sudo aegis cli --execute '/system/network print'
```

## AEGIS CLI: common writes (staged; verify and confirm)

```sh
# Use ACTUAL stable IDs from /interface print.
sudo aegis cli --execute '/interface set id=wan0 label=Primary-WAN'
sudo aegis cli --execute '/ip/address add interface=lan0 address=192.168.50.1/24'
sudo aegis cli --execute '/routing/sdwan set enabled=yes'
sudo aegis cli --execute '/security/utm set enabled=no'
# Read the command response for its pending transaction ID.
sudo aegis cli --execute '/system/network print'
sudo aegis cli --execute '/system/network confirm id=ACTUAL_TRANSACTION_ID'
# OR: sudo aegis cli --execute '/system/network rollback'
```

For policy/firewall operations, use the corresponding `/system/policy confirm id=...` command. Do not infer the confirmation ID from an example. AEGIS's default management lockout guard must remain enabled.

## Native controller command options

```sh
aegis --help
aegis cli --help
aegis status --state-dir /var/lib/aegis/controller
aegis check --config /etc/aegis/policy.json
```

`aegis check` arguments must be checked against the actual `aegis --help` build before scripting: the native controller subcommand set is wider than the interactive router-style grammar.

## API: common reads and guarded writes

```sh
export AEGIS_URL=https://192.168.50.1:8443
# Save a session token obtained through POST /api/auth/login in a PRIVATE local variable.
curl --fail-with-body --cacert /path/to/verified-ca.pem \
  -H "Authorization: Bearer $AEGIS_TOKEN" "$AEGIS_URL/api/network"
curl --fail-with-body --cacert /path/to/verified-ca.pem \
  -H "Authorization: Bearer $AEGIS_TOKEN" "$AEGIS_URL/api/policy"
# The following actions MUTATE live network state; run only after validating ID/role.
curl --fail-with-body --cacert /path/to/verified-ca.pem \
  -H "Authorization: Bearer $AEGIS_TOKEN" -H 'Content-Type: application/json' \
  -X POST -d '{"interface_id":"ACTUAL_WAN_ID","action":"renew"}' \
  "$AEGIS_URL/api/network/dhcp-client/action"
```

Never place tokens, API keys, request bodies, `id`, or any secret in URL query parameters. See the full authentication/session and transaction examples in `03-Administration/Authenticated-API.md` and `03-Administration/Transactions-Confirmations-and-Rollback.md`.

## Linux-only read-only observations (not AEGIS persistent configuration)

```sh
ip -brief link
ip -brief address
ip route show
ip -6 route show
ip neigh show
nft list ruleset
```

Availability depends on the installed image. Do **not** use `nft add rule`, `ip link set`, or direct service file edits as the AEGIS persistent configuration interface.

---

**UX7 implementation references:** `src/router_cli.rs`, `src/main.rs`, `src/control.rs`, `src/network.rs`.
