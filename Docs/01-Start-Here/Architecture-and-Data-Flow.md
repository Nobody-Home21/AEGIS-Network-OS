# Architecture and trust boundaries

## Major components

| Component | Responsibility | Trust boundary |
|---|---|---|
| Boot image / installer | Live ISO, GPT, A/B root slots and persistent state | Local machine and removable boot media |
| Root-owned Rust actuator | Validates requests and applies owned policy and network changes | Privileged local UNIX socket |
| Unprivileged Rust frontend | HTTPS user interface, API proxy, static embedded assets | Untrusted browser network -> local controller |
| Authentication service | Administrator credentials and expiring in-memory sessions | Authenticated browser and local control |
| Policy compiler | Typed policy -> owned nftables rules | Cannot accept model-supplied scripts |
| Network reconciler | Stable physical IDs, logical links, IP, routes, DHCP | Staged configuration plus rollback/readback |
| Services supervisors | dnsmasq, IPv6 service, SSH, UTM and optional services | Process ownership and service configuration |
| Isolated AI workers | Provider model call and model-discovery probes | Unprivileged bounded process; not the firewall actuator |
| Audit/evidence/backup | Durable operational evidence, protected state and restore | Controller storage and encryption boundaries |

### Control flow

```text
Browser at https://appliance:8443
   |  HTTPS + session Bearer token; no API query strings
   v
Unprivileged frontend (/api/*; same-origin checking)
   |  typed local control request
   v
Root-owned actuator (/run/aegis-control/control.sock)
   |  authentication + validation + revision/lock checks
   +--> persist staged transaction and rollback intent
   +--> compile and reconcile owned nftables/network/services
   +--> verify readback and expose observed status
```

`aegis cli` **also** uses the authenticated local controller rather than operating as a second network/firewall engine. Direct shell commands (`ip`, `nft`, `tc`, `systemctl`) can be useful read-only diagnostics on Linux but are not supported ways to persist AEGIS configuration. The appliance uses BusyBox init scripts rather than necessarily running systemd.

## State versus observed conditions

- **Configured intent:** `GET /api/network`, `GET /api/policy`, `GET /api/services`; may be staged or pending.
- **Applied rule/path:** `GET /api/firewall` and backend state/readback; does not guarantee all traffic is reaching the interface.
- **Observed:** dashboard traffic, DHCP leases, current interface carrier, service health, process and sensor counters.
- **Pending:** network and policy changes requiring explicit confirmation; disconnect during a transaction is not a successful deployment.

## Security invariants

Authenticated API requests, exact JSON shape, no query strings, same-origin browser rules, bounded operations and revision checks protect mutation. Provider credentials are separate write-only vault entries. CLI commands are *not* a general purpose shell, and AI input cannot invoke arbitrary OS commands or change firewall rules without policy checks. Hardware identity, configured MAC override, and observed MAC are deliberately distinct.

## Where to inspect

```sh
sudo aegis cli --execute '/system/health print'
sudo aegis cli --execute '/system/log print'
aegis status --state-dir /var/lib/aegis/controller
# Read-only Linux diagnostic, if available on your image:
ip -brief address
```

See `03-Administration/Authenticated-API.md` for a guarded API session example and `09-Engineering/Security-and-Failure-Boundaries.md` for expected failure modes.

---

**UX7 implementation references:** `src/frontend.rs`, `src/control.rs`, `src/runtime.rs`, `src/network.rs`, `src/worker.rs`, `src/auth.rs`.
