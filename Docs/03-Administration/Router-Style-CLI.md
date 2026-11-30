# AEGIS RouterOS-style CLI: complete supported grammar

## Enter and run commands

The native CLI is a deliberately restricted **AEGIS command interpreter**, not Bash and not a full RouterOS clone. It is attached to a privileged, authenticated controller. It rejects shell substitution/pipelines/semicolons and arbitrary scripts. **`sudo` is only for the Linux shell examples**, not for commands entered at the AEGIS prompt.

```sh
# Interactive local console (requires root and active actuator):
sudo aegis cli
# Then, inside the [admin@AEGIS] /> prompt:
?
/interface print
/ip/address print
exit

# Noninteractive, one command per invocation:
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/system/health print'
# Override socket/state only if your deployment actually uses another location:
sudo aegis cli --state-dir /var/lib/aegis/controller \
  --socket /run/aegis-control/control.sock --execute '/system/log print'
```

### Navigation / syntax

- Absolute menu: `/ip/firewall/filter print` or `/ip firewall filter print` (slash-separated or space-separated segments prior to the verb).
- Relative: at `/interface>` type `print`, `bonding`, `..`, or `/` for root.
- Built-in verbs: `print`, `export`, `set`, `add`, `remove`, `confirm`, `rollback` (availability is **menu-specific**).
- Configuration args: `key=value`, quote labels with spaces, e.g. `label="WAN primary"`.
- Use stable IDs from `/interface print`; names are not interchangeable with IDs for all operations.
- A `print` or `export` can take optional `detail`; `export` here emits JSON from the controller, not RouterOS scripting language.

## Direct write commands implemented in UX7

```text
/interface set id=<ID> label="My WAN" mtu=1500 role=wan enabled=yes
/interface/ethernet set id=<ID> disabled=no
/interface/bonding add name=bond0 slaves=ether1,ether2 mode=802.3ad transfer=ether1 lacp-rate=fast
/interface/bonding set id=bond-bond0 mode=active-backup miimon=100
/interface/bonding remove id=bond-bond0
/ip/address add interface=<ID> address=192.168.50.2/24
/ip/address remove interface=<ID> address=192.168.50.2/24
/ipv6/address add interface=<ID> address=2001:db8:50::2/64
/routing/sdwan set enabled=yes ipv6-enabled=no
/ip/firewall/filter add id=deny-telnet chain=forward action=drop protocol=tcp dst-port=23
/ip/firewall/filter remove id=deny-telnet
/ip/firewall/nat add id=masq-lan kind=masquerade out-interface=wan0
/ip/firewall/nat remove id=masq-lan
/security/utm set enabled=yes
/security/ips set enabled=yes
/security/geo set enabled=no
/queue/simple set enabled=yes
/system/ssh set enabled=no
/system/network confirm id=<network-commit-id>
/system/network rollback
/system/policy confirm id=<policy-commit-id>
```

Not every combination of these commands is valid. Interface address changes require `ipv4_mode=static`; LACP bonds need 2-8 appropriate members; security and firewall rules must pass native validation. All write requests use revisioned controller operations and may generate a separate confirmation ID.

## Read-only menu families

```text
/interface print                /interface/ethernet print
/interface/bonding print        /ip/address print
/ip/route print                 /ipv6/address print
/ipv6/route print               /routing/sdwan print
/ip/firewall print              /ip/firewall/filter print
/ip/firewall/nat print          /ip/firewall/connection print
/ip/dns print                   /system/service print
/system/resource print          /system/health print
/system/log print               /system/update print
/system/backup print            /system/network print
/system/policy print            /system/ssh print
/security/utm print             /security/geo print
/security/ips print             /queue/simple print
/ai/status print                /ai/providers print
/ai/credentials print
```

Some parent menus are navigational only (`/ip`, `/routing`, `/security`, `/ai`, `/ipv6`, `/queue`). Choose a leaf before `print`. The `print` response may be a raw JSON object rather than a RouterOS table; `export` is a JSON dump.

## Configuration transaction examples

```sh
# Step 1: stage a non-destructive label change; capture the returned JSON.
sudo aegis cli --execute '/interface set id=<REAL-ID> label="ISP primary"'
# Step 2: check pending ID and observed network state.
sudo aegis cli --execute '/system/network print'
# Step 3: confirm after proving management still works:
sudo aegis cli --execute '/system/network confirm id=<REAL-PENDING-ID>'
# Or intentionally undo a pending network change:
sudo aegis cli --execute '/system/network rollback'
```

Policy changes have a **different** confirmation channel. Do not use `/system/network confirm` for a firewall rule; use `/system/policy confirm id=...`.

## What this CLI does NOT support

There are no implemented direct `/ip/route add`, `/ip/dhcp-client renew`, `/ip/dns set`, `/system/user add`, `/interface/vlan add` or `/tool fetch` commands in the UX7 parser. The corresponding features may exist in the Web UI/API. Do not copy commands from a RouterOS manual and expect them to work.

## Common parser failures

| Error | Likely reason |
|---|---|
| `unknown CLI menu or verb` | Unsupported path or a RouterOS-only command |
| `expected key=value argument` | Positional argument instead of `name=value` |
| `unsupported interface set field` | Field not supported by CLI; use GUI/API |
| `resolve pending network transaction` | Confirm/rollback previous staged edit |
| `controller rejected operation (HTTP ...)` | Validation, authorization or revision failure |
| `AEGIS CLI requires an authenticated root console` | Attempted as non-root user |

Exact UX7 grammar is in `src/router_cli.rs`. Refer to `10-Reference/Router-CLI-Menu-Index.md` and other guides for copyable examples.

---

**UX7 implementation references:** `src/router_cli.rs`, `src/main.rs`, `src/control.rs`.
