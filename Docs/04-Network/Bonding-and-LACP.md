# Linux bonding: LACP, balance modes and safe migration

## Implemented modes

AEGIS's typed bond configuration recognizes `802.3ad`, `balance-rr`, `active-backup`, `balance-xor`, `balance-tlb`, `balance-alb` and `broadcast`. Each mode has different switch requirements; **802.3ad specifically requires a compatible LACP partner**. A two-port bond does not create two independent WAN public circuits.

### GUI steps

1. In **Network > Interfaces** choose **Add bond / LACP**.
2. Choose a unique `bond0`-style name, 2-8 eligible physical members and the mode.
3. Set link monitor (`miimon`), LACP rate (only 802.3ad), hash policy (XOR/LACP only), up/down delay and MTU.
4. If migrating a configured source member, specify which member's L3 configuration should be transferred to the bond. Do not leave duplicate IP addresses on enslaved NICs.
5. Stage, verify kernel bond state and switch side, then confirm before deadline.

### Exact native CLI example

```sh
sudo aegis cli --execute '/interface/ethernet print'
sudo aegis cli --execute '/interface/bonding add name=bond0 slaves=ether1,ether2 mode=802.3ad transfer=ether1 lacp-rate=fast miimon=100'
sudo aegis cli --execute '/system/network print'
sudo aegis cli --execute '/system/network confirm id=<PENDING-ID>'
sudo aegis cli --execute '/interface/bonding print'
```

Change mode with `... set id=bond-bond0 mode=active-backup`, respecting mode-specific fields. The `transfer=` parameter is optional but required when migrating live L3 addressing from one member via the CLI helper. Non-source members must not retain incompatible L3 configuration.

### Bond creation constraints

- The ID convention is `bond-` + chosen logical name; `bond0` becomes `bond-bond0`.
- 2-8 member names, unique, enrolled and enabled; all members must have compatible roles and MTU.
- `miimon`, `updelay`, `downdelay` are numeric milliseconds; LACP rate accepts `slow`/`fast` only for `802.3ad`.
- `xmit-hash-policy` accepts documented kernel variants and is only applicable to `balance-xor` or `802.3ad`.
- Removing a bond requires removing its own L3 addressing first and passing topology reference validation.

### Troubleshooting

```sh
cat /proc/net/bonding/bond0           # read-only native kernel status, if present
ip -d link show bond0
sudo aegis cli --execute '/interface/bonding print'
```

A carrier-up slave is not proof of working LACP aggregation. Check partner state, distribution, MTU, test flow distribution and failure of each member individually. For ISP failover across *different public IPs*, use SD-WAN not bonding.

---

**UX7 implementation references:** `src/bonding.rs`, `src/router_cli.rs`, `src/network.rs`, `web/app.js`.
