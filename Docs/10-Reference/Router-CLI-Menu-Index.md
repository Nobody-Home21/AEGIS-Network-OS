# Router-style CLI: complete parsed menu index

**Source:** `src/router_cli.rs`. Each menu below is recognized by the parser. `print`/`export` are read/format operations; **not every menu is writable**. Some container menus are recognized for navigation only and must be followed by a leaf submenu.

| Router-style menu | Read operations | Implemented mutation subset |
|---|---|---|
| `/interface` | `print`, `export` (where mapped) | set |
| `/interface/ethernet` | `print`, `export` (where mapped) | set |
| `/interface/bonding` | `print`, `export` (where mapped) | add / set / remove |
| `/ip` | Navigation only | None: use GUI/API where configurable |
| `/ip/address` | `print`, `export` (where mapped) | add / remove |
| `/ip/route` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/ip/firewall` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/ip/firewall/filter` | `print`, `export` (where mapped) | add / remove |
| `/ip/firewall/nat` | `print`, `export` (where mapped) | add / remove |
| `/ip/firewall/connection` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/ip/dns` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/ipv6` | Navigation only | None: use GUI/API where configurable |
| `/ipv6/address` | `print`, `export` (where mapped) | add / remove |
| `/ipv6/route` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/routing` | Navigation only | None: use GUI/API where configurable |
| `/routing/sdwan` | `print`, `export` (where mapped) | set enabled / ipv6-enabled |
| `/queue` | Navigation only | None: use GUI/API where configurable |
| `/queue/simple` | `print`, `export` (where mapped) | set enabled |
| `/system` | Navigation only | None: use GUI/API where configurable |
| `/system/resource` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/system/health` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/system/service` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/system/log` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/system/update` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/system/backup` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/system/network` | `print`, `export` (where mapped) | confirm / rollback |
| `/system/policy` | `print`, `export` (where mapped) | confirm |
| `/system/ssh` | `print`, `export` (where mapped) | set enabled |
| `/security` | Navigation only | None: use GUI/API where configurable |
| `/security/utm` | `print`, `export` (where mapped) | set enabled |
| `/security/geo` | `print`, `export` (where mapped) | set enabled |
| `/security/ips` | `print`, `export` (where mapped) | set enabled |
| `/ai` | Navigation only | None: use GUI/API where configurable |
| `/ai/status` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/ai/providers` | `print`, `export` (where mapped) | None: use GUI/API where configurable |
| `/ai/credentials` | `print`, `export` (where mapped) | None: use GUI/API where configurable |

### Executing and navigating
```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/ip/firewall/filter print'
sudo aegis cli --execute '/system/health print'
sudo aegis cli
# At the interactive CLI prompt: /interface, then print, help, exit
```

### Parser constraints
Menu names are lower-case literal path segments. All mutation fields use `key=value`, with strict keys and bounded values. Commands are not a shell: pipes, semicolons, command substitution and arbitrary execution are rejected. `set`, `add` and `remove` support only the typed fields explicitly handled in the source. Use `03-Administration/Router-Style-CLI.md` for worked examples and confirmation rules.

---

**UX7 implementation references:** `src/router_cli.rs`.
