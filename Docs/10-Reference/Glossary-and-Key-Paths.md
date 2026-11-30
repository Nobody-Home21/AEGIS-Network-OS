# Glossary, operational file paths and conventions

## Glossary

| Term | Meaning in AEGIS |
|---|---|
| Actuator | Privileged local Rust controller that owns persistent state and kernel changes |
| Frontend | Network-facing, unprivileged web/API proxy |
| Native control socket | UNIX socket connecting web or router CLI to the privileged actuator |
| Stable interface ID | Persistent identifier of a physical or logical interface; different from a changeable display name |
| Permanent MAC | Physical device identity; not automatically the active MAC when override is configured |
| MAC override | Requested administrative L2 address, subject to runtime validation |
| Pending transaction | A staged network or policy update awaiting confirmation or rollback |
| Revision / generation | Optimistic concurrency marker used to reject stale edits |
| DHCP peer DNS | Resolver addresses learned from the upstream DHCP lease |
| Route distance / metric | Ranking of DHCP-installed default routes in the Linux routing table |
| UTM | Integrated web/proxy/inspection security services |
| IDS / IPS | Intrusion detection / prevention sensor and rule-enforcement modes |
| ICAP | Proxy-to-antivirus/object-inspection protocol |
| nftables | Linux packet filter backend used by AEGIS's owned policy compiler |
| SD-WAN | Health-monitored multi-WAN flow selection and policy routing |
| A/B root slots | Immutable operating-system slots, one active and one available for updates |
| Signed update | Update bundle accepted through the source's trust/verification boundaries |
| Generation-4 state | Compatible persistent-state layout accepted by UX6/UX7 preservation path |
| Fail-closed | Deny or preserve state when safety preconditions cannot be established |
| AI provider credential reference | Nonsecret lookup key for protected provider credentials |
| AI worker | Resource-bounded unprivileged inference/probe process |
| Qualification | Labeled/synthetic test evaluation; not evidence of real-world model reliability |

## Important paths (source-verified; deployment may override some)

| Path | Role / caution |
|---|---|
| `/var/lib/aegis/controller` | Default persistent controller state; protect backups and permissions |
| `/run/aegis-control/control.sock` | Privileged native control endpoint; never expose over TCP |
| `/etc/aegis/` | Installed appliance configuration and release artifacts; review before editing |
| `web/` | Web UI assets embedded or deployed by the Buildroot package |
| `src/` | Typed Rust controller, validation and application logic |
| `appliance/validation/install.sh` | Installation and preservation orchestration |
| `appliance/buildroot/` | Buildroot packaging, post-build scripts, image inputs |
| `tests/` | Regression suites, host source checks, integration fixtures |
| `scripts/` | Release/build engineering helpers |

## CLI symbols

- `/menu/path print`: inspect typed system state.
- `/menu/path export`: export formatted current view; not necessarily a durable backup.
- `id=<value>`: stable object key used by a mutating command; must match actual system state.
- `expected_revision`: JSON API concurrency value; fetch before editing.
- `pending.id`: confirmation token; copy exactly from a current transaction, not from an example.
- `LIVE`, `ERASE`, `REINSTALL <disk>`, `UPGRADE <disk>`: installer console choices, **not** router CLI subcommands.

## Security reminder

Preserve owner/group/mode when moving backups and secrets. Do not paste `provider-credentials` values, bearer tokens, private keys, encrypted recovery secrets or signed update credentials into diagnostics or URLs. Troubleshooting artifacts should include redacted configuration and hashes rather than raw secret bytes.

---

**UX7 implementation references:** `src/control.rs`, `src/main.rs`, `appliance/validation/install.sh`, `README-M38-UX7.md`.
