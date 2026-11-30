# AEGIS Network OS: product scope and documentation conventions

AEGIS Network OS is a Buildroot-based x86_64 network-security appliance with a Rust controller, local administrative Web UI, typed configuration and an authenticated native control plane. It includes interfaces, routes, DHCP/DNS, firewall/NAT, traffic inspection, bounded AI/response features, SD-WAN and optional operational services. The reviewed documentation baseline is **M38-HF3 UX7, OS 0.6.6, sequence 606, state generation 4**. Historical `README.md` pages may still say 0.6.4; use the UX7 milestone documentation and current code when they differ.

## Read this first

- The source package is an **engineering release**, not a production-certified image. Rust, complete Buildroot ISO, signed updates, VM first-boot and network failover should be qualified for the exact compiled image before production change control.
- Every documented CLI example distinguishes **directly implemented** `aegis cli` syntax, an existing one-shot `aegis` command, a **verified REST endpoint** or an ordinary Linux **diagnostic**. Do not paste RouterOS commands into AEGIS assuming compatibility.
- Examples use documentation-only IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for example WAN networks and `192.168.50.0/24` for example LAN. Adapt interface IDs, prefixes, gateways, firewall paths and credential references to your deployment.
- AEGIS's kernel-applied state, configured intent, and observed health are separate; a green UI indicator is not proof of external reachability.
- For any remote network, firewall or service change, keep physical or VM console access ready and **confirm the staged change promptly** after proving connectivity. Network transactions have a 120-second confirmation window in the current source.

## How to use the documentation

1. Follow `02-Getting-Started/` to plan, install, connect and choose a wizard profile.
2. Use `03-Administration/` for GUI workflow, exact command grammar and authenticated JSON API.
3. Configure transport and addressing through `04-Network/`, services in `05-Services/` and filtering in `06-Firewall/`.
4. Use `07-Security-AI/` and `08-Operations/` for inspection, provider models, updates and recovery.
5. For engineering validation, source constraints and complete lookup tables, use `09-Engineering/`, `10-Reference/` and `11-Playbooks/`.

## GUI versus CLI coverage

The GUI is the most complete built-in configuration editor. `aegis cli` supports direct writes for interface metadata, address additions/removals, bond creation, SD-WAN enable flags, a subset of firewall/NAT rules and a handful of policy toggles. Other topics are **GUI/API only** or offline build/configuration commands. This documentation does **not** claim one-to-one GUI/CLI parity.

## Safety and evidence levels

- **Implemented:** a source function/API route and UI workflow exist.
- **Source-tested:** a unit, contract or browser test in UX7 exercises that behavior.
- **Runtime-verified:** must be established on the compiled ISO or appliance; not implied by reading source.
- **Not implemented:** no supported UX7 operation; do not infer it from a proposed milestone or historical roadmap.

## Recommended first operator checks

```sh
# On the appliance console, after boot and authorization:
aegis status --state-dir /var/lib/aegis/controller
sudo aegis cli --execute '/system/resource print'
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/ip/route print'
sudo aegis cli --execute '/system/health print'
```

If a command fails, read the error and verify that the service is running and `/run/aegis-control/control.sock` is available. Do not bypass the authenticated control plane with unreviewed shell writes.

---

**UX7 implementation references:** `README-M38-UX7.md`, `README-M38-UX6.md`, `src/main.rs`, `src/router_cli.rs`, `src/server.rs`.
