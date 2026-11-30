# Detection rule management

AEGIS 0.2 manages a small, reviewed Suricata ruleset through **Detection rules** in the web console. This is an administrator operation. The model proposal API cannot import rules, change trusted sources, activate a ruleset, or enable inspection.

## Rule lifecycle

1. **Stage:** upload a UTF-8 plain-text `.rules` file, choose a version label, and optionally disable specific SIDs or `classtype` classifications. The original input and effective selection receive separate SHA-256 digests.
2. **Validate:** structural checks reject duplicate or missing SIDs, invalid exceptions, ambiguous rule lines, and executable/file-backed rule extensions. On a live appliance, the installed Suricata binary also tests the complete effective file using the appliance configuration.
3. **Review:** the console shows source, effective signature count, disabled SIDs, classifications, validation mode, and content digest. Staging does not change the installed sensor file.
4. **Activate:** the controller checks the expected revision and candidate identity, verifies stored bytes again, revalidates, journals the prior version, and atomically installs the fixed sensor rule file. It requests a supervised reload.
5. **Observe:** the page distinguishes an installed ruleset from an independently observed running sensor. A reload request alone does not count as active inspection. Current sensor status must identify the selected digest and have a fresh heartbeat.
6. **Restore:** the previous managed version can be selected again. It is integrity-checked and revalidated before installation. A pending interrupted installation restores its previous file during recovery.

An existing operator rule file is preserved before the first managed activation. It is revalidated before a later rollback. Four managed versions are retained; the installed, previous, and candidate versions are protected from ordinary pruning. Rule content and history are stored privately below `controller/detection`, and the installed source is `controller/sensor/local.rules`.

## Inspection policy

Installing rules and enabling inspection are separate operations. The **Enable inspection** control stages an audited service-policy change through the existing network transaction. On a live appliance, services restart; reconnect and confirm connectivity in **Network services** before the existing 120-second deadline. The global confirmation banner is also visible in other workspaces.

The previous policy is retained for rollback. A missing, drifted, or invalid ruleset cannot enable the sensor. Sensor outages follow the explicit NFQUEUE fail-closed or bypass policy; rule management does not silently change that choice.

## Trusted sources

The built-in `manual` source represents authenticated administrator uploads and cannot be replaced by a URL. Additional sources have an explicit ID, exact HTTPS URL, enabled state, optional public CA certificate, and explicit permission for private addresses.

A source download requires an independently obtained expected SHA-256 digest. Downloads:

- Use HTTPS certificate validation, including a supplied public PEM CA when configured.
- Reject credentials, query parameters, and fragments in the configured URL.
- Disable redirects and implicit proxy environment settings.
- Resolve the host once, validate every address, and pin that bounded address set for the connection.
- Reject loopback, link-local/metadata, multicast, unspecified, and reserved local addresses.
- Require explicit permission for private-network source addresses.
- Enforce connection, overall duration, and streamed byte limits.
- Reject archives and non-UTF-8 content; only reviewed plain-text rules are accepted.
- Require the exact expected content digest before staging.

HTTPS plus an expected digest is not a detached publisher signature. The administrator must obtain source and digest information through their reviewed distribution process. A ruleset cannot enroll or enable its own source.

Suricata's official `suricata-update` tool can prepare and select feeds on a management workstation. Import a reviewed subset that fits the appliance budget; the appliance performs its own target-engine validation. This release does not bundle Python or a whole general-purpose feed updater into the router, and does not enable an unreviewed public feed by default.

## Resource limits and authority

| Boundary | Limit |
| --- | ---: |
| Rule input and effective content | 1 MiB each |
| Signatures | 10,000 unique nonzero 32-bit SIDs |
| Single rule line | 16 KiB |
| Retained versions | 4 |
| Trusted sources | 8, including manual upload |
| Source CA | 32 KiB public PEM per source |
| Source DNS lookup | 5 seconds; at most 32 addresses |
| Source connection / complete download | 5 / 30 seconds |
| Native validation CPU / wall time | 15 / 20 seconds |
| Native validation address space | 768 MiB |
| Native validation output file | 256 KiB |

Native validation runs as UID/GID **65533** with supplementary groups removed and `NoNewPrivs` set. It receives a copy of the candidate in a dedicated temporary directory, a fixed command/configuration, no caller environment, and bounded output. It cannot traverse private controller state. Rule-controlled `lua*`, `dataset`, and `datarep` options are rejected before calling the sensor. The target engine remains the syntax authority for the permitted rule subset.

The engineering validation image pins **Suricata 7.0.10**; the source-built image uses **Suricata 8.0.7**. Both include NFQUEUE and libcap-ng support. The live sensor uses the separate `aegis-sensor` account, UID/GID **65530**. Its root-owned runtime and log directories permit only the required group access. This reduces access to controller credentials and root-owned files, but it is **not a network-authority sandbox**: both final images' native guest checks observed `CAP_NET_ADMIN` and `CAP_SYS_NICE` in the sensor's effective/permitted sets after changing identity, with bitmask `0x801000`. These are separate observations under the two actual engine versions. A compromised sensor with `CAP_NET_ADMIN` could still alter firewall/network state in its network namespace. Moving packet inspection into a separate network namespace or a more restrictive process design remains a further hardening milestone.

Both final images also passed native rule validation, sensor reload, rollback, and packet enforcement checks. The source image's static public classification, reference, and threshold templates are root-owned mode 0644 so the isolated UID 65533 validator can read them. Private controller state remains inaccessible. See the [final validation report](VALIDATION.md) for artifact hashes and the distinct runtime evidence.

Each rule must occupy one complete line. Continuation/include directives and arbitrary referenced files are deliberately outside the managed format. A subset exceeding the configured budgets fails with an explicit error; it is never silently truncated.

The root control service records authenticated operations in the normal audit. The detection store also keeps its own serialized, bounded change audit. Revision checks reject stale UI writes. Neither local hashes nor the local audit constitute independent protection against an attacker who already controls the appliance's root storage.

## Lab and deployment evidence

Lab mode exercises storage, validation structure, exceptions, versioning, activation, and rollback in the selected temporary state directory. It does not run a sensor or modify a host firewall. Its validation marker is `structural_lab_only` and its status never claims live inspection.

`tests/detection_rules.rs` exercises candidate isolation, stale revisions, integrity failures, symlinks, unsafe extensions, scoped SID/classification exceptions, failed validation, bounded history, existing-file preservation, interrupted activation recovery, source provenance, and audit failure. `tests/browser-smoke-dom.cjs` exercises the served UI with the actual lab API. VM results are required for native validator privilege and real sensor reload/enforcement claims; see the current release's validation report.

## Primary references

- [Suricata rule management](https://docs.suricata.io/en/suricata-7.0.10/rule-management/suricata-update.html)
- [Suricata command-line options](https://docs.suricata.io/en/suricata-7.0.10/command-line-options.html)
- [Suricata EVE output](https://docs.suricata.io/en/suricata-7.0.10/output/eve/eve-json-output.html)
- [Suricata 7.0.10 capability implementation](https://github.com/OISF/suricata/blob/suricata-7.0.10/src/util-privs.c)
