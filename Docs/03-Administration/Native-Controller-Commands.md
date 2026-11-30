# Native aegis executable: command reference and examples

`aegis` also provides **operational subcommands** outside the RouterOS-style interactive CLI. These are not interchangeable with the slash menus. Discover the exact build's flags with `aegis --help` and `aegis <command> --help`.

## Read-only and offline operations

```sh
aegis status --state-dir /var/lib/aegis/controller
aegis check --config config/example-policy.json
aegis compile --config config/example-policy.json --output /tmp/aegis-policy.nft
aegis compile-dnsmasq --config config/example-policy.json --output /tmp/dnsmasq.conf
aegis compile-dhcpv6 --config config/example-policy.json --output /tmp/dhcpv6.conf
aegis compile-system-dns --config config/example-policy.json --output /tmp/system-dns.conf
aegis export --state-dir .state --output /tmp/policy-export.json
aegis network-plan --state-dir .state
```

`--config` and `--state-dir` are mutually exclusive on compile subcommands. The shipped `config/example-policy.json` is an **offline illustrative legacy policy**, not necessarily your deployed controller's current effective network configuration. Compile does not apply firewall or open interfaces.

## State creation, maintenance and diagnostics

```sh
aegis init --state-dir .state
aegis init --autonomous --state-dir .state
aegis inspect-saved-config --state-dir /var/lib/aegis/controller
aegis installation-compatibility
aegis network-prepare --state-dir /var/lib/aegis/controller
aegis network-pending --state-dir /var/lib/aegis/controller
aegis network-effective --state-dir /var/lib/aegis/controller
aegis network-routes --state-dir /var/lib/aegis/controller
aegis sdwan-routes --state-dir /var/lib/aegis/controller
```

These `network-*`/`sdwan-*` operations are **startup/reconciliation utilities** that can change owned kernel state or read tightly controlled appliance inputs. They are not general ad hoc configuration tools; prefer the authenticated CLI/Web UI while AEGIS is running. Some maintenance commands require the controller to be stopped and service ownership verified.

## Configuration while the service is stopped

```sh
# Stage an already validated full policy for next boot; only with service stopped.
aegis configure --state-dir .state --config /secure/policy.json
# Expire old temporary actions / pending policy in a controlled maintenance context.
aegis expire --state-dir .state
```

Do not use `configure` to defeat the running controller's optimistic concurrency checks. Offline edits are for controlled maintenance after backing up state and stopping writers.

## Provider credentials without a browser

```sh
sudo aegis provider-credentials status
# From a secure terminal, prevent shell history / echo of the value:
sudo -v
read -rsp 'Provider key: ' PROVIDER_KEY; printf '\n'
printf '%s' "$PROVIDER_KEY" | sudo aegis provider-credentials store \
  --reference AEGIS_MODEL_API_KEY --stdin
unset PROVIDER_KEY
sudo aegis provider-credentials status
# To remove the stored reference intentionally:
sudo aegis provider-credentials remove --reference AEGIS_MODEL_API_KEY
```

Store requires a valid uppercase credential reference and inputs through `stdin`; values must **not** appear as command-line arguments, URLs or provider JSON. Removing a reference also suppresses inherited-environment fallback as implemented by the vault.

## Qualification without enforcement

```sh
aegis qualification-corpus --config /secure/policy.json --output /tmp/corpus.json
aegis qualification-replay \
  --config /secure/policy.json \
  --corpus /tmp/corpus.json \
  --observations /tmp/observed.json \
  --output /tmp/qualification-report.json
```

The generated corpus and observations must satisfy the program's typed file schemas. Evaluation does not authorize a live firewall action.

## Runtime-service commands

`aegis actuator`, `aegis web`, `aegis serve`, `aegis ingest-eve`, `aegis network-links`, `aegis restore-*`, `aegis sensor-*`, `aegis probe-worker` and related maintenance subcommands are available but may be restricted, hidden or intended for the appliance supervisor. Inspect `src/main.rs` and service init scripts before using them; do not launch a second actuator on a production machine.

---

**UX7 implementation references:** `src/main.rs`, `src/provider_credentials.rs`, `src/qualification.rs`.
