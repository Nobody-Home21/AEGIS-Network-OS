# UTM Web protection: proxy, TLS, ClamAV, ICAP and caching

## Components and boundaries

**Firewall > Web protection** manages an explicit Squid proxy, optional TLS interception, a local ICAP full-object inspection broker, ClamAV scanning, optional database updates, Redis verdict metadata and a separate HTTP object cache mode. The source intentionally forbids enabling mandatory full-object antivirus scanning and HTTP object caching at the same time because cache hits would bypass the mandatory pre-cache reinspection point.

### Recommended rollout

1. Configure a dedicated proxy listener on a managed LAN IP and port (default `3128`) and explicit permitted client subnets. The validator refuses wildcard/multicast listeners and unbounded client networks.
2. With TLS interception **off**, verify normal explicit HTTP/HTTPS CONNECT traffic through Squid and check service ownership.
3. Enable AV only after ClamAV signatures are current, the scanner has initialized and capacity/timeout limits are tested.
4. For TLS interception, generate or import the managed CA, inspect server certificate validation and distribute the CA **only to consented managed clients**. Configure explicit splice domains for sites that cannot be decrypted.
5. Re-test both clean and malicious synthetic full-object downloads and archive edge cases. Avoid testing with live malware on a production LAN.
6. Enable Redis verdict caching only as allowed. Do not combine mandatory scanning with HTTP object caching.
7. Stage/confirm and monitor listener, ICAP health, scanner freshness, source certificate validation, and blocked/allowed flows.

### UTM config fragment

```json
{
  "enabled":true,
  "proxy":{
    "listen_address":"192.168.50.1", "port":3128,
    "allowed_networks":["192.168.50.0/24"],
    "connect_ports":[443],"enforce_proxy":true,
    "tls":{"enabled":false,"splice_domains":[],
      "ca_default_validity_days":365,"upstream_ca_certificates_pem":[]},
    "max_connections_per_client":64
  },
  "cache":{"enabled":false,"memory_mib":64,"disk_mib":512,"max_object_bytes":16777216},
  "redis":{"enabled":false,"memory_mib":32,"verdict_ttl_seconds":300}
}
```

`antivirus` is intentionally omitted above: **this is not a full valid `UtmConfig`**. Preserve the full object from existing policy or GUI and edit the desired fields only. For exact `AntivirusConfig` resource limits, see `src/utm.rs`.

### Native CLI and API

```sh
sudo aegis cli --execute '/security/utm print'
sudo aegis cli --execute '/security/utm set enabled=yes'
sudo aegis cli --execute '/system/policy confirm id=<ID>'
```

`PUT /api/utm` accepts a full typed UTM configuration with expected policy revision; the GUI supplies the appropriate object. The native CLI enable switch does **not** configure the proxy listener, TLS, CA, archive limits or scanner.

### Security caveats

- Installing a TLS-interception root on clients is a security-sensitive trust change and should be approved and scoped.
- A browser/OS that does not trust the interception CA will show certificate failures; do not tell users to disable validation.
- ClamAV signature freshness and a scanner process do not prove all encrypted traffic is inspected.
- HTTP cache mode and mandatory scanning are mutually exclusive in current source; treat validator rejection as a safety control.

---

**UX7 implementation references:** `src/utm.rs`, `src/utm_reload.rs`, `docs/UTM-PROXY.md`, `web/security-ui.js`.
