# Service status and live service dependency flow

## Purpose

**Services > Service status** summarizes configured and observed service state. **Services > Live service flow** shows a dependency graph of active/enabled AEGIS services, health and interconnections. A service can be configured yet stopped or unverified. The graph deliberately omits synthetic throughput and fictitious AI enforcement links.

### GUI workflow

1. Open **Services > Service status** after a major config change.
2. Compare `configured`, `enabled`, `eligible`, observed `running` and error fields. Investigate a stopped but enabled service.
3. Open **Services > Live service flow** and inspect dependency edges for DNS/DHCP, UTM/ICAP, IPS, route and other services.
4. Click Refresh or wait for observed telemetry; check whether a disconnected source is a stale observation rather than disabled configuration.

### CLI observation

```sh
sudo aegis cli --execute '/system/service print'
sudo aegis cli --execute '/system/health print'
```

The native CLI's `/system/service` branch is read-only. Service switches are configured through their specific GUI editors or typed API calls. For example, `PUT /api/services` changes DNS/DHCPv4 and `PUT /api/advanced` changes optional operational services.

### Troubleshooting indicators

- `unavailable`: no trustworthy observation; not a successful zero count.
- `stopped` for enabled service: inspect failure, port conflicts, certificates or native validation.
- Unexpected port listener: do not present it as an AEGIS-managed successful service.
- `lab`: configuration validated but live daemon not necessarily started.
- Source disconnected: check actuator/frontend health, service journal and session expiry.

---

**UX7 implementation references:** `src/services.rs`, `src/advanced.rs`, `web/service-flow.js`, `docs/LIVE-SERVICE-FLOW-0.6.md`.
