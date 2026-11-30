# NIC offload, traffic measurement and performance tuning

## Supported workflow

AEGIS provides a bounded NIC hardware-offload inspection and controlled change mechanism, separate from general interface configuration. It probes the actual driver prerequisites and returns availability/verification results. Unsupported or unsafe combinations are rejected; the UI does not pretend an option exists on every NIC.

### GUI

1. **Network > Interfaces**, choose **Hardware offload** on the physical NIC.
2. Review observed driver features, dependencies and requested changes.
3. Apply one controlled change at a time and inspect native readback.
4. Retest connectivity and throughput with realistic forwarding, IPS and QoS policies enabled.

### API

- `POST /api/network/offloads/inspect` with typed interface selection (`interface_id`).
- `POST /api/network/offloads/apply` with the full typed change request. Inspect the exact schema in `src/offload.rs` and use the GUI to avoid guessing option names.

### CLI / diagnostics

```sh
sudo aegis cli --execute '/interface/ethernet print'
ip -s link show             # read-only kernel counters, if available
IFACE=ACTUAL_ETHERNET_INTERFACE_NAME  # replace after listing your NICs
ethtool -k "$IFACE"          # read-only feature inventory, if installed
```

The RouterOS-style CLI has no generic `/interface ethernet offload set` operation. `ethtool -K` at a shell may change live features but **is not AEGIS's persistent validated mutation path**.

## Testing guidance

Measure baseline and modified conditions using the same MTU, packet sizes, number of flows, routing policy, IPS mode and CPU topology. A single synthetic throughput number does not demonstrate packet-loss-free operation. Check drops, reset counters, driver readback, latency under load and behavior after reboot/reconciliation.

Traffic charts on Dashboard are observations; missing measurements are not zero. The selected interface is stored in browser localStorage and should survive a login/logout cycle in the same browser profile.

---

**UX7 implementation references:** `src/offload.rs`, `src/network.rs`, `web/app.js`, `docs/M28-RELEASE.md`.
