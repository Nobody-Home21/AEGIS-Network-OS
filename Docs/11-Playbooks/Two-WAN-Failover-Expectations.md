# Example: two-WAN failover and its limits

## User-facing wizard meaning

The **Fail-over** profile currently creates a 100:1 weighted SD-WAN path, not a strict 100% primary/0% standby. Therefore it **cannot be promised** as an idle secondary link with no traffic while the primary is healthy. If your business requires a provider that bills by use or a regulatory isolation standby, do not deploy this profile until a strict active/passive mode is explicitly implemented and verified.

### Safe evaluation

1. Build the topology exactly as the load-balancing example, with independent static WANs.
2. Select Fail-over profile; review actual SD-WAN weights rather than relying on the profile's name.
3. Verify probes and NAT rules on both uplinks, confirming each stage.
4. Send a variety of **new** flows and record whether any go to WAN2 during healthy WAN1.
5. Disconnect WAN1; measure detection time and new-flow recovery on WAN2.
6. Restore WAN1; verify policy returns to intended distribution and no lingering stale route denies traffic.

### CLI observations

```sh
sudo aegis cli --execute '/routing/sdwan print'
sudo aegis cli --execute '/system/health print'
```

Do not claim cross-ISP public-IP session survival. Long-lived TCP/UDP sessions NATed to a failed public WAN source may be broken; clients must reconnect. AEGIS includes an optional WireGuard anchored egress design requiring a stable external endpoint and its own qualification. It is not enabled automatically by the failover wizard.

---

**UX7 implementation references:** `web/quickstart.js`, `src/sdwan.rs`, `src/sdwan_dualstack.rs`.
