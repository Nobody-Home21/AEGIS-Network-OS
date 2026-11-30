# UX7 limitations, unresolved integrations and nonclaims

The following boundaries are important to maintain correct operational expectations and prioritize future engineering work:

1. **No universal production certification.** UX7 source preflight/browser tests exist, but complete ISO/hardware, cross-compiled Rust and live packet-path qualification must be performed for each release.
2. **CLI is a subset.** Many Web UI features do not have native RouterOS-style CLI setters. The REST API is typed and revisioned; it is not an unrestricted shell.
3. **Failover wizard is weighted.** The "Fail-over" quickstart uses 100:1, not strict zero-use secondary WAN. Established NAT sessions on a lost ISP's public IP are not transparently transferred.
4. **First-time wizard is not a durable enrollment state machine.** It is a page using a browser-local draft; browser refresh/reconnect can lose the in-progress plan.
5. **Single static-WAN wizard routing requires verification.** An entered static WAN address does not guarantee a default route is staged for every scenario.
6. **State migration is generation-bound.** Valid generation-4 configs get typed defaults for new optional fields. Unknown or incompatible earlier state schemas are rejected; general 1-3 migration is not implemented.
7. **ISO preservation does not equal automatic health rollback.** Prior OS slot is retained, but signed-update health gates are a separate mechanism.
8. **No universal filesystem RW promise.** The running appliance uses defined filesystem tooling and root layout. Research priorities for APFS/ReFS/ZFS/Btrfs are not evidence of reliable production writable drivers for all formats.
9. **UTM/AV support is conditional.** Mandatory full-object scanning excludes HTTP object caching; TLS interception depends on client trust, correct certificate validation, signed database readiness and capacity limits.
10. **Provider catalog is not exhaustive.** Model discovery may fail; manual models are supported. Some provider protocols/auth mechanisms are explicitly not implemented. Automatic provider failover is false.
11. **No unsupported shell expansion.** CLI input deliberately rejects pipelines/shell substitution; an AI cannot use this path for general command execution.
12. **Runtime telemetry is authoritative only when observed.** Missing counters and absent model responses are not fabricated as zero or safe.
13. **Physical port constraints apply.** SD-WAN dual-WAN wizard needs three distinct physical NICs, and non-AEGIS routes/offloads require their own readback and compatibility checks.
14. **Browser dependencies apply.** Provider forms require current embedded UX7 assets and JavaScript; outdated cached frontend assets can cause regressions.

This file describes the **source examined for UX7**, not an accusation that every listed limitation is a defect. Changes to implementation require a matching documentation release and new verification evidence.

---

**UX7 implementation references:** `README-M38-UX7.md`, `README-M38-UX6.md`, `web/quickstart.js`, `src/router_cli.rs`, `src/sdwan.rs`, `src/ai.rs`.
