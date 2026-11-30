# Incident triage, containment and recovery playbook

## Initial response

1. Establish whether the alert is real: inspect **Threat intelligence**, **Defense > Evidence**, timestamps, source, destination, packet/flow context and sensor health.
2. Verify whether a firewall/IPS action is *proposed*, *activated*, *expired*, *withdrawn* or only observed. Do not treat an AI explanation as evidence of enforcement.
3. Check protected-target and management exceptions before containment. Excessively broad host or subnet blocks can impair recovery.
4. Record the case ID, policy revision, evidence IDs, sensor rules and operator action before changing state.
5. If warranted, use the authenticated Defense action to activate/withdraw bounded containment, then confirm the actual ruleset/traffic effect.

## Data to capture

```sh
sudo aegis cli --execute '/system/health print'
sudo aegis cli --execute '/ip/firewall print'
sudo aegis cli --execute '/ip/firewall/connection print'
sudo aegis cli --execute '/system/log print'
# Optional engineering collector on authorized appliance console:
aegis status --state-dir /var/lib/aegis/controller
```

Also capture relevant Web UI audit/event IDs, threat timeline, UTM/IPS signature versions, service state and a protected config backup. Do not copy provider credentials or private keys into incident logs.

## Withdrawal and verification

Use the Defense UI's **Withdraw** action for a specific active action. Check that its removal is reflected in the controller and kernel while preexisting administrator ACLs remain in place. In particular, temporary-action expiry must not weaken a previous ACL under lock contention. Do not manually flush all AEGIS-owned nftables tables to remove one action.

## After-action review

Review evidence quality, time sync, blocked versus permitted traffic, operator feedback, false positive scope, DNS/route impact, incident duration, and a qualification replay. Correct the detection policy if needed through a staged confirmed transaction.

---

**UX7 implementation references:** `src/runtime.rs`, `src/autonomy.rs`, `src/detection.rs`, `src/utm.rs`, `src/server.rs`.
