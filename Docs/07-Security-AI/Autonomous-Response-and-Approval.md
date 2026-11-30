# Autonomous defense: evidence, policy gates and operator decisions

## Modes and principle

AEGIS combines typed local detections, optional AI-provider analysis, protected target policies and bounded actions. The policy `ai.mode` determines observation/enforcement intent and **does not** allow an AI response to execute arbitrary root commands. An automatic proposal is gated by evidence freshness, corroboration, scope, protected destination exclusions, duration and active-action limits.

### Key policy fields

```json
{
  "mode":"observe",
  "allowed_zones":["lan"],
  "protected_networks":["192.168.50.1/32"],
  "max_duration_seconds":900,
  "max_active_actions":128,
  "evidence_max_age_seconds":300,
  "min_severity":7,
  "required_evidence_count":2
}
```

These values are present in the example policy but are not universal recommendations. Use a conservative default in production pilots: observation first, explicit protected networks (management, DNS, gateway, critical infrastructure), limited durations and operator audit review.

### GUI workflow

1. **Threat intelligence**: review behavior/flow indicators and confidence; these may be observations only.
2. **Defense > Evidence**: inspect exact IDS/UTM observation and timestamp.
3. **Defense > Defense queue**: review proposals, containment scope, reason, expiry and whether an action actually activated.
4. **Defense > Learning**: inspect operator feedback and model adaptation records; no automatic self-training of model weights is claimed.
5. **Defense > Qualification**: run synthetic/corpus evaluation without adding live evidence or activating policy.
6. **System > System & policy**: review protective AI mode and limits before authorizing autonomous operation.

### CLI status

```sh
sudo aegis cli --execute '/ai/status print'
sudo aegis cli --execute '/system/health print'
sudo aegis cli --execute '/security/ips print'
```

The native CLI does not implement unrestricted `/ai action add` or root execution by models. GUI/API actions are authenticated, audited and bounded. A successful provider connection test alone never turns on autonomous enforcement.

### Example acceptance tests

- Evidence stale -> reject action; duplicate evidence -> no artificial corroboration.
- Protected management CIDR target -> reject containment.
- Active-action budget exceeded -> no additional action.
- Temporary action expires -> previous ACL must not weaken under lock contention.
- Operator feedback -> recorded without bypassing deterministic activation/withdrawal rules.

---

**UX7 implementation references:** `src/policy.rs`, `src/runtime.rs`, `src/autonomy.rs`, `src/behavior.rs`, `src/ai.rs`.
