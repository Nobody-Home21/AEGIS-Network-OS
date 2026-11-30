# AEGIS 0.6 — Live, evidence-grounded service flow (milestone 21)

**Status:** Source and UI implementation, host regression and disposable-controller browser integration verified. **Not an appliance or native packet-path release qualification.** Source18's Rust/controller/UTM qualification remains pending from checkpoint20.

## User contract

The authenticated console contains **Services → Live service flow**. It displays an enabled-service topology derived entirely from authenticated AEGIS APIs and the currently configured policy. An optional service that is disabled or removed is not rendered. Once enabled or added, its graph node and documented relationships are created on the next refresh. Separate DHCPv4, DHCPv6, router advertisements and both relay families are independent. Mandatory management API and firewall-policy foundations are represented as core functions rather than pretending that a separately toggleable service exists.

**Stopping versus disabling:** If an enabled process is stopped, fails, loses ownership or has a missing listener, it remains present with a degraded or unverified state; its edge cannot claim a measured operational connection. Hiding it would conceal the failure. Administrative disabling removes that node and dependent edges. The graph must not infer that an enabled service is running merely from policy configuration.

The status panel reports enabled nodes, independently observed running nodes, faults/stops, unverified nodes, active running-to-running links, and tracked configuration relationships. Connection relationships are either documented control/service dependencies or separately recorded active AI actions. They **do not** imply measured per-edge traffic. The interface does not animate synthetic packets or invent rates.

## Data sources and refresh

- `/api/snapshot`: current policy, configured services, proposal/AI action state, policy revision.
- `/api/status`: actual environment mode and telemetry availability. **Lab/no enforcement** always shown as such.
- `/api/services`: separately enabled service states, including DHCP families and relay families.
- `/api/extensions`: bounded native UTM/advanced/SSH/process/interface observations, fetched only for the flow view.
- `/api/network` and `/api/dashboard`: observed interface/host counters where available; never estimated from service relationships.
- `/api/detection`: observed sensor state, not inferred sensor health.

The existing authenticated console refreshes every five seconds while the graph is visible, and the **Observe now** button requests a new sample. The graph checks policy revisions when attaching extended observations so old data cannot be passed off as belonging to a new revision. When sampling fails, it indicates stale/unavailable data and does not invent replacements. Refresh is near-real-time polling, **not** server-push, per-packet tracing or a latency guarantee.

## AI representation

An AI inference node is drawn only when a provider is actually configured. Its existence is **not** proof of provider reachability, inference or autonomous security enforcement. An AI-to-firewall relationship is drawn only when the backend already contains a matching active provider-origin action. Suggested, rejected, expired or missing actions are not drawn as active enforcement. The graph never authorizes, applies, or modifies policy on its own.

## Technical integration

- `web/service-flow.js`: standalone, side-effect-free topology model builder + safe SVG renderer, with HTML/SVG escaping and bounded node counts.
- `web/app.js`: authenticated page, user selection, event delegation, revision-aware extended observations, responsive refresh.
- `web/app.css`: responsive graph styling and explicit status visual distinctions.
- `web/index.html`: Services navigation and script registration.
- `src/server.rs`: same-origin, read-only JavaScript asset route. **Needs a freshly compiled controller before deployment**; checkpoint's retained source17 executable does not include this route.

The UI only uses existing API authorization and read endpoints. No new admin writes, synthetic endpoints, or extra service activation have been added.

## Reproducible validation

1. `node --test tests/service-flow.test.cjs`: 26 passed, zero failures (enabled/disabled/removed nodes, re-add, fault visualization, separate DHCP controls, escaping, AI action gating, stale/partial native observations).
2. `python3 tests/service-flow-browser-lab.py`: 18 browser checks passed against a **real disposable AEGIS controller API**; browser requests were proxied because this sandbox's Chromium policy cannot navigate directly to localhost. The HTML/CSS/JS served to Chromium were the exact milestone source assets, while all API responses came from the running source17 lab controller, not fixtures. The test disabled/re-enabled DHCPv4 through the real authenticated API and confirmed graph updates without page reload, retained DNS and independently disabled DHCPv6, configured/removed a provider, and confirmed no AI-to-firewall action edge was invented. No real model inference or packet blocking took place.
3. Captured `/mnt/data/aegis-flow21-service-flow-real-lab.png` from that live lab browser; visibly marked **LAB — NO ENFORCEMENT**. It is an actual UI capture, not a concept rendering.

**Still required:** Compile source18+milestone21 with a supported Rust toolchain, rerun all Rust and four DOM suites, qualify the read-only asset route with same-origin/authorization constraints, build a new image, then run native service enable/disable, stopped-service ownership, traffic/inspection, UTM, BIOS/UEFI, persistence, rollback, AI action, and adverse-network tests. This milestone is not proof that every RouterOS-package feature, every advanced service, or every AI model is functional in a deployed appliance.
