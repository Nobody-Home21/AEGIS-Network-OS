# Detection rollback DOM synchronization diagnosis

The original continuation16 DOM gate remains **FAIL**: browser smoke completed 71 assertions, then its source-editor mutation received the correct stale-revision refusal. Console, core-services and security suites passed 53, 43 and 68 assertions respectively. The recorded aggregate is 235 completed PASS assertions and one failed suite; it is not a complete gate pass.

## Cause and exact locations

- `tests/browser-smoke-dom.cjs:254`: the click helper waits one resolved Promise, not completion of the application's asynchronous action handler.
- `tests/browser-smoke-dom.cjs:618–620`: the test clicks rule rollback, polls the installed rules file and reads the detection API. Those observations correctly establish the server-side rollback.
- `tests/browser-smoke-dom.cjs:621`: the purported refresh barrier accepts absence of the activate button. That is already true after the preceding activation and remains true during rollback, so it does not observe completion of UI refresh.
- `web/app.js:31–36` and `:452`: the rollback handler awaits the API and then an eight-read refresh before the UI stores and renders the detection revision.
- `web/app.js:492`: the source editor submits the UI's current detection revision. If the test advances too early it submits the previous revision.
- `src/detection.rs:641–644`: `save_sources` rejects a stale revision under the store lock. This protection is correct and remains unchanged.

The first failure occurs **after** successful rollback file/API polling. It is an existing fixture synchronization race, not evidence that rollback failed or the API accepted stale writes. The UI may still have a pending asynchronous refresh when a second action is initiated; this test must await the rendered result of the first workflow.

## Causal diagnostic

`probe.cjs` executes the existing browser suite from its original module path without changing the repository file. It records relevant request/response revisions and introduces a 250 ms delivery delay for the UI's detection status reads after rollback; the test's independent API observations are not delayed.

With the original predicate, rollback returns revision 6 and the test reads revision 6, but the source form submits revision 5 before the UI receives its status response. The real controller returns 422, `detection revision changed; refresh before saving`.

With only the proposed rendered-revision wait substituted in memory, the UI receives revision 6 before the form opens. The form submits revision 6 and the controller returns revision 7. All 106 browser-smoke assertions then pass, with no JavaScript runtime errors, against the exact same production controller. The failed and successful traces are both preserved. These are diagnostic runs, not replacements for the failed frozen gate.

## Patch and next gate

`APPLY-AFTER-FREEZE16.patch` changes only the test barrier: retain the post-rollback API value and wait until the rendered `Rules revision` equals that value. It introduces no mutation retry, forced UI refresh or product behavior change. The patch has **not** been applied while qualification16 is running. `TRIAGE.json` binds both the unchanged source and the proposed source hash.

After qualification16 completes, apply the patch under the parent-approved new freeze, then run the complete qualification and all four DOM suites again. Preserve the original failed `dom-current` gate.
