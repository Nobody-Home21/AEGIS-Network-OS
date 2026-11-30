# Supervisor failure-diagnostic wrapper review

The corrected R5 wrapper passes 60 independent inert controls on both the host tools and the exact appliance BusyBox, plus shell syntax checks. The complete metadata and log functions were exercised; the native appliance test was not run by this review.

The original review found BusyBox NUL truncation and a missed contiguous `PrivateKey` label. Both synthetic failures are preserved under `attempt1/`. The correction supplies one bounded byte stream to each parser, normalizes NUL to a rejected control byte, and recognizes that explicit private-key label. No real credential was read or exported by these controls.

The wrapper preserves the original guards, environment, executable, arguments and native assertions. A successful native test performs no added RPC or diagnostic collection. Four bounded PID-file reads precede the test. On failure, whitelisted public metadata and filtered bounded logs are captured, while diagnostic errors retain the original native exit status. The audit projection checks shape and public fields; it does not verify the cryptographic audit chain.

All 46 bound production inputs, the optimized controller and native fixture bytes remain unchanged. The image10 supervisor run1 remains an authenticated failure with an unresolved connection reset. This review does not establish the retry or any new native pass.
