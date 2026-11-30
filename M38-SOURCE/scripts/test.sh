#!/usr/bin/env bash
set -euo pipefail
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project"
cargo fmt --check
cargo test --locked --no-fail-fast
cargo run --locked -- check --config config/example-policy.json
python3 appliance/validation/test-network-announcements.py
python3 appliance/validation/test-arp-observations.py
python3 appliance/validation/test-services-resolver.py
python3 appliance/validation/test-services-readiness.py
python3 appliance/validation/test-squid-support.py
python3 appliance/validation/test-installer-ssh.py
python3 appliance/validation/test-services-namespace.py
python3 appliance/validation/test-services-ipv6-probe.py
python3 appliance/validation/test-core-image.py
if [ "${AEGIS_TEST_DOM:-0}" = 1 ]; then
    node tests/browser-smoke-dom.cjs
    node tests/console-m04-dom.cjs
    node tests/core-m05-dom.cjs
    node tests/security-m06-dom.cjs
fi
echo 'Software checks passed. Appliance and packet checks require the isolated guests and exact-image reports documented in docs/VALIDATION-0.6.md. Frozen 0.5 results remain in docs/VALIDATION-0.5.md.'
