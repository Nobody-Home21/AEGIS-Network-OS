#!/bin/sh
# M35 source checks are intentionally non-destructive and do not activate WANs.
set -eu
cd "$(dirname "$0")/.."
sh scripts/m34-sanity.sh
python3 -B -m unittest discover -s tests/m35 -q
python3 -B -m py_compile scripts/aegis-m32-ai-engine.py scripts/m34-anchor-gateway.py scripts/m34-anchor-health.py scripts/m35-source-audit.py
# A strict native test remains mandatory before hardware release.
if [ "${1:-}" = '--strict' ]; then
    sh scripts/m34-sanity.sh --strict
fi
