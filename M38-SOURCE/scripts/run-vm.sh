#!/usr/bin/env bash
set -euo pipefail
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
images=${1:-"$project/output/buildroot/build/images"}
iso="$images/aegis-x86_64.iso"
[ -f "$iso" ] || { echo "Missing $iso; complete the source appliance build first." >&2; exit 1; }
# Use the same unattended installer and persistent A/B boot path as the
# engineering ISO. No direct-kernel shortcut bypasses installed boot selection.
exec "$project/scripts/run-validation-vm.sh" "$iso" "${2:-$project/output/aegis-source-disk.raw}"
