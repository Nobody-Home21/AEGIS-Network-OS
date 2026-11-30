#!/bin/sh
set -eu
fixture=$1
pid_value() { printf '%s
' "$1" >>"$CASE_PIDS"; printf '123
'; }
failure_details() { printf 'diagnostics
' >>"$CASE_DIAG"; return "$CASE_DIAG_RESULT"; }

# Numeric file observations only: no additional RPC or service work before the
# original native invocation. These distinguish a replacement peer on failure.
initial_controller=$(pid_value /run/aegis/controller.pid || printf unavailable)
initial_supervisor=$(pid_value /run/aegis/controller-supervisor.pid || printf unavailable)
initial_web=$(pid_value /run/aegis/web.pid || printf unavailable)
initial_ready=$(pid_value /run/aegis/controller-ready || printf unavailable)
if "$fixture/native-utm" guest_utm_product_supervisor_gate --exact --ignored --nocapture --test-threads=1; then
    exit 0
else
    native_result=$?
fi
failure_details || true
exit "$native_result"
