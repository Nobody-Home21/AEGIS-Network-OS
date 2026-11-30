#!/bin/sh
# Read-only product observation after authenticated console access. Scratch
# snapshots stay in the disposable diagnostic directory, never product state.
set -eu
umask 077
bb=/run/verify/busybox
log=/run/verify/log
mode=${1:-}
frame=${2:-}
case "$frame" in ''|*[!0-9a-f]*) exit 2;; esac
[ "${#frame}" = 8 ] || exit 2
printf '\033[2J\033[HAEGIS_DIAG_BEGIN_%s\n' "$frame"
case "$mode" in
  progress)
    "$bb" tail -c 768 "$log" 2>/dev/null | "$bb" base64 -w 64
    ;;
  capture)
    "$bb" tail -c 4096 "$log" > /run/verify/diagnostic-tail
    "$bb" base64 -w 64 /run/verify/diagnostic-tail > /run/verify/diagnostic-tail.b64
    bytes=$("$bb" wc -c < /run/verify/diagnostic-tail)
    total=$("$bb" wc -c < "$log")
    lines=$("$bb" wc -l < /run/verify/diagnostic-tail.b64)
    pages=$(((lines+15)/16))
    digest=$("$bb" sha256sum /run/verify/diagnostic-tail | "$bb" cut -d ' ' -f 1)
    result=null
    if [ -s /run/verify/status ]; then
        observed=$("$bb" cat /run/verify/status)
        case "$observed" in ''|*[!0-9]*) ;; *) [ "$observed" -gt 255 ] || result=$observed;; esac
    fi
    printf '{"tail_bytes":%s,"log_bytes":%s,"pages":%s,"tail_sha256":"%s","inner_exit_status":%s}\n' "$bytes" "$total" "$pages" "$digest" "$result" | "$bb" base64 -w 64
    ;;
  page)
    page=${3:-}
    case "$page" in 1|2|3|4|5|6) ;; *) exit 2;; esac
    first=$(((page-1)*16+1))
    last=$((page*16))
    "$bb" sed -n "${first},${last}p" /run/verify/diagnostic-tail.b64
    ;;
  processes)
    # Command names only: never print arbitrary argv or environment secrets.
    "$bb" ps -o pid,ppid,stat,comm | "$bb" tail -c 768 | "$bb" base64 -w 64
    ;;
  *) exit 2 ;;
esac
printf 'AEGIS_DIAG_END_%s\n' "$frame"
