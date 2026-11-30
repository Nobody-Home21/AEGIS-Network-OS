#!/bin/sh
# Evidence capture on a disposable AEGIS lab appliance. Never injects failures.
# Externally trigger failures one at a time, rerunning this collector.
set -eu
usage(){ echo 'Usage: m33-lab-qualification.sh [--preflight|--capture DIR|--validate-nft FILE]' >&2; exit 2; }
case "${1:---preflight}" in
  --preflight)
    echo 'AEGIS M33 LAB QUALIFICATION PREFLIGHT'
    [ -r /etc/os-release ] && sed -n '1,8p' /etc/os-release
    uname -a
    for bin in rustc cargo ip nft wg conntrack conntrackd keepalived iperf3 ethtool tcpdump; do
      if command -v "$bin" >/dev/null 2>&1; then printf 'AVAILABLE %s: %s\n' "$bin" "$(command -v "$bin")";
      else printf 'BLOCKED   %s: unavailable\n' "$bin"; fi
    done
    echo 'Check that the lab has two REAL independent WANs, a controllable switch, and a remote endpoint.'
    ;;
  --validate-nft)
    [ "$#" -eq 2 ] || usage
    [ -r "$2" ] && command -v nft >/dev/null || { echo 'BLOCKED: nft or file missing'; exit 3; }
    nft -c -f "$2"
    echo 'PASS: native nft parser accepted the generated rules. No rules installed.'
    ;;
  --capture)
    [ "$#" -eq 2 ] || usage
    [ "$(id -u)" -eq 0 ] || { echo 'BLOCKED: root needed to see full kernel state' >&2; exit 3; }
    [ ! -e "$2" ] || { echo 'Destination already exists; refuse overwrite' >&2; exit 2; }
    mkdir -m 0700 -- "$2"
    log=$2
    printf '%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" >"$log/collected-at.txt"
    uname -a >"$log/uname.txt"
    [ -x /usr/bin/aegis ] && /usr/bin/aegis sdwan-ha-ready --state-dir /var/lib/aegis/controller >"$log/ha-ready.txt" 2>&1 || true
    for family in 4 6; do
      ip -j -"$family" rule show >"$log/ip-rule-$family.json" 2>&1 || true
      ip -j -"$family" route show table all >"$log/ip-route-$family.json" 2>&1 || true
    done
    ip -j link show >"$log/ip-link.json" 2>&1 || true
    ip -j address show >"$log/ip-address.json" 2>&1 || true
    [ ! -x /usr/sbin/nft ] || nft -j list ruleset >"$log/nft-ruleset.json" 2>&1 || true
    # Never collect `wg dump`: it contains tunnel private keys.
    if command -v wg >/dev/null 2>&1; then
      wg show all endpoints >"$log/wg-endpoints.txt" 2>&1 || true
      wg show all fwmark >"$log/wg-fwmark.txt" 2>&1 || true
      wg show all latest-handshakes >"$log/wg-handshakes.txt" 2>&1 || true
    fi
    [ ! -x /usr/sbin/ethtool ] || for nic in $(ls /sys/class/net); do
      case "$nic" in *[!a-zA-Z0-9_.-]*) continue;; esac
      ethtool -S "$nic" >"$log/ethtool-$(printf '%s' "$nic" | tr '.:' '__').txt" 2>&1 || true
    done
    echo "Saved confidential lab diagnostics to $log. Never share raw files without secret redaction."
    ;;
  *) usage ;;
esac
