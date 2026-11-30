#!/usr/bin/env python3
"""Exercise the actual core network/services guards with read-only shell stubs.

No ip, nft, namespace, or appliance operation is executed on the host. The
captured link inventory comes from the preserved candidate7 PD diagnostic's
pristine child namespace, before any fixture topology was created.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / "appliance/validation/fixtures/kernel06-pristine-links.txt"
CAPTURE_SHA256 = "27decf08c2d35f5de8574e535152c0d249ec1a02db4a4b43e8d461d3794b0059"
SCRIPTS = (
    "appliance/validation/core-m05-network-selftest.sh",
    "appliance/validation/core-m05-services-selftest.sh",
    "appliance/validation/services-m04-selftest.sh",
)
FIELDS = ("links", "up", "addresses4", "addresses6", "routes4", "routes6", "tables")
ALLOWED = {
    "id -u", "cat /etc/aegis/appliance", "readlink /proc/self/ns/net",
    "readlink /proc/1/ns/net", "ip -d -o link show", "ip -o link show up",
    "ip -o -4 address show", "ip -o -6 address show",
    "ip -o -4 route show table all", "ip -o -6 route show table all",
    "nft list tables",
}
STUBS = r'''
set -eu
fail() { echo "REJECT: $*"; exit 1; }
record() { printf '%s\n' "$*" >>"$STUB_DIRECTORY/calls"; }
id() {
    record id "$@"
    [ "$*" = -u ] || return 88
    [ "${FAIL_READ:-}" != uid ] || return 7
    printf '%s\n' "$TEST_UID"
}
cat() {
    record cat "$@"
    [ "$*" = /etc/aegis/appliance ] || return 88
    [ "${FAIL_READ:-}" != marker ] || return 7
    printf '%s\n' "$MARKER"
}
readlink() {
    record readlink "$@"
    case "$*" in
        /proc/self/ns/net) [ "${FAIL_READ:-}" != self ] || return 7; printf '%s\n' "$SELF_NS" ;;
        /proc/1/ns/net) [ "${FAIL_READ:-}" != init ] || return 7; printf '%s\n' "$INIT_NS" ;;
        *) return 88 ;;
    esac
}
ip() {
    record ip "$@"
    case "$*" in
        '-d -o link show') key=links ;;
        '-o link show up') key=up ;;
        '-o -4 address show') key=addresses4 ;;
        '-o -6 address show') key=addresses6 ;;
        '-o -4 route show table all') key=routes4 ;;
        '-o -6 route show table all') key=routes6 ;;
        *) echo 'Unexpected or mutating ip command' >&2; return 89 ;;
    esac
    [ "${FAIL_READ:-}" != "$key" ] || return 7
    command cat "$STUB_DIRECTORY/$key"
}
nft() {
    record nft "$@"
    [ "$*" = 'list tables' ] || return 89
    [ "${FAIL_READ:-}" != tables ] || return 7
    command cat "$STUB_DIRECTORY/tables"
}
'''


def cases(links):
    rows = links.splitlines()
    lo = rows[0] + "\n"
    yield "captured_all_inert_defaults", True, links, {}, {}
    yield "loopback_only", True, lo, {}, {}
    for row in rows[1:]:
        yield "loopback_with_" + row.split()[1], True, lo + row + "\n", {}, {}
    varied = re.sub(r"permaddr [0-9a-f:]+", "permaddr abcd:1234:5678::", links)
    assert varied != links
    yield "generated_permanent_hardware_address_varies", True, varied, {}, {}
    for name, changed in [
        ("empty", ""), ("unparseable", "unparseable\n"),
        ("unknown_device", links.replace("gre0@NONE:", "other@NONE:", 1)),
        ("renamed_loopback", links.replace("lo:", "other:", 1)),
        ("physical_name", links.replace("sit0@NONE:", "eth0:", 1)),
        ("duplicate_lo", links + lo), ("duplicate_tunnel", links + rows[2] + "\n"),
        ("missing_lo", "\n".join(rows[1:]) + "\n"),
        ("duplicate_index", links.replace("2: tunl0", "1: tunl0", 1)),
        ("unknown_extra_field", links.replace("mtu 1480", "mtu 1480 unexpected 1", 1)),
    ]:
        yield name, False, changed, {}, {}
    mutations = [
        ("link/loopback", "link/ether"), ("link/sit", "link/ether"),
        ("link/sit 0.0.0.0", "link/sit 192.0.2.2"),
        ("state DOWN", "state UNKNOWN"),
        ("link/gre 0.0.0.0", "link/ipip 0.0.0.0"), ("<NOARP>", "<NOARP,UP>"),
        ("<LOOPBACK>", "<LOOPBACK,UP>"), ("state DOWN", "state UP"),
        ("mode DEFAULT", "alias foreign mode DEFAULT"),
        ("mode DEFAULT", "master foreign mode DEFAULT"),
        ("mtu 1476", "mtu 1400"), ("qdisc noop", "qdisc htb"),
        ("remote any", "remote 192.0.2.2"), ("local any", "local 192.0.2.1"),
        ("ttl inherit", "ttl 64"), ("ttl 64", "ttl 63"),
        ("hoplimit inherit", "hoplimit 32"), ("encaplimit 0", "encaplimit 4"),
        ("tclass 0x00", "tclass 0x20"), ("flowlabel 0x00000", "flowlabel 0x12345"),
        ("okey 0.0.0.0", "okey 0.0.0.1"), ("erspan_ver 1", "erspan_ver 2"),
        ("ipip any", "ipip ipip"), ("sit ip6ip", "sit ipip"),
        ("promiscuity 0", "promiscuity 1"), ("allmulti 0", "allmulti 1"),
        ("link/tunnel6 ::", "link/tunnel6 2001:db8::1"),
        ("link/ether 00:00:00:00:00:00", "link/ether 02:00:00:00:00:01"),
    ]
    for index, (old, new) in enumerate(mutations):
        assert old in links
        yield f"configured_or_type_mutation_{index}", False, links.replace(old, new, 1), {}, {}
    for key in FIELDS[1:]:
        yield "nonempty_" + key, False, links, {key: "nonempty observed inventory\n"}, {}
    for key in ("uid", "marker", "self", "init") + FIELDS:
        yield "failed_read_" + key, False, links, {}, {"FAIL_READ": key}
    for index, environment in enumerate([
        {"TEST_UID": "1000"}, {"MARKER": "ordinary-host"}, {"SELF_NS": "net:[1]"},
        {"SELF_NS": ""}, {"INIT_NS": ""}, {"SELF_NS": "invalid"},
        {"SELF_NS": "net:[2]\nextra"}, {"INIT_NS": "net:[1]\nextra"},
    ]):
        yield f"identity_refusal_{index}", False, links, {}, environment


def check_guard(source, links):
    text = source.read_text()
    start = text.index("namespace_baseline() {")
    end = text.index("\n}\n", start) + 3
    guard = text[start:end]
    result = []
    for name, accepted, current, fields, extra in cases(links):
        with tempfile.TemporaryDirectory(prefix="aegis-core-guard-") as temporary:
            directory = Path(temporary)
            for field in FIELDS:
                (directory / field).write_text(current if field == "links" else fields.get(field, ""))
            environment = dict(os.environ, STUB_DIRECTORY=temporary, TEST_UID="0",
                               MARKER="AEGIS-DEDICATED-APPLIANCE", SELF_NS="net:[2]",
                               INIT_NS="net:[1]", FAIL_READ="")
            environment.update(extra)
            observed = subprocess.run(["/bin/sh"], input=STUBS + guard + "\nnamespace_baseline\n",
                                      text=True, capture_output=True, env=environment, timeout=5)
            calls = (directory / "calls").read_text().splitlines()
            assert set(calls) <= ALLOWED, (name, calls)
            assert (observed.returncode == 0) == accepted, (name, observed)
            assert ("NATIVE_NAMESPACE_BASELINE" in observed.stdout) == accepted, (name, observed)
            if accepted:
                assert set(calls) == ALLOWED and len(calls) == len(ALLOWED), (name, calls)
            result.append({"case": name, "expected": "accept" if accepted else "reject",
                           "passed": True, "only_allowed_read_commands": True})
    return {"path": str(source.relative_to(ROOT)),
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "cases": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    raw = CAPTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == CAPTURE_SHA256
    results = [check_guard(ROOT / source, raw.decode()) for source in SCRIPTS]
    report = {"schema_version": 1, "result": "PASS",
              "scope": "Host read-only command stubs for actual shell namespace guards; no native traffic qualification",
              "host_network_operations": False, "capture_sha256": CAPTURE_SHA256,
              "capture_source": "candidate7/advanced-pd-run1.guest.log before fixture topology creation",
              "checks": sum(len(r["cases"]) for r in results), "scripts": results}
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "scripts"}, indent=2))


if __name__ == "__main__":
    main()
