#!/usr/bin/env python3
"""External, API-only family lifecycle supplement for one disposable guest.

The caller owns the existing authenticated core guest and supplies its API and
bounded VGA observer. This module never starts a guest, alters host networking,
edits a product configuration file, or sends a DHCP/RA packet.
"""
import base64
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time


PREFIX = "fd7a:ae61:11::1/64"
SOURCE_ROLES = ("dns_service", "system_dns", "dhcpv4", "dhcpv6",
                "router_advertisements", "dhcpv4_relay", "dhcpv6_relay")
ROLE_FIELDS = ("enabled", "configured", "eligible", "running", "listening",
               "state", "detail", "pid", "configured_interfaces",
               "eligible_interfaces", "interfaces", "process_state",
               "process_listener_present", "unexpected_listener")
MAX_RECEIPT_BYTES = 192 * 1024
MAX_BODY_SECONDS = 1500
MAX_CLEANUP_SECONDS = 1000
NATIVE_PATH = "/usr/sbin/dnsmasq"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def configuration(value):
    result = copy.deepcopy(value)
    result.pop("revision", None)
    return result


def service_configuration(value):
    return {name: copy.deepcopy(value[name]) for name in
            ("dns", "dhcp", "dhcp_reservations", "dhcpv4_enabled")}


def row_expectations(interface, dns_interfaces, *, v4, v6, ra, row_enabled,
                     v4_configured=True, v6_configured=True, relay_configured=True):
    """Explicit logical intent; no native result is manufactured here."""
    def row(enabled, configured_interfaces, eligible_interfaces, *, advert=False):
        configured = bool(configured_interfaces)
        eligible = bool(eligible_interfaces)
        running = enabled and configured and eligible
        state = ("disabled" if not enabled else "not_configured" if not configured
                 else "no_enabled_interfaces" if not eligible else "running")
        return {"enabled": enabled, "configured": configured, "eligible": eligible,
                "running": running, "listening": None if advert else running,
                "state": state, "configured_interfaces": configured_interfaces,
                "eligible_interfaces": eligible_interfaces,
                "interfaces": eligible_interfaces, "unexpected_listener": False}
    retained = [interface] if v6_configured else []
    eligible = [interface] if row_enabled and v6_configured else []
    relay = [interface] if relay_configured else []
    v4_interfaces = [interface] if v4_configured else []
    return {
        "dns_service": row(True, dns_interfaces, dns_interfaces),
        "system_dns": row(True, ["lo"], ["lo"]),
        "dhcpv4": row(v4, v4_interfaces, v4_interfaces),
        "dhcpv6": row(v6, retained, eligible),
        "router_advertisements": row(ra, retained, eligible, advert=True),
        "dhcpv4_relay": row(False, relay, []),
        "dhcpv6_relay": row(False, relay, []),
    }


def validate_rows(view, expected, *, ipv6_engine):
    for name, fields in expected.items():
        actual = view.get(name)
        if not isinstance(actual, dict):
            raise RuntimeError("Missing managed service row: " + name)
        for key, value in fields.items():
            if key not in actual or type(actual[key]) is not type(value) or actual[key] != value:
                raise RuntimeError("Managed service observation differs: " + name + "." + key)
        if not isinstance(actual.get("detail"), str) or not 1 <= len(actual["detail"]) <= 512:
            raise RuntimeError("Managed service row has no bounded observation detail: " + name)
        engine = "running" if name in ("dns_service", "system_dns", "dhcpv4", "dhcpv4_relay") or ipv6_engine else "stopped"
        if actual.get("process_state") != engine:
            raise RuntimeError("Unexpected underlying process state: " + name)
    if view["system_dns"].get("mode") != "shared":
        raise RuntimeError("Core family fixture requires the shared system resolver")
    core_pid = view["dns_service"].get("pid")
    ipv6_pid = view["dhcpv6"].get("pid")
    if type(core_pid) is not int or not 1 < core_pid < 2**31:
        raise RuntimeError("Core service has no bounded live PID")
    if ipv6_engine:
        if type(ipv6_pid) is not int or not 1 < ipv6_pid < 2**31 or core_pid == ipv6_pid:
            raise RuntimeError("Separate IPv6 service has no distinct bounded live PID")
    elif ipv6_pid is not None:
        raise RuntimeError("Inactive IPv6 service still exposes a live PID")
    for name in ("dns_service", "system_dns", "dhcpv4", "dhcpv4_relay"):
        if view[name].get("pid") != core_pid:
            raise RuntimeError("Core role PID attribution differs: " + name)
    for name in ("dhcpv6", "router_advertisements", "dhcpv6_relay"):
        if view[name].get("pid") != ipv6_pid:
            raise RuntimeError("IPv6 role PID attribution differs: " + name)
    for name in ("dhcpv4", "dhcpv4_relay"):
        if view[name].get("process_listener_present") is not expected["dhcpv4"]["running"]:
            raise RuntimeError("IPv4 family listener attribution differs")
    for name in ("dhcpv6", "dhcpv6_relay"):
        if view[name].get("process_listener_present") is not expected["dhcpv6"]["running"]:
            raise RuntimeError("IPv6 family listener attribution differs")
    if view["router_advertisements"].get("process_listener_present", "missing") is not None:
        raise RuntimeError("RA must not be represented as a UDP/TCP listener")
    if view["dhcpv6"].get("prefix_delegation_server") is not False:
        raise RuntimeError("Address server must not claim downstream prefix delegation")
    if view["dhcpv6"].get("dynamic_dns_lease_name_sharing") is not False:
        raise RuntimeError("Independent IPv6 leases must not claim automatic DNS sharing")


def process_commands(name, pid):
    if name not in ("dnsmasq", "dhcpv6") or type(pid) is not int or not 1 < pid < 2**31:
        raise ValueError("A fixed engine name and bounded positive PID are required")
    path = f"/proc/{pid}"
    pidfile = f"/run/aegis/{name}.pid"
    first = (
        "printf 'pidfile='; head -c 64 " + pidfile + "; printf ';exe='; readlink " + path + "/exe; "
        "printf ';uid='; awk '$1==\"Uid:\"{printf \"%s,%s,%s,%s\",$2,$3,$4,$5}' " + path + "/status; "
        "printf ';birth='; awk '$2==\"(dnsmasq)\" && NF>=22{printf \"%s,%s,%s\",$1,$3,$22}' " + path + "/stat; "
        "printf ';argv='; head -c 1025 " + path + "/cmdline | /run/m04-media/busybox base64; printf ';'"
    )
    second = (
        "printf 'pidfile='; head -c 64 " + pidfile + "; "
        "printf ';birth='; awk '$2==\"(dnsmasq)\" && NF>=22{printf \"%s,%s,%s\",$1,$3,$22}' " + path + "/stat; "
        "printf ';net='; readlink " + path + "/ns/net; printf ';selfnet='; readlink /proc/$$/ns/net; "
        "printf ';binary='; sha256sum " + path + "/exe | cut -d ' ' -f 1; "
        "printf ';config='; sha256sum /run/aegis/" + name + ".conf | cut -d ' ' -f 1; printf ';'"
    )
    if any(not command.isascii() or len(command) > 760 for command in (first, second)):
        raise ValueError("Native identity command exceeds the console bound")
    return first, second


def validate_process(name, pid, first, second, native_sha256):
    if first.get("pidfile") != str(pid) or second.get("pidfile") != str(pid):
        raise RuntimeError("API PID does not match the managed PID record")
    if first.get("exe") != NATIVE_PATH or second.get("binary") != native_sha256:
        raise RuntimeError("Managed process is not the exact packaged dnsmasq executable")
    uid = first.get("uid", "").split(",")
    if len(uid) != 4 or any(not re.fullmatch(r"[0-9]{1,10}", x) for x in uid) or int(uid[1]) != 65534:
        raise RuntimeError("Managed process effective UID is not nobody")
    births = []
    for observed in (first, second):
        parts = observed.get("birth", "").split(",")
        if (len(parts) != 3 or parts[0] != str(pid) or parts[1] not in "RSDI"
                or len(parts[1]) != 1 or not parts[2].isdigit() or int(parts[2]) <= 0):
            raise RuntimeError("Live dnsmasq process birth cannot be established")
        births.append(parts)
    if births[0][2] != births[1][2]:
        raise RuntimeError("Managed process changed during the independent observation")
    if (not re.fullmatch(r"net:\[[0-9]+\]", second.get("net", ""))
            or second["net"] != second.get("selfnet")):
        raise RuntimeError("Managed process is outside the appliance network namespace")
    if not re.fullmatch(r"[0-9a-f]{64}", second.get("config", "")):
        raise RuntimeError("Managed generated configuration could not be hashed")
    try:
        raw = base64.b64decode(first.get("argv", ""), validate=True)
    except (ValueError, TypeError) as error:
        raise RuntimeError("Managed command line encoding is invalid") from error
    if not raw.endswith(b"\0") or len(raw) > 1024:
        raise RuntimeError("Managed command line is incomplete or oversized")
    argv = raw[:-1].split(b"\0")
    expected = [f"--conf-file=/run/aegis/{name}.conf", f"--pid-file=/run/aegis/{name}.pid",
                "--user=nobody", "--group=nogroup",
                "--dhcp-leasefile=/var/lib/aegis/dhcp/" + ("leases" if name == "dnsmasq" else "leases6")]
    if (argv[0] not in (b"dnsmasq", NATIVE_PATH.encode())
            or argv[1:] != [x.encode() for x in expected]):
        raise RuntimeError("Managed command line differs from the fixed S40 contract")
    return {"engine": name, "pid": pid, "start_ticks": int(births[0][2]),
            "effective_uid": int(uid[1]), "uid_fields": [int(x) for x in uid],
            "executable": first["exe"], "executable_sha256": second["binary"],
            "argv": [x.decode("ascii") for x in argv], "namespace": second["net"],
            "config_sha256": second["config"]}


def rollback_observation(pending, owned, require_applied):
    if pending is None:
        if require_applied:
            raise RuntimeError("The explicit rollback transaction is no longer pending")
        return False
    if not isinstance(pending, dict) or owned is None or pending.get("id") != owned:
        raise RuntimeError("Refusing rollback of an unowned transaction")
    if require_applied and pending.get("phase") != "applied":
        raise RuntimeError("Explicit rollback requires the owned transaction still applied")
    return True


def run(*, api, frame, wait_for, startup_budget, bind_applied_transaction,
        output, controller_sha256, launcher_sha256, native_sha256,
        source_bindings):
    output = Path(output)
    result_path = output / "managed-family-results.json"
    if result_path.exists():
        raise RuntimeError("Fresh managed-family evidence is required")
    started = time.monotonic()
    deadline = started + MAX_BODY_SECONDS
    report = {"schema_version": 1, "result": "RUNNING", "completed": False, "scope":
              "Actual S40 family lifecycle, exact managed identities and API observations in the existing disposable guest",
              "source_bindings": source_bindings, "controller_sha256": controller_sha256,
              "launcher_sha256": launcher_sha256, "native_dnsmasq_sha256": native_sha256,
              "checks": [], "stages": [], "transactions": [], "rollbacks": [], "restore": "NOT_STARTED",
              "limits": ["No DHCP/RA wire exchange is asserted by this supplement",
                         "Shared S40 restart may interrupt both families; cross-transaction PID continuity is not required",
                         "No cold boot, installed persistence, fault-injected recovery or deadline-expiry claim"],
              "private_runtime_bank_written": False, "host_networking_changed": False,
              "body_budget_seconds": MAX_BODY_SECONDS, "cleanup_budget_seconds": MAX_CLEANUP_SECONDS}
    baseline_network = baseline_services = baseline_advanced = None
    owned_pending = None
    modified = False

    def save():
        data = json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"
        if len(data) > MAX_RECEIPT_BYTES:
            raise RuntimeError("Managed-family public receipt exceeds its bound")
        result_path.write_bytes(data)

    def check(ok, label):
        report["checks"].append({"test": label, "result": "PASS" if ok else "FAIL"})
        save()
        print("FAMILY " + ("PASS: " if ok else "FAIL: ") + label, flush=True)
        if not ok:
            raise RuntimeError(label)

    def wait(callback, label, maximum=310):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Managed-family overall stage budget expired")
        return wait_for(callback, label, timeout=min(maximum, remaining))

    def get(path):
        return wait(lambda: api(path), "managed family read " + path, 30)

    def applied(expected_id):
        value = api("/api/network")
        pending = value.get("pending") or {}
        return value if pending.get("id") == expected_id and pending.get("phase") == "applied" else None

    def stage(path, payload, label, confirm=True):
        nonlocal owned_pending, modified
        current = get("/api/network")
        if current.get("pending") is not None:
            raise RuntimeError("Refusing to replace another pending network transaction")
        before_time = time.monotonic()
        # A transport failure can occur after acceptance. Treat every attempted
        # mutation as requiring guarded cleanup; never infer no change from a
        # missing response or roll back a transaction whose ID is unknown.
        modified = True
        reply = api(path, "PUT", payload)
        if reply.get("changed") is False:
            if reply.get("commit_id"):
                raise RuntimeError("No-op mutation unexpectedly returned a transaction")
            return None
        commit = reply.get("commit_id")
        if not isinstance(commit, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", commit):
            raise RuntimeError("Managed-family transaction has no bounded identity")
        owned_pending = commit
        if reply.get("audit_recorded") is not True or reply.get("warning"):
            raise RuntimeError("Managed-family mutation has no clean completion audit")
        ready = wait(lambda: applied(commit), label + " ready", startup_budget(reply))
        bind_applied_transaction(reply, ready, before_time, time.monotonic())
        entry = {"label": label, "path": path, "commit_id": commit,
                 "phase": ready["pending"]["phase"], "deadline": ready["pending"]["deadline"],
                 "confirmed": False}
        report["transactions"].append(entry)
        if confirm:
            confirmed = api("/api/network/confirm", "POST", {"id": commit})
            check(confirmed.get("confirmed") is True and confirmed.get("audit_recorded") is True
                  and not confirmed.get("warning"), label + " confirms only after actual readiness")
            entry["confirmed"] = True
            owned_pending = None
        save()
        return commit

    def set_network(value, label):
        current = get("/api/network")
        desired = copy.deepcopy(value)
        desired["revision"] = current["config"]["revision"]
        return stage("/api/network", {"expected_revision": desired["revision"], "config": desired}, label)

    def set_services(value, label):
        current = get("/api/services")
        payload = service_configuration(value)
        payload["expected_revision"] = current["policy_revision"]
        return stage("/api/services", payload, label)

    def set_advanced(value, label, confirm=True):
        current = get("/api/services")
        return stage("/api/advanced", {"expected_revision": current["policy_revision"],
                                      "config": copy.deepcopy(value)}, label, confirm)

    def rollback_owned(label, require_applied=False):
        nonlocal owned_pending
        value = get("/api/network")
        pending = value.get("pending")
        if not rollback_observation(pending, owned_pending, require_applied):
            report["rollbacks"].append({"label": label, "explicit_request": False,
                                        "reason": "No pending transaction during idempotent cleanup"})
            owned_pending = None
            return
        entry = {"label": label, "commit_id": owned_pending, "observed_phase": pending.get("phase"),
                 "explicit_request": False}
        report["rollbacks"].append(entry)
        response = api("/api/network/rollback", "POST", {})
        if (response.get("rollback_requested") is not True
                or response.get("audit_recorded") is not True or response.get("warning")):
            raise RuntimeError("Owned rollback lacks a clean actual request acknowledgement")
        entry["explicit_request"] = True
        save()
        wait(lambda: (row if (row := api("/api/network")).get("pending") is None else None), label)
        owned_pending = None

    def observe(label, *, v4, v6, ra, enabled):
        view = get("/api/services")
        expected = row_expectations(interface, baseline_services["dns"]["listen_interfaces"],
                                    v4=v4, v6=v6, ra=ra, row_enabled=enabled)
        ipv6_engine = enabled and (v6 or ra)
        validate_rows(view, expected, ipv6_engine=ipv6_engine)
        check(True, label + ": exact configured/enabled/eligible/observed roles")
        check(view["dhcp"] == retained_services["dhcp"]
              and view["dhcp_reservations"] == retained_services["dhcp_reservations"],
              label + ": DHCPv4 scopes and reservations remain retained")
        actual_advanced = get("/api/advanced")["configuration"]
        expected_advanced = copy.deepcopy(retained_advanced)
        expected_advanced.update(dhcpv6_enabled=v6, router_advertisements_enabled=ra)
        expected_advanced["ipv6"][0]["enabled"] = enabled
        check(actual_advanced == expected_advanced, label + ": all IPv6 and disabled relay settings remain exact")
        modes = view["dhcpv6"].get("effective_modes")
        mode = {"interface": interface, "configured_mode": "stateful", "configured_enabled": enabled,
                "dhcpv6_mode": "stateful_ia_na" if enabled and v6 else "disabled",
                "ra_mode": ("stateful" if v6 else "slaac") if enabled and ra else "disabled",
                "ra_slaac_fallback": enabled and ra and not v6}
        check(modes == [mode] and view["router_advertisements"].get("effective_modes") == [mode],
              label + ": effective RA allocation and SLAAC fallback are explicit")
        identities = []
        for engine, row in (("dnsmasq", "dns_service"), ("dhcpv6", "dhcpv6")):
            if engine == "dhcpv6" and not ipv6_engine:
                check(view[row].get("pid") is None, label + ": IPv6 instance has no recorded live PID")
                continue
            pid = view[row].get("pid")
            commands = process_commands(engine, pid)
            identities.append(validate_process(engine, pid, frame(commands[0]), frame(commands[1]), native_sha256))
        check(not ipv6_engine or identities[0]["pid"] != identities[1]["pid"],
              label + ": core and IPv6 native process identities are distinct")
        ports = frame("printf 'v4='; awk 'NR>1 && toupper($2)~/:0043$/{n++} END{printf \"%d\",n+0}' /proc/net/udp; "
                      "printf ';v6='; awk 'NR>1 && toupper($2)~/:0223$/{n++} END{printf \"%d\",n+0}' /proc/net/udp6; printf ';'")
        if any(not re.fullmatch(r"[0-9]{1,6}", ports.get(x, "")) for x in ("v4", "v6")):
            raise RuntimeError("Bounded native UDP-port inventory is invalid")
        check((int(ports["v4"]) > 0) is v4 and (int(ports["v6"]) > 0) is (enabled and v6),
              label + ": actual family UDP port presence matches enabled server roles")
        report["stages"].append({"label": label, "roles": {
            name: {key: view[name].get(key) for key in ROLE_FIELDS} for name in SOURCE_ROLES},
            "effective_mode": mode, "native_processes": identities, "udp_port_counts": ports,
            "retained_services_sha256": digest(canonical(service_configuration(view))),
            "retained_advanced_sha256": digest(canonical(actual_advanced))})
        save()

    save()
    try:
        check(get("/api/system/installation")["state"].get("persistent") is False,
              "Supplement uses only the existing diskless disposable appliance")
        before = frame("printf 'controller='; sha256sum /usr/bin/aegis | cut -d ' ' -f 1; "
                       "printf ';launcher='; sha256sum /etc/init.d/S40aegis | cut -d ' ' -f 1; printf ';'")
        check(before == {"controller": controller_sha256, "launcher": launcher_sha256},
              "Actual controller and S40 bytes match the completed image composition")
        network = get("/api/network")
        check(network.get("pending") is None, "No prior network transaction is pending")
        baseline_network = copy.deepcopy(network["config"])
        baseline_services = service_configuration(get("/api/services"))
        baseline_advanced = copy.deepcopy(get("/api/advanced")["configuration"])
        management = baseline_network["management"]["interfaces"]
        candidates = [row for row in baseline_network["interfaces"]
                      if row["id"] in management and row.get("enabled") and row.get("role") == "lan"]
        check(len(candidates) == 1 and candidates[0].get("ipv4_mode") == "static",
              "Existing core gate left one explicit static managed LAN")
        target = candidates[0]
        interface = target["name"]
        check(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface))
              and baseline_services["dns"].get("enabled") is True
              and baseline_services["dns"].get("client_enabled", True) is True
              and interface in baseline_services["dns"]["listen_interfaces"],
              "Family supplement retains the already configured shared DNS service")
        check(not any(baseline_advanced.get(name) for name in
                      ("ipv6", "dhcp_relay", "prefix_delegation", "wireguard", "tunnels", "vrfs"))
              and not any(baseline_advanced[name].get("enabled") for name in ("time", "routing", "ha", "logging"))
              and baseline_advanced.get("dhcpv6_enabled") is False
              and baseline_advanced.get("router_advertisements_enabled") is False,
              "Optional service configuration is empty before scoped family provisioning")
        v4_addresses = [ipaddress.ip_interface(x) for x in target["addresses"]
                        if ipaddress.ip_interface(x).version == 4]
        synthetic_network = ipaddress.ip_interface(PREFIX).network
        existing_ipv6 = [ipaddress.ip_interface(address).network
                         for row in baseline_network["interfaces"] for address in row.get("addresses", [])
                         if ipaddress.ip_interface(address).version == 6]
        check(len(v4_addresses) == 1 and str(v4_addresses[0]) == "192.168.77.10/24"
              and all(not synthetic_network.overlaps(network) for network in existing_ipv6),
              "Synthetic family address has an unambiguous existing IPv4 LAN and no collision")
        desired_network = copy.deepcopy(baseline_network)
        next(row for row in desired_network["interfaces"] if row["id"] == target["id"])["addresses"].append(PREFIX)
        set_network(desired_network, "Add synthetic IPv6 LAN address")
        current = get("/api/services")
        address = str(v4_addresses[0].ip)
        base = int(v4_addresses[0].network.network_address)
        current.update(dhcpv4_enabled=True, dhcp=[{
            "interface": interface, "start": str(ipaddress.IPv4Address(base + 160)),
            "end": str(ipaddress.IPv4Address(base + 180)), "lease_seconds": 7200,
            "gateway": address, "dns_servers": [address]}], dhcp_reservations=[])
        set_services(current, "Enable retained DHCPv4 fixture scope")
        retained_services = service_configuration(get("/api/services"))
        candidate_advanced = copy.deepcopy(baseline_advanced)
        candidate_advanced.update(dhcpv6_enabled=True, router_advertisements_enabled=True,
            ipv6=[{"interface": interface, "mode": "stateful", "lease_seconds": 7200,
                   "ra_interval": 30, "router_lifetime": 1800,
                   "dns_servers": [str(ipaddress.ip_interface(PREFIX).ip)], "enabled": False}],
            dhcp_relay=[{"interface": interface, "local_address": address,
                         "servers": ["192.0.2.53"], "server_interface": "wan0", "enabled": False},
                        {"interface": interface, "local_address": str(ipaddress.ip_interface(PREFIX).ip),
                         "servers": ["2001:db8::53"], "server_interface": "wan0", "enabled": False}])
        set_advanced(candidate_advanced, "Save disabled IPv6 and relay interface rows")
        retained_advanced = copy.deepcopy(get("/api/advanced")["configuration"])
        observe("retained_disabled_rows", v4=True, v6=True, ra=True, enabled=False)
        candidate_advanced["ipv6"][0]["enabled"] = True
        set_advanced(candidate_advanced, "Enable configured IPv6 row")
        observe("both_families_enabled", v4=True, v6=True, ra=True, enabled=True)
        current = get("/api/services"); current["dhcpv4_enabled"] = False
        set_services(current, "Disable DHCPv4 without deleting its scope")
        observe("dhcpv4_disabled_ipv6_enabled", v4=False, v6=True, ra=True, enabled=True)
        current = get("/api/services"); current["dhcpv4_enabled"] = True
        set_services(current, "Re-enable retained DHCPv4 scope")
        candidate_advanced.update(dhcpv6_enabled=False, router_advertisements_enabled=False)
        set_advanced(candidate_advanced, "Disable DHCPv6 and RA retaining the row")
        observe("ipv6_family_disabled_ipv4_enabled", v4=True, v6=False, ra=False, enabled=True)
        candidate_advanced.update(dhcpv6_enabled=True, router_advertisements_enabled=False)
        set_advanced(candidate_advanced, "Run DHCPv6 independently of RA")
        observe("dhcpv6_without_ra", v4=True, v6=True, ra=False, enabled=True)
        candidate_advanced.update(dhcpv6_enabled=False, router_advertisements_enabled=True)
        set_advanced(candidate_advanced, "Run RA independently of DHCPv6")
        observe("ra_only_without_udp547", v4=True, v6=False, ra=True, enabled=True)
        candidate_advanced.update(dhcpv6_enabled=True, router_advertisements_enabled=True)
        set_advanced(candidate_advanced, "Re-enable retained IPv6 services")
        observe("retained_families_reenabled", v4=True, v6=True, ra=True, enabled=True)
        candidate_advanced.update(dhcpv6_enabled=False, router_advertisements_enabled=False)
        commit = set_advanced(candidate_advanced, "Unconfirmed IPv6 withdrawal", confirm=False)
        check(commit is not None, "Withdrawal has a real unconfirmed transaction")
        observe("unconfirmed_ipv6_withdrawal", v4=True, v6=False, ra=False, enabled=True)
        rollback_owned("Restore exact pre-withdrawal configuration", require_applied=True)
        observe("guarded_rollback_restores_ipv6", v4=True, v6=True, ra=True, enabled=True)
        report["result"] = "PASS"
    except Exception as error:
        report.update(result="FAIL", failure=str(error)[:600])
    finally:
        deadline = time.monotonic() + MAX_CLEANUP_SECONDS
        if modified and all(x is not None for x in (baseline_network, baseline_services, baseline_advanced)):
            try:
                rollback_owned("Cleanup owned pending transaction")
                set_advanced(baseline_advanced, "Restore original Advanced configuration")
                set_services(baseline_services, "Restore original DNS and DHCPv4 configuration")
                set_network(baseline_network, "Restore original network topology and addresses")
                actual_network = get("/api/network")
                actual_services = get("/api/services")
                actual_advanced = get("/api/advanced")["configuration"]
                check(actual_network.get("pending") is None
                      and configuration(actual_network["config"]) == configuration(baseline_network)
                      and service_configuration(actual_services) == baseline_services
                      and actual_advanced == baseline_advanced,
                      "Guarded API cleanup restores all original public configuration values")
                check(actual_services["dns_service"].get("running") is True
                      and actual_services["system_dns"].get("running") is True
                      and actual_services["dhcpv6"].get("process_state") == "stopped"
                      and actual_services["router_advertisements"].get("running") is False,
                      "Original shared DNS is observed healthy and temporary IPv6 instance is absent")
                report["restore"] = "PASS"
            except Exception as error:
                report.update(result="FAIL", restore="FAIL", restore_failure=str(error)[:600])
        elif not modified:
            report["restore"] = "NOT_NEEDED"
        else:
            report.update(result="FAIL", restore="REFUSED_INCOMPLETE_BASELINE")
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        report["passed_checks"] = sum(row["result"] == "PASS" for row in report["checks"])
        report["completed"] = True
        save()
    if report["result"] != "PASS":
        raise RuntimeError("Managed-family lifecycle failed; see managed-family-results.json")
    return {"result": "PASS", "report": result_path.name, "sha256": digest(result_path.read_bytes()),
            "passed_checks": report["passed_checks"], "stages": len(report["stages"]),
            "wire_exchange_qualified": False}
