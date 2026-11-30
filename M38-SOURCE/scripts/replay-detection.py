#!/usr/bin/env python3
"""Bounded, offline Suricata replay of an explicitly synthetic labeled corpus.

No packets are transmitted, no interface is opened, and no live rules are
installed. Results describe these fixtures only, never real attack coverage.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/detection-replay-fixtures"
RULES = '''alert http any any -> any any (msg:"AEGIS synthetic URI marker"; flow:established,to_server; http.uri; content:"/aegis-replay/marker"; startswith; sid:9901001; rev:1;)
alert http any any -> any any (msg:"AEGIS synthetic header marker"; flow:established,to_server; http.header; content:"X-Aegis-Marker|3a 20|validation-only"; nocase; sid:9901002; rev:1;)
alert dns any any -> any any (msg:"AEGIS synthetic DNS marker"; dns.query; content:"aegis-marker.invalid"; endswith; nocase; sid:9901003; rev:1;)
'''
CONFIG = '''%YAML 1.1
---
# Offline replay only. All signatures are harmless synthetic markers.
runmode: single
max-pending-packets: 64
stats:
  enabled: yes
  interval: 10
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - stats:
            totals: yes
            threads: no
            deltas: no
            null-values: yes
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
security:
  limit-noproc: yes
  lua:
    allow-rules: no
    allow-restricted-functions: no
stream:
  memcap: 16mb
  reassembly:
    memcap: 16mb
    depth: 1mb
app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          personality: IDS
          request-body-limit: 16kb
          response-body-limit: 16kb
    dns:
      tcp:
        enabled: yes
      udp:
        enabled: yes
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bounded_bytes(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise ValueError("Replay input must be a bounded regular file")
        data = source.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("Replay input exceeds its bound")
        return data


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


CLIENT = ipaddress.ip_address("198.18.0.10").packed
SERVER = ipaddress.ip_address("198.18.0.20").packed


def packet(payload, protocol, reverse=False):
    source, destination = (SERVER, CLIENT) if reverse else (CLIENT, SERVER)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0, source, destination)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    macs = bytes.fromhex("020000000010020000000020" if reverse else "020000000020020000000010")
    return macs + b"\x08\x00" + header + payload


def tcp(seq, ack, flags, payload=b"", reverse=False):
    source, destination = (SERVER, CLIENT) if reverse else (CLIENT, SERVER)
    ports = (80, 40000) if reverse else (40000, 80)
    header = struct.pack("!HHIIBBHHH", *ports, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = source + destination + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(header) + len(payload))
    header = header[:16] + struct.pack("!H", checksum(pseudo + header + payload)) + header[18:]
    return packet(header + payload, socket.IPPROTO_TCP, reverse)


def http(uri="/", header="", segmented=False, reordered=False):
    request = (f"GET {uri} HTTP/1.1\r\nHost: aegis-replay.invalid\r\n{header}Connection: close\r\n\r\n").encode()
    frames = [tcp(1000, 0, 2), tcp(8000, 1001, 18, reverse=True), tcp(1001, 8001, 16)]
    if segmented or reordered:
        cut = min(24, len(request) // 2)
        pieces = [tcp(1001, 8001, 24, request[:cut]), tcp(1001 + cut, 8001, 24, request[cut:])]
        frames.extend(reversed(pieces) if reordered else pieces)
    else:
        frames.append(tcp(1001, 8001, 24, request))
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
    frames.extend([tcp(8001, 1001 + len(request), 16, reverse=True),
                   tcp(8001, 1001 + len(request), 24, response, reverse=True),
                   tcp(1001 + len(request), 8001 + len(response), 16),
                   tcp(8001 + len(response), 1001 + len(request), 17, reverse=True),
                   tcp(1001 + len(request), 8002 + len(response), 17),
                   tcp(8002 + len(response), 1002 + len(request), 16, reverse=True)])
    return frames


def dns(name):
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0\0\1\0\1"
    payload = struct.pack("!HHHHHH", 123, 0x0100, 1, 0, 0, 0) + question
    header = struct.pack("!HHHH", 41000, 53, 8 + len(payload), 0)
    pseudo = CLIENT + SERVER + struct.pack("!BBH", 0, socket.IPPROTO_UDP, len(header) + len(payload))
    value = checksum(pseudo + header + payload) or 65535
    return [packet(header[:6] + struct.pack("!H", value) + payload, socket.IPPROTO_UDP)]


def pcap(frames):
    data = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", 1700000000, i * 1000, len(frame), len(frame)) + frame
    return data


def corpus():
    return [
        ("http_benign", http(), []),
        ("http_uri_marker", http("/aegis-replay/marker"), [9901001]),
        ("http_uri_segmented", http("/aegis-replay/marker", segmented=True), [9901001]),
        ("http_uri_out_of_order", http("/aegis-replay/marker", reordered=True), [9901001]),
        ("http_uri_normalized", http("/aegis-replay/%6darker"), [9901001]),
        ("http_uri_near_miss", http("/aegis-replay/markEr"), []),
        ("http_query_near_miss", http("/home?next=/aegis-replay/marker"), []),
        ("http_header_marker", http(header="X-Aegis-Marker: validation-only\r\n"), [9901002]),
        ("http_header_casefold", http(header="x-aegis-marker: validation-only\r\n"), [9901002]),
        ("http_header_near_miss", http(header="X-Aegis-Marker: validation\r\n"), []),
        ("dns_benign", dns("ordinary.invalid"), []),
        ("dns_marker", dns("aegis-marker.invalid"), [9901003]),
        ("dns_casefold", dns("AEGIS-MARKER.INVALID"), [9901003]),
        ("http_two_markers", http("/aegis-replay/marker", "X-Aegis-Marker: validation-only\r\n"), [9901001, 9901002]),
    ]


def generate(destination):
    destination.mkdir(parents=True, exist_ok=True)
    cases = []
    for name, frames, expected in corpus():
        data = pcap(frames)
        (destination / f"{name}.pcap").write_bytes(data)
        cases.append({"id": name, "file": f"{name}.pcap", "sha256": digest(data), "packets": len(frames),
                      "label": "synthetic_marker" if expected else "benign_control", "expected_sids": expected})
    (destination / "synthetic.rules").write_text(RULES)
    (destination / "replay.yaml").write_text(CONFIG)
    manifest = {"schema_version": 1, "corpus_id": "aegis-synthetic-pcap-v1", "synthetic": True,
                "scope": "Harmless offline HTTP/DNS signature and reassembly regression; not real threat coverage",
                "rules_sha256": digest(RULES.encode()), "config_sha256": digest(CONFIG.encode()),
                "signature_ids": [9901001, 9901002, 9901003], "cases": cases}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"generated": len(cases), "directory": str(destination.resolve()), "network_transmission": False}))


def count_packets(data):
    if len(data) < 24 or data[:4] != b"\xd4\xc3\xb2\xa1":
        raise ValueError("Unsupported PCAP format")
    offset, count = 24, 0
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("Truncated PCAP record")
        _, _, length, original = struct.unpack_from("<IIII", data, offset)
        if not 0 < length <= 65535 or length != original or offset + 16 + length > len(data):
            raise ValueError("Invalid PCAP record length")
        offset += 16 + length
        count += 1
    return count


def load_corpus(directory):
    raw = bounded_bytes(directory / "manifest.json", 131072)
    manifest = json.loads(raw)
    if manifest.get("schema_version") != 1 or manifest.get("synthetic") is not True:
        raise ValueError("This harness accepts only an explicitly synthetic version-1 corpus")
    cases = manifest["cases"]
    if not 1 <= len(cases) <= 128 or len({c["id"] for c in cases}) != len(cases):
        raise ValueError("Invalid corpus case count or duplicate identity")
    for name, field in [("synthetic.rules", "rules_sha256"), ("replay.yaml", "config_sha256")]:
        data = bounded_bytes(directory / name, 1024 * 1024)
        if digest(data) != manifest[field]:
            raise ValueError(f"Corpus {name} digest mismatch")
    for case in cases:
        name = case["file"]
        if Path(name).name != name or not name.endswith(".pcap") or not case["id"].replace("_", "").isalnum():
            raise ValueError("Unsafe corpus path or identity")
        path = directory / name
        if path.is_symlink():
            raise ValueError("Corpus PCAP must not be a symlink")
        data = bounded_bytes(path, 1024 * 1024)
        if digest(data) != case["sha256"] or count_packets(data) != case["packets"]:
            raise ValueError("Corpus PCAP hash or packet count mismatch")
        if any(type(sid) is not int or sid not in manifest["signature_ids"] for sid in case["expected_sids"]):
            raise ValueError("Unexpected signature identity")
        if case["label"] != ("synthetic_marker" if case["expected_sids"] else "benign_control"):
            raise ValueError("Corpus label disagrees with its expected signature set")
    return manifest, digest(raw)


def restrict_child():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (1024 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(65533)
        os.setuid(65533)


def bounded_run(argv, directory, timeout):
    log = directory / "engine.log"
    env = {"PATH": "/usr/bin:/bin", "LANG": "C"}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    start = time.monotonic()
    with log.open("wb") as output:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                   cwd=directory, env=env, start_new_session=True, preexec_fn=restrict_child)
        try:
            code = process.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            code, timed_out = process.returncode, True
    data = bounded_bytes(log, 16 * 1024 * 1024)
    return code, timed_out, round(time.monotonic() - start, 3), data.decode(errors="replace")


def replay(args):
    directory = args.fixtures.resolve()
    manifest, manifest_sha = load_corpus(directory)
    engine = args.engine.resolve(strict=True)
    prefix = [str(engine)]
    if args.loader:
        if not args.library_dir:
            raise ValueError("An explicit loader requires at least one library directory")
        prefix = [str(args.loader.resolve(strict=True)), "--library-path",
                  ":".join(str(p.resolve(strict=True)) for p in args.library_dir), str(engine)]
    report = {"schema_version": 1, "corpus_id": manifest["corpus_id"], "corpus_sha256": manifest_sha,
              "rules_sha256": manifest["rules_sha256"], "config_sha256": manifest["config_sha256"],
              "engine_sha256": digest(bounded_bytes(engine, 64 * 1024 * 1024)), "engine_version": None,
              "harness_sha256": digest(Path(__file__).read_bytes()),
              "execution": "offline PCAP only; no live interface or kernel firewall changes", "synthetic": True,
              "qualified_for_production": False, "cases": [], "passed": 0, "failed": 0,
              "case_confusion": {"true_positive": 0, "true_negative": 0, "false_positive": 0, "false_negative": 0},
              "signature_confusion": {"true_positive": 0, "true_negative": 0, "false_positive": 0, "false_negative": 0}}
    with tempfile.TemporaryDirectory(prefix="aegis-offline-replay-") as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        for name in ["replay.yaml", "synthetic.rules"] + [c["file"] for c in manifest["cases"]]:
            shutil.copyfile(directory / name, work / name)
            (work / name).chmod(0o644)
        version_dir = work / "version"
        version_dir.mkdir(mode=0o755)
        if os.geteuid() == 0:
            os.chown(version_dir, 65533, 65533)
        code, timeout, _, text = bounded_run(prefix + ["--build-info"], version_dir, 15)
        if code or timeout:
            raise RuntimeError("The actual engine build-info probe failed: " + text[-1000:])
        report["engine_version"] = next((line for line in text.splitlines() if "Suricata version" in line), text.splitlines()[0])
        for case in manifest["cases"]:
            output = work / case["id"]
            output.mkdir(mode=0o755)
            if os.geteuid() == 0:
                os.chown(output, 65533, 65533)
            argv = prefix + ["-c", str(work / "replay.yaml"), "-S", str(work / "synthetic.rules"),
                             "-r", str(work / case["file"]), "-l", str(output), "--runmode", "single", "-k", "all"]
            code, timed_out, duration, log = bounded_run(argv, output, args.timeout)
            sids, stats, errors = set(), [], []
            eve = output / "eve.json"
            if eve.exists() and eve.stat().st_size <= 16 * 1024 * 1024:
                for line in bounded_bytes(eve, 16 * 1024 * 1024).decode(errors="replace").splitlines():
                    if len(line) > 65536:
                        errors.append("EVE record exceeds bound")
                        break
                    try:
                        event = json.loads(line)
                        if not isinstance(event, dict):
                            raise ValueError("EVE record is not an object")
                        if event.get("event_type") == "alert":
                            sids.add(int(event["alert"]["signature_id"]))
                        if event.get("event_type") == "stats":
                            observation = event["stats"]
                            packets = observation["decoder"]["pkts"]
                            if type(packets) is not int or packets < 0:
                                raise ValueError("Invalid aggregate packet counter")
                            stats.append(observation)
                    except (ValueError, KeyError, TypeError):
                        errors.append("Malformed EVE record")
            else:
                errors.append("EVE output absent or oversized")
            expected = set(case["expected_sids"])
            observed_packets = max((s.get("decoder", {}).get("pkts", -1) for s in stats), default=-1)
            if code != 0:
                errors.append(f"Engine exit code {code}")
            if timed_out:
                errors.append("Engine wall-time budget exceeded")
            if observed_packets != case["packets"]:
                errors.append("Final aggregate packet accounting does not match the fixture")
            if sids != expected:
                errors.append("Observed signature set differs from the reviewed expectation")
            result = {"id": case["id"], "label": case["label"], "pcap_sha256": case["sha256"],
                      "expected_sids": sorted(expected), "observed_sids": sorted(sids), "expected_packets": case["packets"],
                      "observed_packets": observed_packets, "duration_seconds": duration, "return_code": code,
                      "timed_out": timed_out, "passed": not errors, "errors": errors}
            if errors:
                result["engine_log_tail"] = log[-2000:].replace(str(work), "<temporary-replay>")
            report["cases"].append(result)
            report["passed" if not errors else "failed"] += 1
            key = ("true_positive" if expected else "false_positive") if sids else ("false_negative" if expected else "true_negative")
            report["case_confusion"][key] += 1
            for sid in set(manifest["signature_ids"]) | sids:
                key = ("true_positive" if sid in expected else "false_positive") if sid in sids else ("false_negative" if sid in expected else "true_negative")
                report["signature_confusion"][key] += 1
    report["metrics_scope"] = "Confusion counts are descriptive synthetic-fixture observations. Execution/accounting errors fail a case even if its alert set matches. No real-world accuracy, recall, false-positive rate, IPS verdict, or throughput claim."
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), "engine": report["engine_version"],
                      "passed": report["passed"], "failed": report["failed"], "qualified_for_production": False}))
    return 1 if report["failed"] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate-fixtures", type=Path)
    parser.add_argument("--fixtures", type=Path, default=FIXTURES)
    parser.add_argument("--engine", type=Path)
    parser.add_argument("--loader", type=Path)
    parser.add_argument("--library-dir", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    if args.generate_fixtures:
        generate(args.generate_fixtures)
        return 0
    if not args.engine or not args.output or not 1 <= args.timeout <= 120:
        parser.error("Replay requires --engine, --output, and a timeout from 1 to 120 seconds")
    return replay(args)


if __name__ == "__main__":
    raise SystemExit(main())
