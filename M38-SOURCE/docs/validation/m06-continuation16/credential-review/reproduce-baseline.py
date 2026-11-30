#!/usr/bin/env python3
"""Reproduce the credential-capacity defect using only disposable lab state.

The exact checkpoint-15 controller is required. No deployment state, external
provider, host firewall, private production key, or real account is accessed.
Only sanitized outcomes are retained; generated lab tokens and archive bytes
stay in the temporary directory and are removed when the process finishes.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

BASELINE_SHA256 = "1d94dd4831c9907f816b4f9b2ca6f5ba3b142f306e3c2f5eaf73f5a82edc5332"
REFERENCE = "AEGIS_SYNTHETIC_CAPACITY_REPRODUCTION"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if digest != BASELINE_SHA256:
        raise SystemExit("Refusing a controller other than the recorded checkpoint-15 baseline")
    receipt = {
        "schema_version": 1,
        "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "controller_sha256": digest,
        "scope": "pre-fix executable reproduction; not a post-fix validation result",
        "lab_only": True,
        "external_requests": False,
        "host_firewall_changed": False,
        "deployment_credentials_read": False,
        "steps": [],
    }
    with tempfile.TemporaryDirectory(prefix="aegis-credential-capacity-review-") as temporary:
        root = Path(temporary)
        state = root / "controller"
        subprocess.run([str(binary), "init", "--state-dir", str(state)],
                       check=True, stdout=subprocess.DEVNULL)
        registry = {
            "schema_version": 1,
            "revision": 128,
            "entries": {f"AEGIS_RETIRED_{i}": {"state": "removed"} for i in range(128)},
        }
        for name, value in [
            ("provider-secrets.json", json.dumps(registry)),
            # Same disposable, syntax-valid administrator fixture as backup unit tests.
            ("console-password.hash", "$6$rounds=100000$abcdefgh$" + "x" * 86 + "\n"),
        ]:
            path = state / name
            path.write_text(value)
            path.chmod(0o600)
        token = (state / "token").read_text().strip()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        environment = os.environ.copy()
        environment.pop(REFERENCE, None)
        with (root / "server.log").open("wb") as log:
            process = subprocess.Popen(
                [str(binary), "serve", "--state-dir", str(state),
                 "--listen", f"127.0.0.1:{port}"],
                stdout=log, stderr=log, env=environment,
            )

            def request(route, method="GET", body=None):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/{route}", method=method,
                    data=None if body is None else json.dumps(body).encode(),
                    headers={"Authorization": "Bearer " + token,
                             "Content-Type": "application/json"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=10) as response:
                        return response.status, json.load(response)
                except urllib.error.HTTPError as response:
                    return response.code, json.load(response)

            def record(operation, code, value, fields=()):
                item = {"operation": operation, "http_status": code}
                for field in fields:
                    if field in value:
                        item[field] = value[field]
                receipt["steps"].append(item)

            try:
                for _ in range(50):
                    try:
                        code, snapshot = request("snapshot")
                        if code == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Disposable lab did not become ready")
                provider = {
                    "id": "capacity-probe", "kind": "ollama",
                    "base_url": "http://127.0.0.1:11434", "model": "synthetic-no-request",
                    "api_key_env": REFERENCE, "allow_insecure_http": True,
                }
                code, value = request("providers", "PUT", {
                    "expected_generation": snapshot["generation"], "providers": [provider],
                })
                record("configure_new_reference_at_full_history", code, value, ("generation", "error"))
                if code != 200:
                    raise RuntimeError("Baseline did not reproduce the admitted reference")
                _, status = request("providers/credentials")
                code, value = request("providers/credentials/remove", "POST", {
                    "reference": REFERENCE, "expected_generation": status["generation"],
                    "expected_credential_revision": status["credential_revision"],
                })
                record("remove_credential", code, value, ("error",))
                code, value = request("providers", "PUT", {
                    "expected_generation": status["generation"], "providers": [],
                })
                record("remove_provider", code, value, ("error",))
                password = "disposable-capacity-backup-passphrase"
                code, exported = request("backup/export", "POST", {"passphrase": password})
                record("export_overcommitted_backup", code, exported, ("bytes", "error"))
                if code != 200:
                    raise RuntimeError("Baseline backup export did not reproduce")
                backup_input = {"upload_id": exported["id"], "passphrase": password}
                code, value = request("backup/inspect", "POST", backup_input)
                record("inspect_overcommitted_backup", code, value,
                       ("phase", "file_count", "includes_provider_secrets", "error"))
                code, staged = request("backup/restore", "POST", backup_input)
                record("stage_overcommitted_backup", code, staged, ("phase", "error"))
                if code != 200:
                    raise RuntimeError("Baseline restore staging did not reproduce")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        committed = subprocess.run(
            [str(binary), "restore-commit", "--state-dir", str(state), "--id", staged["id"]],
            capture_output=True, text=True, timeout=15,
        )
        receipt["steps"].append({"operation": "commit_overcommitted_backup_with_writers_stopped",
                                 "exit_code": committed.returncode})
        if committed.returncode:
            raise RuntimeError("Baseline restore commit did not reproduce")
        restored = json.loads((state / "state.json").read_text())
        restored_registry = json.loads((state / "provider-secrets.json").read_text())
        references = {p["api_key_env"] for p in restored["providers"] if p.get("api_key_env")}
        receipt["restored_inventory"] = {
            "historical_entries": len(restored_registry["entries"]),
            "configured_references": len(references),
            "history_and_configured_union": len(set(restored_registry["entries"]) | references),
            "missing_removal_capacity_confirmed":
                len(set(restored_registry["entries"]) | references) > 128,
        }
    receipt["result"] = "CONFIRMED_PRE_FIX_CONFIGURATION_AND_RESTORE_ADMISSION_DEFECT"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
