#!/usr/bin/env python3
"""Independent static-reader checks; vendor content stays in anonymous memory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--reference-dir", type=Path, required=True)
    ap.add_argument("--tools-root", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    a = ap.parse_args()
    out = a.output_dir
    if (out / "VERIFICATION.json").exists():
        raise ValueError("refusing to replace completed verification")
    results = json.loads((out / "RESULTS.json").read_text())
    for item in results["inputs"]:
        if digest(Path(item["path"]).read_bytes()) != item["sha256"]:
            raise ValueError("reference input changed")
    historic = a.repo / "docs/validation/m06-routeros-supplied-package-audit/reproduced-inventory.json"
    with tempfile.TemporaryDirectory(prefix="aegis-routeros-metadata-") as temporary:
        cmd = [sys.executable, str(a.repo / "scripts/inspect-npk.py"), "--input",
               str(a.reference_dir / "routeros-7.24 (1).npk"), "--output-dir", temporary]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True)
        reproduced = (Path(temporary) / "inventory.json").read_bytes()
    if reproduced != historic.read_bytes():
        raise ValueError("legacy full inventory not reproduced byte for byte")
    legacy = json.loads(reproduced)
    system = json.loads((out / "package-system.json").read_text())
    files = {r["path"]: r for r in system["filesystem_inventory"]}
    selected = []
    for old in legacy["selected_files"]:
        new = files[old["path"]]
        equal = (old["bytes"], old["sha256"]) == (new["bytes"], new["sha256"])
        if not equal:
            raise ValueError("legacy selected-file hash mismatch")
        selected.append({"path":old["path"], "sha256":old["sha256"], "matches":True})
    env = dict(os.environ, LD_LIBRARY_PATH=str(a.tools_root / "usr/lib/x86_64-linux-gnu"), LC_ALL="C")
    summary = json.loads((out / "PACKAGE-SUMMARY.json").read_text())["packages"]
    checks = []
    for item in summary:
        raw = subprocess.run([str(a.tools_root / "usr/bin/mcopy"), "-i",
               str(a.reference_dir / "install-image-7.24.img"), "::" + item["image_path"], "-"],
               env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True).stdout
        if digest(raw) != item["source_sha256"]:
            raise ValueError("NPK extraction hash differs")
        offset = 8
        squash_offset = None
        while offset < len(raw):
            typ, count = struct.unpack_from("<HI", raw, offset)
            if raw[offset+6:offset+10] == b"hsqs":
                if squash_offset is not None:
                    raise ValueError("multiple SquashFS sections")
                squash_offset = offset + 6
            offset += 6 + count
        if offset != len(raw) or squash_offset is None:
            raise ValueError("container parse mismatch")
        inventory = json.loads((out / ("package-" + item["package_name"] + ".json")).read_text())
        candidates = [r for r in inventory["filesystem_inventory"] if r["kind"] == "file" and r["bytes"] > 0]
        samples = {r["path"]:r for r in [min(candidates,key=lambda r:r["bytes"]),max(candidates,key=lambda r:r["bytes"]) ]}
        fd = os.memfd_create("npk-read-only-static-verification", os.MFD_CLOEXEC)
        try:
            with os.fdopen(os.dup(fd), "wb") as handle:
                handle.write(raw)
            for row in samples.values():
                cmd = [str(a.tools_root / "usr/bin/unsquashfs"), "-cat", "-o", str(squash_offset),
                       f"/proc/self/fd/{fd}", row["path"].lstrip("/")]
                run = subprocess.run(cmd, pass_fds=(fd,), env=env, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, timeout=30, check=True)
                observed = digest(run.stdout)
                if len(run.stdout) != row["bytes"] or observed != row["sha256"]:
                    raise ValueError("independent unsquashfs payload hash differs")
                checks.append({"package":item["package_name"],"path":row["path"],"bytes":row["bytes"],"sha256":observed,"matches":True})
        finally:
            os.close(fd)
    receipt = {
        "result":"INDEPENDENT_STATIC_READER_CHECKS_PASS",
        "system_legacy_inventory_byte_identical":True,"system_legacy_inventory_sha256":digest(reproduced),
        "legacy_selected_file_hash_checks":selected,
        "native_unsquashfs_samples":checks,"native_unsquashfs_sample_count":len(checks),
        "sampling":"smallest nonempty and largest regular file from each of the 15 packages",
        "verifier_sha256":digest(Path(__file__).read_bytes()),
        "unsquashfs_sha256":digest((a.tools_root / "usr/bin/unsquashfs").read_bytes()),
        "limits":{"vendor_code_executed":False,"vendor_filesystem_mounted":False,
                  "decoded_vendor_files_saved":False,"package_bytes_saved_to_disk":False,
                  "runtime_feature_claim":False},
    }
    (out / "VERIFICATION.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps({"result":receipt["result"],"full_historical_inventory_matches":True,
                      "legacy_selected_file_checks":len(selected),"independent_native_reader_checks":len(checks)}))


if __name__ == "__main__":
    main()
