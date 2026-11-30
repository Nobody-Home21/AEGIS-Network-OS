#!/usr/bin/env python3
"""Rebuild the AEGIS 0.5 notice/source-pointer bundle from verified local inputs.

This does not download, extract, execute, or install third-party archives. It does
not collect a complete corresponding-source distribution or certify compliance.
Python 3.11+ and the frozen release inputs are required; see --help.
"""

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile
import tomllib


BASELINE_SHA256 = "888e12d013cfd64b7c91de34b9a9de3d7ba9d84e536dd6fcbad313cd0326562f"
BASELINE_PREFIX = "aegis-0.4.0-notices/"
PREFIX = "aegis-0.5.0-notices/"
EPOCH = 1795564800
MAX_FILE = 16 * 1024 * 1024
MAX_ARCHIVE_PAYLOAD = 64 * 1024 * 1024
SCOPE = (
    "Byte integrity, dependency identity, retained upstream declarations, and "
    "recorded build provenance. Not a complete corresponding-source archive, "
    "runtime qualification, legal opinion, or blanket license-compliance certification."
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    require(path.is_file() and not path.is_symlink(), f"ordinary file required: {path}")
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def checked_file(path: Path, expected: str | None = None) -> bytes:
    require(path.is_file() and not path.is_symlink(), f"ordinary file required: {path}")
    require(path.stat().st_size <= MAX_FILE, f"oversized notice/evidence file: {path}")
    data = path.read_bytes()
    if expected:
        require(sha(data) == expected, f"file hash mismatch: {path}")
    return data


def json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def relative_name(name: str) -> str:
    p = PurePosixPath(name)
    require(
        bool(name) and not p.is_absolute() and ".." not in p.parts
        and "\\" not in name and not any(ord(c) < 32 for c in name),
        f"unsafe archive path: {name!r}",
    )
    return p.as_posix()


def read_archive(path: Path, prefix: str) -> dict[str, bytes]:
    """Read a bounded all-regular archive into memory; never extract it."""
    result: dict[str, bytes] = {}
    total = 0
    with tarfile.open(path, "r:gz") as tf:
        for m in tf:
            require(m.isfile(), f"non-regular archive member: {m.name}")
            require(m.name.startswith(prefix), f"unexpected archive root: {m.name}")
            name = relative_name(m.name[len(prefix):])
            require(name not in result, f"duplicate archive member: {name}")
            require(0 <= m.size <= MAX_FILE, f"oversized archive member: {name}")
            total += m.size
            require(total <= MAX_ARCHIVE_PAYLOAD and len(result) < 4096, "archive exceeds bounds")
            f = tf.extractfile(m)
            require(f is not None, f"unreadable archive member: {name}")
            data = f.read(m.size + 1)
            require(len(data) == m.size, f"short archive member: {name}")
            result[name] = data
    return result


def selected_tar(data: bytes | Path, requested: set[str]) -> dict[str, bytes]:
    """Read exact regular-file members, including archives with ./ prefixes."""
    result: dict[str, bytes] = {}
    kwargs = {"fileobj": io.BytesIO(data)} if isinstance(data, bytes) else {"name": data}
    with tarfile.open(mode="r|*", **kwargs) as tf:
        for m in tf:
            name = relative_name(m.name)
            if name not in requested:
                continue
            require(name not in result and m.isfile(), f"duplicate/non-regular requested member: {name}")
            require(0 <= m.size <= MAX_FILE, f"oversized requested member: {name}")
            f = tf.extractfile(m)
            require(f is not None, f"unreadable requested member: {name}")
            content = f.read(m.size + 1)
            require(len(content) == m.size, f"short requested member: {name}")
            result[name] = content
    require(set(result) == requested, f"missing archive members: {sorted(requested - set(result))}")
    return result


def deb_member(path: Path, requested: str) -> bytes:
    """Read a member of a hash-verified Debian ar package without executing it."""
    found = None
    with path.open("rb") as f:
        require(f.read(8) == b"!<arch>\n", f"invalid Debian ar archive: {path}")
        count = 0
        while header := f.read(60):
            count += 1
            require(count <= 16 and len(header) == 60 and header[58:] == b"`\n", "invalid ar header")
            name = header[:16].decode("ascii").strip().removesuffix("/")
            size = int(header[48:58])
            require(0 <= size <= 256 * 1024 * 1024, "oversized ar member")
            if name == requested:
                require(found is None, f"duplicate ar member: {requested}")
                found = f.read(size)
                require(len(found) == size, "short ar member")
                if size % 2:
                    f.read(1)
            else:
                f.seek(size + size % 2, 1)
    require(found is not None, f"missing ar member: {requested}")
    return found


def verified_baseline(path: Path) -> dict[str, bytes]:
    require(file_sha(path) == BASELINE_SHA256, "baseline notice archive hash mismatch")
    old = read_archive(path, BASELINE_PREFIX)
    require(len(old) == 549, "unexpected baseline member count")
    manifest = json.loads(old["MANIFEST.json"])
    indexed = {v["path"]: v for v in manifest["files"]}
    require(len(indexed) == len(manifest["files"]), "duplicate baseline manifest entry")
    require(set(indexed) == set(old) - {"MANIFEST.json"}, "baseline manifest coverage mismatch")
    for name, v in indexed.items():
        require(v["sha256"] == sha(old[name]) and v["bytes"] == len(old[name]), f"baseline manifest mismatch: {name}")
    return old


def controller_notices(old: dict[str, bytes], args, output: dict[str, bytes]) -> dict:
    baseline_lock = checked_file(args.baseline_lock)
    current_lock = checked_file(args.project / "Cargo.lock")
    baseline = tomllib.loads(baseline_lock.decode())
    current = tomllib.loads(current_lock.decode())
    old_index = json.loads(old["controller-rust-licenses/INDEX.json"])
    old_provenance = json.loads(old["controller-rust-licenses/PROVENANCE.json"])
    require(sha(baseline_lock) == old_index["cargo_lock_sha256"] == old_provenance["cargo_lock_sha256"], "baseline Cargo.lock identity mismatch")
    own = [p for p in baseline["package"] if not p.get("source")]
    require(len(own) == 1 and own[0]["name"] == "aegis-network-os" and own[0]["version"] == "0.4.0", "unexpected baseline project identity")
    normalized = copy.deepcopy(baseline)
    next(p for p in normalized["package"] if not p.get("source"))["version"] = "0.5.0"
    require(normalized == current, "Cargo.lock changes extend beyond the AEGIS version")
    registry = {(p["name"], p["version"]): p for p in current["package"] if p.get("source", "").startswith("registry+")}
    require(len(registry) == 202 and len(current["package"]) == 203, "unexpected locked dependency count/type")
    indexed = {(p["name"], p["version"]): p for p in old_index["packages"]}
    require(len(indexed) == len(old_index["packages"]) == 202 and set(indexed) == set(registry), "notice package coverage mismatch")
    provenance = old_provenance["files"]
    require(len(provenance) == 380, "unexpected notice/declaration count")
    source_requests: dict[tuple[str, str], set[str]] = {}
    for name, p in provenance.items():
        require(name in {f for pkg in indexed.values() for f in pkg["files"]}, f"unindexed notice: {name}")
        key = (p["source_package"], p["source_version"])
        require(key in registry, f"notice refers to unlocked source: {key}")
        source_requests.setdefault(key, set()).add(relative_name(p["source_path"]))
    archive_records = []
    actual_sources = {}
    for key, p in sorted(registry.items()):
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", key[0]) is not None, "unsafe package name")
        require(re.fullmatch(r"[a-zA-Z0-9.+_-]+", key[1]) is not None, "unsafe package version")
        name = f"{key[0]}-{key[1]}"
        candidates = list((args.tools_root / "cargo/registry/cache").glob(f"*/{name}.crate"))
        require(len(candidates) == 1, f"expected one cached archive for {name}")
        checksum = file_sha(candidates[0])
        require(checksum == p["checksum"], f"Cargo archive hash mismatch: {name}")
        requested = {f"{name}/{s}" for s in source_requests.get(key, set())} | {f"{name}/Cargo.toml"}
        contents = selected_tar(candidates[0], requested)
        declaration = tomllib.loads(contents[f"{name}/Cargo.toml"].decode())["package"]
        require(declaration["name"] == key[0] and declaration["version"] == key[1], f"crate identity mismatch: {name}")
        require(declaration.get("license") == indexed[key].get("license"), f"upstream license declaration changed: {name}")
        for source in source_requests.get(key, set()):
            actual_sources[(key, source)] = contents[f"{name}/{source}"]
        archive_records.append({"name": key[0], "version": key[1], "source": p["source"], "sha256": checksum, "url": f"https://static.crates.io/crates/{key[0]}/{name}.crate"})
    current_files = {}
    notice_prefix = "retained-0.4.0/controller-rust-licenses/"
    for name, p in sorted(provenance.items()):
        original = old["controller-rust-licenses/" + name]
        actual = actual_sources[((p["source_package"], p["source_version"]), p["source_path"])]
        require(original == actual and sha(actual) == p["sha256"], f"notice source mismatch: {name}")
        current_files[notice_prefix + name] = {
            "kind": p["kind"], "source_package": p["source_package"],
            "source_version": p["source_version"], "source_path": p["source_path"],
            "sha256": sha(actual),
            "source_archive_sha256": registry[(p["source_package"], p["source_version"])]["checksum"],
            "verified_directly_against_locked_crate_archive": True,
        }
    packages = copy.deepcopy(old_index["packages"])
    for p in packages:
        p["files"] = [notice_prefix + f for f in p["files"]]
        if "upstream_project_supplements" in p:
            p["upstream_project_supplements"] = [notice_prefix + f for f in p["upstream_project_supplements"]]
    output["CONTROLLER-INDEX.json"] = json_bytes({
        "release": "0.5.0", "scope": old_index["scope"], "file_path_base": "archive root",
        "cargo_lock_sha256": sha(current_lock), "package_count": 202,
        "provenance_file": "CONTROLLER-PROVENANCE.json", "packages": packages,
    })
    output["CONTROLLER-PROVENANCE.json"] = json_bytes({
        "release": "0.5.0", "cargo_lock_sha256": sha(current_lock),
        "source": "Exact registry archives rehashed against current Cargo.lock; selected bytes read directly without extraction",
        "files": current_files, "scope": SCOPE,
    })
    output["provenance/controller/Cargo.lock"] = current_lock
    output["provenance/controller/baseline-0.4.0-Cargo.lock"] = baseline_lock
    output["provenance/controller/Cargo.toml"] = checked_file(args.project / "Cargo.toml")
    output["provenance/controller/LOCKED-ARCHIVES.json"] = json_bytes(archive_records)
    report = {
        "release": "0.5.0", "cargo_lock_sha256": sha(current_lock),
        "baseline_cargo_lock_sha256": sha(baseline_lock), "registry_archives_verified": 202,
        "notice_files_verified": 380, "third_party_dependencies_unchanged": True,
        "only_lock_change": "aegis-network-os version 0.4.0 to 0.5.0",
        "package_license_declarations_unchanged": True,
        "winapi_companion_supplements_retained": 4, "result": "PASS", "scope": SCOPE,
    }
    output["CONTROLLER-NOTICE-AUDIT.json"] = json_bytes(report)
    return report


def kernel_evidence(args, output: dict[str, bytes]) -> dict:
    tools = args.tools_root
    provenance_data = checked_file(tools / "source-kernel-build-provenance.json")
    p = json.loads(provenance_data)
    require(p["kernel_version"] == "6.12.117-aegis05" and not p["source_patches"], "unexpected kernel source identity")
    require(p["all_selected_loadable_modules_rebuilt"] and not p["old_module_tree_reuse_permitted"], "mixed kernel/module provenance")
    build = tools / "source-kernel-build/linux-6.12.117-aegis05"
    require(file_sha(build / "arch/x86/boot/bzImage") == p["kernel_sha256"], "kernel hash mismatch")
    require(file_sha(tools / "downloads/linux-6.12.117.tar.xz") == p["kernel_source_sha256"], "kernel source archive hash mismatch")
    for m in p["modules"]:
        module = tools / "source-kernel-install/lib/modules" / p["kernel_version"] / relative_name(m["path"])
        require(file_sha(module) == m["sha256"] and module.stat().st_size == m["bytes"], f"kernel module/evidence mismatch: {m['path']}")
    require(sum(m["path"].endswith(".ko") for m in p["modules"]) == 8, "unexpected module count")
    v = p["configuration_validation"]
    inputs = {
        "provenance.json": (tools / "source-kernel-build-provenance.json", sha(provenance_data)),
        "build-source-kernel.py": (tools / "build-source-kernel.py", p["builder_sha256"]),
        "kernel.config": (build / ".config", p["configuration_sha256"]),
        "baseline-kernel.config": (args.project / "docs/validation/source-kernel.config", p["base_config_sha256"]),
        "build.log": (tools / "source-kernel-build.log", p["build_log_sha256"]),
        "raw-builder-report.json": (tools / "source-kernel-build-provenance.raw.json", p["raw_builder_report_sha256"]),
        "config-qualification.json": (tools / "source-kernel-config-qualification.json", v["report_sha256"]),
        "linux.fragment": (args.project / "appliance/buildroot/board/x86_64/linux.fragment", v["fragment_sha256"]),
        "verify-kernel-config.py": (args.project / "appliance/buildroot/board/x86_64/verify-kernel-config.py", v["validator_sha256"]),
        "config-diff.json": (tools / "source-kernel-config-diff.json", None),
        "compiler-package-verification.json": (tools / "kernel-host-toolchain-package-verification.json", None),
        "compiler-observations.json": (tools / "kernel-host-toolchain.json", None),
    }
    for name, (path, expected) in inputs.items():
        output["provenance/source-kernel/" + name] = checked_file(path, expected)
    q = json.loads(output["provenance/source-kernel/config-qualification.json"])
    require(q["result"] == "PASS" and q["required_symbol_count"] == 118 and not q["requested_fragment_differences"], "kernel configuration qualification mismatch")
    require(json.loads(output["provenance/source-kernel/config-diff.json"]) == p["configuration_changes"], "kernel configuration differences mismatch")
    compiler = json.loads(output["provenance/source-kernel/compiler-package-verification.json"])
    require(compiler == p["host_toolchain_verification"], "embedded compiler verification mismatch")
    require(json.loads(output["provenance/source-kernel/compiler-observations.json"]) == p["host_toolchain_versions"], "embedded compiler observation mismatch")
    require(compiler["index_inrelease_signature_verified"] and compiler["all_compared_toolchain_bytes_match"], "unverified compiler provenance")
    for record in compiler["file_comparisons"]:
        require(record["identical"] and record["host_sha256"] == record["official_package_file_sha256"], "compiler package comparison mismatch")
    upstream_names = {
        "linux-6.12.117/COPYING",
        "linux-6.12.117/LICENSES/preferred/GPL-2.0",
        "linux-6.12.117/net/bridge/netfilter/nft_meta_bridge.c",
    }
    upstream = selected_tar(tools / "downloads/linux-6.12.117.tar.xz", upstream_names)
    for name in ("COPYING", "LICENSES/preferred/GPL-2.0"):
        require(upstream["linux-6.12.117/" + name] == output["retained-0.4.0/unchanged-source-base-0.2/buildroot/licenses/linux-6.12.117/" + name], f"retained Linux notice differs from exact upstream source: {name}")
    source_file = "net/bridge/netfilter/nft_meta_bridge.c"
    source_data = upstream["linux-6.12.117/" + source_file]
    require(source_data.splitlines()[0] == b"// SPDX-License-Identifier: GPL-2.0", "unexpected bridge source license identifier")
    output["provenance/source-kernel/NOTICE-SOURCE-VERIFICATION.json"] = json_bytes({
        "source_archive_sha256": p["kernel_source_sha256"],
        "retained_notices_checked_directly": ["COPYING", "LICENSES/preferred/GPL-2.0"],
        "module_source": source_file, "module_source_sha256": sha(source_data),
        "first_line": source_data.splitlines()[0].decode(),
        "module_source_not_included": True,
    })
    bundle = json.loads(checked_file(tools / "source-kernel-evidence-bundle.json"))
    evidence_path = tools / Path(bundle["path"]).name
    require(file_sha(evidence_path) == bundle["sha256"] and evidence_path.stat().st_size == bundle["bytes"], "external kernel evidence bundle mismatch")
    require(bundle["manifest_sha256"] == sha(provenance_data), "kernel evidence provenance mismatch")
    pointer = {k: bundle[k] for k in ("bytes", "sha256", "manifest_sha256", "file_count")}
    pointer["filename"] = evidence_path.name
    pointer["scope"] = "Separate binary/configuration/provenance evidence bundle; not the complete Linux source archive."
    output["provenance/source-kernel/EXTERNAL-EVIDENCE.json"] = json_bytes(pointer)
    return p


def engineering_evidence(args, output: dict[str, bytes]) -> dict:
    lock = json.loads(checked_file(args.project / "appliance/validation/debian-packages.json"))
    names = ["iproute2", "linux-image-6.12.117+deb13-amd64"]
    packages = {p["package"]: p for p in lock["packages"] if p["package"] in names}
    require(set(packages) == set(names), "missing engineering package identities")
    records = {}
    for name in names:
        p = packages[name]
        package = args.tools_root / "downloads" / p["download_url"].rsplit("/", 1)[1]
        require(file_sha(package) == p["sha256"], f"engineering package hash mismatch: {name}")
        copyright_path = p["license_location"].lstrip("/")
        if name == "iproute2":
            binary = "usr/sbin/bridge"
        else:
            binary = "usr/lib/modules/6.12.117+deb13-amd64/kernel/net/bridge/netfilter/nft_meta_bridge.ko.xz"
        contents = selected_tar(deb_member(package, "data.tar.xz"), {copyright_path, binary})
        control = selected_tar(deb_member(package, "control.tar.xz"), {"control"})["control"]
        output[f"notices/engineering/{name}/copyright"] = contents[copyright_path]
        output[f"provenance/engineering/{name}/control"] = control
        require(contents[copyright_path] == checked_file(args.tools_root / "debian-root" / copyright_path), f"extracted copyright does not match package: {name}")
        payload = contents[binary] if name == "iproute2" else lzma.decompress(contents[binary], memlimit=64 * 1024 * 1024)
        records[name] = {**p, "notice_file": f"notices/engineering/{name}/copyright", "payload": binary, "payload_sha256": sha(payload), "payload_bytes": len(payload), "package_payload_sha256": sha(contents[binary])}
        if name != "iproute2":
            require(b"Built-Using: linux (= 6.12.117-1)\n" in control, "Linux source dependency identity mismatch")
            require(b"license=GPL\0" in payload, "unexpected bridge module license metadata")
            records[name]["built_using"] = {"source_package": "linux", "source_version": "6.12.117-1", "source_descriptor_url": "https://deb.debian.org/debian/pool/main/l/linux/linux_6.12.117-1.dsc", "source_descriptor_not_fetched_by_this_audit": True}
            records[name]["module_license_metadata"] = "GPL"
            records[name]["upstream_source_file"] = "net/bridge/netfilter/nft_meta_bridge.c"
            records[name]["upstream_spdx_identifier"] = "GPL-2.0"
    output["provenance/engineering/debian-packages.json"] = json_bytes(lock)
    output["provenance/engineering/ADDED-COMPONENTS.json"] = json_bytes(records)
    # These Debian copyright files refer readers to the standard GPL version 2.
    # The exact upstream kernel GPL text is already retained; copy it to an
    # explicit shared reference while retaining all original per-file exceptions.
    output["notices/engineering/GPL-2.0.txt"] = output["retained-0.4.0/unchanged-source-base-0.2/buildroot/licenses/linux-6.12.117/LICENSES/preferred/GPL-2.0"]
    return records


def write_archive(path: Path, files: dict[str, bytes]) -> None:
    with path.open("wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf:
            for name, data in sorted(files.items()):
                relative_name(name)
                info = tarfile.TarInfo(PREFIX + name)
                info.size = len(data)
                info.mode = 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = EPOCH
                tf.addfile(info, io.BytesIO(data))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--baseline", type=Path, required=True, help="Frozen 0.4 notice archive; SHA-256 is pinned in this script")
    parser.add_argument("--baseline-lock", type=Path, required=True, help="Original 0.4 Cargo.lock, checked against baseline notice index")
    parser.add_argument("--tools-root", type=Path, required=True, help="Frozen m05 build inputs, exact registry cache, Debian packages and kernel evidence")
    parser.add_argument("--controller", type=Path, required=True)
    parser.add_argument("--controller-sha256", required=True)
    parser.add_argument("--controller-build-record", type=Path, required=True, help="Recorded exact release build command/environment; included unchanged")
    parser.add_argument("--image-audits", type=Path, required=True, help="Directory with source-audit.json and engineering-audit.json")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{64}", args.controller_sha256) is not None, "invalid controller checksum")
    require(file_sha(args.controller) == args.controller_sha256, "controller hash mismatch")
    old = verified_baseline(args.baseline)
    files = {"retained-0.4.0/" + name: data for name, data in old.items()}
    files["AEGIS-LICENSE"] = checked_file(args.project / "LICENSE")
    files["AEGIS-NOTICE"] = checked_file(args.project / "NOTICE")
    require(files["AEGIS-NOTICE"].startswith(b"AEGIS Network OS 0.5.0\n"), "current AEGIS NOTICE version mismatch")
    controller_audit = controller_notices(old, args, files)
    kernel = kernel_evidence(args, files)
    engineering = engineering_evidence(args, files)
    for name in ["rust-distribution.json", "rust-versions.json"]:
        files["provenance/controller/" + name] = checked_file(args.tools_root / name)
    rust_distribution = json.loads(files["provenance/controller/rust-distribution.json"])
    for component in rust_distribution["components"].values():
        archive = args.tools_root / "downloads" / component["url"].rsplit("/", 1)[1]
        require(file_sha(archive) == component["sha256"], f"Rust distribution archive hash mismatch: {archive.name}")
    files["provenance/controller/build-record.json"] = checked_file(args.controller_build_record)
    build_record = json.loads(files["provenance/controller/build-record.json"])
    require(build_record["controller_sha256"] == args.controller_sha256, "controller build record identity mismatch")
    images = {}
    for profile in ["engineering", "source"]:
        data = checked_file(args.image_audits / f"{profile}-audit.json")
        audit = json.loads(data)
        require(audit["controller_sha256"] == args.controller_sha256 and audit["release"]["version"] == "0.5.0", "image/controller identity mismatch")
        require(audit["fresh_buildroot_build"] is False, "unexpected full-build claim")
        if profile == "source":
            require(audit["kernel_sha256"] == kernel["kernel_sha256"], "source image kernel mismatch")
        else:
            k = audit["kernel_support"]
            require(k["bridge_sha256"] == engineering["iproute2"]["payload_sha256"], "engineering bridge mismatch")
            require(k["module_sha256"] == engineering["linux-image-6.12.117+deb13-amd64"]["payload_sha256"], "engineering bridge module mismatch")
        files[f"provenance/images/{profile}-audit.json"] = data
        images[profile] = {k: audit[k] for k in ["input_iso_sha256", "output_iso_sha256", "output_iso_bytes", "kernel_sha256", "controller_sha256", "fresh_buildroot_build"]}
    files["provenance/package-core-notices.py"] = checked_file(Path(__file__).resolve())
    files["SOURCE-POINTERS.json"] = json_bytes({
        "schema_version": 1, "release": "0.5.0", "scope": SCOPE,
        "controller": {"project_source": "Separate AEGIS 0.5 project source delivery", "binary_sha256": args.controller_sha256, "binary_bytes": args.controller.stat().st_size, "locked_dependencies": "provenance/controller/LOCKED-ARCHIVES.json", "notices": "CONTROLLER-INDEX.json"},
        "source_kernel": {"version": kernel["kernel_version"], "source_archive_url": kernel["kernel_source_url"], "source_archive_sha256": kernel["kernel_source_sha256"], "source_archive_included": False, "source_patches": kernel["source_patches"], "build_materials": "provenance/source-kernel/", "external_evidence": "provenance/source-kernel/EXTERNAL-EVIDENCE.json", "compiler_deviation": kernel["compiler_deviation"]},
        "engineering_additions": engineering,
        "engineering_package_source_pointers": "provenance/engineering/debian-packages.json",
        "unchanged_source_base": {"historical_collection": "retained-0.4.0/unchanged-source-base-0.2/", "upstream_source_inventory": "retained-0.4.0/unchanged-source-base-0.2/buildroot/upstream-collection.sha256", "full_source_collection_included": False, "applicability": "Unchanged base components only; source kernel and current AEGIS inputs are separately identified above."},
        "images": images,
        "source_descriptor_scope": "URLs are source-acquisition pointers, not a claim that those Debian source descriptors and archives were fetched or reviewed by this packaging audit.",
    })
    files["README.txt"] = b"""AEGIS Network OS 0.5.0 - notices, source pointers, and build evidence

This compact archive accompanies the separately identified engineering and
source-base images. It does not contain the complete corresponding sources.
It is not a fresh full Buildroot build, a runtime qualification report, a legal
opinion, or a blanket license-compliance certification.

HISTORICAL MATERIAL
All 549 members of the frozen 0.4 notice bundle are retained byte for byte under
retained-0.4.0/. Old release labels, checksums, compiler identities, warnings,
notices and indexes are historical facts; do not read them as 0.5 image identity.
The 162 original Buildroot notice/metadata files remain unchanged within that
subtree. The separate upstream/build-source collection remains relevant to
unchanged base components. Its source archives are not copied into this bundle.
The original collector warnings and limits, including Suricata dependency
coverage, remain applicable. Keep all parts of the separately supplied source
collection and the current AEGIS project source and build/integration recipes.

CONTROLLER
CONTROLLER-INDEX.json and CONTROLLER-PROVENANCE.json bind the 202 unchanged
locked registry packages and 380 retained notice/declaration files to the 0.5
Cargo.lock. Every archive hash and selected source byte is checked again. The
only semantic lock change is AEGIS's own version. Four explicitly attributed
winapi companion-license supplements retain their original attribution. This
controller inventory does not stand in for all other image components.

SOURCE KERNEL
Linux 6.12.117 was rebuilt without source patches as 6.12.117-aegis05. The exact
resolved config, original base config, requested fragment, config validator,
build recipe, log, compiler observations and verification are included. Bridge
VLAN filtering, nftables bridge family and bridge metadata support are enabled.
The unavailable original Buildroot GCC 15.3 toolchain was replaced for this
kernel by Debian GCC 14.2.0-19 and binutils 2.44-3. All eight selected loadable
modules were rebuilt with that kernel; old-ABI modules are not reused. The full
15-symbol config difference is recorded, including the unavailable
CONFIG_CC_HAS_COUNTED_BY compiler capability. The 118-control configuration
check is distinct from runtime tests. Original build provenance deliberately
retains runtime_qualified=false; current runtime gate reports are separate.
The upstream Linux archive and separate kernel evidence bundle are hash-pinned
in SOURCE-POINTERS.json and provenance/source-kernel/EXTERNAL-EVIDENCE.json.
This archive contains notices and build evidence, not the complete Linux source.

ENGINEERING ADDITIONS
The added bridge utility is from the exact pinned iproute2 6.15.0-1 Debian
package. The added nft_meta_bridge module comes from the exact pinned
linux-image-6.12.117+deb13-amd64 6.12.117-1 package, whose Built-Using field names
linux 6.12.117-1. Complete package copyright files, including exceptions, are
preserved under notices/engineering/. Their general GPL-2 declaration is not
changed to GPL-2-or-later. The module metadata says GPL; its upstream source
file declares SPDX GPL-2.0. The retained Linux GPL-2.0 text is supplied as an
explicit shared reference. Kernel and iproute2 are existing components; their
current added payload identities, source descriptors, and image audits are
recorded separately. Source descriptors are pointers, not downloaded sources.

REBUILD AND AUDIT
The bundled provenance/package-core-notices.py uses only Python's standard
library. Supply the original pinned 0.4 notice archive, original Cargo.lock,
current project, frozen m05 tool inputs/cache, exact controller/build record,
and exact image audits using its --help arguments. It never extracts or executes
third-party archives. It verifies source identities, emits a deterministic tar
and gzip stream, performs a complete readback, and independently serializes a
second stream to check repeatability. MANIFEST.json hashes every other member.
The external audit and SHA256SUMS identify the final compressed archive.

Before redistribution, obtain the complete matching source/build materials and
complete the applicable license review. No blanket compliance claim is made.
No RouterOS vendor binary or source is included in this notice bundle.
"""
    retained_map = [
        {"original_path": BASELINE_PREFIX + name, "path": "retained-0.4.0/" + name, "bytes": len(data), "sha256": sha(data)}
        for name, data in sorted(old.items())
    ]
    require(sum(n.startswith("unchanged-source-base-0.2/") for n in old) == 162, "unexpected retained Buildroot file count")
    files["RETAINED-BASELINE.json"] = json_bytes({"archive_sha256": BASELINE_SHA256, "original_member_count": len(old), "all_original_file_bytes_preserved": True, "members": retained_map})
    entries = [{"path": name, "bytes": len(data), "sha256": sha(data)} for name, data in sorted(files.items())]
    files["MANIFEST.json"] = json_bytes({"schema_version": 1, "release": "0.5.0", "scope": SCOPE, "source_date_epoch": EPOCH, "gzip_mtime": 0, "controller_sha256": args.controller_sha256, "baseline_archive_sha256": BASELINE_SHA256, "files": entries})
    args.output_dir.mkdir(parents=True, exist_ok=True)
    output = args.output_dir / "aegis-0.5.0-notices.tar.gz"
    with tempfile.TemporaryDirectory(prefix="aegis-notices-", dir=args.output_dir) as temp:
        first, second = Path(temp) / "first.tar.gz", Path(temp) / "second.tar.gz"
        write_archive(first, files)
        require(read_archive(first, PREFIX) == files, "bundle readback mismatch")
        write_archive(second, files)
        require(file_sha(first) == file_sha(second), "bundle determinism mismatch")
        os.replace(first, output)
    report = {
        "release": "0.5.0", "result": "PASS", "scope": SCOPE,
        "archive": output.name, "archive_bytes": output.stat().st_size,
        "archive_sha256": file_sha(output), "regular_file_count": len(files),
        "uncompressed_file_bytes": sum(map(len, files.values())),
        "retained_baseline_members_verified": len(old), "retained_buildroot_files": 162,
        "controller": controller_audit, "controller_binary_sha256": args.controller_sha256,
        "source_kernel_provenance_sha256": sha(files["provenance/source-kernel/provenance.json"]),
        "engineering_added_payloads_verified": 2,
        "complete_readback_verified": True, "two_serializations_byte_identical": True,
        "manifest_sha256": sha(files["MANIFEST.json"]), "builder_sha256": sha(files["provenance/package-core-notices.py"]),
    }
    (args.output_dir / "aegis-0.5.0-notices-audit.json").write_bytes(json_bytes(report))
    (args.output_dir / "SHA256SUMS.txt").write_text(f"{report['archive_sha256']}  {output.name}\n", encoding="ascii")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
