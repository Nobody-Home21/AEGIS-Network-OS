#!/usr/bin/env python3
"""Bind an optimized controller and the complete Rust matrix to frozen inputs.

The default command prints a plan and does not hash/freeze inputs or run Cargo.
Use --execute only after the source owners have released a stable snapshot.
Outputs must be a new directory outside the repository. Native ignored tests
are inventoried and preserved, never run or counted as host passes.
The host test profile is explicit in every receipt; --test-profile release
executes the same complete target and doctest inventory using optimized builds.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time


ROOT_FILES = ("Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain",
              "rust-toolchain.toml", "package.json", "package-lock.json", "Makefile")
TREES = ("src", "web", "tests", "config", "scripts", ".cargo", "examples",
         "appliance/buildroot", "appliance/validation")
FLAT_GLOBS = ()
SAFE_ENV = ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR", "TMP", "TEMP",
            "LD_LIBRARY_PATH", "LIBRARY_PATH", "CC", "AR", "CFLAGS", "LDFLAGS")
SUMMARY = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out; finished in [^\n]+$", re.MULTILINE)
TEST_LINE = re.compile(r"^test (.+) \.\.\. (ok|FAILED|ignored)(?:, (.*))?$", re.MULTILINE)
MAX_LOG_BYTES = 64 * 1024 * 1024


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular_bytes(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError(f"not a regular input: {path}")
        data = source.read()
        after = os.fstat(source.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (
            after.st_size, after.st_mtime_ns, after.st_ino):
        raise RuntimeError(f"input changed while reading: {path}")
    return data, before


def file_record(path):
    data, info = regular_bytes(path)
    return {"bytes": len(data), "sha256": digest(data),
            "mode": stat.S_IMODE(info.st_mode), "mtime_ns": info.st_mtime_ns}


def input_paths(root):
    found = set()
    for name in ROOT_FILES:
        path = root / name
        if path.exists() or path.is_symlink():
            found.add(path)
    for name in TREES:
        parent = root / name
        if parent.is_symlink():
            raise RuntimeError(f"input tree must not be a symlink: {parent}")
        if not parent.exists():
            continue
        for directory, subdirectories, files in os.walk(parent, followlinks=False):
            subdirectories[:] = sorted(d for d in subdirectories if d != "__pycache__")
            for child in subdirectories:
                if (Path(directory) / child).is_symlink():
                    raise RuntimeError(f"input directory must not be a symlink: {directory}/{child}")
            for child in files:
                if not child.endswith((".pyc", ".pyo")):
                    found.add(Path(directory) / child)
    for pattern in FLAT_GLOBS:
        found.update(root.glob(pattern))
    if not {root / "Cargo.toml", root / "Cargo.lock"} <= found:
        raise RuntimeError("Cargo.toml and Cargo.lock are required")
    return sorted(found)


def snapshot(root, archive=None):
    records = []
    tar = None
    raw = None
    zipped = None
    if archive is not None:
        raw = archive.open("xb")
        zipped = gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0)
        tar = tarfile.open(fileobj=zipped, mode="w")
    try:
        for path in input_paths(root):
            data, info = regular_bytes(path)
            name = path.relative_to(root).as_posix()
            records.append({"path": name, "bytes": len(data), "sha256": digest(data),
                            "mode": stat.S_IMODE(info.st_mode), "mtime_ns": info.st_mtime_ns})
            if tar is not None:
                member = tarfile.TarInfo(name)
                member.size, member.mode = len(data), stat.S_IMODE(info.st_mode)
                member.mtime, member.uid, member.gid = 0, 0, 0
                tar.addfile(member, io.BytesIO(data))
    finally:
        if tar is not None:
            tar.close()
            zipped.close()
            raw.close()
    return records


def changed_inputs(before, after):
    a, b = ({row["path"]: row for row in rows} for rows in (before, after))
    return [name for name in sorted(a.keys() | b.keys()) if a.get(name) != b.get(name)]


def external_config_paths(root, environment):
    candidates = set()
    for directory in (root, *root.parents):
        candidates.update(directory / ".cargo" / name for name in ("config", "config.toml"))
    cargo_home = environment.get("CARGO_HOME")
    if not cargo_home and environment.get("HOME"):
        cargo_home = str(Path(environment["HOME"]) / ".cargo")
    if cargo_home:
        candidates.update(Path(cargo_home) / name for name in ("config", "config.toml"))
    return sorted(candidates)


def external_configs(root, environment):
    # Config contents are not copied: a user-owned Cargo config can contain
    # credentials. Presence and hashes still bind resolution/build settings.
    return [{"path": str(path), "present": path.exists() or path.is_symlink(),
             **(file_record(path) if path.exists() or path.is_symlink() else {})}
            for path in external_config_paths(root, environment)]


def write_json(path, value):
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)


def run_command(command, root, environment, output, label, seconds):
    stdout, stderr = output / (label + ".stdout.log"), output / (label + ".stderr.log")
    started = time.monotonic()
    print(json.dumps({"stage": label, "state": "running", "command": command}), flush=True)
    failure = None
    with stdout.open("xb") as out, stderr.open("xb") as err:
        process = subprocess.Popen(command, cwd=root, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=out, stderr=err, start_new_session=True)
        while process.poll() is None:
            if time.monotonic() - started > seconds:
                failure = "command deadline exceeded"
            elif max(stdout.stat().st_size, stderr.stat().st_size) > MAX_LOG_BYTES:
                failure = "command output exceeded its bound"
            if failure:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                break
            try:
                process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
        code = process.wait()
    if max(stdout.stat().st_size, stderr.stat().st_size) > MAX_LOG_BYTES:
        failure = "command output exceeded its bound"
    result = {"label": label, "command": command, "cwd": str(root), "exit_code": code,
              "seconds": round(time.monotonic() - started, 3), "failure": failure,
              "stdout": {"path": stdout.name, **file_record(stdout)},
              "stderr": {"path": stderr.name, **file_record(stderr)}}
    write_json(output / (label + ".command.json"), result)
    print(json.dumps({"stage": label, "state": "complete", "exit_code": code,
                      "seconds": result["seconds"], "failure": failure}), flush=True)
    return result


def require_success(result):
    if result["exit_code"] != 0 or result["failure"]:
        raise RuntimeError(f"{result['label']} failed; retained command receipt and logs")


def target_key(target):
    kinds = [kind for kind in target["kind"] if kind in ("lib", "bin", "test", "example", "bench")]
    if len(kinds) != 1:
        raise RuntimeError(f"unsupported or ambiguous Cargo target: {target}")
    return kinds[0] + ":" + target["name"]


def cargo_artifacts(text, manifest, test_profile):
    result = {}
    finished = False
    for line in text.splitlines():
        if not line.strip():
            continue
        message = json.loads(line)
        if message.get("reason") == "build-finished":
            finished = message.get("success") is True
        if (message.get("reason") != "compiler-artifact"
                or message.get("manifest_path") != str(manifest)
                or message.get("profile", {}).get("test") is not test_profile
                or not message.get("executable")):
            continue
        key = target_key(message["target"])
        item = {"target": key, "executable": message["executable"],
                "profile": message["profile"], "features": message.get("features", []),
                "source": message["target"]["src_path"]}
        if key in result and result[key] != item:
            raise RuntimeError(f"two different executable artifacts for {key}")
        result[key] = item
    if not finished:
        raise RuntimeError("Cargo did not report a successful complete build")
    return result


def listed_tests(text):
    names = re.findall(r"^(.+): test$", text, re.MULTILINE)
    if re.search(r"^.+: benchmark$", text, re.MULTILINE):
        raise RuntimeError("benchmark harness needs a separate explicit qualification plan")
    if len(set(names)) != len(names):
        raise RuntimeError("duplicate test names in harness inventory")
    totals = re.findall(r"^(\d+) tests?, (\d+) benchmarks?$", text, re.MULTILINE)
    if len(totals) != 1 or tuple(map(int, totals[0])) != (len(names), 0):
        raise RuntimeError("harness inventory footer is missing or inconsistent")
    return sorted(names)


def parse_harness(text, planned=None, ignored=None):
    matches = SUMMARY.findall(text)
    if len(matches) != 1:
        raise RuntimeError(f"expected one unambiguous harness summary, observed {len(matches)}")
    state, passed, failed, skipped, measured, filtered = matches[0]
    result = dict(zip(("passed", "failed", "ignored", "measured", "filtered"),
                      map(int, (passed, failed, skipped, measured, filtered))))
    result["result"] = "PASS" if state == "ok" and result["failed"] == 0 else "FAIL"
    if result["measured"] or result["filtered"]:
        raise RuntimeError("a complete source gate cannot filter tests or count benchmarks")
    if planned is not None:
        statuses = TEST_LINE.findall(text)
        names = [name for name, _, _ in statuses]
        counts = Counter(status for _, status, _ in statuses)
        if sorted(names) != sorted(planned) or len(set(names)) != len(names):
            raise RuntimeError("executed test names differ from the complete harness inventory")
        if [counts["ok"], counts["FAILED"], counts["ignored"]] != [
                result["passed"], result["failed"], result["ignored"]]:
            raise RuntimeError("per-test observations disagree with the harness summary")
        actual_ignored = sorted(name for name, status, _ in statuses if status == "ignored")
        if actual_ignored != sorted(ignored or []):
            raise RuntimeError("ignored-test inventory changed during execution")
        result["ignored_tests"] = [{"name": name, "reason": reason or None}
                                   for name, status, reason in statuses if status == "ignored"]
    return result


def preserve_binary(source, destination):
    data, _ = regular_bytes(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    destination.chmod(0o755)
    if file_record(source)["sha256"] != digest(data) or file_record(destination)["sha256"] != digest(data):
        raise RuntimeError(f"binary changed during preservation: {source}")
    return {"path": str(destination), "bytes": len(data), "sha256": digest(data)}


def execute(args):
    root = args.repo.resolve()
    output = args.output.resolve()
    if output == root or root in output.parents:
        raise RuntimeError("qualification output must be outside the repository")
    output.mkdir(parents=True, exist_ok=False)
    environment = {key: value for key in SAFE_ENV if (value := os.environ.get(key)) is not None}
    environment.update(CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never",
                       RUST_TEST_THREADS="1", RUST_BACKTRACE="1", LC_ALL="C", LANG="C")
    cargo = Path(shutil.which(args.cargo) or args.cargo).resolve(strict=True)
    rustc, rustdoc = cargo.with_name("rustc"), cargo.with_name("rustdoc")
    environment.update(RUSTC=str(rustc), RUSTDOC=str(rustdoc))
    test_profile_flags = ["--release"] if args.test_profile == "release" else []
    report = {"schema_version": 1, "result": "INCOMPLETE", "started_at": utc(),
              "scope": "Optimized controller and serial host Rust target matrix from one frozen input set",
              "test_profile": args.test_profile,
              "native_execution": False, "native_ignored_tests_are_passes": False,
              "expected_controller_sha256": args.expected_controller_sha256,
              "repository": str(root), "commands": [], "targets": [],
              "environment": {key: value for key, value in environment.items() if key != "HOME"}}
    before = configs = None

    def command(argv, label, seconds=120):
        result = run_command([str(value) for value in argv], root, environment, output, label, seconds)
        report["commands"].append(result)
        return result

    def unchanged(label):
        current = snapshot(root)
        changed = changed_inputs(before, current)
        config_changed = external_configs(root, environment) != configs
        check = {"stage": label, "changed_paths": changed, "external_cargo_config_changed": config_changed}
        report.setdefault("input_checks", []).append(check)
        if changed or config_changed:
            raise RuntimeError(f"frozen input changed at {label}; start a new qualification run")

    try:
        before = snapshot(root, output / "frozen-inputs.tar.gz")
        configs = external_configs(root, environment)
        frozen = {"schema_version": 1, "captured_at": utc(), "repository": str(root),
                  "inputs": before, "external_cargo_configs": configs,
                  "input_scope": {"root_files": ROOT_FILES, "trees": TREES, "flat_globs": FLAT_GLOBS},
                  "snapshot": file_record(output / "frozen-inputs.tar.gz")}
        write_json(output / "frozen-inputs.json", frozen)
        report["frozen_manifest_sha256"] = file_record(output / "frozen-inputs.json")["sha256"]
        report["production_inputs"] = [row for row in before if row["path"].startswith(("src/", "web/"))
                                       or row["path"] in ("Cargo.toml", "Cargo.lock", "build.rs")]
        report["test_inputs"] = [row for row in before if row not in report["production_inputs"]]
        report["toolchain"] = {}
        for name, path in (("cargo", cargo), ("rustc", rustc), ("rustdoc", rustdoc)):
            result = command([path, "--version", "--verbose"], name + "-version")
            require_success(result)
            report["toolchain"][name] = {"path": str(path), **file_record(path),
                                         "version": (output / result["stdout"]["path"]).read_text()}
        meta_run = command([cargo, "metadata", "--locked", "--offline", "--no-deps",
                            "--format-version", "1"], "cargo-metadata")
        require_success(meta_run)
        metadata = json.loads((output / meta_run["stdout"]["path"]).read_text())
        packages = [p for p in metadata["packages"] if p["manifest_path"] == str(root / "Cargo.toml")]
        if len(packages) != 1:
            raise RuntimeError("expected exactly one root Cargo package")
        expected = sorted(target_key(t) for t in packages[0]["targets"] if t.get("test")
                          and t["kind"] != ["custom-build"])
        docs = [t for t in packages[0]["targets"] if t.get("doctest") and "lib" in t["kind"]]
        if len(docs) != 1:
            raise RuntimeError("this runner requires the single registered Aegis doctest target")
        report["expected_targets"] = expected + ["doc:" + docs[0]["name"]]
        unchanged("before-release-build")
        release = command([cargo, "build", "--locked", "--offline", "--release", "--bin", "aegis",
                           "--message-format=json"], "release-build", args.build_timeout)
        require_success(release)
        artifacts = cargo_artifacts((output / release["stdout"]["path"]).read_text(), root / "Cargo.toml", False)
        release_artifact = artifacts.get("bin:aegis")
        if release_artifact is None:
            raise RuntimeError("Cargo did not report the optimized Aegis binary")
        unchanged("after-release-build")
        report["controller"] = preserve_binary(Path(release_artifact["executable"]), output / "bin/aegis")
        if args.expected_controller_sha256 and report["controller"]["sha256"] != args.expected_controller_sha256:
            raise RuntimeError("optimized controller differs from the explicitly expected frozen release")
        version = command([output / "bin/aegis", "--version"], "controller-version")
        require_success(version)
        report["controller"]["version_output"] = (output / version["stdout"]["path"]).read_text().strip()
        write_json(output / "controller.json", {"controller": report["controller"],
                   "frozen_manifest_sha256": report["frozen_manifest_sha256"], "source_matrix_complete": False})
        print("CONTROLLER_READY " + json.dumps(report["controller"]), flush=True)
        build = command([cargo, "test", "--locked", "--offline", *test_profile_flags,
                         "--all-targets", "--no-run",
                         "--message-format=json"], "test-build", args.build_timeout)
        require_success(build)
        artifacts = cargo_artifacts((output / build["stdout"]["path"]).read_text(), root / "Cargo.toml", True)
        if sorted(artifacts) != expected:
            raise RuntimeError(f"Cargo artifact matrix differs from metadata: {sorted(artifacts)} != {expected}")
        unchanged("after-test-build")
        for key in expected:
            artifact = artifacts[key]
            executable = Path(artifact["executable"])
            slug = re.sub(r"[^A-Za-z0-9_-]", "-", key)
            # Pretty listing includes libtest's inventory footer, including for
            # an empty harness. Terse listing can be indistinguishable from no output.
            listing = command([executable, "--list", "--format=pretty"], slug + "-list")
            skipped = command([executable, "--ignored", "--list", "--format=pretty"], slug + "-ignored")
            require_success(listing)
            require_success(skipped)
            planned = listed_tests((output / listing["stdout"]["path"]).read_text())
            ignored = listed_tests((output / skipped["stdout"]["path"]).read_text())
            if not set(ignored) <= set(planned):
                raise RuntimeError("ignored tests are absent from the full target inventory")
            result = command([executable, "--test-threads=1", "--format=pretty", "--color=never"],
                             slug + "-run", args.test_timeout)
            entry = {**artifact, "binary": file_record(executable), "registered_tests": planned,
                     "command_receipt": result["label"] + ".command.json"}
            try:
                entry.update(parse_harness((output / result["stdout"]["path"]).read_text(), planned, ignored))
                if result["exit_code"] != 0 or result["failure"]:
                    entry["result"] = "FAIL"
            except Exception as error:
                entry.update(result="FAIL", parse_error=str(error))
            if ignored:
                entry["preserved_diagnostic"] = preserve_binary(executable, output / "diagnostics" / slug)
            report["targets"].append(entry)
            write_json(output / "source-results.json", report)
            unchanged("after-" + slug)
        doc_run = command([cargo, "test", "--locked", "--offline", *test_profile_flags, "--doc", "--",
                           "--test-threads=1", "--color=never"], "doctests", args.test_timeout)
        doc = {"target": "doc:" + docs[0]["name"], "command_receipt": "doctests.command.json"}
        try:
            doc.update(parse_harness((output / doc_run["stdout"]["path"]).read_text()))
            if doc_run["exit_code"] != 0 or doc_run["failure"]:
                doc["result"] = "FAIL"
        except Exception as error:
            doc.update(result="FAIL", parse_error=str(error))
        report["targets"].append(doc)
        unchanged("after-doctests")
        if file_record(output / "bin/aegis")["sha256"] != report["controller"]["sha256"]:
            raise RuntimeError("preserved release controller changed")
        report["production_inputs_unchanged"] = True
        report["all_inputs_unchanged"] = True
        for count in ("passed", "failed", "ignored"):
            report[count] = sum(t.get(count, 0) for t in report["targets"])
        report["suite_results"] = len(report["targets"])
        report["ignored_checks"] = [{"target": t["target"], **case}
                                    for t in report["targets"] for case in t.get("ignored_tests", [])]
        report["result"] = "PASS" if all(t["result"] == "PASS" for t in report["targets"]) else "FAIL"
    except Exception as error:
        report["result"] = "FAIL"
        report["error"] = str(error)
    finally:
        report["finished_at"] = utc()
        if before is not None:
            try:
                after = snapshot(root)
                write_json(output / "inputs-after.json", after)
                report["final_changed_paths"] = changed_inputs(before, after)
                report["all_inputs_unchanged"] = not report["final_changed_paths"] and external_configs(root, environment) == configs
                report["production_inputs_unchanged"] = not any(
                    name.startswith(("src/", "web/")) or name in ("Cargo.toml", "Cargo.lock", "build.rs")
                    for name in report["final_changed_paths"]) and external_configs(root, environment) == configs
                if not report["all_inputs_unchanged"]:
                    report["result"] = "FAIL"
            except Exception as error:
                report["all_inputs_unchanged"] = False
                report["final_input_check_error"] = str(error)
                report["result"] = "FAIL"
        report["logs"] = [{"path": p.name, **file_record(p)} for p in sorted(output.glob("*.log"))]
        write_json(output / "source-results.json", report)
        if "controller" in report:
            write_json(output / "controller.json", {"controller": report["controller"],
                       "frozen_manifest_sha256": report["frozen_manifest_sha256"],
                       "source_matrix_complete": report["result"] == "PASS",
                       "source_results_sha256": file_record(output / "source-results.json")["sha256"]})
    print(json.dumps({key: report.get(key) for key in ("result", "passed", "failed", "ignored",
                                                      "suite_results", "all_inputs_unchanged", "error")}), flush=True)
    return 0 if report["result"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--test-profile", choices=("debug", "release"), default="debug",
                        help="Cargo profile for the complete host test and doctest matrix (default: debug)")
    parser.add_argument("--expected-controller-sha256")
    parser.add_argument("--build-timeout", type=int, default=1800)
    parser.add_argument("--test-timeout", type=int, default=300)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if args.expected_controller_sha256 and not re.fullmatch(r"[0-9a-f]{64}", args.expected_controller_sha256):
        parser.error("--expected-controller-sha256 must be exactly 64 lowercase hexadecimal characters")
    if not args.execute:
        print(json.dumps({"mode": "plan_only", "inputs_frozen": False, "commands_executed": False,
                          "test_profile": args.test_profile,
                          "steps": ["capture input manifest and source archive", "record Cargo/rustc/rustdoc identities",
                                    "read Cargo target metadata", "build and preserve optimized aegis",
                                    "build all test targets without executing ignored diagnostics",
                                    "inventory and execute each harness once with --test-threads=1",
                                    "preserve ignored diagnostic binaries", "run doctests",
                                    "verify unchanged input set and emit aggregate receipts"]}, indent=2))
        return 0
    if args.output is None:
        parser.error("--execute requires a new --output directory outside the repository")
    if not 30 <= args.build_timeout <= 7200 or not 10 <= args.test_timeout <= 1800:
        parser.error("build/test deadlines are outside the bounded supported range")
    return execute(args)


if __name__ == "__main__":
    sys.exit(main())
