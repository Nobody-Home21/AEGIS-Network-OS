#!/usr/bin/env python3
"""Build the scoped Squid SAN correction from authenticated Debian sources.

No package is installed on the host. The build keeps the original Debian
security patches and emits only four explicit executable overrides; all other
native package provenance remains separate. A repeat invocation resumes the
same immutable prepared source and out-of-tree build.
"""
from __future__ import annotations

import argparse
import email.utils
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
PATCH = HERE / "utm-squid-patches/0001-strict-origin-ip-and-dns-san2.patch"
REPOSITORY = HERE / "squid-source-repository"
SOURCE_FILES = ("squid_6.13.orig.tar.xz", "squid_6.13-2+deb13u4.debian.tar.xz")
DESTINATIONS = {
    "usr/sbin/squid": "usr/sbin/squid",
    "usr/libexec/squid/security_file_certgen": "usr/lib/squid/security_file_certgen",
    "usr/lib/squid/unlinkd": "usr/lib/squid/unlinkd",
    "usr/lib/squid/pinger": "usr/lib/squid/pinger",
}


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def record(path: Path) -> dict:
    return {"bytes": path.stat().st_size, "sha256": digest(path)}


def source_digest(root: Path) -> str:
    records = []
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            records.append((name, "symlink", os.readlink(path)))
        elif path.is_file():
            records.append((name, "file", digest(path)))
    return hashlib.sha256(json.dumps(records, separators=(",", ":")).encode()).hexdigest()


def merge_view(source: Path, destination: Path) -> None:
    """Expose verified headers/libraries without copying or changing inputs."""
    destination.mkdir(parents=True, exist_ok=True)
    for entry in source.iterdir():
        target = destination / entry.name
        if entry.is_dir() and not entry.is_symlink():
            merge_view(entry, target)
        elif target.exists() or target.is_symlink():
            if entry.is_symlink():
                if not target.is_symlink() or os.readlink(target) != os.readlink(entry):
                    raise RuntimeError(f"conflicting dependency symlink: {target}")
            elif not target.is_file() or digest(target) != digest(entry):
                raise RuntimeError(f"conflicting dependency file: {target}")
        elif entry.is_symlink():
            link = os.readlink(entry)
            if link.startswith("/"):
                raise RuntimeError(f"absolute dependency symlink requires review: {entry}")
            target.symlink_to(link)
        elif entry.is_file():
            target.symlink_to(entry.resolve())
        else:
            raise RuntimeError(f"unexpected dependency object: {entry}")


def run_logged(args: list[str], cwd: Path, environment: dict, log: Path, timeout: int) -> None:
    with log.open("wb") as output:
        result = subprocess.run(args, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"native build phase failed ({result.returncode}); see {log}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--build-dependency-root", type=Path, required=True)
    parser.add_argument("--build-root", type=Path, required=True)
    args = parser.parse_args()
    for name in ("source_dir", "engine_root", "build_dependency_root", "build_root"):
        value = getattr(args, name).resolve()
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(value)):
            raise RuntimeError("native build paths must be absolute and configuration-safe")
        setattr(args, name, value)
    subprocess.run(["python3", str(HERE / "verify-squid-source.py"), "--source-dir",
                    str(args.source_dir)], check=True)
    root = args.build_root
    root.mkdir(parents=True, exist_ok=True)
    source = root / "source/squid-6.13"
    build = root / "build"
    build.mkdir(exist_ok=True)
    proof = {
        "source_lock_sha256": digest(REPOSITORY / "SOURCE-LOCK.json"),
        "source_verification_sha256": digest(REPOSITORY / "VERIFICATION.json"),
        "build_dependencies_lock_sha256": digest(REPOSITORY / "BUILD-DEPENDENCIES.json"),
        "build_dependencies_verification_sha256": digest(REPOSITORY / "BUILD-DEPENDENCIES-VERIFICATION.json"),
        "local_patch_sha256": digest(PATCH),
    }
    prepared = root / "prepared-source.json"
    if prepared.exists():
        previous = json.loads(prepared.read_text())
        if previous["proof"] != proof or previous["tree_sha256"] != source_digest(source):
            raise RuntimeError("prepared source or provenance changed; use a fresh build root")
        applied = previous["debian_patches"]
    else:
        if source.exists():
            raise RuntimeError("unowned source directory exists")
        source.parent.mkdir(exist_ok=True)
        with tarfile.open(args.source_dir / SOURCE_FILES[0]) as archive:
            archive.extractall(source.parent, filter="data")
        with tarfile.open(args.source_dir / SOURCE_FILES[1]) as archive:
            archive.extractall(source, filter="data")
        applied = []
        for line in (source / "debian/patches/series").read_text().splitlines():
            name = line.strip()
            if not name or name.startswith("#"):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                raise RuntimeError("unexpected Debian patch-series entry")
            patch = source / "debian/patches" / name
            subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(patch)],
                           cwd=source, check=True, stdout=subprocess.DEVNULL)
            applied.append({"path": name, "sha256": digest(patch)})
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(PATCH)],
                       cwd=source, check=True, stdout=subprocess.DEVNULL)
        prepared.write_text(json.dumps({"proof": proof, "tree_sha256": source_digest(source),
                                       "debian_patches": applied}, indent=2) + "\n")
    view = root / "dependency-view"
    for dependency in (args.engine_root, args.build_dependency_root):
        for relative in ("usr/include", "usr/lib/x86_64-linux-gnu", "usr/share/pkgconfig"):
            if (dependency / relative).is_dir():
                merge_view(dependency / relative, view / relative)
    compiler = shutil.which("g++")
    if not compiler:
        raise RuntimeError("a local C++ compiler is required")
    compiler_path = Path(compiler).resolve()
    compiler_version = subprocess.check_output([compiler, "--version"], text=True).splitlines()[0]
    release = (HERE / "native-engine-repository/trixie-InRelease").read_text()
    date = re.search(r"^Date: (.+)$", release, re.M)
    if not date:
        raise RuntimeError("verified repository date is unavailable")
    epoch = int(email.utils.parsedate_to_datetime(date.group(1)).timestamp())
    hardening = "-O2 -g0 -fstack-protector-strong -fstack-clash-protection -fcf-protection -Wformat -Werror=format-security -Wno-error=deprecated-declarations"
    flags = {
        "CFLAGS": hardening + f" -ffile-prefix-map={root}=/usr/src/aegis-squid",
        "CXXFLAGS": hardening + f" -ffile-prefix-map={root}=/usr/src/aegis-squid",
        "CPPFLAGS": f"-D_FORTIFY_SOURCE=2 -I{view}/usr/include -I{view}/usr/include/x86_64-linux-gnu",
        "LDFLAGS": f"-Wl,-z,relro -Wl,-z,now -L{view}/usr/lib/x86_64-linux-gnu",
    }
    environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C", "LC_ALL": "C",
                   "TZ": "UTC", "SOURCE_DATE_EPOCH": str(epoch), **flags,
                   "PKG_CONFIG_SYSROOT_DIR": str(view),
                   "PKG_CONFIG_LIBDIR": f"{view}/usr/lib/x86_64-linux-gnu/pkgconfig:{view}/usr/share/pkgconfig",
                   "LD_LIBRARY_PATH": str(view / "usr/lib/x86_64-linux-gnu")}
    options = [
        "--prefix=/usr", "--libdir=/usr/lib/x86_64-linux-gnu", "--datadir=/usr/share/squid",
        "--sysconfdir=/etc/squid", "--libexecdir=/usr/lib/squid", "--localstatedir=/var",
        "--runstatedir=/run", "--disable-maintainer-mode", "--disable-dependency-tracking",
        "--disable-strict-error-checking", "--disable-translation", "--disable-arch-native",
        "--enable-inline", "--with-build-environment=default", "--enable-async-io=8",
        "--enable-storeio=ufs,aufs,diskd,rock", "--enable-removal-policies=lru,heap",
        "--enable-delay-pools", "--enable-cache-digests", "--enable-icap-client",
        "--enable-follow-x-forwarded-for", "--enable-auth-basic=none", "--enable-auth-digest=none",
        "--enable-auth-negotiate=none", "--enable-auth-ntlm=none", "--enable-external-acl-helpers=none",
        "--enable-security-cert-validators=fake", "--enable-storeid-rewrite-helpers=file",
        "--enable-url-rewrite-helpers=fake", "--enable-eui", "--enable-icmp", "--enable-zph-qos",
        "--enable-ecap", "--with-swapdir=/var/spool/squid", "--with-logdir=/var/log/squid",
        "--with-pidfile=/run/squid.pid", "--with-filedescriptors=65536", "--with-large-files",
        "--with-default-user=proxy", "--disable-esi", "--enable-linux-netfilter", "--with-systemd",
        "--with-openssl", "--enable-ssl-crtd",
        "--enable-build-info=AEGIS Debian 6.13-2+deb13u4 strict origin SAN validation 2",
    ]
    invocation = {"configure_arguments": options, "environment": environment,
                  "compiler": {"path": str(compiler_path), "version": compiler_version, **record(compiler_path)},
                  "jobs": 1, "recipe_sha256": digest(Path(__file__)), "proof": proof}
    (root / "build-invocation.json").write_text(json.dumps(invocation, indent=2) + "\n")
    run_logged([str(source / "configure"), *options], build, environment, root / "configure.log", 600)
    run_logged(["make", "-j1"], build, environment, root / "make.log", 7200)
    stage = root / "install-stage"
    stage.mkdir(exist_ok=True)
    run_logged(["make", "-j1", f"DESTDIR={stage}", "install"], build, environment, root / "install.log", 600)
    output = root / "override-root"
    manifest_path = root / "utm-squid-override.json"
    staging = root / "override-root-staging"
    pending_manifest = root / "utm-squid-override.pending.json"
    if any(path.exists() or path.is_symlink() for path in
           (output, manifest_path, staging, pending_manifest)):
        raise RuntimeError("refusing to replace a published or interrupted native override")
    config = (build / "include/autoconf.h").read_text()
    compiled_macros = ("USE_OPENSSL", "USE_SSL_CRTD", "ICAP_CLIENT",
                       "HAVE_DISKIO_MODULE_AIO", "HAVE_DISKIO_MODULE_DISKTHREADS")
    for macro in compiled_macros:
        if not re.search(r"^#define " + macro + r" 1$", config, re.M):
            raise RuntimeError(f"required native feature was not compiled: {macro}")
    files = {}
    for destination, installed in DESTINATIONS.items():
        item = stage / installed
        if not item.is_file() or item.is_symlink():
            raise RuntimeError(f"expected installed regular executable missing: {installed}")
        with item.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise RuntimeError(f"installed native executable is not ELF: {installed}")
        target = staging / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item, target)
        target.chmod(0o755)
        files[destination] = {"path": destination, **record(target)}
    from native_squid_override import load, native_features
    version = native_features(staging / "usr/sbin/squid", environment)
    (root / "squid-version.txt").write_text(version)
    metadata = staging / "metadata"
    metadata.mkdir()
    copied_patch = metadata / PATCH.name
    shutil.copyfile(PATCH, copied_patch)
    rotation = metadata / "rotation-probe.json"
    subprocess.run(["python3", str(HERE / "probe-squid-rotate.py"),
                    "--binary", str(staging / "usr/sbin/squid"),
                    "--helper-root", str(staging), "--engine-root", str(args.engine_root),
                    "--library-root", str(view / "usr/lib/x86_64-linux-gnu"),
                    "--output", str(rotation)], check=True, timeout=40)
    source_lock = json.loads((REPOSITORY / "SOURCE-LOCK.json").read_text())
    native_inputs = {name: record(args.source_dir / name) for name in source_lock["files"]}
    if native_inputs != source_lock["files"]:
        raise RuntimeError("authenticated source artifacts changed during native compilation")
    current_proof = {
        "source_lock_sha256": digest(REPOSITORY / "SOURCE-LOCK.json"),
        "source_verification_sha256": digest(REPOSITORY / "VERIFICATION.json"),
        "build_dependencies_lock_sha256": digest(REPOSITORY / "BUILD-DEPENDENCIES.json"),
        "build_dependencies_verification_sha256": digest(REPOSITORY / "BUILD-DEPENDENCIES-VERIFICATION.json"),
        "local_patch_sha256": digest(PATCH),
    }
    if current_proof != proof:
        raise RuntimeError("native build provenance changed during compilation")
    manifest = {
        "schema_version": 1, "kind": "aegis-source-built-squid-override",
        "source_version": "6.13-2+deb13u4",
        "local_version": "6.13-2+deb13u4+aegis-san2",
        "source_verification_sha256": proof["source_verification_sha256"],
        "files": files,
        "local_patch": {"path": copied_patch.relative_to(staging).as_posix(), **record(copied_patch)},
        "rotation_probe": {"path": rotation.relative_to(staging).as_posix(), **record(rotation)},
        "runtime_contract": {"openssl": True, "ssl_crtd": True, "icap": True,
                             "rock": True, "async_io": True, "rotate_signal": "SIGUSR1"},
        "compiled_macros": list(compiled_macros),
        "source": {"proof": proof, "archives": native_inputs, "debian_patches": applied,
                   "prepared_tree_sha256": json.loads(prepared.read_text())["tree_sha256"]},
        "build": invocation,
        "verifiers": {name: record(HERE / name) for name in
                      ("verify-squid-source.py", "native_squid_override.py", "probe-squid-rotate.py")},
        "features": ["openssl", "ssl-bump", "ssl-crtd", "icap", "rock", "aio", "diskthreads",
                     "ecap", "authentication-schemes"],
        "unchanged_package_helpers": "Original signed Debian helper binaries remain separately packaged; authentication schemes stay enabled.",
        "logs": {name: record(root / name) for name in
                 ("configure.log", "make.log", "install.log", "squid-version.txt")},
    }
    earlier = root / "attempt1"
    if earlier.is_dir():
        manifest["prior_attempt"] = {item.name: record(item) for item in sorted(earlier.iterdir())
                                     if item.is_file() and not item.is_symlink()}
    pending_manifest.write_text(json.dumps(manifest, indent=2) + "\n")
    load(staging, pending_manifest, REPOSITORY / "VERIFICATION.json", "6.13-2+deb13u4")
    staging.rename(output)
    pending_manifest.rename(manifest_path)
    print(json.dumps({"override_root": str(output), "manifest": str(manifest_path),
                      "manifest_sha256": digest(manifest_path), "files": files}), flush=True)


if __name__ == "__main__":
    main()
