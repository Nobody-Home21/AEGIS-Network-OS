#!/usr/bin/env python3
"""Observe Squid's rotate signal using only an unreaped fixture-owned child.

This diagnostic never reads a service PID file and never signals a real proxy.
The child installs both historical Squid rotate handlers before reporting ready;
it remains owned and unreaped until the native signal command has finished.
"""
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time


CHILD = r"""
import os, signal
def observed(value, frame):
    os.write(1, ('SIGNAL=%d\n' % value).encode('ascii'))
signal.signal(signal.SIGUSR1, observed)
signal.signal(signal.SIGQUIT, observed)
os.write(1, b'READY\n')
while True:
    signal.pause()
"""


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_line(pipe, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    result = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(pipe, selectors.EVENT_READ)
        while len(result) < 256:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise RuntimeError("owned signal-probe child timed out")
            value = os.read(pipe.fileno(), 1)
            if not value:
                raise RuntimeError("owned signal-probe child exited before its receipt")
            result.extend(value)
            if value == b"\n":
                return result.decode("ascii").strip()
    raise RuntimeError("owned signal-probe child exceeded its receipt bound")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--helper-root", type=Path, required=True)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--library-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    program = args.binary.resolve(strict=True)
    mode = program.stat().st_mode
    if not stat.S_ISREG(mode) or not mode & 0o111 or mode & 0o6000:
        raise RuntimeError("signal probe needs an ordinary executable without set-ID bits")
    original = digest(program)
    for value in (program, args.helper_root, args.engine_root, args.library_root):
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(value)):
            raise RuntimeError("native diagnostic paths must be absolute and configuration-safe")
    user = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    if not all(re.fullmatch(r"[A-Za-z0-9_.-]+", name) for name in (user, group)):
        raise RuntimeError("current diagnostic account name is not configuration-safe")
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
                   "LD_LIBRARY_PATH": str(args.library_root)}
    with tempfile.TemporaryDirectory(prefix="aegis-squid-rotation-") as temporary:
        root = Path(temporary)
        config = root / "squid.conf"
        config.write_text(
            f"pid_filename {root}/owned-child.pid\n"
            "visible_hostname aegis-rotation-probe.invalid\n"
            "http_port 127.0.0.1:1\n"
            f"cache_effective_user {user}\ncache_effective_group {group}\n"
            "access_log none\ncache_store_log none\n"
            f"cache_log {root}/cache.log\n"
            f"unlinkd_program {args.helper_root}/usr/lib/squid/unlinkd\n"
            f"mime_table {args.engine_root}/usr/share/squid/mime.conf\n"
            f"icon_directory {args.engine_root}/usr/share/squid/icons\n"
            f"error_directory {args.engine_root}/usr/share/squid/errors/en\n"
            "pinger_enable off\n"
        )
        child = subprocess.Popen([sys.executable, "-u", "-c", CHILD],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, close_fds=True)
        try:
            assert child.stdout is not None
            if read_line(child.stdout, 5) != "READY":
                raise RuntimeError("owned signal-probe handlers were not ready")
            (root / "owned-child.pid").write_text(f"{child.pid}\n")
            # Do not reap the child before this native command finishes: even an
            # unexpected child exit must not permit PID reuse during the probe.
            result = subprocess.run([str(program), "-k", "rotate", "-f", str(config)],
                                    env=environment, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=15, check=False)
            if result.returncode != 0:
                raise RuntimeError(f"native rotate command failed: {result.stderr[-4096:]!r}")
            observed = read_line(child.stdout, 5)
            survived = child.poll() is None
            if observed != "SIGNAL=10" or not survived:
                raise RuntimeError(f"native rotate contract differs: {observed}; alive={survived}")
            if digest(program) != original:
                raise RuntimeError("native executable changed during its signal probe")
            proof = {"schema_version": 1, "kind": "aegis-owned-child-squid-rotation-probe",
                     "program_sha256": original, "native_exit": result.returncode,
                     "observed": observed, "child_survived": survived,
                     "signal": "SIGUSR1", "pid_source": "unreaped fixture-owned child",
                     "handlers_ready_before_native_command": True,
                     "native_stdout": result.stdout[-4096:].decode("utf-8", "replace"),
                     "native_stderr": result.stderr[-4096:].decode("utf-8", "replace"),
                     "probe_recipe_sha256": digest(Path(__file__))}
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(proof, indent=2) + "\n")
            print(json.dumps({"result": "PASS", "program_sha256": original,
                              "observed": observed, "child_survived": survived,
                              "receipt": str(args.output)}), flush=True)
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


if __name__ == "__main__":
    main()
