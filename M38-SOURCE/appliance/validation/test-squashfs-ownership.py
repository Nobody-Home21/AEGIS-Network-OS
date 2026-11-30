#!/usr/bin/env python3
"""Prove real SquashFS metadata independently of the build user's identity."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error('The regression must run as an unprivileged build user')
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    builder = Path(__file__).with_name('build-squashfs-root.py')
    spec = importlib.util.spec_from_file_location('aegis_ownership_builder', builder)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    tool_root = args.tool_root.resolve()
    make = tool_root / 'usr/bin/mksquashfs'
    read = tool_root / 'usr/bin/unsquashfs'
    env = dict(os.environ, LC_ALL='C', TZ='UTC',
               LD_LIBRARY_PATH=str(tool_root / 'usr/lib/x86_64-linux-gnu'))
    rows = {
        'usr': module.new_record('usr', stat.S_IFDIR | 0o777, uid=1000, gid=1000),
        'usr/bin': module.new_record('usr/bin', stat.S_IFDIR | 0o775, uid=1000, gid=1000),
        'usr/bin/aegis': module.new_record('usr/bin/aegis', stat.S_IFREG | 0o777,
                                         b'fixture controller\n', uid=1000, gid=1000),
        'service-data': module.new_record('service-data', stat.S_IFREG | 0o600,
                                         b'fixture non-root data\n', uid=65520, gid=65520),
    }
    module.normalize_authority_path(rows)
    results = {}
    for name in ['inherited-root-control', 'fixed-root']:
        image = args.output / (name + '.squashfs')
        command = module.root_image_command(make, image)
        if name == 'inherited-root-control':
            for option in ['-root-uid', '-root-gid']:
                index = command.index(option)
                del command[index:index + 2]
        with (args.output / (name + '.build.log')).open('wb') as log:
            process = subprocess.Popen(command, stdin=subprocess.PIPE,
                                       stdout=log, stderr=subprocess.STDOUT, env=env)
            try:
                module.tar_stream(rows, process.stdin)
                process.stdin.close()
                if process.wait(timeout=30):
                    raise RuntimeError('Native SquashFS construction failed')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        result = subprocess.run([str(read), '-lln', str(image)], env=env,
                                text=True, capture_output=True, check=True, timeout=30)
        (args.output / (name + '.metadata.txt')).write_text(result.stdout)
        parsed = {}
        for line in result.stdout.splitlines():
            match = re.fullmatch(r'([dlcbps-][rwxStTs-]{9})\s+(\d+)/(\d+)\s+\d+\s+\S+\s+\S+\s+(squashfs-root(?:/.*)?)', line)
            if match:
                parsed[match[4]] = {'mode': match[1], 'uid': int(match[2]), 'gid': int(match[3])}
        if set(parsed) != {'squashfs-root', 'squashfs-root/usr', 'squashfs-root/usr/bin',
                           'squashfs-root/usr/bin/aegis', 'squashfs-root/service-data'}:
            raise RuntimeError('Native SquashFS metadata did not contain exactly the expected paths')
        results[name] = {'image_sha256': digest(image), 'metadata': parsed}
    old = results['inherited-root-control']['metadata']
    new = results['fixed-root']['metadata']
    assert old['squashfs-root']['uid'] == os.getuid()
    assert old['squashfs-root']['gid'] == os.getgid()
    for path in ['squashfs-root', 'squashfs-root/usr', 'squashfs-root/usr/bin']:
        assert new[path] == {'mode': 'drwxr-xr-x', 'uid': 0, 'gid': 0}
    assert new['squashfs-root/usr/bin/aegis'] == {'mode': '-rwxr-xr-x', 'uid': 0, 'gid': 0}
    assert new['squashfs-root/service-data'] == {'mode': '-rw-------', 'uid': 65520, 'gid': 65520}
    report = {'schema_version': 1, 'result': 'PASS', 'checks': 4,
              'scope': 'Native SquashFS metadata; Keepalived retry remains a separate guest gate',
              'builder_sha256': digest(builder), 'test_sha256': digest(Path(__file__)),
              'mksquashfs_sha256': digest(make), 'unsquashfs_sha256': digest(read),
              'build_uid': os.getuid(), 'build_gid': os.getgid(), 'results': results}
    (args.output / 'RESULTS.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'checks': 4}))


if __name__ == '__main__':
    main()
