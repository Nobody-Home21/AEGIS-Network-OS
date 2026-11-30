#!/usr/bin/env python3
"""Package exact sources and reproduction inputs for the local Squid correction.

The archive is curated from the authenticated source lock and completed native
build receipt. It does not traverse runtime state or collect signing material.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[1]
VALIDATION = ROOT / 'appliance/validation'


def identity(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected an ordinary package input: ' + str(path))
    with path.open('rb') as source:
        digest = hashlib.file_digest(source, 'sha256').hexdigest()
    return {'bytes': path.stat().st_size, 'sha256': digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--build-root', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    proof_root = VALIDATION / 'squid-source-repository'
    lock = json.loads((proof_root / 'SOURCE-LOCK.json').read_text())
    receipt = args.build_root / 'utm-squid-override.json'
    build = json.loads(receipt.read_text())
    if (build.get('kind') != 'aegis-source-built-squid-override'
            or build.get('source_version') != lock['version']
            or build.get('local_version') != '6.13-2+deb13u4+aegis-san2'
            or build['build']['recipe_sha256'] != identity(VALIDATION / 'build-utm-squid-san2.py')['sha256']):
        raise ValueError('Source collection does not match the completed native build')
    patch = VALIDATION / 'utm-squid-patches/0001-strict-origin-ip-and-dns-san2.patch'
    expected_proof = {
        'source_lock_sha256': identity(proof_root / 'SOURCE-LOCK.json')['sha256'],
        'source_verification_sha256': identity(proof_root / 'VERIFICATION.json')['sha256'],
        'build_dependencies_lock_sha256': identity(proof_root / 'BUILD-DEPENDENCIES.json')['sha256'],
        'build_dependencies_verification_sha256': identity(proof_root / 'BUILD-DEPENDENCIES-VERIFICATION.json')['sha256'],
        'local_patch_sha256': identity(patch)['sha256'],
    }
    if (build.get('source', {}).get('proof') != expected_proof
            or build['build'].get('proof') != expected_proof
            or build.get('source_verification_sha256') != expected_proof['source_verification_sha256']
            or build.get('local_patch', {}).get('path') != 'metadata/' + patch.name
            or '--enable-build-info=AEGIS Debian 6.13-2+deb13u4 strict origin SAN validation 2'
                not in build['build'].get('configure_arguments', [])):
        raise ValueError('SAN2 source, patch, dependency or build-info identity differs from the completed build')
    subprocess.run(['python3', str(VALIDATION / 'verify-squid-source.py'),
                    '--source-dir', str(args.source_dir)], check=True)
    inputs = {}

    def add(name, path, expected=None):
        if name in inputs:
            raise ValueError('Duplicate source collection input: ' + name)
        actual = identity(path)
        if expected is not None and actual != expected:
            raise ValueError('Source collection input changed: ' + name)
        inputs[name] = {'source': path, **actual}

    for name, expected in lock['files'].items():
        if build['source']['archives'].get(name) != expected:
            raise ValueError('Build source identity differs from authenticated source lock')
        add('sources/' + name, args.source_dir / name, expected)
    scripts = ['build-utm-squid-san2.py', 'verify-squid-source.py', 'native_squid_override.py',
               'probe-squid-rotate.py', 'fetch-native-engines.py']
    for name in scripts:
        expected = build.get('verifiers', {}).get(name)
        add('aegis/appliance/validation/' + name, VALIDATION / name, expected)
    for name in ['native-engine-packages.json', 'native-engine-source-origins.json']:
        add('aegis/appliance/validation/' + name, VALIDATION / name)
    for directory in ['native-engine-repository', 'squid-source-repository']:
        for path in sorted((VALIDATION / directory).rglob('*')):
            if path.is_dir() and not path.is_symlink():
                continue
            add('aegis/' + path.relative_to(ROOT).as_posix(), path)
    add('aegis/' + patch.relative_to(ROOT).as_posix(), patch,
        {key: build['local_patch'][key] for key in ['bytes', 'sha256']})
    add('receipts/utm-squid-override.json', receipt)
    for name in ['prepared-source.json', 'build-invocation.json']:
        add('receipts/' + name, args.build_root / name)
    if set(build['logs']) != {'configure.log', 'make.log', 'install.log', 'squid-version.txt'}:
        raise ValueError('Unexpected native build log inventory')
    for name, expected in build['logs'].items():
        add('receipts/' + name, args.build_root / name, expected)
    for name, expected in build.get('prior_attempt', {}).items():
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}', name):
            raise ValueError('Unexpected prior-attempt file name')
        add('receipts/attempt1/' + name, args.build_root / 'attempt1' / name, expected)
    probe = build['rotation_probe']
    add('receipts/rotation-probe.json', args.build_root / 'override-root' / probe['path'],
        {key: probe[key] for key in ['bytes', 'sha256']})
    upstream = args.build_root / 'source/squid-6.13'
    for source, name in [('COPYING', 'COPYING'), ('README', 'upstream-README'),
                         ('CONTRIBUTORS', 'CONTRIBUTORS'), ('debian/copyright', 'Debian-copyright')]:
        add('notices/' + name, upstream / source)
    add('aegis/scripts/package-squid-san2-source.py', Path(__file__))
    readme = '''AEGIS local Squid correction: exact corresponding source inputs

This collection accompanies the source-built Squid 6.13-2+deb13u4+aegis-san2
executables in the engineering appliance. It preserves the original upstream
archive, all Debian changes, and the additional strict IP/DNS identity patch.
The modification was prepared for AEGIS on 2026-11-25. It changes the origin
certificate identity check and normalizes only TLS connection identities. Valid
URI-bracketed IPv6 addresses are checked as IP SANs and never sent as DNS SNI;
malformed brackets, embedded binary SNI NULs, overlong identities and unexpected
native numeric-parser errors are refused. The surrounding certificate-chain
verification and generic certificate-name ACL matchers are retained.

The Debian InRelease signature binds the source index and all four source files.
The upstream .asc file is preserved, but no separate upstream signature check is
claimed. Authentication, successful compilation and native behavioral tests are
distinct evidence. Read the release qualification record for runtime outcomes.

Reproduction requires an ordinary Linux development host, Python 3.12 or newer,
sqv and an independently trusted Debian archive keyring, dpkg-deb, GNU patch,
make, a C/C++ compiler and the usual autotools/pkg-config build tools. The exact
compiler, configure flags, dependency package identities and logs are recorded.
The recipes extract dependencies into private roots; they do not install host
packages or execute package maintainer scripts. No byte-for-byte reproducibility
across different compilers or hosts is asserted.

From this collection root, prepare the separately pinned native and build roots:

  python3 aegis/appliance/validation/fetch-native-engines.py --output native
  python3 aegis/appliance/validation/fetch-native-engines.py --output build-deps --lock aegis/appliance/validation/squid-source-repository/BUILD-DEPENDENCIES.json
  python3 aegis/appliance/validation/build-utm-squid-san2.py --source-dir sources --engine-root native/engines-root --build-dependency-root build-deps/engines-root --build-root rebuilt-squid

The source verifier defaults to offline verification. Dependency recovery uses
the recorded repository and rejects files that differ from the signed index.
Preserve the complete AEGIS project source and its separate source-profile
recipes. This archive covers the locally modified Squid source and reproduction
metadata; it is not a complete source collection for every appliance dependency.
Upstream and Debian license/copyright notices are included unchanged.
'''.encode()
    manifest = {
        'schema_version': 1,
        'kind': 'aegis-squid-corresponding-source-inputs',
        'local_version': build['local_version'],
        'native_build_manifest': identity(receipt),
        'source_archives_authenticated': True,
        'runtime_state_or_private_signing_material_collected': False,
        'files': {name: {key: value[key] for key in ['bytes', 'sha256']}
                  for name, value in inputs.items()},
        'readme_sha256': hashlib.sha256(readme).hexdigest(),
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + '\n').encode()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    archive = args.output_dir / 'aegis-squid-6.13-deb13u4-san2-corresponding-source.tar.gz'
    prefix = 'aegis-squid-6.13-deb13u4-san2/'
    with archive.open('xb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as compressed:
            with tarfile.open(mode='w|', fileobj=compressed) as output:
                for name, value in sorted(inputs.items()):
                    if identity(value['source']) != {key: value[key] for key in ['bytes', 'sha256']}:
                        raise ValueError('Source input changed during packaging: ' + name)
                    info = tarfile.TarInfo(prefix + name)
                    info.size = value['bytes']
                    info.mode = 0o755 if value['source'].stat().st_mode & 0o111 else 0o644
                    with value['source'].open('rb') as data:
                        output.addfile(info, data)
                for name, data in [('README.txt', readme), ('MANIFEST.json', manifest_bytes)]:
                    info = tarfile.TarInfo(prefix + name)
                    info.size, info.mode = len(data), 0o644
                    output.addfile(info, io.BytesIO(data))
    # Read back every archived byte and identity before emitting a completion receipt.
    expected = dict(manifest['files'])
    expected['README.txt'] = {'bytes': len(readme), 'sha256': hashlib.sha256(readme).hexdigest()}
    expected['MANIFEST.json'] = {'bytes': len(manifest_bytes), 'sha256': hashlib.sha256(manifest_bytes).hexdigest()}
    seen = set()
    with tarfile.open(archive, 'r:gz') as stored:
        for item in stored:
            if not item.isfile() or not item.name.startswith(prefix):
                raise ValueError('Unexpected archived object')
            name = item.name[len(prefix):]
            if name in seen or name not in expected:
                raise ValueError('Unexpected or duplicate archived path')
            seen.add(name)
            with stored.extractfile(item) as data:
                actual = {'bytes': item.size, 'sha256': hashlib.file_digest(data, 'sha256').hexdigest()}
            if actual != expected[name]:
                raise ValueError('Archived source readback differs: ' + name)
    if seen != set(expected):
        raise ValueError('Incomplete source archive')
    report = {'result': 'PASS', 'archive': archive.name, **identity(archive),
              'files_verified': len(seen), 'native_build_manifest': identity(receipt),
              'scope': 'Exact corresponding Squid source inputs and build metadata; runtime qualification is separate'}
    archive.with_suffix('.receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
