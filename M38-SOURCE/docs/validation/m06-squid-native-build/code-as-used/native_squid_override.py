"""Validate the narrow, source-built Squid replacement used by engineering images.

The original signed Debian package closure remains separately recorded.  This
module accepts only the four deliberately rebuilt Squid executables and their
local patch; it cannot graft arbitrary destinations into an appliance image.
"""
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess


DESTINATIONS = frozenset({
    'usr/sbin/squid',
    'usr/libexec/squid/security_file_certgen',
    'usr/lib/squid/unlinkd',
    'usr/lib/squid/pinger',
})
CONTRACT = {'openssl': True, 'ssl_crtd': True, 'icap': True, 'rock': True,
            'async_io': True, 'rotate_signal': 'SIGUSR1'}


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def checked_file(root, record, *, executable=False):
    if not isinstance(record, dict) or not isinstance(record.get('path'), str):
        raise ValueError('Squid replacement needs an explicit relative file path')
    relative = Path(record['path'])
    if (relative.is_absolute() or not relative.parts or '..' in relative.parts
            or any(part in ('', '.') for part in relative.parts)
            or str(relative) != record['path']):
        raise ValueError('Invalid relative Squid replacement path')
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError('Squid replacement may not traverse symbolic links')
    if not path.is_file() or not path.resolve().is_relative_to(root):
        raise ValueError('Squid replacement is not an ordinary contained file')
    size = record.get('bytes')
    bound = 100 * 1024 * 1024 if executable else 1024 * 1024
    if (type(size) is not int or not 0 < size <= bound
            or path.stat().st_size != size
            or not isinstance(record.get('sha256'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', record['sha256'])
            or digest(path) != record['sha256']):
        raise ValueError('Squid replacement size or digest differs from its manifest')
    if executable:
        mode = path.stat().st_mode
        with path.open('rb') as source:
            elf = source.read(4)
        if elf != b'\x7fELF' or not mode & 0o111 or mode & 0o6000:
            raise ValueError('Squid replacement must be an executable ELF without set-ID bits')
    return path


def load(root, manifest_path, source_verification, expected_version):
    root = Path(root)
    manifest_path = Path(manifest_path)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Squid replacement root must be an ordinary directory')
    root = root.resolve()
    if (manifest_path.is_symlink() or not manifest_path.is_file()
            or not 0 < manifest_path.stat().st_size <= 1024 * 1024):
        raise ValueError('Squid replacement manifest must be an ordinary bounded file')
    proof = json.loads(manifest_path.read_text())
    trusted = json.loads(Path(source_verification).read_text())
    if (proof.get('kind') != 'aegis-source-built-squid-override'
            or proof.get('source_version') != expected_version
            or proof.get('source_verification_sha256') != digest(source_verification)
            or trusted.get('result') != 'PASS'
            or trusted.get('inrelease_signature_verified') is not True
            or trusted.get('package') != 'squid'
            or trusted.get('version') != expected_version):
        raise ValueError('Squid source identity does not match the verified source repository')
    files = proof.get('files')
    if not isinstance(files, dict) or set(files) != DESTINATIONS:
        raise ValueError('Squid replacement must contain exactly the four supported destinations')
    if any(not isinstance(record, dict) or record.get('path') != destination
           for destination, record in files.items()):
        raise ValueError('Every Squid replacement source path must equal its canonical destination')
    contract = proof.get('runtime_contract')
    if (not isinstance(contract, dict) or set(contract) != set(CONTRACT)
            or any(type(contract[key]) is not type(value) or contract[key] != value
                   for key, value in CONTRACT.items())):
        raise ValueError('Squid replacement does not preserve the native service contract')
    paths = {destination: checked_file(root, record, executable=True)
             for destination, record in files.items()}
    patch = checked_file(root, proof.get('local_patch'))
    probe_path = checked_file(root, proof.get('rotation_probe'))
    probe = json.loads(probe_path.read_text())
    if (probe.get('program_sha256') != files['usr/sbin/squid']['sha256']
            or type(probe.get('native_exit')) is not int or probe['native_exit'] != 0
            or probe.get('observed') != 'SIGNAL=10' or probe.get('child_survived') is not True):
        raise ValueError('Squid replacement lacks a matching successful native rotation-signal probe')
    return proof, paths, patch, probe_path


def native_features(binary, environment):
    result = subprocess.run([str(binary), '-v'], env=environment,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=15, check=False)
    if result.returncode != 0 or len(result.stdout) > 256 * 1024:
        raise ValueError('Source-built Squid feature query failed or exceeded its bound')
    report = result.stdout.decode('utf-8', 'strict')
    versions = [line.strip() for line in report.splitlines()
                if line.strip().startswith('Squid Cache: Version')]
    if versions != ['Squid Cache: Version 6.13'] or 'This binary uses OpenSSL ' not in report:
        raise ValueError('Source-built Squid version or TLS backend differs from the pinned engine')
    prefix = 'configure options: '
    if prefix not in report:
        raise ValueError('Source-built Squid did not report its configuration')
    flags = shlex.split(report.split(prefix, 1)[1])
    enabled = {flag.split('=', 1)[0]: flag.partition('=')[2] for flag in flags if flag.startswith('--')}
    for flag in ['--with-openssl', '--enable-ssl-crtd', '--enable-icap-client', '--enable-async-io']:
        if flag not in enabled or enabled[flag] in ('no', '0'):
            raise ValueError('Source-built Squid lacks a required native feature: ' + flag)
    if 'rock' not in enabled.get('--enable-storeio', '').split(','):
        raise ValueError('Source-built Squid lacks the supported Rock store')
    if any(flag in enabled for flag in ['--without-openssl', '--disable-ssl-crtd',
                                       '--disable-icap-client', '--disable-async-io']):
        raise ValueError('Source-built Squid disables a required native feature')
    return report
