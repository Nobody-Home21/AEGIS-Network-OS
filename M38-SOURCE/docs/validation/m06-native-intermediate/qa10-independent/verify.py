#!/usr/bin/env python3
"""Read-only verification of the retained candidate10 QA derivatives."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
IMAGE = BASE / 'aegis-engineering06-candidate10'
TOOLS = BASE / 'aegis-tools/debian-root'
OUT = Path(__file__).resolve().parent
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC',
       'LD_LIBRARY_PATH': str(TOOLS / 'usr/lib/x86_64-linux-gnu')}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def identity(path):
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest(path)}


def verify_file(path, expected):
    actual = identity(path)
    assert actual['sha256'] == expected['sha256'], str(path)
    if 'bytes' in expected:
        assert actual['bytes'] == expected['bytes'], str(path)
    return actual


def cat(image, member):
    # This reads a file from an archive. It neither extracts an OS tree nor
    # executes anything contained in that image.
    return subprocess.run([str(TOOLS / 'usr/bin/unsquashfs'), '-cat',
                           str(image), member], env=ENV, capture_output=True,
                          check=True, timeout=30).stdout


def main():
    composition_path = IMAGE / 'qa-derivative-evidence/COMPOSITION.json'
    composition = json.loads(composition_path.read_bytes())
    assert composition['private_signing_material_accepted_or_included'] is False
    assert [item['label'] for item in composition['derivatives']] == ['base', '601', '602']
    original = [verify_file(IMAGE / name, {'sha256': expected})
                for name, expected in composition['original_payloads_unchanged'].items()]
    verify_file(IMAGE / 'IMAGE-MANIFEST.json', {'sha256': composition['image_manifest_sha256']})
    deriver = REPO / 'appliance/validation/derive-immutable-fixture.py'
    verify_file(deriver, {'sha256': composition['deriver_sha256']})
    controller = verify_file(REPO / 'bin/aegis', {'sha256': composition['controller_sha256']})
    original_release = json.loads(cat(IMAGE / 'rootfs.squashfs', 'etc/aegis/release.json'))
    original_trust_digest = hashlib.sha256(cat(IMAGE / 'rootfs.squashfs', 'etc/aegis/update-trust.json')).hexdigest()
    parser_path = REPO / 'appliance/validation/build-squashfs-root.py'
    spec = importlib.util.spec_from_file_location('aegis_qa10_readonly_bootstrap', parser_path)
    parser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parser)
    derivatives = []
    trust_digests = set()
    for item in composition['derivatives']:
        assert item['must_not_deploy'] is True
        directory = Path(item['directory'])
        receipt_path = directory / 'QA-DERIVATION.json'
        receipt_identity = verify_file(receipt_path, {'sha256': item['derivation_sha256']})
        receipt = json.loads(receipt_path.read_bytes())
        assert receipt['kind'] == 'qa-only-public-trust-derivative'
        assert receipt['must_not_deploy'] is True
        assert receipt['private_signing_material_included'] is False
        assert receipt['builder_sha256'] == composition['deriver_sha256']
        for key, source in [('iso_sha256', 'aegis-validation-x86_64-bios.iso'),
                            ('rootfs_sha256', 'rootfs.squashfs'),
                            ('initramfs_sha256', 'aegis-validation-initramfs.cpio.gz')]:
            assert receipt['baseline'][key] == composition['original_payloads_unchanged'][source]
        assert receipt['baseline']['controller_sha256'] == controller['sha256']
        assert set(item['files']) == {'vmlinuz', 'initramfs.gz', 'rootfs.squashfs'}
        assert receipt['files'] == item['files']
        files = [verify_file(directory / name, value) for name, value in item['files'].items()]
        assert item['files']['vmlinuz']['sha256'] == composition['original_payloads_unchanged']['vmlinuz']
        if 'iso' in item:
            files.append(verify_file(directory / 'aegis-validation-x86_64-bios.iso', item['iso']))
        immutable = json.loads((directory / 'immutable-root/BUILD-MANIFEST.json').read_bytes())
        assert immutable['runtime_qualified'] is False and immutable['secure_boot_verified'] is False
        assert immutable['input_initramfs_sha256'] != receipt['baseline']['full_archive_sha256']
        assert immutable['root_directory'] == {'uid': 0, 'gid': 0, 'mode': '0755'}
        for name, expected in immutable['files'].items():
            verify_file(directory / 'immutable-root' / name, expected)
            assert expected == item['files'][name]
        root = directory / 'rootfs.squashfs'
        actual_controller = hashlib.sha256(cat(root, 'usr/bin/aegis')).hexdigest()
        assert actual_controller == controller['sha256']
        trust_bytes = cat(root, 'etc/aegis/update-trust.json')
        trust = json.loads(trust_bytes)
        assert len(trust_bytes) <= 65536 and b'PRIVATE KEY' not in trust_bytes
        assert set(trust) == {'schema_version', 'keys'} and trust['schema_version'] == 1
        assert 1 <= len(trust['keys']) <= 16
        for key in trust['keys']:
            assert set(key) == {'id', 'public_key_hex', 'revoked', 'minimum_sequence'}
            assert re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key['id'])
            assert re.fullmatch(r'[0-9a-f]{64}', key['public_key_hex'])
            assert type(key['revoked']) is bool and type(key['minimum_sequence']) is int
            assert 0 < key['minimum_sequence'] < 2**64
        trust_digest = hashlib.sha256(trust_bytes).hexdigest()
        trust_digests.add(trust_digest)
        assert trust_digest != original_trust_digest
        release_bytes = cat(root, 'etc/aegis/release.json')
        release = json.loads(release_bytes)
        expected_release = dict(original_release)
        if item['label'] != 'base':
            expected_release.update(sequence=int(item['label']), version='0.6.0-lifecycle.' + item['label'])
        assert release == expected_release
        expected_changes = {'etc/aegis/update-trust.json'}
        if item['label'] != 'base':
            expected_changes.add('etc/aegis/release.json')
        assert {change['path'] for change in receipt['changes']} == expected_changes
        for change in receipt['changes']:
            actual = trust_bytes if change['path'].endswith('update-trust.json') else release_bytes
            assert hashlib.sha256(actual).hexdigest() == change['after_sha256']
            assert hashlib.sha256(cat(IMAGE / 'rootfs.squashfs', change['path'])).hexdigest() == change['before_sha256']
        bootstrap = parser.load_records(directory / 'initramfs.gz', item['files']['initramfs.gz']['sha256'])
        pin = bootstrap['etc/aegis/rootfs.sha256']['data'].decode().strip()
        assert pin == item['files']['rootfs.squashfs']['sha256']
        derivatives.append({'label': item['label'], 'must_not_deploy': True,
                            'receipt': receipt_identity, 'payloads': files,
                            'actual_controller_sha256': actual_controller,
                            'actual_public_trust_sha256': trust_digest,
                            'actual_release': release,
                            'bootstrap_pin_matches_rootfs': True,
                            'private_key_fields_accepted': False})
    assert len(trust_digests) == 1
    result = {'schema_version': 1, 'result': 'PASS',
              'scope': 'Read-only payload and selected protected-file verification of constructed QA derivatives; no native update, restore, boot or signing-key-custody claim.',
              'composition': identity(composition_path), 'verifier': identity(Path(__file__)),
              'archive_reader': identity(TOOLS / 'usr/bin/unsquashfs'),
              'original_payloads_verified': original, 'derivatives': derivatives,
              'original_production_files_changed': False,
              'new_guest_started': False, 'private_signing_keys_read': False,
              'native_lifecycle_results': 'PENDING separate execution'}
    (OUT / 'RESULTS.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'derivatives': len(derivatives),
                      'result_sha256': digest(OUT / 'RESULTS.json')}))


if __name__ == '__main__':
    main()
