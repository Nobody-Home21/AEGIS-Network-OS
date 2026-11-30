#!/usr/bin/env python3
"""Inert QA12 derivation controls: no image builders, guests or real private keys.

Public fixtures reproduce already reviewed public bytes. Malformed schema tests
use explicitly resealed synthetic fixtures to reach the schema boundary. Source
gate wiring tests stub only the trusted gate's results; they make no claim that
their tiny temporary input trees are source-qualified production artifacts.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('inert_qa12_preparation', HERE / 'prepare-qa12.py')
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)

PUBLIC_TRUST = {'schema_version': 1, 'keys': [{
    'id': 'aegis-engineering12-disposable-qa',
    'public_key_hex': '941cac12398b46bd3300a67c9cd736af84641c41e81f1ddf4a54b1338e5483d7',
    'revoked': False, 'minimum_sequence': 200}]}


def encoded(value):
    return (json.dumps(value, indent=2) + '\n').encode()


def identity(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def public_directory(root):
    public = root / 'public'
    public.mkdir()
    values = {'update-trust.json': PUBLIC_TRUST,
              'release-601.json': qa.release('601'), 'release-602.json': qa.release('602')}
    for name, value in values.items():
        data = encoded(value)
        if identity(data)['sha256'] != qa.PUBLIC_PINS[name]:
            raise AssertionError('The inert public fixture differs from its frozen pin')
        (public / name).write_bytes(data)
    return public


def arguments(root, public=None):
    return SimpleNamespace(source_dir=root / 'source', image_dir=root / 'production-image',
        tool_root=root / 'tools', previous_iso=root / 'preserved.iso',
        public_inputs=public or root / 'public', output=root / 'new-qa-output',
        source_manifest_sha256='1' * 64, controller_sha256='2' * 64,
        image_manifest_sha256='3' * 64, check_only=False, execute=True)


def record(data, mode='-rw-r--r--'):
    return {'mode': mode, 'owner': '0/0', 'size_or_device': str(len(data)),
            'timestamp': '1970-01-01 00:00', 'links': 1, 'sha256': identity(data)['sha256']}


def root_inventory():
    return {'': {'mode': 'drwxr-xr-x', 'owner': '0/0', 'size_or_device': '64',
                 'timestamp': '1970-01-01 00:00'},
            qa.TRUST_PATH: record(b'original-production-trust'),
            qa.RELEASE_PATH: record(encoded(qa.BASE_RELEASE)),
            'usr/bin/aegis': record(b'original-qualified-controller', '-rwxr-xr-x'),
            'etc/init.d/S40aegis': record(b'original-qualified-launcher', '-rwxr-xr-x'),
            'bin/sh': {'mode': 'lrwxrwxrwx', 'owner': '0/0', 'size_or_device': '7',
                       'timestamp': '1970-01-01 00:00', 'target': 'busybox'}}


def replace_inventory(previous, replacements):
    result = copy.deepcopy(previous)
    for name, data in replacements.items():
        result[name].update(sha256=identity(data)['sha256'], size_or_device=str(len(data)))
    return result


def archive_record(name, mode, data):
    return {'name': name, 'fields': [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0],
            'data': data}


def bootstrap():
    return {'init': archive_record('init', stat.S_IFREG | 0o755, b'unchanged-bootstrap'),
            qa.ROOT_PIN: archive_record(qa.ROOT_PIN, stat.S_IFREG | 0o644, ('4' * 64 + '\n').encode())}


def production_manifest():
    return {'controller_sha256': '2' * 64, 'tools': {},
            'files': {name: identity(data) for name, data in {
                'aegis-validation-x86_64-bios.iso': b'inert-original-iso',
                'vmlinuz': b'inert-original-kernel', 'rootfs.squashfs': b'inert-original-root',
                'aegis-validation-initramfs.cpio.gz': b'inert-original-bootstrap',
                'root-staging.cpio.gz': b'inert-original-full-archive'}.items()}}


def derivation_receipt(manifest, expected, files):
    source = manifest['files']
    return {'kind': 'qa-only-public-trust-derivative', 'must_not_deploy': True,
            'private_signing_material_included': False,
            'baseline': {'iso_sha256': source['aegis-validation-x86_64-bios.iso']['sha256'],
                         'rootfs_sha256': source['rootfs.squashfs']['sha256'],
                         'initramfs_sha256': source['aegis-validation-initramfs.cpio.gz']['sha256'],
                         'full_archive_sha256': source['root-staging.cpio.gz']['sha256'],
                         'controller_sha256': manifest['controller_sha256']},
            'builder_sha256': qa.SOURCE_PINS['appliance/validation/derive-immutable-fixture.py'],
            'files': copy.deepcopy(files),
            'changes': [{'path': name, 'before_sha256': '4' * 64, 'after_sha256': identity(data)['sha256']}
                        for name, data in expected.items()]}


def baseline_fixture(root):
    public = public_directory(root)
    args = arguments(root, public)
    args.source_dir.mkdir(); args.image_dir.mkdir()
    (args.image_dir / 'root').mkdir()
    (args.image_dir / '.aegis-initramfs-build-root').write_bytes(b'aegis-initramfs-root-v1\n')
    (args.source_dir / 'source-results.json').write_bytes(b'{"inert_gate_fixture":true}\n')
    (args.tool_root / 'usr/bin').mkdir(parents=True)
    (args.tool_root / 'usr/bin/mksquashfs').write_bytes(b'inert-nonexecutable-tool-placeholder')
    manifest = production_manifest()
    build = {'kind': 'engineering-validation-initramfs', 'construction': 'exact-immutable-root-continuation',
             'input_initramfs_sha256': manifest['files']['root-staging.cpio.gz']['sha256']}
    (args.image_dir / 'BUILD-MANIFEST.json').write_bytes(encoded(build))
    immutable = {'input_initramfs_sha256': build['input_initramfs_sha256'],
                 'builder_sha256': qa.SOURCE_PINS['appliance/validation/build-squashfs-root.py'],
                 'mksquashfs_sha256': qa.ordinary(args.tool_root / 'usr/bin/mksquashfs')['sha256'],
                 'files': {'rootfs.squashfs': manifest['files']['rootfs.squashfs'],
                           'initramfs.gz': manifest['files']['aegis-validation-initramfs.cpio.gz']}}
    (args.image_dir / 'immutable-root').mkdir()
    (args.image_dir / 'immutable-root/BUILD-MANIFEST.json').write_bytes(encoded(immutable))
    inventory = root_inventory()
    validator = SimpleNamespace(verify_extracted=Mock(return_value=inventory))
    frozen = {'inputs': [{'path': name, 'sha256': digest} for name, digest in qa.SOURCE_PINS.items()]}
    results = {'inert_complete_gate_result': True}
    order = []
    def complete_source(*values):
        order.append('complete_source')
        return validator, frozen, results
    def verify_image(*values):
        order.append('verify_image')
        return manifest, None, inventory, None
    optical = SimpleNamespace(complete_source=Mock(side_effect=complete_source),
                              verify_image=Mock(side_effect=verify_image))
    return args, optical, validator, frozen, results, manifest, inventory, order


def candidate_artifacts(root):
    output = root / 'qa-output'; output.mkdir()
    rows = []
    for label in ('base', '601', '602'):
        directory = output / label; directory.mkdir()
        for name in qa.PAYLOADS:
            data = b'same-original-kernel' if name == 'vmlinuz' else (label + '-' + name).encode()
            (directory / name).write_bytes(data)
        (directory / 'aegis-validation-initramfs.cpio.gz').write_bytes((directory / 'initramfs.gz').read_bytes())
        (directory / 'QA-DERIVATION.json').write_bytes(encoded({'inert_derivation': label}))
        (directory / 'immutable-root').mkdir()
        (directory / 'immutable-root/BUILD-MANIFEST.json').write_bytes(encoded({'inert_immutable': label}))
        row = {'label': label, 'directory': str(directory), 'release': qa.release(label),
               'files': {n: qa.ordinary(directory / n) for n in qa.PAYLOADS},
               'derivation_receipt': qa.ordinary(directory / 'QA-DERIVATION.json'),
               'immutable_receipt': qa.ordinary(directory / 'immutable-root/BUILD-MANIFEST.json')}
        if label == 'base':
            (directory / 'aegis-validation-x86_64-bios.iso').write_bytes(b'inert-qa-iso')
            row['iso'] = qa.ordinary(directory / 'aegis-validation-x86_64-bios.iso')
        rows.append(row)
    return output, {'derivatives': rows}


class QA12DerivationTests(unittest.TestCase):
    def test_public_pins_and_independent_candidate_identities_accept_exact_bytes(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-public-') as directory:
            public = public_directory(Path(directory))
            result = qa.public_inputs(public)
            self.assertEqual(result['trust'], PUBLIC_TRUST)
            self.assertEqual({n: value['sha256'] for n, value in result['files'].items()}, qa.PUBLIC_PINS)
            self.assertEqual(qa.release('base'), qa.BASE_RELEASE)
            for label in ('601', '602'):
                self.assertEqual(qa.release(label)['sequence'], int(label))
                self.assertEqual(qa.release(label)['version'], '0.6.0-engineering12-lifecycle.' + label)
                self.assertEqual(qa.release(label)['state_schema'], 4)
            result['trust']['keys'][0]['revoked'] = True
            self.assertFalse(PUBLIC_TRUST['keys'][0]['revoked'])

    def test_public_identity_changes_refuse_without_schema_or_key_override(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-public-change-') as directory:
            public = public_directory(Path(directory))
            path = public / 'update-trust.json'
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaisesRegex(RuntimeError, 'public input identity changed'):
                qa.public_inputs(public)

    def test_private_and_unbounded_public_schemas_refuse_with_synthetic_resealed_inputs(self):
        # Reseal ONLY inert public test fixtures to reach independent schema
        # guards; the actual wrapper and its public pins are never changed.
        private = {'algorithm': 'Ed25519', 'key_id': 'inert-not-a-real-key', 'private_seed_hex': '0' * 64}
        cases = [private, dict(PUBLIC_TRUST, private_seed_hex='0' * 64),
                 {'schema_version': True, 'keys': copy.deepcopy(PUBLIC_TRUST['keys'])},
                 {'schema_version': 1, 'keys': []},
                 {'schema_version': 1, 'keys': copy.deepcopy(PUBLIC_TRUST['keys']) * 2}]
        for key, value in [('revoked', True), ('minimum_sequence', 600), ('minimum_sequence', True),
                           ('public_key_hex', 'x' * 64), ('public_key_hex', '1' * 66),
                           ('id', 'foreign-key'), ('private_seed_hex', '0' * 64)]:
            bad = copy.deepcopy(PUBLIC_TRUST); bad['keys'][0][key] = value; cases.append(bad)
        for number, value in enumerate(cases):
            with self.subTest(case=number), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-schema-') as directory:
                public = public_directory(Path(directory))
                data = encoded(value); (public / 'update-trust.json').write_bytes(data)
                pins = dict(qa.PUBLIC_PINS, **{'update-trust.json': identity(data)['sha256']})
                with patch.object(qa, 'PUBLIC_PINS', pins), self.assertRaises(RuntimeError):
                    qa.public_inputs(public)

    def test_duplicate_json_members_and_nonfinite_values_refuse(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-json-') as directory:
            path = Path(directory) / 'record.json'
            for data in (b'{"field":1,"field":2}', b'{"nested":{"key":1,"key":2}}', b'{"field":NaN}'):
                path.write_bytes(data)
                with self.assertRaises((RuntimeError, ValueError)):
                    qa.json_read(path)

    def test_public_symlink_directory_or_file_is_refused_before_target_read(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-links-') as directory:
            root = Path(directory); public = public_directory(root)
            alias = root / 'public-alias'; alias.symlink_to(public, target_is_directory=True)
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('symlink target read')), self.assertRaises(RuntimeError):
                qa.public_inputs(alias)
            path = public / 'update-trust.json'; path.unlink(); path.symlink_to(root / 'outside-unread-file')
            with patch.object(Path, 'open', side_effect=AssertionError('symlink target opened')), self.assertRaises(RuntimeError):
                qa.public_inputs(public)

    def test_wrong_sequence_generation_or_noncanonical_release_is_refused(self):
        for field, value in [('sequence', 600), ('sequence', 602), ('state_schema', 3),
                             ('version', '0.6.0-engineering11-lifecycle.601')]:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-release-') as directory:
                public = public_directory(Path(directory))
                changed = dict(qa.release('601'), **{field: value})
                data = encoded(changed); (public / 'release-601.json').write_bytes(data)
                with patch.object(qa, 'PUBLIC_PINS', dict(qa.PUBLIC_PINS, **{'release-601.json': identity(data)['sha256']})), self.assertRaisesRegex(RuntimeError, 'Candidate identity'):
                    qa.public_inputs(public)
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-serialization-') as directory:
            public = public_directory(Path(directory))
            data = json.dumps(qa.release('601'), separators=(',', ':')).encode()
            (public / 'release-601.json').write_bytes(data)
            with patch.object(qa, 'PUBLIC_PINS', dict(qa.PUBLIC_PINS, **{'release-601.json': identity(data)['sha256']})), self.assertRaises(RuntimeError):
                qa.public_inputs(public)
        for label in ('600', '603', '../601', 601, None):
            with self.assertRaises(RuntimeError):
                qa.release(label)

    def test_replacements_and_all_candidate_commands_use_the_same_production_baseline(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-commands-') as directory:
            root = Path(directory); public_dir = public_directory(root)
            public = qa.public_inputs(public_dir); args = arguments(root, public_dir)
            for label in ('base', '601', '602'):
                expected = qa.replacements(public, label)
                self.assertEqual(set(expected), {qa.TRUST_PATH} | ({qa.RELEASE_PATH} if label != 'base' else set()))
                self.assertEqual(expected[qa.TRUST_PATH], encoded(PUBLIC_TRUST))
                command = qa.derivation_command(args, label, args.output / label)
                self.assertEqual(command[:3], [sys.executable, '-B', str(qa.REPO / 'appliance/validation/derive-immutable-fixture.py')])
                values = dict(zip(command[3::2], command[4::2]))
                self.assertEqual(values['--baseline-dir'], str(args.image_dir.resolve()))
                self.assertEqual(values['--output-dir'], str(args.output / label))
                self.assertEqual(values['--public-trust'], str((public_dir / 'update-trust.json').resolve()))
                self.assertNotIn('--key', command); self.assertNotIn('--signing-key', command)
                self.assertNotIn('--kernel', command)
                if label == 'base':
                    self.assertNotIn('--release-identity', values)
                else:
                    self.assertEqual(values['--release-identity'], str((public_dir / ('release-' + label + '.json')).resolve()))
            copied = qa.release('base'); copied['sequence'] = 42
            self.assertEqual(qa.BASE_RELEASE['sequence'], 600)

    def test_exact_public_root_deltas_preserve_all_other_records(self):
        previous = root_inventory()
        for label in ('base', '601', '602'):
            expected = {qa.TRUST_PATH: encoded(PUBLIC_TRUST)}
            if label != 'base': expected[qa.RELEASE_PATH] = encoded(qa.release(label))
            current = replace_inventory(previous, expected)
            receipt = qa.verify_delta(previous, current, expected)
            self.assertEqual(receipt['changed'], sorted(expected))
            self.assertTrue(receipt['all_other_packaged_records_unchanged'])
            self.assertFalse(receipt['private_signing_material_included'])

    def test_added_removed_foreign_content_or_symlink_root_changes_are_refused(self):
        previous = root_inventory(); expected = {qa.TRUST_PATH: encoded(PUBLIC_TRUST)}
        good = replace_inventory(previous, expected)
        candidates = []
        value = copy.deepcopy(good); value['extra'] = record(b'not allowed'); candidates.append(value)
        value = copy.deepcopy(good); del value['bin/sh']; candidates.append(value)
        value = copy.deepcopy(good); value['usr/bin/aegis']['sha256'] = '0' * 64; candidates.append(value)
        value = copy.deepcopy(good); value['bin/sh']['target'] = '/outside'; candidates.append(value)
        for current in candidates:
            with self.assertRaises(RuntimeError): qa.verify_delta(previous, current, expected)
        with self.assertRaisesRegex(RuntimeError, 'replacement scope'):
            qa.verify_delta(previous, good, {**expected, 'usr/bin/aegis': b'not allowed'})

    def test_public_root_metadata_links_size_and_digest_changes_are_refused(self):
        previous = root_inventory(); expected = {qa.TRUST_PATH: encoded(PUBLIC_TRUST)}
        good = replace_inventory(previous, expected)
        for field, value in [('mode', '-rw-------'), ('mode', 'lrwxrwxrwx'), ('owner', '1000/0'),
                             ('links', 2), ('timestamp', '2026-11-25 00:00'),
                             ('size_or_device', '1'), ('sha256', '0' * 64)]:
            current = copy.deepcopy(good); current[qa.TRUST_PATH][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, 'authority metadata or content'):
                qa.verify_delta(previous, current, expected)

    def test_bootstrap_accepts_only_the_exact_changed_root_pin(self):
        previous = bootstrap(); current = copy.deepcopy(previous)
        digest = '5' * 64; current[qa.ROOT_PIN]['data'] = (digest + '\n').encode()
        self.assertTrue(qa.verify_bootstrap(previous, current, digest)['all_other_bootstrap_records_unchanged'])
        for field in (1, 2, 3, 4, 5, 6, 11):
            bad = copy.deepcopy(current); bad[qa.ROOT_PIN]['fields'][field] += 1
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                qa.verify_bootstrap(previous, bad, digest)
        for modification in ('added', 'removed', 'other_data', 'wrong_pin', 'unchanged_pin'):
            bad = copy.deepcopy(current)
            if modification == 'added': bad['extra'] = archive_record('extra', stat.S_IFREG | 0o644, b'bad')
            elif modification == 'removed': del bad['init']
            elif modification == 'other_data': bad['init']['data'] = b'changed init'
            elif modification == 'wrong_pin': bad[qa.ROOT_PIN]['data'] = b'wrong\n'
            else: bad = copy.deepcopy(previous)
            with self.subTest(modification=modification), self.assertRaises(RuntimeError):
                qa.verify_bootstrap(previous, bad, digest)

    def test_derivation_receipt_binds_baseline_public_scope_and_unchanged_kernel(self):
        manifest = production_manifest()
        expected = {qa.TRUST_PATH: encoded(PUBLIC_TRUST), qa.RELEASE_PATH: encoded(qa.release('601'))}
        files = {'vmlinuz': manifest['files']['vmlinuz'], 'initramfs.gz': identity(b'qa bootstrap'),
                 'rootfs.squashfs': identity(b'qa root')}
        full_archive = identity(b'expected qa full archive')
        good = derivation_receipt(manifest, expected, files)
        qa.verify_derivation_receipt(good, '601', manifest, full_archive, expected, files)
        bads = [dict(good, must_not_deploy=False), dict(good, private_signing_material_included=True),
                dict(good, builder_sha256='0' * 64), dict(good, baseline={})]
        value = copy.deepcopy(good); value['changes'].append({'path': 'private-key.json', 'after_sha256': '0' * 64}); bads.append(value)
        value = copy.deepcopy(good); value['changes'][0]['after_sha256'] = '0' * 64; bads.append(value)
        value = copy.deepcopy(good); value['files']['rootfs.squashfs']['sha256'] = '0' * 64; bads.append(value)
        for bad in bads:
            with self.assertRaises(RuntimeError):
                qa.verify_derivation_receipt(bad, '601', manifest, full_archive, expected, files)
        changed = dict(files, vmlinuz=identity(b'invalid kernel belongs only in later lifecycle temp'))
        with self.assertRaisesRegex(RuntimeError, 'kernel differs'):
            qa.verify_derivation_receipt(derivation_receipt(manifest, expected, changed), '601',
                                         manifest, full_archive, expected, changed)

    def test_source_and_image_gates_receive_exact_caller_arguments_in_order(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-gate-wiring-') as directory:
            args, optical, validator, frozen, results, manifest, inventory, order = baseline_fixture(Path(directory))
            with patch.object(qa, 'load', return_value=optical):
                result = qa.baseline_inputs(args)
            self.assertEqual(order, ['complete_source', 'verify_image'])
            optical.complete_source.assert_called_once_with(args.source_dir.resolve(), args.source_manifest_sha256,
                                                           args.controller_sha256)
            optical.verify_image.assert_called_once_with(args.image_dir.resolve(), args.source_dir.resolve(),
                                                        args, validator, frozen, results)
            validator.verify_extracted.assert_called_once_with(args.image_dir / 'root', inventory)
            self.assertEqual(result[4]['source_manifest_sha256'], args.source_manifest_sha256)
            self.assertEqual(result[4]['image_manifest_sha256'], args.image_manifest_sha256)
            self.assertEqual(result[4]['controller_sha256'], args.controller_sha256)

    def test_unqualified_source_changed_frozen_implementation_and_image_refuse_before_derivation(self):
        for failure in ('source', 'frozen_source_pin', 'image'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-gate-refusal-') as directory:
                args, optical, validator, frozen, results, manifest, inventory, order = baseline_fixture(Path(directory))
                if failure == 'source': optical.complete_source.side_effect = RuntimeError('inert source not qualified')
                elif failure == 'frozen_source_pin': frozen['inputs'][0]['sha256'] = '0' * 64
                else: optical.verify_image.side_effect = RuntimeError('inert image changed')
                with patch.object(qa, 'load', return_value=optical), \
                        patch.object(qa.subprocess, 'run', side_effect=AssertionError('build invoked')), self.assertRaises(RuntimeError):
                    qa.baseline_inputs(args)
                if failure in ('source', 'frozen_source_pin'):
                    optical.verify_image.assert_not_called()

    def test_full_archive_immutable_receipt_and_retained_root_mismatch_each_refuse(self):
        for failure in ('stage_archive', 'immutable_bootstrap', 'retained_root'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-baseline-refusal-') as directory:
                args, optical, validator, frozen, results, manifest, inventory, order = baseline_fixture(Path(directory))
                if failure == 'retained_root': validator.verify_extracted.return_value = {}
                else:
                    path = args.image_dir / ('BUILD-MANIFEST.json' if failure == 'stage_archive' else 'immutable-root/BUILD-MANIFEST.json')
                    value = json.loads(path.read_bytes())
                    if failure == 'stage_archive': value['input_initramfs_sha256'] = '0' * 64
                    else: value['files']['initramfs.gz']['sha256'] = '0' * 64
                    path.write_bytes(encoded(value))
                with patch.object(qa, 'load', return_value=optical), self.assertRaises(RuntimeError):
                    qa.baseline_inputs(args)

    def test_default_plan_never_calls_source_gate_or_builds_and_accepts_no_private_key_argument(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-plan-') as directory:
            args = arguments(Path(directory))
            argv = ['prepare-qa12.py']
            for name in ('source-dir', 'image-dir', 'tool-root', 'previous-iso', 'public-inputs', 'output',
                         'source-manifest-sha256', 'controller-sha256', 'image-manifest-sha256'):
                argv += ['--' + name, str(getattr(args, name.replace('-', '_')))]
            output = io.StringIO()
            with patch.object(sys, 'argv', argv), patch.object(qa, 'derive', side_effect=AssertionError('derive invoked')), \
                    patch.object(qa, 'ordinary', side_effect=AssertionError('input content read')), contextlib.redirect_stdout(output):
                qa.main()
            value = json.loads(output.getvalue())
            self.assertEqual(value['mode'], 'plan_only')
            self.assertFalse(value['image_built']); self.assertFalse(value['guest_started'])
            self.assertFalse(value['private_signing_material_accepted_or_included'])
            self.assertEqual(value['source_delta_allowances'], [])
            for option in ('--key', '--signing-key'):
                with patch.object(sys, 'argv', argv + [option, '/synthetic/unread-private-fixture.json']), \
                        contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    qa.main()
                self.assertNotEqual(error.exception.code, 0)

    def test_existing_outputs_and_protected_source_image_public_tool_roots_are_refused(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-output-boundary-') as directory:
            root = Path(directory); args = arguments(root)
            protected = [root / 'repo', args.source_dir, args.image_dir, args.public_inputs, args.tool_root]
            for path in protected: path.mkdir()
            args.output.mkdir()
            with patch.object(qa, 'REPO', protected[0]), \
                    patch.object(qa, 'baseline_inputs', return_value=(None, {}, {}, {}, {})), \
                    patch.object(qa, 'full_reproduction', side_effect=AssertionError('reproduction invoked')):
                with self.assertRaisesRegex(RuntimeError, 'fresh QA derivation'):
                    qa.derive(args)
                for path in protected:
                    args.output = path / 'new-qa-subtree'
                    with self.subTest(protected=path.name), self.assertRaisesRegex(RuntimeError, 'outside protected'):
                        qa.derive(args)
                    self.assertFalse(args.output.exists())

    def test_final_artifact_readback_accepts_exact_fresh_three_candidate_outputs(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-final-readback-') as directory:
            output, report = candidate_artifacts(Path(directory))
            qa.verify_artifacts(report, output)

    def test_final_payload_alias_receipt_and_iso_changes_each_refuse(self):
        cases = [('base', 'vmlinuz'), ('601', 'rootfs.squashfs'), ('602', 'initramfs.gz'),
                 ('601', 'aegis-validation-initramfs.cpio.gz'), ('602', 'QA-DERIVATION.json'),
                 ('base', 'immutable-root/BUILD-MANIFEST.json'), ('base', 'aegis-validation-x86_64-bios.iso')]
        for label, name in cases:
            with self.subTest(label=label, name=name), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-final-refusal-') as directory:
                output, report = candidate_artifacts(Path(directory))
                path = output / label / name; path.write_bytes(path.read_bytes() + b'changed')
                with self.assertRaises(RuntimeError): qa.verify_artifacts(report, output)

    def test_final_artifact_symlink_is_refused_without_following_its_target(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-final-link-') as directory:
            output, report = candidate_artifacts(Path(directory))
            path = output / 'base/vmlinuz'; path.unlink(); path.symlink_to(Path(directory) / 'unread-outside')
            with self.assertRaises(RuntimeError): qa.verify_artifacts(report, output)

    def test_full_reproduction_checks_exact_archive_bootstrap_and_compressed_outputs(self):
        # These stand-ins write inert sentinel bytes. No serializer, ELF tool,
        # compressor or image builder runs; the real guard control flow runs.
        for changed in (None, 'archive', 'bootstrap', 'rootfs'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-reproduction-') as directory:
                root = Path(directory); args = arguments(root); manifest = production_manifest()
                temporary = root / 'temporary'; temporary.mkdir()
                evidence = root / 'evidence'; evidence.mkdir()
                def write_archive(source, destination, replacements):
                    self.assertEqual(source, args.image_dir / 'root')
                    self.assertEqual(replacements, {})
                    destination.write_bytes(b'changed' if changed == 'archive' else b'inert-original-full-archive')
                def write_newc(rows, destination):
                    destination.write_bytes(b'changed' if changed == 'bootstrap' else b'inert-original-bootstrap')
                serializer = SimpleNamespace(write_archive=Mock(side_effect=write_archive))
                squash = SimpleNamespace(load_records=Mock(return_value=bootstrap()),
                    bootstrap_rows=Mock(return_value=bootstrap()), write_newc=Mock(side_effect=write_newc))
                def module(path, name):
                    return serializer if Path(path).name == 'derive-immutable-fixture.py' else squash
                commands = []
                def inert_rebuild(command, label, timeout):
                    commands.append((command, label, timeout))
                    target = Path(command[command.index('--output-dir') + 1]); target.mkdir()
                    (target / 'rootfs.squashfs').write_bytes(b'changed' if changed == 'rootfs' else b'inert-original-root')
                    (target / 'initramfs.gz').write_bytes(b'inert-original-bootstrap')
                    (target / 'BUILD-MANIFEST.json').write_bytes(b'{"inert_rebuild":true}\n')
                with patch.object(qa, 'load', side_effect=module), \
                        patch.object(qa.subprocess, 'run', side_effect=AssertionError('native build invoked')):
                    if changed:
                        with self.assertRaises(RuntimeError):
                            qa.full_reproduction(args, None, manifest, temporary, run=inert_rebuild, evidence=evidence)
                    else:
                        result = qa.full_reproduction(args, None, manifest, temporary, run=inert_rebuild, evidence=evidence)
                        self.assertTrue(result[3]['compressed_root_reproduced'])
                        self.assertEqual(result[3]['full_archive'], manifest['files']['root-staging.cpio.gz'])
                        self.assertEqual(len(commands), 1)
                        self.assertEqual(commands[0][1:], ('baseline-exact-reproduction', 900))
                        self.assertEqual(commands[0][0][2], qa.REPO / 'appliance/validation/build-squashfs-root.py')
                        self.assertEqual((evidence / 'BASELINE-IMMUTABLE-REPRODUCTION.json').read_bytes(),
                                         b'{"inert_rebuild":true}\n')
                if changed in ('archive', 'bootstrap'):
                    self.assertEqual(commands, [])

    def test_iso_readback_checks_saved_payloads_file_contract_and_checksums_without_execution(self):
        for changed in (None, 'both_payloads', 'iso_payload', 'checksums', 'extra_file', 'missing_file', 'symlink'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-iso-readback-') as directory:
                root = Path(directory); args = arguments(root)
                image = root / 'qa-base'; image.mkdir()
                evidence = root / 'evidence'; evidence.mkdir()
                for name in qa.PAYLOADS: (image / name).write_bytes(('saved-' + name).encode())
                expected = {name: qa.ordinary(image / name) for name in qa.PAYLOADS}
                def inert_extract(command, label, timeout):
                    self.assertEqual(label, 'base-iso-readback')
                    self.assertEqual(command[0], args.tool_root / 'usr/bin/xorriso')
                    extracted = Path(command[-1]); extracted.mkdir()
                    for name in qa.ISO_FILES:
                        path = extracted / name; path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(('inert-iso-entry-' + name).encode())
                    for name in qa.PAYLOADS:
                        (extracted / 'boot' / name).write_bytes((image / name).read_bytes())
                    (extracted / 'boot/SHA256SUMS').write_text(''.join(
                        expected[name]['sha256'] + '  ' + name + '\n' for name in qa.PAYLOADS))
                    if changed in ('both_payloads', 'iso_payload'):
                        (extracted / 'boot/rootfs.squashfs').write_bytes(b'changed-after-validated-root')
                        if changed == 'both_payloads': (image / 'rootfs.squashfs').write_bytes(b'changed-after-validated-root')
                    elif changed == 'checksums': (extracted / 'boot/SHA256SUMS').write_text('wrong checksum inventory\n')
                    elif changed == 'extra_file': (extracted / 'unexpected.bin').write_bytes(b'not allowed')
                    elif changed == 'missing_file': (extracted / 'EFI/BOOT/BOOTX64.EFI').unlink()
                    elif changed == 'symlink':
                        path = extracted / 'EFI/BOOT/BOOTX64.EFI'; path.unlink(); path.symlink_to(root / 'outside-unread')
                with patch.object(qa.subprocess, 'run', side_effect=AssertionError('ISO tool invoked')):
                    if changed:
                        with self.assertRaises(RuntimeError): qa.iso_readback(args, image, evidence, inert_extract, expected)
                    else:
                        files = qa.iso_readback(args, image, evidence, inert_extract, expected)
                        self.assertEqual(set(files), qa.ISO_FILES)
                        receipt = json.loads((evidence / 'QA-BASE-ISO-READBACK.json').read_bytes())
                        self.assertTrue(receipt['all_payload_bytes_verified'])
                        self.assertTrue(receipt['file_set_verified'])
                        self.assertFalse(receipt['private_signing_material_included'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
