#!/usr/bin/env python3
"""Pure image11 identity/delta controls, never a build or native guest."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
REPO = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


image = load('image11_release_controls', REPO / 'docs/validation/m06-image11-preparation/assemble-engineering-candidate11.py')
qa = load('qa11_release_controls', REPO / 'docs/validation/m06-image11-preparation/derive-final11-qa.py')
squash = load('release_control_newc', REPO / 'appliance/validation/build-squashfs-root.py')
lifecycle = load('release_control_lifecycle', REPO / 'appliance/validation/update-lifecycle-check.py')


def inventories():
    old = json.loads((image.PREVIOUS / 'candidate10-root-inventory.json').read_text())
    new = copy.deepcopy(old)
    new['usr/bin/aegis']['sha256'] = 'a' * 64
    new['etc/init.d/S40aegis']['sha256'] = 'b' * 64
    new['etc/aegis/release.json'].update(sha256=image.RELEASE_OVERRIDE_SHA256, size_or_device='206')
    return old, new


class EngineeringReleaseControls(unittest.TestCase):
    def test_release_bytes_and_supported_live_metadata(self):
        value = image.verify_release_override()
        self.assertEqual(value['bytes'], 206)
        self.assertEqual(value['release']['version'], '0.6.0-engineering11')
        self.assertEqual(lifecycle.validate_identity(value['release']), value['release'])
        self.assertFalse(value['is_controller_or_root_hash'])

    def test_only_three_exact_paths_may_differ(self):
        old, new = inventories()
        result = image.compare_roots(old, new, 'a' * 64, 'b' * 64, image.RELEASE_OVERRIDE_SHA256)
        self.assertTrue(result['only_expected_runtime_files_changed'])
        self.assertEqual(result['expected_changed_paths'], ['etc/aegis/release.json', 'etc/init.d/S40aegis', 'usr/bin/aegis'])

    def test_extra_changed_added_removed_or_missing_release_delta_refused(self):
        for case in ('extra', 'added', 'removed', 'missing_release'):
            old, new = inventories()
            if case == 'extra':
                new['usr/sbin/dnsmasq']['sha256'] = 'c' * 64
            elif case == 'added':
                new['tmp/extra-file'] = dict(new['etc/aegis/release.json'])
            elif case == 'removed':
                del new['usr/sbin/dnsmasq']
            else:
                old['etc/aegis/release.json'] = copy.deepcopy(new['etc/aegis/release.json'])
            result = image.compare_roots(old, new, 'a' * 64, 'b' * 64, image.RELEASE_OVERRIDE_SHA256)
            with self.subTest(case=case):
                self.assertFalse(result['only_expected_runtime_files_changed'])

    def test_release_authority_digest_and_size_are_exact(self):
        for key, value in (('owner', '1000/0'), ('mode', '-rw-rw-r--'),
                           ('sha256', 'c' * 64), ('size_or_device', '192')):
            old, new = inventories(); new['etc/aegis/release.json'][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                image.compare_roots(old, new, 'a' * 64, 'b' * 64, image.RELEASE_OVERRIDE_SHA256)

    def test_release_ancestor_write_or_foreign_owner_refused(self):
        for name in ('', 'etc', 'etc/aegis', 'etc/init.d', 'usr', 'usr/bin'):
            for key, value in (('owner', '1000/0'), ('mode', 'drwxrwxr-x')):
                old, new = inventories(); new[name][key] = value
                with self.subTest(name=name, key=key), self.assertRaises(RuntimeError):
                    image.compare_roots(old, new, 'a' * 64, 'b' * 64, image.RELEASE_OVERRIDE_SHA256)

    def test_build_argv_adds_only_explicit_release_override(self):
        before = load('image11_before_release', HERE / 'before-wrappers/assemble-engineering-candidate11.py')
        old = before.build_commands(Path('/tmp/source3'), Path('/tmp/image11'))
        new = image.build_commands(Path('/tmp/source3'), Path('/tmp/image11'))
        self.assertEqual(new[1], old[1])
        index = new[0].index('--release-identity')
        self.assertEqual(new[0][index + 1], str(image.RELEASE_OVERRIDE))
        self.assertEqual(new[0][:index] + new[0][index + 2:], old[0])

    def test_source_and_foundation_input_checks_not_relaxed(self):
        old = ast.parse((HERE / 'before-wrappers/assemble-engineering-candidate11.py').read_text())
        new = ast.parse((REPO / 'docs/validation/m06-image11-preparation/assemble-engineering-candidate11.py').read_text())
        functions = lambda tree: {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        old, new = functions(old), functions(new)
        for name in ('digest', 'identity', 'write_json', 'frozen_rows', 'verify_frozen', 'verify_source', 'root_inventory'):
            self.assertEqual(ast.dump(old[name], include_attributes=False), ast.dump(new[name], include_attributes=False), name)
        current = copy.deepcopy(new['verify_foundation'])
        self.assertEqual(ast.dump(current.body[-2], include_attributes=False), "Expr(value=Call(func=Name(id='verify_release_override', ctx=Load()), args=[], keywords=[]))")
        del current.body[-2]
        self.assertEqual(ast.dump(old['verify_foundation'], include_attributes=False), ast.dump(current, include_attributes=False))

    def test_qa_versions_match_actual_lifecycle_derivation(self):
        releases = qa.release_inputs()
        self.assertEqual(lifecycle.candidate_identities(releases['base']), [releases['601'], releases['602']])
        self.assertEqual([releases[key]['sequence'] for key in ('base', '601', '602')], [600, 601, 602])
        self.assertTrue(all(row['state_schema'] == 4 for row in releases.values()))

    def test_old_or_tampered_release_record_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name, _ in qa.RELEASE_IDENTITIES.values():
                (directory / name).write_bytes((qa.RELEASES / name).read_bytes())
            wrong = directory / qa.RELEASE_IDENTITIES['601'][0]
            value = json.loads(wrong.read_text()); value['version'] = '0.6.0-lifecycle.601'
            wrong.write_text(json.dumps(value, indent=2) + '\n')
            original = qa.RELEASES
            try:
                qa.RELEASES = directory
                with self.assertRaises(RuntimeError):
                    qa.release_inputs()
            finally:
                qa.RELEASES = original

    def test_bootstrap_pin_binds_actual_root_with_no_shadow_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary); root = output / 'rootfs.squashfs'; root.write_bytes(b'synthetic root bytes')
            root_digest = hashlib.sha256(root.read_bytes()).hexdigest()
            archive = output / 'aegis-validation-initramfs.cpio.gz'
            squash.write_newc({'etc/aegis/rootfs.sha256': squash.new_record('etc/aegis/rootfs.sha256', stat.S_IFREG | 0o644, (root_digest + '\n').encode())}, archive)
            result = image.verify_bootstrap_pin(output)
            self.assertEqual(result['rootfs']['sha256'], root_digest)
            self.assertFalse(result['release_in_bootstrap'])
            self.assertEqual(result['result'], 'PASS')

    def test_stale_unsafe_or_shadow_bootstrap_pin_is_refused(self):
        for case in ('stale', 'unsafe', 'shadow'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary); root = output / 'rootfs.squashfs'; root.write_bytes(b'synthetic root')
                value = ('c' * 64 if case == 'stale' else hashlib.sha256(root.read_bytes()).hexdigest()) + '\n'
                mode = stat.S_IFREG | (0o664 if case == 'unsafe' else 0o644)
                rows = {'etc/aegis/rootfs.sha256': squash.new_record('etc/aegis/rootfs.sha256', mode, value.encode())}
                if case == 'shadow':
                    rows['etc/aegis/release.json'] = squash.new_record('etc/aegis/release.json', stat.S_IFREG | 0o644, b'{}')
                squash.write_newc(rows, output / 'aegis-validation-initramfs.cpio.gz')
                with self.assertRaises(RuntimeError):
                    image.verify_bootstrap_pin(output)


if __name__ == '__main__':
    unittest.main(verbosity=2)
