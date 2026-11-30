#!/usr/bin/env python3
"""Fail-closed regression tests for the 0.5 audited image boundary.

These use tiny synthetic newc archives and temporary regular files. They do not
invoke a kernel, configure networking, mount images or open block devices.
Actual release-image inventories and native module closure are separate gates.
"""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location('aegis_core_image_under_test', Path(__file__).with_name('core-image.py'))
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)


def records(entries):
    raw = b''.join(core.new_record(name, data, mode, index, 123)
                   for index, (name, data, mode) in enumerate(entries, 1))
    raw += core.new_record('TRAILER!!!', b'', 0, len(entries) + 1, 0)
    return core.archive(raw)


def fixture():
    return records([
        ('etc', b'', 0o40755), ('etc/resolv.conf', b'../run/resolv.conf', 0o120777),
        ('etc/shadow', b'private-fixture', 0o100600),
        ('usr', b'', 0o40755), ('usr/bin', b'', 0o40755), ('usr/bin/aegis', b'old-controller', 0o100755),
        ('usr/lib', b'', 0o40755), ('usr/lib/modules', b'', 0o40755),
        ('usr/lib/modules/6.12.117', b'', 0o40755),
        ('usr/lib/modules/6.12.117/modules.dep', b'', 0o100644),
    ])


class ImageBoundary(unittest.TestCase):
    def test_untrusted_iso_or_symlink_rejected_before_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'foreign.iso'
            path.write_bytes(b'not-the-pinned-appliance')
            with self.assertRaisesRegex(ValueError, 'exact reviewed 0.4.0'):
                core.check_base('source', path, core.BASE_SHA256['source'])
            link = Path(temporary) / 'linked.iso'
            link.symlink_to(path)
            with self.assertRaisesRegex(ValueError, 'non-symlink'):
                core.check_base('source', link, core.BASE_SHA256['source'])

    def test_duplicate_or_traversal_archive_paths_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            records([('etc/a', b'a', 0o100644), ('./etc/a', b'b', 0o100644)])
        with self.assertRaisesRegex(ValueError, 'Unsafe'):
            records([('usr/lib/../../etc/shadow', b'x', 0o100644)])

    def test_only_expected_release_and_state_transition_accepted(self):
        old = dict(schema_version=1, product='aegis-network-os', architecture='x86_64',
                   compatibility='aegis-x86_64-grub-v1', version='0.4.0', sequence=400, state_schema=2)
        new = dict(old, version='0.5.0', sequence=500, state_schema=3)
        self.assertEqual(core.release_transition(json.dumps(old), json.dumps(new)), (old, new))
        for mutation in [dict(new, sequence=True), dict(new, state_schema=2),
                         dict(new, compatibility='different'), dict(new, version='0.6.0')]:
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                core.release_transition(json.dumps(old), json.dumps(mutation))

    def test_known_resolver_link_replaced_without_touching_other_records(self):
        before = fixture()
        rebuilt, audit = core.repack_records(before, core.resolver_overlay(before, 'source'), set(), 200, 'source')
        after = core.archive(rebuilt)
        self.assertEqual(after['etc/resolv.conf']['data'], core.RESOLVER)
        self.assertEqual(after['etc/resolv.conf']['fields'][1:5], [0o100644, 0, 0, 1])
        self.assertEqual(audit['changed_entries'], 1)
        for name in set(before) - {'etc/resolv.conf'}:
            self.assertEqual(before[name]['raw'], after[name]['raw'])

    def test_unexpected_resolver_symlink_is_rejected(self):
        before = fixture()
        before['etc/resolv.conf']['data'] = b'../../etc/shadow'
        with self.assertRaisesRegex(ValueError, 'exact reviewed dangling'):
            core.resolver_overlay(before, 'source')
        before = fixture()
        before['run/resolv.conf'] = before['etc/shadow']
        with self.assertRaisesRegex(ValueError, 'Unexpected source resolver target'):
            core.resolver_overlay(before, 'source')

    def test_source_abi_replacement_removes_only_previous_module_tree(self):
        before = fixture()
        removals = {'usr/lib/modules/6.12.117', 'usr/lib/modules/6.12.117/modules.dep'}
        replacements = {'usr/lib/modules/6.12.117-aegis05/modules.dep': (b'', 0o100644)}
        rebuilt, audit = core.repack_records(before, replacements, removals, 200, 'source')
        after = core.archive(rebuilt)
        self.assertTrue(all(name not in after for name in removals))
        self.assertIn('usr/lib/modules/6.12.117-aegis05/modules.dep', after)
        self.assertEqual(audit['removed_entry_count'], 2)
        self.assertEqual(before['etc/shadow']['raw'], after['etc/shadow']['raw'])
        with self.assertRaisesRegex(ValueError, 'Deletion is outside'):
            core.repack_records(before, replacements, {'etc/shadow'}, 200, 'source')
        with self.assertRaisesRegex(ValueError, 'Deletion is outside'):
            core.repack_records(before, {}, removals, 200, 'engineering')

    def test_overlay_cannot_change_unapproved_file_or_old_kernel_module(self):
        for profile, name in [('engineering', 'etc/shadow'),
                              ('engineering', 'lib/modules/6.12.117+deb13-amd64/kernel/net/bridge/bridge.ko'),
                              ('source', 'usr/lib/modules/6.12.117-aegis05/arbitrary-file')]:
            with self.subTest(profile=profile, name=name), self.assertRaisesRegex(ValueError, 'outside the reviewed overlay'):
                core.repack_records(fixture(), {name: (b'x', 0o100644)}, set(), 200, profile)

    def test_new_file_cannot_traverse_existing_archive_symlink(self):
        before = fixture()
        before['usr/lib']['fields'][1] = 0o120777
        with self.assertRaisesRegex(ValueError, 'parent is not a directory'):
            core.repack_records(before, {'usr/lib/modules/6.12.117-aegis05/modules.dep': (b'', 0o100644)},
                                set(), 200, 'source')

    def test_wrong_module_abi_and_missing_dependency_rejected(self):
        data = bytearray(80)
        data[:6] = b'\x7fELF\x02\x01'
        data[16:18] = b'\x01\x00'
        data[18:20] = b'\x3e\x00'
        data.extend(b'vermagic=6.12.117 wrong-ABI\0')
        with self.assertRaisesRegex(ValueError, 'ABI'):
            core.check_module(data, core.SOURCE_VERSION)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'modules.dep').write_text('kernel/present.ko: kernel/missing.ko\n')
            (directory / 'kernel').mkdir()
            (directory / 'kernel/present.ko').write_bytes(b'present')
            with self.assertRaisesRegex(ValueError, 'regular, non-symlink'):
                core.module_dependencies(directory)

    def test_source_manifest_digest_is_required_before_any_kernel_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            provenance = directory / 'provenance.json'
            provenance.write_text('{}\n')
            with self.assertRaisesRegex(ValueError, 'provenance digest'):
                core.source_replacement({}, directory / 'absent-build', directory / 'absent-modules',
                                        provenance, '0' * 64, {})
            provenance.write_text(json.dumps({'kernel_version': '6.12.117'}))
            with self.assertRaisesRegex(ValueError, 'provenance field'):
                core.source_replacement({}, directory / 'absent-build', directory / 'absent-modules',
                                        provenance, core.file_digest(provenance), {})


if __name__ == '__main__':
    unittest.main(verbosity=2)
