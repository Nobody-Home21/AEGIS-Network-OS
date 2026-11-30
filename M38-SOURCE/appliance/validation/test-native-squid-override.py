#!/usr/bin/env python3
"""Exercise the engineering image's source-built replacement trust boundary."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch as mock_patch
import subprocess

import native_squid_override as verifier


class ReplacementBoundary(unittest.TestCase):
    def test_accept_exact_inputs_and_reject_identity_or_path_changes(self):
        with tempfile.TemporaryDirectory(prefix='aegis-squid-manifest-') as temporary:
            root = Path(temporary)
            source = root / 'source-verification.json'
            source.write_text(json.dumps({'result': 'PASS', 'inrelease_signature_verified': True,
                                          'package': 'squid', 'version': '6.13-2+deb13u4'}))
            files = {}
            for destination in sorted(verifier.DESTINATIONS):
                path = root / destination
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'\x7fELFmanifest-boundary-fixture')
                path.chmod(0o755)
                files[destination] = {'path': destination, 'bytes': path.stat().st_size,
                                      'sha256': verifier.digest(path)}
            patch = root / 'local.patch'
            patch.write_text('diagnostic patch identity\n')
            probe = root / 'rotation-probe.json'
            probe.write_text(json.dumps({'program_sha256': files['usr/sbin/squid']['sha256'],
                                         'native_exit': 0, 'observed': 'SIGNAL=10', 'child_survived': True}))
            proof = {'kind': 'aegis-source-built-squid-override', 'source_version': '6.13-2+deb13u4',
                     'source_verification_sha256': verifier.digest(source),
                     'runtime_contract': verifier.CONTRACT.copy(), 'files': files,
                     'local_patch': {'path': patch.name, 'bytes': patch.stat().st_size,
                                     'sha256': verifier.digest(patch)},
                     'rotation_probe': {'path': probe.name, 'bytes': probe.stat().st_size,
                                        'sha256': verifier.digest(probe)}}
            manifest = root / 'manifest.json'

            def check(value, accepted=False):
                manifest.write_text(json.dumps(value))
                if accepted:
                    loaded, paths, loaded_patch, loaded_probe = verifier.load(root, manifest, source, '6.13-2+deb13u4')
                    self.assertEqual(set(paths), verifier.DESTINATIONS)
                    self.assertEqual(loaded_patch, patch)
                    self.assertEqual(loaded_probe, probe)
                    self.assertEqual(loaded, value)
                else:
                    with self.assertRaises(ValueError):
                        verifier.load(root, manifest, source, '6.13-2+deb13u4')

            check(proof, accepted=True)
            destination = sorted(files)[0]
            mutations = [
                ('source pin', lambda value: value.update(source_verification_sha256='0' * 64)),
                ('source version', lambda value: value.update(source_version='unverified')),
                ('extra destination', lambda value: value['files'].update({'etc/passwd': files[destination]})),
                ('missing destination', lambda value: value['files'].pop(destination)),
                ('swapped helper', lambda value: value['files'][destination].update(path='usr/sbin/squid')),
                ('parent traversal', lambda value: value['files'][destination].update(path='../program0')),
                ('absolute source', lambda value: value['files'][destination].update(path=str(root / 'program0'))),
                ('wrong binary digest', lambda value: value['files'][destination].update(sha256='0' * 64)),
                ('wrong binary size', lambda value: value['files'][destination].update(bytes=1)),
                ('wrong patch digest', lambda value: value['local_patch'].update(sha256='0' * 64)),
                ('wrong signal', lambda value: value['runtime_contract'].update(rotate_signal='SIGQUIT')),
                ('non-boolean feature', lambda value: value['runtime_contract'].update(openssl=1)),
            ]
            for name, mutate in mutations:
                with self.subTest(boundary=name):
                    changed = copy.deepcopy(proof)
                    mutate(changed)
                    check(changed)
            program = root / files[destination]['path']
            for mode in [0o644, 0o4755, 0o2755]:
                with self.subTest(mode=oct(mode)):
                    program.chmod(mode)
                    check(proof)
            program.chmod(0o755)
            original = root / 'original-program'
            program.rename(original)
            program.symlink_to(original)
            check(proof)
            program.unlink()
            original.rename(program)
            good_probe = probe.read_bytes()
            for field, invalid in [('program_sha256', '0' * 64), ('observed', 'SIGNAL=3'),
                                   ('native_exit', 1), ('child_survived', False)]:
                with self.subTest(probe_field=field):
                    bad_probe = json.loads(good_probe)
                    bad_probe[field] = invalid
                    probe.write_text(json.dumps(bad_probe))
                    changed = copy.deepcopy(proof)
                    changed['rotation_probe'].update(bytes=probe.stat().st_size, sha256=verifier.digest(probe))
                    check(changed)
            probe.write_bytes(good_probe)
            # A digest-matching receipt must still affirm a verified signature.
            unsigned = json.loads(source.read_text())
            unsigned['inrelease_signature_verified'] = False
            source.write_text(json.dumps(unsigned))
            changed = copy.deepcopy(proof)
            changed['source_verification_sha256'] = verifier.digest(source)
            check(changed)

    def test_feature_report_requires_one_exact_supported_version(self):
        report = ("Squid Cache: Version 6.13\nService Name: squid\n"
                  "This binary uses OpenSSL 3.5.9. configure options: "
                  "'--with-openssl' '--enable-ssl-crtd' '--enable-icap-client' "
                  "'--enable-storeio=ufs,aufs,diskd,rock' '--enable-async-io=8'\n")
        for name, text, accepted in [
            ('supported', report, True),
            ('longer version', report.replace('Version 6.13', 'Version 6.130'), False),
            ('duplicate version', 'Squid Cache: Version 6.13\n' + report, False),
            ('conflicting version', 'Squid Cache: Version 7.6\n' + report, False),
        ]:
            with self.subTest(metadata=name):
                result = subprocess.CompletedProcess(['fixture'], 0, stdout=text.encode())
                with mock_patch.object(verifier.subprocess, 'run', return_value=result):
                    if accepted:
                        self.assertEqual(verifier.native_features(Path('/diagnostic/fixture'), {}), text)
                    else:
                        with self.assertRaises(ValueError):
                            verifier.native_features(Path('/diagnostic/fixture'), {})


if __name__ == '__main__':
    unittest.main()
