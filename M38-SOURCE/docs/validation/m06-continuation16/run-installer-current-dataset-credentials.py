#!/usr/bin/env python3
"""Compose separately bound installed provider credentials with retained lifecycle supplements.

The original supplied dataset is unavailable and is not reproduced by this profile.
Stored rotation, an existing nonsecret TERM control and exact removal-marker cold
persistence are additive; native removed-marker restore remains outside this test.

Plan-only is the default. Execution requires the completed exact source and
engineering12 proof enforced by the separately frozen continuation optical wrapper.
The original installer remains the sole VM, disk and private-client-key owner.
"""
import argparse
import ast
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OPTICAL_WRAPPER = HERE / 'run-installer-optical-current-dataset.py'
OPTICAL_WRAPPER_SHA256 = '0ff928e416f9465f0b012192ab5685cd6680cfec22174c6cd3de5c5e1bd6d023'
OPTICAL_HELPER_SHA256 = '55caff74fa374cc70d604c5afece887bb7e88c534e1b670bd4147b8508c52986'
FAMILY_VALIDATOR = REPO / 'docs/validation/m06-managed-family-lifecycle-supplement/managed-family-lifecycle.py'
FAMILY_VALIDATOR_SHA256 = 'efb5f3a2a2c268896a2e86f4d651e007f1455a947bcf3fa149c81d5f5eda05cf'
FAMILY_HELPER = REPO / 'docs/validation/m06-installed-family-persistence/installed-family-persistence.py'
FAMILY_HELPER_SHA256 = '9da99b26a50fb02fe53b740829b925b1dd8a0da05de3a8b26ddedf3f5386ae81'
HISTORICAL_WRAPPER = REPO / 'docs/validation/m06-installed-family-persistence/run-installer-lifecycle-supplements.py'
HISTORICAL_WRAPPER_SHA256 = '65337ca9311db5d952f3c654b68181be8d9ad722dcae0da72eccd583f89c7ffe'
ORIGINAL_INPUT_PROFILE = HERE / 'run-installer-lifecycle-supplements.py'
ORIGINAL_INPUT_PROFILE_SHA256 = '84e17ec8a0fba2e7b37b101f245eed275f8c9bbd8b429cc671efa1dc2734c366'
BASE_WRAPPER = HERE / 'run-installer-lifecycle-current-dataset.py'
BASE_WRAPPER_SHA256 = '4fb7f1bce9481f6a5e7f73776dd9367de92f4ee6c7d762fd6aa1e1f4cc24c5ef'
CREDENTIAL_HELPER = HERE / 'installed-provider-credentials.py'
CREDENTIAL_HELPER_SHA256 = 'bc7b43533c51c02ac64ac715725779c439019c3dcc20d9db051f37bd98f38e06'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def reviewed_optical():
    if OPTICAL_WRAPPER.is_symlink() or sha(OPTICAL_WRAPPER) != OPTICAL_WRAPPER_SHA256:
        raise RuntimeError('The separately reviewed continuation optical wrapper changed')
    return load(OPTICAL_WRAPPER, 'installed_family_reviewed_optical_wrapper')


def reviewed_base():
    if BASE_WRAPPER.is_symlink() or sha(BASE_WRAPPER) != BASE_WRAPPER_SHA256:
        raise RuntimeError('The frozen current-dataset lifecycle profile changed')
    return load(BASE_WRAPPER, 'credential_reviewed_lifecycle_wrapper')


def transformed_harness(source, optical):
    result = reviewed_base().transformed_harness(source, optical)
    state = '    family_session = None\n'
    setup = "            disk = temp / 'install.raw'\n"
    setup_insert = """            credential_session = CREDENTIAL_MODULE.InstalledCredentials(
                api_client=api_client, password=changed_password, frame=family_session.frame,
                expected=FAMILY_EXPECTED, release=OPTICAL_IDENTITIES['new_release'],
                output=output, bindings=CREDENTIAL_BINDINGS)
""" + setup
    initial = 'on_ready=family_session.wrap_initial(provision_password) if args.verify_state else None)'
    cold = 'on_ready=family_session.wrap_cold(verify_password) if args.verify_state else None)'
    complete = '            family_session.require_complete()\n'
    finish = "    (output / ('installer-' + args.firmware + '-results.json')).write_text(json.dumps(report, indent=2) + '\\n')\n"
    finish_insert = """    report['installed_provider_credential_profile'] = CREDENTIAL_BINDINGS['credential_profile']
    if credential_session is not None:
        report['installed_provider_credentials'] = credential_session.finish(
            parent_failure=failure, inputs_unchanged=inputs_unchanged)
    else:
        report['installed_provider_credentials'] = {'result': 'NOT_REACHED'}
    report['scope'] += '; separate stored synthetic credential and removed nonsecret TERM control across the original installed cold boot; authenticated exports, no native tombstone restore claim'
""" + finish
    for anchor, replacement in (
            (state, state + '    credential_session = None\n'),
            (setup, setup_insert),
            (initial, 'on_ready=credential_session.wrap_initial(family_session.wrap_initial(provision_password)) if args.verify_state else None)'),
            (cold, 'on_ready=credential_session.wrap_cold(family_session.wrap_cold(verify_password)) if args.verify_state else None)'),
            (complete, complete + '            credential_session.require_complete()\n'),
            (finish, finish_insert)):
        if result.count(anchor) != 1:
            raise RuntimeError('The additive installed credential hook changed or is ambiguous')
        result = result.replace(anchor, replacement, 1)
    if optical.assertion_asts(source) != optical.assertion_asts(result):
        raise RuntimeError('An original installer assertion changed or was duplicated')
    if optical.helper_asts(source) != optical.helper_asts(result):
        raise RuntimeError('An original installer helper changed')
    compile(result, '<external-installer-provider-credentials>', 'exec')
    return result


def expected_native(inventory, controller, root):
    expected = {'root': root}
    for key, path in (('controller', 'usr/bin/aegis'), ('launcher', 'etc/init.d/S40aegis'),
                      ('dnsmasq', 'usr/sbin/dnsmasq')):
        row = inventory.get(path, {})
        if (row.get('mode') != '-rwxr-xr-x' or row.get('owner') != '0/0'
                or not re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', ''))):
            raise RuntimeError('Required native family input is not the exact protected executable')
        expected[key] = row['sha256']
    if expected['controller'] != controller:
        raise RuntimeError('Family observer controller differs from complete image binding')
    for path in ('usr/bin/openssl', 'usr/sbin/ip', 'bin/busybox'):
        row = inventory.get(path, {})
        if (row.get('mode') != '-rwxr-xr-x' or row.get('owner') != '0/0'
                or not re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', ''))):
            raise RuntimeError('The read-only packaged observation utility is unavailable')
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    optical = reviewed_optical()
    reviewed_base()
    optical.continuation_arguments(parser)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--image-manifest-sha256', required=True)
    parser.add_argument('--helper-sha256', required=True, help='Exact reviewed optical revision2 helper')
    parser.add_argument('--family-helper-sha256', required=True)
    parser.add_argument('--credential-helper-sha256', required=True)
    parser.add_argument('--binding-dir', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--execute', action='store_true')
    parser.add_argument('installer_argv', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    argv = args.installer_argv[1:] if args.installer_argv[:1] == ['--'] else args.installer_argv
    optical = reviewed_optical()
    values = optical.installer_arguments(argv, args)
    for digest in (args.source_manifest_sha256, args.controller_sha256, args.image_manifest_sha256,
                   args.helper_sha256, args.family_helper_sha256, args.credential_helper_sha256):
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            parser.error('Every expected digest must contain64 lowercase hexadecimal characters')
    if args.helper_sha256 != OPTICAL_HELPER_SHA256:
        parser.error('The independently reviewed optical revision2 helper identity is required')
    if args.credential_helper_sha256 != CREDENTIAL_HELPER_SHA256:
        parser.error('The independently frozen installed credential helper identity is required')
    if not args.execute and not args.check_only:
        print(json.dumps({'mode': 'plan_only', 'guest_started': False,
                          'dataset_profile': optical.DATASET_PROFILE,
                          'requires_complete_source_pass': True, 'source_delta_allowances': [],
                          'optical_additional_boots': 4, 'family_additional_boots': 0,
                          'credential_additional_boots': 0, 'native_tombstone_restore_exercised': False,
                          'additional_sparse_disk_mib': 4096, 'original_installer_argv': argv,
                          'native_qualification': 'PENDING'}, indent=2))
        return 0
    harness, optical_helper, bound, identities, optical_bindings, values = optical.verify(args, argv)
    family_helper = FAMILY_HELPER
    if optical.ordinary(CREDENTIAL_HELPER)['sha256'] != CREDENTIAL_HELPER_SHA256:
        raise RuntimeError('The frozen installed provider credential helper changed')
    if optical.ordinary(BASE_WRAPPER)['sha256'] != BASE_WRAPPER_SHA256:
        raise RuntimeError('The frozen current-dataset lifecycle profile changed')
    credential_module = load(CREDENTIAL_HELPER, 'aegis_installed_provider_credentials')
    if (args.family_helper_sha256 != FAMILY_HELPER_SHA256
            or optical.ordinary(family_helper)['sha256'] != FAMILY_HELPER_SHA256):
        raise RuntimeError('Installed-family helper content differs')
    if optical.ordinary(FAMILY_VALIDATOR)['sha256'] != FAMILY_VALIDATOR_SHA256:
        raise RuntimeError('The independently reviewed family observer contract changed')
    if optical.ordinary(HISTORICAL_WRAPPER)['sha256'] != HISTORICAL_WRAPPER_SHA256:
        raise RuntimeError('Historical combined wrapper changed')
    if optical.ordinary(ORIGINAL_INPUT_PROFILE)['sha256'] != ORIGINAL_INPUT_PROFILE_SHA256:
        raise RuntimeError('Frozen original-dataset installed-family profile changed')
    bound['original_dataset_combined_profile'] = ORIGINAL_INPUT_PROFILE
    inventory = json.loads((args.image_dir / 'engineering12-root-inventory.json').read_text())
    expected = expected_native(inventory, args.controller_sha256, identities['new_root'])
    original = harness.read_text()
    executed = transformed_harness(original, optical)
    driver = Path(__file__).resolve()
    bindings = {**optical_bindings, 'combined_wrapper_sha256': sha(driver),
                'original_input_combined_profile_sha256': ORIGINAL_INPUT_PROFILE_SHA256,
                'retained_current_dataset_profile_sha256': BASE_WRAPPER_SHA256,
                'credential_helper_sha256': CREDENTIAL_HELPER_SHA256,
                'credential_profile': credential_module.PROFILE,
                'credential_additional_boots': 0,
                'family_helper_sha256': args.family_helper_sha256,
                'family_validator_sha256': FAMILY_VALIDATOR_SHA256,
                'historical_combined_wrapper_sha256': HISTORICAL_WRAPPER_SHA256,
                'expected_native': expected,
                'executed_harness_sha256': hashlib.sha256(executed.encode()).hexdigest(),
                'all_original_assertion_asts_unchanged': True,
                'all_original_helper_asts_unchanged': True,
                'original_assertion_call_count': len(optical.assertion_asts(original)),
                'family_additional_boots': 0, 'native_qualification': 'PENDING'}
    bound.update({'family_combined_wrapper': driver, 'family_helper': family_helper,
                  'family_validator': FAMILY_VALIDATOR, 'family_historical_wrapper': HISTORICAL_WRAPPER,
                  'credential_helper': CREDENTIAL_HELPER, 'retained_current_dataset_profile': BASE_WRAPPER})
    if args.check_only:
        print(json.dumps({'mode': 'read_only_input_check', 'result': 'PASS', 'guest_started': False,
                          'bindings': bindings}, indent=2))
        return 0
    output, native_output = args.binding_dir.resolve(), Path(values['--output']).resolve()
    for path in (output, native_output):
        if path.exists() or path.is_symlink() or path == REPO or REPO in path.parents:
            raise RuntimeError('Fresh external binding and native output directories are required')
    if output == native_output or output in native_output.parents or native_output in output.parents:
        raise RuntimeError('Binding and native result directories must be separate')
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    (output / 'original-installer-source.py').write_text(original)
    (output / 'executed-installer-source.py').write_text(executed)
    (output / 'original-vs-executed.diff').write_text(''.join(difflib.unified_diff(
        original.splitlines(True), executed.splitlines(True), fromfile='original-installer',
        tofile='external-retained-lifecycle-and-installed-provider-credentials')))
    (output / 'BINDING.json').write_text(json.dumps(bindings, indent=2, sort_keys=True) + '\n')
    bound['combined_executed_harness'] = output / 'executed-installer-source.py'
    namespace = {'__name__': 'aegis_installer_with_lifecycle_supplements', '__file__': str(harness),
                 'OPTICAL_MODULE': load(optical_helper, 'aegis_combined_optical_isolation'),
                 'OPTICAL_IDENTITIES': identities, 'OPTICAL_BOUND_PATHS': bound,
                 'OPTICAL_BINDINGS': bindings, 'OPTICAL_OLD_ISO': args.previous_iso.resolve(),
                 'FAMILY_MODULE': load(family_helper, 'aegis_installed_family_persistence'),
                 'FAMILY_VALIDATOR_MODULE': load(FAMILY_VALIDATOR, 'aegis_reviewed_family_observer'),
                 'FAMILY_EXPECTED': expected, 'FAMILY_BINDINGS': bindings,
                 'CREDENTIAL_MODULE': credential_module, 'CREDENTIAL_BINDINGS': bindings}
    previous_argv = sys.argv
    try:
        exec(compile(executed, str(harness), 'exec'), namespace)
        sys.argv = [str(harness), *argv]
        namespace['main']()
    finally:
        sys.argv = previous_argv
    return 0


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    raise SystemExit(main())
