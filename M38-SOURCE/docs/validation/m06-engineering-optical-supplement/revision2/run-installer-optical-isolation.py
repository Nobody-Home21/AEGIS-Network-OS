#!/usr/bin/env python3
"""Run the unchanged full installer with separately bound optical observations.

Default is plan-only. --check-only does not start a guest. --execute requires a
complete, unchanged release-profile source PASS and exact image11 composition.
"""
import argparse
import ast
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import sys


BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
PREVIOUS = BASE / 'aegis-engineering06-candidate10'
HARNESS = 'appliance/validation/installer-boot-check.py'
VALIDATOR = REPO / 'docs/validation/m06-image11-preparation/assemble-engineering-candidate11.py'
VALIDATOR_SHA256 = 'd284257066f8a190dfac86dda3e06dc4bc193cd556d41b9f9f28c1e1bc6e3d4e'
OLD_MANIFEST_SHA256 = 'bcb549cf3150fce59f6368cd114664ae1e2253f2e3e89a2bf9b4d3d19d0ef84a'
OLD_ISO_SHA256 = 'acbfaad51a41506c8a9a23a95fe61572af474c4cd75c863698dba967613a9ae4'
OLD_RELEASE_SHA256 = '7c70e29948e1bab87546af72c532d91c8adf3f7cecf6db56fd98e5c35f39954e'
NEW_RELEASE_SHA256 = 'ae534d73ab998b437f87b89709b631572bf8cea700adefe21bbac8b6b7db4b7f'
OLD_RELEASE = {'schema_version': 1, 'product': 'aegis-network-os', 'architecture': 'x86_64',
               'compatibility': 'aegis-x86_64-grub-v1', 'version': '0.6.0', 'sequence': 600, 'state_schema': 4}
NEW_RELEASE = {**OLD_RELEASE, 'version': '0.6.0-engineering11'}
HELPER = 'optical-isolation.py'


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ordinary(path, expected=None):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('An ordinary bound file is required: ' + str(path))
    value = {'bytes': before.st_size, 'sha256': sha(path)}
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise RuntimeError('Input changed while being read')
    if expected is not None and any(value[k] != expected[k] for k in value):
        raise RuntimeError('Bound file content differs: ' + str(path))
    return value


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def assertion_asts(source):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Assert) or (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name) and node.func.id in ('check', 'check_credential'))]


def helper_asts(source):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name != 'main']


def transformed_harness(source):
    inputs = "    input_hashes = {name: sha(path) for name, path in frozen_paths.items()}\n"
    start = "    failure = None\n    failure_type = None\n    try:\n"
    reverse = """            boot([disk, protected], 'Existing AEGIS installation reused', temp, cd=False,
                 on_ready=verify_password if args.verify_state else None)
"""
    reverse_insert = """            optical_session = OPTICAL_MODULE.OpticalIsolation(
                boot=boot, api_client=api_client, sparse=sparse, sha=sha,
                temp=temp, disk=disk, disk_size=disk_size, old_iso=OPTICAL_OLD_ISO,
                firmware=args.firmware, old_release=OPTICAL_IDENTITIES['old_release'],
                new_release=OPTICAL_IDENTITIES['new_release'], old_root=OPTICAL_IDENTITIES['old_root'],
                new_root=OPTICAL_IDENTITIES['new_root'], old_initramfs=OPTICAL_IDENTITIES['old_initramfs'],
                new_initramfs=OPTICAL_IDENTITIES['new_initramfs'], old_password=legacy_password,
                new_password=changed_password, live_password=live_password, output=output,
                bindings=OPTICAL_BINDINGS, original_check_count=len(results),
                observation_counts={'persistence': len(persistence_observations),
                    'topology': len(topology_observations), 'extensions': len(extension_observations),
                    'ssh': len(ssh_observations)})
            optical_session.reverse()
""" + reverse
    returned = "            check(sha(protected) == protected_hash, 'Existing data disk remains unchanged after disk-only boot')\n"
    returned_insert = returned + """            optical_session.new_disk_returned(
                persistence=persistence_observations, topology=topology_observations,
                extensions=extension_observations, ssh=ssh_observations,
                original_check_count=len(results))
"""
    forward = """                boot([legacy_disk], 'Existing AEGIS installation reused', temp, cd=False,
                     on_ready=verify_legacy_return)
"""
    finish = "    (output / ('installer-' + args.firmware + '-results.json')).write_text(json.dumps(report, indent=2) + '\\n')\n"
    finish_insert = """    if optical_session is not None:
        report['engineering_optical_isolation'] = optical_session.finish(
            parent_failure=failure, inputs_unchanged=inputs_unchanged)
        report['scope'] += '; separately bound two-way image10/image11 optical isolation, with original cold-boot callback reused once'
    else:
        report['engineering_optical_isolation'] = {'result': 'NOT_REACHED'}
""" + finish
    result = source
    for anchor, replacement in (
            (inputs, '    frozen_paths.update(OPTICAL_BOUND_PATHS)\n' + inputs),
            (start, '    optical_session = None\n' + start),
            (reverse, reverse_insert), (returned, returned_insert),
            (forward, forward + '            optical_session.forward()\n'), (finish, finish_insert)):
        if result.count(anchor) != 1:
            raise RuntimeError('Original installer hook changed or is ambiguous')
        result = result.replace(anchor, replacement, 1)
    if assertion_asts(source) != assertion_asts(result):
        raise RuntimeError('An original installer assertion changed or was duplicated')
    if helper_asts(source) != helper_asts(result):
        raise RuntimeError('An original installer helper changed')
    return result


def installer_arguments(argv):
    required_values = {'--tool-root', '--image-dir', '--rootfs', '--memory-mib', '--output',
                       '--firmware', '--geo-csv', '--ssh-client-root', '--ssh-library-root', '--legacy-iso'}
    required_flags = {'--verify-state', '--verify-topology', '--verify-core', '--verify-extensions', '--verify-ssh'}
    values_allowed = required_values | {'--iso', '--initramfs', '--disk-size-mib', '--vcpus'}
    values, seen = {}, set()
    index = 0
    while index < len(argv):
        name = argv[index]
        if name not in values_allowed | required_flags or name in seen:
            raise RuntimeError('Unknown, abbreviated, duplicated or early-return installer argument: ' + name)
        seen.add(name)
        if name in required_flags:
            index += 1
            continue
        if index + 1 == len(argv) or argv[index + 1].startswith('--'):
            raise RuntimeError('Missing installer argument value')
        values[name] = argv[index + 1]
        index += 2
    if not (required_values | required_flags) <= seen:
        raise RuntimeError('All original state/topology/core/extensions/SSH and pinned0.4 checks are required')
    if (values['--memory-mib'] != '4096' or values['--firmware'] not in ('bios', 'uefi')
            or values.get('--disk-size-mib', '4096') != '4096'
            or values.get('--vcpus', '2') not in ('1', '2')):
        raise RuntimeError('The reviewed installer profile is one4096MiB guest with a sparse4096MiB disk')
    exact = {'--tool-root': BASE / 'aegis-tools/debian-root',
             '--ssh-client-root': BASE / 'aegis-tools/ssh-native/engines-root',
             '--ssh-library-root': BASE / 'aegis-tools/engines-root',
             '--geo-csv': BASE / 'aegis-inputs/IP2LOCATION-LITE-DB.CSV',
             '--legacy-iso': BASE / 'aegis-inputs/aegis-0.4.0-validation-x86_64.iso'}
    if any(Path(values[name]).resolve() != path for name, path in exact.items()):
        raise RuntimeError('An existing pinned tool, supplied CSV or legacy0.4 input was replaced')
    return values


def verify(args, argv):
    source, image = args.source_dir.resolve(), args.image_dir.resolve()
    if ordinary(VALIDATOR)['sha256'] != VALIDATOR_SHA256:
        raise RuntimeError('The independently reviewed complete-source validator changed')
    validator = load(VALIDATOR, 'optical_complete_source_validator')
    frozen, rows, results = validator.verify_source(source, args.source_manifest_sha256, args.controller_sha256)
    if results.get('failed') != 0:
        raise RuntimeError('Complete source result contains a failure')
    image_manifest = image / 'IMAGE-MANIFEST.json'
    if ordinary(image_manifest)['sha256'] != args.image_manifest_sha256:
        raise RuntimeError('Exact image11 composition identity differs')
    current = json.loads(image_manifest.read_text())
    release = validator.verify_release_override()
    if (current.get('kind') != 'aegis-0.6-engineering-candidate11-image-composition'
            or current.get('source_qualification_frozen_manifest_sha256') != args.source_manifest_sha256
            or current.get('source_results_sha256') != sha(source / 'source-results.json')
            or current.get('controller_sha256') != args.controller_sha256
            or current.get('source_delta_allowances') != [] or current.get('source_test_profile') != 'release'
            or current.get('build_sources_unchanged') is not True
            or current.get('engineering_release_override') != release):
        raise RuntimeError('The optical supplement requires the exact qualified unique-release image11')
    old_manifest = PREVIOUS / 'IMAGE-MANIFEST.json'
    if ordinary(old_manifest)['sha256'] != OLD_MANIFEST_SHA256:
        raise RuntimeError('Exact prior image10 manifest changed')
    previous = json.loads(old_manifest.read_text())
    bound = {'optical_wrapper': Path(__file__).resolve(), 'optical_source_validator': VALIDATOR,
             'optical_source_manifest': source / 'frozen-inputs.json',
             'optical_source_results': source / 'source-results.json',
             'optical_source_controller': source / 'bin/aegis',
             'optical_image11_manifest': image_manifest, 'optical_image10_manifest': old_manifest,
             'optical_new_release': validator.RELEASE_OVERRIDE}
    for number, row in enumerate(rows):
        bound['optical_frozen_source_' + str(number)] = REPO / row['path']
    names = ('aegis-validation-x86_64-bios.iso', 'aegis-validation-initramfs.cpio.gz', 'rootfs.squashfs', 'vmlinuz')
    for label, directory, manifest in (('new', image, current), ('old', PREVIOUS, previous)):
        for name in names:
            ordinary(directory / name, manifest['files'][name])
            bound['optical_' + label + '_' + name] = directory / name
    if previous['files'][names[0]]['sha256'] != OLD_ISO_SHA256:
        raise RuntimeError('Wrong historical engineering medium')
    for name in ('candidate11-root-inventory.json', 'PACKAGED-ROOT-DELTA.json', 'BOOTSTRAP-PIN-READBACK.json'):
        ordinary(image / name, current['files'][name])
        bound['optical_new_' + name] = image / name
    inventory = json.loads((image / 'candidate11-root-inventory.json').read_text())
    expected_init = next(row['sha256'] for row in rows if row['path'].endswith('/etc/init.d/S40aegis'))
    old_inventory = PREVIOUS / 'candidate10-root-inventory.json'
    ordinary(old_inventory, previous['files'][old_inventory.name])
    bound['optical_old_root_inventory'] = old_inventory
    difference = validator.compare_roots(json.loads(old_inventory.read_text()), inventory,
                                        args.controller_sha256, expected_init, NEW_RELEASE_SHA256)
    if not difference['only_expected_runtime_files_changed']:
        raise RuntimeError('Image11 contains a change outside its exact three reviewed runtime paths')
    pin = json.loads((image / 'BOOTSTRAP-PIN-READBACK.json').read_text())
    if (pin.get('result') != 'PASS' or pin.get('release_in_bootstrap') is not False
            or pin.get('rootfs') != current['files']['rootfs.squashfs']
            or pin.get('bootstrap') != current['files']['aegis-validation-initramfs.cpio.gz']):
        raise RuntimeError('Exact actual bootstrap pin readback is missing')
    old_release = REPO / 'docs/validation/m06-engineering-release-isolation/image10-actual-release.json'
    if (ordinary(old_release) != {'bytes': 192, 'sha256': OLD_RELEASE_SHA256}
            or json.loads(old_release.read_text()) != OLD_RELEASE):
        raise RuntimeError('Previous protected release readback changed')
    bound['optical_old_release'] = old_release
    helper = Path(__file__).with_name(HELPER)
    if ordinary(helper)['sha256'] != args.helper_sha256:
        raise RuntimeError('External optical helper identity differs')
    bound['optical_helper'] = helper
    values = installer_arguments(argv)
    if (Path(values['--image-dir']).resolve() != image
            or Path(values['--rootfs']).resolve() != image / 'rootfs.squashfs'
            or Path(values.get('--iso', image / names[0])).resolve() != image / names[0]
            or Path(values.get('--initramfs', image / names[1])).resolve() != image / names[1]):
        raise RuntimeError('Original installer argv does not select the exact bound new payloads')
    legacy = Path(values['--legacy-iso'])
    supplied = Path(values['--geo-csv'])
    if (sha(legacy) != '4347f6c817d3556cd05d7ee8fb9acacf750e704f95efd8348116308352488172'
            or sha(supplied) != '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'):
        raise RuntimeError('Original pinned0.4 or supplied CSV bytes changed')
    identities = {'old_release': OLD_RELEASE, 'new_release': NEW_RELEASE,
                  'old_root': previous['files']['rootfs.squashfs']['sha256'],
                  'new_root': current['files']['rootfs.squashfs']['sha256'],
                  'old_initramfs': previous['files'][names[1]]['sha256'],
                  'new_initramfs': current['files'][names[1]]['sha256']}
    bindings = {'source_manifest_sha256': args.source_manifest_sha256,
                'source_results_sha256': sha(source / 'source-results.json'),
                'source_inputs': len(rows), 'source_delta_allowances': [],
                'controller_sha256': args.controller_sha256,
                'image11_manifest_sha256': args.image_manifest_sha256,
                'image10_manifest_sha256': OLD_MANIFEST_SHA256,
                'image11_iso': current['files'][names[0]], 'image10_iso': previous['files'][names[0]],
                'old_release_sha256': OLD_RELEASE_SHA256, 'new_release_sha256': NEW_RELEASE_SHA256,
                'helper_sha256': args.helper_sha256, 'wrapper_sha256': sha(Path(__file__).resolve()),
                'source_validator_sha256': VALIDATOR_SHA256, 'firmware': values['--firmware'],
                'original_harness_sha256': sha(REPO / HARNESS), 'native_qualification': 'PENDING'}
    return REPO / HARNESS, helper, bound, identities, bindings, values


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--image-manifest-sha256', required=True)
    parser.add_argument('--helper-sha256', required=True)
    parser.add_argument('--binding-dir', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--execute', action='store_true')
    parser.add_argument('installer_argv', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    argv = args.installer_argv[1:] if args.installer_argv[:1] == ['--'] else args.installer_argv
    values = installer_arguments(argv)
    for digest in (args.source_manifest_sha256, args.controller_sha256,
                   args.image_manifest_sha256, args.helper_sha256):
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            parser.error('Every expected digest must contain64 lowercase hexadecimal characters')
    if not args.execute and not args.check_only:
        print(json.dumps({'mode': 'plan_only', 'guest_started': False,
                          'requires_complete_source_pass': True, 'source_delta_allowances': [],
                          'additional_guest_boots': 4, 'additional_sparse_disk_mib': 4096,
                          'original_installer_argv': argv, 'optical_isolation_qualified': False}, indent=2))
        return 0
    harness, helper, bound, identities, bindings, values = verify(args, argv)
    original = harness.read_text()
    executed = transformed_harness(original)
    bindings.update({'executed_harness_sha256': hashlib.sha256(executed.encode()).hexdigest(),
                     'all_original_assertion_asts_unchanged': True,
                     'all_original_helper_asts_unchanged': True,
                     'original_assertion_call_count': len(assertion_asts(original))})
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
        original.splitlines(True), executed.splitlines(True), fromfile='original-installer', tofile='external-optical-supplement')))
    (output / 'BINDING.json').write_text(json.dumps(bindings, indent=2, sort_keys=True) + '\n')
    bound['optical_executed_harness'] = output / 'executed-installer-source.py'
    namespace = {'__name__': 'aegis_installer_with_optical_supplement', '__file__': str(harness),
                 'OPTICAL_MODULE': load(helper, 'aegis_external_optical_isolation'),
                 'OPTICAL_IDENTITIES': identities, 'OPTICAL_BOUND_PATHS': bound,
                 'OPTICAL_BINDINGS': bindings, 'OPTICAL_OLD_ISO': PREVIOUS / 'aegis-validation-x86_64-bios.iso'}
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
