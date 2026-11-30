#!/usr/bin/env python3
"""Run engineering12/current-dataset installer and optical observations.

This separate diagnostic input profile does not reproduce the unavailable original CSV.

Default is plan-only. --check-only does not start a guest. --execute requires a
complete, unchanged release-profile source PASS and exact engineering12 composition.
This separate continuation wrapper preserves the historical runtime supplement.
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


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HARNESS = 'appliance/validation/installer-boot-check.py'
VALIDATOR = REPO / 'appliance/validation/derive-engineering-continuation.py'
VALIDATOR_SHA256 = 'c4f00db0e4f2c389b9a72c17a57791f4f34b802537c0b04e698a7033d3dc7a39'
HISTORY = REPO / 'docs/validation/m06-image-candidate10'
HISTORICAL_WRAPPER = REPO / 'docs/validation/m06-engineering-optical-supplement/revision2/run-installer-optical-isolation.py'
HISTORICAL_WRAPPER_SHA256 = 'ded0aa206d7cb5f215749b7d3fce4beb17cbbbd05a53d2a0372117a76f1d1c80'
OLD_MANIFEST_SHA256 = 'bcb549cf3150fce59f6368cd114664ae1e2253f2e3e89a2bf9b4d3d19d0ef84a'
OLD_ISO_SHA256 = 'acbfaad51a41506c8a9a23a95fe61572af474c4cd75c863698dba967613a9ae4'
OLD_RELEASE_SHA256 = '7c70e29948e1bab87546af72c532d91c8adf3f7cecf6db56fd98e5c35f39954e'
OLD_RELEASE = {'schema_version': 1, 'product': 'aegis-network-os', 'architecture': 'x86_64',
               'compatibility': 'aegis-x86_64-grub-v1', 'version': '0.6.0', 'sequence': 600, 'state_schema': 4}
NEW_RELEASE = {**OLD_RELEASE, 'version': '0.6.0-engineering12'}
NEW_RELEASE_BYTES = (json.dumps(NEW_RELEASE, indent=2) + '\n').encode()
NEW_RELEASE_SHA256 = hashlib.sha256(NEW_RELEASE_BYTES).hexdigest()
HELPER = REPO / 'docs/validation/m06-engineering-optical-supplement/revision2/optical-isolation.py'
HELPER_SHA256 = '55caff74fa374cc70d604c5afece887bb7e88c534e1b670bd4147b8508c52986'
ORIGINAL_INPUT_PROFILE = HERE / 'run-installer-optical-isolation.py'
ORIGINAL_INPUT_PROFILE_SHA256 = '9db9466486d5cb2e4aab5610ff4b3d2d4de9f80fdd0b156431217cd7e535cb4f'
CURRENT_CSV_IDENTITY = {'bytes': 14072081, 'sha256': '9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714'}
DATASET_PROFILE = {
    'name': 'engineering12-current-dataset',
    'diagnostic_input_only': True,
    'original_dataset_available': False,
    'original_dataset_reproduced': False,
    'original_dataset': {'bytes': 13825304, 'sha256': '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'},
    'selected_dataset': CURRENT_CSV_IDENTITY,
    'logical_runtime_assertions_changed': False,
    'scope': 'Installed persistence and optical/family supplements with a separately pinned current provider CSV; not an original-dataset reproduction or native capacity qualification',
}
IMAGE_FILES = (
    'aegis-validation-x86_64-bios.iso', 'vmlinuz', 'aegis-validation-initramfs.cpio.gz', 'rootfs.squashfs',
    'root-staging.cpio.gz', 'BUILD-MANIFEST.json', 'immutable-root/BUILD-MANIFEST.json',
    'SOURCE-INPUTS.json', 'SOURCE-RESULTS.json', 'CONTROLLER-INPUT.json', 'ENGINEERING-RELEASE.json',
    'PACKAGED-ROOT-DELTA.json', 'BOOTSTRAP-PIN-READBACK.json', 'image10-root-inventory.json',
    'engineering12-root-inventory.json')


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
        report['scope'] += '; separately bound two-way image10/engineering12 optical isolation, with original cold-boot callback reused once'
    else:
        report['engineering_optical_isolation'] = {'result': 'NOT_REACHED'}
    report['dataset_profile'] = OPTICAL_BINDINGS['dataset_profile']
    report['scope'] += '; engineering12/current-dataset profile with a separately pinned provider CSV; original dataset unavailable and not reproduced'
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


def installer_arguments(argv, selected=None):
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
    if selected is None:
        raise RuntimeError('Explicit reviewed tool and SSH roots are required')
    exact = {'--tool-root': selected.tool_root,
             '--ssh-client-root': selected.ssh_client_root,
             '--ssh-library-root': selected.ssh_library_root}
    if any(not Path(values[name]).is_absolute() or
           Path(values[name]).resolve() != Path(path).resolve() for name, path in exact.items()):
        raise RuntimeError('An installer tool argument differs from its explicitly bound root')
    return values


def complete_source(source, expected_manifest, expected_controller):
    if ordinary(VALIDATOR)['sha256'] != VALIDATOR_SHA256:
        raise RuntimeError('The independently reviewed complete-source validator changed')
    validator = load(VALIDATOR, 'optical_continuation_complete_source_validator')
    frozen, results = validator.verify_source(REPO, source, expected_manifest, expected_controller)
    row = next((row for row in frozen['inputs']
                if row['path'] == 'appliance/validation/derive-engineering-continuation.py'), None)
    if row is None or row['sha256'] != VALIDATOR_SHA256:
        raise RuntimeError('Complete-source validator is not among the exact frozen inputs')
    return validator, frozen, results


def verify_image(image, source, args, validator, frozen, results):
    image_manifest = image / 'IMAGE-MANIFEST.json'
    if ordinary(image_manifest)['sha256'] != args.image_manifest_sha256:
        raise RuntimeError('Exact engineering12 composition identity differs')
    current = json.loads(image_manifest.read_text())
    if (current.get('kind') != 'aegis-0.6-engineering12-continuation-image'
            or current.get('builder_sha256') != VALIDATOR_SHA256
            or current.get('source_qualification_frozen_manifest_sha256') != args.source_manifest_sha256
            or current.get('source_archive_sha256') != sha(source / 'frozen-inputs.tar.gz')
            or current.get('controller_sha256') != args.controller_sha256
            or current.get('source_delta_allowances') != [] or current.get('source_test_profile') != 'release'
            or current.get('build_sources_unchanged') is not True
            or current.get('frozen_inputs') != len(frozen['inputs'])
            or current.get('source_counts') != {key: results[key] for key in ('passed', 'failed', 'ignored', 'suite_results')}
            or current.get('release') != NEW_RELEASE
            or current.get('allowed_root_changes') != list(validator.ALLOWED_CHANGES)
            or current.get('native_packages_rebuilt') is not False
            or current.get('disposable_qa_trust_embedded') is not False
            or set(current.get('files', {})) != set(IMAGE_FILES)):
        raise RuntimeError('The optical supplement requires the exact source-qualified engineering12 composition')
    bound = {'optical_image_manifest': image_manifest}
    for name in IMAGE_FILES:
        ordinary(image / name, current['files'][name])
        bound['optical_image_' + name] = image / name
    for original, copied in (('frozen-inputs.json', 'SOURCE-INPUTS.json'),
                             ('source-results.json', 'SOURCE-RESULTS.json'),
                             ('controller.json', 'CONTROLLER-INPUT.json')):
        if ordinary(source / original) != ordinary(image / copied):
            raise RuntimeError('Image source receipts differ from the complete qualification')
    if current['files']['vmlinuz'] != validator.BASE_FILES['vmlinuz']:
        raise RuntimeError('Engineering12 kernel differs from exact image10')
    if ordinary(image / 'ENGINEERING-RELEASE.json') != {'bytes': len(NEW_RELEASE_BYTES), 'sha256': NEW_RELEASE_SHA256}:
        raise RuntimeError('Engineering12 protected release bytes changed')
    previous, old_inventory = validator.load_foundation(REPO)
    if (current.get('baseline_iso_sha256') != OLD_ISO_SHA256
            or current.get('baseline_manifest_sha256') != OLD_MANIFEST_SHA256
            or current.get('baseline_inventory_sha256') != validator.BASE_INVENTORY_SHA256
            or current.get('native_engine_packages') != previous['native_engine_packages']
            or current.get('native_ssh_packages') != previous['native_ssh_packages']):
        raise RuntimeError('Engineering12 native foundation differs from exact image10')
    if json.loads((image / 'image10-root-inventory.json').read_text()) != old_inventory:
        raise RuntimeError('Engineering12 historical root inventory was substituted')
    inventory = json.loads((image / 'engineering12-root-inventory.json').read_text())
    replacements = {'usr/bin/aegis': ordinary(source / 'bin/aegis'),
                    'etc/init.d/S40aegis': ordinary(REPO / validator.S40_SOURCE),
                    'etc/aegis/release.json': {'bytes': len(NEW_RELEASE_BYTES), 'sha256': NEW_RELEASE_SHA256}}
    difference = validator.verify_root_delta(old_inventory, inventory, replacements)
    if json.loads((image / 'PACKAGED-ROOT-DELTA.json').read_text()) != difference:
        raise RuntimeError('Packaged root delta receipt differs from the complete inventories')
    previous_iso = args.previous_iso.resolve()
    if ordinary(previous_iso) != previous['files']['aegis-validation-x86_64-bios.iso']:
        raise RuntimeError('Exact historical image10 ISO changed')
    bound['optical_previous_iso'] = previous_iso
    for name, expected in validator.BASE_FILES.items():
        path = image / 'preserved-image10' / name
        ordinary(path, expected)
        bound['optical_previous_' + name] = path
    squash = validator.module('optical_continuation_bootstrap_readback', REPO / 'appliance/validation/build-squashfs-root.py')
    bootstrap = image / 'aegis-validation-initramfs.cpio.gz'
    old_bootstrap = image / 'preserved-image10/aegis-validation-initramfs.cpio.gz'
    rows = squash.load_records(bootstrap, current['files']['aegis-validation-initramfs.cpio.gz']['sha256'])
    old_rows = squash.load_records(old_bootstrap, validator.BASE_FILES['aegis-validation-initramfs.cpio.gz']['sha256'])
    pin_name = 'etc/aegis/rootfs.sha256'
    changed = [name for name in old_rows if rows.get(name) != old_rows[name]]
    if (set(rows) != set(old_rows) or changed != [pin_name]
            or rows[pin_name]['fields'] != old_rows[pin_name]['fields']
            or rows[pin_name]['data'] != (current['files']['rootfs.squashfs']['sha256'] + '\n').encode()):
        raise RuntimeError('Actual bootstrap differs outside its exact immutable root pin')
    expected_pin = {'result': 'PASS', 'changed_entries': [pin_name],
                    'all_other_bootstrap_entries_unchanged': True,
                    'rootfs_sha256': current['files']['rootfs.squashfs']['sha256']}
    if json.loads((image / 'BOOTSTRAP-PIN-READBACK.json').read_text()) != expected_pin:
        raise RuntimeError('Exact actual bootstrap pin receipt is missing')
    if current.get('tools') != validator.tool_inputs(args.tool_root.resolve()):
        raise RuntimeError('Selected tool root differs from exact image assembly tooling')
    for name, record in current['tools'].items():
        bound['optical_assembly_tool_' + name] = Path(record['resolved'])
    bound['optical_previous_manifest'] = HISTORY / 'IMAGE-MANIFEST.json'
    bound['optical_previous_inventory'] = HISTORY / 'candidate10-root-inventory.json'
    return current, previous, inventory, bound


def runtime_tool_paths(args):
    roots = [args.tool_root.resolve(), args.ssh_client_root.resolve(), args.ssh_library_root.resolve()]
    for root in roots:
        if not root.is_dir():
            raise RuntimeError('An explicit runtime tool root is missing')
    paths = {}
    required = ['usr/bin/qemu-system-x86_64', 'usr/sbin/e2fsck', 'usr/sbin/debugfs',
                'usr/share/seabios/bios-256k.bin', 'usr/share/seabios/vgabios-stdvga.bin',
                'usr/share/OVMF/OVMF_CODE_4M.fd', 'usr/share/OVMF/OVMF_VARS_4M.fd']
    selected = [(roots[0], name) for name in required]
    selected += [(roots[1], 'usr/bin/ssh'), (roots[1], 'usr/bin/ssh-keygen'),
                 (roots[2], 'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')]
    for number, (root, name) in enumerate(selected):
        path = root / name
        ordinary(path)
        paths['optical_runtime_tool_' + str(number)] = path
    # These are additional immutable run inputs. The original harness separately
    # verifies the complete SSH loader resolution stays inside the selected roots.
    for number, root in enumerate(roots):
        for directory in [root / 'usr/lib/x86_64-linux-gnu', root / 'usr/lib/qemu',
                          *([root / 'usr/share/qemu', root / 'usr/share/seabios', root / 'usr/share/OVMF'] if number == 0 else [])]:
            if not directory.exists():
                continue
            for path in sorted(directory.rglob('*')):
                if path.is_symlink():
                    resolved = path.resolve(strict=True)
                    if not any(resolved.is_relative_to(allowed) for allowed in roots):
                        raise RuntimeError('Runtime tool link resolves outside selected roots: ' + str(path))
                    if not resolved.is_file():
                        continue
                elif not path.is_file():
                    continue
                ordinary(path.resolve(strict=True))
                paths['optical_runtime_input_' + str(len(paths))] = path
    return paths


def dataset_identity(path):
    actual = ordinary(path)
    if actual != CURRENT_CSV_IDENTITY:
        raise RuntimeError('Current-dataset profile requires its exact CSV size and SHA-256')
    return {**DATASET_PROFILE, 'input': {'path': str(path.resolve()), **actual}}


def verify(args, argv):
    source, image = args.source_dir.resolve(), args.image_dir.resolve()
    values = installer_arguments(argv, args)
    validator, frozen, results = complete_source(source, args.source_manifest_sha256, args.controller_sha256)
    rows = frozen['inputs']
    current, previous, inventory, bound = verify_image(image, source, args, validator, frozen, results)
    if ordinary(HISTORICAL_WRAPPER)['sha256'] != HISTORICAL_WRAPPER_SHA256:
        raise RuntimeError('Historical optical wrapper changed')
    if ordinary(ORIGINAL_INPUT_PROFILE)['sha256'] != ORIGINAL_INPUT_PROFILE_SHA256:
        raise RuntimeError('Frozen original-dataset optical profile changed')
    bound['original_dataset_optical_profile'] = ORIGINAL_INPUT_PROFILE
    bound.update({'optical_wrapper': Path(__file__).resolve(), 'optical_source_validator': VALIDATOR,
                  'optical_source_manifest': source / 'frozen-inputs.json',
                  'optical_source_results': source / 'source-results.json',
                  'optical_source_controller': source / 'bin/aegis',
                  'optical_source_controller_receipt': source / 'controller.json',
                  'optical_source_archive': source / 'frozen-inputs.tar.gz',
                  'optical_historical_wrapper': HISTORICAL_WRAPPER})
    for number, row in enumerate(rows):
        bound['optical_frozen_source_' + str(number)] = REPO / row['path']
    old_release = REPO / 'docs/validation/m06-engineering-release-isolation/image10-actual-release.json'
    if (ordinary(old_release) != {'bytes': 192, 'sha256': OLD_RELEASE_SHA256}
            or json.loads(old_release.read_text()) != OLD_RELEASE):
        raise RuntimeError('Previous protected release readback changed')
    bound['optical_old_release'] = old_release
    if args.helper_sha256 != HELPER_SHA256 or ordinary(HELPER)['sha256'] != HELPER_SHA256:
        raise RuntimeError('The exact independently reviewed optical helper changed')
    bound['optical_helper'] = HELPER
    names = ('aegis-validation-x86_64-bios.iso', 'aegis-validation-initramfs.cpio.gz')
    if (Path(values['--image-dir']).resolve() != image
            or Path(values['--rootfs']).resolve() != image / 'rootfs.squashfs'
            or Path(values.get('--iso', image / names[0])).resolve() != image / names[0]
            or Path(values.get('--initramfs', image / names[1])).resolve() != image / names[1]):
        raise RuntimeError('Original installer argv does not select the exact bound new payloads')
    legacy, supplied = Path(values['--legacy-iso']), Path(values['--geo-csv'])
    if ordinary(legacy)['sha256'] != '4347f6c817d3556cd05d7ee8fb9acacf750e704f95efd8348116308352488172':
        raise RuntimeError('Original pinned0.4 ISO bytes changed')
    dataset = dataset_identity(supplied)
    bound['current_dataset_csv'] = supplied
    bound.update(runtime_tool_paths(args))
    identities = {'old_release': OLD_RELEASE, 'new_release': NEW_RELEASE,
                  'old_root': previous['files']['rootfs.squashfs']['sha256'],
                  'new_root': current['files']['rootfs.squashfs']['sha256'],
                  'old_initramfs': previous['files'][names[1]]['sha256'],
                  'new_initramfs': current['files'][names[1]]['sha256']}
    bindings = {'dataset_profile': dataset,
                'original_input_profile_wrapper_sha256': ORIGINAL_INPUT_PROFILE_SHA256,
                'source_manifest_sha256': args.source_manifest_sha256,
                'source_results_sha256': sha(source / 'source-results.json'),
                'source_inputs': len(rows), 'source_target_count': results['suite_results'], 'source_delta_allowances': [],
                'controller_sha256': args.controller_sha256,
                'image12_manifest_sha256': args.image_manifest_sha256,
                'image10_manifest_sha256': OLD_MANIFEST_SHA256,
                'image12_iso': current['files'][names[0]], 'image10_iso': previous['files'][names[0]],
                'old_release_sha256': OLD_RELEASE_SHA256, 'new_release_sha256': NEW_RELEASE_SHA256,
                'helper_sha256': args.helper_sha256, 'wrapper_sha256': sha(Path(__file__).resolve()),
                'historical_wrapper_sha256': HISTORICAL_WRAPPER_SHA256,
                'source_validator_sha256': VALIDATOR_SHA256, 'firmware': values['--firmware'],
                'selected_tool_roots': {name: str(getattr(args, name).resolve())
                                       for name in ('tool_root', 'ssh_client_root', 'ssh_library_root')},
                'original_harness_sha256': sha(REPO / HARNESS), 'native_qualification': 'PENDING'}
    return REPO / HARNESS, HELPER, bound, identities, bindings, values


def continuation_arguments(parser):
    parser.add_argument('--previous-iso', type=Path, required=True, help='Exact preserved image10 ISO')
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--ssh-client-root', type=Path, required=True)
    parser.add_argument('--ssh-library-root', type=Path, required=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    continuation_arguments(parser)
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
    values = installer_arguments(argv, args)
    for digest in (args.source_manifest_sha256, args.controller_sha256,
                   args.image_manifest_sha256, args.helper_sha256):
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            parser.error('Every expected digest must contain64 lowercase hexadecimal characters')
    if not args.execute and not args.check_only:
        print(json.dumps({'mode': 'plan_only', 'guest_started': False,
                          'dataset_profile': DATASET_PROFILE,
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
                 'OPTICAL_BINDINGS': bindings, 'OPTICAL_OLD_ISO': args.previous_iso.resolve()}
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
