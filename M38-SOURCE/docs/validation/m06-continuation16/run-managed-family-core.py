#!/usr/bin/env python3
"""Bind one external family supplement to the unchanged core guest harness.

The default only prints a plan. --check-only verifies inputs without a guest;
--execute requires a complete source PASS and an exact engineering12 composition.
The historical family helper and every original core assertion stay unchanged.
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


REPO = Path(__file__).resolve().parents[3]
HARNESS = 'appliance/validation/services-topology-check.py'
LAUNCHER = 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'
HELPER_NAME = 'managed-family-lifecycle.py'
HISTORICAL = REPO / 'docs/validation/m06-managed-family-lifecycle-supplement'
HISTORICAL_WRAPPER_SHA256 = '570373568c85b042d98a2359455ccb135c188e492af108c004817ffe761d8973'
HELPER_SHA256 = 'efb5f3a2a2c268896a2e86f4d651e007f1455a947bcf3fa149c81d5f5eda05cf'
BUILDER = 'appliance/validation/derive-engineering-continuation.py'
BUILDER_SHA256 = 'c4f00db0e4f2c389b9a72c17a57791f4f34b802537c0b04e698a7033d3dc7a39'
IMAGE_FILES = {
    'aegis-validation-x86_64-bios.iso', 'vmlinuz', 'aegis-validation-initramfs.cpio.gz',
    'rootfs.squashfs', 'root-staging.cpio.gz', 'BUILD-MANIFEST.json',
    'immutable-root/BUILD-MANIFEST.json', 'SOURCE-INPUTS.json', 'SOURCE-RESULTS.json',
    'CONTROLLER-INPUT.json', 'ENGINEERING-RELEASE.json', 'PACKAGED-ROOT-DELTA.json',
    'BOOTSTRAP-PIN-READBACK.json', 'image10-root-inventory.json', 'engineering12-root-inventory.json',
}


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ordinary(path, expected=None):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('An ordinary bound file is required: ' + str(path))
    result = {'bytes': before.st_size, 'sha256': sha(path)}
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise RuntimeError('Bound input changed while being read')
    if expected is not None and any(result[key] != expected[key] for key in result):
        raise RuntimeError('Bound file identity differs: ' + str(path))
    return result


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_call_ast(source):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == 'check']


def transformed_harness(source):
    """Only bind inputs, invoke the supplement, and describe its separate scope."""
    input_anchor = "    before = {name: sha(path) for name, path in frozen.items()}\n"
    input_replacement = "    frozen.update(MANAGED_FAMILY_BOUND_PATHS)\n" + input_anchor
    hook_anchor = "                report['core_qualified'] = True\n"
    hook = """                phase('Managed S40 DHCP family lifecycle supplement')
                report['observations']['managed_family_s40_requested'] = True
                save()
                report['observations']['managed_family_s40'] = MANAGED_FAMILY_MODULE.run(
                    api=api, frame=lambda command: origin.framed_probe(vga, command),
                    wait_for=wait_for, startup_budget=startup_budget,
                    bind_applied_transaction=bind_applied_transaction, output=output,
                    controller_sha256=MANAGED_FAMILY_IDENTITIES['controller'],
                    launcher_sha256=MANAGED_FAMILY_IDENTITIES['launcher'],
                    native_sha256=MANAGED_FAMILY_IDENTITIES['dnsmasq'],
                    source_bindings=MANAGED_FAMILY_SOURCE_BINDINGS)
""" + hook_anchor
    scope_anchor = "    save()\n    print(json.dumps({'report': str(output / 'services-topology-results.json')"
    scope = """    if report['observations'].get('managed_family_s40'):
        report['scope'] += ' Separate supplement: actual S40 DHCPv4/DHCPv6/RA lifecycle, exact managed process identities and sockets, retained settings and guarded rollback; no additional wire exchange or cold-boot claim.'
""" + scope_anchor
    result = source
    for anchor, replacement in ((input_anchor, input_replacement), (hook_anchor, hook),
                                (scope_anchor, scope)):
        if result.count(anchor) != 1:
            raise RuntimeError('Original core harness hook changed or is ambiguous')
        result = result.replace(anchor, replacement, 1)
    if check_call_ast(source) != check_call_ast(result):
        raise RuntimeError('An original core assertion changed')
    before = ast.parse(source)
    after = ast.parse(result)
    original_functions = {n.name: ast.dump(n, include_attributes=False) for n in before.body
                          if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name != 'main'}
    current_functions = {n.name: ast.dump(n, include_attributes=False) for n in after.body
                         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name != 'main'}
    if original_functions != current_functions:
        raise RuntimeError('An original core helper changed')
    return result


def core_arguments(argv, tool_root):
    """Pin the execution profile while leaving all original required flags intact."""
    required = {'--tool-root', '--iso', '--controller', '--services-probe', '--dns-query-probe',
                '--output-dir', '--label', '--expected-version', '--core-services-probe', '--memory-mib'}
    valued = required | {'--vcpus'}
    values = {}
    index = 0
    seen = set()
    while index < len(argv):
        flag = argv[index]
        if flag not in valued | {'--core'} or flag in seen:
            raise RuntimeError('Unknown, abbreviated or duplicated original core argument: ' + flag)
        seen.add(flag)
        if flag == '--core':
            index += 1
            continue
        if index + 1 >= len(argv) or argv[index + 1].startswith('--'):
            raise RuntimeError('Missing original core argument value: ' + flag)
        values[flag] = argv[index + 1]
        index += 2
    if not required <= seen:
        raise RuntimeError('An explicit required original core argument is missing')
    if '--core' not in seen or values['--label'] != 'engineering' or values['--memory-mib'] != '4096':
        raise RuntimeError('The supplement requires one 4096 MiB engineering core guest')
    if values['--expected-version'] != '0.6.0' or values.get('--vcpus', '2') not in ('1', '2'):
        raise RuntimeError('Explicit version or CPU profile differs from the reviewed core gate')
    if Path(values['--tool-root']).resolve() != Path(tool_root).resolve():
        raise RuntimeError('The explicitly bound recovered native tool root is required')
    return values


def verify_image(image, manifest, source, args, builder, result, controller):
    """Bind the new composition to exact source receipts and its full native root."""
    if (manifest.get('kind') != 'aegis-0.6-engineering12-continuation-image'
            or manifest.get('source_qualification_frozen_manifest_sha256') != args.source_manifest_sha256
            or manifest.get('source_archive_sha256') != sha(source / 'frozen-inputs.tar.gz')
            or manifest.get('controller_sha256') != controller['sha256']
            or manifest.get('source_test_profile') != 'release'
            or manifest.get('source_delta_allowances') != []
            or manifest.get('source_counts') != {key: result[key] for key in ('passed', 'failed', 'ignored', 'suite_results')}
            or manifest.get('source_counts', {}).get('failed') != 0
            or manifest.get('build_sources_unchanged') is not True
            or manifest.get('release') != builder.RELEASE
            or manifest.get('allowed_root_changes') != list(builder.ALLOWED_CHANGES)
            or manifest.get('builder_sha256') != BUILDER_SHA256
            or manifest.get('baseline_iso_sha256') != builder.BASE_ISO_SHA256
            or manifest.get('baseline_manifest_sha256') != builder.BASE_MANIFEST_SHA256
            or manifest.get('baseline_inventory_sha256') != builder.BASE_INVENTORY_SHA256
            or manifest.get('native_packages_rebuilt') is not False
            or manifest.get('disposable_qa_trust_embedded') is not False):
        raise RuntimeError('Matching engineering12 composition with no source allowances is required')
    files = manifest.get('files', {})
    if set(files) != IMAGE_FILES:
        raise RuntimeError('Complete engineering12 artifact inventory is required')
    for name in sorted(files):
        builder.safe_relative(name)
        path = image / name
        if any((image / parent).is_symlink() for parent in Path(name).parents):
            raise RuntimeError('Image artifact has a symlink ancestor')
        if builder.identity(path) != files[name]:
            raise RuntimeError('Image artifact differs from the exact composition: ' + name)
    for original, copied in (('frozen-inputs.json', 'SOURCE-INPUTS.json'),
                             ('source-results.json', 'SOURCE-RESULTS.json'),
                             ('controller.json', 'CONTROLLER-INPUT.json')):
        if builder.identity(source / original) != files[copied]:
            raise RuntimeError('Image source receipt differs from qualification: ' + copied)
    if (image / 'ENGINEERING-RELEASE.json').read_bytes() != builder.RELEASE_BYTES:
        raise RuntimeError('Engineering12 release bytes changed')
    if files['vmlinuz'] != builder.BASE_FILES['vmlinuz']:
        raise RuntimeError('Preserved native kernel identity changed')
    foundation, previous = builder.load_foundation(REPO)
    if builder.json_read(image / 'image10-root-inventory.json') != previous:
        raise RuntimeError('Complete inherited native inventory differs')
    if (manifest.get('native_engine_packages') != foundation['native_engine_packages']
            or manifest.get('native_ssh_packages') != foundation['native_ssh_packages']):
        raise RuntimeError('Preserved native package closure differs')
    current = builder.json_read(image / 'engineering12-root-inventory.json')
    replacements = {'usr/bin/aegis': controller,
                    'etc/init.d/S40aegis': builder.identity(REPO / LAUNCHER),
                    'etc/aegis/release.json': files['ENGINEERING-RELEASE.json']}
    delta = builder.verify_root_delta(previous, current, replacements)
    if builder.json_read(image / 'PACKAGED-ROOT-DELTA.json') != delta:
        raise RuntimeError('Exact three-path root delta differs from its evidence')
    pin = builder.json_read(image / 'BOOTSTRAP-PIN-READBACK.json')
    if pin != {'result': 'PASS', 'changed_entries': ['etc/aegis/rootfs.sha256'],
               'all_other_bootstrap_entries_unchanged': True,
               'rootfs_sha256': files['rootfs.squashfs']['sha256']}:
        raise RuntimeError('Bootstrap root-pin evidence differs')
    build = builder.json_read(image / 'BUILD-MANIFEST.json')
    if (build.get('kind') != 'engineering-validation-initramfs'
            or build.get('construction') != 'exact-immutable-root-continuation'
            or build.get('native_packages_rebuilt') is not False
            or build.get('controller_sha256') != controller['sha256']
            or build.get('input_initramfs_sha256') != files['root-staging.cpio.gz']['sha256']
            or build.get('allowed_root_changes') != list(builder.ALLOWED_CHANGES)):
        raise RuntimeError('Retained engineering12 root staging has no matching receipt')
    if manifest.get('tools') != builder.tool_inputs(args.tool_root.resolve()):
        raise RuntimeError('Recovered assembly tool identity or location changed')
    return current


def runtime_paths(tool_root):
    """Freeze the recovered guest executable, firmware and supplied shared libraries."""
    tools = Path(tool_root).resolve()
    names = ['usr/bin/qemu-system-x86_64', 'usr/bin/busybox',
             'usr/share/seabios/bios-256k.bin', 'usr/share/seabios/vgabios-stdvga.bin']
    paths = {}
    for name in names:
        path = tools / name
        ordinary(path)
        paths['managed_family_runtime_' + name] = path
    directory = tools / 'usr/lib/x86_64-linux-gnu'
    if not directory.is_dir() or directory.is_symlink():
        raise RuntimeError('Recovered runtime library directory is missing or indirect')
    for path in sorted(directory.rglob('*')):
        if path.is_file() and not path.is_symlink():
            ordinary(path)
            paths['managed_family_runtime_' + path.relative_to(tools).as_posix()] = path
    return paths


def verify(args, argv):
    source, image = args.source_dir.resolve(), args.image_dir.resolve()
    frozen_path = source / 'frozen-inputs.json'
    if ordinary(frozen_path)['sha256'] != args.source_manifest_sha256:
        raise RuntimeError('Final source manifest identity differs')
    frozen = json.loads(frozen_path.read_text())
    if frozen.get('repository') != str(REPO):
        raise RuntimeError('Source qualification belongs to another repository')
    rows = frozen.get('inputs', [])
    paths = {}
    for row in rows:
        name = row.get('path')
        if (not isinstance(name, str) or not name or Path(name).is_absolute()
                or '..' in Path(name).parts or name in paths):
            raise RuntimeError('Invalid or duplicate frozen source path')
        path = REPO / name
        ordinary(path, row)
        info = path.lstat()
        if stat.S_IMODE(info.st_mode) != row['mode'] or info.st_mtime_ns != row['mtime_ns']:
            raise RuntimeError('Frozen source metadata differs: ' + name)
        paths[name] = path
    if not {HARNESS, LAUNCHER, 'scripts/qualify-source.py', BUILDER} <= set(paths):
        raise RuntimeError('Complete source binding is missing required inputs')
    scope = load(paths['scripts/qualify-source.py'], 'managed_family_frozen_scope')
    if set(paths) != {path.relative_to(REPO).as_posix() for path in scope.input_paths(REPO)}:
        raise RuntimeError('Current complete source inventory differs')
    ordinary(source / 'frozen-inputs.tar.gz', frozen['snapshot'])
    source_result_path = source / 'source-results.json'
    result = json.loads(source_result_path.read_text())
    controller_receipt = json.loads((source / 'controller.json').read_text())
    controller = ordinary(source / 'bin/aegis')
    if controller['sha256'] != args.controller_sha256:
        raise RuntimeError('Explicit qualified controller identity differs')
    if (result.get('result') != 'PASS' or result.get('failed') != 0
            or result.get('test_profile') != 'release'
            or result.get('all_inputs_unchanged') is not True
            or result.get('final_changed_paths') != []
            or result.get('frozen_manifest_sha256') != args.source_manifest_sha256
            or result.get('controller', {}).get('sha256') != controller['sha256']
            or controller_receipt.get('source_matrix_complete') is not True
            or controller_receipt.get('source_results_sha256') != sha(source_result_path)
            or controller_receipt.get('frozen_manifest_sha256') != args.source_manifest_sha256
            or controller_receipt.get('controller', {}).get('sha256') != controller['sha256']):
        raise RuntimeError('A complete unchanged matching source PASS is required')
    if ordinary(paths[BUILDER])['sha256'] != BUILDER_SHA256:
        raise RuntimeError('Frozen engineering12 verification implementation changed')
    builder = load(paths[BUILDER], 'managed_family_engineering12_binding')
    checked_frozen, checked_result = builder.verify_source(
        REPO, source, args.source_manifest_sha256, args.controller_sha256)
    if checked_frozen != frozen or checked_result != result:
        raise RuntimeError('Qualification changed while source binding was checked')
    image_manifest_path = image / 'IMAGE-MANIFEST.json'
    if ordinary(image_manifest_path)['sha256'] != args.image_manifest_sha256:
        raise RuntimeError('Final image composition identity differs')
    manifest = json.loads(image_manifest_path.read_text())
    inventory = verify_image(image, manifest, source, args, builder, result, controller)
    identities = {'controller': controller['sha256'], 'launcher': sha(paths[LAUNCHER])}
    for path, key in (('usr/bin/aegis', 'controller'), ('etc/init.d/S40aegis', 'launcher'),
                      ('usr/sbin/dnsmasq', 'dnsmasq')):
        row = inventory[path]
        if row.get('mode') != '-rwxr-xr-x' or row.get('owner') != '0/0':
            raise RuntimeError('Unsafe packaged runtime authority: ' + path)
        if not re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', '')):
            raise RuntimeError('Missing packaged runtime digest: ' + path)
        if key in identities and row['sha256'] != identities[key]:
            raise RuntimeError('Packaged runtime identity differs: ' + path)
        identities[key] = row['sha256']
    helper = HISTORICAL / HELPER_NAME
    if ordinary(HISTORICAL / 'run-managed-family-core.py')['sha256'] != HISTORICAL_WRAPPER_SHA256:
        raise RuntimeError('Historical managed-family wrapper changed')
    if args.helper_sha256 != HELPER_SHA256 or ordinary(helper)['sha256'] != HELPER_SHA256:
        raise RuntimeError('External family supplement identity differs')
    values = core_arguments(argv, args.tool_root)
    if (Path(values['--iso']).resolve() != image / 'aegis-validation-x86_64-bios.iso'
            or Path(values['--controller']).resolve() != source / 'bin/aegis'):
        raise RuntimeError('Original core argv points to an unbound image or controller')
    return paths[HARNESS], helper, identities, {
        'managed_family_helper': helper,
        'managed_family_wrapper': Path(__file__).resolve(),
        'managed_family_source_manifest': frozen_path,
        'managed_family_source_result': source_result_path,
        'managed_family_image_manifest': image_manifest_path,
        'managed_family_root_inventory': image / 'engineering12-root-inventory.json',
        'managed_family_source_archive': source / 'frozen-inputs.tar.gz',
        'managed_family_source_controller_receipt': source / 'controller.json',
        'managed_family_continuation_builder': paths[BUILDER],
        'managed_family_historical_wrapper': HISTORICAL / 'run-managed-family-core.py',
        **{'managed_family_image_' + name: image / name for name in sorted(IMAGE_FILES)},
        **{'managed_family_frozen_source_' + name: path for name, path in paths.items()},
        **{'managed_family_assembly_tool_' + name: Path(record['resolved'])
           for name, record in manifest['tools'].items()},
        **runtime_paths(args.tool_root)}, {
            'source_manifest_sha256': args.source_manifest_sha256,
            'source_results_sha256': sha(source_result_path),
            'image_manifest_sha256': args.image_manifest_sha256,
            'helper_sha256': args.helper_sha256,
            'wrapper_sha256': sha(Path(__file__).resolve()),
            'original_harness_sha256': sha(paths[HARNESS]),
            'source_inputs': len(rows), 'source_delta_allowances': [],
            'controller_sha256': args.controller_sha256,
            'engineering_release': builder.RELEASE, 'tool_root': str(args.tool_root.resolve()),
            'historical_helper_unchanged': True, 'source_gate_reused': BUILDER_SHA256}



def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--image-manifest-sha256', required=True)
    parser.add_argument('--helper-sha256', required=True)
    parser.add_argument('--binding-dir', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--execute', action='store_true')
    parser.add_argument('core_argv', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    argv = args.core_argv[1:] if args.core_argv[:1] == ['--'] else args.core_argv
    for value in (args.source_manifest_sha256, args.controller_sha256, args.image_manifest_sha256, args.helper_sha256):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            parser.error('Expected input digests must be 64 lowercase hexadecimal characters')
    core_arguments(argv, args.tool_root)
    if not args.execute and not args.check_only:
        print(json.dumps({'mode': 'plan_only', 'guest_started': False,
                          'requires_complete_source_pass': True, 'source_delta_allowances': [],
                          'original_core_argv': argv, 'native_family_qualified': False}, indent=2))
        return 0
    harness, helper, identities, bound_paths, bindings = verify(args, argv)
    original = harness.read_text()
    executed = transformed_harness(original)
    bindings['executed_harness_sha256'] = hashlib.sha256(executed.encode()).hexdigest()
    bindings['original_check_call_asts_unchanged'] = True
    bindings['original_non_main_helpers_unchanged'] = True
    bindings['native_qualification'] = 'PENDING'
    if args.check_only:
        print(json.dumps({'mode': 'read_only_input_check', 'result': 'PASS', 'guest_started': False,
                          'bindings': bindings}, indent=2))
        return 0
    output = args.binding_dir.resolve()
    if (args.binding_dir.exists() or args.binding_dir.is_symlink() or output.exists()
            or output == REPO or REPO in output.parents):
        raise RuntimeError('A fresh external binding directory is required')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / 'original-core-source.py').write_text(original)
    (output / 'executed-core-source.py').write_text(executed)
    (output / 'original-vs-executed.diff').write_text(''.join(difflib.unified_diff(
        original.splitlines(True), executed.splitlines(True), fromfile='original-core', tofile='external-supplement-core')))
    (output / 'BINDING.json').write_text(json.dumps(bindings, indent=2, sort_keys=True) + '\n')
    bound_paths['managed_family_executed_harness'] = output / 'executed-core-source.py'
    namespace = {'__name__': 'aegis_core_with_managed_family', '__file__': str(harness),
                 'MANAGED_FAMILY_MODULE': load(helper, 'aegis_external_managed_family'),
                 'MANAGED_FAMILY_BOUND_PATHS': bound_paths,
                 'MANAGED_FAMILY_IDENTITIES': identities,
                 'MANAGED_FAMILY_SOURCE_BINDINGS': bindings}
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
