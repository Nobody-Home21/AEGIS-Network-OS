#!/usr/bin/env python3
"""Bind one external family supplement to the unchanged core guest harness.

The default only prints a plan. --check-only verifies inputs without a guest;
--execute requires a complete source PASS and an exact image11 composition.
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


REPO = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
HARNESS = 'appliance/validation/services-topology-check.py'
LAUNCHER = 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'
HELPER_NAME = 'managed-family-lifecycle.py'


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


def core_arguments(argv):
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
    if Path(values['--tool-root']).resolve() != REPO.parents[1] / 'aegis-tools/debian-root':
        raise RuntimeError('The exact retained native tool root is required')
    return values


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
    if not {HARNESS, LAUNCHER, 'scripts/qualify-source.py'} <= set(paths):
        raise RuntimeError('Complete source binding is missing required inputs')
    scope = load(paths['scripts/qualify-source.py'], 'managed_family_frozen_scope')
    if set(paths) != {path.relative_to(REPO).as_posix() for path in scope.input_paths(REPO)}:
        raise RuntimeError('Current complete source inventory differs')
    ordinary(source / 'frozen-inputs.tar.gz', frozen['snapshot'])
    source_result_path = source / 'source-results.json'
    result = json.loads(source_result_path.read_text())
    controller_receipt = json.loads((source / 'controller.json').read_text())
    controller = ordinary(source / 'bin/aegis')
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
    image_manifest_path = image / 'IMAGE-MANIFEST.json'
    if ordinary(image_manifest_path)['sha256'] != args.image_manifest_sha256:
        raise RuntimeError('Final image composition identity differs')
    manifest = json.loads(image_manifest_path.read_text())
    if (manifest.get('kind') != 'aegis-0.6-engineering-candidate11-image-composition'
            or manifest.get('source_qualification_frozen_manifest_sha256') != args.source_manifest_sha256
            or manifest.get('source_results_sha256') != sha(source_result_path)
            or manifest.get('controller_sha256') != controller['sha256']
            or manifest.get('source_test_profile') != 'release'
            or manifest.get('source_delta_allowances') != []
            or manifest.get('source_counts', {}).get('failed') != 0
            or manifest.get('build_sources_unchanged') is not True):
        raise RuntimeError('Matching image11 composition with no source allowances is required')
    for name in ('candidate11-root-inventory.json', 'rootfs.squashfs',
                 'aegis-validation-x86_64-bios.iso', 'PACKAGED-ROOT-DELTA.json'):
        ordinary(image / name, manifest['files'][name])
    inventory = json.loads((image / 'candidate11-root-inventory.json').read_text())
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
    helper = Path(__file__).with_name(HELPER_NAME)
    if ordinary(helper)['sha256'] != args.helper_sha256:
        raise RuntimeError('External family supplement identity differs')
    values = core_arguments(argv)
    if (Path(values['--iso']).resolve() != image / 'aegis-validation-x86_64-bios.iso'
            or Path(values['--controller']).resolve() != source / 'bin/aegis'):
        raise RuntimeError('Original core argv points to an unbound image or controller')
    return paths[HARNESS], helper, identities, {
        'managed_family_helper': helper,
        'managed_family_wrapper': Path(__file__).resolve(),
        'managed_family_source_manifest': frozen_path,
        'managed_family_source_result': source_result_path,
        'managed_family_image_manifest': image_manifest_path,
        'managed_family_root_inventory': image / 'candidate11-root-inventory.json'}, {
            'source_manifest_sha256': args.source_manifest_sha256,
            'source_results_sha256': sha(source_result_path),
            'image_manifest_sha256': args.image_manifest_sha256,
            'helper_sha256': args.helper_sha256,
            'wrapper_sha256': sha(Path(__file__).resolve()),
            'original_harness_sha256': sha(paths[HARNESS]),
            'source_inputs': len(rows), 'source_delta_allowances': []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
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
    for value in (args.source_manifest_sha256, args.image_manifest_sha256, args.helper_sha256):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            parser.error('Expected input digests must be 64 lowercase hexadecimal characters')
    core_arguments(argv)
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
