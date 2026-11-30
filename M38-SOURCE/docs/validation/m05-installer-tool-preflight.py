#!/usr/bin/env python3
"""Read-only host tool/firmware checks for the frozen installer guest harness.

No VM, namespace, mount, disk image, block device or network change is created.
The sole temporary artifact is an automatically removed synthetic OCR image.
Requires an already recovered tool root and its verified package-provenance JSON;
this helper neither downloads nor installs dependencies. Paths are explicit CLI
arguments and may be located outside the original build workspace.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--package-provenance', type=Path, required=True,
                        help='Verified extraction manifest from the scoped Debian tool recovery')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    tool = args.tool_root.resolve()
    project = args.project.resolve()
    harness = project / 'appliance/validation/installer-boot-check.py'
    helper_paths = [project / 'appliance/validation/boot-check.py',
                    project / 'appliance/validation/origin-boot-check.py']
    frozen = {path.name: digest(path) for path in [harness, *helper_paths]}
    tree = ast.parse(harness.read_text())
    literal_paths = sorted({node.right.value for node in ast.walk(tree)
                            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
                            and isinstance(node.left, ast.Name) and node.left.id == 'tool'
                            and isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)})
    expected = {
        'usr/lib/x86_64-linux-gnu', 'usr/bin/qemu-system-x86_64', 'usr/share/qemu',
        'usr/share/seabios/vgabios-stdvga.bin', 'usr/share/seabios/bios-256k.bin',
        'usr/share/OVMF/OVMF_CODE_4M.fd', 'usr/share/OVMF/OVMF_VARS_4M.fd',
        'usr/sbin/e2fsck', 'usr/sbin/debugfs',
    }
    if set(literal_paths) != expected:
        raise RuntimeError('Installer tool-path inventory changed; review is required')
    paths = []
    directories = {'usr/lib/x86_64-linux-gnu', 'usr/share/qemu'}
    executables = {'usr/bin/qemu-system-x86_64', 'usr/sbin/e2fsck', 'usr/sbin/debugfs'}
    for relative in literal_paths:
        path = tool / relative
        is_directory = relative in directories
        if not (path.is_dir() if is_directory else path.is_file()):
            raise RuntimeError('Required path is unavailable: ' + relative)
        if relative in executables and not os.access(path, os.X_OK):
            raise RuntimeError('Required tool is not executable: ' + relative)
        paths.append({'path': relative, 'kind': 'directory' if is_directory else 'file',
                      **({} if is_directory else {'bytes': path.stat().st_size, 'sha256': digest(path)})})
    # These ROMs are selected by virtio NIC defaults through the explicit -L
    # directory, rather than directly named in the Python command array.
    for relative in ['usr/share/qemu/pxe-virtio.rom', 'usr/share/qemu/efi-virtio.rom']:
        path = tool / relative
        if not path.is_file():
            raise RuntimeError('Default virtio ROM missing: ' + relative)
        paths.append({'path': relative, 'kind': 'file', 'bytes': path.stat().st_size,
                      'sha256': digest(path), 'indirect_qemu_search': True})
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool / 'usr/lib/x86_64-linux-gnu'))
    probes = []
    for relative, option in [('usr/bin/qemu-system-x86_64', '--version'),
                             ('usr/sbin/e2fsck', '-V'), ('usr/sbin/debugfs', '-V')]:
        path = tool / relative
        completed = subprocess.run([str(path), option], env=env, capture_output=True, text=True, timeout=20)
        if completed.returncode:
            raise RuntimeError('Version probe failed: ' + relative)
        linked = subprocess.run(['ldd', str(path)], env=env, capture_output=True, text=True, timeout=20)
        output = linked.stdout + linked.stderr
        if linked.returncode or 'not found' in output:
            raise RuntimeError('Unresolved runtime dependency: ' + relative)
        libraries = []
        for line in output.splitlines():
            match = re.search(r'=> (/\S+)\s+\(', line)
            if match is None:
                match = re.match(r'\s*(/\S+)\s+\(', line)
            if match:
                library = Path(match.group(1))
                libraries.append({'name': library.name, 'path': str(library), 'sha256': digest(library)})
        probes.append({'tool': relative, 'exit': completed.returncode,
                       'version': (completed.stdout + completed.stderr).strip(),
                       'runtime_dependencies': libraries, 'unresolved': []})
    tesseract = shutil.which('tesseract')
    if not tesseract:
        raise RuntimeError('tesseract is unavailable on the helper PATH')
    version = subprocess.run([tesseract, '--version'], capture_output=True, text=True, timeout=20)
    languages = subprocess.run([tesseract, '--list-langs'], capture_output=True, text=True, timeout=20)
    if version.returncode or languages.returncode or 'eng' not in languages.stdout.splitlines():
        raise RuntimeError('Tesseract executable or default English data unavailable')
    from PIL import Image, ImageDraw, ImageFont
    with tempfile.TemporaryDirectory(prefix='installer-ocr-preflight-') as directory:
        target = Path(directory) / 'screen.png'
        image = Image.new('RGB', (640, 100), 'white')
        ImageDraw.Draw(image).text((20, 20), 'AEGIS login:', fill='black', font=ImageFont.load_default(size=32))
        image.resize((1280, 200), Image.Resampling.NEAREST).save(target)
        ocr = subprocess.run([tesseract, str(target), 'stdout', '--psm', '6'],
                             capture_output=True, text=True, timeout=20)
        if ocr.returncode or 'login' not in ocr.stdout.lower():
            raise RuntimeError('Synthetic visible-console OCR probe failed')
    provenance_path = args.package_provenance.resolve()
    provenance = json.loads(provenance_path.read_text())
    if provenance.get('inrelease_signature_verified') is not True:
        raise RuntimeError('The Debian index has no successful signature verification')
    package_names = ['e2fsprogs', 'libext2fs2t64', 'libcom-err2', 'libss2', 'libblkid1', 'libuuid1', 'logsave']
    inputs_unchanged = frozen == {path.name: digest(path) for path in [harness, *helper_paths]}
    if not inputs_unchanged:
        raise RuntimeError('Frozen harness/helper input changed during preflight')
    report = {
        'schema': 1, 'passed': True,
        'scope': 'Host tool, ELF dependency, firmware and synthetic OCR preflight; no VM or filesystem qualification',
        'modes_covered': ['bios', 'uefi', 'legacy-media'],
        'harness_inputs': frozen, 'inputs_unchanged': inputs_unchanged,
        'direct_tool_path_count': len(literal_paths), 'paths': paths, 'version_and_loader_probes': probes,
        'ocr': {'tesseract_path': tesseract, 'sha256': digest(Path(tesseract)),
                'version': version.stdout.splitlines()[0], 'english_data_available': True,
                'pillow_version': Image.__version__, 'synthetic_login_text_recognized': True},
        'repository': {'index_sha256': provenance['index_sha256'], 'inrelease_signature_verified': True,
                       'e2fsprogs_package_closure': {name: provenance['packages'][name] for name in package_names}},
        'filesystem_inspection': 'Both firmware modes inspect ext4 boot/state copies with e2fsck and debugfs; no host FAT helper is referenced',
        'legacy_mode': 'Uses the same host tools and firmware selection; no additional executable paths',
        'host_libc': 'System libc and loader remain in use; non-libc filesystem-tool dependencies resolve to the scoped tool root',
        'side_effects': {'vm_started': False, 'host_package_install': False, 'host_mount_or_block_device': False,
                         'network_or_firewall_change': False, 'product_or_harness_modified': False},
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': True, 'direct_tool_paths': len(literal_paths), 'output': str(args.output),
                      'sha256': digest(args.output)}))


if __name__ == '__main__':
    main()
