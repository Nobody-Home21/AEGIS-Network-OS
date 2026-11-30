#!/usr/bin/env python3
"""Live signed-update and encrypted-restore acceptance in a disposable VM.

All changes are confined to a sparse temporary disk and QEMU user networking.
The ISO and signed candidate bytes are identified in the report. Candidate
fixtures reuse the exact baseline initramfs except its protected release identity;
the negative candidate has an intentionally invalid signed kernel. They are test
releases, not published product versions. No serial device or keyboard input is
used. Private signing keys and passwords are never copied to the result.
"""
import argparse
from collections import deque
import gzip
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time


def sha(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def capture_stderr_tail(pipe, capture):
    """Drain diagnostics continuously while retaining at most four 4-KiB chunks."""
    try:
        while block := pipe.read(4096):
            capture['bytes_read'] += len(block)
            capture['chunks'].append(block)
    finally:
        pipe.close()


def upload_file_chunks(path, expected_bytes, max_chunk_bytes, tamper_last_byte=False):
    """Bound host upload memory; the negative fixture changes only its last byte."""
    if (type(max_chunk_bytes) is not int or not 1 <= max_chunk_bytes <= 262144
            or not 0 < expected_bytes <= 1024**3):
        raise RuntimeError('Upload size or chunk budget is invalid')
    offset = 0
    with path.open('rb') as file:
        while offset < expected_bytes:
            chunk = file.read(min(max_chunk_bytes, expected_bytes-offset))
            if not chunk:
                raise RuntimeError('Upload fixture was truncated')
            if tamper_last_byte and offset+len(chunk) == expected_bytes:
                chunk = chunk[:-1]+bytes([chunk[-1] ^ 1])
            yield offset, chunk
            offset += len(chunk)
        if file.read(1):
            raise RuntimeError('Upload fixture grew beyond its declared size')


def validate_identity(identity):
    fixed = {'schema_version': 1, 'product': 'aegis-network-os',
             'architecture': 'x86_64', 'compatibility': 'aegis-x86_64-grub-v1'}
    if (not isinstance(identity, dict) or set(identity) != set(fixed) | {'version', 'sequence', 'state_schema'}
            or any(identity.get(key) != value for key, value in fixed.items())
            or type(identity.get('sequence')) is not int
            or not 0 < identity['sequence'] < 2**64
            or type(identity.get('state_schema')) is not int or identity['state_schema'] not in (1, 2, 3, 4)
            or not isinstance(identity.get('version'), str)
            or not re.fullmatch(r'[A-Za-z0-9.+-]{1,64}', identity['version'])):
        raise RuntimeError('Unsupported baseline release identity')
    generation = (1 if identity['sequence'] < 400 else 2 if identity['sequence'] < 500
                  else 3 if identity['sequence'] < 600 else 4)
    if identity['state_schema'] != generation:
        raise RuntimeError('Release sequence does not match its state generation')
    return identity


def read_root_identity(source, tool):
    """Read protected factory identity without mounting or executing the root."""
    result = subprocess.run([str(tool / 'usr/bin/unsquashfs'), '-cat', str(source),
                             'etc/aegis/release.json'], capture_output=True, timeout=30,
                            env=dict(os.environ, LD_LIBRARY_PATH=str(tool / 'usr/lib/x86_64-linux-gnu')))
    if result.returncode or not 0 < len(result.stdout) <= 16384:
        raise RuntimeError('Cannot read one bounded SquashFS factory identity')
    return validate_identity(json.loads(result.stdout))


def read_identity(source):
    """Read one bounded protected release record without extracting the archive."""
    identities = []
    consumed = 0
    with gzip.open(source, 'rb') as inp:
        while True:
            header = inp.read(110)
            if len(header) != 110 or header[:6] not in (b'070701', b'070702'):
                raise RuntimeError('Unexpected baseline initramfs entry')
            values = [int(header[6+i*8:14+i*8], 16) for i in range(13)]
            size, namesize = values[6], values[11]
            consumed += 110 + namesize + size + 6
            if not 1 <= namesize <= 4096 or consumed > 4*1024**3:
                raise RuntimeError('Unbounded baseline initramfs')
            name = inp.read(namesize)
            if len(name) != namesize or not name.endswith(b'\0') or b'\0' in name[:-1]:
                raise RuntimeError('Invalid initramfs entry name')
            padding = (-110-namesize) % 4
            if len(inp.read(padding)) != padding:
                raise RuntimeError('Truncated initramfs name padding')
            match = name[:-1].removeprefix(b'./') == b'etc/aegis/release.json'
            if match:
                mode, uid, gid, links = values[1:5]
                if (not stat.S_ISREG(mode) or mode & 0o022 or uid or gid or links != 1
                        or size > 16384):
                    raise RuntimeError('Release identity must be one protected root-owned regular file')
                body = inp.read(size)
                if len(body) != size:
                    raise RuntimeError('Truncated release identity')
                if header[:6] == b'070702' and sum(body) & 0xffffffff != values[12]:
                    raise RuntimeError('Release identity checksum mismatch')
                identities.append(validate_identity(json.loads(body)))
            else:
                remaining = size
                while remaining:
                    block = inp.read(min(1024*1024, remaining))
                    if not block:
                        raise RuntimeError('Truncated baseline initramfs')
                    remaining -= len(block)
            padding = (-size) % 4
            if len(inp.read(padding)) != padding:
                raise RuntimeError('Truncated initramfs content padding')
            if name == b'TRAILER!!!\0':
                if size:
                    raise RuntimeError('Unexpected initramfs trailer data')
                while block := inp.read(1024*1024):
                    consumed += len(block)
                    if any(block) or consumed > 4*1024**3:
                        raise RuntimeError('Unexpected content after initramfs trailer')
                break
    if len(identities) != 1:
        raise RuntimeError('Baseline must contain exactly one protected release identity')
    return identities[0]


def candidate_identities(baseline):
    validate_identity(baseline)
    if baseline['sequence'] > 2**64-3:
        raise RuntimeError('Baseline sequence leaves no room for two lifecycle fixtures')
    candidates = []
    for offset in (1, 2):
        identity = dict(baseline)
        identity['sequence'] += offset
        identity['version'] = f"{baseline['version']}-lifecycle.{identity['sequence']}"
        candidates.append(validate_identity(identity))
    return candidates


def repack_identity(source, target, identity):
    """Stream newc entries, replacing exactly one protected identity file."""
    changed = 0
    with gzip.open(source, 'rb') as inp, target.open('wb') as rawout:
        with gzip.GzipFile(filename='', mode='wb', fileobj=rawout, mtime=0, compresslevel=6) as out:
            while True:
                header = inp.read(110)
                if len(header) != 110 or header[:6] not in (b'070701', b'070702'):
                    raise RuntimeError('Unexpected baseline initramfs entry')
                values = [int(header[6+i*8:14+i*8], 16) for i in range(13)]
                size, namesize = values[6], values[11]
                if not 1 <= namesize <= 4096:
                    raise RuntimeError('Unbounded initramfs entry name')
                name = inp.read(namesize)
                name_pad = inp.read((-110-namesize) % 4)
                if not name.endswith(b'\0'):
                    raise RuntimeError('Invalid initramfs entry name')
                match = name.rstrip(b'\0').removeprefix(b'./') == b'etc/aegis/release.json'
                if match:
                    if size > 16384:
                        raise RuntimeError('Release identity is oversized')
                    validate_identity(json.loads(inp.read(size)))
                    inp.read((-size) % 4)
                    body = (json.dumps(identity, separators=(',', ':'))+'\n').encode()
                    values[6] = len(body)
                    values[12] = sum(body) & 0xffffffff if header[:6] == b'070702' else 0
                    out.write(header[:6]+b''.join(f'{value:08x}'.encode() for value in values))
                    out.write(name+name_pad)
                    out.write(body+b'\0'*((-len(body)) % 4))
                    changed += 1
                else:
                    out.write(header+name+name_pad)
                    remaining = size
                    while remaining:
                        block = inp.read(min(1024*1024, remaining))
                        if not block:
                            raise RuntimeError('Truncated baseline initramfs')
                        out.write(block)
                        remaining -= len(block)
                    padding = inp.read((-size) % 4)
                    out.write(padding)
                if name == b'TRAILER!!!\0':
                    shutil.copyfileobj(inp, out)
                    break
    if changed != 1:
        raise RuntimeError('Baseline must contain exactly one protected release identity')
    if read_identity(target) != identity:
        raise RuntimeError('Serialized fixture release identity did not match its signed manifest')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--image-dir', type=Path, help='Engineering image directory with standard artifact names')
    parser.add_argument('--iso', type=Path, help='Explicit frozen ISO, together with --kernel and --initramfs')
    parser.add_argument('--kernel', type=Path, help='Explicit frozen kernel')
    parser.add_argument('--initramfs', type=Path, help='Explicit frozen gzip/newc initramfs')
    parser.add_argument('--rootfs', type=Path, help='Exact baseline SquashFS root for generation 4')
    parser.add_argument('--valid-candidate-dir', type=Path,
                        help='Explicit generation4 good payload directory with vmlinuz,initramfs.gz,rootfs.squashfs')
    parser.add_argument('--invalid-candidate-dir', type=Path,
                        help='Explicit generation4 next payload directory; its kernel is replaced by a signed failure fixture')
    parser.add_argument('--memory-mib', type=int, default=2048)
    parser.add_argument('--verify-extension-restore', action='store_true',
                        help='Provision synthetic Geo/CA/WireGuard/SSH/provider credentials through APIs and verify native restore plus update persistence')
    parser.add_argument('--ssh-client-root', type=Path,
                        help='Verified OpenSSH extraction for optional restore observations')
    parser.add_argument('--ssh-library-root', type=Path,
                        help='Verified native library closure for the optional pinned SSH client')
    parser.add_argument('--signing-key', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--firmware', choices=['bios', 'uefi'], default='bios')
    parser.add_argument('--report-prefix', default='update-lifecycle', help='Distinct report basename, for example source-update-lifecycle')
    args = parser.parse_args()
    if not 768 <= args.memory_mib <= 16384:
        parser.error('Memory must be between768 and16384 MiB')
    if bool(args.valid_candidate_dir) != bool(args.invalid_candidate_dir):
        parser.error('Both explicit candidate directories are required together')
    if args.verify_extension_restore and not (args.ssh_client_root and args.ssh_library_root):
        parser.error('Extension restore requires both explicit pinned SSH roots')
    if (args.ssh_client_root or args.ssh_library_root) and not args.verify_extension_restore:
        parser.error('SSH roots are accepted only with --verify-extension-restore')
    explicit = (args.iso, args.kernel, args.initramfs)
    if args.image_dir is not None and any(explicit):
        parser.error('Use --image-dir or all three explicit artifact paths, not both')
    if args.image_dir is None and not all(explicit):
        parser.error('Supply --image-dir or --iso, --kernel and --initramfs together')
    if not 1 <= len(args.report_prefix) <= 64 or any(not(c.isascii() and (c.isalnum() or c in '_-')) for c in args.report_prefix):
        parser.error('Report prefix must contain 1–64 ASCII letters, digits, underscores or hyphens')
    os.environ.setdefault('OMP_THREAD_LIMIT', '1')
    tool, output = args.tool_root.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.image_dir is not None:
        images = args.image_dir.resolve()
        iso = images/'aegis-validation-x86_64-bios.iso'
        initramfs = images/'aegis-validation-initramfs.cpio.gz'
        kernel = images/'vmlinuz'
    else:
        iso, kernel, initramfs = (path.resolve() for path in explicit)
    for name, path in (('ISO', iso), ('kernel', kernel), ('initramfs', initramfs)):
        if not path.is_file():
            parser.error(f'{name} artifact is missing: {path}')
    rootfs = args.rootfs.resolve() if args.rootfs else None
    frozen_paths = {'iso':iso, 'kernel':kernel, 'initramfs':initramfs,
                    'lifecycle_harness':Path(__file__).resolve(),
                    'boot_helpers':Path(__file__).with_name('boot-check.py').resolve(),
                    'update_packer':Path(__file__).resolve().parents[2]/'scripts/pack-update.py'}
    if rootfs: frozen_paths['rootfs'] = rootfs
    baseline = read_root_identity(rootfs, tool) if rootfs else read_identity(initramfs)
    if baseline['state_schema'] >= 4 and (not rootfs or not args.valid_candidate_dir):
        parser.error('Generation4 needs --rootfs and both explicit candidate payload directories')
    if baseline['state_schema'] < 4 and (rootfs or args.valid_candidate_dir):
        parser.error('Separate root payloads are reserved for generation4 fixtures')
    if args.verify_extension_restore and baseline['state_schema'] != 4:
        parser.error('Extension restore fixture requires generation4')
    valid_identity, invalid_identity = candidate_identities(baseline)
    candidate_payloads = {}
    if args.valid_candidate_dir:
        for label, identity, directory in [('valid',valid_identity,args.valid_candidate_dir),
                                            ('invalid',invalid_identity,args.invalid_candidate_dir)]:
            payloads = {name:(directory / name).resolve() for name in ['vmlinuz','initramfs.gz','rootfs.squashfs']}
            if any(not path.is_file() for path in payloads.values()):
                parser.error('Explicit candidate payload is missing: ' + label)
            if read_root_identity(payloads['rootfs.squashfs'],tool) != identity:
                parser.error('Explicit candidate factory identity differs from the expected sequence: ' + label)
            candidate_payloads[identity['sequence']] = payloads
            frozen_paths.update({label+'_'+name:path for name,path in payloads.items()})
    extension_module, ssh_tools = None, None
    if args.verify_extension_restore:
        helper = Path(__file__).with_name('restore-extension-fixture.py').resolve()
        frozen_paths['restore_extension_helper'] = helper
        extension_spec = importlib.util.spec_from_file_location('aegis_restore_extension_fixture', helper)
        extension_module = importlib.util.module_from_spec(extension_spec)
        extension_spec.loader.exec_module(extension_module)
        ssh_tools = extension_module.PinnedSsh(args.ssh_client_root, args.ssh_library_root)
        frozen_paths.update(ssh_tools.paths)
    frozen_hashes = {name:sha(path) for name,path in frozen_paths.items()}
    base_sequence = baseline['sequence']
    valid_sequence, invalid_sequence = valid_identity['sequence'], invalid_identity['sequence']
    spec = importlib.util.spec_from_file_location('aegis_vga_helpers', Path(__file__).with_name('boot-check.py'))
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool/'usr/lib/x86_64-linux-gnu'))
    checks, artifacts = [], {}
    started = time.monotonic()
    failure = None
    maintenance_observation = None
    process, qmp, vga = None, None, None
    stderr_capture, stderr_thread, active_launch = None, None, None
    vm_diagnostics = []
    token, password = None, 'aegis'
    certificate = None
    context = None
    temporary = tempfile.TemporaryDirectory(prefix='aegis-update-lifecycle-')
    temp = Path(temporary.name)
    ports = []
    while len(ports) < (4 if args.verify_extension_restore else 3):
        port = helpers.free_port()
        if port not in ports:
            ports.append(port)
    lan_port, wan_port, qmp_port = ports[:3]
    ssh_port = ports[3] if args.verify_extension_restore else None
    extension_fixture = None

    def check(value, message):
        if not value:
            raise RuntimeError(message)
        checks.append({'test':message, 'result':'PASS', 'elapsed_seconds':round(time.monotonic()-started,2)})
        print('PASS:', message, flush=True)

    def stop(reason='final_cleanup'):
        nonlocal process, qmp, stderr_capture, stderr_thread, active_launch
        exit_before_cleanup = process.poll() if process else None
        requested_stop = process is not None and exit_before_cleanup is None
        if qmp:
            try: qmp.call('quit')
            except Exception: pass
            qmp.close()
            qmp = None
        if process:
            if process.poll() is None: process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if stderr_thread:
                stderr_thread.join(timeout=2)
            retained = b''.join(stderr_capture['chunks']) if stderr_capture else b''
            stderr_text = retained.decode('utf-8', errors='replace')
            stderr_text = helpers.sanitized(stderr_text).replace(str(temp), '<temporary-vm-directory>')
            # Guest HTTP credentials and the signing key never enter QEMU's
            # argv or stderr. Still redact any current administrator password.
            if password:
                stderr_text = stderr_text.replace(password, '[REDACTED ADMINISTRATOR PASSWORD]')
            vm_diagnostics.append({
                'launch': active_launch, 'exit_code_before_cleanup': exit_before_cleanup,
                'exit_code_after_cleanup': process.returncode,
                'harness_stop_requested': requested_stop,
                'harness_stop_reason': reason if requested_stop else None,
                'stderr_tail': stderr_text, 'stderr_retention_limit_bytes': 16384,
                'stderr_bytes_read': stderr_capture['bytes_read'] if stderr_capture else 0,
                'stderr_tail_truncated': bool(stderr_capture and stderr_capture['bytes_read'] > len(retained)),
            })
            process = None
            stderr_capture, stderr_thread, active_launch = None, None, None

    def boot(cd=False):
        nonlocal process, qmp, vga, token, stderr_capture, stderr_thread, active_launch
        stop('requested_cold_boot')
        token = None
        ssh_forward = f',hostfwd=tcp:127.0.0.1:{ssh_port}-192.168.0.240:22' if ssh_port else ''
        cmd = [str(tool/'usr/bin/qemu-system-x86_64'), '-L', str(tool/'usr/share/qemu'),
               '-machine', 'pc' if args.firmware == 'bios' else 'q35', '-accel', 'tcg', '-cpu', 'max',
               '-m', str(args.memory_mib), '-smp', '2', '-display', 'none', '-serial', 'none', '-monitor', 'none',
               '-vga', 'none', '-device', 'VGA,romfile='+str(tool/'usr/share/seabios/vgabios-stdvga.bin'),
               '-qmp', f'tcp:127.0.0.1:{qmp_port},server=on,wait=off',
               '-netdev', f'user,id=wan,restrict=on,hostfwd=tcp:127.0.0.1:{wan_port}-10.0.2.15:8443',
               '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
               '-netdev', f'user,id=lan,restrict=on,net=192.168.0.0/24,host=192.168.0.254,dhcpstart=192.168.0.240,hostfwd=tcp:127.0.0.1:{lan_port}-192.168.0.240:8443' + ssh_forward,
               '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02',
               '-drive', f'file={temp / "system.raw"},format=raw,if=virtio', '-boot', 'd' if cd else 'c']
        if args.firmware == 'bios':
            cmd += ['-bios', str(tool/'usr/share/seabios/bios-256k.bin')]
        else:
            cmd += ['-drive', 'if=pflash,format=raw,readonly=on,file='+str(tool/'usr/share/OVMF/OVMF_CODE_4M.fd'),
                    '-drive', 'if=pflash,format=raw,file='+str(temp/'OVMF_VARS.fd')]
        if cd: cmd += ['-cdrom', str(iso)]
        stderr_capture = {'chunks': deque(maxlen=4), 'bytes_read': 0}
        active_launch = {'ordinal':len(vm_diagnostics)+1, 'boot_source':'optical' if cd else 'disk',
                         'no_reboot_flag':'-no-reboot' in cmd, 'no_shutdown_flag':'-no-shutdown' in cmd}
        process = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        stderr_thread = threading.Thread(target=capture_stderr_tail, args=(process.stderr, stderr_capture), daemon=True)
        stderr_thread.start()
        qmp = helpers.Qmp(qmp_port, process)
        vga = helpers.Vga(qmp, temp)

    def request(path, method='GET', payload=None, credential=True, timeout=30):
        nonlocal context, certificate
        if context is None:
            with socket.create_connection(('127.0.0.1',lan_port),timeout=3) as raw:
                with ssl._create_unverified_context().wrap_socket(raw,server_hostname='192.168.0.240') as tls:
                    certificate=ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True))
            # TOFU is confined to this new disposable fixture; all subsequent
            # requests verify the saved certificate and its exact LAN IP.
            context=ssl.create_default_context(cadata=certificate)
        body=b'' if payload is None else json.dumps(payload,separators=(',',':')).encode()
        headers='Host: 192.168.0.240:8443\r\nConnection: close\r\n'
        if payload is not None:headers+='Content-Type: application/json\r\n'
        if credential and token:headers+='Authorization: Bearer '+token+'\r\n'
        headers+=f'Content-Length: {len(body)}\r\n'
        with socket.create_connection(('127.0.0.1',lan_port),timeout=timeout) as raw:
            with context.wrap_socket(raw,server_hostname='192.168.0.240') as tls:
                tls.sendall((method+' '+path+' HTTP/1.1\r\n'+headers+'\r\n').encode()+body)
                response=http.client.HTTPResponse(tls);response.begin();data=response.read(2*1024*1024)
                return response.status,json.loads(data)

    def authenticated(path='/api/status', predicate=lambda value:True, timeout=420):
        nonlocal token, maintenance_observation
        deadline=time.monotonic()+timeout
        next_login=0
        last='no response'
        while time.monotonic()<deadline:
            try:
                if token:
                    code,value=request(path)
                    if code==200 and path=='/api/updates':
                        maintenance_observation={key:value.get(key) for key in ('installed','running_slot','sequence_floor','pending','last_result','restore','health','operation_result')}
                        operation=value.get('operation_result')
                        if isinstance(operation,dict) and operation.get('success') is False:
                            raise RuntimeError('Scheduled appliance operation failed: '+str(operation.get('error','no detail'))[:300])
                    if code==200 and predicate(value):return value
                    if code==401:token=None
                    last=f'HTTP {code}'
                if token is None and time.monotonic()>=next_login:
                    next_login=time.monotonic()+5
                    code,value=request('/api/auth/login','POST',{'username':'admin','password':password},credential=False)
                    if code==200:token=value['token']
                    last=f'login HTTP {code}'
            except (OSError,ssl.SSLError,http.client.HTTPException,ValueError) as exc:
                last=type(exc).__name__
            if process and process.poll() is not None:
                raise RuntimeError('VM stopped during authenticated wait')
            time.sleep(.5)
        raise RuntimeError('Timed out waiting for authenticated state: '+last)

    def call(path,payload=None,timeout=30):
        code,value=request(path,'POST' if payload is not None else 'GET',payload,timeout=timeout)
        if code!=200:raise RuntimeError(path+' returned '+str(code)+': '+str(value.get('error','request failed'))[:300])
        return value

    def upload(path, tamper_last_byte=False):
        expected_bytes=path.stat().st_size
        result=call('/api/updates/upload',{'expected_bytes':expected_bytes})
        ident=result['id']
        for offset,chunk in upload_file_chunks(path,expected_bytes,result['max_chunk_bytes'],tamper_last_byte):
            value=call('/api/updates/chunk',{'id':ident,'offset':offset,'data_hex':chunk.hex()})
            if value.get('offset') != offset+len(chunk):
                raise RuntimeError('Upload acknowledgement did not advance by exactly one chunk')
        return ident

    def wan_blocked():
        try:
            with socket.create_connection(('127.0.0.1',wan_port),timeout=2) as raw:
                with context.wrap_socket(raw,server_hostname='192.168.0.240') as tls:
                    tls.sendall(b'GET / HTTP/1.1\r\nHost: 192.168.0.240:8443\r\nConnection: close\r\n\r\n')
                    return not tls.recv(1)
        except (OSError,ssl.SSLError):return True

    try:
        with (temp/'system.raw').open('wb') as file:file.truncate((4096 if rootfs else 1024)*1024*1024)
        if args.firmware=='uefi':shutil.copyfile(tool/'usr/share/OVMF/OVMF_VARS_4M.fd',temp/'OVMF_VARS.fd')
        for identity in (valid_identity, invalid_identity):
            sequence = identity['sequence']
            candidate=temp/f'initramfs-{sequence}.gz'
            candidate_root=None
            chosen_kernel=kernel
            if rootfs:
                payloads=candidate_payloads[sequence]
                candidate=payloads['initramfs.gz']
                candidate_root=payloads['rootfs.squashfs']
                chosen_kernel=payloads['vmlinuz']
            else:
                repack_identity(initramfs,candidate,identity)
            if sequence==invalid_sequence:
                chosen_kernel=temp/'invalid-kernel';chosen_kernel.write_bytes(b'AEGIS intentional signed invalid-kernel fault fixture\n')
            bundle=temp/f'candidate-{sequence}.aegisupd'
            command=[sys.executable,str(Path(__file__).resolve().parents[2]/'scripts/pack-update.py'),'pack','--key',str(args.signing_key.resolve()),'--kernel',str(chosen_kernel),'--initramfs',str(candidate),'--version',identity['version'],'--sequence',str(sequence),'--state-schema',str(identity['state_schema']),'--minimum-source-sequence',str(base_sequence),'--output',str(bundle)]
            if candidate_root: command += ['--rootfs', str(candidate_root)]
            subprocess.run(command,check=True,stdout=subprocess.DEVNULL)
            artifacts[str(sequence)]={'release_identity':identity,'minimum_source_sequence':base_sequence,'bundle_sha256':sha(bundle),'bytes':bundle.stat().st_size,'initramfs_sha256':sha(candidate),'kernel_sha256':sha(chosen_kernel),'fault':'invalid kernel' if sequence==invalid_sequence else None}
            if candidate_root: artifacts[str(sequence)]['rootfs_sha256']=sha(candidate_root)
        boot(cd=True)
        status=authenticated()
        check(status['installation']['status'] in ('installed','existing'),'Automatic installer completed before authenticated management')
        check(status['authentication']['username']=='admin','Requested administrator login is available without setup prompts')
        boot()
        status=authenticated('/api/updates',lambda v:v.get('running_slot')=='a')
        check(status['supported'] and status['installed']==baseline,'Disk-only boot runs the initial confirmed A/B release')
        if rootfs:
            immutable=call('/api/system/installation')['immutable_root']
            check(immutable.get('verified_at_boot') is True and immutable.get('read_only') is True
                  and immutable.get('payload_sha256')==sha(rootfs),
                  'Baseline disk boot verifies the exact read-only SquashFS payload')
        check(bool(status['trusted_signers']),'Installed image includes the public update trust anchor')
        code,_=request('/api/updates',credential=False)
        check(code==401,'Update status requires administrator authentication')
        check(wan_blocked(),'WAN HTTPS remains inaccessible before maintenance')
        changed=secrets.token_urlsafe(24)
        value=call('/api/auth/password',{'current_password':'aegis','new_password':changed})
        check(value.get('changed') is True,'Actual shared administrator password changes through HTTPS')
        password=changed;token=None;authenticated()

        if args.verify_extension_restore:
            extension_fixture = extension_module.RestoreExtensions(
                ssh_tools, temp/'restore-ssh-client', ssh_port, request, authenticated, check)
            extension_fixture.prepare()

        backup_password=secrets.token_urlsafe(24)
        exported=call('/api/backup/export',{'passphrase':backup_password})
        saved=bytearray();offset=0
        while True:
            part=call('/api/updates/download',{'id':exported['id'],'offset':offset})
            block=bytes.fromhex(part['data_hex'])
            if part.get('next_offset')!=offset+len(block) or not block or len(saved)+len(block)>exported['bytes']:
                raise RuntimeError('Encrypted download did not advance within its declared size')
            saved.extend(block);offset=part['next_offset']
            if part['complete']:break
        check(len(saved)==exported['bytes'] and saved[:10]==b'AEGISBAK\0\x01','Encrypted configuration downloads through bounded authenticated chunks')
        inspected=call('/api/backup/inspect',{'upload_id':exported['id'],'passphrase':backup_password})
        check(inspected['includes_administrator_credential'] and inspected['includes_management_certificate'],'Backup validates the shared credential and management certificate')
        if extension_fixture:
            extension_fixture.verify_summary(inspected)
            extension_fixture.verify_exported_credential(saved, backup_password, 'in the exact encrypted restore-source backup')
        code,_=request('/api/backup/inspect','POST',{'upload_id':exported['id'],'passphrase':'Deliberately incorrect password'})
        check(code!=200,'Incorrect backup passphrase is rejected without changing configuration')
        if extension_fixture:
            extension_fixture.verify('after rejected incorrect passphrase')
            extension_fixture.change_before_restore()
        call('/api/autonomy/freeze',{'frozen':True})
        check(call('/api/status')['frozen'] is True,'A real configuration difference is saved before restore')
        staged=call('/api/backup/restore',{'upload_id':exported['id'],'passphrase':backup_password})
        committed=call('/api/backup/commit',{'id':staged['id']})
        check(committed.get('restart_scheduled') is True,'Validated restore queues a controlled service restart')
        # Restore can include a bounded 480-second controlled service start
        # followed by independent health observation. Individual API reads
        # retain their short timeout and are retried only while observing.
        status=authenticated('/api/updates',lambda v:v.get('restore',{}).get('phase')=='confirmed',timeout=600)
        check(status['restore']['phase']=='confirmed','Independent health checks confirm the restored configuration')
        check(call('/api/status')['frozen'] is False,'Restoration actually restores the prior configuration value')
        check(call('/api/auth/status')['default_password'] is False,'Changed administrator credential survives actual restore and restart')
        if extension_fixture:
            extension_fixture.verify('after encrypted restore and controlled restart')
        call('/api/updates/delete',{'id':exported['id']})

        valid=temp/f'candidate-{valid_sequence}.aegisupd'
        ident=upload(valid,tamper_last_byte=True);before=call('/api/updates')
        code,_=request('/api/updates/stage','POST',{'upload_id':ident,'expected_generation':before['generation']},timeout=120)
        check(code!=200,'Changed payload bytes are rejected by the live signed-update verifier')
        after=call('/api/updates')
        check(after['pending'] is None and after['generation']==before['generation'],'Rejected bundle leaves no staged transaction or sequence change')
        call('/api/updates/delete',{'id':ident})
        ident=upload(valid);before=call('/api/updates')
        staged=call('/api/updates/stage',{'upload_id':ident,'expected_generation':before['generation']},timeout=180)
        check(staged['pending']['phase']=='staged' and staged['pending']['target']=='b','Authenticated signed release is staged only into the inactive slot')
        ident=staged['pending']['id']
        armed=call('/api/updates/arm',{'id':ident,'expected_generation':staged['generation']})
        check(armed.get('reboot_scheduled') is True,'Signed candidate activation queues the real appliance reboot')
        updated=authenticated('/api/updates',lambda v:v.get('last_result',{}).get('phase')=='confirmed' if isinstance(v.get('last_result'),dict) else False,timeout=420)
        check(updated['running_slot']=='b' and updated['installed']==valid_identity,'Candidate boots its signed protected release identity from the installed disk')
        if rootfs:
            immutable=call('/api/system/installation')['immutable_root']
            check(immutable.get('verified_at_boot') is True and immutable.get('read_only') is True
                  and immutable.get('payload_sha256')==artifacts[str(valid_sequence)]['rootfs_sha256'],
                  'Updated slot boots the exact newly signed and digest-bound SquashFS root')
        check(updated['pending'] is None and updated['last_result']['id']==ident,'Independent health gates confirm the actual candidate transaction')
        check(call('/api/auth/status')['default_password'] is False,'Changed administrator password persists across the image update')
        check(wan_blocked(),'WAN HTTPS remains inaccessible after image activation')
        network=call('/api/network')
        check(network['runtime']['mode']=='router' and network['runtime']['forwarding_enabled'],'Actual routing remains enabled after candidate activation')
        if extension_fixture:
            extension_fixture.verify('after signed candidate activation')
        boot()
        stable=authenticated('/api/updates',lambda v:v.get('running_slot')=='b' and v.get('installed')==valid_identity)
        check(stable['last_result']['phase']=='confirmed','Confirmed candidate remains selected after a further cold boot')
        if extension_fixture:
            extension_fixture.verify('after confirmed candidate disk-only cold boot')
        ident=upload(temp/f'candidate-{invalid_sequence}.aegisupd');before=call('/api/updates')
        staged=call('/api/updates/stage',{'upload_id':ident,'expected_generation':before['generation']},timeout=180)
        check(staged['pending']['target']=='a','Next trusted release targets the other inactive slot')
        ident=staged['pending']['id'];call('/api/updates/arm',{'id':ident,'expected_generation':staged['generation']})
        recovered=authenticated('/api/updates',lambda v:v.get('last_result',{}).get('phase')=='rolled_back' if isinstance(v.get('last_result'),dict) else False,timeout=420)
        check(recovered['running_slot']=='b' and recovered['installed']==valid_identity,'Signed candidate with a failed kernel load returns to the last-good image')
        if rootfs:
            immutable=call('/api/system/installation')['immutable_root']
            check(immutable.get('verified_at_boot') is True and immutable.get('read_only') is True
                  and immutable.get('payload_sha256')==artifacts[str(valid_sequence)]['rootfs_sha256'],
                  'Failed trial restores the last-good verified SquashFS root with its matching bootstrap')
        check(recovered['pending'] is None and recovered['last_result']['id']==ident,'Runtime records the failed trial as a rollback rather than a successful upgrade')
        check(recovered['sequence_floor']==invalid_sequence,'Failed trial retains the anti-replay sequence floor')
        check(call('/api/auth/status')['default_password'] is False,'Recovery retains the changed administrator credential')
        check(wan_blocked(),'LAN-only management survives the failed update and recovery')
        if extension_fixture:
            extension_fixture.verify('after failed-kernel rollback to the last-good image')
    except (Exception, KeyboardInterrupt) as exc:
        failure='Lifecycle harness interrupted by operator request' if isinstance(exc,KeyboardInterrupt) else str(exc)
        if vga and qmp:
            try:(output/(args.report_prefix+'-'+args.firmware+'-failure-screen.txt')).write_text(helpers.sanitized(vga.text() if args.firmware=='bios' else vga.visible_ocr()))
            except Exception:pass
    finally:
        stop();temporary.cleanup()
    try:
        artifacts_unchanged=frozen_hashes=={name:sha(path) for name,path in frozen_paths.items()}
    except OSError:
        artifacts_unchanged=False
    if not artifacts_unchanged:
        failure=failure or 'Input artifacts changed or disappeared during qualification'
    report={'firmware':args.firmware,'artifact_input_mode':'engineering_image_directory' if args.image_dir is not None else 'explicit_paths','artifact_filenames':{'iso':iso.name,'kernel':kernel.name,'initramfs':initramfs.name},'iso_sha256':frozen_hashes['iso'],'baseline_kernel_sha256':frozen_hashes['kernel'],'baseline_initramfs_sha256':frozen_hashes['initramfs'],'input_artifacts_unchanged':artifacts_unchanged,'passed':len(checks),'checks':checks,'failure':failure,'last_maintenance_observation':maintenance_observation,'elapsed_seconds':round(time.monotonic()-started,2),'serial_device':False,'keyboard_input':False,'scope':'Actual disposable QEMU appliance with HTTPS signature verification, encrypted restore, service restart, disk boot, health confirmation and kernel-load rollback','candidate_fixtures':artifacts,'candidate_fixture_method':'Exact baseline initramfs repacked with distinct protected release identity; same controller executable; negative fixture deliberately signs an invalid kernel','private_credentials_in_report':False,'temporary_disks_and_screenshots_removed':True}
    report['baseline_identity'] = baseline
    report['input_artifacts_sha256'] = frozen_hashes
    report['memory_mib'] = args.memory_mib
    report['extension_restore'] = (extension_fixture.report() if extension_fixture else
                                    {'requested': args.verify_extension_restore,
                                     'fixture_started': False})
    if rootfs:
        report['candidate_fixture_method'] = 'Explicit generation4 immutable payloads; protected identities read from each SquashFS root; signed bootstrap/root pin checked by packer and receiving updater; negative fixture signs an invalid kernel'
    report['vm_process_diagnostics'] = vm_diagnostics
    (output/(args.report_prefix+'-'+args.firmware+'.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'passed':len(checks),'failure':failure,'iso_sha256':report['iso_sha256']}),flush=True)
    if failure:raise SystemExit(1)

if __name__=='__main__':main()
