#!/usr/bin/env python3
"""Actual ENOSPC and unconfirmed-network reset checks in a disposable appliance.

The unchanged product ISO installs to a new sparse temporary disk. Faults are
injected only after ordinary HTTPS and VGA administrator authentication. A
separate read-only fixture ISO supplies a shell script and diagnostic BusyBox;
no product executable is replaced. QMP system_reset is an abrupt guest reset,
not an assertion about arbitrary hardware power loss or storage durability.
"""
import argparse
import copy
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def without_revision(config):
    result = copy.deepcopy(config)
    result.pop('revision', None)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--iso', type=Path, required=True, help='Exact frozen product ISO')
    parser.add_argument('--output', type=Path, required=True, help='JSON report path')
    args = parser.parse_args()
    tool, iso, output = args.tool_root.resolve(), args.iso.resolve(), args.output.resolve()
    if not iso.is_file() or output == iso:
        parser.error('The input ISO must exist and differ from the result path')
    output.parent.mkdir(parents=True, exist_ok=True)
    frozen_hash = sha(iso)
    spec = importlib.util.spec_from_file_location('boot_helpers', Path(__file__).with_name('boot-check.py'))
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool/'usr/lib/x86_64-linux-gnu'))
    checks, observations = [], {}
    failure, process, qmp, vga, token = None, None, None, None, None
    web = None
    started = time.monotonic()
    fixture_sources = {'resilience-guest.sh': Path(__file__).with_name('resilience-guest.sh'),
                       'busybox': tool/'usr/bin/busybox'}
    fixture_hashes = {name: sha(path) for name, path in fixture_sources.items()}
    fixture_hashes['harness'] = sha(Path(__file__).resolve())
    fixture_hashes['boot-check.py'] = sha(Path(__file__).with_name('boot-check.py'))
    lan_port, wan_port, qmp_port = helpers.free_port(), helpers.free_port(), helpers.free_port()

    def check(condition, label):
        if not condition:
            raise RuntimeError(label)
        checks.append({'test': label, 'result': 'PASS', 'elapsed_seconds': round(time.monotonic()-started, 2)})
        print('PASS:', label, flush=True)

    def wait(callback, label, timeout=180):
        deadline, last = time.monotonic()+timeout, 'no observation'
        while time.monotonic() < deadline:
            if process is not None and process.poll() is not None:
                raise RuntimeError('Product VM exited while waiting for '+label)
            try:
                value = callback()
                if value:
                    return value
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as error:
                last = type(error).__name__
            time.sleep(.5)
        raise RuntimeError('Timed out waiting for '+label+': '+last)

    def request(path, method='GET', body=None, auth=True):
        code, raw = web.request(path, method, body, token if auth else None)
        if len(raw) > 2*1024*1024:
            raise RuntimeError('Oversized appliance response')
        return code, json.loads(raw)

    def authenticated(path='/api/status', predicate=lambda value: True, timeout=180):
        nonlocal token
        next_login = 0

        def observe():
            nonlocal token, next_login
            if token:
                code, value = request(path)
                if code == 200 and predicate(value):
                    return value
                if code == 401:
                    token = None
            if token is None and time.monotonic() >= next_login:
                next_login = time.monotonic()+5
                code, value = request('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'}, auth=False)
                if code == 200:
                    token = value['token']
            return None

        return wait(observe, 'authenticated '+path, timeout)

    def call(path, method='GET', body=None):
        code, value = request(path, method, body)
        if code != 200:
            raise RuntimeError(f'{method} {path} returned HTTP {code}: '+str(value.get('error', 'request failed'))[:300])
        return value

    def wan_blocked():
        try:
            with socket.create_connection(('127.0.0.1', wan_port), timeout=2) as raw:
                with web.context.wrap_socket(raw, server_hostname=web.address):
                    return False
        except (OSError, ssl.SSLError):
            return True

    def stop():
        nonlocal process, qmp
        if qmp is not None:
            try:
                qmp.call('quit')
            except Exception:
                pass
            qmp.close()
            qmp = None
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            process = None

    with tempfile.TemporaryDirectory(prefix='aegis-resilience-') as directory:
        temporary = Path(directory)
        fixtures = temporary/'fixtures'
        fixtures.mkdir()
        for name, source in fixture_sources.items():
            shutil.copyfile(source, fixtures/name)
            (fixtures/name).chmod(0o755)
        diagnostic_iso = temporary/'resilience-fixture.iso'
        subprocess.run([str(tool/'usr/bin/xorriso'), '-as', 'mkisofs', '-quiet', '-R',
                        '-V', 'AEGIS_RESILIENCE', '-o', str(diagnostic_iso), str(fixtures)],
                       env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        with (temporary/'system.raw').open('xb') as stream:
            stream.truncate(1024**3)

        def boot(cd=False):
            nonlocal process, qmp, vga, token, web
            stop()
            token = None
            if web is None:
                web = helpers.GuestHttps(lan_port, '192.168.0.240')
            command = [str(tool/'usr/bin/qemu-system-x86_64'), '-L', str(tool/'usr/share/qemu'),
                       '-bios', str(tool/'usr/share/seabios/bios-256k.bin'), '-machine', 'pc',
                       '-accel', 'tcg', '-cpu', 'max', '-m', '768', '-smp', '2',
                       '-display', 'none', '-serial', 'none', '-monitor', 'none',
                       '-vga', 'none', '-device', 'VGA,romfile='+str(tool/'usr/share/seabios/vgabios-stdvga.bin'),
                       '-qmp', f'tcp:127.0.0.1:{qmp_port},server=on,wait=off',
                       '-netdev', f'user,id=wan,restrict=on,hostfwd=tcp:127.0.0.1:{wan_port}-10.0.2.15:8443',
                       '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                       '-netdev', f'user,id=lan,restrict=on,net=192.168.0.0/24,host=192.168.0.254,dhcpstart=192.168.0.240,hostfwd=tcp:127.0.0.1:{lan_port}-192.168.0.240:8443',
                       '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02',
                       '-drive', f'file={temporary/"system.raw"},format=raw,if=virtio',
                       '-drive', f'file={diagnostic_iso},format=raw,media=cdrom,readonly=on,index=3',
                       '-boot', 'd' if cd else 'c']
            # Keep the product optical drive on disk boot so the diagnostic
            # medium remains /dev/sr1. Firmware explicitly boots only the disk.
            command += ['-cdrom', str(iso)]
            with (temporary/'qemu.stderr').open('ab') as stderr:
                process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=stderr)
            qmp = helpers.Qmp(qmp_port, process)
            vga = helpers.Vga(qmp, temporary)

        def console_setup():
            vga.wait(lambda text: bool(re.search(r'login\s*:', text, re.I)), 'VGA login prompt', timeout=90)
            vga.type('admin\n')
            vga.wait(lambda text: 'Password:' in text, 'console password prompt')
            vga.type('aegis\n')
            time.sleep(1)
            vga.type("mkdir -p /mnt/resilience; mount -t iso9660 -o ro /dev/sr1 /mnt/resilience && "
                     "printf 'disposable-qemu-only\\n' >/run/aegis-resilience-authorized && "
                     "printf 'AEGIS_RESILIENCE_%s\\n' CONSOLE_READY\n")
            vga.wait(lambda text: 'AEGIS_RESILIENCE_CONSOLE_READY' in text,
                     'authenticated console and read-only fixture mount', timeout=30)

        def fixture(step, marker, timeout=60):
            vga.type('sh /mnt/resilience/resilience-guest.sh '+step+'\n')
            screen = vga.wait(lambda text: text if marker in text or 'AEGIS_RESILIENCE_FAIL:' in text else None,
                              'guest fault fixture '+step, timeout=timeout)
            if 'AEGIS_RESILIENCE_FAIL:' in screen:
                raise RuntimeError('Guest fixture '+step+' failed: '+helpers.sanitized(screen[-2000:]))
            return screen

        try:
            boot(cd=True)
            status = authenticated(timeout=240)
            check(status.get('installation', {}).get('status') in ('installed', 'existing'),
                  'Untouched ISO automatically installs to a disposable blank disk before management login')
            check(status['authentication']['username'] == 'admin',
                  'Requested admin/aegis authenticates ordinary LAN management')
            boot()
            updates = authenticated('/api/updates', lambda value: value.get('running_slot') == 'a', timeout=240)
            observations['installed_release'] = updates['installed']
            check(updates['supported'] and updates['pending'] is None,
                  'Installed disk boots a confirmed release before fault injection')
            baseline_status = call('/api/status')
            baseline_network = call('/api/network')
            baseline_policy = call('/api/policy')
            check(baseline_network['pending'] is None and baseline_network['runtime']['forwarding_enabled'],
                  'Router starts with confirmed networking and real forwarding enabled')
            check(wan_blocked(), 'WAN management is blocked before faults')
            console_setup()
            check(True, 'Fault injection begins only after authenticated VGA console login')
            fixture('prepare', 'AEGIS_RESILIENCE_PREPARED')
            check(True, 'Actual ext4 state and kernel policy are captured on the disposable disk')
            screen = fixture('fill', 'AEGIS_RESILIENCE_SPACE_EXHAUSTED', timeout=120)
            size_match = re.search(r'AEGIS_RESILIENCE_FULL_BYTES=\s*(\d+)', screen)
            free_match = re.search(r'AEGIS_RESILIENCE_FREE_KIB=\s*(\d+)', screen)
            full_bytes = int(size_match[1]) if size_match else 0
            free_kib = int(free_match[1]) if free_match else None
            observations['enospc'] = {'fixture_bytes': full_bytes, 'available_kib': free_kib,
                                      'mount': '/var/lib/aegis', 'filesystem': 'ext4',
                                      'device': '/dev/vda4', 'root_block_write_reported_enospc': True}
            check(1024**2 < full_bytes < 1024**3 and free_kib == 0,
                  'Bounded fill exhausts actual guest state and a root controller-directory write returns ENOSPC')
            code, value = request('/api/autonomy/freeze', 'POST', {'frozen': not baseline_status['frozen']})
            observations['enospc']['freeze_error'] = {'http_status': code, 'error': value.get('error')}
            check(code in (422, 500, 503) and 'space' in str(value.get('error', '')).lower(),
                  'A real state mutation is rejected with an explicit storage-space error')
            candidate = copy.deepcopy(baseline_policy)
            candidate['rules'].append({'id': 'resilience_enospc', 'name': 'Disposable full-state test',
                                       'chain': 'forward', 'action': 'drop', 'family': 'ip',
                                       'source': '198.18.254.254/32', 'protocol': 'tcp',
                                       'destination_ports': [443], 'log': False, 'enabled': True})
            code, value = request('/api/policy', 'PUT', {'expected_revision': baseline_policy['revision'], 'policy': candidate})
            observations['enospc']['policy_error'] = {'http_status': code, 'error': value.get('error')}
            check(code in (422, 500, 503) and 'space' in str(value.get('error', '')).lower(),
                  'A manual firewall change is rejected before application when durable state cannot be written')
            current = call('/api/status')
            check(current['frozen'] == baseline_status['frozen'] and current['generation'] == baseline_status['generation']
                  and current['pending_policy'] is None,
                  'Rejected mutations leave the active controller generation and pending policy unchanged')
            check(call('/api/policy') == baseline_policy and call('/api/network')['config'] == baseline_network['config'],
                  'Read-only LAN management returns the prior confirmed firewall and interface settings while state is full')
            fixture('unchanged', 'AEGIS_RESILIENCE_UNCHANGED')
            check(True, 'Saved controller/interface bytes and actual kernel nftables remain unchanged during ENOSPC')
            check(wan_blocked(), 'WAN management stays blocked during storage exhaustion')
            fixture('release', 'AEGIS_RESILIENCE_RELEASED')
            check(True, 'Removing only bounded fault-fixture files restores state capacity')
            changed = call('/api/autonomy/freeze', 'POST', {'frozen': not baseline_status['frozen']})
            check(changed['frozen'] != baseline_status['frozen'] and call('/api/status')['frozen'] == changed['frozen'],
                  'Successful API persistence resumes after state space is restored')
            call('/api/autonomy/freeze', 'POST', {'frozen': baseline_status['frozen']})

            baseline_network = call('/api/network')
            lan = next(item for item in baseline_network['config']['interfaces'] if item['role'] == 'lan')
            candidate = copy.deepcopy(baseline_network['config'])
            target = next(item for item in candidate['interfaces'] if item['id'] == lan['id'])
            target.update(name='resilient0', label='Unconfirmed reset fixture', mtu=1400)
            staged = call('/api/network', 'PUT', {'expected_revision': candidate['revision'], 'config': candidate})
            token = None
            applied = authenticated('/api/network', lambda value: isinstance(value.get('pending'), dict)
                                    and value['pending'].get('id') == staged['commit_id']
                                    and value['pending'].get('phase') == 'applied'
                                    and any(item['id'] == lan['id'] and item['name'] == 'resilient0' and item['mtu'] == 1400
                                            for item in value['inventory']), timeout=100)
            remaining = applied['pending']['deadline']-int(time.time())
            observations['unconfirmed_reset'] = {'pending_phase': applied['pending']['phase'],
                                                 'seconds_until_confirmation_deadline_at_reset': remaining,
                                                 'operation': 'QMP system_reset',
                                                 'guest_shutdown_or_sync_after_apply': False}
            check(remaining > 15, 'An unconfirmed LAN rename and MTU change really applies before its confirmation deadline')
            qmp.call('system_reset')
            token = None
            restored = authenticated('/api/network', lambda value: value.get('pending') is None
                                     and without_revision(value['config']) == without_revision(baseline_network['config']), timeout=240)
            check(restored['config']['revision'] > staged['revision'],
                  'Abrupt guest reset rolls back the unconfirmed transaction and advances its durable revision')
            restored_lan = next(item for item in restored['inventory'] if item['id'] == lan['id'])
            check(restored_lan['name'] == lan['name'] and restored_lan['mtu'] == lan['mtu']
                  and not any(item['name'] == 'resilient0' for item in restored['inventory']),
                  'Recovery restores the actual kernel interface name and MTU by stable MAC identity')
            check(call('/api/policy')['management']['interface'] == lan['name']
                  and restored['runtime']['forwarding_enabled'],
                  'Restored network policy references the prior LAN and forwarding recovers')
            code, value = request('/api/network/confirm', 'POST', {'id': staged['commit_id']})
            check(code in (409, 422, 500) and 'pending' in str(value.get('error', '')).lower(),
                  'The pre-reset transaction cannot be confirmed after recovery cleared it')
            check(wan_blocked(), 'LAN-only management survives the abrupt reset and network rollback')
            recovered_updates = call('/api/updates')
            check(recovered_updates['running_slot'] == 'a' and recovered_updates['installed'] == updates['installed'],
                  'Reset recovery runs the installed disk release rather than optical boot fallback')
            console_setup()
            fixture('boot-changed', 'AEGIS_RESILIENCE_BOOT_CHANGED')
            check(True, 'Guest boot identity changes and fault files are absent after actual reset recovery')
            observations['unconfirmed_reset']['new_guest_boot_identity_verified'] = True
            observations['final_network'] = restored
            observations['final_status'] = call('/api/status')
        except Exception as error:
            failure = str(error)
            if vga is not None and qmp is not None:
                try:
                    observations['failure_console'] = helpers.sanitized(vga.text())[-10000:]
                except Exception:
                    pass
        finally:
            stop()
    unchanged = sha(iso) == frozen_hash
    if not unchanged:
        failure = failure or 'Frozen product ISO changed during the test'
    report = {'schema_version': 1, 'iso_sha256': frozen_hash, 'input_iso_unchanged': unchanged,
              'passed': len(checks), 'checks': checks, 'failure': failure,
              'elapsed_seconds': round(time.monotonic()-started, 2),
              'firmware': 'bios', 'serial_device': False, 'default_boot_input': False,
              'post_boot_console_fault_injection': True, 'fixture_sha256': fixture_hashes,
              'observations': observations, 'temporary_disks_and_screenshots_removed': True,
              'scope': 'Actual ext4 ENOSPC and QMP abrupt guest reset during an applied but unconfirmed network transaction; disposable 1 GiB disk and restricted user networking',
              'limitations': ['No arbitrary hardware power-loss, controller-cache, torn-sector, or media-corruption qualification',
                              'No claim of behavior for every possible persistence failure point',
                              'BIOS QEMU TCG only; throughput and target hardware remain separate gates'],
              'private_credentials_in_report': False}
    output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'passed': len(checks), 'failure': failure, 'iso_sha256': frozen_hash}), flush=True)
    if failure:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
