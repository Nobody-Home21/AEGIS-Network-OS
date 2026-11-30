#!/usr/bin/env python3
"""Prove delayed WAN DHCP recovery without changing carrier or configuration.

The shipping product boots untouched from its ISO. A separate disposable peer
provides the WAN link from the beginning, but starts its DHCP server only after
LAN-only authenticated management is observed. No host network change is used.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

source = Path(__file__).with_name('automatic-network-check.py')
spec = importlib.util.spec_from_file_location('aegis_network_gate', source)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

PEER_INIT = r'''#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o mode=0755 tmpfs /run
exec </dev/console >/dev/console 2>&1
umask 077
mkdir -p /run/private /run/report
for module in virtio_pci virtio_net; do modprobe "$module"; done
/usr/sbin/ip link set lo up
/usr/sbin/ip address add 10.66.0.1/24 dev eth0
/usr/sbin/ip link set eth0 up
/usr/sbin/ip address add 192.168.200.10/24 dev eth1
/usr/sbin/ip link set eth1 up
cat >/run/private/dnsmasq.conf <<'DNSMASQ'
port=0
interface=eth0
except-interface=eth1
bind-interfaces
dhcp-authoritative
dhcp-range=10.66.0.50,10.66.0.60,255.255.255.0,120s
dhcp-host=52:54:00:12:34:01,10.66.0.50
dhcp-option=3,10.66.0.1
dhcp-option=6,10.66.0.1
dhcp-leasefile=/run/report/leases
log-facility=/run/report/dhcp.log
log-dhcp
pid-file=/run/private/dnsmasq.pid
user=root
group=root
DNSMASQ
busybox httpd -p 18081 -h /run/report
printf 'READY\n' >/run/report/ready
printf 'Private DHCP test peer ready; DHCP server has not started.\n'
exec /bin/sh -i
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    tools, images, out = args.tool_root.resolve(), args.image_dir.resolve(), args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    iso = images / 'aegis-validation-x86_64-bios.iso'
    main_qmp, peer_qmp, wan_socket, lan_port, peer_port = [gate.free_port() for _ in range(5)]
    checks, samples = [], []
    before = after = policy = status = None
    failure = screen = None
    before_wan = after_wan = None

    def check(condition, label):
        if not condition:
            raise RuntimeError(label)
        checks.append({'test': label, 'result': 'PASS'})
        print(f'DELAYED DHCP PASS {len(checks)}: {label}', flush=True)

    with tempfile.TemporaryDirectory(prefix='aegis-delayed-dhcp-') as temporary:
        temporary = Path(temporary)
        processes, qmps, logs = [], [], []
        vga = None
        common = [str(tools / 'usr/bin/qemu-system-x86_64'),
                  '-L', str(tools / 'usr/share/qemu'),
                  '-bios', str(tools / 'usr/share/seabios/bios-256k.bin'),
                  '-machine', 'pc', '-cpu', 'max', '-accel', 'tcg', '-m', '768', '-smp', '2',
                  '-vga', 'none', '-device', 'VGA,romfile=' + str(tools / 'usr/share/seabios/vgabios-stdvga.bin'),
                  '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot', '-no-shutdown']
        env = dict(os.environ, LD_LIBRARY_PATH=str(tools / 'usr/lib/x86_64-linux-gnu'))

        def launch(command, name):
            log = (temporary / (name + '.stderr')).open('wb')
            logs.append(log)
            process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=log)
            processes.append(process)
            return process

        try:
            # The peer and virtual link are ready before the product boots.
            peer_image = temporary / 'peer.cpio.gz'
            gate.client_image(images / 'root', peer_image, PEER_INIT)
            peer = launch(common + [
                '-qmp', f'tcp:127.0.0.1:{peer_qmp},server=on,wait=off',
                '-kernel', str(images / 'vmlinuz'), '-initrd', str(peer_image),
                '-append', 'console=tty0 quiet net.ifnames=0',
                '-netdev', f'socket,id=wanpeer,listen=127.0.0.1:{wan_socket}',
                '-device', 'virtio-net-pci,netdev=wanpeer,mac=52:54:00:ab:00:01',
                '-netdev', f'user,id=diagnostic,restrict=on,net=192.168.200.0/24,host=192.168.200.254,hostfwd=tcp:127.0.0.1:{peer_port}-192.168.200.10:18081',
                '-device', 'virtio-net-pci,netdev=diagnostic,mac=52:54:00:ab:00:02'], 'peer')
            peer_control = gate.Qmp(peer_qmp, peer)
            qmps.append(peer_control)
            peer_vga = gate.Vga(peer_control, temporary)
            gate.wait_for(lambda: gate.http_get(peer_port, '/ready') == (200, b'READY\n'),
                          'private WAN peer ready without DHCP', timeout=90)
            check(gate.http_get(peer_port, '/started')[0] == 404,
                  'Private WAN peer starts with no DHCP server')

            product = launch(common + [
                '-qmp', f'tcp:127.0.0.1:{main_qmp},server=on,wait=off',
                '-boot', 'd', '-cdrom', str(iso),
                '-netdev', f'socket,id=wan,connect=127.0.0.1:{wan_socket}',
                '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                '-netdev', f'user,id=lan,restrict=on,net=192.168.77.0/24,host=192.168.77.254,dhcpstart=192.168.77.10,hostfwd=tcp:127.0.0.1:{lan_port}-192.168.77.10:8443',
                '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02'], 'product')
            product_control = gate.Qmp(main_qmp, product)
            qmps.append(product_control)
            vga = gate.Vga(product_control, temporary)
            web = gate.Web(lan_port, '192.168.77.10')
            gate.wait_for(lambda: web.request('/healthz', auth=False)[0] == 200,
                          'LAN management while WAN DHCP is absent', timeout=120)
            check(web.request('/', auth=False)[0] == 200,
                  'LAN HTTPS starts while the connected WAN has no DHCP server')
            login = gate.wait_for(web.login, 'initial administrator credentials become ready', timeout=30)
            check(login['username'] == 'admin', 'Default admin/aegis authenticates before WAN recovery')
            before = web.json('/api/network')
            policy = web.json('/api/policy')
            wan = next(i for i in before['config']['interfaces'] if i['role'] == 'wan')
            before_wan = next(i for i in before['inventory'] if i['id'] == wan['id'])
            observed = next(i for i in before['runtime']['interfaces'] if i['id'] == wan['id'])
            check(before_wan['carrier'] and not before_wan['addresses'] and observed['source'] == 'unassigned',
                  'WAN is present with carrier up and no address before DHCP becomes available')
            check(before['runtime']['mode'] == 'lan_only' and not before['runtime']['forwarding_enabled'],
                  'Unleased WAN leaves the appliance in safe LAN-only mode')
            check(next(i for i in policy['interfaces'] if i['name'] == 'wan0')['dhcp_client'],
                  'Effective policy permits DHCP recovery on the still-unleased WAN')
            check(not policy['nat'], 'Unleased WAN has no automatic NAT rule')
            check(bool(re.search(r'login\s*:', vga.visible_ocr(), re.I)),
                  'Product reaches VGA login without any keyboard or serial input')

            # Only the independent peer receives a command. The product gets no
            # restart, configuration change, client signal, or link-state event.
            peer_vga.type("if dnsmasq -C /run/private/dnsmasq.conf; then printf 'STARTED\\n' >/run/report/started; fi\n")
            gate.wait_for(lambda: gate.http_get(peer_port, '/started') == (200, b'STARTED\n'),
                          'private peer DHCP server starts', timeout=15)
            check(True, 'DHCP server starts only after authenticated LAN-only management is established')

            def recovered():
                current = web.json('/api/network')
                actual = next(i for i in current['inventory'] if i['id'] == wan['id'])
                samples.append({'carrier': actual['carrier'], 'mac': actual['mac'], 'addresses': actual['addresses']})
                seen = next(i for i in current['runtime']['interfaces'] if i['id'] == wan['id'])
                return current if (seen['source'] == 'dhcp' and '10.66.0.50/24' in seen['addresses']
                                   and current['runtime']['forwarding_enabled']) else None

            after = gate.wait_for(recovered, 'automatic delayed WAN lease and routed status', timeout=90)
            after_wan = next(i for i in after['inventory'] if i['id'] == wan['id'])
            check(True, 'Retained DHCP client acquires the delayed WAN lease and automatically reconciles forwarding')
            check(after_wan['mac'] == before_wan['mac'] and after_wan['ifindex'] == before_wan['ifindex']
                  and after_wan['carrier'] and all(s['carrier'] and s['mac'] == before_wan['mac'] for s in samples),
                  'Recovery preserves physical WAN identity and observed carrier without an injected link toggle')
            check(after['config']['revision'] == before['config']['revision'] and after['pending'] is None,
                  'Delayed recovery requires no configuration edit, confirmation, or manual service restart')
            status = web.json('/api/status')
            policy = web.json('/api/policy')
            check(status['startup']['mode'] == 'router' and bool(policy['nat']),
                  'Controller status and automatic NAT reflect the recovered routed configuration')
            check(web.request('/api/status')[0] == 200, 'Authenticated LAN management is available after automatic recovery')

            peer_vga.type("if curl -k -s --connect-timeout 2 --max-time 3 https://10.66.0.50:8443/healthz >/run/private/wan-response 2>&1; then printf EXPOSED >/run/report/wan-check; else printf BLOCKED >/run/report/wan-check; fi\n")
            result = gate.wait_for(lambda: (lambda r: r[1].decode() if r[0] == 200 else None)(
                gate.http_get(peer_port, '/wan-check')), 'WAN ingress check from private peer', timeout=15)
            check(result == 'BLOCKED', 'Recovered WAN still rejects management HTTPS from its actual peer')

            # Force only an unchanged renewal after recovery has already passed.
            # A preserved authenticated session proves there was no controller
            # restart caused by the same lease observation.
            baseline_acks = gate.http_get(peer_port, '/dhcp.log')[1].count(b'DHCPACK')
            vga.type('admin\n')
            vga.wait(lambda t: 'Password:' in t, 'administrator console prompt')
            vga.type('aegis\n')
            time.sleep(1)
            vga.type("printf 'AEGIS_%s\\n' RENEWAL_SHELL\n")
            vga.wait(lambda t: 'AEGIS_RENEWAL_SHELL' in t, 'post-recovery administrator shell')
            vga.type('kill -USR1 "$(cat /run/aegis/udhcpc-wan0.pid)"\n')
            gate.wait_for(lambda: gate.http_get(peer_port, '/dhcp.log')[1].count(b'DHCPACK') > baseline_acks,
                          'same-address DHCP renewal acknowledged', timeout=30)
            time.sleep(4)
            check(web.request('/api/status')[0] == 200,
                  'Unchanged DHCP renewal preserves the existing web session without a controller restart')
            after = web.json('/api/network')
            check(after['runtime']['forwarding_enabled']
                  and next(i for i in after['inventory'] if i['id'] == wan['id'])['addresses'] == ['10.66.0.50/24'],
                  'Unchanged renewal retains the lease and forwarding state')
        except Exception as error:
            failure = str(error)
            if vga is not None:
                try:
                    screen = vga.visible_ocr()
                except Exception:
                    pass
        finally:
            for qmp in qmps:
                try:
                    qmp.call('quit')
                    qmp.close()
                except Exception:
                    pass
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for log in logs:
                log.close()
        report = {'scenario': 'delayed-wan-dhcp',
                  'iso_sha256': hashlib.file_digest(iso.open('rb'), 'sha256').hexdigest(),
                  'passed': len(checks), 'checks': checks, 'failure': failure,
                  'default_boot_input': False, 'serial_device': False,
                  'initial_recovery_manual_restart': False,
                  'injected_link_state_changes': False,
                  'post_recovery_console_renewal_test': True,
                  'before': before, 'after': after, 'before_wan': before_wan,
                  'after_wan': after_wan, 'observed_wan_samples': samples,
                  'status': status, 'policy': policy,
                  'visible_console_on_failure': screen,
                  'test_peer_scope': 'Separate disposable WAN peer; DHCP begins after LAN-only management; loopback diagnostic endpoint only'}
        (out / 'delayed-wan-dhcp.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps({key: report[key] for key in ['scenario', 'passed', 'failure', 'iso_sha256']}))
        if failure:
            raise SystemExit(1)


if __name__ == '__main__':
    main()
