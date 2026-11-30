#!/usr/bin/env python3
"""API-only family provisioning and read-only SSH observations across one cold boot.

The unchanged installer owns the VM, private client key, host pin and disk.
This supplement neither starts a VM nor edits native configuration or state banks.
"""
import base64
import copy
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import time


INTERFACE_ID = 'family-persist38'
INTERFACE = 'vlan38'
IPV4 = '192.168.38.1/24'
IPV6 = 'fd7a:ae61:38::1/64'
POOL = {'interface': INTERFACE, 'start': '192.168.38.160', 'end': '192.168.38.180',
        'lease_seconds': 7200, 'gateway': '192.168.38.1', 'dns_servers': ['192.168.38.1']}
ROW = {'interface': INTERFACE, 'mode': 'stateful', 'lease_seconds': 7200,
       'ra_interval': 30, 'router_lifetime': 1800,
       'dns_servers': ['fd7a:ae61:38::1'], 'enabled': True}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def network_intent(value):
    value = copy.deepcopy(value)
    value.pop('revision', None)
    return value


def prepare_network(value):
    result = copy.deepcopy(value)
    interfaces = result.get('interfaces')
    if not isinstance(interfaces, list):
        raise RuntimeError('Installed family fixture requires explicit interface configuration')
    by_id = {row['id']: row for row in interfaces}
    if len(by_id) != len(interfaces) or INTERFACE_ID in by_id or any(row.get('name') == INTERFACE for row in interfaces):
        raise RuntimeError('Installed family VLAN identity collides with existing configuration')
    bridge, old_vlan = by_id.get('bridge-persist', {}), by_id.get('vlan-persist', {})
    if (bridge.get('kind') != 'bridge' or bridge.get('name') != 'br-persist'
            or bridge.get('addresses') != ['192.168.0.240/24']
            or old_vlan.get('kind') != 'vlan' or old_vlan.get('name') != 'vlan37'
            or old_vlan.get('addresses') != ['192.168.37.1/24']
            or old_vlan.get('parent') != 'bridge-persist' or old_vlan.get('vlan_id') != 37
            or len(result.get('routes', [])) != 2):
        raise RuntimeError('The original checked installed topology must remain exact')
    membership = bridge.get('bridge_vlan', {})
    ports = membership.get('ports', [])
    router = membership.get('router', {})
    if (len(ports) != 1 or ports[0].get('mode') != 'hybrid' or ports[0].get('pvid') != 1
            or ports[0].get('tagged') != [37] or router.get('pvid') != 1 or router.get('tagged') != [37]
            or bridge.get('members') != [ports[0].get('interface_id')]):
        raise RuntimeError('The original filtered bridge membership differs')
    ports[0]['tagged'].append(38)
    router['tagged'].append(38)
    new = copy.deepcopy(old_vlan)
    new.update(id=INTERFACE_ID, name=INTERFACE, label='Installed family persistence', vlan_id=38,
               addresses=[IPV4, IPV6], dhcp_server=False, enabled=True)
    interfaces.append(new)
    return result


def prepare_services(value):
    if (value.get('dhcp') != [] or value.get('dhcp_reservations') != []
            or type(value.get('dhcpv4_enabled')) is not bool
            or value.get('dns', {}).get('enabled') is not True
            or value.get('dns', {}).get('client_enabled') is not True
            or INTERFACE not in value.get('dns', {}).get('listen_interfaces', [])):
        raise RuntimeError('Expected empty installed pools and automatic shared DNS must precede family provisioning')
    return {'dns': copy.deepcopy(value['dns']), 'dhcp': [copy.deepcopy(POOL)],
            'dhcp_reservations': [], 'dhcpv4_enabled': False}


def prepare_advanced(value):
    if (value.get('dhcpv6_enabled') is not False or value.get('router_advertisements_enabled') is not False
            or any(value.get(name) for name in ('ipv6', 'dhcp_relay', 'prefix_delegation', 'wireguard', 'tunnels', 'vrfs'))
            or any(value.get(name, {}).get('enabled') for name in ('time', 'routing', 'ha', 'logging'))):
        raise RuntimeError('Optional Advanced services must be unconfigured before the explicit installed opt-in')
    result = copy.deepcopy(value)
    result.update(dhcpv6_enabled=True, router_advertisements_enabled=True, ipv6=[copy.deepcopy(ROW)])
    return result


def frame_fields(raw, nonce):
    if not isinstance(raw, str) or not 1 <= len(raw.encode()) <= 4096 or '\x00' in raw:
        raise RuntimeError('Native SSH observation is empty, oversized or binary')
    fields = {}
    for part in ''.join(raw.split()).split(';'):
        if not part:
            continue
        pair = re.split('[:=]', part, maxsplit=1)
        if len(pair) != 2 or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', pair[0]) or pair[0] in fields:
            raise RuntimeError('Native SSH observation has malformed or duplicate fields')
        fields[pair[0]] = pair[1].rstrip(',')
    if fields.pop('probe_nonce', None) != nonce or fields.pop('probe_uid', None) != '0':
        raise RuntimeError('Native SSH probe did not return its exact nonce and administrator UID')
    return fields


def lease_metadata(value):
    """No lease contents are read. An inactive family may have no lease file yet."""
    if value == 'absent':
        return {'present': False}
    parts = value.split(',')
    if len(parts) != 7 or not re.fullmatch(r'[0-9a-fA-F]{4,8}', parts[0]) or any(
            not re.fullmatch(r'[0-9]{1,20}', item) for item in parts[1:]):
        raise RuntimeError('Lease metadata is malformed')
    mode = int(parts[0], 16)
    uid, gid, permissions, device, inode, links = map(int, parts[1:])
    if (not stat.S_ISREG(mode) or mode & 0o022 or permissions != int(format(stat.S_IMODE(mode), 'o'))
            or uid not in (0, 65534) or gid not in (0, 65534) or inode <= 0 or links != 1):
        raise RuntimeError('Lease path is not an ordinary bounded-authority native file')
    return {'present': True, 'mode': format(stat.S_IMODE(mode), '04o'),
            'uid': uid, 'gid': gid, 'device': device, 'inode': inode, 'links': links}


def interface_observation(network, encoded):
    rows = [row for row in network.get('inventory', []) if row.get('name') == INTERFACE]
    if (len(rows) != 1 or rows[0].get('kind') != 'vlan'
            or rows[0].get('parent') != 'br-persist' or rows[0].get('vlan_id') != 38
            or sorted(rows[0].get('addresses', [])) != sorted([IPV4, IPV6])):
        raise RuntimeError('Actual installed VLAN inventory differs from its saved family topology')
    try:
        raw = base64.b64decode(encoded, validate=True)
        if not 1 <= len(raw) <= 2304:
            raise ValueError('bounded address inventory')
        value = json.loads(raw)
    except (TypeError, ValueError) as error:
        raise RuntimeError('Native interface observation is malformed or oversized') from error
    if (not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict)
            or value[0].get('ifname') != INTERFACE or type(value[0].get('ifindex')) is not int
            or value[0]['ifindex'] <= 0 or 'UP' not in value[0].get('flags', [])
            or not isinstance(value[0].get('addr_info'), list)):
        raise RuntimeError('The native family VLAN is missing or not administratively up')
    addresses = []
    try:
        for address in value[0]['addr_info']:
            if not isinstance(address, dict):
                raise ValueError('address record')
            if address.get('scope') != 'global':
                continue
            interface = ipaddress.ip_interface(str(address['local']) + '/' + str(address['prefixlen']))
            if (address.get('family') != ('inet' if interface.version == 4 else 'inet6')
                    or address.get('tentative') is True or address.get('dadfailed') is True
                    or any(flag in address.get('flags', []) for flag in ('tentative', 'dadfailed'))):
                raise ValueError('address family or DAD state')
            addresses.append(str(interface))
    except (KeyError, TypeError, ValueError) as error:
        raise RuntimeError('The native family VLAN address state is invalid') from error
    if sorted(addresses) != sorted([IPV4, IPV6]):
        raise RuntimeError('Native family VLAN addresses differ from the exact saved prefixes')
    return {'interface': INTERFACE, 'ifindex': value[0]['ifindex'],
            'parent': rows[0]['parent'], 'vlan_id': 38, 'addresses': sorted(addresses),
            'administratively_up': True, 'native_readback_bytes': len(raw)}


def client_command(context, remote):
    if (type(context.get('port')) is not int or not 1 <= context['port'] <= 65535
            or context.get('environment') != {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
            or not isinstance(context.get('prefix'), list) or not context['prefix']
            or not isinstance(remote, str) or not remote.isascii() or '\x00' in remote
            or '\n' in remote or len(remote) > 4096):
        raise RuntimeError('Invalid pinned SSH observation context')
    identity = context.get('host_identity') or {}
    key_dir = Path(context['key_dir'])
    directory = key_dir.lstat()
    private_key = (key_dir / 'client-key').lstat()
    known_hosts = key_dir / 'known_hosts'
    info = known_hosts.lstat()
    key = identity.get('public_key')
    if (not stat.S_ISDIR(directory.st_mode) or stat.S_IMODE(directory.st_mode) != 0o700
            or directory.st_uid != os.getuid()
            or not stat.S_ISREG(private_key.st_mode) or stat.S_IMODE(private_key.st_mode) != 0o600
            or private_key.st_uid != os.getuid() or private_key.st_nlink != 1
            or not 1 <= private_key.st_size <= 16384
            or not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid() or info.st_size > 1024 or info.st_nlink != 1
            or not isinstance(key, str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?', key)
            or known_hosts.read_text() != 'aegis-installed-ssh ' + key + '\n'):
        raise RuntimeError('The original public SSH host pin is unavailable or changed')
    return context['prefix'] + [str(context['client']), '-F', '/dev/null', '-T',
        '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'ClearAllForwardings=yes',
        '-o', 'PermitLocalCommand=no', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'HostKeyAlias=aegis-installed-ssh',
        '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'ConnectionAttempts=1', '-o', 'ConnectTimeout=5',
        '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=1', '-o', 'LogLevel=ERROR',
        '-i', str(key_dir / 'client-key'), '-p', str(context['port']), 'admin@127.0.0.1', remote]


class InstalledFamilies:
    def __init__(self, *, api_client, password, native_context, validator, expected, output, bindings):
        self.api_client, self.password, self.native_context = api_client, password, native_context
        self.validator, self.expected = validator, copy.deepcopy(expected)
        self.path = Path(output) / 'installed-family-persistence.json'
        if self.path.exists() or self.path.is_symlink():
            raise RuntimeError('An unused installed-family report path is required')
        self.owned_pending = None
        self.modified = False
        self.prepared = None
        self.initial_boot_id = None
        self.stage = 'prepared'
        self.report = {'schema_version': 1, 'result': 'PENDING', 'bindings': copy.deepcopy(bindings),
            'checks': [], 'observations': [], 'transactions': [], 'cleanup': [],
            'initial_provisioning_passed': False, 'cold_boot_passed': False, 'failure': None,
            'scope': 'Supported API provisioning on a separate VLAN38, retained disabled DHCPv4 pool plus enabled Stateful DHCPv6/RA, exact S40 identity/configuration observations before and after the original installed cold boot.',
            'limits': ['No additional guest or reboot; each original callback is called once.',
                       'No DHCP, RA or INFORMATION-REQUEST wire exchange is asserted here.',
                       'Fixed separate lease paths and observed file metadata are checked; no issued-lease persistence claim.',
                       'PID and start-tick values may repeat across distinct boot UUIDs.',
                       'No foreign transaction rollback, native config edit or private bank write.'],
            'private_values_in_report': False}
        self.save()

    def save(self):
        data = (json.dumps(self.report, indent=2, sort_keys=True) + '\n').encode()
        if len(data) > 192 * 1024:
            raise RuntimeError('Installed-family report exceeded its bound')
        temporary = self.path.with_suffix('.json.tmp')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, 'wb') as target: target.write(data)
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def check(self, ok, label):
        self.report['checks'].append({'stage': self.stage, 'test': label, 'result': 'PASS' if ok else 'FAIL'})
        self.save()
        if not ok:
            raise RuntimeError(label)
        print('PASS installed family:', label, flush=True)

    def connect(self, port):
        api = self.api_client(port)
        code, login = api('/api/auth/login', 'POST', {'username': 'admin', 'password': self.password})
        if code != 200 or login.get('default_password') is not False or not isinstance(login.get('token'), str):
            raise RuntimeError('Saved installed administrator credential is unavailable')
        return api, login['token']

    def get(self, port, path):
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            try:
                api, token = self.connect(port)
                code, value = api(path, token=token)
                if code == 200 and isinstance(value, dict):
                    return value
                if code not in (401, 422):
                    raise RuntimeError('Installed-family read returned an unexpected HTTP status')
                if code == 422 and (path != '/api/network' or not isinstance(value, dict)
                        or value.get('error') != 'network settings are busy; retry'):
                    raise RuntimeError('Installed-family read returned a non-busy application error')
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
                pass
            time.sleep(.25)
        raise RuntimeError('Installed-family authenticated read exceeded its bound')

    def transaction(self, port, path, payload, label):
        if self.get(port, '/api/network').get('pending') is not None:
            raise RuntimeError('Another transaction is pending before installed-family mutation')
        api, token = self.connect(port)
        self.modified = True
        code, reply = api(path, 'PUT', payload, token)
        commit = reply.get('commit_id') if isinstance(reply, dict) else None
        if code != 200 or not isinstance(commit, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', commit):
            raise RuntimeError('Installed-family mutation has no acknowledged transaction identity')
        self.owned_pending = commit
        self.check(reply.get('audit_recorded') is True and not reply.get('warning'),
                   label + ' has a clean mutation acknowledgement')
        entry = {'label': label, 'path': path, 'commit_id': commit, 'confirmed': False}
        self.report['transactions'].append(entry); self.save()
        deadline = time.monotonic() + 310
        while time.monotonic() < deadline:
            value = self.get(port, '/api/network')
            pending = value.get('pending')
            if pending is not None:
                if not isinstance(pending, dict) or pending.get('id') != commit:
                    raise RuntimeError('Refusing a foreign post-mutation pending transaction')
                if pending.get('phase') == 'applied':
                    api, token = self.connect(port)
                    code, confirmation = api('/api/network/confirm', 'POST', {'id': commit}, token)
                    self.check(code == 200 and confirmation.get('confirmed') is True
                               and confirmation.get('audit_recorded') is True and not confirmation.get('warning'),
                               label + ' confirms only its ready owned transaction')
                    self.owned_pending = None; entry['confirmed'] = True; self.save()
                    return
            time.sleep(.5)
        raise RuntimeError('Installed-family service transaction did not reach its readiness bound')

    def cleanup_pending(self, port):
        if not self.modified:
            return
        value = self.get(port, '/api/network')
        pending = value.get('pending')
        if not self.validator.rollback_observation(pending, self.owned_pending, False):
            self.report['cleanup'].append({'pending': False, 'rollback_requested': False})
            self.owned_pending = None
            return
        api, token = self.connect(port)
        code, reply = api('/api/network/rollback', 'POST', {}, token)
        if (code != 200 or reply.get('rollback_requested') is not True
                or reply.get('audit_recorded') is not True or reply.get('warning')):
            raise RuntimeError('Owned installed-family rollback was not cleanly acknowledged')
        self.report['cleanup'].append({'commit_id': self.owned_pending, 'rollback_requested': True})
        self.save()
        deadline = time.monotonic() + 310
        while time.monotonic() < deadline:
            if self.get(port, '/api/network').get('pending') is None:
                self.owned_pending = None
                return
            time.sleep(.5)
        raise RuntimeError('Owned installed-family rollback did not finish')

    def frame(self, command):
        nonce = secrets.token_hex(16)
        remote = "printf 'probe_nonce=" + nonce + ";probe_uid='; id -u; printf ';'; " + command
        context = self.native_context()
        result = subprocess.run(client_command(context, remote), stdin=subprocess.DEVNULL,
                                text=True, capture_output=True, timeout=25, env=context['environment'])
        if result.returncode != 0:
            raise RuntimeError('Pinned read-only SSH family probe failed')
        return frame_fields(result.stdout, nonce)

    def observe(self, port, *, cold):
        installation = self.get(port, '/api/system/installation')
        self.check(installation.get('state', {}).get('persistent') is True
                   and installation.get('state', {}).get('mounted') is True
                   and installation.get('state', {}).get('device_identity_matches') is True
                   and installation.get('boot', {}).get('source') == ('installed_disk' if cold else 'live_media')
                   and installation.get('immutable_root', {}).get('payload_sha256') == self.expected['root'],
                   'Family observation belongs to the exact persistent new image and expected boot source')
        network = self.get(port, '/api/network')
        services = self.get(port, '/api/services')
        advanced = self.get(port, '/api/advanced')['configuration']
        self.check(network.get('pending') is None and network_intent(network['config']) == self.prepared['network']
                   and self.validator.service_configuration(services) == self.prepared['services']
                   and advanced == self.prepared['advanced'],
                   'The exact retained network, DHCPv4, DHCPv6 and RA configuration reads back unchanged')
        expected_rows = self.validator.row_expectations(INTERFACE, self.prepared['services']['dns']['listen_interfaces'],
            v4=False, v6=True, ra=True, row_enabled=True, relay_configured=False)
        self.validator.validate_rows(services, expected_rows, ipv6_engine=True)
        self.check(True, 'Configured and eligible disabled DHCPv4 remains off while DHCPv6 and RA are observed running')
        mode = {'interface': INTERFACE, 'configured_mode': 'stateful', 'configured_enabled': True,
                'dhcpv6_mode': 'stateful_ia_na', 'ra_mode': 'stateful', 'ra_slaac_fallback': False}
        self.check(services['dhcpv6'].get('effective_modes') == [mode]
                   and services['router_advertisements'].get('effective_modes') == [mode],
                   'Effective Stateful allocation and RA modes remain explicit after the boot')
        addresses = self.frame("printf 'addresses='; /usr/sbin/ip -j address show dev vlan38 "
                               "| head -c 2305 | /usr/bin/openssl base64 -A; printf ';'")
        interface = interface_observation(network, addresses.get('addresses'))
        self.check(True, 'Actual VLAN38 and its exact non-tentative IPv4/IPv6 prefixes survive independently of saved configuration')
        processes = []
        for engine, role in (('dnsmasq', 'dns_service'), ('dhcpv6', 'dhcpv6')):
            pid = services[role]['pid']
            commands = self.validator.process_commands(engine, pid)
            # The installer has no diagnostic medium mount. Only replace the
            # already-reviewed fixed base64 utility path, preserving the probe.
            commands = tuple(command.replace('/run/m04-media/busybox base64', '/usr/bin/openssl base64 -A')
                             for command in commands)
            processes.append(self.validator.validate_process(engine, pid, self.frame(commands[0]),
                             self.frame(commands[1]), self.expected['dnsmasq']))
        self.check(processes[0]['pid'] != processes[1]['pid'], 'Core DNS/DHCPv4 and DHCPv6/RA use distinct exact S40 processes')
        native = self.frame("printf 'controller='; sha256sum /usr/bin/aegis | cut -d ' ' -f 1; "
            "printf ';launcher='; sha256sum /etc/init.d/S40aegis | cut -d ' ' -f 1; "
            "printf ';boot_id='; cat /proc/sys/kernel/random/boot_id; "
            "printf ';v4='; awk 'NR>1 && toupper($2)~/:0043$/{n++} END{printf \"%d\",n+0}' /proc/net/udp; "
            "printf ';v6='; awk 'NR>1 && toupper($2)~/:0223$/{n++} END{printf \"%d\",n+0}' /proc/net/udp6; printf ';'")
        self.check(native.get('controller') == self.expected['controller']
                   and native.get('launcher') == self.expected['launcher']
                   and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', native.get('boot_id', ''))
                   and native.get('v4') == '0' and re.fullmatch(r'[0-9]{1,6}', native.get('v6', ''))
                   and int(native['v6']) > 0,
                   'Actual controller, S40, boot epoch and UDP family presence match the saved intent')
        if cold:
            self.check(native['boot_id'] != self.initial_boot_id,
                       'The post-install observation belongs to a distinct cold-boot epoch')
            prior = self.report['observations'][0]['processes']
            self.check([row['config_sha256'] for row in processes] == [row['config_sha256'] for row in prior],
                       'Both generated family configuration files reproduce exactly after cold boot')
        else:
            self.initial_boot_id = native['boot_id']
        lease_command = ""
        for key in ('leases', 'leases6'):
            path = '/var/lib/aegis/dhcp/' + key
            lease_command += ("printf '" + key + "='; if [ -L " + path + " ]; then printf symlink; "
                "elif [ -e " + path + " ]; then /bin/busybox stat -c '%f,%u,%g,%a,%d,%i,%h' " + path
                + "; else printf absent; fi; printf ';'; ")
        leases = {key: lease_metadata(value) for key, value in self.frame(lease_command).items()}
        self.check(set(leases) == {'leases', 'leases6'} and (not all(v['present'] for v in leases.values())
                   or (leases['leases']['device'], leases['leases']['inode']) !=
                      (leases['leases6']['device'], leases['leases6']['inode'])),
                   'Separate fixed family lease paths have honest ordinary-file or absent observations')
        self.report['observations'].append({'cold_boot': cold, 'boot_id': native['boot_id'],
            'interface': interface,
            'roles': {name: {key: services[name].get(key) for key in self.validator.ROLE_FIELDS}
                      for name in self.validator.SOURCE_ROLES},
            'effective_modes': [mode], 'processes': processes, 'udp_port_counts': {'v4': 0, 'v6': int(native['v6'])},
            'lease_metadata': leases, 'network_sha256': digest(self.prepared['network']),
            'services_sha256': digest(self.prepared['services']), 'advanced_sha256': digest(advanced)})
        self.save()

    def setup(self, port):
        self.stage = 'initial_installed_family_setup'
        try:
            current = self.get(port, '/api/network')
            self.check(current.get('pending') is None, 'Initial installed family setup starts with no pending transaction')
            desired = prepare_network(current['config'])
            self.transaction(port, '/api/network', {'expected_revision': desired['revision'], 'config': desired},
                             'Add the separate explicit family VLAN38')
            current_services = self.get(port, '/api/services')
            services = prepare_services(current_services)
            self.transaction(port, '/api/services', {'expected_revision': current_services['policy_revision'], **services},
                             'Retain an explicit disabled DHCPv4 pool')
            advanced = prepare_advanced(self.get(port, '/api/advanced')['configuration'])
            revision = self.get(port, '/api/services')['policy_revision']
            self.transaction(port, '/api/advanced', {'expected_revision': revision, 'config': advanced},
                             'Explicitly enable Stateful DHCPv6 and router advertisements')
            network = self.get(port, '/api/network')['config']
            self.prepared = {'network': network_intent(network), 'services': services, 'advanced': advanced}
            self.check(services['dhcpv4_enabled'] is False and services['dhcp'] == [POOL]
                       and advanced['ipv6'] == [ROW]
                       and advanced['dhcpv6_enabled'] is True and advanced['router_advertisements_enabled'] is True,
                       'The installed fixture saves explicit independent family intent and retained settings')
            self.observe(port, cold=False)
            self.report['initial_provisioning_passed'] = True; self.save()
        except Exception as error:
            self.report['failure'] = {'stage': self.stage, 'type': type(error).__name__}
            try:
                self.cleanup_pending(port)
            except Exception as cleanup:
                self.report['cleanup'].append({'refused_or_failed': type(cleanup).__name__})
            self.report['result'] = 'FAIL'; self.save()
            raise RuntimeError('Installed-family setup failed (' + type(error).__name__ + ')') from None

    def cold(self, port):
        self.stage = 'original_installed_cold_boot'
        try:
            self.check(self.report['initial_provisioning_passed'] is True,
                       'The exact installed provisioning stage completed before its cold observation')
            self.observe(port, cold=True)
            self.report['cold_boot_passed'] = True; self.save()
        except Exception as error:
            self.report['result'] = 'FAIL'
            self.report['failure'] = {'stage': self.stage, 'type': type(error).__name__}; self.save()
            raise RuntimeError('Installed-family cold observation failed (' + type(error).__name__ + ')') from None

    def wrap_initial(self, callback):
        def ready(port, fallback):
            value = callback(port, fallback)
            self.setup(port)
            return value
        return ready

    def wrap_cold(self, callback):
        def ready(port, fallback):
            value = callback(port, fallback)
            self.cold(port)
            return value
        return ready

    def require_complete(self):
        self.check(self.report['initial_provisioning_passed'] is True and self.report['cold_boot_passed'] is True,
                   'Both installed family checkpoints completed within the unchanged installer boot sequence')

    def finish(self, *, parent_failure, inputs_unchanged):
        self.report['result'] = ('PASS' if self.report['initial_provisioning_passed']
            and self.report['cold_boot_passed'] and parent_failure is None and inputs_unchanged else 'FAIL')
        self.report['all_bound_inputs_unchanged'] = inputs_unchanged is True
        self.report['original_installer_aggregate_failed'] = parent_failure is not None
        self.save()
        return {'result': self.report['result'], 'report': str(self.path),
                'report_sha256': hashlib.sha256(self.path.read_bytes()).hexdigest(),
                'additional_checks': len(self.report['checks']), 'additional_boots': 0}
