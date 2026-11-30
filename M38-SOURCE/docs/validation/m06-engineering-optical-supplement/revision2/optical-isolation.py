#!/usr/bin/env python3
"""Additional disposable-disk optical isolation observations, never a host mount.

This helper is called only by the bound external installer wrapper. Credentials
and bearer tokens stay in memory; its report contains public identities and
outcome booleans. The original installer retains ownership of every QEMU child.
"""
import contextlib
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import time


RELEASE_KEYS = {'schema_version', 'product', 'architecture', 'compatibility',
                'version', 'sequence', 'state_schema'}


def exact_release(value, expected):
    return (isinstance(value, dict) and set(value) == RELEASE_KEYS
            and all(type(value[k]) is int for k in ('schema_version', 'sequence', 'state_schema'))
            and all(type(value[k]) is str for k in RELEASE_KEYS - {'schema_version', 'sequence', 'state_schema'})
            and value == expected)


def disk_identity(path, directory, size):
    path, directory = Path(path), Path(directory)
    info = path.lstat()
    if (path.parent != directory or path.resolve().parent != directory.resolve()
            or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != size):
        raise RuntimeError('Optical fixture disk is not its exact ordinary disposable file')
    return (info.st_dev, info.st_ino, info.st_size)


def public_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class OpticalIsolation:
    def __init__(self, *, boot, api_client, sparse, sha, temp, disk, disk_size,
                 old_iso, firmware, old_release, new_release, old_root, new_root,
                 old_initramfs, new_initramfs, old_password, new_password,
                 live_password, output, bindings, original_check_count,
                 observation_counts, clock=time.monotonic, sleep=time.sleep):
        if (firmware not in ('bios', 'uefi') or not exact_release(old_release, old_release)
                or not exact_release(new_release, new_release) or old_release == new_release
                or len({old_password, new_password, live_password, 'aegis'}) != 4):
            raise RuntimeError('Distinct bound releases and disposable credentials are required')
        self.boot, self.api_client, self.sparse, self.sha = boot, api_client, sparse, sha
        self.temp, self.disk, self.disk_size = Path(temp), Path(disk), disk_size
        self.old_iso, self.firmware = Path(old_iso), firmware
        self.old_release, self.new_release = copy.deepcopy(old_release), copy.deepcopy(new_release)
        self.old_root, self.new_root = old_root, new_root
        self.old_initramfs, self.new_initramfs = old_initramfs, new_initramfs
        self.old_password, self.new_password, self.live_password = old_password, new_password, live_password
        self.clock, self.sleep = clock, sleep
        self.started, self.deadline = clock(), clock() + 2700
        self.active_seconds = 0.0
        self.path = Path(output) / 'engineering-optical-isolation.json'
        if self.path.exists() or self.path.is_symlink():
            raise RuntimeError('An unused optical supplement report path is required')
        self.initial_counts = dict(observation_counts)
        self.initial_checks = original_check_count
        self.stage = 'prepared'
        self.report = {
            'schema_version': 1, 'kind': 'engineering_optical_release_isolation',
            'result': 'PENDING', 'firmware': firmware, 'bindings': copy.deepcopy(bindings),
            'old_release': copy.deepcopy(old_release), 'new_release': copy.deepcopy(new_release),
            'release_equality_is_not_payload_hash_equality': True,
            'directions': {'old_media_on_new_disk': {'result': 'PENDING'},
                           'new_media_on_old_disk': {'result': 'PENDING'}},
            'checks': [], 'failure': None, 'original_assertions_removed_or_weakened': False,
            'scope': 'Two incompatible optical directions on fixture-owned regular virtio disks; exact typed release and running root observations, detached storage, real RAM-only API writes, complete disk-byte comparison and return boot.',
            'limits': ['No host block device, host mount, private bank write or production credential.',
                       'This adds no cross-version signed-update, migration, Secure Boot or continuous block-verification claim.',
                       'The original pinned0.4 legacy sequence remains a separate unchanged scope.'],
            'credentials_or_tokens_in_report': False,
        }
        disk_identity(self.disk, self.temp, self.disk_size)
        self.save()

    def save(self):
        self.report['elapsed_seconds'] = round(self.clock() - self.started, 3)
        self.report['active_supplement_seconds'] = round(self.active_seconds, 3)
        self.report['active_supplement_budget_seconds'] = 2700
        data = (json.dumps(self.report, indent=2, sort_keys=True) + '\n').encode()
        if len(data) > 128 * 1024:
            raise RuntimeError('Public optical supplement report exceeded its bound')
        temporary = self.path.with_suffix('.json.tmp')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, 'wb') as target:
                target.write(data)
                target.flush()
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def check(self, ok, label):
        if self.clock() >= self.deadline:
            raise RuntimeError('The additional optical sequence exceeded its total time bound')
        if not ok:
            self.report['failed_check'] = label
            self.save()
            raise RuntimeError(label)
        self.report['checks'].append({'stage': self.stage, 'test': label, 'result': 'PASS'})
        self.save()
        print('PASS optical supplement:', label, flush=True)

    @contextlib.contextmanager
    def step(self, name):
        active_start = self.clock()
        # The unchanged installer and pinned0.4 stages run between these calls.
        # They retain their own bounds and do not consume this extra scope's
        # cumulative execution budget.
        self.deadline = active_start + max(0.0, 2700 - self.active_seconds)
        self.stage = name
        self.save()
        try:
            yield
        except Exception as error:
            # Do not copy arbitrary transport/API text or any secret into either
            # this receipt or the parent's failure string.
            self.report['result'] = 'FAIL'
            self.report['failure'] = {'stage': name, 'type': type(error).__name__}
            self.save()
            raise RuntimeError('Engineering optical isolation failed in ' + name
                               + ' (' + type(error).__name__ + ')') from None
        finally:
            self.active_seconds += max(0.0, self.clock() - active_start)
            self.save()

    def login(self, api, password, *, factory):
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': password})
        self.check(code == 200 and isinstance(result, dict)
                   and result.get('default_password') is factory
                   and isinstance(result.get('token'), str) and 16 <= len(result['token']) <= 4096,
                   'Expected ' + ('factory' if factory else 'nonfactory') + ' credential authenticates')
        return result['token']

    def rejected(self, api, password, label):
        code, _ = api('/api/auth/login', 'POST', {'username': 'admin', 'password': password})
        self.check(code == 401, label)

    def installation(self, api, token, *, running, installed, root, isolated, source):
        code, value = api('/api/system/installation', token=token)
        self.check(code == 200 and isinstance(value, dict) and value.get('mode') == 'appliance',
                   'Authenticated installation observation is an appliance response')
        boot, state = value.get('boot', {}), value.get('state', {})
        immutable, compatibility = value.get('immutable_root', {}), value.get('compatibility', {})
        self.check(boot.get('source') == source and boot.get('firmware') == self.firmware,
                   'Observed boot source and firmware match this exact stage')
        self.check(immutable.get('filesystem') == 'squashfs'
                   and immutable.get('read_only') is True and immutable.get('verified_at_boot') is True
                   and immutable.get('payload_sha256') == root,
                   'Actual read-only running root matches the selected optical or installed payload')
        self.check(exact_release(compatibility.get('running_release'), running)
                   and exact_release(compatibility.get('installed_release'), installed)
                   and compatibility.get('last_good_slot') == 'a'
                   and compatibility.get('identity_check_only') is True,
                   'Both exact typed release identities and the installed last-good slot are observed')
        if isolated:
            self.check(value.get('installer', {}).get('status') == 'live_incompatible_installation'
                       and state.get('persistent') is False and state.get('mounted') is False
                       and value.get('boot_storage', {}).get('mounted') is False
                       and compatibility.get('state_reuse_allowed') is False
                       and compatibility.get('status') == 'different_release',
                       'Mismatched optical media detaches both installed mounts and uses nonpersistent RAM')
        else:
            self.check(state.get('persistent') is True and state.get('mounted') is True
                       and state.get('device_identity_matches') is True
                       and state.get('filesystem') == 'ext4' and state.get('read_only') is False
                       and compatibility.get('state_reuse_allowed') is True,
                       'The expected installed disk supplies verified writable persistent state')
            if source == 'installed_disk':
                self.check(boot.get('running_slot') == 'a'
                           and compatibility.get('status') == 'installed_boot',
                           'Disk-only return uses its original installed slot authority')
        public = {'boot': {k: boot.get(k) for k in ('source', 'firmware', 'running_slot')},
                  'state': {k: state.get(k) for k in ('persistent', 'mounted', 'filesystem', 'read_only')},
                  'boot_storage_mounted': value.get('boot_storage', {}).get('mounted'),
                  'installer_status': value.get('installer', {}).get('status'),
                  'compatibility': copy.deepcopy(compatibility),
                  'immutable_root': {k: immutable.get(k) for k in
                                     ('filesystem', 'read_only', 'verified_at_boot', 'payload_sha256')}}
        self.report.setdefault('observations', []).append({'stage': self.stage, **public})
        self.save()
        return value

    def services_intent(self, api, token):
        code, value = api('/api/services', token=token)
        self.check(code == 200 and isinstance(value, dict)
                   and isinstance(value.get('dns'), dict) and isinstance(value.get('dhcp'), list)
                   and isinstance(value.get('dhcp_reservations'), list)
                   and type(value.get('policy_revision')) is int,
                   'The authenticated service API returns complete retained public configuration')
        intent = {key: copy.deepcopy(value[key]) for key in ('dns', 'dhcp', 'dhcp_reservations')}
        if 'dhcpv4_enabled' in value:
            self.check(type(value['dhcpv4_enabled']) is bool, 'Explicit DHCPv4 master intent is a boolean')
            intent['dhcpv4_enabled'] = value['dhcpv4_enabled']
        return value['policy_revision'], intent

    def isolated_callback(self, *, direction, rejected_password, running, installed, root):
        def observe(port, _fallback):
            api = self.api_client(port)
            self.rejected(api, rejected_password, 'The incompatible medium rejects the installed administrator credential')
            token = self.login(api, 'aegis', factory=True)
            self.installation(api, token, running=running, installed=installed, root=root,
                              isolated=True, source='live_media')
            revision, intent = self.services_intent(api, token)
            domain = intent['dns'].get('local_domain')
            records = intent['dns'].get('local_records')
            self.check(isinstance(domain, str) and re.fullmatch(r'[a-z0-9.-]{1,128}', domain)
                       and isinstance(records, list), 'Fresh RAM DNS configuration has bounded typed local records')
            marker = {'name': 'optical-' + direction.replace('_', '-') + '.' + domain, 'address': '198.51.100.93'}
            self.check(marker not in records, 'The optical RAM marker is absent before its supported API mutation')
            records.append(marker)
            code, staged = api('/api/services', 'PUT', {'expected_revision': revision, **intent}, token)
            commit = staged.get('commit_id') if isinstance(staged, dict) else None
            self.check(code == 200 and isinstance(commit, str)
                       and re.fullmatch(r'[A-Za-z0-9_-]{1,80}', commit) is not None,
                       'RAM-only service mutation creates one identified supervised transaction')
            deadline = min(self.deadline, self.clock() + 310)
            while self.clock() < deadline:
                try:
                    api = self.api_client(port)
                    code, login = api('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
                    if code == 200 and isinstance(login.get('token'), str):
                        token = login['token']
                        code, network = api('/api/network', token=token)
                        pending = network.get('pending') if isinstance(network, dict) else None
                        if code == 200 and pending is not None:
                            self.check(isinstance(pending, dict) and pending.get('id') == commit,
                                       'The post-restart pending transaction remains the exact owned commit')
                            if pending.get('phase') == 'applied':
                                break
                except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
                    pass
                self.sleep(.5)
            else:
                raise RuntimeError('RAM-only supervised restart did not reach the owned applied state')
            code, confirmed = api('/api/network/confirm', 'POST', {'id': commit}, token)
            self.check(code == 200 and confirmed.get('confirmed') is True,
                       'The exact RAM-only service transaction is explicitly confirmed')
            _, actual = self.services_intent(api, token)
            self.check(actual == intent, 'The confirmed RAM-only DNS record and retained service settings read back exactly')
            self.installation(api, token, running=running, installed=installed, root=root,
                              isolated=True, source='live_media')
            code, changed = api('/api/auth/password', 'POST',
                                {'current_password': 'aegis', 'new_password': self.live_password}, token)
            self.check(code == 200 and changed.get('changed') is True,
                       'The fresh RAM session permits an authenticated password change')
            token = self.login(api, self.live_password, factory=False)
            self.installation(api, token, running=running, installed=installed, root=root,
                              isolated=True, source='live_media')
            self.report['directions'][direction]['ram_service_transaction_confirmed'] = True
            self.report['directions'][direction]['ram_password_change_authenticated'] = True
            self.save()
        return observe

    def compare_around_optical(self, disk, *, direction, media, callback):
        before_identity = disk_identity(disk, self.temp, self.disk_size)
        before_hash = self.sha(disk)
        self.boot([disk], 'Installed settings were preserved and not loaded', self.temp,
                  media=media, on_ready=callback)
        after_identity = disk_identity(disk, self.temp, self.disk_size)
        after_hash = self.sha(disk)
        self.check(before_identity == after_identity and before_hash == after_hash,
                   'Every byte of the same installed disk is unchanged across incompatible optical use')
        self.report['directions'][direction].update(
            {'disk_bytes': self.disk_size, 'disk_sha256_before': before_hash, 'disk_sha256_after': after_hash,
             'complete_disk_bytes_unchanged': True, 'same_ordinary_inode': True})
        self.save()

    def reverse(self):
        with self.step('old_media_on_new_disk'):
            self.compare_around_optical(
                self.disk, direction='old_media_on_new_disk', media=self.old_iso,
                callback=self.isolated_callback(direction='old_media_on_new_disk',
                    rejected_password=self.new_password, running=self.old_release,
                    installed=self.new_release, root=self.old_root))
            self.report['directions']['old_media_on_new_disk']['awaiting_original_disk_return'] = True
            self.save()

    def new_disk_returned(self, *, persistence, topology, extensions, ssh, original_check_count):
        """Observe the original, unchanged cold-boot callback, without re-counting it."""
        with self.step('new_disk_return_through_original_checks'):
            groups = {'persistence': persistence, 'topology': topology, 'extensions': extensions, 'ssh': ssh}
            deltas = {name: len(values) - self.initial_counts[name] for name, values in groups.items()}
            self.check(deltas['persistence'] == 1 and deltas['topology'] == 1
                       and deltas['extensions'] == 1 and deltas['ssh'] >= 1
                       and original_check_count > self.initial_checks,
                       'The original installed credential, topology, Geo/QoS and pinned SSH callback completed once after reverse optical use')
            observed = persistence[-1]
            self.check(observed.get('boot', {}).get('source') == 'installed_disk'
                       and observed.get('boot', {}).get('firmware') == self.firmware
                       and observed.get('state', {}).get('persistent') is True
                       and observed.get('installation', {}).get('initramfs_sha256') == self.new_initramfs,
                       'The original return observation identifies the exact new installed payload and persistent state')
            row = self.report['directions']['old_media_on_new_disk']
            row.update({'result': 'PASS', 'awaiting_original_disk_return': False,
                        'original_return_checks_range': [self.initial_checks, original_check_count],
                        'original_observation_deltas': deltas,
                        'original_return_observation_sha256': {
                            name: public_digest(values[self.initial_counts[name]:]) for name, values in groups.items()}})
            self.save()

    def forward(self):
        with self.step('new_media_on_old_disk'):
            self.check(self.report['directions']['old_media_on_new_disk'].get('result') == 'PASS',
                       'The reverse direction and original new-disk return are complete first')
            old_disk = self.temp / 'engineering10-isolation.raw'
            self.check(not old_disk.exists() and not old_disk.is_symlink(),
                       'The extra old-image disk is a fresh fixture-owned path')
            self.sparse(old_disk, self.disk_size)
            owned = disk_identity(old_disk, self.temp, self.disk_size)
            saved = {}

            def provision(port, _fallback):
                api = self.api_client(port)
                token = self.login(api, 'aegis', factory=True)
                self.installation(api, token, running=self.old_release, installed=self.old_release,
                                  root=self.old_root, isolated=False, source='live_media')
                _, saved['services'] = self.services_intent(api, token)
                code, changed = api('/api/auth/password', 'POST',
                                    {'current_password': 'aegis', 'new_password': self.old_password}, token)
                self.check(code == 200 and changed.get('changed') is True,
                           'The old-image disposable installation receives its distinct saved credential')
                self.login(api, self.old_password, factory=False)

            self.boot([old_disk], 'Installation complete.', self.temp, media=self.old_iso, on_ready=provision)
            self.compare_around_optical(
                old_disk, direction='new_media_on_old_disk', media=None,
                callback=self.isolated_callback(direction='new_media_on_old_disk',
                    rejected_password=self.old_password, running=self.new_release,
                    installed=self.old_release, root=self.new_root))

            def returned(port, _fallback):
                api = self.api_client(port)
                self.rejected(api, 'aegis', 'The old installed disk still rejects the factory credential')
                self.rejected(api, self.live_password, 'The old installed disk rejects the incompatible RAM-only credential')
                token = self.login(api, self.old_password, factory=False)
                value = self.installation(api, token, running=self.old_release, installed=self.old_release,
                                          root=self.old_root, isolated=False, source='installed_disk')
                self.check(value.get('installation', {}).get('complete') is True
                           and value.get('installation', {}).get('initramfs_sha256') == self.old_initramfs,
                           'The original old-image installed payload returns after removal of newer media')
                _, actual = self.services_intent(api, token)
                self.check(actual == saved['services'],
                           'Old installed service settings are unchanged and contain no RAM-only DNS mutation')

            self.boot([old_disk], 'Existing AEGIS installation reused', self.temp, cd=False, on_ready=returned)
            self.check(disk_identity(old_disk, self.temp, self.disk_size) == owned,
                       'The completed extra disk still has its original fixture-owned inode')
            old_disk.unlink()
            self.report['directions']['new_media_on_old_disk'].update(
                {'result': 'PASS', 'old_installed_return_verified': True, 'extra_disposable_disk_removed': True})
            self.save()

    def finish(self, *, parent_failure, inputs_unchanged):
        complete = all(row.get('result') == 'PASS' for row in self.report['directions'].values())
        self.report['result'] = 'PASS' if complete and parent_failure is None and inputs_unchanged else 'FAIL'
        self.report['original_installer_aggregate_failed'] = parent_failure is not None
        self.report['all_bound_inputs_unchanged'] = inputs_unchanged is True
        if self.report['result'] != 'PASS' and self.report['failure'] is None:
            self.report['failure'] = {'stage': self.stage, 'type': 'IncompleteOrParentFailure'}
        self.save()
        return {'result': self.report['result'], 'report': str(self.path),
                'report_sha256': self.sha(self.path), 'additional_checks': len(self.report['checks']),
                'direction_results': {key: row['result'] for key, row in self.report['directions'].items()},
                'original_check_calls_not_recounted': True}
