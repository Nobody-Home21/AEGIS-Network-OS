#!/usr/bin/python3
"""Offline ISO storage operations. All device paths originate in sysfs."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

SYS = Path('/sys/class/block')
DEV = Path('/dev')
RUN = Path('/run/aegis-install')
STATE = Path('/var/lib/aegis')
OBSERVATION = Path('/run/aegis/media-compatibility.json')
RELEASE = Path('/etc/aegis/release.json')
PAYLOADS = ('vmlinuz', 'initramfs.gz', 'rootfs.squashfs')
DISK = re.compile(r'(?:vd[a-z]+|sd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)')
BLKID = '/usr/sbin/blkid'
ENV = '/usr/bin/grub-editenv'
GRUB_CONFIG = Path('/usr/share/aegis-installer/grub-ab.cfg')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def command(*args):
    return subprocess.check_output(args, text=True, stdin=subprocess.DEVNULL).strip()


def ordinary(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, 'Invalid ' + path.name)
    return path.read_bytes()


def directory(path):
    require(stat.S_ISDIR(path.lstat().st_mode), 'Invalid directory ' + path.name)
    return path


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'Duplicate metadata key')
    return result


def record(path, limit=65536):
    data = json.loads(ordinary(path, limit), object_pairs_hook=unique)
    require(isinstance(data, dict), 'Invalid metadata record')
    return data


def release(path):
    obj = record(path)
    obj = obj.get('release', obj)  # signed update slots wrap the factory identity
    require(isinstance(obj, dict) and set(obj) == {
        'schema_version', 'product', 'architecture', 'compatibility', 'sequence',
        'state_schema', 'version'}, 'Unknown release format')
    for field in ('schema_version', 'sequence', 'state_schema'):
        require(type(obj[field]) is int and 0 < obj[field] < 2**64, 'Invalid release number')
    require(obj['schema_version'] == 1 and obj['product'] == 'aegis-network-os'
            and obj['compatibility'] == 'aegis-x86_64-grub-v1' and obj['architecture'] == 'x86_64'
            and isinstance(obj['version'], str) and len(obj['version']) <= 64 and re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}', obj['version']),
            'Unsupported release identity')
    return obj


def action(old, new):
    if old == new:
        return 'REINSTALL'
    def version(item):
        return tuple(int(x) for x in item['version'].split('.'))
    if old['state_schema'] == new['state_schema'] and old['sequence'] < new['sequence'] and version(old) < version(new):
        return 'UPGRADE'
    return 'LIVE'


def parts(disk):
    require(DISK.fullmatch(disk), 'Unsupported disk name')
    parent = (SYS / disk).resolve(strict=True)
    return sorted(p for p in parent.iterdir() if (p / 'partition').is_file())


def fields(part):
    probe = subprocess.run([BLKID, '-p', '-o', 'export', str(DEV / part.name)],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if probe.returncode == 2:
        return {}
    require(probe.returncode == 0, 'Ambiguous or unreadable partition')
    return dict(row.split('=', 1) for row in probe.stdout.splitlines() if '=' in row)


def available(part):
    number = (part / 'dev').read_text().strip()
    swaps = Path('/proc/swaps')
    swap_rows = swaps.read_text().splitlines()[1:] if swaps.exists() else []
    return (not any((part / 'holders').iterdir()) and
            not any(row.split()[2] == number for row in Path('/proc/self/mountinfo').read_text().splitlines())
            and not any(Path(row.split()[0]).resolve() == DEV / part.name
                        for row in swap_rows))


def inspect_ext_superblock(part):
    # EXT4_FEATURE_INCOMPAT_RECOVER means a journal replay is needed before the
    # directory tree is authoritative. A read-only noload view skips that replay.
    with (DEV / part.name).open('rb', buffering=0) as source:
        source.seek(1024)
        block = source.read(104)
    require(len(block) == 104 and block[56:58] == b'\x53\xef', 'Unrecognized ext filesystem')
    require(not (int.from_bytes(block[96:100], 'little') & 4)
            and int.from_bytes(block[58:60], 'little') == 1,
            'Filesystem needs recovery. Boot the installed disk and shut down cleanly before reuse.')


def attach(part, target, writable=False):
    require(available(part), 'Device is busy')
    inspect_ext_superblock(part)
    target.mkdir(mode=0o700, exist_ok=True)
    opts = 'rw' if writable else 'ro,noload'
    command('mount', '-t', 'ext4', '-o', opts + ',nodev,nosuid,noexec,nosymfollow', DEV / part.name, target)
    # Verify what the kernel actually mounted before reading paths or writing a slot.
    try:
        mounts = [line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines()
                  if line.split()[4] == str(target)]
        require(len(mounts) == 1 and mounts[0][2] == (part / 'dev').read_text().strip()
                and {('rw' if writable else 'ro'), 'nodev', 'nosuid', 'noexec'}.issubset(mounts[0][5].split(','))
                and 'nosymfollow' in mounts[0][5:mounts[0].index('-')] + mounts[0][5].split(','), 'Mount identity changed')
    except BaseException:
        command('umount', target)
        raise


@contextlib.contextmanager
def mounted(part, name, writable=False):
    target = RUN / name
    attach(part, target, writable)
    try:
        yield target
    finally:
        command('umount', target)


def env_values(path):
    require(ordinary(path, 4096).startswith(b'# GRUB Environment Block\n'), 'Invalid GRUB environment')
    return unique([line.split('=', 1) for line in command(ENV, path, 'list').splitlines()])


def slot_info(boot):
    grub = directory(boot / 'grub')
    ordinary(grub / 'grub.cfg', 1024 * 1024)
    good = env_values(grub / 'good.env')
    require(good in ({'aegis_good': 'a'}, {'aegis_good': 'b'}), 'Unknown confirmed slot')
    slot = good['aegis_good']
    path = directory(directory(boot / 'slots') / slot)
    return slot, release(path / 'release.json')


def valid_config(root):
    directory(root / 'controller')
    path = root / 'controller' / 'state.json'
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 8 * 1024**2,
            'Missing controller configuration')
    # Use the controller types without opening the runtime or initializing state.
    subprocess.run(['/usr/bin/aegis', 'inspect-saved-config', '--state-dir', root / 'controller'],
                   stdout=subprocess.DEVNULL, check=True, stdin=subprocess.DEVNULL)


def plan(disk, seq, boot, data, identities):
    require((SYS / disk / 'diskseq').read_text().strip() == seq, 'Disk identity changed')
    new = release(RELEASE)
    good, old = slot_info(boot)
    require(action(old, new) != 'LIVE', f"Installed {old['version']}, ISO {new['version']}: downgrade, conflicting identity or incompatible state generation")
    require(env_values(boot / 'grub/trial.env') == {'aegis_pending': '', 'aegis_tries': '0'},
            'Resolve the existing A/B trial before installation')
    receipt = record(data / 'installation.json')
    require(receipt.get('format') == 2 and receipt.get('complete') is True
            and receipt.get('boot') == 'grub-bios-uefi-ab-squashfs'
            and receipt.get('compatibility') == new['compatibility'], 'Incomplete or incompatible installation')
    if (data / 'controller').exists() or (data / 'controller').is_symlink():
        valid_config(data)
    if (data / 'updates').exists() or (data / 'updates').is_symlink():
        saved = directory(data / 'updates') / 'state.json'
        if saved.exists() or saved.is_symlink():
            history = record(saved, 262144)
            require(history.get('schema_version') == 1 and 'pending' in history and history['pending'] is None
                    and type(history.get('sequence_floor')) is int and history['sequence_floor'] <= new['sequence'],
                    'Pending update or release below the recorded sequence floor')
    fingerprint = hashlib.sha256(json.dumps([disk, seq, good, old, new, identities],
                                            sort_keys=True).encode()).hexdigest()
    require(ordinary(boot / 'grub/grub.cfg', 1024**2) == ordinary(GRUB_CONFIG, 1024**2),
            'Unrecognized disk boot configuration')
    return action(old, new), old['version'], new['version'], fingerprint, good


def hashes(media):
    lines = ordinary(media / 'SHA256SUMS', 1024).decode('ascii').splitlines()
    parsed = {}
    for row in lines:
        match = re.fullmatch(r'([0-9a-f]{64})  (vmlinuz|initramfs\.gz|rootfs\.squashfs)', row)
        require(match and match[2] not in parsed, 'Invalid ISO payload list')
        parsed[match[2]] = match[1]
    require(set(parsed) == set(PAYLOADS), 'Incomplete ISO payload list')
    return parsed


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def verify_media(media, root_hash):
    expected = hashes(media)
    require(expected['rootfs.squashfs'] == root_hash, 'ISO root differs from the running verified image')
    for name, checksum in expected.items():
        path = media / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size > 0 and digest(path) == checksum,
                'Corrupt ISO payload: ' + name)


def fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install_slot(boot, media, good):
    slots = directory(boot / 'slots')
    target = slots / ('b' if good == 'a' else 'a')
    expected = hashes(media)
    files = {name: media / name for name in (*PAYLOADS, 'SHA256SUMS')}
    files['release.json'] = RELEASE
    for name, source in files.items():
        require(stat.S_ISREG(source.lstat().st_mode) and source.stat().st_size > 0, 'Missing ISO file')
        if name in expected:
            require(digest(source) == expected[name], 'Invalid ISO payload')
    # Only the inactive OS files may be reclaimed, including files left by an
    # interrupted copy. No wildcards, recursion, or writes through old links.
    target.mkdir(mode=0o700, exist_ok=True)
    directory(target)
    stale = list(target.iterdir())
    for path in stale:
        require(path.name in {*files, 'release.sig'} and stat.S_ISREG(path.lstat().st_mode),
                'Unexpected data in inactive slot')
    space = os.statvfs(target)
    available_bytes = space.f_bavail * space.f_frsize + sum(
        p.stat().st_blocks * 512 for p in stale if p.stat().st_nlink == 1)
    require(sum(p.stat().st_size for p in files.values()) + 1024**2 <= available_bytes, 'Insufficient boot space')
    for path in stale:
        path.unlink()
    for name, source in files.items():
        dest = target / name
        with source.open('rb') as src, dest.open('xb') as out:
            for chunk in iter(lambda: src.read(1024**2), b''):
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        require(digest(dest) == (expected[name] if name in expected else digest(source)), 'Slot readback mismatch')
    fsync_dir(target)
    fsync_dir(slots)
    grub = directory(boot / 'grub')
    fd, name = tempfile.mkstemp(prefix='.iso-good-', dir=grub)
    os.close(fd)
    temp = Path(name)
    try:
        command(ENV, temp, 'create')
        command(ENV, temp, 'set', 'aegis_good=' + target.name)
        require(env_values(temp) == {'aegis_good': target.name}, 'Invalid new selector')
        with temp.open('rb') as stream:
            os.fsync(stream.fileno())
        os.replace(temp, grub / 'good.env')
        fsync_dir(grub)
    finally:
        temp.unlink(missing_ok=True)


def preserve(disk, seq, consent=None):
    inventory = [(p, fields(p)) for p in parts(disk)]
    def labelled(label):
        matches = [(p, f) for p, f in inventory if f.get('LABEL') == label]
        require(len(matches) == 1, 'Missing or ambiguous ' + label)
        p, f = matches[0]
        require(f.get('TYPE') in ('ext2', 'ext3', 'ext4') and f.get('UUID'), 'Unsupported filesystem')
        return p, (p.name, (p / 'dev').read_text().strip(), f['UUID'])
    bootdev, bid = labelled('AEGIS_BOOT')
    statedev, sid = labelled('AEGIS_STATE')
    with mounted(statedev, 'inspect-state') as data:
        with mounted(bootdev, 'inspect-boot') as boot:
            proposed = plan(disk, seq, boot, data, [bid, sid])
        if consent is None:
            print(*proposed[:4])
            return
        require(consent == proposed[3], 'Selection changed since confirmation')
        with mounted(bootdev, 'inspect-boot', True) as boot:
            require(plan(disk, seq, boot, data, [bid, sid]) == proposed, 'Installation changed before commit')
            install_slot(boot, Path('/run/aegis-root-media/boot'), proposed[4])


def config_root(probe, label):
    if label == 'AEGIS_STATE' or (probe / 'controller/state.json').is_file():
        valid_config(probe)
        return '.'
    nested = probe / 'var/lib/aegis'
    if (nested / 'controller/state.json').is_file():
        for item in (probe / 'var', probe / 'var/lib', nested):
            directory(item)
        valid_config(nested)
        return 'var/lib/aegis'
    return None


def mount_live_overlay(lower, upper, work, target):
    upper.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    options = f'lowerdir={lower},upperdir={upper},workdir={work},nodev,nosuid,noexec,nosymfollow'
    command('mount', '-t', 'overlay', '-o', options, 'overlay', target)


def live(selected=None):
    OBSERVATION.unlink(missing_ok=True)
    candidates = []
    invalid_config = False
    for disk in sorted(SYS.iterdir()):
        if not DISK.fullmatch(disk.name) or (selected and disk.name != selected):
            continue
        identities = []
        found = []
        incomplete = False
        for part in parts(disk.name):
            try:
                meta = fields(part)
            except (OSError, ValueError, subprocess.SubprocessError):
                incomplete = True
                continue
            label = meta.get('LABEL')
            if label == 'AEGIS_BOOT':
                identities.append(part)
                continue
            if label == 'AEGIS_STATE':
                # Resolve this disk's boot identity before opening its controller
                # snapshot. Older schemas can be unreadable by the current controller.
                found.append((part, '.', meta, (disk / 'diskseq').read_text()))
                continue
            if meta.get('TYPE') not in ('ext2', 'ext3', 'ext4') or not available(part):
                continue
            probe = RUN / 'inspect-live'
            try:
                attach(part, probe)
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
            try:
                sub = config_root(probe, label)
                if sub is not None:
                    found.append((part, sub, meta, (disk / 'diskseq').read_text()))
            except (OSError, ValueError, subprocess.SubprocessError):
                invalid_config = True
            finally:
                command('umount', probe)
        candidates.extend((*item, identities, incomplete) for item in found)
    if not candidates:
        require(not invalid_config, 'Saved configuration could not be validated')
        return False
    require(len(candidates) == 1, 'Multiple saved configurations found')
    part, sub, meta, seq, identities, incomplete = candidates[0]
    require(not incomplete, 'Could not identify all partitions on the selected disk')
    require(len(identities) <= 1, 'Ambiguous installed boot identity')
    observation = None
    if identities:
        with mounted(identities[0], 'inspect-live') as boot:
            slot, installed = slot_info(boot)
        running = release(RELEASE)
        observation = {'last_good_slot': slot, 'installed_release': installed, 'running_release': running}
        if installed['state_schema'] != running['state_schema']:
            OBSERVATION.write_text(json.dumps(observation))
            raise ValueError('Unsupported installed state generation')
    require(meta.get('TYPE') in ('ext2', 'ext3', 'ext4'), 'Unsupported saved configuration filesystem')
    lower = RUN / 'live-lower'
    require((part.parent / 'diskseq').read_text() == seq and fields(part) == meta, 'Live configuration source changed')
    attach(part, lower)
    try:
        require(config_root(lower, meta.get('LABEL')) == sub, 'Live configuration changed')
        private = Path(tempfile.mkdtemp(prefix='live-', dir=RUN))
        if observation:
            OBSERVATION.write_text(json.dumps(observation))
        mount_live_overlay(lower/sub, private / 'upper', private / 'work', STATE)
    except BaseException:
        OBSERVATION.unlink(missing_ok=True)
        command('umount', lower)
        raise
    return True


# A quick clean deliberately does not provide secure erasure of user data.
# Only the first/last MiB are overwritten here to invalidate MBR/GPT (including
# backup GPT), common volume labels, and RAID/ZFS/LVM edge signatures. sfdisk
# --wipe always --wipe-partitions always then removes partition-level signatures
# and installs the new GPT. No operation writes the middle of the whole disk.
METADATA_WINDOW = 1024 * 1024


def clear_partition_metadata(target, capacity):
    require(capacity >= 2 * METADATA_WINDOW, 'Disk too small for quick clean')
    zeroes = bytes(METADATA_WINDOW)
    for offset in (0, capacity - METADATA_WINDOW):
        target.seek(offset)
        require(target.write(zeroes) == len(zeroes), 'Short metadata write')
    target.flush()
    os.fsync(target.fileno())


def quick_clean(disk, seq, sectors):
    require(DISK.fullmatch(disk), 'Unsupported disk')
    require(isinstance(seq, str) and re.fullmatch(r'[1-9][0-9]*', seq), 'Invalid disk sequence')
    require(isinstance(sectors, str) and re.fullmatch(r'[0-9]+', sectors), 'Invalid disk size')
    length = int(sectors)
    require(8388608 <= length <= 4294967295, 'Unsupported disk capacity')
    sysdev = SYS / disk
    with exclusive_disk(disk) as target:
        info = os.fstat(target.fileno())
        require(stat.S_ISBLK(info.st_mode) and (sysdev / 'dev').read_text().strip()
                == f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}'
                and (sysdev / 'diskseq').read_text().strip() == seq
                and (sysdev / 'size').read_text().strip() == sectors
                and target.seek(0, 2) == length * 512, 'Quick-clean target changed')
        clear_partition_metadata(target, length * 512)


def exclusive_disk(disk):
    fd = os.open(DEV / disk, os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW)
    return os.fdopen(fd, 'wb', buffering=0)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        mode, *args = sys.argv[1:]
        if mode == 'live':
            sys.exit(0 if live(*args) else 3)
        elif mode == 'verify-media' and len(args) == 2:
            verify_media(Path(args[0]), args[1])
        elif mode in ('inspect', 'preserve') and len(args) == (2 if mode == 'inspect' else 3):
            preserve(*args)
        elif mode == 'quick-clean' and len(args) == 3:
            quick_clean(*args)
        else:
            raise ValueError('Invalid installer operation')
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError, RecursionError) as error:
        print('AEGIS storage:', ascii(str(error))[:300], file=sys.stderr)
        sys.exit(1)
