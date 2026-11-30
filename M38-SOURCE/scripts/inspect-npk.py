#!/usr/bin/env python3
"""Bounded, read-only NPK/XZ-SquashFS metadata inspection; never execute or mount firmware.

This inspector supports the observed package layout, not every NPK version.
It records file names, sizes, hashes, ELF-header fields and bounded keyword counts;
it never writes decoded vendor files, validates signatures or imports binaries.
"""
from pathlib import Path
import argparse
import collections
import datetime
import hashlib
import json
import lzma
import os
import re
import stat
import struct
import sys
import tempfile
import zlib

MAX_INPUT = 64 * 1024 * 1024
MAX_DECODED = 64 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def take(data, start, size):
    if start < 0 or size < 0 or start + size > len(data):
        raise ValueError('range outside container')
    return data[start:start + size]


def unpack(fmt, data, offset=0):
    return struct.unpack(fmt, take(data, offset, struct.calcsize(fmt)))


def xz(data, maximum):
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024)
    value = dec.decompress(data, max_length=maximum + 1)
    if len(value) > maximum or not dec.eof or dec.unused_data:
        raise ValueError('unexpected bounded XZ output')
    return value


class SquashMetadata:
    def __init__(self, data):
        self.data = data
        keys = ['magic', 'inode_count', 'mkfs_time', 'block_size', 'fragment_count',
                'compression', 'block_log', 'flags', 'id_count', 'major', 'minor',
                'root_inode', 'bytes_used', 'id_table', 'xattr_table', 'inode_table',
                'directory_table', 'fragment_table', 'export_table']
        self.super = dict(zip(keys, unpack('<5I6H8Q', data)))
        s = self.super
        if not (s['magic'] == 0x73717368 and (s['major'], s['minor']) == (4, 0)
                and s['compression'] == 4 and s['bytes_used'] <= len(data)
                and s['inode_count'] <= 10000 and s['block_size'] <= 1048576):
            raise ValueError('unsupported/bounded superblock')
        self.data = data[:s['bytes_used']]
        self.cache = {}
        self.rows = []
        self.inodes = {}
        self.visited_dirs = set()
        self.decoded_bytes = 0
        self.file_decoded_bytes = 0

    def metadata_block(self, start):
        if start in self.cache:
            return self.cache[start]
        if len(self.cache) >= 4096:
            raise ValueError('metadata block bound exceeded')
        word, = unpack('<H', self.data, start)
        n = word & 0x7fff
        if not n:
            raise ValueError('empty metadata block')
        raw = take(self.data, start + 2, n)
        value = raw if word & 0x8000 else xz(raw, 8192)
        if len(value) > 8192:
            raise ValueError('oversize metadata block')
        self.decoded_bytes += len(value)
        if self.decoded_bytes > 16 * 1024 * 1024:
            raise ValueError('metadata decode budget exceeded')
        self.cache[start] = (value, start + 2 + n)
        return self.cache[start]

    def metadata(self, start, offset, size):
        if size < 0 or size > 1024 * 1024:
            raise ValueError('oversize metadata read')
        result = bytearray()
        while len(result) < size:
            block, next_start = self.metadata_block(start)
            if offset > len(block):
                raise ValueError('metadata offset exceeds block')
            chunk = block[offset:offset + size - len(result)]
            if not chunk and offset != len(block):
                raise ValueError('metadata read made no progress')
            result.extend(chunk)
            start, offset = next_start, 0
        return bytes(result)

    def inode(self, ref):
        if ref in self.inodes:
            return self.inodes[ref]
        start = self.super['inode_table'] + (ref >> 16)
        off = ref & 0xffff
        b = self.metadata(start, off, 16)
        typ, mode, uid, gid, mtime, number = unpack('<4H2I', b)
        if typ not in range(1, 15) or number > self.super['inode_count']:
            raise ValueError('unsupported inode')
        row = {'inode_ref': ref, 'inode_number': number, 'inode_type': typ,
               'mode_octal': oct(mode), 'uid_index': uid, 'gid_index': gid, 'mtime': mtime}
        if typ == 1:
            dstart, nlink, size, doff, parent = unpack('<IIHHI', self.metadata(start, off, 32), 16)
            row.update(kind='directory', directory_start=dstart, directory_offset=doff,
                       bytes=size, nlink=nlink, parent_inode=parent)
        elif typ == 8:
            nlink, size, dstart, parent, index_count, doff, xattr = unpack('<IIIIHHI', self.metadata(start, off, 40), 16)
            row.update(kind='directory', directory_start=dstart, directory_offset=doff,
                       bytes=size, nlink=nlink, parent_inode=parent, index_count=index_count)
        elif typ == 2:
            fstart, fragment, fragoff, size = unpack('<4I', self.metadata(start, off, 32), 16)
            row.update(kind='file', bytes=size, data_start=fstart, fragment=fragment,
                       fragment_offset=fragoff, block_list_offset=32)
        elif typ == 9:
            fstart, size, sparse, nlink, fragment, fragoff, xattr = unpack('<3Q4I', self.metadata(start, off, 56), 16)
            row.update(kind='file', bytes=size, data_start=fstart, fragment=fragment,
                       fragment_offset=fragoff, block_list_offset=56, nlink=nlink, sparse=sparse)
        elif typ in (3, 10):
            nlink, size = unpack('<2I', self.metadata(start, off, 24), 16)
            if size > 4096:
                raise ValueError('oversize symlink')
            target = self.metadata(start, off, 24 + size)[24:]
            row.update(kind='symlink', bytes=size, target=target.decode('utf-8', 'replace'))
        else:
            row.update(kind={4:'block_device',5:'character_device',6:'fifo',7:'socket',
                             11:'block_device',12:'character_device',13:'fifo',14:'socket'}[typ])
        self.inodes[ref] = row
        return row

    def walk(self, ref, path='', depth=0):
        if depth > 32 or len(self.rows) > 10000:
            raise ValueError('directory traversal bound')
        row = self.inode(ref)
        self.rows.append({'path':'/' + path, **row})
        if row['kind'] != 'directory':
            return
        if ref in self.visited_dirs:
            raise ValueError('directory cycle')
        self.visited_dirs.add(ref)
        data = self.metadata(self.super['directory_table'] + row['directory_start'],
                             row['directory_offset'], row['bytes'] - 3)
        pos = 0
        while pos < len(data):
            count, iblock, base_inode = unpack('<3I', data, pos)
            pos += 12
            if count >= 256:
                raise ValueError('directory group count exceeds format')
            for _ in range(count + 1):
                ioff, idelta, typ, length = unpack('<HhHH', data, pos)
                pos += 8
                if length >= 256:
                    raise ValueError('directory name bound')
                name = take(data, pos, length + 1).decode('utf-8', 'strict')
                pos += length + 1
                if name in ('.', '..') or '/' in name or '\x00' in name:
                    raise ValueError('invalid path component')
                child_ref = (iblock << 16) | ioff
                child = self.inode(child_ref)
                if child['inode_number'] != base_inode + idelta:
                    raise ValueError('directory inode number mismatch')
                self.walk(child_ref, path + '/' + name if path else name, depth + 1)
        if pos != len(data):
            raise ValueError('directory length mismatch')

    def file_bytes(self, row):
        if row['kind'] != 'file' or row['bytes'] > 4 * 1024 * 1024:
            raise ValueError('selected file size/type exceeds inspection bound')
        size = row['bytes']
        self.file_decoded_bytes += size
        if self.file_decoded_bytes > 32 * 1024 * 1024:
            raise ValueError('selected-file decode budget exceeded')
        block_size = self.super['block_size']
        fragment = row['fragment']
        full = size // block_size if fragment != 0xffffffff else (size + block_size - 1) // block_size
        start = self.super['inode_table'] + (row['inode_ref'] >> 16)
        off = row['inode_ref'] & 0xffff
        desc = self.metadata(start, off, row['block_list_offset'] + 4 * full)[row['block_list_offset']:]
        output = bytearray()
        pos = row['data_start']
        for index in range(full):
            word, = unpack('<I', desc, 4 * index)
            n = word & 0xffffff
            expect = min(block_size, size - len(output))
            if not n:
                part = bytes(expect)
            else:
                raw = take(self.data, pos, n)
                part = raw if word & 0x1000000 else xz(raw, block_size)
                pos += n
            if len(part) != expect:
                raise ValueError('selected data block size differs')
            output.extend(part)
        remaining = size - len(output)
        if remaining:
            if fragment == 0xffffffff or fragment >= self.super['fragment_count']:
                raise ValueError('selected fragment id outside table')
            block, = unpack('<Q', self.data, self.super['fragment_table'] + (fragment // 512) * 8)
            pos, word, unused = unpack('<QII', self.metadata(block, (fragment % 512) * 16, 16))
            raw = take(self.data, pos, word & 0xffffff)
            value = raw if word & 0x1000000 else xz(raw, block_size)
            output.extend(take(value, row['fragment_offset'], remaining))
        if len(output) != size:
            raise ValueError('selected file decoded size differs')
        return bytes(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True, help='local NPK file to read')
    parser.add_argument('--output-dir', type=Path, required=True, help='directory for metadata-only inventory.json')
    args = parser.parse_args()
    source, dest = args.input, args.output_dir
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    with os.fdopen(os.open(source, flags), 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INPUT:
            raise ValueError('input must be a regular file within the 64 MiB bound')
        data = handle.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError('input exceeds bound')
    if (dest / 'inventory.json').resolve() == source.resolve():
        raise ValueError('output must not replace the input package')
    magic, declared = unpack('<2I', data)
    if magic != 0xbad0f11e or declared + 8 != len(data):
        raise ValueError('package header mismatch')
    sections = []
    off = 8
    squash = None
    expanded_total = 0
    while off < len(data):
        if len(sections) >= 4096:
            raise ValueError('package section count exceeds bound')
        typ, size = unpack('<HI', data, off)
        payload = take(data, off + 6, size)
        row = {'type':typ, 'header_offset':off, 'payload_offset':off + 6,
               'bytes':size, 'sha256':digest(payload)}
        if typ in (2, 16, 23, 24) and size < 256:
            row['text'] = payload.decode('ascii', 'replace')
        if typ == 1:
            row['package_name'] = payload[:16].rstrip(b'\0').decode('ascii')
            row['version_bytes_hex'] = payload[16:20].hex()
        if payload.startswith(b'hsqs'):
            if squash is not None:
                raise ValueError('multiple filesystems are outside this inspector profile')
            squash = SquashMetadata(payload)
            squash.walk(squash.super['root_inode'])
        if typ == 4 and payload.startswith(b'\x78'):
            dec = zlib.decompressobj()
            expanded = dec.decompress(payload, MAX_DECODED + 1)
            if len(expanded) > MAX_DECODED or not dec.eof or dec.unconsumed_tail or dec.unused_data:
                raise ValueError('unexpected bounded zlib output')
            expanded_total += len(expanded)
            if expanded_total > MAX_DECODED:
                raise ValueError('cumulative zlib decode budget exceeded')
            row['zlib_decoded_bytes'] = len(expanded)
            row['zlib_decoded_sha256'] = digest(expanded)
            # Retain only a small metadata inventory; do not persist vendor bytes.
            offsets = []
            for match in re.finditer(b'\x7fELF', expanded):
                if len(offsets) >= 1024:
                    raise ValueError('embedded ELF marker count exceeds bound')
                offsets.append(match.start())
            row['decoded_elf_offsets'] = offsets
            records = []
            pos = 0
            while pos < len(expanded):
                if len(records) >= 128:
                    raise ValueError('zlib record count bound')
                header = take(expanded, pos, 30)
                n, nl = unpack('<IH', header, 24)
                if nl > 4096:
                    raise ValueError('zlib name size bound')
                name = take(expanded, pos + 30, nl).decode('utf-8', 'strict')
                content = take(expanded, pos + 30 + nl, n)
                item = {'decoded_header_offset':pos,'name':name,'bytes':n,'sha256':digest(content)}
                if content.startswith(b'\x7fELF'):
                    item['elf'] = {'class':content[4],'endianness':content[5],
                                   'machine':unpack('<H', content, 18)[0]}
                records.append(item)
                pos += 30 + nl + n
            row['decoded_records'] = records
            row['record_layout_observation'] = '30-byte record header, 32-bit size at byte24, 16-bit name length at byte28; exact stream consumption'
        sections.append(row)
        off += 6 + size
    if squash is None:
        raise ValueError('missing expected filesystem')
    selected = ['/nova/bin/route','/nova/bin/net','/nova/bin/resolver','/nova/bin/bridge2',
                '/nova/bin/ntp','/nova/bin/vrrp','/nova/bin/snmp',
                '/bndl/dhcp/nova/bin/dhcp','/bndl/ipv6/nova/bin/radvd',
                '/lib/modules/5.6.3-64/kernel/net/8021q/8021q.ko',
                '/lib/modules/5.6.3-64/kernel/drivers/net/wireguard/wireguard.ko']
    selected_records = []
    terms = ['ospf','bgp','vrf','vlan','pvid','ingress','dhcp','relay','dnssec','wireguard',
             'mangle','conntrack','qos','snmp','ntp','vrrp','sflow','netflow','ipv6']
    for path in selected:
        entry = next((item for item in squash.rows if item['path'] == path), None)
        if entry is None:
            raise ValueError(f'package is outside this inspection profile: missing {path}')
        content = squash.file_bytes(entry)
        counts = dict.fromkeys(terms, 0)
        for match in re.finditer(rb'[ -~]{6,200}', content):
            value = match.group().decode('ascii').lower()
            for term in terms:
                counts[term] += term in value
        item = {'path':path,'bytes':len(content),'sha256':digest(content),
                'keyword_string_counts':{k:v for k,v in counts.items() if v},
                'scope':'bounded static strings presence, not enabled/runtime support'}
        if content.startswith(b'\x7fELF'):
            item['elf'] = {'class':content[4],'endianness':content[5],
                           'machine':unpack('<H', content, 18)[0]}
        selected_records.append(item)
    out = {'source_name':source.name, 'source_bytes':len(data), 'source_sha256':digest(data),
           'format_observation':'little-endian magic and 16-bit-type/32-bit-length records consume exact file',
           'section_count':len(sections), 'sections':sections,
           'squashfs_superblock':squash.super,
           'squashfs_mkfs_time_utc':datetime.datetime.fromtimestamp(squash.super['mkfs_time'],datetime.timezone.utc).isoformat(),
           'filesystem_entries':len(squash.rows), 'inode_refs_seen':len(squash.inodes),
           'entry_kinds':dict(collections.Counter(row['kind'] for row in squash.rows)),
           'metadata_decoded_bytes':squash.decoded_bytes, 'filesystem_inventory':squash.rows,
           'selected_files':selected_records,'selected_file_decoded_bytes':squash.file_decoded_bytes,
           'limits':{'firmware_executed':False,'filesystem_mounted':False,'vendor_code_copied_into_aegis':False,
                     'signature_authenticated':False,'runtime_capabilities_qualified':False},
           'format_reference':'https://docs.kernel.org/filesystems/squashfs.html'}
    dest.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', prefix='.inventory-', dir=dest, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(json.dumps(out, indent=2) + '\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, dest / 'inventory.json')
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(json.dumps({k:out[k] for k in ['source_sha256','section_count','filesystem_entries','inode_refs_seen','entry_kinds','metadata_decoded_bytes']}))
    print(json.dumps({'top_level_paths':[x['path'] for x in squash.rows if x['path'].count('/')<=2]},indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, EOFError, lzma.LZMAError) as error:
        print(f'Inspection rejected: {error}', file=sys.stderr)
        raise SystemExit(1)
