#!/usr/bin/env python3
"""Audit and split the completed Buildroot upstream/build-source collection.

The compressed tar stream preserves hard links and is written directly into
parts of at most 384 MiB. No duplicate full-size archive is created. Collection
warnings remain part of the deliverable; this is not a license review.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def audit_controller(legal, version):
    archive = legal / 'sources' / ('aegis-' + version) / ('aegis-' + version + '.tar.gz')
    root = 'aegis-' + version
    allowed = {'Cargo.toml', 'Cargo.lock', 'LICENSE', 'NOTICE', 'src', 'web', 'vendor', '.cargo'}
    markers = []
    files = 0
    with tarfile.open(archive, 'r:gz') as source:
        members = source.getmembers()
        index = {member.name.rstrip('/'): member for member in members}
        if len(index) != len(members):
            raise ValueError('Duplicate controller source archive paths')
        for member in members:
            path = PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != root:
                raise ValueError('Unexpected controller archive path: ' + member.name)
            relative = path.parts[1:]
            if relative and relative[0] not in allowed:
                raise ValueError('Unexpected top-level controller source input: ' + member.name)
            if member.issym() or member.islnk():
                raise ValueError('Controller source audit requires ordinary files/directories')
            if not member.isfile():
                continue
            files += 1
            content = source.extractfile(member).read()
            if re.search(rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----', content):
                if len(relative) < 3 or relative[0] != 'vendor':
                    raise ValueError('Private-key marker outside the unchanged upstream vendor tree: ' + member.name)
                crate = relative[1]
                crate_path = '/'.join(relative[2:])
                checksum_name = root + '/vendor/' + crate + '/.cargo-checksum.json'
                checksum = json.load(source.extractfile(index[checksum_name]))
                actual = digest(content)
                if checksum['files'].get(crate_path) != actual:
                    raise ValueError('Upstream fixture does not match its Cargo vendor checksum: ' + member.name)
                markers.append({'path': member.name, 'sha256': actual,
                                'classification': 'Unmodified upstream example/test fixture or parser source; Cargo vendor checksum verified'})
    return {'schema_version': 1, 'archive': str(archive.relative_to(legal)),
            'archive_sha256': digest(archive.read_bytes()), 'entries': len(members),
            'regular_files': files, 'allowed_top_level_inputs': sorted(allowed),
            'unexpected_top_level_inputs': [], 'private_key_markers_outside_vendor': [],
            'private_validation_state_or_generated_keys_included': False,
            'public_upstream_key_markers': markers,
            'scope': 'Curated AEGIS archive only; upstream package archives are preserved as collected'}


class SplitWriter:
    def __init__(self, directory, prefix, limit):
        self.directory, self.prefix, self.limit = directory, prefix, limit
        self.parts, self.stream_hash = [], hashlib.sha256()
        self.file = None
        self.part_hash = None
        self.part_bytes = 0
        self.total = 0

    def _finish_part(self):
        if self.file is not None:
            self.file.flush()
            self.file.close()
            self.parts.append({'name': self.file.name.rsplit('/', 1)[-1],
                               'bytes': self.part_bytes, 'sha256': self.part_hash.hexdigest()})
            self.file = None

    def write(self, data):
        self.stream_hash.update(data)
        self.total += len(data)
        view = memoryview(data)
        while view:
            if self.file is None:
                name = self.prefix + f'.part-{len(self.parts) + 1:03d}'
                self.file = (self.directory / name).open('xb')
                self.part_hash, self.part_bytes = hashlib.sha256(), 0
            size = min(len(view), self.limit - self.part_bytes)
            self.file.write(view[:size])
            self.part_hash.update(view[:size])
            self.part_bytes += size
            view = view[size:]
            if self.part_bytes == self.limit:
                self._finish_part()
        return len(data)

    def flush(self):
        if self.file is not None:
            self.file.flush()

    def close(self):
        self._finish_part()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--legal-info', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args()
    legal = args.legal_info.resolve(strict=True)
    collection = json.loads((legal / 'collection.json').read_text())
    version = collection['release']
    if not re.fullmatch(r'[0-9A-Za-z._+-]+', version):
        parser.error('Invalid release identity')
    for required in ['README', 'manifest.csv', 'host-manifest.csv', 'licenses', 'host-licenses',
                     'sources', 'host-sources', 'buildroot-source', 'legal-info.sha256']:
        if not (legal / required).exists():
            parser.error('Incomplete collection: missing ' + required)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    prefix = 'aegis-' + version + '-corresponding-sources.tar.gz'
    if any(output.glob(prefix + '.part-*')):
        parser.error('Output parts already exist; preserve or explicitly remove an interrupted collection')
    audit = audit_controller(legal, version)
    (legal / 'aegis-source-archive-audit.json').write_text(json.dumps(audit, indent=2) + '\n')
    notes = ('AEGIS ' + version + ' collected upstream/build sources\n\n'
             'This collection accompanies the source-built ISO. It is not embedded in the image.\n'
             'Keep the separately supplied AEGIS project source with its external Buildroot recipes,\n'
             'overlay, installer and scripts. This collection does not assert a completed\n'
             'redistribution/license review. Preserve the original Buildroot README and warnings.\n\n'
             'Observed collection warnings:\n' + '\n'.join(collection['buildroot_warnings']) + '\n\n'
             'The pinned Buildroot framework archive is an explicit supplement to the generic\n'
             'collector. Its checksum and the reviewed image identities are in collection.json.\n'
             'The bounded AEGIS source archive excludes private validation state and generated\n'
             'appliance credentials. Unmodified public upstream example/test keys and key-parser\n'
             'source remain in its vendor tree and match their Cargo vendor checksums; see\n'
             'aegis-source-archive-audit.json. Controller notices do not cover all Suricata\n'
             'dependencies or every other component.\n')
    (legal / 'AEGIS-COLLECTION-NOTES.txt').write_text(notes)
    marker = output / (prefix + '.INCOMPLETE')
    marker.write_text('Packaging is incomplete until the parts manifest has been written.\n')
    writer = SplitWriter(output, prefix, 384 * 1024 * 1024)
    process = subprocess.Popen(['tar', '-C', str(legal.parent), '-cf', '-', legal.name],
                               stdout=subprocess.PIPE)
    try:
        with gzip.GzipFile(filename='', mode='wb', fileobj=writer, mtime=0,
                           compresslevel=1) as compressed:
            while chunk := process.stdout.read(1024 * 1024):
                compressed.write(chunk)
        writer.close()
        if process.wait():
            raise RuntimeError('Source tar stream failed')
    except BaseException:
        process.kill()
        process.wait()
        writer.close()
        raise
    # Check the stored parts and the full gzip/tar stream before publishing the
    # completion manifest. This reads back the artifact without extracting it.
    readback_hash = hashlib.sha256()
    for part in writer.parts:
        part_hash = hashlib.sha256()
        length = 0
        with (output / part['name']).open('rb') as stream:
            while chunk := stream.read(1024 * 1024):
                part_hash.update(chunk)
                readback_hash.update(chunk)
                length += len(chunk)
        if length != part['bytes'] or part_hash.hexdigest() != part['sha256']:
            raise RuntimeError('Stored source part failed readback: ' + part['name'])
    if readback_hash.hexdigest() != writer.stream_hash.hexdigest():
        raise RuntimeError('Stored complete stream failed readback')
    concatenate = subprocess.Popen(['cat', *[str(output / p['name']) for p in writer.parts]],
                                   stdout=subprocess.PIPE)
    entries = 0
    hardlinks = 0
    with gzip.GzipFile(fileobj=concatenate.stdout, mode='rb') as stream:
        with tarfile.open(fileobj=stream, mode='r|') as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                if path.is_absolute() or '..' in path.parts or path.parts[0] != legal.name:
                    raise RuntimeError('Unexpected stored archive path: ' + member.name)
                entries += 1
                hardlinks += int(member.islnk())
        while stream.read(1024 * 1024):
            pass  # Consume the gzip footer and check its CRC.
    if concatenate.wait():
        raise RuntimeError('Stored source stream could not be read completely')
    result = {'schema_version': 1, 'release': version,
              'description': 'Collected upstream/build sources and accompanying notices',
              'archive': prefix, 'stream_bytes': writer.total,
              'stream_sha256': writer.stream_hash.hexdigest(),
              'maximum_part_bytes': writer.limit, 'parts': writer.parts,
              'hardlinks_preserved': True,
              'stored_parts_hashes_verified': True,
              'stored_gzip_tar_integrity_verified': True,
              'tar_entries': entries, 'tar_hardlinks': hardlinks,
              'source_image_hashes': collection['image_hashes_unchanged'],
              'collection_warnings': collection['buildroot_warnings'],
              'complete_redistribution_review_claimed': False}
    manifest_name = prefix + '.manifest.json'
    (output / manifest_name).write_text(json.dumps(result, indent=2) + '\n')
    checksum_name = prefix + '.parts.sha256'
    (output / checksum_name).write_text(''.join(p['sha256'] + '  ' + p['name'] + '\n'
                                               for p in writer.parts))
    instructions = (notes + '\nReassemble and extract on Linux, from the directory containing all parts:\n\n'
                    'sha256sum -c ' + checksum_name + '\n'
                    'cat ' + prefix + '.part-[0-9][0-9][0-9] > ' + prefix + '\n'
                    'printf "' + writer.stream_hash.hexdigest() + '  ' + prefix + '\\n" | sha256sum -c -\n'
                    'tar -xzf ' + prefix + '\n\n'
                    'The numerical part order is significant. To extract without storing a duplicate\n'
                    'complete archive, verify the part checksums first, then use:\n\n'
                    'cat ' + prefix + '.part-[0-9][0-9][0-9] | tar -xz\n\n'
                    'Part sizes/checksums and complete-stream checksum are also recorded in\n' + manifest_name + '.\n')
    (output / ('aegis-' + version + '-SOURCE-MATERIALS-README.txt')).write_text(instructions)
    marker.unlink()
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
