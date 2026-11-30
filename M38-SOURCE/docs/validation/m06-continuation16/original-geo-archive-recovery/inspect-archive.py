#!/usr/bin/env python3
"""Read-only, bounded inspection of the nine archived diagnostic ISO files."""
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import zipfile

BASE = Path('/workspace/scratch/b970c68c70bb')
ARCHIVE = BASE / 'recovered/aegis-0.6-superseded-services-diagnostic-media.zip'
OUT = BASE / 'dataset-recovery19/inspection'
EXPECTED_SHA = '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'
EXPECTED_BYTES = 13_825_304
XORRISO = BASE / 'runtime/tools/usr/bin/xorriso'
ENV = dict(os.environ, LD_LIBRARY_PATH=str(BASE / 'runtime/tools/usr/lib/x86_64-linux-gnu'))


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def identity(path):
    st = path.stat()
    return {'bytes': st.st_size, 'sha256': sha(path), 'mode': oct(st.st_mode & 0o7777),
            'mtime_ns': st.st_mtime_ns}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def run(arguments, label):
    p = subprocess.run([str(XORRISO), *arguments], env=ENV, capture_output=True, text=True,
                       timeout=60, check=False)
    (OUT / (label + '.stdout.txt')).write_text(p.stdout)
    (OUT / (label + '.stderr.txt')).write_text(p.stderr)
    if p.returncode != 0:
        raise RuntimeError(f'{label}: xorriso exit {p.returncode}')
    return p.stdout


def main():
    OUT.mkdir(exist_ok=False)
    before = identity(ARCHIVE)
    report = {'schema_version': 1, 'scope': 'Known superseded diagnostic-media ZIP only; no execution or mounting',
              'started_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'target': {'bytes': EXPECTED_BYTES, 'sha256': EXPECTED_SHA},
              'archive': {'path': str(ARCHIVE), **before},
              'xorriso': {'path': str(XORRISO), **identity(XORRISO)},
              'records': [], 'matches': [], 'canonical_source_modified': False,
              'guest_started': False, 'original_payloads_modified': False}
    with zipfile.ZipFile(ARCHIVE) as z:
        manifest_bytes = z.read('ARCHIVED-DIAGNOSTIC-MEDIA.json')
        (OUT / 'ARCHIVED-DIAGNOSTIC-MEDIA.json').write_bytes(manifest_bytes)
        manifest = json.loads(manifest_bytes)
        expected_members = {'ARCHIVED-DIAGNOSTIC-MEDIA.json'}
        for index, record in enumerate(manifest['records'], 1):
            label = f'iso-{index:02}'
            member = 'media/' + Path(record['archive_path']).name
            expected_members.add(member)
            data = z.read(member)  # zipfile verifies the member CRC.
            compressed = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
            assert compressed['bytes'] == record['archive_bytes']
            assert compressed['sha256'] == record['archive_sha256']
            temporary_iso = OUT / 'working.iso'
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as src, temporary_iso.open('xb') as dst:
                shutil.copyfileobj(src, dst)
            del data
            iso_identity = identity(temporary_iso)
            assert iso_identity['bytes'] == record['original_bytes']
            assert iso_identity['sha256'] == record['original_sha256']
            listing = run(['-indev', str(temporary_iso), '-find', '/', '-exec', 'lsdl'], label + '-listing')
            entries = []
            for line in listing.splitlines():
                fields = shlex.split(line)
                assert len(fields) >= 9 and fields[0][0] in '-dl', line
                entry = {'mode': fields[0], 'bytes': int(fields[4]), 'path': fields[8]}
                if fields[0].startswith('l'):
                    assert fields[9] == '->'
                    entry['target'] = fields[10]
                entries.append(entry)
            write_json(OUT / (label + '-inventory.json'), entries)
            candidates = [e for e in entries if e['mode'].startswith('-') and
                          (e['path'].lower().endswith('.csv') or 'ip2location' in e['path'].lower()
                           or e['bytes'] == EXPECTED_BYTES)]
            examined = []
            for candidate_index, entry in enumerate(candidates, 1):
                destination = OUT / f'{label}-candidate-{candidate_index:02}'
                run(['-osirrox', 'on', '-indev', str(temporary_iso), '-extract', entry['path'], str(destination)],
                    f'{label}-candidate-{candidate_index:02}-extract')
                candidate = {**entry, 'extracted': str(destination), **identity(destination)}
                candidate['exact_match'] = candidate['bytes'] == EXPECTED_BYTES and candidate['sha256'] == EXPECTED_SHA
                examined.append(candidate)
                if candidate['exact_match']:
                    report['matches'].append({'iso': record['original_path'], **candidate})
                    parent = str(Path(entry['path']).parent)
                    for companion_index, companion in enumerate([e for e in entries if e['mode'].startswith('-') and
                            str(Path(e['path']).parent) in (parent, '/') and
                            any(k in Path(e['path']).name.lower() for k in ('license', 'readme', 'copyright'))], 1):
                        target = OUT / f'{label}-companion-{companion_index:02}'
                        run(['-osirrox', 'on', '-indev', str(temporary_iso), '-extract', companion['path'], str(target)],
                            f'{label}-companion-{companion_index:02}-extract')
            report['records'].append({'original_path': record['original_path'], 'archive_member': member,
                'compressed': compressed, 'verified_iso': iso_identity, 'listing_entries': len(entries),
                'ordinary_files': sum(e['mode'].startswith('-') for e in entries),
                'candidate_count': len(candidates), 'candidates': examined,
                'inventory': label + '-inventory.json', 'listing': label + '-listing.stdout.txt',
                'nested_archive_paths': [e['path'] for e in entries if e['mode'].startswith('-') and
                    e['path'].lower().endswith(('.zip', '.tar', '.tar.gz', '.tgz', '.squashfs', '.img', '.iso'))]})
            # The ISO is a verified disposable decompression, never original work.
            temporary_iso.unlink()
            write_json(OUT / 'RESULTS.partial.json', report)
            print(f'{label}: verified {iso_identity["sha256"]}, {len(entries)} entries, {len(candidates)} candidate(s)', flush=True)
        assert set(z.namelist()) == expected_members
    after = identity(ARCHIVE)
    assert after == before
    report.update({'archive_unchanged': True, 'result': 'EXACT_TARGET_FOUND' if report['matches'] else 'EXACT_TARGET_NOT_PRESENT_AS_A_LISTED_FILE',
        'completed_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'iso_count': len(report['records']),
        'limitation': 'Inventoried every ISO path and extracted CSV/ip2location/exact-size candidates; generic compressed documentation was not recursively expanded.'})
    write_json(OUT / 'RESULTS.json', report)
    print(json.dumps({'result': report['result'], 'iso_count': report['iso_count'], 'matches': len(report['matches']),
                      'result_sha256': sha(OUT / 'RESULTS.json')}), flush=True)


if __name__ == '__main__':
    main()
