#!/usr/bin/env python3
"""Read-only selected-file/content audit. Output never includes matched values."""
import ast
import collections
import datetime
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import stat
import tarfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
PACKAGER = BASE / 'aegis-tools/package-work-checkpoint.py'
OUTPUT = Path('/tmp/aegis-checkpoint-selection-audit')
MAX_OBJECT = 128 * 1024 * 1024
MAX_EXPANDED = 2 * 1024 * 1024 * 1024
GEO_DIGEST = '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(stream.fileno())
        assert stat.S_ISREG(first.st_mode), str(path)
        data = stream.read(MAX_OBJECT + 1)
        last = os.fstat(stream.fileno())
    assert len(data) <= MAX_OBJECT, str(path)
    assert (first.st_ino, first.st_size, first.st_mtime_ns) == (last.st_ino, last.st_size, last.st_mtime_ns), str(path)
    return data, stat.S_IMODE(first.st_mode)


constants = {}
for node in ast.parse(PACKAGER.read_text()).body:
    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ('TREES', 'ROOT_FILES'):
        constants[node.targets[0].id] = ast.literal_eval(node.value)


def select():
    paths = {REPO / name for name in constants['ROOT_FILES'] if (REPO / name).exists()}
    paths.add(REPO / 'bin/aegis')
    for name in constants['TREES']:
        parent = REPO / name
        assert not parent.is_symlink()
        for directory, subdirs, files in os.walk(parent, followlinks=False):
            subdirs[:] = sorted(value for value in subdirs if value != '__pycache__')
            for child in subdirs:
                assert not (Path(directory) / child).is_symlink()
            paths.update(Path(directory) / name for name in files if not name.endswith(('.pyc', '.pyo')))
    return sorted(paths)


patterns = {
    'complete_private_pem': re.compile(rb'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\sA-Za-z0-9+/=]{80,}-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),
    'provider_token_shape': re.compile(rb'(?<![A-Za-z0-9])(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{20,})(?![A-Za-z0-9])'),
    'aws_access_id_shape': re.compile(rb'(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])'),
    'bearer_value_shape': re.compile(rb'(?i)\bBearer[ \t]+[A-Za-z0-9_./+=-]{20,}'),
    'credential_literal': re.compile(rb'(?i)["\'](?:api_key|api_token|access_token|refresh_token|password|private_key|client_secret|model_token|authorization|cookie|session_token)["\'][ \t]*:[ \t]*["\']([^"\'\r\n]{8,512})["\']'),
    'jwt_shape': re.compile(rb'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}'),
}
seen = {}
containers = []
occurrences = []
csv = []
geo_matches = []
special = []
expanded = 0
member_count = 0


def scan(name, data, depth=0):
    global expanded, member_count
    digest = sha(data)
    if digest == GEO_DIGEST:
        geo_matches.append({'path': name, 'bytes': len(data), 'sha256': digest})
    if name.endswith('.csv'):
        csv.append({'path': name, 'bytes': len(data), 'sha256': digest})
    if digest in seen:
        cached = seen[digest]
        if cached:
            occurrences.append({'path': name, 'bytes': len(data), 'sha256': digest, 'matches': cached, 'deduplicated': True})
        return
    matches = []
    for kind, pattern in patterns.items():
        values = list(pattern.finditer(data))
        if values:
            matches.append({'kind': kind, 'count': len(values), 'lines': [data.count(b'\n', 0, value.start()) + 1 for value in values][:20]})
    seen[digest] = matches
    if matches:
        occurrences.append({'path': name, 'bytes': len(data), 'sha256': digest, 'matches': matches})
    assert depth <= 4, name
    if name.endswith(('.tar.gz', '.tgz')):
        container = {'path': name, 'bytes': len(data), 'sha256': digest, 'kind': 'tar.gz', 'members': 0, 'expanded_regular_bytes': 0}
        containers.append(container)
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            for member in archive:
                container['members'] += 1
                member_count += 1
                if not member.isfile():
                    if not member.isdir():
                        special.append({'path': name + '!' + member.name, 'kind': 'nonregular_archive_member'})
                    continue
                assert member.size <= MAX_OBJECT, name
                payload = archive.extractfile(member).read(MAX_OBJECT + 1)
                assert len(payload) == member.size
                container['expanded_regular_bytes'] += len(payload)
                expanded += len(payload)
                assert expanded <= MAX_EXPANDED
                scan(name + '!' + member.name, payload, depth + 1)
    elif name.endswith('.xz'):
        with lzma.LZMAFile(io.BytesIO(data)) as stream:
            payload = stream.read(MAX_OBJECT + 1)
        assert len(payload) <= MAX_OBJECT, name
        expanded += len(payload)
        assert expanded <= MAX_EXPANDED
        containers.append({'path': name, 'bytes': len(data), 'sha256': digest, 'kind': 'xz', 'expanded_regular_bytes': len(payload)})
        scan(name + '!decoded', payload, depth + 1)


records = []
paths = select()
for path in paths:
    data, mode = read(path)
    name = path.relative_to(REPO).as_posix()
    records.append({'path': name, 'bytes': len(data), 'sha256': sha(data), 'mode': mode})
    scan(name, data)

drift = []
end_paths = select()
if end_paths != paths:
    drift.append({'kind': 'selection_changed', 'added': [str(p.relative_to(REPO)) for p in set(end_paths) - set(paths)], 'removed': [str(p.relative_to(REPO)) for p in set(paths) - set(end_paths)]})
for record in records:
    data, mode = read(REPO / record['path'])
    if sha(data) != record['sha256'] or mode != record['mode']:
        drift.append({'kind': 'content_or_mode_changed', 'path': record['path']})
manifest = {'captured_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'packager': {'path': str(PACKAGER), 'sha256': sha(PACKAGER.read_bytes())}, 'selection_constants': constants, 'files': records}
(OUTPUT / 'SELECTED-INPUTS.json').write_text(json.dumps(manifest, indent=2) + '\n')
result = {'schema_version': 1, 'result': 'SCANNED_REVIEW_REQUIRED', 'read_only': True, 'secrets_printed': False, 'selected_files': len(records), 'selected_bytes': sum(x['bytes'] for x in records), 'unique_contents_scanned': len(seen), 'archive_members': member_count, 'expanded_archive_bytes': expanded, 'limits': {'max_object_bytes': MAX_OBJECT, 'max_expanded_bytes': MAX_EXPANDED, 'max_depth': 4}, 'selection_or_content_drift': drift, 'containers': containers, 'nonregular_archive_members': special, 'candidate_occurrences': occurrences, 'csv_occurrences': csv, 'supplied_geo_full_content_matches': geo_matches, 'limitations': ['Pattern/structure audit is not a proof that arbitrary unknown secret formats cannot exist.', 'Candidate values are suppressed; deliberate test fixtures require separate source-use classification.']}
(OUTPUT / 'SCAN.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({k: result[k] for k in ('selected_files','selected_bytes','unique_contents_scanned','archive_members','expanded_archive_bytes','selection_or_content_drift','candidate_occurrences','csv_occurrences','supplied_geo_full_content_matches')},indent=2))
