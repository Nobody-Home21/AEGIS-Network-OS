#!/usr/bin/env python3
"""Remove only three root-authorized local aliases after exact durable readback."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import stat

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
WORK = BASE / 'aegis-restoration-checks/candidate3-20261125'
DOC = BASE / 'aegis-work/aegis-network-os/docs/validation/m06-candidate3-durable-reclamation'
OLD = [BASE / 'aegis-deliverables/aegis-0.6-candidate3-unqualified.iso',
       BASE / 'aegis-engineering06-candidate3/aegis-validation-x86_64-bios.iso']
READBACK = WORK / 'materialized/aegis-0.6-candidate3-unqualified.iso'
SHA = 'f9b4e518280f001218f1ede9e2667f842582b263e8348864f781f6bf012dbc57'
SIZE = 107319296
LIBRARY = 'libfile_33b0abd201308191bc4cb7f343da53cd'
FILE = 'file_000000008a1081f68900db311703ff8a'

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def record(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_size != SIZE or sha(path) != SHA:
        raise RuntimeError('Exact ordinary candidate3 file required')
    return {'path':str(path), 'bytes':s.st_size, 'sha256':SHA,
            'device':s.st_dev, 'inode':s.st_ino, 'links':s.st_nlink,
            'mode':stat.S_IMODE(s.st_mode), 'mtime_ns':s.st_mtime_ns}

def write_new(path, value):
    raw = json.dumps(value, indent=2, sort_keys=True).encode() + b'\n'
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

if DOC.exists():
    raise RuntimeError('Fresh immutable reclamation evidence required')
result = json.loads((WORK / 'download-result.json').read_bytes())
if result.get('files') != [str(READBACK)] or result.get('partial') or result.get('warnings') or result.get('uninstalled'):
    raise RuntimeError('Complete exact Library materialization required')
request = json.loads((WORK / 'download-request.json').read_bytes())
items = request['result']['items']
if len(items) != 1 or request['selection'] != '000':
    raise RuntimeError('Exactly one selected Library item required')
item = items[0]
if item['file_id'] != FILE or item['library_file_id'] != LIBRARY or item['name'] != READBACK.name or item['size_bytes'] != SIZE:
    raise RuntimeError('Library content identity differs')
if os.getxattr(READBACK, 'user.library-file-id').decode() != LIBRARY or os.getxattr(READBACK, 'user.library-file-version').decode() != '0':
    raise RuntimeError('Materialized Library identity/version differs')
rows = [record(p) for p in OLD + [READBACK]]
if (rows[0]['device'], rows[0]['inode']) != (rows[1]['device'], rows[1]['inode']) or rows[0]['links'] != 2 or rows[1]['links'] != 2:
    raise RuntimeError('Exactly two historical hardlink aliases required')
if rows[2]['links'] != 1 or (rows[2]['device'], rows[2]['inode']) == (rows[0]['device'], rows[0]['inode']):
    raise RuntimeError('Independent single-link remote readback required')
keys = {(r['device'], r['inode']) for r in rows}
matched = []; unreadable = []; processes = descriptors = 0
for proc in Path('/proc').iterdir():
    if not proc.name.isdigit(): continue
    processes += 1
    try: files = list((proc / 'fd').iterdir())
    except (FileNotFoundError, ProcessLookupError): continue
    except PermissionError:
        unreadable.append(int(proc.name)); continue
    for fd in files:
        try: s = fd.stat()
        except (FileNotFoundError, ProcessLookupError): continue
        except PermissionError:
            unreadable.append(int(proc.name)); continue
        descriptors += 1
        if (s.st_dev, s.st_ino) in keys:
            matched.append({'pid':int(proc.name), 'fd':fd.name})
if matched or unreadable:
    raise RuntimeError('Active or uncertain open-file reference; no reclamation performed')
free_before = os.statvfs(BASE).f_bavail * os.statvfs(BASE).f_frsize
DOC.mkdir(parents=True)
receipt = {'schema_version':1, 'recorded_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'status':'VERIFIED_BEFORE_LOCAL_RECLAMATION',
    'scope':'Historical unqualified candidate3 only; no image10, SAN2, active cache or current source/test artifact is removed',
    'root_authorization':'Exact remote readback, then only the two obsolete candidate3 aliases and temporary verification copy',
    'agent_reference_confirmations':{'qualification_review':'No active/planned reference; image11 foundation is image10',
                                     'proxy_tls_review':'No current task, guest or Cargo reference to candidate3'},
    'library_file_id':LIBRARY, 'file_id':FILE, 'library_version':0,
    'library_filename':READBACK.name, 'sha256':SHA, 'bytes':SIZE,
    'remote_full_byte_readback_verified':True, 'materialized_xattrs_verified':True,
    'local_paths_before_removal':rows,
    'no_open_reference_observation':{'visible_processes':processes, 'descriptors_examined':descriptors,
                                   'matching_descriptors':matched,'unreadable_pids':unreadable},
    'restoration':'Materialize the pinned file_id with its exact filename and Library ID into a fresh directory. Require this byte length and SHA before reuse; restore historical mode0644 if required. Do not interpret candidate3 as a qualified current image.',
    'historical_outcomes_unchanged':True, 'current_image_qualification_changed':False,
    'request_sha256':sha(WORK/'download-request.json'), 'download_result_sha256':sha(WORK/'download-result.json'),
    'runner_sha256':sha(Path(__file__)), 'workspace_available_before_bytes':free_before}
write_new(DOC/'PREDELETE.json', receipt)
for row in rows:
    p = Path(row['path']); s = p.lstat()
    if not stat.S_ISREG(s.st_mode) or (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns) != (row['device'],row['inode'],row['bytes'],row['mtime_ns']):
        raise RuntimeError('Local identity changed before unlink')
    p.unlink()
    fd = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
if any(p.exists() or p.is_symlink() for p in OLD+[READBACK]):
    raise RuntimeError('An authorized alias remains')
receipt.update(status='RECLAIMED_AFTER_VERIFIED_DURABLE_READBACK',
               predelete_receipt_sha256=sha(DOC/'PREDELETE.json'),
               removed_paths=[r['path'] for r in rows], unique_historical_payload_bytes_reclaimed=SIZE,
               temporary_readback_bytes_reclaimed=SIZE,
               workspace_available_after_bytes=os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize,
               no_unique_source_or_evidence_removed=True)
write_new(DOC/'RESTORATION.json', receipt)
(DOC/'runner-as-used.py').write_bytes(Path(__file__).read_bytes())
for source,name in [(WORK/'download-request.json','LIBRARY-SELECTION.json'),(WORK/'download-result.json','MATERIALIZATION.json')]:
    (DOC/name).write_bytes(source.read_bytes())
print(json.dumps({'receipt':str(DOC/'RESTORATION.json'), 'sha256':sha(DOC/'RESTORATION.json'),
                  'historical_bytes_reclaimed':SIZE, 'temporary_bytes_reclaimed':SIZE,
                  'workspace_available_bytes':receipt['workspace_available_after_bytes']}))
