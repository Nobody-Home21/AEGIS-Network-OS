#!/usr/bin/env python3
"""Bundle only nine already-compressed historical diagnostic media and their ledger."""
from pathlib import Path
import datetime
import gzip
import hashlib
import json
import os
import stat
import zipfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
LEDGER = BASE/'aegis-native06-fixtures/ARCHIVED-DIAGNOSTIC-MEDIA.json'
EXPECTED_LEDGER = 'c819cbfda81a72c61f6eddbc342ff73b5f6845728a6c8e06f4fc11e32dcf889f'
OUT = BASE/'aegis-historical-media-archive'
DOC = BASE/'aegis-work/aegis-network-os/docs/validation/m06-historical-services-media-archive'
ARCHIVE = OUT/'aegis-0.6-superseded-services-diagnostic-media.zip'

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def identify(path, size, digest):
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size!=size or sha(path)!=digest:
        raise RuntimeError('Historical input identity differs')
    after=path.lstat()
    if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_nlink)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_nlink):
        raise RuntimeError('Historical input changed during read')
    return {'path':str(path),'bytes':size,'sha256':digest,'device':before.st_dev,
            'inode':before.st_ino,'links':before.st_nlink,'mode':stat.S_IMODE(before.st_mode),
            'mtime_ns':before.st_mtime_ns}

if OUT.exists() or DOC.exists():
    raise RuntimeError('Fresh archive and evidence directories required')
if os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize <= 300_000_000:
    raise RuntimeError('Root required more than300MB free before archive preparation')
raw=LEDGER.read_bytes()
if hashlib.sha256(raw).hexdigest()!=EXPECTED_LEDGER:
    raise RuntimeError('Exact existing restoration ledger required')
ledger=json.loads(raw)
rows=ledger['records']
if len(rows)!=9 or ledger['unique_archive_bytes']!=257538046 or ledger['result']!='PASS':
    raise RuntimeError('Unexpected historical media ledger scope')
inputs=[]
for row in rows:
    path=Path(row['archive_path'])
    if path.parent!=Path('/tmp/aegis-archived-diagnostic-media') or path.name!=row['original_sha256']+'.iso.gz':
        raise RuntimeError('Historical gzip path differs from the exact ledger')
    rec=identify(path,row['archive_bytes'],row['archive_sha256'])
    rec.update(member='media/'+path.name,original_path=row['original_path'],
               original_bytes=row['original_bytes'],original_sha256=row['original_sha256'],
               original_mode=row['original_mode'])
    inputs.append(rec)
inputs.append({**identify(LEDGER,len(raw),EXPECTED_LEDGER),'member':'ARCHIVED-DIAGNOSTIC-MEDIA.json'})
OUT.mkdir(mode=0o700)
with zipfile.ZipFile(ARCHIVE,'x',compression=zipfile.ZIP_STORED,allowZip64=True) as z:
    for row in inputs:
        info=zipfile.ZipInfo(row['member'],date_time=(1980,1,1,0,0,0))
        info.create_system=3;info.external_attr=(stat.S_IFREG|row['mode'])<<16
        info.compress_type=zipfile.ZIP_STORED;info.file_size=row['bytes']
        with Path(row['path']).open('rb') as source, z.open(info,'w') as dest:
            while chunk:=source.read(1024*1024):dest.write(chunk)
os.chmod(ARCHIVE,0o600)
with ARCHIVE.open('rb') as f:os.fsync(f.fileno())
verified=[]
with zipfile.ZipFile(ARCHIVE,'r') as z:
    if z.namelist()!=[r['member'] for r in inputs]:
        raise RuntimeError('Archive membership differs')
    for row in inputs:
        info=z.getinfo(row['member'])
        if info.file_size!=row['bytes'] or ((info.external_attr>>16)&0o7777)!=row['mode']:
            raise RuntimeError('Archive member metadata differs')
        with z.open(row['member']) as f:
            actual=hashlib.file_digest(f,'sha256').hexdigest()
        if actual!=row['sha256']:raise RuntimeError('Archive member digest differs')
        item={'member':row['member'],'bytes':row['bytes'],'sha256':actual,'full_member_readback':True}
        if 'original_sha256' in row:
            count=0;h=hashlib.sha256()
            with z.open(row['member']) as compressed, gzip.GzipFile(fileobj=compressed,mode='rb') as f:
                while chunk:=f.read(1024*1024):
                    count+=len(chunk)
                    if count>row['original_bytes']:raise RuntimeError('Historical restored media exceeds its ledger bound')
                    h.update(chunk)
            if count!=row['original_bytes'] or h.hexdigest()!=row['original_sha256']:
                raise RuntimeError('Full original media readback differs')
            item.update(original_bytes=count,original_sha256=h.hexdigest(),full_original_iso_readback=True)
        verified.append(item)
for row in inputs:
    identify(Path(row['path']),row['bytes'],row['sha256'])
result={'schema_version':1,'recorded_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'result':'ARCHIVE_READBACK_PASS_NOT_YET_DURABLE',
        'scope':'Nine superseded services diagnostic media4–12; existing gzip payloads and exact restoration ledger only',
        'archive':{'path':str(ARCHIVE),'bytes':ARCHIVE.stat().st_size,'sha256':sha(ARCHIVE),'mode':0o600,
                   'format':'ZIP_STORED; gzip members remain byte-identical'},
        'inputs':inputs,'verified_members':verified,'input_bytes':sum(r['bytes'] for r in inputs),
        'restored_original_iso_bytes':sum(r.get('original_bytes',0) for r in inputs),
        'all_inputs_unchanged':True,'source_gzip_streams_removed':False,'library_save_completed':False,
        'next_step':'Root must save this exact archive, bind its durable identity/version, then separately authorize any source gzip reclamation',
        'protected':'Current source/Cargo cache/DOM artifacts/image10/SAN2/new wrappers unchanged; no guest, compiler, network or vendor code execution',
        'runner_sha256':sha(Path(__file__)),
        'workspace_available_after_bytes':os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize}
DOC.mkdir(parents=True)
(DOC/'ARCHIVE.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
(DOC/'runner-as-used.py').write_bytes(Path(__file__).read_bytes())
(DOC/'ARCHIVED-DIAGNOSTIC-MEDIA.json').write_bytes(raw)
print(json.dumps({'archive':result['archive'],'receipt':str(DOC/'ARCHIVE.json'),
                  'receipt_sha256':sha(DOC/'ARCHIVE.json'),'originals_retained':True,
                  'workspace_available_bytes':result['workspace_available_after_bytes']}))
