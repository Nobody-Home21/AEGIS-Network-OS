#!/usr/bin/env python3
"""Reclaim only the root-authorized durable historical archive and nine exact streams."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import stat

BASE=Path('/workspace/scratch/3f2eeb6a9ba3')
DOC=BASE/'aegis-work/aegis-network-os/docs/validation/m06-historical-services-media-archive'
ARCHIVE=BASE/'aegis-historical-media-archive/aegis-0.6-superseded-services-diagnostic-media.zip'
UPLOAD=ARCHIVE.parent/'library-upload-receipt.json'
LIB='libfile_5b94f89455ac8191bb239e9eaa68b278'
FILE='file_00000000fa2481f59b0fe048df3f07e7'
SHA='1a2d157b53cceb58f191beeb3a00d1d4a38ac9ed10bc31d5709523ca8504e8f7'

def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def write_new(path,value):
    raw=json.dumps(value,indent=2,sort_keys=True).encode()+b'\n'
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

if (DOC/'DURABLE-RESTORATION.json').exists() or (DOC/'DURABLE-PREDELETE.json').exists():
    raise RuntimeError('Fresh durable reclamation receipt required')
if sha(DOC/'ARCHIVE.json')!='f4a5ecd310bda3f9d13c0e601e813a913e0755cb24463d29227fdc3bee985146':
    raise RuntimeError('Archive preparation evidence changed')
prepared=json.loads((DOC/'ARCHIVE.json').read_bytes())
upload=json.loads(UPLOAD.read_bytes())
results=upload.get('results')
if not isinstance(results,list) or len(results)!=1:raise RuntimeError('Exactly one saved artifact receipt required')
saved=results[0]
for k,v in {'status':'succeeded','local_path':str(ARCHIVE),'library_file_id':LIB,'file_id':FILE,'file_name':ARCHIVE.name,'current_version_number':0}.items():
    if saved.get(k)!=v:raise RuntimeError('Saved Library identity differs')
if os.getxattr(ARCHIVE,'user.library-file-id').decode()!=LIB or os.getxattr(ARCHIVE,'user.library-file-version').decode()!='0':
    raise RuntimeError('Saved local identity/version differs')
inputs=[r for r in prepared['inputs'] if 'original_sha256' in r]
if len(inputs)!=9 or sum(r['bytes'] for r in inputs)!=257538046:raise RuntimeError('Nine exact historical gzip streams required')
rows=[]
for row in inputs+[{'path':str(ARCHIVE),'bytes':257547827,'sha256':SHA}]:
    p=Path(row['path']);s=p.lstat()
    if p!=ARCHIVE and (p.parent!=Path('/tmp/aegis-archived-diagnostic-media') or p.name!=row['original_sha256']+'.iso.gz'):
        raise RuntimeError('Unauthorized gzip location')
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size!=row['bytes'] or sha(p)!=row['sha256']:
        raise RuntimeError('Local ordinary single-link payload identity differs')
    if 'device' in row and (s.st_dev,s.st_ino,s.st_mtime_ns)!=(row['device'],row['inode'],row['mtime_ns']):
        raise RuntimeError('Historical stream changed since full archive readback')
    rows.append({**row,'device':s.st_dev,'inode':s.st_ino,'links':s.st_nlink,
                 'mode':stat.S_IMODE(s.st_mode),'mtime_ns':s.st_mtime_ns})
keys={(r['device'],r['inode']) for r in rows}
matches=[];unreadable=[];processes=descriptors=0
for proc in Path('/proc').iterdir():
    if not proc.name.isdigit():continue
    processes+=1
    try:files=list((proc/'fd').iterdir())
    except (FileNotFoundError,ProcessLookupError):continue
    except PermissionError:unreadable.append(int(proc.name));continue
    for fd in files:
        try:s=fd.stat()
        except (FileNotFoundError,ProcessLookupError):continue
        except PermissionError:unreadable.append(int(proc.name));continue
        descriptors+=1
        if (s.st_dev,s.st_ino) in keys:matches.append({'pid':int(proc.name),'fd':fd.name})
if matches or unreadable:raise RuntimeError('Active or uncertain open-file reference; no deletion')
receipt={'schema_version':1,'recorded_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
         'status':'SAVED_VERIFIED_BEFORE_LOCAL_RECLAMATION',
         'scope':'Nine superseded services diagnostic media4–12 and their redundant saved ZIP only; no other ISO or current source/native input',
         'library_file_id':LIB,'file_id':FILE,'library_version':0,'filename':ARCHIVE.name,
         'archive_bytes':257547827,'archive_sha256':SHA,'saved_operation_status':'succeeded',
         'library_xattrs_verified':True,'saved_receipt_sha256':sha(UPLOAD),
         'full_archive_and_original_iso_readback_receipt_sha256':sha(DOC/'ARCHIVE.json'),
         'fresh_remote_archive_materialization_performed':False,
         'local_paths_before_removal':rows,
         'open_reference_check':{'visible_processes':processes,'descriptors_examined':descriptors,'matches':matches,'unreadable_pids':unreadable},
         'authorization':'Root explicitly authorized after durable save; other source/guest owners confirmed no old-media use',
         'preserved':['ARCHIVED-DIAGNOSTIC-MEDIA.json','all original manifests','all logs and historical result/source receipts','every other ISO','image10','SAN2','active Cargo source10 run3','new wrappers'],
         'restore':'Materialize the exact Library file_id/name/Library ID into a fresh directory; require archive length and SHA. Read the10 named ordinary ZIP members and require each compressed digest from ARCHIVE.json/the embedded ledger. Restore an original ISO only into a new ordinary file by gzip decompression, requiring original byte length/SHA before applying original mode. Never overwrite an active path.',
         'no_historical_or_current_qualification_counts_changed':True,
         'runner_sha256':sha(Path(__file__))}
write_new(DOC/'DURABLE-PREDELETE.json',receipt)
(DOC/'LIBRARY-UPLOAD-RECEIPT.json').write_bytes(UPLOAD.read_bytes())
for row in rows:
    p=Path(row['path']);s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)!=(row['device'],row['inode'],row['bytes'],row['mtime_ns']):
        raise RuntimeError('Local payload changed before unlink')
    p.unlink()
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
if any(Path(r['path']).exists() or Path(r['path']).is_symlink() for r in rows):raise RuntimeError('Authorized alias remains')
receipt.update(status='DURABLE_ARCHIVE_LOCAL_REDUNDANCY_RECLAIMED',
               predelete_receipt_sha256=sha(DOC/'DURABLE-PREDELETE.json'),
               removed_paths=[r['path'] for r in rows],tmp_bytes_reclaimed=257538046,
               workspace_archive_bytes_reclaimed=257547827,
               workspace_available_after_bytes=os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize,
               tmp_available_after_bytes=os.statvfs('/tmp').f_bavail*os.statvfs('/tmp').f_frsize)
write_new(DOC/'DURABLE-RESTORATION.json',receipt)
(DOC/'reclaim-runner-as-used.py').write_bytes(Path(__file__).read_bytes())
print(json.dumps({'receipt':str(DOC/'DURABLE-RESTORATION.json'),'sha256':sha(DOC/'DURABLE-RESTORATION.json'),
                  'tmp_reclaimed':257538046,'workspace_archive_reclaimed':257547827,
                  'workspace_free':receipt['workspace_available_after_bytes'],'tmp_free':receipt['tmp_available_after_bytes']}))
