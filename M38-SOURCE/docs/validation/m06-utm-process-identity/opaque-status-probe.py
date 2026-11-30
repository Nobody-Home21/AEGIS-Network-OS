from pathlib import Path
import ctypes,json,os
libc=ctypes.CDLL(None,use_errno=True)
old=Path('/proc/self/comm').read_bytes().rstrip(b'\n')
assert libc.prctl(15,ctypes.c_char_p(b'aegis-opaque-\xff'),0,0,0)==0
try:
 status=Path('/proc/self/status').read_bytes()
 try:status.decode();decodes=True
 except UnicodeDecodeError:decodes=False
 r={'scope':'own short-lived diagnostic process only','native_status_name_hex':status.splitlines()[0].hex(),'whole_status_utf8':decodes,'uid_line':[x.decode() for x in status.splitlines() if x.startswith(b'Uid:')][0]}
 Path('/tmp/aegis-utm-proc-identity-probe/OPAQUE-STATUS.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r,indent=2))
finally:assert libc.prctl(15,ctypes.c_char_p(old),0,0,0)==0
