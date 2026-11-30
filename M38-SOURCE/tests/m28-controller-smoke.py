"""Check M28 offload API behavior through an authenticated, compiled lab controller."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.error

spec=importlib.util.spec_from_file_location('m25_lab',Path(__file__).with_name('m25-controller-smoke.py'))
helpers=importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)
binary=Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory() as temp:
    state=Path(temp)/'state'
    subprocess.run([binary,'init','--state-dir',state],check=True,stdout=subprocess.DEVNULL)
    with helpers.lab(binary,state) as api:
        mac='02:00:00:00:00:01'
        info=api('network/offloads/inspect',{'interface_id':mac})
        assert info['available'] is False and info['features']==[]
        for path,body in [('inspect',{'interface_id':'eth0'}),('apply',dict(interface_id=mac,feature='rx-checksum',enabled=True,expected_view='stale'))]:
            try: api('network/offloads/'+path,body)
            except urllib.error.HTTPError as exc: assert exc.code in (400,409,422),exc.code
            else: raise AssertionError('Lab accepted a NIC change or invalid identity')
print('M28 lab API exposes hardware availability and rejects writes and invalid port identities.')
