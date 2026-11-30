#!/usr/bin/env python3
"""Exercise the shipped default VGA boot, authenticated login and automatic web UI.

QEMU has no serial device. QMP supplies virtual keyboard events and a real VGA
framebuffer capture. Only the VGA text aperture is read to transcribe console
output without OCR mistakes. The initial credential is the requested admin/aegis.
Credentials and screenshots stay in a temporary private directory and are not
included in the public result log. After console authentication, separate
read-only diagnostic media supplies fixture tools and test scripts. It never
replaces product executables. A host-loopback-forwarded endpoint returns logs.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def sanitized(value, private_values=()):
    for secret in private_values:
        if secret:
            value=value.replace(secret, '[REDACTED CONSOLE CREDENTIAL]')
    value=re.sub(r'(?i)("(?:password|current_password|new_password|api_key|token|credential)"\s*:\s*")[^"\r\n]*(")',
                 r'\1[REDACTED CONSOLE CREDENTIAL]\2', value)
    value=re.sub(r'(?i)(authorization\s*:\s*bearer\s+)[^\s"\r\n]+',
                 r'\1[REDACTED CONSOLE CREDENTIAL]', value)
    return re.sub(r'(?i)\b[0-9a-f]{16,64}\b', '[REDACTED CONSOLE CREDENTIAL]', value)


def diagnostic_frame(screen, frame):
    """Decode only a bounded framed console payload, including VGA ring wrap."""
    if not re.fullmatch(r'[0-9a-f]{8}', frame):
        raise ValueError('Invalid diagnostic frame identity')
    begin, end = 'AEGIS_DIAG_BEGIN_'+frame, 'AEGIS_DIAG_END_'+frame
    start=screen.find(begin)
    if start<0:
        return None
    # A visible window can straddle the end of the VGA text aperture. The
    # nonce avoids accepting an old screen's unrelated progress.
    window=(screen+screen)[start+len(begin):start+len(begin)+2048]
    stop=window.find(end)
    if stop<0:
        return None
    encoded=''.join(window[:stop].split())
    if len(encoded)>1024:
        raise ValueError('Oversized diagnostic console payload')
    return base64.b64decode(encoded, validate=True)


class Qmp:
    def __init__(self, port, process):
        deadline = time.monotonic() + 30
        while True:
            try:
                self.socket = socket.create_connection(('127.0.0.1', port), timeout=3)
                break
            except OSError:
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('QEMU QMP did not become available')
                time.sleep(.05)
        self.file = self.socket.makefile('rwb', buffering=0)
        # Host scheduling under TCG and source compilation may delay the QMP
        # greeting. This is a test transport limit, not appliance health policy.
        self.socket.settimeout(30)
        self.greeting = json.loads(self.file.readline())
        self.call('qmp_capabilities')

    def call(self, execute, arguments=None):
        self.file.write((json.dumps({'execute': execute, 'arguments': arguments or {}})+'\n').encode())
        while True:
            raw = self.file.readline()
            if not raw:
                raise RuntimeError('QMP closed unexpectedly')
            reply = json.loads(raw)
            if 'error' in reply:
                raise RuntimeError('QMP failed: '+str(reply['error']))
            if 'return' in reply:
                return reply['return']

    def close(self):
        self.file.close()
        self.socket.close()


KEYS = {
    ' ': ('spc', False), '\n': ('ret', False), '\t': ('tab', False),
    '-': ('minus', False), '_': ('minus', True), '=': ('equal', False), '+': ('equal', True),
    '[': ('bracket_left', False), '{': ('bracket_left', True),
    ']': ('bracket_right', False), '}': ('bracket_right', True),
    ';': ('semicolon', False), ':': ('semicolon', True),
    "'": ('apostrophe', False), '"': ('apostrophe', True),
    ',': ('comma', False), '<': ('comma', True), '.': ('dot', False), '>': ('dot', True),
    '/': ('slash', False), '?': ('slash', True), '\\': ('backslash', False), '|': ('backslash', True),
    '`': ('grave_accent', False), '~': ('grave_accent', True),
    '!': ('1', True), '@': ('2', True), '#': ('3', True), '$': ('4', True),
    '%': ('5', True), '^': ('6', True), '&': ('7', True), '*': ('8', True),
    '(': ('9', True), ')': ('0', True),
}


class Vga:
    def __init__(self, qmp, directory):
        self.qmp = qmp
        self.directory = directory

    def text(self):
        target = self.directory/'vga-text.bin'
        # Standard VGA character/attribute cells only, not general guest RAM.
        self.qmp.call('pmemsave', {'val': 0xb8000, 'size': 32768, 'filename': str(target)})
        return target.read_bytes()[::2].decode('cp437')

    def visible_ocr(self):
        target = self.directory/'screen.ppm'
        self.qmp.call('screendump', {'filename': str(target)})
        if not shutil.which('tesseract'):
            raise RuntimeError('VGA pixel verification needs host tesseract')
        # Enlarging only the captured console improves recognition of VGA glyphs.
        from PIL import Image
        with Image.open(target) as img:
            img.resize((img.width*2, img.height*2), Image.Resampling.NEAREST).save(self.directory/'screen.png')
        return subprocess.check_output(['tesseract', str(self.directory/'screen.png'), 'stdout', '--psm', '6'],
                                       stderr=subprocess.DEVNULL, text=True)

    def wait(self, predicate, message, timeout=30, visible=False):
        until = time.monotonic()+timeout
        while time.monotonic()<until:
            current = self.visible_ocr() if visible else self.text()
            value = predicate(current)
            if value:
                return value
            time.sleep(.3)
        raise RuntimeError('Timed out: '+message)

    def type(self, value):
        # Virtual-clock key-release timers can lag under concurrent TCG jobs.
        # Explicit ordered make/break events avoid accidental key repetition.
        for character in value:
            if character.isascii() and character.isalnum():
                code, shift = character.lower(), character.isupper()
            else:
                code, shift = KEYS[character]
            keys = (['shift'] if shift else []) + [code]
            events = [{'type':'key','data':{'down':True,'key':{'type':'qcode','data':key}}}
                      for key in keys]
            events += [{'type':'key','data':{'down':False,'key':{'type':'qcode','data':key}}}
                       for key in reversed(keys)]
            self.qmp.call('input-send-event', {'events':events})
            time.sleep(.04)


class GuestHttps:
    def __init__(self, host_port, address='192.168.77.10'):
        self.port = host_port
        self.address = address
        self.certificate = None
        self.context = None

    def establish_trust(self):
        # This is a dedicated self-signed test VM. Capture its public certificate,
        # then require that exact trust anchor and the configured LAN IP SAN.
        initial = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        initial.check_hostname = False
        initial.verify_mode = ssl.CERT_NONE
        with socket.create_connection(('127.0.0.1',self.port),timeout=10) as raw:
            with initial.wrap_socket(raw, server_hostname=self.address) as tls:
                self.certificate = tls.getpeercert(binary_form=True)
        self.context=ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(self.certificate))

    def get(self, path, token=None):
        return self.request(path, token=token)

    def request(self, path, method='GET', body=None, token=None):
        if self.context is None:
            self.establish_trust()
        raw=socket.create_connection(('127.0.0.1',self.port),timeout=3)
        # Password hashing and guest scheduling under CPU-emulated QEMU can
        # exceed a three-second socket read under concurrent qualification.
        # This is a bounded test transport allowance, not appliance health or
        # provider-deadline policy. Application errors still fail their gates.
        raw.settimeout(20)
        tls=self.context.wrap_socket(raw,server_hostname=self.address)
        try:
            headers=f'Host: {self.address}:8443\r\nConnection: close\r\n'
            if token: headers+='Authorization: Bearer '+token+'\r\n'
            payload=json.dumps(body).encode() if body is not None else b''
            if body is not None:
                headers+=f'Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n'
            tls.sendall((method+' '+path+' HTTP/1.1\r\n'+headers+'\r\n').encode()+payload)
            response=http.client.HTTPResponse(tls);response.begin()
            return response.status,response.read()
        finally:
            tls.close()


def http_get(port, path):
    connection=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
    try:
        connection.request('GET',path)
        response=connection.getresponse()
        return response.status,response.read()
    finally:
        connection.close()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--tool-root',type=Path,required=True)
    parser.add_argument('--image-dir',type=Path,required=True)
    parser.add_argument('--iso',type=Path,help='Explicit engineering or source-built ISO; image-dir receives reports')
    parser.add_argument('--control-probe',type=Path,help='Compiled guest-only control-probe.rs executable')
    parser.add_argument('--mode',choices=['console','normal','selftest'],default='normal')
    args=parser.parse_args()
    if args.mode=='selftest' and not args.control_probe:
        parser.error('--mode selftest requires --control-probe built from control-probe.rs')
    tools=args.tool_root.resolve();images=args.image_dir.resolve()
    images.mkdir(parents=True,exist_ok=True)
    iso=args.iso.resolve() if args.iso else images/'aegis-validation-x86_64-bios.iso'
    if not iso.is_file():
        parser.error('Input ISO does not exist')
    initial_iso_sha256=hashlib.file_digest(iso.open('rb'),'sha256').hexdigest()
    initial_harness_sha256=hashlib.file_digest(Path(__file__).resolve().open('rb'),'sha256').hexdigest()
    qmp_port,https_port,diagnostic_port=free_port(),free_port(),free_port()
    checks=[]
    def check(ok,name):
        if not ok:raise RuntimeError(name)
        checks.append({'test':name,'result':'PASS'})
        print('VGA PASS '+str(len(checks))+': '+name, flush=True)
    report_path=images/('vga-'+args.mode+'-results.json')
    log_path=images/('vga-'+args.mode+'.log')
    with tempfile.TemporaryDirectory(prefix='aegis-vga-') as temporary:
        temporary=Path(temporary)
        fixtures=temporary/'fixtures';fixtures.mkdir()
        fixture_sources={
            'console-check':Path(__file__).with_name('console-check.sh'),
            'detection-check':Path(__file__).with_name('detection-selftest.sh'),
            'guest-selftest':Path(__file__).with_name('selftest.sh'),
            'worker-selftest':Path(__file__).with_name('worker-selftest.sh'),
            'diagnostic-console':Path(__file__).with_name('diagnostic-console.sh'),
            # BusyBox dispatches on argv[0]; its basename must stay "busybox".
            # /run/verify is never added to PATH, so product applets stay active.
            'busybox':tools/'usr/bin/busybox',
        }
        if args.control_probe:
            if args.control_probe.stat().st_size>1024*1024:
                raise RuntimeError('Guest boundary probe exceeds 1 MiB')
            fixture_sources['control-probe']=args.control_probe
        fixture_hashes={}
        for name,source in fixture_sources.items():
            shutil.copyfile(source,fixtures/name)
            (fixtures/name).chmod(0o755)
            fixture_hashes[name]=hashlib.file_digest((fixtures/name).open('rb'),'sha256').hexdigest()
        diagnostic_iso=temporary/'diagnostics.iso'
        tool_env=dict(os.environ,LD_LIBRARY_PATH=str(tools/'usr/lib/x86_64-linux-gnu'))
        subprocess.run([str(tools/'usr/bin/xorriso'),'-as','mkisofs','-quiet','-R',
                        '-V','AEGIS_DIAGNOSTIC','-o',str(diagnostic_iso),str(fixtures)],
                       env=tool_env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        command=[str(tools/'usr/bin/qemu-system-x86_64'),'-L',str(tools/'usr/share/qemu'),
                 '-bios',str(tools/'usr/share/seabios/bios-256k.bin'),'-machine','pc','-cpu','max',
                 '-accel','tcg','-m','768','-smp','2','-vga','none',
                 '-device','VGA,romfile='+str(tools/'usr/share/seabios/vgabios-stdvga.bin'),
                 '-display','none','-serial','none','-monitor','none',
                 '-qmp',f'tcp:127.0.0.1:{qmp_port},server=on,wait=off',
                 '-no-reboot','-no-shutdown','-boot','d','-cdrom',str(iso),
                 '-drive',f'file={diagnostic_iso},format=raw,media=cdrom,readonly=on,index=3',
                 '-netdev','user,id=wan,restrict=on',
                 '-device','virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                 '-netdev',f'user,id=lan,restrict=on,net=192.168.77.0/24,host=192.168.77.254,dhcpstart=192.168.77.10,hostfwd=tcp:127.0.0.1:{https_port}-192.168.77.10:8443,hostfwd=tcp:127.0.0.1:{diagnostic_port}-192.168.77.10:18081',
                 '-device','virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02']
        stderr=(temporary/'qemu.stderr').open('wb')
        process=subprocess.Popen(command,env=dict(os.environ,LD_LIBRARY_PATH=str(tools/'usr/lib/x86_64-linux-gnu')),
                                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=stderr)
        qmp=None;failure=None;guest_log='';observed_screen='';kernel_count=None;normal_count=None;detection_count=None
        private_values=[]; diagnostic_console_ready=False; diagnostic_progress=[]; diagnostic_recovery=None
        def console_observe(mode, page=None, timeout=5):
            frame=secrets.token_hex(4)
            old_timeout=qmp.socket.gettimeout()
            qmp.socket.settimeout(timeout)
            try:
                vga.type('rv '+mode+' '+frame+(' '+str(page) if page is not None else '')+'\n')
                until=time.monotonic()+timeout
                while time.monotonic()<until:
                    payload=diagnostic_frame(vga.text(),frame)
                    if payload is not None:return payload
                    time.sleep(.1)
                raise RuntimeError('Bounded console diagnostic did not complete')
            finally:
                qmp.socket.settimeout(old_timeout)

        def recover_inner_log():
            nonlocal guest_log
            recovery={'method':'authenticated_console_framed_base64','max_tail_bytes':4096,
                      'complete':False,'process_command_names':None}
            deadline=time.monotonic()+45
            old_timeout=qmp.socket.gettimeout()
            qmp.socket.settimeout(5)
            try:
                metadata=json.loads(console_observe('capture'))
                if (type(metadata.get('tail_bytes')) is not int or not 0<=metadata['tail_bytes']<=4096
                        or type(metadata.get('pages')) is not int or not 0<=metadata['pages']<=6
                        or type(metadata.get('log_bytes')) is not int or metadata['log_bytes']<metadata['tail_bytes']
                        or not re.fullmatch(r'[0-9a-f]{64}',str(metadata.get('tail_sha256','')))):
                    raise RuntimeError('Invalid bounded guest log snapshot metadata')
                raw=b''
                for page in range(1,metadata['pages']+1):
                    if time.monotonic()>deadline:raise RuntimeError('Guest log recovery deadline exceeded')
                    raw+=console_observe('page',page)
                if len(raw)!=metadata['tail_bytes'] or hashlib.sha256(raw).hexdigest()!=metadata['tail_sha256']:
                    raise RuntimeError('Recovered guest log tail failed byte count or SHA-256 verification')
                guest_log=raw.decode(errors='replace')
                recovery.update(metadata,complete=True)
                if time.monotonic()<deadline:
                    recovery['process_command_names']=sanitized(console_observe('processes').decode(errors='replace'),private_values)
            except Exception as error:
                recovery['error']=sanitized(str(error),private_values)
            finally:
                qmp.socket.settimeout(old_timeout)
            return recovery
        try:
            qmp=Qmp(qmp_port,process);vga=Vga(qmp,temporary)
            # Intentionally send no key at all during ordinary default boot.
            vga.wait(lambda t:bool(re.search(r'login\s*:',t,re.I)) and 'Initial password: aegis' in t,
                     'automatic VGA login and default credential banner',timeout=120)
            observed_screen=vga.visible_ocr()
            check(bool(re.search(r'login\s*:',observed_screen,re.I)),'Default untouched ISO boot visibly reaches the VGA login prompt')
            check(bool(re.search(r'Console and web user:\s*admin',observed_screen,re.I)),
                  'VGA framebuffer visibly identifies the shared admin account')
            check('Initial password: aegis' in vga.text(),'Requested default password is available without a setup interaction')
            check(not re.search(r'boot:\s*$',observed_screen,re.M),'No serial or boot-menu selection is required')
            check('https://192.168.77.10:8443' in vga.text(),
                  'Console banner reports the DHCP-provided LAN management address')
            web=GuestHttps(https_port)
            until=time.monotonic()+20
            while True:
                try:status,body=web.get('/healthz');break
                except (OSError,ssl.SSLError):
                    if time.monotonic()>until:raise
                    time.sleep(.25)
            check(status==200 and json.loads(body)['service']=='aegis','HTTPS management starts before console login or interface enrollment')
            # Inspect the certificate actually served by this default boot.
            # Python's TLS verifier alone permits CA certificates as leaves;
            # strict Rust/webpki clients require an end-entity certificate.
            from cryptography import x509
            from cryptography.x509.oid import ExtendedKeyUsageOID
            certificate=x509.load_der_x509_certificate(web.certificate)
            basic=certificate.extensions.get_extension_for_class(x509.BasicConstraints)
            usage=certificate.extensions.get_extension_for_class(x509.KeyUsage)
            extended=certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
            check(basic.critical and not basic.value.ca,'Served bootstrap certificate is an explicit non-CA end entity')
            check(ExtendedKeyUsageOID.SERVER_AUTH in extended.value,'Served bootstrap certificate explicitly permits TLS server authentication')
            check(usage.critical and usage.value.digital_signature and usage.value.key_encipherment
                  and not usage.value.key_cert_sign,'Bootstrap key usage permits TLS without certificate-signing authority')
            status,body=web.get('/')
            check(status==200 and b'AEGIS NETWORK OS' in body,'Embedded web UI is available by default')
            status,_=web.get('/api/status')
            check(status==401,'Unauthenticated management API remains protected')
            check('AEGIS_TOKEN=' not in observed_screen and 'Web administrator token:' not in observed_screen
                  and not re.search(r'\b[0-9a-f]{64}\b', vga.text()),
                  'Administrator bearer token is not disclosed before console authentication')
            status,body=web.request('/api/auth/login','POST',{'username':'admin','password':'aegis'})
            check(status==200,'Default admin/aegis authenticates HTTPS management before console login')
            login=json.loads(body);token=login['token'];private_values.append(token)
            check(login.get('default_password') is True,'Default-password status is explicit without a forced change gate')
            status,body=web.get('/api/status',token)
            api_status=json.loads(body)
            check(status==200 and api_status.get('execution_mode')=='appliance',
                  'Default web management uses the live appliance controller')
            check(api_status.get('startup',{}).get('mode')=='router'
                  and api_status.get('startup',{}).get('management_address')=='192.168.77.10',
                  'Automatic DHCP LAN and routed startup are active without interface enrollment')
            vga.type('admin\n')
            vga.wait(lambda t:bool(re.search(r'Password:',t)),'console password prompt')
            vga.type('not-the-password\n')
            vga.wait(lambda t:'Login incorrect' in t,'rejection of an invalid console password',timeout=15)
            check(True,'Incorrect local console password is rejected')
            time.sleep(2)
            vga.type('admin\n');time.sleep(.5);vga.type('aegis\n')
            time.sleep(1)
            vga.type('printf "AEGIS_%s\\n" AUTHENTICATED\n')
            vga.wait(lambda t:'AEGIS_AUTHENTICATED' in t,'authenticated administrator shell',timeout=20)
            check(True,'Default admin/aegis opens the actual local shell')
            vga.type('exit\n')
            screen=vga.wait(lambda t:t if re.search(r'login\s*:\s*[_|]?\s*$',t,re.I) else None,
                            'blank login prompt required again after logout',visible=True)
            check(True,'Logging out returns to a visible authenticated-login prompt')
            check('Initial password:' in screen,'First login does not silently change or hide the configured default password')
            vga.type('admin\n');time.sleep(.5);vga.type('aegis\n');time.sleep(1)
            vga.type('printf "AEGIS_%s\\n" SECOND_LOGIN\n')
            vga.wait(lambda t:'AEGIS_SECOND_LOGIN' in t,'second authenticated shell login')
            check(True,'Local shell requires and accepts authentication again')
            vga.type('passwd\n')
            vga.wait(lambda t:'New administrator password' in t,'interactive shared password change')
            rotated_password=secrets.token_hex(8)
            private_values.append(rotated_password)
            vga.type(rotated_password+'\n')
            vga.wait(lambda t:'Repeat new password:' in t,'password confirmation')
            vga.type(rotated_password+'\n')
            vga.wait(lambda t:'Administrator password updated for console and web login.' in t,
                     'shared console password rotation',timeout=25)
            check(True,'Authenticated passwd command rotates the shared console and web credential')
            status,_=web.get('/api/status',token)
            check(status==401,'Console password rotation invalidates the previous web session')
            status,_=web.request('/api/auth/login','POST',{'username':'admin','password':'aegis'})
            check(status==401,'Web login rejects the old default password after console rotation')
            status,body=web.request('/api/auth/login','POST',{'username':'admin','password':rotated_password})
            check(status==200,'The console-updated password authenticates the real HTTPS login endpoint')
            login=json.loads(body);token=login['token'];private_values.append(token)
            check(login.get('default_password') is False,'Successful shared password rotation clears the default-password notice')
            # Diagnostic media is mounted only after real console authentication.
            # Minimal product BusyBox builds need neither nc nor httpd. Explicit
            # fixture paths supply those two applets without masking product tools.
            diagnostic_rule=' iifname lan0 ip saddr 192.168.77.0/24 tcp dport 18081 accept; '
            setup='mkdir -p /run/verify /mnt/diagnostic; '
            setup+='mount -t iso9660 -o ro /dev/sr1 /mnt/diagnostic && '
            setup+='cp /mnt/diagnostic/* /run/verify/ && chmod 0755 /run/verify/* && '
            setup+='printf "AEGIS_%s\\n" DIAGNOSTICS_READY; '
            setup+='export AEGIS_TEST_BUSYBOX=/run/verify/busybox '
            setup+='AEGIS_PACKET_SELFTEST=/run/verify/guest-selftest '
            setup+='AEGIS_WORKER_SELFTEST=/run/verify/worker-selftest; '
            setup+='rv() { sh /run/verify/diagnostic-console "$@"; }; '
            # Keep the authenticated shell available for read-only observations.
            # Explicit tty stdin preserves the guest's real tty1 assertion;
            # the test has no interactive input and still owns its own log.
            setup+='( sh /run/verify/console-check '+args.mode+' > /run/verify/log 2>&1; '
            setup+='echo $? > /run/verify/status; nft insert rule inet aegis input'+diagnostic_rule
            setup+='/run/verify/busybox httpd -p 18081 -h /run/verify ) </dev/tty1 &\n'
            vga.type(setup)
            vga.wait(lambda t:'AEGIS_DIAGNOSTICS_READY' in t,'authenticated diagnostic-media mount')
            diagnostic_console_ready=True
            until=time.monotonic()+480
            next_progress=time.monotonic()+30
            while time.monotonic()<until:
                try:
                    code,body=http_get(diagnostic_port,'/status')
                    if code==200:break
                except (OSError,http.client.HTTPException):pass
                if time.monotonic()>=next_progress:
                    next_progress=time.monotonic()+60
                    try:
                        progress=sanitized(console_observe('progress').decode(errors='replace'),private_values)
                        diagnostic_progress.append({'seconds_remaining':max(0,round(until-time.monotonic())),
                                                    'log_tail':progress})
                        lines=[line for line in progress.splitlines() if line.strip()]
                        print('GUEST PROGRESS: '+(lines[-1][-240:] if lines else '(log is empty)'),flush=True)
                    except Exception as error:
                        diagnostic_progress.append({'seconds_remaining':max(0,round(until-time.monotonic())),
                                                    'observation_error':sanitized(str(error),private_values)})
                time.sleep(.5)
            else:raise RuntimeError('Guest console validation did not complete')
            _,raw=http_get(diagnostic_port,'/log');guest_log=raw.decode(errors='replace')
            check(body.strip()==b'0','Authenticated VGA-launched guest validation completes')
            match=re.search(r'AEGIS_CONSOLE_GUEST_CHECKS=(\d+)',guest_log)
            normal_count=int(match.group(1)) if match else None
            check('AEGIS_CONSOLE_GUEST_PASS' in guest_log,'Guest automatic-network, shared-credential and restart checks pass')
            if args.mode=='selftest':
                match=re.search(r'AEGIS_DETECTION_CHECKS=(\d+)',guest_log)
                detection_count=int(match.group(1)) if match else None
                check('AEGIS_DETECTION_GUEST_PASS' in guest_log,
                      'Native detection validation, sensor reload and rollback pass in the guest')
                match=re.search(r'AEGIS_KERNEL_CHECKS=(\d+)',guest_log)
                kernel_count=int(match.group(1)) if match else None
                check(kernel_count==52,'All 52 real packet/Suricata/worker checks pass inside their guest network namespace')
            status,_=web.get('/api/status',token)
            check(status==401,'Controller restart invalidates memory-only web sessions')
            status,body=web.request('/api/auth/login','POST',{'username':'admin','password':rotated_password})
            check(status==200,'Shared password remains valid for web login after service restart')
            token=json.loads(body)['token'];private_values.append(token)
            status,body=web.get('/api/status',token)
            check(status==200 and json.loads(body).get('startup',{}).get('mode')=='router',
                  'Automatic HTTPS management remains available after retained-state service restart')
            vga.type('exit\n')
            screen=vga.wait(lambda t:t if re.search(r'login\s*:\s*[_|]?\s*$',t,re.I) else None,
                            'blank login prompt required after controlled service restart',visible=True)
            check('Initial password:' not in screen,'Changed password is not disclosed in the renewed login banner')
            vga.type('admin\n');time.sleep(.5);vga.type(rotated_password+'\n');time.sleep(1)
            vga.type('printf "AEGIS_%s\\n" ROTATED_LOGIN\n')
            vga.wait(lambda t:'AEGIS_ROTATED_LOGIN' in t,'rotated credential survives service restart')
            check(True,'Rotated console password authenticates again after service restart')
        except Exception as exc:
            failure=sanitized(str(exc),private_values)
            if qmp and diagnostic_console_ready and not guest_log:
                diagnostic_recovery=recover_inner_log()
                if diagnostic_recovery.get('complete'):
                    print('GUEST FAILURE LOG: recovered and verified '+str(diagnostic_recovery['tail_bytes'])+' tail bytes before VM cleanup',flush=True)
            if qmp:
                try:
                    # Never publish screen credentials, including failure paths.
                    observed_screen=sanitized(Vga(qmp,temporary).visible_ocr(),private_values)
                except Exception:pass
        finally:
            if qmp:
                try:qmp.call('quit')
                except Exception:pass
                qmp.close()
            if process.poll() is None:process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
            stderr.close()
            qemu_error=(temporary/'qemu.stderr').read_text(errors='replace')
        final_iso_sha256=hashlib.file_digest(iso.open('rb'),'sha256').hexdigest()
        if initial_iso_sha256!=final_iso_sha256:
            failure='Input ISO changed during qualification'+('; '+failure if failure else '')
        final_harness_sha256=hashlib.file_digest(Path(__file__).resolve().open('rb'),'sha256').hexdigest()
        if initial_harness_sha256!=final_harness_sha256:
            failure=failure or 'Harness source changed while its loaded code was running'
        log_path.write_text(sanitized(guest_log,private_values)+('\nFAILURE: '+failure+'\n' if failure else ''))
        report={'mode':args.mode,'iso_sha256':initial_iso_sha256,'iso_sha256_after':final_iso_sha256,
                'harness_sha256':initial_harness_sha256,
                'harness_sha256_after':final_harness_sha256,
                'harness_source_unchanged':initial_harness_sha256==final_harness_sha256,
                'https_test_read_timeout_seconds':20,
                'transport':'QMP keyboard and actual VGA; serial device disabled',
                'diagnostic_media':'Separate read-only CD, mounted only after authenticated login; explicit nc/httpd fixture services and read-only stat observation; product executables unchanged',
                'diagnostic_files_sha256':fixture_hashes,
                'diagnostic_progress':diagnostic_progress,'diagnostic_recovery':diagnostic_recovery,
                'default_boot_received_no_input':True,'checks':checks,'passed':len(checks),
                'guest_checks':normal_count,'kernel_checks':kernel_count,'detection_checks':detection_count,
                'failure':failure,'credentials_redacted':True,
                'qemu_error':sanitized(qemu_error),
                'last_visible_screen':'Omitted to protect console credentials' if failure else None,
                'screenshots':'Private temporary test intermediates removed; not deliverables',
                'hypervisor':'QEMU TCG,2vCPU,768MiB; BIOS -> ISO default entry -> VGA tty1'}
        report_path.write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:report[k] for k in ['mode','passed','guest_checks','kernel_checks','detection_checks','failure','iso_sha256']}))
        if failure:raise SystemExit(1)


if __name__=='__main__':main()
