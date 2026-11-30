#!/usr/bin/env python3
"""Exact SAN2 engine-only minimum-version option observation on existing loopback sockets."""
import hashlib,json,os,pwd,grp,secrets,socket,ssl,subprocess,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
TOOLS=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-tools/engines-root')
OVERRIDE=Path('/tmp/aegis-squid-native-build-san2/override-root')
SQUID=OVERRIDE/'usr/sbin/squid'
OPENSSL=TOOLS/'usr/bin/openssl'
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','TZ':'UTC',
     'LD_LIBRARY_PATH':str(TOOLS/'usr/lib/x86_64-linux-gnu')}
os.umask(0o077)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(args):
    r=subprocess.run([str(x) for x in args],env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    if r.returncode:raise RuntimeError('native setup failed: '+r.stderr.decode(errors='replace')[-1024:])
    return r.stdout
def ca(name):
    cert=ROOT/(name+'.pem');key=ROOT/(name+'.key')
    run([OPENSSL,'req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=AEGIS '+name,
         '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign',
         '-keyout',key,'-out',cert])
    return cert,key
def main():
    report={'scope':'host engine-only strict TLS1.1 origin minimum-version differential; diagnostic cipher/security-level override to isolate protocol floor; account/support/helper paths substituted; no host network/account changes',
            'program_sha256':digest(SQUID),'actual_uid':os.geteuid(),'python_ssl':ssl.OPENSSL_VERSION,'events':[]}
    listener=socket.socket(socket.AF_INET6,socket.SOCK_STREAM);listener.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
    listener.bind(('::1',0));listener.listen(8);listener.settimeout(.2);origin_port=listener.getsockname()[1]
    ca_cert,ca_key=ca('origin-root');inspection_cert,inspection_key=ca('inspection-root')
    leaf=ROOT/'leaf.pem';key=ROOT/'leaf.key';csr=ROOT/'leaf.csr';ext=ROOT/'leaf-ext.cnf'
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:::1\n')
    run([OPENSSL,'req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=IPv6 diagnostic origin','-keyout',key,'-out',csr])
    run([OPENSSL,'x509','-req','-in',csr,'-CA',ca_cert,'-CAkey',ca_key,'-set_serial','611','-days','2','-extfile',ext,'-out',leaf])
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.load_cert_chain(leaf,key)
    server.minimum_version=ssl.TLSVersion.TLSv1_1;server.maximum_version=ssl.TLSVersion.TLSv1_1
    server.set_ciphers('DEFAULT:@SECLEVEL=0')
    phase=['direct'];events=report['events'];lock=threading.Lock();stop=threading.Event();requests={'direct':0,'proxy':0};server_errors=[]
    def sni(sock,name,ctx):
        with lock:events.append({'phase':phase[0],'server_name':name})
    server.set_servername_callback(sni)
    def serve():
        while not stop.is_set():
            try:c,_=listener.accept()
            except socket.timeout:continue
            except OSError:break
            c.settimeout(3)
            try:
                with server.wrap_socket(c,server_side=True) as t:
                    if t.recv(8192):
                        requests[phase[0]]+=1
                        t.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nSNI_OK\n')
            except (OSError,ssl.SSLError) as e:
                server_errors.append({'phase':phase[0],'reason':str(e)})
                c.close()
    thread=threading.Thread(target=serve,daemon=True);thread.start()
    direct=ssl.create_default_context(cafile=str(ca_cert))
    direct.minimum_version=ssl.TLSVersion.TLSv1_1;direct.maximum_version=ssl.TLSVersion.TLSv1_1
    direct.set_ciphers('DEFAULT:@SECLEVEL=0')
    with socket.create_connection(('::1',origin_port),timeout=5) as c:
        with direct.wrap_socket(c,server_hostname='::1') as t:
            t.sendall(f'GET / HTTP/1.1\r\nHost: [::1]:{origin_port}\r\nConnection: close\r\n\r\n'.encode())
            answer=t.recv(8192);assert b'SNI_OK\n' in answer
            report['direct_protocol']=t.version();assert t.version()=='TLSv1.1'
    report['direct_strict_ip_control']=True
    report['requested_authority']=f'[::1]:{origin_port}'
    reserved=socket.socket();reserved.bind(('127.0.0.1',0));port=reserved.getsockname()[1];reserved.close()
    certdb=ROOT/'cert-db';helper=OVERRIDE/'usr/libexec/squid/security_file_certgen'
    run([helper,'-c','-s',certdb,'-M','16MB'])
    config=ROOT/'squid.conf';name='aegissniprobe'+secrets.token_hex(8)
    config.write_text(f'''workers 1
visible_hostname {name}
pid_filename {ROOT}/squid.pid
cache_effective_user {pwd.getpwuid(os.getuid()).pw_name}
cache_effective_group {grp.getgrgid(os.getgid()).gr_name}
cache_log {ROOT}/cache.log
access_log none
cache_store_log none
pinger_enable off
unlinkd_program {OVERRIDE}/usr/lib/squid/unlinkd
mime_table {TOOLS}/usr/share/squid/mime.conf
error_directory {TOOLS}/usr/share/squid/errors/en
icon_directory {TOOLS}/usr/share/squid/icons
shutdown_lifetime 1 seconds
acl loopback src 127.0.0.1/32
http_access allow loopback
http_access deny all
http_port 127.0.0.1:{port} ssl-bump tls-cert={inspection_cert} tls-key={inspection_key} generate-host-certificates=on
sslcrtd_program {helper} -s {certdb} -M 16MB
sslcrtd_children 2 startup=1 idle=1
acl step1 at_step SslBump1
ssl_bump peek step1
ssl_bump bump all
sslproxy_cert_error deny all
tls_outgoing_options min-version=1.2 cipher=DEFAULT:@SECLEVEL=0 default-ca=off cafile={ca_cert}
cache deny all
cache_mem 8 MB
debug_options ALL,1 14,3 83,5
''')
    output=open(ROOT/'squid-process.log','wb');process=None
    try:
        process=subprocess.Popen([str(SQUID),'-N','-n',name,'-f',str(config),'-d','1'],env=ENV,stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
        end=time.monotonic()+10
        while True:
            if process.poll() is not None:raise RuntimeError('Squid exited before listener readiness')
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=.2):break
            except OSError:
                if time.monotonic()>end:raise RuntimeError('Squid listener deadline')
                time.sleep(.05)
        phase[0]='proxy'
        client=ssl.create_default_context(cafile=str(inspection_cert))
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=5) as c:
                c.sendall(f'CONNECT [::1]:{origin_port} HTTP/1.1\r\nHost: [::1]:{origin_port}\r\n\r\n'.encode())
                header=b''
                while not header.endswith(b'\r\n\r\n'):
                    x=c.recv(1)
                    if not x:raise RuntimeError('CONNECT closed')
                    header+=x
                    if len(header)>16384:raise RuntimeError('CONNECT header bound')
                assert b' 200 ' in header.split(b'\r\n',1)[0]
                with client.wrap_socket(c,server_hostname='::1') as t:
                    report['proxy_strict_ipv6_tls_verified']=True
                    t.sendall(f'GET / HTTP/1.1\r\nHost: [::1]:{origin_port}\r\nConnection: close\r\n\r\n'.encode())
                    response=b''
                    while len(response)<8192:
                        piece=t.recv(min(1024,8192-len(response)))
                        if not piece:break
                        response+=piece
                    report['proxy_response_prefix']=response[:1024].decode(errors='replace')
                    report['proxy_strict_ip_control']=response.startswith(b'HTTP/1.1 200 ') and response.endswith(b'SNI_OK\n')
        except (ssl.SSLError,OSError,RuntimeError) as e:report['proxy_result']=str(e)
        end=time.monotonic()+3
        while not any(e['phase']=='proxy' for e in events) and time.monotonic()<end:time.sleep(.02)
        report['observed_bracketed_ipv6_sni']=any(e['phase']=='proxy' and e['server_name']=='[::1]' for e in events)
        report['observed_numeric_sni_absent']=any(e['phase']=='proxy' and e['server_name'] is None for e in events) and not any(e['phase']=='proxy' and e['server_name'] is not None for e in events)
        report['minimum_version']='1.2'
        report['server_errors']=server_errors
        report['origin_http_requests']=requests
        report['diagnostic_cipher_override']='DEFAULT:@SECLEVEL=0; permits TLS1.1 in the isolated control only; product config unchanged'
        assert report.get('proxy_strict_ip_control') is not True and requests['proxy']==0,'TLS1.1 origin passed minimum1.2'
        assert any(e['phase']=='proxy' and 'UNSUPPORTED_PROTOCOL' in e['reason'] for e in server_errors),'negative lacks actual upstream protocol-version rejection'
        report['minimum_version_case_passed']=True
        report['override_manifest_sha256']=digest(OVERRIDE.parent/'utm-squid-override.json')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=3)
        output.close();stop.set();listener.close();thread.join(timeout=4)
        report['source_script_sha256']=digest(Path(__file__))
        report['config_sha256']=digest(config)
        report['native_log_sha256']=digest(ROOT/'squid-process.log')
        (ROOT/'RESULTS.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2))
if __name__=='__main__':main()
