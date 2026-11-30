#!/usr/bin/env python3
"""Create an AEGIS Ed25519 release key or a signed, bounded image bundle.

Requires Python 3 and cryptography. Private keys are offline build inputs and
must never be copied to the appliance or source/release archive.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAGIC = b'AEGISUPD\0\x01'
MAX = 1024 * 1024 * 1024

def immutable_root_binding(initramfs):
    """Read the bounded newc archive without extracting or following its paths."""
    remaining = 768 * 1024 * 1024
    binding = None
    with gzip.open(initramfs, 'rb') as stream:
        def read(size):
            nonlocal remaining
            if size < 0 or size > remaining:
                raise ValueError('Expanded initramfs exceeds its 768 MiB limit.')
            data = stream.read(size)
            if len(data) != size:
                raise ValueError('Truncated immutable-root bootstrap archive.')
            remaining -= size
            return data
        for _ in range(200000):
            header = read(110)
            if header[:6] != b'070701':
                raise ValueError('Immutable-root bootstrap must use a newc archive.')
            try:
                fields = [int(header[6+i*8:14+i*8], 16) for i in range(13)]
            except ValueError as error:
                raise ValueError('Invalid immutable-root bootstrap header.') from error
            mode, data_size, name_size = fields[1], fields[6], fields[11]
            if not 1 <= name_size <= 4096:
                raise ValueError('Invalid immutable-root bootstrap path size.')
            raw_name = read(name_size)
            if raw_name[-1:] != b'\0' or b'\0' in raw_name[:-1]:
                raise ValueError('Invalid immutable-root bootstrap path.')
            name = raw_name[:-1].decode('utf-8', 'strict')
            read((-110-name_size) % 4)
            if name == 'TRAILER!!!':
                if data_size or binding is None:
                    raise ValueError('Immutable-root bootstrap is missing its root digest.')
                while trailing := stream.read(min(remaining + 1, 1024 * 1024)):
                    if len(trailing) > remaining:
                        raise ValueError('Expanded initramfs exceeds its 768 MiB limit.')
                    remaining -= len(trailing)
                    if any(trailing):
                        raise ValueError('Unexpected data follows the bootstrap archive.')
                return binding
            if name.removeprefix('./') == 'etc/aegis/rootfs.sha256':
                if binding is not None or mode & 0o170000 != 0o100000 or data_size != 65:
                    raise ValueError('Immutable-root bootstrap digest is duplicated or malformed.')
                value = read(data_size)
                if not re.fullmatch(rb'[0-9a-f]{64}\n', value):
                    raise ValueError('Immutable-root bootstrap digest is malformed.')
                binding = value[:-1].decode('ascii')
            else:
                left = data_size
                while left:
                    size = min(left, 1024 * 1024)
                    read(size)
                    left -= size
            read((-data_size) % 4)
    raise ValueError('Too many immutable-root bootstrap records.')

def regular(path, limit):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError(f'Not a bounded regular input file: {path}')
    return path

def atomic(path, data, private=True):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.aegis-sign-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(name, 0o600 if private else 0o644)
        os.replace(name, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(name): os.unlink(name)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    key = sub.add_parser('keygen')
    key.add_argument('--key', type=Path, required=True)
    key.add_argument('--trust-output', type=Path, required=True)
    key.add_argument('--key-id', required=True)
    pack = sub.add_parser('pack')
    pack.add_argument('--key', type=Path, required=True)
    pack.add_argument('--kernel', type=Path, required=True)
    pack.add_argument('--initramfs', type=Path, required=True)
    pack.add_argument('--rootfs', type=Path)
    pack.add_argument('--version', required=True)
    pack.add_argument('--sequence', type=int, required=True)
    pack.add_argument('--minimum-source-sequence', type=int, default=600,
                      help='Earliest same-generation source sequence; defaults to 600')
    pack.add_argument('--state-schema', type=int, choices=[1, 2, 3, 4], default=4,
                      help='State generation: below 400 uses 1, 400-499 uses 2, 500-599 uses 3, and 600+ uses 4 (default)')
    pack.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.operation == 'keygen':
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', args.key_id):
            parser.error('Key ID must contain 1–64 letters, digits, underscores or hyphens.')
        if args.key.exists() or args.trust_output.exists():
            parser.error('Refusing to overwrite an existing signing key or trust store.')
        seed = secrets.token_bytes(32)
        signing = Ed25519PrivateKey.from_private_bytes(seed)
        public = signing.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        atomic(args.key, (json.dumps({'algorithm':'Ed25519','key_id':args.key_id,'private_seed_hex':seed.hex()},indent=2)+'\n').encode())
        atomic(args.trust_output, (json.dumps({'schema_version':1,'keys':[{'id':args.key_id,'public_key_hex':public.hex(),'revoked':False,'minimum_sequence':200}]},indent=2)+'\n').encode(), False)
        print(json.dumps({'key_id':args.key_id,'trust_file':str(args.trust_output),'public_key_sha256':hashlib.sha256(public).hexdigest()}))
        return
    private = json.loads(regular(args.key,4096).read_bytes())
    if set(private) != {'algorithm','key_id','private_seed_hex'} or private['algorithm'] != 'Ed25519' or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',private['key_id']):
        parser.error('Invalid signing-key file.')
    if args.key.stat().st_mode & 0o077:
        parser.error('Signing-key permissions must be 0600 or more restrictive.')
    if not re.fullmatch(r'[A-Za-z0-9.+-]{1,64}',args.version) or not 0 < args.minimum_source_sequence < args.sequence < 2**64:
        parser.error('Version or monotonically increasing release sequence is invalid.')
    required_generation = 4 if args.sequence >= 600 else 3 if args.sequence >= 500 else 2 if args.sequence >= 400 else 1
    if args.state_schema != required_generation:
        parser.error(f'Release sequence {args.sequence} requires state compatibility generation {required_generation}.')
    source_floor = {1: 1, 2: 400, 3: 500, 4: 600}[required_generation]
    if args.minimum_source_sequence < source_floor:
        parser.error(f'Generation-{required_generation} updates require a generation-{required_generation} source (sequence {source_floor} or later); migrate older installations using a fresh disk and a validated backup.')
    if required_generation == 4 and args.rootfs is None:
        parser.error('Generation-4 updates require a verified SquashFS root payload.')
    signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private['private_seed_hex']))
    sources = [('vmlinuz',regular(args.kernel,MAX//2)),('initramfs.gz',regular(args.initramfs,MAX//2))]
    if args.rootfs: sources.append(('rootfs.squashfs',regular(args.rootfs,MAX//2)))
    payloads=[]
    for name,path in sources:
        if path.stat().st_size == 0: parser.error('Payloads cannot be empty.')
        with path.open('rb') as file: digest=hashlib.file_digest(file,'sha256').hexdigest()
        payloads.append({'name':name,'bytes':path.stat().st_size,'sha256':digest})
    if required_generation == 4:
        try:
            with args.rootfs.open('rb') as stream:
                if stream.read(4) != b'hsqs':
                    raise ValueError('The root payload is not a little-endian SquashFS image.')
            if immutable_root_binding(args.initramfs) != payloads[-1]['sha256']:
                raise ValueError('The bootstrap root digest does not match the SquashFS payload.')
        except (OSError, EOFError, ValueError, UnicodeError) as error:
            parser.error(str(error))
    manifest={'schema_version':1,'key_id':private['key_id'],'release':{'schema_version':1,'product':'aegis-network-os','architecture':'x86_64','compatibility':'aegis-x86_64-grub-v1','version':args.version,'sequence':args.sequence,'state_schema':args.state_schema},'minimum_source_sequence':args.minimum_source_sequence,'payloads':payloads}
    raw=json.dumps(manifest,separators=(',',':'),sort_keys=True).encode()
    if len(raw)>65536 or sum(p['bytes'] for p in payloads)+len(raw)+78>MAX: parser.error('Bundle exceeds size limits.')
    args.output.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.aegis-bundle-',dir=args.output.parent)
    try:
        with os.fdopen(fd,'wb') as out:
            out.write(MAGIC+struct.pack('>I',len(raw))+raw+signing.sign(raw))
            for (_name,path),record in zip(sources,payloads):
                hashed=hashlib.sha256();total=0
                with path.open('rb') as source:
                    while block:=source.read(1024*1024): out.write(block);hashed.update(block);total+=len(block)
                if total!=record['bytes'] or hashed.hexdigest()!=record['sha256']: raise ValueError('Payload changed during packaging.')
            out.flush();os.fsync(out.fileno())
        os.chmod(name,0o644);os.replace(name,args.output)
        fd=os.open(args.output.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(name):os.unlink(name)
    with args.output.open('rb') as file:digest=hashlib.file_digest(file,'sha256').hexdigest()
    print(json.dumps({'file':str(args.output),'bytes':args.output.stat().st_size,'sha256':digest,'release':manifest['release'],'signer':private['key_id']}))
if __name__=='__main__': main()
