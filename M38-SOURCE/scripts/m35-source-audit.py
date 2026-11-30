#!/usr/bin/env python3
"""Read-only M35 whole-tree file/line inventory and security signal scanner.

Every byte is hashed and every UTF-8 text line is traversed. This is broad
mechanical coverage, *not* proof that every line is free of semantic bugs.
Artifacts under docs/validation are retained as historical evidence and
scanned, but not treated as active application code.
"""
import argparse
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys

SOURCE_EXTS = {'.rs','.py','.c','.h','.js','.cjs','.sh','.bash','.nft','.mk','.conf'}
SKIP_DIRS = {'__pycache__','.git','.pytest_cache','node_modules','.mypy_cache'}
SIGNALS = {
  'merge_conflict': re.compile(r'^(?:<{7}|={7}|>{7})(?:\s|$)'),
  'private_key_material': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),
  'shell_eval': re.compile(r'\b(?:os\.system\s*\(|shell\s*=\s*True|\beval\s*\()'),
  'tls_verification_disabled': re.compile(r'(?:verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False)'),
  'dangerous_nft_flush': re.compile(r'\bflush\s+ruleset\b'),
}

def cls(path):
    if 'docs/validation/' in str(path) or str(path).startswith('third-party/'):
        return 'historical_or_external'
    if str(path).startswith('tests/'):
        return 'tests'
    if any(str(path).startswith(p) for p in ('src/','scripts/','web/','appliance/','config/')):
        return 'active'
    return 'project'

def audit(root):
    root=root.resolve()
    counts=Counter(); classes=Counter(); suffixes=Counter(); signals=[]; syntax=[]; manifests=[]
    for f in sorted(root.rglob('*')):
        if f.is_dir() or any(p in SKIP_DIRS for p in f.relative_to(root).parts):continue
        rel=f.relative_to(root).as_posix()
        if f.is_symlink():
            signals.append({'type':'symlink', 'file':rel,'target':os.readlink(f)})
            continue
        if not f.is_file():continue
        data=f.read_bytes()
        counts['files']+=1; counts['bytes']+=len(data)
        suffixes[f.suffix.lower() or '[none]']+=1
        category=cls(rel);classes[category+'_files']+=1
        digest=hashlib.sha256(data).hexdigest()
        manifests.append({'path':rel,'sha256':digest,'bytes':len(data)})
        if b'\0' in data:
            counts['binary_files']+=1;continue
        try:
            decoded=data.decode('utf-8')
        except UnicodeDecodeError:
            counts['binary_or_non_utf8']+=1;continue
        counts['utf8_files']+=1
        line_count=0
        for line_count,line in enumerate(decoded.splitlines(),1):
            for key,matcher in SIGNALS.items():
                if matcher.search(line):
                    if len(signals)<5000:
                        signals.append({'type':key,'file':rel,'line':line_count,
                                        'classification':category})
            # Presence of non-ASCII in textual files is fine; line is scanned.
        counts['utf8_lines']+=line_count
        classes[category+'_text_lines']+=line_count
        if category in ('active','tests') and f.suffix.lower()=='.py':
            try:ast.parse(decoded,filename=rel)
            except SyntaxError as err:
                syntax.append({'file':rel,'error':str(err)})
        if category in ('active','tests','project') and f.suffix.lower()=='.json':
            try:json.loads(decoded)
            except ValueError as err:
                syntax.append({'file':rel,'error':str(err)[:200]})
    return {'inventory':dict(counts),'classification':dict(classes),'extension_counts':dict(suffixes),
            'syntax_errors':syntax,'signals':signals,'file_sha256_manifest':manifests}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    results=audit(args.root)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(results,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    summary={k:results[k] for k in ('inventory','classification','syntax_errors')}
    print(json.dumps(summary,sort_keys=True,indent=2))
    interesting=Counter(x['type'] for x in results['signals'] if x.get('classification')=='active')
    print('Active-source signals:',dict(interesting))
    if results['syntax_errors']:sys.exit(1)
if __name__=='__main__':main()
