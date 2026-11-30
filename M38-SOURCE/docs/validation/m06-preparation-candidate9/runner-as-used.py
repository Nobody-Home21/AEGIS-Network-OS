#!/usr/bin/env python3
"""Execute the three remaining opt-in, non-network fixture/import cases."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
SOURCE = Path('/tmp/aegis-source-candidate9-run3')
OUT = BASE / 'aegis-validation-resumed/m06-preparation-candidate9'
WORK = Path('/tmp/aegis-preparation-candidate9')
CSV = BASE / 'aegis-inputs/IP2LOCATION-LITE-DB.CSV'
CASES = [
    ('advanced', 'export_native_parser_fixtures', 'AEGIS_ADVANCED_FIXTURES', WORK / 'advanced'),
    ('utm', 'export_native_qa_fixture', 'AEGIS_UTM_QA_DIR', WORK / 'utm'),
    ('geo_qos', 'supplied_ip2location_database_full_import', 'AEGIS_GEO_CSV', CSV),
]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    OUT.mkdir(exist_ok=False)
    WORK.mkdir(mode=0o700, exist_ok=False)
    source = json.loads((SOURCE / 'source-results.json').read_text())
    if source['result'] != 'PASS':
        raise RuntimeError('source gate is incomplete')
    if digest(CSV) != '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428':
        raise RuntimeError('supplied CSV changed')
    tasks = []
    for target, name, variable, value in CASES:
        entry = next(row for row in source['targets'] if row['target'] == 'test:' + target)
        if name not in [row['name'] for row in entry['ignored_tests']]:
            raise RuntimeError('case is outside the preserved source inventory')
        binary = Path(entry['preserved_diagnostic']['path'])
        if digest(binary) != entry['preserved_diagnostic']['sha256']:
            raise RuntimeError('preserved fixture changed')
        tasks.append((target, name, variable, value, binary, entry['preserved_diagnostic']['sha256']))

    def execute(task):
        target, name, variable, value, binary, sha = task
        command = [str(binary), '--ignored', '--exact', name, '--nocapture', '--test-threads=1']
        environment = {key: os.environ[key] for key in ('PATH', 'HOME') if key in os.environ}
        environment.update(LANG='C', LC_ALL='C', TZ='UTC', TMPDIR=str(WORK), **{variable: str(value)})
        started = time.monotonic()
        result = subprocess.run(command, cwd=BASE / 'aegis-work/aegis-network-os',
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=180)
        log = OUT / (target + '.log')
        log.write_bytes(result.stdout)
        text = result.stdout.decode('utf-8', 'replace')
        summaries = re.findall(r'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;', text)
        passed = result.returncode == 0 and len(summaries) == 1 and digest(binary) == sha
        return {'target': 'test:' + target, 'test': name, 'command': command,
                'environment_argument': {variable: str(value)}, 'executable_sha256': sha,
                'result': 'PASS' if passed else 'FAIL', 'exit_code': result.returncode,
                'seconds': round(time.monotonic() - started, 3), 'log': log.name,
                'log_sha256': digest(log)}

    with ThreadPoolExecutor(max_workers=3) as executor:
        results = list(executor.map(execute, tasks))
    outputs = []
    for path in sorted(WORK.rglob('*')):
        if path.is_file():
            outputs.append({'path': str(path), 'bytes': path.stat().st_size,
                            'sha256': digest(path), 'retained_outside_repository': True})
    report = {'result': 'PASS' if all(row['result'] == 'PASS' for row in results) else 'FAIL',
              'passed': sum(row['result'] == 'PASS' for row in results),
              'source_result_sha256': digest(SOURCE / 'source-results.json'),
              'source_manifest_sha256': digest(SOURCE / 'frozen-inputs.json'),
              'csv_sha256': digest(CSV), 'csv_bytes': CSV.stat().st_size,
              'csv_unchanged': digest(CSV) == '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428',
              'cases': results, 'generated_output_inventory': outputs,
              'scope': 'Three source-ignored opt-in fixture/import checks executed using exact preserved binaries. No native service started; no host networking changed. Native parser and packet gates remain separate.',
              'sensitive_output_handling': 'Generated disposable inspection authority private material remains only in a private temporary fixture directory. Only hashes and logs are recorded here.'}
    (OUT / 'RESULTS.json').write_text(json.dumps(report, indent=2) + '\n')
    (OUT / 'runner-as-used.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({key: report[key] for key in ['result', 'passed', 'csv_unchanged']}), flush=True)
    if report['result'] != 'PASS':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
