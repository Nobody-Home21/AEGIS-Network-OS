#!/usr/bin/env python3
"""Run configured real providers through the bounded qualification workspace.

Uses only a disposable lab controller and loopback management. It creates no
model mock, inserts no live evidence, and never changes host networking.
Provider credentials are inherited from their explicitly named environment
variables. Reports contain no credential values or server transcripts.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--providers', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    providers = json.loads(args.providers.read_text())
    if not isinstance(providers, list) or not 1 <= len(providers) <= 4:
        parser.error('Provide one to four explicit real-server configurations')
    binary = args.binary.resolve(strict=True)
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    checks, evaluations = [], []
    failure = None

    def check(ok, description):
        checks.append({'test': description, 'result': 'PASS' if ok else 'FAIL'})
        if not ok:
            raise RuntimeError(description)

    try:
        with tempfile.TemporaryDirectory(prefix='aegis-corpus-provider-') as directory:
            directory = Path(directory)
            state = directory / 'state'
            subprocess.run([str(binary), 'init', '--state-dir', str(state)], check=True, stdout=subprocess.DEVNULL)
            token = (state / 'token').read_text().strip()
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                port = listener.getsockname()[1]
            base = f'http://127.0.0.1:{port}'

            def request(route, method='GET', body=None):
                req = urllib.request.Request(base + route, method=method,
                    data=None if body is None else json.dumps(body).encode(),
                    headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
                with urllib.request.urlopen(req, timeout=15) as response:
                    return json.load(response)

            with (directory / 'controller.log').open('wb') as log:
                process = subprocess.Popen([str(binary), 'serve', '--state-dir', str(state),
                    '--listen', f'127.0.0.1:{port}'], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 15
                    while True:
                        try:
                            request('/healthz')
                            break
                        except OSError:
                            if time.monotonic() > deadline or process.poll() is not None:
                                raise RuntimeError('Disposable lab controller did not start')
                            time.sleep(.1)
                    status = request('/api/status')
                    check(status['execution_mode'] == 'lab' and not status['live_enforcement'],
                          'Qualification uses lab execution with no host enforcement')
                    for provider in providers:
                        snapshot = request('/api/snapshot')
                        request('/api/providers', 'PUT', {'expected_generation': snapshot['generation'],
                                                         'providers': [provider]})
                        before = request('/api/snapshot')
                        qualification = request('/api/qualification')
                        binding = next(p for p in qualification['providers'] if p['id'] == provider['id'])
                        started = time.monotonic()
                        run = request('/api/qualification/run', 'POST', {
                            'provider_id': provider['id'], 'expected_revision': before['policy']['revision'],
                            'expected_provider_hash': binding['configuration_sha256']})['run']
                        check(run['status'] == 'running' and run['kind'] == 'provider',
                              provider['id'] + ': real-provider job starts with captured configuration')
                        last_count = -1
                        while run['status'] == 'running':
                            if time.monotonic() - started > 325:
                                raise RuntimeError('Job exceeded its bounded runner deadline')
                            time.sleep(.5)
                            run = request('/api/qualification')['run']
                            if run['completed_cases'] != last_count:
                                last_count = run['completed_cases']
                                print(json.dumps({'provider': provider['id'], 'status': run['status'],
                                                  'cases_recorded': last_count}), flush=True)
                        after = request('/api/snapshot')
                        fields = ('policy', 'evidence', 'proposals', 'active_actions', 'feedback',
                                  'frozen', 'last_analysis_at', 'last_analysis_fingerprint')
                        check(all(before.get(key) == after.get(key) for key in fields),
                              provider['id'] + ': policy, live evidence, actions and learning remain unchanged')
                        check(run['report'] is not None and run['report']['live_actions_applied'] == 0,
                              provider['id'] + ': bounded evaluation reports zero live actions')
                        corpus = run['evaluated_corpus']
                        corpus_hash = hashlib.sha256(json.dumps(corpus, sort_keys=True,
                            separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
                        check(corpus_hash == run['report']['bindings']['corpus_sha256'],
                              provider['id'] + ': retained corpus matches exact report identity')
                        evaluations.append({'provider_id': provider['id'], 'provider_kind': provider['kind'],
                            'model': provider['model'], 'transport': provider['base_url'].split(':', 1)[0],
                            'private_ca_configured': bool(provider.get('ca_certificate')),
                            'bearer_credential_configured': bool(provider.get('api_key_env')),
                            'real_server': True, 'elapsed_seconds': round(time.monotonic() - started, 3),
                            'policy': before['policy'], 'run': run})
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    except Exception as error:
        # Do not publish HTTP bodies, local credential-bearing environment or
        # raw server/controller transcripts on failure.
        failure = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    result = {'schema_version': 1, 'controller_sha256': binary_hash,
        'controller_bytes': binary.stat().st_size, 'checks': checks, 'failure': failure,
        'evaluations': evaluations, 'live_enforcement': False,
        'scope': 'Actual configured models on independently labeled synthetic cases; no production accuracy or autonomous deployment qualification is claimed.',
        'quality_failures_are_not_transport_failures': True,
        'model_aliases_do_not_pin_weights': True,
        'temporary_state_removed': True, 'credentials_in_report': False}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'checks_passed': sum(x['result'] == 'PASS' for x in checks),
                      'failure': failure, 'evaluations': len(evaluations)}))
    if failure:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
