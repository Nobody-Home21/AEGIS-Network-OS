#!/usr/bin/env python3
"""Preserve a completed failed DOM attempt without modifying frozen inputs."""
from pathlib import Path
import difflib
import hashlib
import json

ROOT = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
RUN = Path('/tmp/aegis-dom-candidate10-run1')
SOURCE = Path('/tmp/aegis-source-candidate10-run1')
HERE = Path(__file__).resolve().parent


def identity(path):
    data = path.read_bytes()
    return {'path': str(path), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def preserve(source, relative):
    target = HERE / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as output:
        output.write(source.read_bytes())
    assert identity(source)['sha256'] == identity(target)['sha256']
    return {'source': identity(source), 'preserved': identity(target)}


def main():
    run = json.loads((RUN / 'RESULTS.json').read_text())
    partial = json.loads((RUN / 'security-m06-dom/failure-results.json').read_text())
    assert run['result'] == 'FAIL' and run['all_frozen_inputs_unchanged']
    assert run['passed'] == 183 and run['passed_suites'] == 3 and run['failed_suites'] == 1
    assert len(partial['checks']) == 33 and all(x['result'] == 'PASS' for x in partial['checks'])
    assert partial['errors'] == []
    original_paths = [
        'RESULTS.json', 'frozen-inputs.json', 'runner-as-used.py',
        'core-m05-dom.log', 'console-m04-dom.log', 'security-m06-dom.log',
        'browser-smoke-dom.log', 'core-m05-dom/dom-results.json',
        'console-m04-dom/dom-results.json', 'browser-smoke-dom/dom-results.json',
        'security-m06-dom/failure.txt', 'security-m06-dom/failure-results.json',
    ]
    copies = [preserve(RUN / name, 'original/' + name) for name in original_paths]
    fixture = ROOT / 'tests/security-m06-dom.cjs'
    before = fixture.read_text()
    frozen = json.loads((SOURCE / 'frozen-inputs.json').read_text())
    frozen_entry = next(x for x in frozen['inputs'] if x['path'] == 'tests/security-m06-dom.cjs')
    assert identity(fixture)['sha256'] == frozen_entry['sha256']
    copies.append(preserve(fixture, 'fixture-before.cjs'))
    marker = "click('[data-action=\"add-provider\"]');\n"
    assert before.count(marker) == 1
    after = before.replace(marker, marker.rstrip('\n') + "await until(()=>one('#modal').hasAttribute('open')&&d.querySelector('#provider-form'),'Provider modal');\n", 1)
    diff = ''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                      fromfile='tests/security-m06-dom.cjs (frozen run1)',
                                      tofile='tests/security-m06-dom.cjs (proposed; not applied)'))
    patch = HERE / 'PROPOSED-ONLY.diff'
    with patch.open('x') as output:
        output.write(diff)
    log = (RUN / 'security-m06-dom.log').read_text()
    assert 'Missing #provider-form [name="id"]' in log
    assert 'Provider IDProtocol' in (RUN / 'security-m06-dom/failure.txt').read_text()
    source_receipt = json.loads((SOURCE / 'controller.json').read_text())
    assert run['controller_sha256'] == source_receipt['controller']['sha256']
    record = {
        'schema_version': 1,
        'result': 'FAILED_ATTEMPT_PRESERVED',
        'scope': 'Exact controller10 served DOM attempt; no native appliance or model-quality qualification',
        'preservation_script': identity(Path(__file__).resolve()),
        'original_run': identity(RUN / 'RESULTS.json'),
        'frozen_source_manifest': identity(SOURCE / 'frozen-inputs.json'),
        'controller': source_receipt['controller'],
        'original_inputs_unchanged': run['all_frozen_inputs_unchanged'],
        'counts': {
            'completed_suites': 3,
            'completed_suite_passed_assertions': 183,
            'failed_or_incomplete_suites': 1,
            'security_successful_partial_assertions': 33,
            'security_complete': False,
            'expected_complete_total': 227,
            'expected_total_achieved': False,
        },
        'failure': {
            'suite': 'security-m06-dom',
            'exit_code': 1,
            'message': 'Missing #provider-form [name="id"]',
            'location': 'tests/security-m06-dom.cjs:73:2',
            'cause': 'The fixture immediately fills the provider form after a click whose shared document handler awaits security.click before calling addProvider. The eventual failure text already contains that form.',
            'residual_ssh_error': 'The visible invalid SSH public key error belongs to the preceding deliberately rejected authorized-key-options test; it is not the thrown failure.',
            'product_failure_inferred': False,
            'provider_credential_assertions_reached': False,
        },
        'proposed_correction': {
            **identity(patch),
            'applied': False,
            'change': 'Await the open modal and #provider-form before filling it; no assertion, mutation, timeout, production input or runtime behavior changed.',
        },
        'copies': copies,
        'limits': [
            'The original failed attempt and all original report/log bytes remain unchanged.',
            'The full source matrix is a separate running gate; this receipt asserts no source-suite result.',
            'The 33 successful assertions in the incomplete security suite do not complete its 44-check inventory and are not combined into a claimed 227-pass result.',
            'This document-only patch must be applied only after the source owner releases the frozen-input boundary.',
        ],
    }
    target = HERE / 'VALIDATION.json'
    with target.open('x') as output:
        json.dump(record, output, indent=2)
        output.write('\n')
    assert identity(fixture)['sha256'] == frozen_entry['sha256']
    print(json.dumps(identity(target)))


if __name__ == '__main__':
    main()
