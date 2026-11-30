#!/usr/bin/env python3
"""Derive a separate current-CSV native capacity profile without running it.

Default is plan-only. A check independently parses the pinned current CSV using
Python's csv module and preserves every historical native assertion. Writing
requires a new output directory. Neither mode starts a guest or invokes AEGIS,
nft, a shell, a mount, or a network namespace.
"""
import argparse
import csv
import datetime
import difflib
import hashlib
import io
import json
from pathlib import Path
import re
import stat

CURRENT_SHA256 = '9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714'
CURRENT_BYTES = 14072081
HISTORICAL_SHELL_SHA256 = '812b224ec9adcfae88f1401710355bf27d83c261a3809ef109a40ba83155fae8'
HISTORICAL_CSV_SHA256 = '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'
PROFILE = 'current_supplied_csv_native_full_capacity'
OUTPUT_NAME = 'native-geo-full-database-current-dataset.sh'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ordinary(path, limit):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, 'Ordinary bounded file required: ' + str(path))
    data = path.read_bytes()
    after = path.lstat()
    require((before.st_ino, before.st_size, before.st_mtime_ns) == (after.st_ino, after.st_size, after.st_mtime_ns), 'Input changed while reading')
    return data


def analyze(data):
    require(0 < len(data) <= 128 * 1024 * 1024, 'CSV size outside importer bounds')
    ranges, names, counts = [], {}, {}
    width, last, gaps, header = None, -1, 0, False
    reader = csv.reader(io.StringIO(data.decode('utf-8-sig'), newline=''), strict=True)
    for number, fields in enumerate(reader, 1):
        require(4 <= len(fields) <= 32 and (width is None or len(fields) == width), 'Invalid column count at record ' + str(number))
        width = len(fields)
        require(all(len(value.encode()) <= 4096 and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value) for value in fields), 'Invalid field at record ' + str(number))
        if number == 1 and [x.lower() for x in fields[:4]] == ['ip_from', 'ip_to', 'country_code', 'country_name']:
            header = True
            continue
        begin, end, code, name = fields[:4]
        require(re.fullmatch('[0-9]{1,39}', begin) and re.fullmatch('[0-9]{1,39}', end), 'Nondecimal endpoint at record ' + str(number))
        begin, end = int(begin), int(end)
        require(0 <= begin <= end <= 2**32 - 1, 'Invalid IPv4 range at record ' + str(number))
        require(begin > last, 'Unordered or overlapping range at record ' + str(number))
        if last >= 0 and begin > last + 1:
            gaps += 1
        last = end
        require(code == '-' or re.fullmatch('[A-Z]{2}', code), 'Invalid country code at record ' + str(number))
        require(name.strip() and len(name.encode()) <= 256 and (code != '-' or name == '-'), 'Invalid country name at record ' + str(number))
        require(code not in names or names[code] == name, 'Inconsistent country name at record ' + str(number))
        names[code] = name
        counts[code] = counts.get(code, 0) + 1
        ranges.append((begin, end, code))
        require(len(ranges) <= 2_000_000 and len(names) <= 513, 'CSV catalog exceeds importer bounds')
    require(ranges, 'Empty range inventory')
    codes = sorted(code for code in names if code != '-')

    def merged(selection):
        selected = set(selection)
        intervals, raw_rows, addresses = [], 0, 0
        for begin, end, code in ranges:
            if code not in selected:
                continue
            raw_rows += 1
            addresses += end - begin + 1
            if intervals and begin == intervals[-1][1] + 1:
                intervals[-1] = (intervals[-1][0], end)
            else:
                intervals.append((begin, end))
        return {'country_codes': list(selection), 'selected_countries': len(selected),
                'selected_raw_rows': raw_rows, 'merged_intervals': len(intervals),
                'selected_addresses': addresses,
                'ordered_decimal_intervals_sha256': sha(''.join(f'{a},{z}\n' for a, z in intervals).encode())}

    return {'row_count': len(ranges), 'unknown_range_count': counts.get('-', 0),
            'country_count': len(codes), 'columns': width, 'header_present': header,
            'ordered_nonoverlapping_ipv4_ranges': True, 'first_start': ranges[0][0],
            'last_end': ranges[-1][1], 'internal_gap_count': gaps,
            'country_catalog': [{'code': c, 'name': names[c], 'raw_rows': counts[c]} for c in codes],
            'default': merged([]), 'alternating': merged(codes[::2]), 'all': merged(codes)}


def derive(original, analysis):
    require(sha(original) == HISTORICAL_SHELL_SHA256, 'Historical native capacity script identity changed')
    require(analysis['country_count'] == 245 and analysis['alternating']['selected_countries'] == 123, 'This separately reviewed profile requires the observed 245/123 catalog shape')
    rows, unknown = analysis['row_count'], analysis['unknown_range_count']
    mixed, all_count = analysis['alternating']['merged_intervals'], analysis['all']['merged_intervals']
    text = original.decode()
    replacements = [
        ('# Diagnostic-only capacity gate for the user\'s frozen CSV.', '# Diagnostic-only current-supplied CSV capacity profile.\n# original_dataset_reproduced:false; no historical-dataset result is implied.'),
        ('expected_digest=' + HISTORICAL_CSV_SHA256, 'expected_digest=' + CURRENT_SHA256),
        ('[ "$(wc -c < "$csv")" -eq 13825304 ] || exit 1', '[ "$(wc -c < "$csv")" -eq ' + str(CURRENT_BYTES) + ' ] || exit 1'),
        ('csv_bytes=13825304 kernel=%s', 'csv_bytes=' + str(CURRENT_BYTES) + ' dataset_profile=' + PROFILE + ' original_dataset_reproduced=false kernel=%s'),
        ('[ "$rows" = 284067 ] && [ "$countries" = 245 ] && [ "$unknown" = 7622 ]', f'[ "$rows" = {rows} ] && [ "$countries" = 245 ] && [ "$unknown" = {unknown} ]'),
        ('expected_countries=123; expected_intervals=78062;;', f'expected_countries=123; expected_intervals={mixed};;'),
        ('expected_countries=245; expected_intervals=7621;;', f'expected_countries=245; expected_intervals={all_count};;'),
        ('AEGIS_NATIVE_GEO_FULL_DATABASE_PASS internal_import=1 rows=284067 countries=245 mixed_countries=123 mixed_intervals=78062 all_intervals=7621', f'AEGIS_NATIVE_GEO_FULL_DATABASE_PASS dataset_profile={PROFILE} original_dataset_reproduced=false internal_import=1 rows={rows} countries=245 mixed_countries=123 mixed_intervals={mixed} all_intervals={all_count}'),
    ]
    for before, after in replacements:
        require(text.count(before) == 1, 'Historical transformation anchor is missing or ambiguous: ' + before)
        text = text.replace(before, after, 1)
    restored = text
    for before, after in reversed(replacements):
        require(restored.count(after) == 1, 'Derived transformation anchor is ambiguous')
        restored = restored.replace(after, before, 1)
    require(restored.encode() == original, 'Unapproved change outside the declared transformations')
    return text.encode(), [{'before': a, 'after': b, 'occurrences': 1} for a, b in replacements]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', type=Path)
    parser.add_argument('--historical-script', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--write-profile', action='store_true')
    args = parser.parse_args()
    if not args.check_only and not args.write_profile:
        print(json.dumps({'mode': 'plan_only', 'dataset_profile': PROFILE,
                          'original_dataset_reproduced': False, 'inputs_read': False,
                          'guest_started': False, 'native_execution': False}, indent=2))
        return
    require(not (args.check_only and args.write_profile), 'Choose exactly one mode')
    require(args.csv and args.historical_script, 'Pinned CSV and original script paths are required')
    data = ordinary(args.csv, 128 * 1024 * 1024)
    require(len(data) == CURRENT_BYTES and sha(data) == CURRENT_SHA256, 'Current supplied CSV identity differs')
    original = ordinary(args.historical_script, 1024 * 1024)
    analysis = analyze(data)
    derived, transformations = derive(original, analysis)
    report = {'schema_version': 1, 'result': 'PROFILE_DERIVED_NOT_EXECUTED',
              'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'dataset_profile': PROFILE, 'original_dataset_reproduced': False,
              'native_execution': False, 'guest_started': False,
              'current_csv': {'bytes': len(data), 'sha256': sha(data)},
              'historical_csv_sha256': HISTORICAL_CSV_SHA256,
              'historical_script': {'bytes': len(original), 'sha256': sha(original)},
              'derived_script': {'filename': OUTPUT_NAME, 'bytes': len(derived), 'sha256': sha(derived)},
              'independent_parser': 'Python csv.reader, strict UTF-8, decimal integer endpoints; input order and nonoverlap verified before merging adjacent selected ranges',
              'analysis': analysis, 'transformations': transformations,
              'unapproved_transformations': 0,
              'unchanged_native_checks': ['explicit opt-in', 'dedicated appliance marker', 'root fixture', 'child network namespace', 'ordinary absolute CSV', 'initial empty nft namespace', 'all timeouts', 'AEGIS internal import', 'validated country catalog', 'state transformation guard', 'default/alternating/all/restored_default selections', 'compiled interval counts', 'native nft --check', 'native apply', 'native interval readback', 'forward chain hook and scoped-rule readback', 'deterministic default restoration', 'CSV identity after execution', 'table withdrawal and empty namespace', 'cleanup trap']}
    require(ordinary(args.csv, 128 * 1024 * 1024) == data and ordinary(args.historical_script, 1024 * 1024) == original, 'Profile input changed during derivation')
    if args.write_profile:
        require(args.output is not None, 'A new output directory is required')
        args.output.mkdir(parents=True, exist_ok=False)
        (args.output / OUTPUT_NAME).write_bytes(derived)
        (args.output / OUTPUT_NAME).chmod(0o700)
        (args.output / 'PROFILE.json').write_text(json.dumps(report, indent=2) + '\n')
        difference = ''.join(difflib.unified_diff(original.decode().splitlines(True), derived.decode().splitlines(True), fromfile=str(args.historical_script), tofile=OUTPUT_NAME))
        (args.output / 'native-profile.diff').write_text(difference)
        (args.output / 'derive-native-geo-current-dataset.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({key: report[key] for key in ('result', 'dataset_profile', 'original_dataset_reproduced', 'native_execution', 'derived_script')}, indent=2))


if __name__ == '__main__':
    main()
