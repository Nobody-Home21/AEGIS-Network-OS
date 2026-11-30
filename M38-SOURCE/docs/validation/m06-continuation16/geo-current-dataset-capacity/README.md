# Current supplied CSV: separate native capacity profile

This profile is prepared for the current supplied IPv4 CSV. **It has not been run in a guest or a network namespace. Native capacity is still unverified for this dataset.** It does not reproduce the historical dataset or amend any historical result.

The historical `tests/native-geo-full-database.sh` remains byte-identical, SHA-256 `812b224ec9adcfae88f1401710355bf27d83c261a3809ef109a40ba83155fae8`. Its input pin is `4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428`; those original bytes were unavailable for this continuation. The separate generated shell and its receipts explicitly label `original_dataset_reproduced: false`.

## Independently derived current expectations

The supplied file has 14,072,081 bytes and SHA-256 `9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714`. Python's standard `csv` reader, using integer endpoints, independently verified all 288,385 records as ordered, nonoverlapping IPv4 ranges. They cover the entire integer IPv4 span without internal gaps. There are 245 distinct uppercase two-letter country codes and 5,184 reserved `-` unknown ranges. The independent scan also checks column consistency, quoting, endpoint bounds, country-name consistency and bounded fields. The complete alphabetical country catalog is in `PROFILE.json`.

For the same selections used by the historical native test:

- Default and restored default select no countries and compile zero blocked intervals.
- Alphabetically sorted country codes at positions 1, 3, 5, and so on select 123 countries, 154,924 raw rows and 2,868,339,968 addresses. Merging adjacent selected ranges yields **78,641 intervals**.
- All 245 known country codes select 283,201 raw rows and 3,690,078,976 addresses. Merging adjacent selected ranges yields **5,183 intervals**. Unknown ranges remain allowed under the unchanged `unknown_action: allow` policy.

The parser derives these values from the pinned CSV; the CLI accepts no caller-provided count overrides. SHA-256 values over the ordered decimal interval lists bind both union calculations in `PROFILE.json`.

## Preserved native checks

`native-profile.diff` contains exactly eight reversible text transformations: the profile label/comment, the CSV digest, the byte-length assertion, the startup identity/label, importer row and unknown counts, alternating interval count, all-country interval count, and final summary/label. Reversing those transformations reproduces the exact historical shell bytes.

Every other byte of the script is preserved. In particular, the explicit guest opt-in, dedicated-appliance marker, root and child-network-namespace requirements, initially empty nftables namespace, all stage timeouts, AEGIS import, catalog validation, state-object transformation guard, four policy selections, compile counts, native `nft --check`, apply, interval readback, forward-hook readback, deterministic default restoration, input hash recheck, table withdrawal, empty-namespace assertion and cleanup trap remain intact. `sh -n` only checks syntax; it does not execute the shell.

The 18 external host guards cover the pinned real input and derived counts, alphabetical selection, adjacency merging and unknown gaps, malformed ranges and codes, CSV quoting, historical-script alteration, exact reversible transformation, preservation of native command lines, changed catalog shape, an inert default plan, wrong input identity and refusal to dereference a CSV symlink. These guards are separate from the frozen Rust and DOM gates and establish no native packet-enforcement result.

## Reproduce without native execution

From the repository root, run:

```sh
python3 -B docs/validation/m06-continuation16/derive-native-geo-current-dataset.py \
  --csv /workspace/scratch/b970c68c70bb/runtime/native-inputs/current-geo/IP2LOCATION-LITE-DB1.CSV \
  --historical-script tests/native-geo-full-database.sh \
  --check-only

python3 -B docs/validation/m06-continuation16/test-native-geo-current-dataset.py
```

To regenerate files, replace `--check-only` with `--write-profile --output <new-output-directory>`. Existing output directories are refused. Omitting both execution-mode flags emits an inert plan without reading any inputs. The generated shell is a distinct diagnostic-media input for a future explicitly bound current-dataset guest profile; this preparation does not modify a frozen boot harness or authorize substitution into a historical proof.
