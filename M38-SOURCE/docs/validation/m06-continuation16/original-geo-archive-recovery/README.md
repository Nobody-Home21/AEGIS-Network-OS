# Archived diagnostic-media dataset recovery

Result: the exact original Geo CSV is not present as a listed ordinary file in any of the nine archived diagnostic ISOs.

Target: 13,825,304 bytes, SHA-256 `4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428`.

The inspected ZIP is `recovered/aegis-0.6-superseded-services-diagnostic-media.zip`: 257,547,827 bytes, SHA-256 `1a2d157b53cceb58f191beeb3a00d1d4a38ac9ed10bc31d5709523ca8504e8f7`. Its byte count, hash, mode and modification timestamp were unchanged after inspection.

Every compressed member and decompressed ISO matched its recorded size and SHA-256. All nine ISO path inventories completed successfully: each contains 1,652 filesystem entries, including 1,213 ordinary files. None contains a `.csv` filename (case-insensitive), an `ip2location` path, or an ordinary file with the target byte count. No `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.squashfs`, `.img`, or `.iso` file occurs within these inventories. The top-level content is the Kea peer tree, `native-advanced-services`, and seven service-test shell wrappers.

This is a bounded absence result for this known archive. Generic compressed documentation was not recursively expanded. It does not establish absence from other historical artifacts, and it does not make the current provider CSV equivalent to the missing original.

No contents were mounted or executed. No guest was started. The canonical repository and original payloads were not changed. Decompressed ISO scratch copies were deleted only after hash verification and completed path inventory; original compressed members remain in the unchanged ZIP.

## Evidence

- `inspect-archive.py`: reproducible bounded inspection script; SHA-256 `e2c16f74f366c807e93deef64e1be7e0e3e931f769cc56367314e298440bbaf5`.
- `inspection/RESULTS.json`: complete ISO/member identities and result; SHA-256 `527e31a213fee852f0e12ff7d06251397cd0fafcfb2290cfdd9fa4d8702082b1`.
- `inspection/ARCHIVED-DIAGNOSTIC-MEDIA.json`: unchanged manifest copied from the ZIP.
- `inspection/iso-01` through `iso-09` inventory JSON files and xorriso listing stdout/stderr: full path/size/mode listings.

All evidence is additive under `dataset-recovery19`; no repository evidence has been replaced.
