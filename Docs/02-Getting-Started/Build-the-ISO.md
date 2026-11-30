# Obtaining source and building the ISO

## Official source baseline

This documentation targets `AEGIS-M38-HF3-UX7-SOURCE-FULL.zip` and `Build-AEGIS-M38-HF3-UX7.sh`. The builder verifies a signed-by-hash **source inventory** (sizes, modes and SHA-256); source modifications, including dropping extra files into the hashed source directory, can cause verification failure. For that reason, the standalone `Docs` package should be kept beside the verified source until a new manifest/release intentionally includes it.

## Build host

Use a supported x86_64 Linux build machine with adequate memory, storage, internet for toolchain/package retrieval, and the permitted build user. The script has host dependencies and automated checks; `--all` installs/validates them as directed by the script. Read the builder's `--help` for the authoritative current flags.

```sh
mkdir -p "$HOME/aegis-release"
cd "$HOME/aegis-release"
# Copy the UX7 ZIP and matching .sh into this directory.
chmod +x Build-AEGIS-M38-HF3-UX7.sh
bash Build-AEGIS-M38-HF3-UX7.sh --help
bash Build-AEGIS-M38-HF3-UX7.sh --verify-only \
  --work-dir "$HOME/aegis-m38-build"
```

## Full build

```sh
bash Build-AEGIS-M38-HF3-UX7.sh \
  --all \
  --work-dir "$HOME/aegis-m38-build" \
  --compression-profile smallest
```

Profiles recognized by this builder: `smallest`, `balanced`, `legacy`. `smallest` selects the 1 MiB XZ/SquashFS approach; confirm expected performance/decompression and disk sizes on the final guest. Other modes include `--host-check`, `--controller-only` and `--resume-image`; the latter is only for an existing completed image-build workspace and does not substitute for a new build when source changes.

## Before publishing or flashing an ISO

1. Review the entire log to distinguish a source error, host regression failure, Rust compiler failure, Buildroot target failure, or ISO qualification failure.
2. Verify the source manifest and build-script version are the same UX7 release.
3. Check the generated ISO is a regular file with complete BIOS/UEFI boot material and root image, not merely an empty output directory.
4. Boot in disposable BIOS **and** UEFI VMs; test clean install, reboot from disk, update, reinstall and interrupted upgrade.
5. Validate DHCP/DNS/route/UTM/SD-WAN behavior on actual network namespaces or controlled lab networks.
6. Archive exact build logs and hashes for rollback and incident response.

**Do not infer** production readiness from the fast 71-check source preflight or nine mocked Chromium provider tests; those were UX7 source-level checks, not full ISO evidence.

```sh
# Useful non-invasive post-build inspection (replace path):
sha256sum /path/to/generated/aegis.iso
file /path/to/generated/aegis.iso
```

If the builder rejects an unexpected source inventory, do not turn off hash enforcement. Reuse an intact documented source package, or deliberately create a new source inventory and builder release.

---

**UX7 implementation references:** `README-M38-UX7.md`, `appliance/buildroot/configs/aegis_x86_64_defconfig`, `appliance/buildroot/board/x86_64/post-image.sh`.
