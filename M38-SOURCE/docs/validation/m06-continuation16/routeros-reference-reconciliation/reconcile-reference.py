#!/usr/bin/env python3
"""Metadata-only inspection of the exact supplied FAT image and duplicate NPKs.

Never mount filesystems, execute/import vendor code, or save decoded vendor files.
Uses trusted mtools for FAT reads and the existing bounded SquashFS metadata reader.
All regular-file payloads are hashed as bounded blocks, including the large Python
interpreter; only metadata, content hashes and ELF-header fields are retained.
"""
import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zlib

sys.dont_write_bytecode = True
IMAGE_SHA = "7f8fee513d4572e11ee8427d517e01ee81272c7daadf7bfd62a50648e4f5abaa"
SYSTEM_SHA = "f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2"
PARSER_SHA = "94a7ae2d2458c49441f34dccd4b7c146037e2cdb891c9ec535505fa848875c45"
MIB = 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def binding(path):
    path = Path(path)
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": digest}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def elf_header(prefix):
    if len(prefix) < 20 or prefix[:4] != b"\x7fELF":
        return None
    if prefix[4] not in (1, 2) or prefix[5] not in (1, 2):
        raise ValueError("unsupported ELF header class/byte-order")
    order = "<" if prefix[5] == 1 else ">"
    return {"class": prefix[4], "bits": 32 if prefix[4] == 1 else 64,
            "endianness": prefix[5], "type": struct.unpack_from(order + "H", prefix, 16)[0],
            "machine": struct.unpack_from(order + "H", prefix, 18)[0],
            "scope": "header bytes only; not execution or complete executable validation"}


def file_blocks(reader, row, m):
    """The existing decoder's format with streaming and explicit larger budgets."""
    size = row["bytes"]
    if row["kind"] != "file" or size > 32 * MIB:
        raise ValueError("regular file exceeds the 32 MiB per-file bound")
    block_size = reader.super["block_size"]
    fragment = row["fragment"]
    full = size // block_size if fragment != 0xffffffff else (size + block_size - 1) // block_size
    start = reader.super["inode_table"] + (row["inode_ref"] >> 16)
    offset = row["inode_ref"] & 0xffff
    desc = reader.metadata(start, offset, row["block_list_offset"] + 4 * full)[row["block_list_offset"]:]
    pos, emitted = row["data_start"], 0
    for index in range(full):
        word, = m.unpack("<I", desc, 4 * index)
        count, expected = word & 0xffffff, min(block_size, size - emitted)
        if not count:
            block = bytes(expected)
        else:
            raw = m.take(reader.data, pos, count)
            block = raw if word & 0x1000000 else m.xz(raw, block_size)
            pos += count
        if len(block) != expected:
            raise ValueError("decoded data-block size differs")
        emitted += len(block)
        yield block
    remaining = size - emitted
    if remaining:
        if fragment == 0xffffffff or fragment >= reader.super["fragment_count"]:
            raise ValueError("fragment id outside table")
        table, = m.unpack("<Q", reader.data, reader.super["fragment_table"] + (fragment // 512) * 8)
        pos, word, _ = m.unpack("<QII", reader.metadata(table, (fragment % 512) * 16, 16))
        raw = m.take(reader.data, pos, word & 0xffffff)
        block = raw if word & 0x1000000 else m.xz(raw, block_size)
        part = m.take(block, row["fragment_offset"], remaining)
        emitted += len(part)
        yield part
    if emitted != size:
        raise ValueError("decoded file size differs")


def package(data, image_path, m, aggregate):
    if len(data) > 64 * MIB or m.unpack("<2I", data) != (0xbad0f11e, len(data) - 8):
        raise ValueError("NPK header/input bound")
    sections, offset, reader, compressed_records = [], 8, None, []
    while offset < len(data):
        if len(sections) >= 4096:
            raise ValueError("section-count bound")
        typ, size = m.unpack("<HI", data, offset)
        payload = m.take(data, offset + 6, size)
        section = {"type": typ, "header_offset": offset, "payload_offset": offset + 6,
                   "bytes": size, "sha256": sha(payload)}
        if typ in (2, 16, 23, 24) and size < 256:
            section["text"] = payload.decode("ascii", "replace")
        if typ == 1:
            section.update(package_name=payload[:16].rstrip(b"\0").decode("ascii"),
                           version_bytes_hex=payload[16:20].hex())
        if payload.startswith(b"hsqs"):
            if reader is not None:
                raise ValueError("multiple filesystems are outside this profile")
            reader = m.SquashMetadata(payload)
            reader.walk(reader.super["root_inode"])
        if typ == 4 and payload.startswith(b"\x78"):
            dec = zlib.decompressobj()
            expanded = dec.decompress(payload, 64 * MIB + 1)
            if len(expanded) > 64 * MIB or not dec.eof or dec.unconsumed_tail or dec.unused_data:
                raise ValueError("bounded zlib stream rejected")
            section.update(zlib_decoded_bytes=len(expanded), zlib_decoded_sha256=sha(expanded))
            pos = 0
            while pos < len(expanded):
                if len(compressed_records) >= 128:
                    raise ValueError("zlib record bound")
                header = m.take(expanded, pos, 30)
                count, name_len = m.unpack("<IH", header, 24)
                if name_len > 4096:
                    raise ValueError("zlib name bound")
                name = m.take(expanded, pos + 30, name_len).decode("utf-8", "strict")
                content = m.take(expanded, pos + 30 + name_len, count)
                record = {"decoded_header_offset": pos, "name": name, "bytes": count,
                          "sha256": sha(content)}
                elf = elf_header(content[:64])
                if elf:
                    record["elf"] = elf
                compressed_records.append(record)
                pos += 30 + name_len + count
            section["decoded_records"] = compressed_records.copy()
        sections.append(section)
        offset += 6 + size
    if offset != len(data) or reader is None:
        raise ValueError("NPK consumption/filesystem mismatch")
    metadata = [dict(row) for row in reader.rows]
    filesystem, programs, decoded = [], [], 0
    for row in metadata:
        result = dict(row)
        if row["kind"] == "file":
            decoded += row["bytes"]
            aggregate[0] += row["bytes"]
            if decoded > 128 * MIB or aggregate[0] > 256 * MIB:
                raise ValueError("cumulative decoded-file budget exceeded")
            digest, prefix = hashlib.sha256(), b""
            for block in file_blocks(reader, row, m):
                digest.update(block)
                prefix = (prefix + block[:max(0, 64 - len(prefix))])[:64]
            result["sha256"] = digest.hexdigest()
            elf = elf_header(prefix)
            if elf:
                result["elf"] = elf
            result["header_kind"] = "ELF" if elf else "shebang" if prefix.startswith(b"#!") else "other"
        filesystem.append(result)
        reasons = []
        if row["kind"] != "directory":
            if "/bin/" in row["path"] or "/sbin/" in row["path"]:
                reasons.append("bin_or_sbin_path")
            if row["kind"] == "file" and int(row["mode_octal"], 8) & 0o111:
                reasons.append("executable_mode")
            if result.get("elf"):
                reasons.append("elf_header")
        if reasons:
            programs.append({k: result[k] for k in ("path", "kind", "bytes", "mode_octal", "target", "sha256", "elf", "header_kind") if k in result} | {"selection_reasons": reasons, "runtime_role": "not established by metadata"})
    names = [s for s in sections if "package_name" in s]
    if len(names) != 1:
        raise ValueError("package-name record ambiguity")
    return {
        "image_path": image_path, "source_bytes": len(data), "source_sha256": sha(data),
        "package_name": names[0]["package_name"], "version_bytes_hex": names[0]["version_bytes_hex"],
        "supplied_media_filename_version_label": "7.24",
        "architecture_labels": [s["text"] for s in sections if s["type"] == 16 and s.get("bytes", 0) > 1],
        "channel_labels": [s["text"] for s in sections if s["type"] == 24],
        "embedded_description_labels": [s["text"] for s in sections if s["type"] == 2],
        "section_count": len(sections), "sections": sections,
        "squashfs_superblock": reader.super, "filesystem_entries": len(filesystem),
        "inode_refs_seen": len(reader.inodes),
        "entry_kinds": dict(collections.Counter(r["kind"] for r in filesystem)),
        "regular_file_bytes_hashed": decoded, "metadata_decoded_bytes": reader.decoded_bytes,
        "filesystem_inventory": filesystem, "program_inventory": programs,
        "program_inventory_count": len(programs),
        "_original_metadata": metadata,
        "limits": {"signature_authenticated": False, "vendor_code_executed": False,
                   "vendor_code_imported": False, "decoded_vendor_files_saved": False,
                   "filesystem_mounted": False, "runtime_features_qualified": False,
                   "symlink_targets_followed": False},
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--reference-dir", type=Path, required=True)
    ap.add_argument("--tools-root", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    args = ap.parse_args()
    out = args.output_dir
    if (out / "RESULTS.json").exists():
        raise ValueError("refusing to replace a completed evidence receipt; choose a new output directory")
    out.mkdir(parents=True, exist_ok=True)
    image = args.reference_dir / "install-image-7.24.img"
    externals = [args.reference_dir / n for n in ("routeros-7.24 (1).npk", "routeros-7.24 (1)(1).npk")]
    inputs = [binding(p) for p in [image, *externals]]
    if inputs[0]["bytes"] != 128 * MIB or inputs[0]["sha256"] != IMAGE_SHA:
        raise ValueError("image identity mismatch")
    if any(x["sha256"] != SYSTEM_SHA for x in inputs[1:]):
        raise ValueError("external NPK identity mismatch")
    for p in [image, *externals]:
        if not stat.S_ISREG(p.lstat().st_mode):
            raise ValueError("input is not an ordinary file")
    parser = args.repo / "scripts/inspect-npk.py"
    parser_binding = binding(parser)
    if parser_binding["sha256"] != PARSER_SHA:
        raise ValueError("existing metadata parser identity differs")
    spec = importlib.util.spec_from_file_location("trusted_npk_metadata", parser)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    tool_paths = {n: args.tools_root / "usr/bin" / n for n in ("mdir", "mcopy")}
    env = dict(os.environ, LD_LIBRARY_PATH=str(args.tools_root / "usr/lib/x86_64-linux-gnu"), LC_ALL="C")
    def run(name, arguments):
        proc = subprocess.run([str(tool_paths[name]), *arguments], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True, timeout=30)
        if len(proc.stdout) > 64 * MIB or len(proc.stderr) > MIB:
            raise ValueError("mtools output bound")
        return proc.stdout
    directory = run("mdir", ["-b", "-/", "-a", "-i", str(image), "::"]).decode("utf-8")
    (out / "fat-directory.txt").write_text(directory)
    paths = directory.splitlines()
    if len(paths) > 4096 or len(paths) != len(set(paths)):
        raise ValueError("FAT path bound or duplicates")
    if any(not p.startswith("::/") or ".." in p.split("/") or "\x00" in p for p in paths):
        raise ValueError("unexpected FAT pathname")
    with image.open("rb") as f:
        boot = f.read(512)
        bps, = struct.unpack_from("<H", boot, 11)
        reserved, = struct.unpack_from("<H", boot, 14)
        fat_sectors, = struct.unpack_from("<I", boot, 36)
        fat_count = boot[16]
        total, = struct.unpack_from("<I", boot, 32)
        if boot[510:512] != b"\x55\xaa" or bps != 512 or total * bps != inputs[0]["bytes"]:
            raise ValueError("whole-image boot/BPB geometry mismatch")
        if struct.unpack_from("<H", boot, 17)[0] or struct.unpack_from("<H", boot, 22)[0] or fat_count != 2:
            raise ValueError("observed FAT32 geometry mismatch")
        f.seek(reserved * bps)
        fat0, fat1 = f.read(fat_sectors * bps), f.read(fat_sectors * bps)
    bpb = {"volume_offset_bytes": 0, "oem_id": boot[3:11].decode("ascii"),
           "bytes_per_sector": bps, "sectors_per_cluster": boot[13],
           "reserved_sectors": reserved, "fat_count": fat_count, "sectors_per_fat": fat_sectors,
           "total_sectors": total, "hidden_sectors": struct.unpack_from("<I", boot, 28)[0],
           "root_cluster": struct.unpack_from("<I", boot, 44)[0],
           "volume_label": boot[71:82].decode("ascii").rstrip(), "filesystem_label": boot[82:90].decode("ascii").rstrip(),
           "volume_serial_hex": format(struct.unpack_from("<I", boot, 67)[0], "08x"),
           "fat_copies_equal": fat0 == fat1,
           "interpretation": "FAT32 volume begins at byte 0 and covers the image; partition-table interpretations of boot code are not used."}
    if not bpb["fat_copies_equal"]:
        raise ValueError("FAT copies differ")
    rows, packages, aggregate, raw_system = [], [], [0], None
    for path in paths:
        if path.endswith("/"):
            rows.append({"path": path[2:-1], "kind": "directory"})
            continue
        data = run("mcopy", ["-i", str(image), path, "-"])
        record = {"path": path[2:], "kind": "file", "bytes": len(data), "sha256": sha(data)}
        if path.lower().endswith(".npk"):
            value = package(data, path[2:], m, aggregate)
            if value["package_name"] == "system":
                raw_system = data
            packages.append(value)
            record["package_name"] = value["package_name"]
        elif path.lower().endswith((".cfg", ".conf", ".scr")) and len(data) <= 4096:
            record["configuration_text"] = data.decode("utf-8", "strict")
        rows.append(record)
    packages.sort(key=lambda p: int(Path(p["image_path"]).stem))
    if len(packages) != 15 or [p["image_path"] for p in packages] != [f"/{i}.npk" for i in range(1, 16)]:
        raise ValueError("unexpected package inventory")
    if raw_system is None or not all(raw_system == p.read_bytes() for p in externals):
        raise ValueError("image system NPK is not byte-identical to the external NPKs")
    historical_path = args.repo / "docs/validation/m06-routeros-supplied-package-audit/reproduced-inventory.json"
    historical = json.loads(historical_path.read_text())
    system = next(p for p in packages if p["package_name"] == "system")
    historical_equal = system["_original_metadata"] == historical["filesystem_inventory"]
    if not historical_equal or historical["source_sha256"] != SYSTEM_SHA:
        raise ValueError("historical system filesystem inventory mismatch")
    content_index = collections.defaultdict(list)
    program_rows = []
    for p in packages:
        p.pop("_original_metadata")
        label = p["package_name"]
        for entry in p["filesystem_inventory"]:
            if entry["kind"] == "file":
                content_index[(entry["bytes"], entry["sha256"])].append({"package": label, "path": entry["path"], "container": "squashfs"})
        for section in p["sections"]:
            for entry in section.get("decoded_records", []):
                if entry["bytes"]:
                    content_index[(entry["bytes"], entry["sha256"])].append({"package": label, "path": entry["name"], "container": "zlib_record"})
        program_rows.extend({"package": label, "image_package_path": p["image_path"], **entry} for entry in p["program_inventory"])
        write_json(out / f"package-{label}.json", p)
    matches = []
    for row in rows:
        if row["kind"] == "file" and "package_name" not in row:
            hits = content_index.get((row["bytes"], row["sha256"]), [])
            if hits:
                matches.append({"image_file": row["path"], "matches": hits})
    shared = [{"bytes": key[0], "sha256": key[1], "locations": locations}
              for key, locations in content_index.items() if len({v["package"] for v in locations}) > 1]
    totals = collections.Counter()
    for p in packages:
        totals.update(p["entry_kinds"])
    summary_fields = ("image_path", "package_name", "source_bytes", "source_sha256", "version_bytes_hex",
                      "architecture_labels", "channel_labels", "section_count", "filesystem_entries",
                      "entry_kinds", "program_inventory_count", "regular_file_bytes_hashed")
    summary = [{k: p[k] for k in summary_fields} for p in packages]
    write_json(out / "IMAGE-INVENTORY.json", {"image": inputs[0], "fat32_bpb": bpb, "entries": rows,
               "entry_count": len(rows), "scope": "all live FAT directory entries; no deleted/unallocated-sector forensic claim"})
    write_json(out / "PACKAGE-SUMMARY.json", {"packages": summary})
    write_json(out / "PROGRAM-INVENTORY.json", {"selection": "all ELF-header regular files, executable-mode regular files, and non-directory bin/sbin paths; symlinks are never followed", "entry_count": len(program_rows), "entries": program_rows})
    write_json(out / "CONTENT-COMPARISON.json", {"system_image_external_full_stream_equal": True,
               "system_historical_filesystem_metadata_equal": historical_equal,
               "historical_inventory": binding(historical_path), "image_boot_file_matches": matches,
               "cross_package_equal_regular_file_contents": shared,
               "limits": "Content matches do not establish runtime mount order, installation selection or feature equivalence."})
    final_inputs = [binding(p) for p in [image, *externals]]
    if final_inputs != inputs or binding(parser) != parser_binding:
        raise ValueError("reference/parser changed during inspection")
    result = {"schema_version": 1, "result": "STATIC_REFERENCE_RECONCILIATION_PASS",
              "recorded_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "inputs": inputs, "inputs_unchanged": True, "inspector": binding(__file__),
              "existing_metadata_reader": parser_binding,
              "mtools": {k: binding(v.resolve()) for k, v in tool_paths.items()},
              "image_live_file_count": sum(r["kind"] == "file" for r in rows),
              "image_live_directory_count": sum(r["kind"] == "directory" for r in rows),
              "image_package_count": len(packages),
              "distinct_package_sha256_count": len({p["source_sha256"] for p in packages}),
              "external_npk_count": len(externals), "external_distinct_package_count": 1,
              "additional_package_contents_beyond_external_system": 14,
              "filesystem_entry_count_sum_not_union": sum(p["filesystem_entries"] for p in packages),
              "entry_kinds_sum_not_union": dict(totals), "regular_file_bytes_hashed": aggregate[0],
              "program_metadata_entries": len(program_rows),
              "system_image_external_full_stream_equal": True,
              "system_historical_filesystem_metadata_equal": historical_equal,
              "bounds": {"npk_bytes":64*MIB,"individual_file_decoded_bytes":32*MIB,
                         "per_package_file_decoded_bytes":128*MIB,"aggregate_file_decoded_bytes":256*MIB},
              "limits": {"vendor_code_executed":False,"vendor_code_imported":False,"filesystem_mounted":False,
                         "decoded_vendor_files_saved":False,"symlink_targets_followed":False,
                         "vendor_signatures_authenticated":False,"runtime_features_qualified":False}}
    write_json(out / "RESULTS.json", result)
    print(json.dumps({k: result[k] for k in ("result", "image_package_count", "distinct_package_sha256_count", "additional_package_contents_beyond_external_system", "filesystem_entry_count_sum_not_union", "entry_kinds_sum_not_union", "regular_file_bytes_hashed", "program_metadata_entries")}))


if __name__ == "__main__":
    main()
