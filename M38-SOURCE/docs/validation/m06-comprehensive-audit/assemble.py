#!/usr/bin/env python3
"""Assemble the complete audit without dropping source fragments or path rows."""
import hashlib
import json
import os
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUTPUT = ROOT / "docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md"
FRAGMENTS = [
    HERE / "INTRODUCTION.md",
    HERE / "SERVICE-CONTROLS.md",
    ROOT / "docs/validation/m06-feature-audit-security/SECURITY-FEATURE-AUDIT.md",
    ROOT / "docs/validation/m06-routeros-supplied-package-audit/ROUTING-VPN-OPERATIONS.md",
    HERE / "PROTOCOLS.md",
    HERE / "AI-MANAGEMENT-OS.md",
    HERE / "QUALIFICATION.md",
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rebase_links(text, source):
    def replace(match):
        label, destination = match.groups()
        if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", destination) or destination.startswith("#"):
            return match.group(0)
        path, separator, fragment = destination.partition("#")
        resolved = (source.parent / path).resolve()
        if not resolved.is_relative_to(ROOT):
            raise ValueError("source link escapes repository: " + destination)
        relative = Path(os.path.relpath(resolved, OUTPUT.parent)).as_posix()
        return f"[{label}]({relative}{separator}{fragment})"
    return re.sub(r"\[([^\]]*)\]\(([^)\s]+)\)", replace, text)


def cell(value):
    return str(value).replace("|", "&#124;").replace("\r", " ").replace("\n", " ")


def main():
    pieces, bindings = [], []
    for index, path in enumerate(FRAGMENTS):
        raw = path.read_bytes()
        text = rebase_links(raw.decode("utf-8"), path)
        if index:
            text = re.sub(r"(?m)^(#{1,5}) ", r"#\1 ", text)
        pieces.append(text.strip())
        bindings.append({"path": path.relative_to(ROOT).as_posix(), "bytes": len(raw), "sha256": sha(raw)})
    program_path = ROOT / "docs/validation/m06-routeros-supplied-package-audit/PROGRAM-PATHS.json"
    raw = program_path.read_bytes()
    programs = json.loads(raw)
    assert len(programs["entries"]) == programs["count"] == 101
    appendix = [
        "## Supplied program-path cross-reference",
        "",
        "All 101 regular-file/symlink entries under the observed nova/bin trees are listed below. Matrix identifiers refer to the detailed routing/VPN/operations chapter. A cross-reference identifies a comparison topic, not runtime equivalence. Paths with no established mapping remain opaque. The complete 893-entry filesystem inventory is retained separately; neither this table nor the static inventory proves proprietary behavior.",
        "",
        "| Observed package path | Kind | Bytes / target | Matrix topics |",
        "| --- | --- | --- | --- |",
    ]
    for row in programs["entries"]:
        detail = row.get("target") if row["kind"] == "symlink" else row.get("bytes")
        mapping = ", ".join(row.get("direct_matrix_rows", [])) or "Opaque role; no equivalence claim"
        appendix.append("| " + " | ".join(cell(v) for v in [row["path"], row["kind"], detail, mapping]) + " |")
    appendix += [
        "",
        "Source: [complete static inventory](validation/m06-routeros-supplied-package-audit/reproduced-inventory.json) and [program index](validation/m06-routeros-supplied-package-audit/PROGRAM-PATHS.json).",
    ]
    pieces.append("\n".join(appendix))
    bindings.append({"path": program_path.relative_to(ROOT).as_posix(), "bytes": len(raw), "sha256": sha(raw)})
    complete = "\n\n".join(pieces) + "\n"
    OUTPUT.write_text(complete, encoding="utf-8")
    for record in bindings:
        if sha((ROOT / record["path"]).read_bytes()) != record["sha256"]:
            raise RuntimeError("fragment changed during assembly")
    receipt = {"schema": 1, "output": OUTPUT.relative_to(ROOT).as_posix(), "bytes": OUTPUT.stat().st_size,
               "sha256": sha(OUTPUT.read_bytes()), "fragment_bindings": bindings,
               "complete_program_rows": 101, "qualification_is_reported_in_content": True}
    (HERE / "ASSEMBLY.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({key: receipt[key] for key in ["output", "bytes", "sha256", "complete_program_rows"]}))


if __name__ == "__main__":
    main()
