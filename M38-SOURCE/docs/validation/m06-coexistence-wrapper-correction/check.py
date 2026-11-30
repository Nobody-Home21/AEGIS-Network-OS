#!/usr/bin/env python3
"""Read-only source/argv/mountinfo controls; never invokes mount or unshare."""
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
BASE = REPO.parent.parent
BUSYBOX = BASE / "aegis-tools/debian-root/usr/bin/busybox"
WRAPPER = REPO / "appliance/validation/coexistence-native-selftest.sh"


def identity(path):
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, timeout=10, **kwargs)


def without_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def main():
    assert identity(BUSYBOX)["sha256"] == "7ae95c260622412ceba6eb9f45d68f616cdc091a1d71d6c0a08b5875bb2c31dd"
    assert identity(WRAPPER)["sha256"] == "30d6edd0598b70227bace075139f6837f7e75149682eb940e77608cb393964ea"
    assert identity(HERE / "coexistence-before.sh")["sha256"] == "90a65cf847dff0ea9effe532a038c1e24d1a2d4705eee6f45015f5686dda16a0"
    before = (HERE / "coexistence-before.sh").read_text()
    after = WRAPPER.read_text()
    old_start = before.index("# This is a private mount namespace")
    old_end = before.index('test -d "$fixture"', old_start)
    new_start = after.index("# This is a private mount namespace")
    new_end = after.index('test -d "$fixture"', new_start)
    new_block = after[new_start:new_end]
    reconstructed = after[:new_start] + before[old_start:old_end] + after[new_end:]
    reconstructed = reconstructed.replace(
        '"$bb" mount -o remount,bind,ro,nodev,nosuid "$fixture" "$media"',
        '"$bb" mount -o remount,bind,ro,nodev,nosuid "$media"',
    )
    assert reconstructed == before
    assert new_block.count('"$bb" mount -o make-rprivate /') == 1
    match = re.search(r"awk '\n(.*?)\n' /proc/self/mountinfo", new_block, re.S)
    assert match
    guard = match[1]
    assert after.index('"$bb" mount -o make-rprivate /') < after.index("/proc/self/mountinfo") < after.index('"$bb" mount -o bind')
    source = (HERE / "mount.c").read_text()
    assert identity(HERE / "mount.c")["sha256"] == "cda9e18349091e880ab6704d522dbae53c493f33e5e0f33a8387e01b33dd2f40"
    # All four conditional table groups are enabled in the signed static config.
    config = (HERE / "debian/config/pkg/static").read_text()
    for feature in ["DESKTOP", "FEATURE_MOUNT_LOOP", "FEATURE_MOUNT_FSTAB", "FEATURE_MOUNT_FLAGS"]:
        assert f"CONFIG_{feature}=y\n" in config
    raw_flags = source.split("static const int32_t mount_options[] ALIGN4 = {", 1)[1].split("};", 1)[0]
    raw_flags = re.sub(r"IF_[A-Z_]+\(", "", without_comments(raw_flags)).replace(")", "")
    flags = [x.strip() for x in raw_flags.split(",") if x.strip()]
    raw_names = source.split("static const char mount_option_str[] ALIGN1 =", 1)[1].split(";", 1)[0]
    strings = re.findall(r'"((?:[^"\\]|\\.)*)"', without_comments(raw_names))
    names = "".join(bytes(x, "utf8").decode("unicode_escape") for x in strings).split("\0")
    assert names.pop() == ""
    assert len(names) == len(flags) == 47
    table = dict(zip(names, flags))
    assert "rprivate" not in table
    assert table["make-rprivate"] == "MS_PRIVATE|MS_RECURSIVE"
    for name, flag in [("remount", "MS_REMOUNT"), ("bind", "MS_BIND"),
                       ("ro", "MS_RDONLY"), ("nodev", "MS_NODEV"), ("nosuid", "MS_NOSUID")]:
        assert table[name] == flag
    assert b"\0make-rprivate\0" in BUSYBOX.read_bytes()
    assert b"\0rprivate\0" not in BUSYBOX.read_bytes()
    # This is source branch analysis, not an execution of the privileged utility.
    special = source.index("// If we have a shared subtree flag, don't worry about fstab or mtab.")
    lookup = source.index('fstab = setmntent(fstabname, "r");')
    assert special < lookup
    assert 'rc = verbose_mount("", argv[0], "", cmdopt_flags, "");' in source[special:lookup]
    assert source.index("if (argv[1]) {") < special
    mount_commands = [x for x in after.splitlines() if x.startswith('"$bb" mount ')]
    assert len(mount_commands) == 3
    expected_args = [
        ["mount", "-o", "make-rprivate", "/"],
        ["mount", "-o", "bind", "/read only fixture", "/tmp/owned media"],
        ["mount", "-o", "remount,bind,ro,nodev,nosuid", "/read only fixture", "/tmp/owned media"],
    ]
    # The named shell function is the only invoked command: no mount applet.
    capture_script = """set -eu
bb=capture
fixture='/read only fixture'
media='/tmp/owned media'
capture() { printf '%s\\0' "$@"; printf '\\n'; }
""" + "\n".join(mount_commands) + "\n"
    observations = []
    for label, shell in [("host-sh", ["/bin/sh"]), ("exact-busybox-sh", [str(BUSYBOX), "sh"])]:
        syntax = run(shell + ["-n", str(WRAPPER)])
        assert syntax.returncode == 0, syntax.stderr
        result = run(shell, input=capture_script.encode())
        assert result.returncode == 0 and not result.stderr
        records = [[x.decode() for x in line.split(b"\0")[:-1]] for line in result.stdout.splitlines()]
        assert records == expected_args, records
        observations.append({"shell": label, "syntax_passed": True,
                             "captured_mount_argv": records, "mount_executed": False})
    root = "101 100 0:1 / / ro - squashfs /dev/root ro\n"
    child = "102 101 0:2 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n"
    cases = [
        ("private-root", root, True),
        ("all-private", root + child, True),
        ("root-shared", root.replace("ro -", "ro shared:77 -", 1), False),
        ("child-shared", root + child.replace("nodev -", "nodev shared:77 -", 1), False),
        ("root-slave", root.replace("ro -", "ro master:77 -", 1), False),
        ("child-slave", root + child.replace("nodev -", "nodev master:77 -", 1), False),
        ("propagated-child", root + child.replace("nodev -", "nodev propagate_from:77 -", 1), False),
        ("unbindable-child", root + child.replace("nodev -", "nodev unbindable -", 1), False),
        ("empty", "", False),
        ("missing-root", child, False),
        ("truncated-root", "101 100 0:1 / / ro\n", False),
        ("missing-separator", root.replace(" - ", " x "), False),
        ("missing-fs-fields", "101 100 0:1 / / ro - squashfs\n", False),
        ("malformed-child", root + "102 101 0:2 / /run\n", False),
        ("optional-fields-only", root.replace("/dev/root", "shared:source-name"), True),
        ("escaped-path-private", root + child.replace("/run ", "/run\\040private "), True),
        ("both-shared-and-slave", root.replace("ro -", "ro shared:77 master:88 -", 1), False),
        ("invalid-sharing-value-still-refused", root.replace("ro -", "ro shared:notnumeric -", 1), False),
    ]
    guard_results = []
    for label, awk in [("host-awk", ["awk"]), ("exact-busybox-awk", [str(BUSYBOX), "awk"])]:
        for name, text, accepted in cases:
            result = run(awk + [guard], input=text.encode())
            assert not result.stdout and not result.stderr, (label, name, result.stderr)
            assert (result.returncode == 0) == accepted, (label, name, result.returncode)
            guard_results.append({"interpreter": label, "case": name,
                                  "expected_accept": accepted, "exit": result.returncode, "passed": True})
    review = {
        "schema_version": 1, "result": "PASS", "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "scope": "Exact signed-source option mapping, shell argv capture using an inert function, and synthetic mountinfo refusals only",
        "reviewer": "geo_qos_implementation", "before": identity(HERE / "coexistence-before.sh"),
        "after": identity(WRAPPER), "review_script": identity(Path(__file__)),
        "source_review": identity(HERE / "SOURCE-REVIEW.json"), "source_table_entries": len(table),
        "shell_controls": observations, "mountinfo_controls": guard_results,
        "mountinfo_controls_passed": len(guard_results),
        "exact_delta": "Propagation option/comment and readback block, plus explicit source for bind remount; all other bytes reconstruct the original wrapper exactly",
        "namespace_checks_readonly_media_guards_hashes_and_rust_arguments_unchanged": True,
        "host_mounts_executed": False, "new_guest_executed": False, "native_case_pass_claimed": False,
        "new_checks_added_to_frozen591": False,
        "limits": ["Actual mount propagation and the Rust coexistence case require the separately recorded guest retry.",
                   "The source-table and shell-argv checks do not execute the mount applet or prove a kernel mount result."],
    }
    destination = HERE / "INDEPENDENT-REVIEW.json"
    assert not destination.exists()
    destination.write_text(json.dumps(review, indent=2) + "\n")
    print(json.dumps({"result": "PASS", "mountinfo_checks": len(guard_results),
                      "shells": len(observations), "receipt": identity(destination)}, indent=2))


if __name__ == "__main__":
    main()
