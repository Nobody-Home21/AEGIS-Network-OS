//! Read-only observations of the appliance's boot and persistence contract.
//!
//! An installer message alone does not prove that controller writes survive a
//! reboot. Persistence requires the expected state mount, a matching block
//! device identity, a writable filesystem and the controller directory on it.
use serde_json::{json, Value};
use std::{fs, path::Path};

const STATE_MOUNT: &str = "/var/lib/aegis";
const BOOT_MOUNT: &str = "/run/aegis/boot";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RootIntegrityReceipt {
    layout: String,
    verified: bool,
    sha256: String,
    source: String,
    root_read_only: bool,
    secure_boot_verified: bool,
}

fn immutable_root_observation(
    mountinfo: &str,
    layout: Option<&str>,
    receipt: Option<&str>,
    boot_digest: Option<&str>,
) -> Value {
    let root = mount_at(mountinfo, "/");
    let receipt =
        receipt.and_then(|value| serde_json::from_str::<RootIntegrityReceipt>(value).ok());
    let valid_receipt = receipt.as_ref().is_some_and(|value| {
        value.layout == "squashfs-v1"
            && value.verified
            && value.root_read_only
            && !value.secure_boot_verified
            && matches!(value.source.as_str(), "installed" | "optical")
            && value.sha256.len() == 64
            && value
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && boot_digest.map(str::trim) == Some(value.sha256.as_str())
    });
    let mounted_immutable = root.as_ref().is_some_and(|mount| {
        mount.root == "/" && mount.filesystem == "squashfs" && mount.read_only
    });
    let verified =
        layout.map(str::trim) == Some("squashfs-v1") && valid_receipt && mounted_immutable;
    json!({"layout":layout.map(str::trim),
        "filesystem":root.as_ref().map(|mount|mount.filesystem.as_str()),
        "mount_source":root.as_ref().map(|mount|mount.source.as_str()),
        "read_only":root.as_ref().map(|mount|mount.read_only),
        "verified_at_boot":verified,
        "status":if verified {"verified_immutable"} else {"unverified"},
        "boot_receipt_valid":valid_receipt,
        "payload_sha256":receipt.as_ref().filter(|_|valid_receipt).map(|value|value.sha256.as_str()),
        "payload_origin":receipt.as_ref().filter(|_|valid_receipt).map(|value|value.source.as_str()),
        "verification":"SHA-256 checked by the early boot stage before root mount; current mount properties observed independently",
        "continuous_block_verification":false,"secure_boot_verified":false})
}

fn release_identity(input: &str) -> Option<crate::updates::Release> {
    // Factory slots contain a Release; signed-update slots contain a Manifest.
    // Typed parsing rejects duplicate/unknown fields in either representation.
    let release = serde_json::from_str::<crate::updates::Release>(input)
        .ok()
        .or_else(|| {
            serde_json::from_str::<crate::updates::Manifest>(input)
                .ok()
                .map(|manifest| manifest.release)
        })?;
    (release.schema_version == 1
        && release.product == "aegis-network-os"
        && release.architecture == "x86_64"
        && release.compatibility == crate::updates::COMPATIBILITY
        && release.sequence > 0
        && release.state_schema > 0
        && !release.version.is_empty()
        && release.version.len() <= 64
        && release
            .version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)))
    .then_some(release)
}

fn confirmed_slot(input: &str) -> Option<&str> {
    if !input.starts_with("# GRUB Environment Block\n") {
        return None;
    }
    let slots = input
        .lines()
        .filter_map(|line| line.strip_prefix("aegis_good="))
        .collect::<Vec<_>>();
    match slots.as_slice() {
        [slot @ ("a" | "b")] => Some(*slot),
        _ => None,
    }
}

fn compatibility_decision(
    installed_boot: bool,
    running: Option<crate::updates::Release>,
    last_good_slot: Option<&str>,
    installed: Option<crate::updates::Release>,
) -> Value {
    let matches = running
        .as_ref()
        .zip(installed.as_ref())
        .is_some_and(|(a, b)| a == b);
    let (allowed, status, reason) = if installed_boot {
        (
            true,
            "installed_boot",
            "The installed slot controls state and the existing A/B trial workflow.",
        )
    } else if matches && last_good_slot.is_some() {
        (
            true,
            "matching_release",
            "The booted media and the installed last-good slot have identical release and state identities.",
        )
    } else if running.is_some() && installed.is_some() && last_good_slot.is_some() {
        (
            false,
            "different_release",
            "The releases differ. ISO storage discovery checks the state generation and saved configuration before opening a volatile live view.",
        )
    } else {
        (
            false,
            "unverified_release",
            "The installed last-good release could not be verified. Installed settings are preserved; this media session uses fresh RAM state.",
        )
    };
    let legacy_schema = installed.as_ref().map(|r| r.state_schema).filter(|n| (1..=3).contains(n));
    let migration_available = !allowed
        && !installed_boot
        && legacy_schema.is_some()
        && running.as_ref().is_some_and(|r| r.state_schema == 4)
        && installed.as_ref().zip(running.as_ref()).is_some_and(|(old, new)|
            old.product == new.product
                && old.architecture == new.architecture
                && old.compatibility == new.compatibility
                && old.sequence < new.sequence);
    json!({"schema_version":1,"state_reuse_allowed":allowed,"status":status,"reason":reason,
        "running_release":running,"installed_release":installed,"last_good_slot":last_good_slot,
        "identity_check_only":true,
        "migration":{"eligible_for_review":migration_available,
            "strategy":if migration_available {"fresh_blank_disk_then_authenticated_encrypted_backup_restore"} else {"none"},
            "in_place_upgrade_allowed":false,
            "old_disk_must_remain_detached_and_unmodified":true,
            "old_state_schema":legacy_schema,
            "requires_validated_backup_and_fresh_native_installation":true}})
}

/// Read-only pre-controller guard. The installer mounts existing boot storage
/// read-only, obtains this decision, and only then decides whether state can be
/// mounted. This neither opens Runtime nor changes disk files or update trust.
pub fn boot_compatibility() -> Value {
    let cmdline = text(Path::new("/proc/cmdline"), 8192).unwrap_or_default();
    let installed_boot = cmdline_value(&cmdline, "aegis.installed=") == Some("1")
        && matches!(cmdline_value(&cmdline, "aegis.slot="), Some("a" | "b"));
    let running =
        text(Path::new("/etc/aegis/release.json"), 16384).and_then(|v| release_identity(&v));
    let selector = text(Path::new("/run/aegis/boot/grub/good.env"), 4096).unwrap_or_default();
    let slot = confirmed_slot(&selector);
    let installed = slot.and_then(|slot| {
        text(
            &Path::new(BOOT_MOUNT)
                .join("slots")
                .join(slot)
                .join("release.json"),
            65536,
        )
        .and_then(|v| release_identity(&v))
    });
    compatibility_decision(installed_boot, running, slot, installed)
}

fn compatibility_observation() -> Value {
    let Some(data) = text(Path::new("/run/aegis/media-compatibility.json"), 16384) else {
        return boot_compatibility();
    };
    let Ok(value) = serde_json::from_str::<Value>(&data) else {
        return boot_compatibility();
    };
    let running = value
        .get("running_release")
        .and_then(|v| release_identity(&v.to_string()));
    let installed = value
        .get("installed_release")
        .and_then(|v| release_identity(&v.to_string()));
    let slot = value
        .get("last_good_slot")
        .and_then(Value::as_str)
        .filter(|v| matches!(*v, "a" | "b"));
    // This saved observation exists only on optical boot; recompute its decision
    // from the bounded identities rather than trusting a stored success flag.
    compatibility_decision(false, running, slot, installed)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mount {
    device: String,
    root: String,
    target: String,
    options: Vec<String>,
    filesystem: String,
    source: String,
    read_only: bool,
}

fn text(path: &Path, maximum: u64) -> Option<String> {
    // Sysfs numeric attributes commonly report a 4096-byte metadata size even
    // when their actual content is a few bytes. Keep the content bound while
    // allowing that kernel-provided size convention.
    let data = crate::storage::read_bounded(path, maximum.max(4096)).ok()?;
    if data.len() as u64 > maximum {
        return None;
    }
    String::from_utf8(data).ok()
}

fn unescape_mount(value: &str) -> Option<String> {
    let mut result = String::new();
    let mut input = value.bytes();
    while let Some(b) = input.next() {
        if b == b'\\' {
            let digits = [input.next()?, input.next()?, input.next()?];
            let value = match &digits {
                b"040" => ' ',
                b"011" => '\t',
                b"012" => '\n',
                b"134" => '\\',
                _ => return None,
            };
            result.push(value);
        } else if b.is_ascii() && !b.is_ascii_control() {
            result.push(b as char);
        } else {
            return None;
        }
    }
    Some(result)
}

fn mount_at(input: &str, target: &str) -> Option<Mount> {
    let mut found = None;
    for line in input.lines().take(4096) {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let before: Vec<_> = left.split_whitespace().collect();
        let after: Vec<_> = right.split_whitespace().collect();
        if before.len() < 6 || after.len() < 3 {
            continue;
        }
        if unescape_mount(before[4]).as_deref() != Some(target) {
            continue;
        }
        // Ambiguous stacked mounts cannot establish persistence in this view.
        if found.is_some() {
            return None;
        }
        let options = before[5].split(',').map(str::to_owned).collect::<Vec<_>>();
        found = Some(Mount {
            device: before[2].to_owned(),
            root: unescape_mount(before[3])?,
            target: target.to_owned(),
            read_only: options.iter().any(|v| v == "ro") || after[2].split(',').any(|v| v == "ro"),
            options,
            filesystem: after[0].to_owned(),
            source: unescape_mount(after[1])?,
        });
    }
    found
}

fn cmdline_value<'a>(input: &'a str, key: &str) -> Option<&'a str> {
    let values = input
        .split_whitespace()
        .filter_map(|item| item.strip_prefix(key))
        .collect::<Vec<_>>();
    match values.as_slice() {
        [value] => Some(*value),
        _ => None,
    }
}

fn block_identity_matches(mount: &Mount) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !mount.source.starts_with("/dev/") || mount.source.len() > 256 {
            return false;
        }
        let Ok(metadata) = fs::metadata(&mount.source) else {
            return false;
        };
        metadata.file_type().is_block_device()
            && mount.device
                == format!(
                    "{}:{}",
                    libc::major(metadata.rdev()),
                    libc::minor(metadata.rdev())
                )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount;
        false
    }
}

fn capacity(path: &str) -> Value {
    #[cfg(target_os = "linux")]
    {
        let Ok(path) = std::ffi::CString::new(path) else {
            return Value::Null;
        };
        let mut value = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // The path is a fixed mount selected above; statvfs does not mutate it.
        if unsafe { libc::statvfs(path.as_ptr(), value.as_mut_ptr()) } != 0 {
            return Value::Null;
        }
        let value = unsafe { value.assume_init() };
        let block = value.f_frsize;
        return json!({"total_bytes":value.f_blocks.saturating_mul(block),
                      "available_bytes":value.f_bavail.saturating_mul(block),
                      "free_bytes":value.f_bfree.saturating_mul(block)});
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Value::Null
    }
}

fn mount_value(mount: Option<&Mount>) -> Value {
    match mount {
        Some(mount) => json!({"mounted":true,"mount_point":mount.target,"source":mount.source,
            "filesystem":mount.filesystem,"read_only":mount.read_only,"options":mount.options,
            "device_identity_matches":block_identity_matches(mount),"capacity":capacity(&mount.target)}),
        None => json!({"mounted":false,"mount_point":null,"source":null,"filesystem":null,
            "read_only":null,"options":[],"device_identity_matches":false,"capacity":null}),
    }
}

fn persistent(mount: Option<&Mount>, block_matches: bool, controller_on_mount: bool) -> bool {
    mount.is_some_and(|mount| {
        mount.target == STATE_MOUNT
            && mount.root == "/"
            && mount.filesystem == "ext4"
            && !mount.read_only
            && block_matches
            && controller_on_mount
    })
}

fn controller_covered_by_state(mountinfo: &str, controller: &Path) -> bool {
    if !controller.starts_with(Path::new(STATE_MOUNT).join("controller")) {
        return false;
    }
    // A nested tmpfs, read-only bind or other overmount can hide the persistent
    // directory while retaining its pathname. Do not infer durability through
    // any such extra mount; the simple dedicated-state layout is the contract.
    !mountinfo
        .lines()
        .filter_map(|line| {
            let (left, _) = line.split_once(" - ")?;
            unescape_mount(left.split_whitespace().nth(4)?)
        })
        .any(|target| {
            let target = Path::new(&target);
            target != Path::new(STATE_MOUNT)
                && target.starts_with(STATE_MOUNT)
                && (controller.starts_with(target) || target.starts_with(controller))
        })
}

fn json_observation(path: &Path, fields: &[&str]) -> Value {
    let Some(data) = text(path, 16 * 1024) else {
        return Value::Null;
    };
    let Ok(value) = serde_json::from_str::<Value>(&data) else {
        return Value::Null;
    };
    let mut observed = serde_json::Map::new();
    for &field in fields {
        let Some(item) = value.get(field) else {
            continue;
        };
        match item {
            Value::String(v) if v.len() <= 1024 && !v.chars().any(char::is_control) => {
                observed.insert(field.to_owned(), item.clone());
            }
            Value::Number(_) | Value::Bool(_) => {
                observed.insert(field.to_owned(), item.clone());
            }
            _ => {}
        }
    }
    Value::Object(observed)
}

fn disk_name(name: &str) -> bool {
    if name.len() > 64
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return false;
    }
    ["vd", "sd", "xvd"].iter().any(|prefix| {
        name.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_lowercase())
        })
    }) || name.strip_prefix("nvme").is_some_and(|suffix| {
        suffix
            .split_once('n')
            .is_some_and(|(controller, namespace)| {
                !controller.is_empty()
                    && !namespace.is_empty()
                    && controller.bytes().all(|c| c.is_ascii_digit())
                    && namespace.bytes().all(|c| c.is_ascii_digit())
            })
    })
}

fn disk_inventory() -> Value {
    let Ok(entries) = fs::read_dir("/sys/class/block") else {
        return json!({"available":false,"devices":[]});
    };
    let mut disks = Vec::new();
    let mut truncated = false;
    for (index, entry) in entries.enumerate() {
        if index >= 256 {
            truncated = true;
            break;
        }
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !disk_name(&name) || entry.path().join("partition").exists() {
            continue;
        }
        let read_number = |name: &str| {
            text(&entry.path().join(name), 128).and_then(|s| s.trim().parse::<u64>().ok())
        };
        let bytes = read_number("size").and_then(|v| v.checked_mul(512));
        let read_only = read_number("ro").map(|v| v != 0);
        let removable = read_number("removable").map(|v| v != 0);
        let logical_sector_bytes = read_number("queue/logical_block_size");
        let supported_geometry = bytes
            .is_some_and(|v| (4 * 1024 * 1024 * 1024..=2_199_023_255_040).contains(&v))
            && logical_sector_bytes == Some(512)
            && read_only == Some(false)
            && removable == Some(false);
        let model = text(&entry.path().join("device/model"), 256).map(|s| {
            s.trim()
                .chars()
                .filter(|v| !v.is_control())
                .take(80)
                .collect::<String>()
        });
        disks.push(json!({"name":name,"device":format!("/dev/{name}"),"bytes":bytes,
            "logical_sector_bytes":logical_sector_bytes,"read_only":read_only,"removable":removable,
            "model":model,"supported_geometry":supported_geometry,
            "blank_verified":false,"selection_note":"Geometry only; blankness, holders, mounts and signatures are checked by the boot installer before any write."}));
        if disks.len() >= 64 {
            truncated = true;
            break;
        }
    }
    disks.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    json!({"available":true,"truncated":truncated,"devices":disks})
}

/// No external commands or writes are performed. Lab mode does not inspect
/// host block devices or claim that an appliance has been installed.
pub fn snapshot(live: bool, controller_dir: &Path) -> Value {
    if !live {
        return json!({"schema_version":1,"mode":"lab","boot":{"source":"lab","firmware":null,"running_slot":null},
            "state":{"persistent":false,"status":"lab","mount_point":null},"boot_storage":{"mounted":false},
            "installation":null,"installer":{"status":"lab","phase":"not_applicable","progress_percent":null,
                "message":"Lab state is stored in the selected host directory; appliance disk installation is available only when booting the appliance image."},
            "disks":{"available":false,"devices":[]},"automatic_installation":false,
            "compatibility":null,"immutable_root":null,
            "next_action":"Boot the ISO and select Install AEGIS to install on an eligible disk."});
    }
    let mountinfo = text(Path::new("/proc/self/mountinfo"), 1024 * 1024).unwrap_or_default();
    let cmdline = text(Path::new("/proc/cmdline"), 8192).unwrap_or_default();
    let state_mount = mount_at(&mountinfo, STATE_MOUNT);
    let boot_mount = mount_at(&mountinfo, BOOT_MOUNT);
    let controller_on_mount = fs::canonicalize(controller_dir)
        .ok()
        .is_some_and(|path| path.is_dir() && controller_covered_by_state(&mountinfo, &path));
    let durable = persistent(
        state_mount.as_ref(),
        state_mount.as_ref().is_some_and(block_identity_matches),
        controller_on_mount,
    );
    let mut state = mount_value(state_mount.as_ref());
    state["persistent"] = durable.into();
    state["status"] = if durable {
        "persistent"
    } else if state_mount.as_ref().is_some_and(|m| m.read_only) {
        "read_only"
    } else {
        "ephemeral_or_unverified"
    }
    .into();
    let slot = cmdline_value(&cmdline, "aegis.slot=").filter(|v| matches!(*v, "a" | "b"));
    let installed_boot = cmdline_value(&cmdline, "aegis.installed=") == Some("1") && slot.is_some();
    let automatic = cmdline_value(&cmdline, "aegis.autoinstall=") == Some("1");
    let installer = json_observation(
        Path::new("/run/aegis/install-status.json"),
        &[
            "status",
            "message",
            "device",
            "phase",
            "progress_percent",
            "eligible_disks",
            "blank_disks",
            "checked_at",
        ],
    );
    let installation = if durable {
        json_observation(
            Path::new("/var/lib/aegis/installation.json"),
            &[
                "format",
                "complete",
                "boot",
                "compatibility",
                "initial_slot",
                "initramfs_sha256",
            ],
        )
    } else {
        Value::Null
    };
    let completed = installation.get("complete").and_then(Value::as_bool) == Some(true);
    let preserved_installation =
        installer.get("status").and_then(Value::as_str) == Some("live_incompatible_installation");
    let next_action = if installer["status"] == "os_replaced" {
        "The replacement OS slot is ready. Remove the ISO and boot the installed disk."
    } else if installer["status"] == "live_saved" {
        "Live is using saved settings. Session changes are stored in RAM until reboot."
    } else if preserved_installation {
        "Installed settings were preserved and were not loaded. This session uses fresh RAM settings and its changes will not persist. Remove the ISO and boot the installed disk to return to its saved settings; use a separately supported update or migration procedure to change that installation."
    } else if durable && completed && installed_boot {
        "Installed disk boot and writable persistent state are active."
    } else if durable && completed {
        "Persistent state is active. Remove the ISO and boot the installed disk to use its installed kernel and controller; attaching newer media does not upgrade its slots."
    } else if durable {
        "State storage is mounted, but installation completion is unverified. Preserve the disk and inspect the local installer status before relying on disk-only boot."
    } else {
        "This session has no verified persistent state. Boot the ISO and select Install AEGIS. Select a target to see the available upgrade, reinstall and clean installation choices."
    };
    json!({"schema_version":1,"mode":"appliance","boot":{"source":if installed_boot{"installed_disk"}else if automatic || cmdline_value(&cmdline,"aegis.ephemeral=")==Some("1"){"live_media"}else{"unknown"},
            "firmware":if Path::new("/sys/firmware/efi").is_dir(){"uefi"}else{"bios"},"running_slot":slot},
        "state":state,"boot_storage":mount_value(boot_mount.as_ref()),"installation":installation,
        "immutable_root":immutable_root_observation(&mountinfo,
            text(Path::new("/etc/aegis/root-layout"),64).as_deref(),
            text(Path::new("/run/aegis/root-integrity.json"),4096).as_deref(),
            text(Path::new("/run/aegis/rootfs.sha256"),128).as_deref()),
        "compatibility":compatibility_observation(),"preserved_installation":preserved_installation,
        "installer":installer,"disks":disk_inventory(),"automatic_installation":automatic,
        "next_action":next_action})
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNT: &str = "41 23 254:4 / /var/lib/aegis rw,nosuid,nodev,noexec - ext4 /dev/vda4 rw\n";

    #[test]
    fn immutable_root_requires_independent_mount_and_valid_boot_digest() {
        let digest = "a".repeat(64);
        let receipt = json!({"layout":"squashfs-v1","verified":true,"sha256":digest,
            "source":"installed","root_read_only":true,"secure_boot_verified":false})
        .to_string();
        let mount = "51 23 7:0 / / ro,nodev - squashfs /dev/loop0 ro\n";
        let observed =
            immutable_root_observation(mount, Some("squashfs-v1\n"), Some(&receipt), Some(&digest));
        assert_eq!(observed["verified_at_boot"], true);
        assert_eq!(observed["secure_boot_verified"], false);
        assert_eq!(observed["continuous_block_verification"], false);
        for invalid in [
            mount.replace("ro", "rw"),
            mount.replace("squashfs", "tmpfs"),
            format!("{mount}{mount}"),
        ] {
            assert_eq!(
                immutable_root_observation(
                    &invalid,
                    Some("squashfs-v1"),
                    Some(&receipt),
                    Some(&digest)
                )["verified_at_boot"],
                false
            );
        }
        for invalid in [
            receipt.replace("\"verified\":true", "\"verified\":false"),
            receipt.replacen('{', "{\"sha256\":\"duplicate\",", 1),
            receipt.replace(
                "\"secure_boot_verified\":false",
                "\"secure_boot_verified\":true",
            ),
        ] {
            assert_eq!(
                immutable_root_observation(
                    mount,
                    Some("squashfs-v1"),
                    Some(&invalid),
                    Some(&digest)
                )["verified_at_boot"],
                false
            );
        }
        assert_eq!(
            immutable_root_observation(
                mount,
                Some("squashfs-v1"),
                Some(&receipt),
                Some(&"b".repeat(64))
            )["verified_at_boot"],
            false
        );
        assert_eq!(
            immutable_root_observation(mount, None, Some(&receipt), Some(&digest))
                ["verified_at_boot"],
            false
        );
    }

    #[test]
    fn optical_state_reuse_requires_the_exact_confirmed_release() {
        let current = crate::updates::Release::current();
        let mut old = current.clone();
        old.version = "0.3.1".into();
        old.sequence = 301;
        old.state_schema = 1;
        assert_eq!(
            compatibility_decision(
                false,
                Some(current.clone()),
                Some("a"),
                Some(current.clone())
            )["state_reuse_allowed"],
            true
        );
        let different =
            compatibility_decision(false, Some(current.clone()), Some("a"), Some(old.clone()));
        assert_eq!(different["state_reuse_allowed"], false);
        assert_eq!(different["status"], "different_release");
        assert_eq!(different["installed_release"]["version"], "0.3.1");
        assert_eq!(
            compatibility_decision(false, Some(current.clone()), None, Some(current.clone()))
                ["state_reuse_allowed"],
            false
        );
        assert_eq!(
            compatibility_decision(false, Some(current.clone()), Some("a"), None)
                ["state_reuse_allowed"],
            false
        );
        assert_eq!(
            compatibility_decision(false, None, Some("a"), Some(current.clone()))
                ["state_reuse_allowed"],
            false
        );
        // Installed trial slots must continue their existing A/B workflow even
        // while the last-good selector still identifies the previous release.
        assert_eq!(
            compatibility_decision(true, Some(current), Some("a"), Some(old))
                ["state_reuse_allowed"],
            true
        );
    }

    #[test]
    fn last_good_selector_is_bounded_to_one_literal_slot() {
        assert_eq!(
            confirmed_slot("# GRUB Environment Block\naegis_good=a\n####"),
            Some("a")
        );
        assert_eq!(
            confirmed_slot("# GRUB Environment Block\naegis_good=b\n####"),
            Some("b")
        );
        for input in [
            "aegis_good=a\n",
            "# GRUB Environment Block\naegis_good=../a\n",
            "# GRUB Environment Block\naegis_good=a\naegis_good=b\n",
            "# GRUB Environment Block\naegis_good=a\naegis_good=a\n",
        ] {
            assert!(confirmed_slot(input).is_none());
        }
    }

    #[test]
    fn release_observation_supports_factory_and_update_slots_without_forging_trust() {
        let current = crate::updates::Release::current();
        let factory = serde_json::to_string(&current).unwrap();
        assert_eq!(release_identity(&factory), Some(current.clone()));
        let signed_manifest = json!({"schema_version":1,"key_id":"existing-publisher", "release":current,
            "minimum_source_sequence":301,"payloads":[]});
        assert_eq!(
            release_identity(&signed_manifest.to_string()),
            Some(current)
        );
        assert!(
            release_identity(&factory.replacen("{", "{\"version\":\"duplicate\",", 1)).is_none()
        );
        let mut invalid = signed_manifest;
        invalid["release"]["version"] = json!("bad\nidentity");
        assert!(release_identity(&invalid.to_string()).is_none());
        assert!(release_identity(r#"{"version":"0.4.0","sequence":400}"#).is_none());
    }

    #[test]
    fn mounted_block_writable_state_is_required_for_persistence() {
        let mount = mount_at(MOUNT, STATE_MOUNT).unwrap();
        assert!(persistent(Some(&mount), true, true));
        assert!(!persistent(Some(&mount), false, true));
        assert!(!persistent(Some(&mount), true, false));
        assert!(!persistent(None, true, true));
        for value in [
            MOUNT.replace(" rw,nosuid", " ro,nosuid"),
            MOUNT.replace(" /dev/vda4 rw", " /dev/vda4 ro"),
            MOUNT.replace(" - ext4 ", " - tmpfs "),
            MOUNT.replace("254:4 / ", "254:4 /subdir "),
        ] {
            assert!(!persistent(
                mount_at(&value, STATE_MOUNT).as_ref(),
                true,
                true
            ));
        }
    }

    #[test]
    fn ambiguous_mounts_and_similar_paths_do_not_claim_persistence() {
        assert!(mount_at(&(MOUNT.to_owned() + MOUNT), STATE_MOUNT).is_none());
        assert!(mount_at(
            &MOUNT.replace("/var/lib/aegis ", "/var/lib/aegis-backup "),
            STATE_MOUNT
        )
        .is_none());
        assert_eq!(unescape_mount(r"/disk\040name"), Some("/disk name".into()));
        assert!(unescape_mount(r"/disk\000name").is_none());
    }

    #[test]
    fn m23_legacy_optical_boot_requires_fresh_disk_migration_not_in_place_adoption() {
        for generation in 1..=3 {
            let mut installed = crate::updates::Release::current();
            installed.state_schema = generation;
            installed.sequence -= 1;
            let newer = crate::updates::Release::current();
            let decision = compatibility_decision(false, Some(newer), Some("a"), Some(installed));
            assert_eq!(decision["state_reuse_allowed"], false);
            assert_eq!(decision["migration"]["eligible_for_review"], true);
            assert_eq!(decision["migration"]["in_place_upgrade_allowed"], false);
            assert_eq!(decision["migration"]["old_disk_must_remain_detached_and_unmodified"], true);
        }
        let current = crate::updates::Release::current();
        let matching = compatibility_decision(false, Some(current.clone()), Some("a"), Some(current));
        assert_eq!(matching["state_reuse_allowed"], true);
        assert_eq!(matching["migration"]["eligible_for_review"], false);
    }

    #[test]
    fn duplicate_boot_claims_are_not_accepted() {
        assert_eq!(
            cmdline_value("aegis.slot=a aegis.installed=1", "aegis.slot="),
            Some("a")
        );
        assert_eq!(
            cmdline_value("aegis.slot=a aegis.slot=b", "aegis.slot="),
            None
        );
        assert_eq!(cmdline_value("prefixaegis.slot=a", "aegis.slot="), None);
    }

    #[test]
    fn nested_controller_mount_cannot_inherit_a_durability_claim() {
        let path = Path::new("/var/lib/aegis/controller");
        assert!(controller_covered_by_state(MOUNT, path));
        let hidden = format!("{MOUNT}42 41 0:99 / /var/lib/aegis/controller rw - tmpfs tmpfs rw\n");
        assert!(!controller_covered_by_state(&hidden, path));
        assert!(!controller_covered_by_state(
            MOUNT,
            Path::new("/var/lib/aegis/controller-other")
        ));
        assert!(!controller_covered_by_state(
            MOUNT,
            Path::new("/tmp/controller")
        ));
    }

    #[test]
    fn lab_observation_never_scans_or_claims_installed_storage() {
        let v = snapshot(false, Path::new("/arbitrary/lab/state"));
        assert_eq!(v["mode"], "lab");
        assert_eq!(v["state"]["persistent"], false);
        assert_eq!(v["disks"]["available"], false);
        assert_eq!(v["boot"]["source"], "lab");
        assert!(v["installation"].is_null());
    }

    #[test]
    fn disk_inventory_names_cannot_escape_sysfs() {
        for v in ["sda", "sdaa", "vda", "xvda", "nvme0n1"] {
            assert!(disk_name(v), "{v}");
        }
        for v in [
            "../vda",
            "vda1",
            "nvme0n1p1",
            "loop0",
            "dm0",
            "sda\n",
            "nvmen1",
            "nvme0n",
        ] {
            assert!(!disk_name(v), "{v}");
        }
    }
}
