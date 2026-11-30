use aegis::{
    policy::{Management, Policy},
    ssh::{self, SshConfig},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{collections::BTreeMap, fs, path::Path};

fn key() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    ssh::ensure_host_identity(dir.path()).unwrap();
    let key = fs::read_to_string(dir.path().join(ssh::HOST_PUBLIC)).unwrap();
    (dir, key.trim().into())
}
fn policy() -> Policy {
    let (_, key) = key();
    let mut policy = Policy::example();
    policy.management.ssh_enabled = true;
    policy.management.ssh.authorized_keys = vec![key];
    policy
}
fn string(wire: &mut Vec<u8>, value: &[u8]) {
    wire.extend_from_slice(&(value.len() as u32).to_be_bytes());
    wire.extend_from_slice(value);
}
fn rsa(bits: usize, exponent: &[u8], modulus_override: Option<&[u8]>) -> String {
    let mut wire = vec![];
    string(&mut wire, b"ssh-rsa");
    string(&mut wire, exponent);
    let mut modulus = vec![1u8; bits / 8];
    if !modulus.is_empty() {
        modulus[0] = 0x80;
    }
    modulus.insert(0, 0);
    string(&mut wire, modulus_override.unwrap_or(&modulus));
    format!("ssh-rsa {}", STANDARD.encode(wire))
}

#[test]
fn disabled_default_and_legacy_management_remain_readable() {
    let default = SshConfig::default();
    assert!(!default.password_authentication);
    ssh::validate(&default, false).unwrap();
    assert!(ssh::validate(&default, true).is_err());
    let mut value = serde_json::to_value(Policy::example().management).unwrap();
    value.as_object_mut().unwrap().remove("ssh");
    let management: Management = serde_json::from_value(value).unwrap();
    assert_eq!(management.ssh, default);
}

#[test]
fn explicit_management_listeners_and_closed_login_boundary_are_compiled() {
    let mut p = policy();
    p.interfaces[1].addresses.push("2001:db8:50::1/64".into());
    let compiled = ssh::compile(&p, Path::new("/run/aegis-ssh-test/generation"))
        .unwrap()
        .unwrap();
    let text = &compiled.files["ssh/sshd_config"];
    assert!(text.contains("ListenAddress 192.168.50.1:22\n"));
    assert!(text.contains("ListenAddress [2001:db8:50::1]:22\n"));
    assert!(!text.contains("0.0.0.0") && !text.contains("ListenAddress [::]"));
    for setting in [
        "AllowUsers admin",
        "DenyUsers root",
        "PermitRootLogin yes",
        "PasswordAuthentication no",
        "DisableForwarding yes",
        "AllowAgentForwarding no",
        "PermitTunnel no",
        "X11Forwarding no",
        "PermitUserRC no",
        "UsePAM no",
        "KbdInteractiveAuthentication no",
    ] {
        assert!(text.contains(&format!("{setting}\n")), "{setting}");
    }
    assert_eq!(compiled.service.id, ssh::SERVICE_ID);
    assert_eq!(compiled.service.binary, "/usr/sbin/sshd");
    assert!(!text.contains(",ssh-rsa\n"));
}

#[test]
fn enabled_ssh_cannot_fall_back_to_wildcard_listening() {
    let mut p = policy();
    p.interfaces[1].addresses.clear();
    assert!(ssh::compile(&p, Path::new("/run/aegis-ssh-test")).is_err());
    assert!(ssh::generation_inputs(&p).is_err());
    p.management.ssh_enabled = false;
    assert!(ssh::compile(&p, Path::new("/run/aegis-ssh-test"))
        .unwrap()
        .is_none());
    assert!(ssh::generation_inputs(&p).unwrap().is_null());
}

#[test]
fn generation_identity_tracks_only_enabled_management_inputs() {
    let mut p = policy();
    let initial = ssh::generation_inputs(&p).unwrap();
    p.hostname = "unrelated-hostname".into();
    assert_eq!(initial, ssh::generation_inputs(&p).unwrap());
    p.management.networks.push("192.0.2.0/24".into());
    assert_ne!(initial, ssh::generation_inputs(&p).unwrap());
    p.management.ssh_enabled = false;
    assert!(ssh::generation_inputs(&p).unwrap().is_null());
}

#[test]
fn key_options_commands_private_material_and_duplicate_keys_are_rejected() {
    let (_, key) = key();
    for bad in [
        format!("command=\"id\" {key}"),
        format!("from=\"*\" {key}"),
        format!("{key}\ncommand=bad"),
        "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
    ] {
        let c = SshConfig {
            authorized_keys: vec![bad],
            ..Default::default()
        };
        assert!(ssh::validate(&c, true).is_err());
    }
    let c = SshConfig {
        authorized_keys: vec![key.clone(), format!("{key} alternate-comment")],
        ..Default::default()
    };
    assert!(ssh::validate(&c, true).is_err());
}

#[test]
fn rsa_wire_shape_weak_size_zero_and_negative_values_are_rejected() {
    for key in [
        rsa(2048, &[1, 0, 1], None),
        rsa(3072, &[], None),
        rsa(3072, &[2], None),
        rsa(3072, &[1, 0, 1], Some(&[])),
        rsa(3072, &[1, 0, 1], Some(&[0])),
        rsa(3072, &[1, 0, 1], Some(&[0xff])),
    ] {
        assert!(ssh::validate(
            &SshConfig {
                authorized_keys: vec![key],
                ..Default::default()
            },
            true
        )
        .is_err());
    }
    for bits in [3072, 4096, 8192] {
        ssh::validate(
            &SshConfig {
                authorized_keys: vec![rsa(bits, &[1, 0, 1], None)],
                ..Default::default()
            },
            true,
        )
        .unwrap();
    }
}

#[test]
fn mismatched_type_curve_and_trailing_key_data_are_rejected() {
    let (_, key) = key();
    let mut fields = key.split_whitespace();
    fields.next();
    let mut blob = STANDARD.decode(fields.next().unwrap()).unwrap();
    blob.push(0);
    let bad = format!("ssh-ed25519 {}", STANDARD.encode(blob));
    assert!(ssh::validate(
        &SshConfig {
            authorized_keys: vec![bad],
            ..Default::default()
        },
        true
    )
    .is_err());
    let mut blob = vec![];
    string(&mut blob, b"ecdsa-sha2-nistp256");
    string(&mut blob, b"nistp384");
    string(&mut blob, &[4; 65]);
    assert!(ssh::validate(
        &SshConfig {
            authorized_keys: vec![format!("ecdsa-sha2-nistp256 {}", STANDARD.encode(blob))],
            ..Default::default()
        },
        true
    )
    .is_err());
    assert!(ssh::validate(
        &SshConfig {
            authorized_keys: vec![key.replacen("ssh-ed25519", "ssh-rsa", 1)],
            ..Default::default()
        },
        true
    )
    .is_err());
}

#[test]
fn numeric_bounds_and_unknown_options_are_closed() {
    let (_, key) = key();
    let c = SshConfig {
        authorized_keys: vec![key],
        ..Default::default()
    };
    for (field, value) in [
        ("login_grace_seconds", 0),
        ("max_auth_tries", 11),
        ("max_sessions", 33),
        ("max_startups", 101),
        ("client_alive_interval_seconds", 601),
        ("client_alive_count_max", 0),
    ] {
        let mut json = serde_json::to_value(&c).unwrap();
        json[field] = value.into();
        let malformed: SshConfig = serde_json::from_value(json).unwrap();
        assert!(ssh::validate(&malformed, true).is_err(), "{field}");
    }
    let mut json = serde_json::to_value(c).unwrap();
    json["arbitrary_native_arguments"] = serde_json::json!(["-oPermitRootLogin=yes"]);
    assert!(serde_json::from_value::<SshConfig>(json).is_err());
}

#[test]
fn host_identity_is_persistent_private_and_matches_public_material() {
    let (dir, _) = key();
    let private = fs::read(dir.path().join(ssh::HOST_PRIVATE)).unwrap();
    let public = fs::read(dir.path().join(ssh::HOST_PUBLIC)).unwrap();
    ssh::validate_host_identity(&private, &public).unwrap();
    ssh::ensure_host_identity(dir.path()).unwrap();
    assert_eq!(
        private,
        fs::read(dir.path().join(ssh::HOST_PRIVATE)).unwrap()
    );
    assert_eq!(public, fs::read(dir.path().join(ssh::HOST_PUBLIC)).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join(ssh::HOST_PRIVATE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let (other, _) = key();
    assert!(ssh::validate_host_identity(
        &private,
        &fs::read(other.path().join(ssh::HOST_PUBLIC)).unwrap()
    )
    .is_err());
}

#[test]
fn host_identity_missing_public_recovers_but_orphan_public_does_not_rotate() {
    let (dir, _) = key();
    let before = fs::read(dir.path().join(ssh::HOST_PRIVATE)).unwrap();
    fs::remove_file(dir.path().join(ssh::HOST_PUBLIC)).unwrap();
    ssh::ensure_host_identity(dir.path()).unwrap();
    assert_eq!(
        before,
        fs::read(dir.path().join(ssh::HOST_PRIVATE)).unwrap()
    );
    fs::remove_file(dir.path().join(ssh::HOST_PRIVATE)).unwrap();
    assert!(ssh::ensure_host_identity(dir.path()).is_err());
}

#[test]
fn host_identity_tampering_and_symlinks_are_rejected() {
    let (dir, _) = key();
    let public = fs::read(dir.path().join(ssh::HOST_PUBLIC)).unwrap();
    let mut private = fs::read(dir.path().join(ssh::HOST_PRIVATE)).unwrap();
    private.extend_from_slice(b"trailing command");
    assert!(ssh::validate_host_identity(&private, &public).is_err());
    #[cfg(unix)]
    {
        let external = dir.path().join("external-private");
        fs::rename(dir.path().join(ssh::HOST_PRIVATE), &external).unwrap();
        std::os::unix::fs::symlink(&external, dir.path().join(ssh::HOST_PRIVATE)).unwrap();
        assert!(ssh::ensure_host_identity(dir.path()).is_err());
    }
}

#[test]
fn backup_identity_is_complete_and_enabled_ssh_cannot_lose_it() {
    let (dir, _) = key();
    let p = policy();
    let files = ssh::export_backup(dir.path(), &p).unwrap();
    ssh::validate_backup(&files, &p).unwrap();
    let mut missing = files.clone();
    missing.remove(ssh::HOST_PUBLIC);
    assert!(ssh::validate_backup(&missing, &p).is_err());
    assert!(ssh::validate_backup(&BTreeMap::new(), &p).is_err());
    assert_eq!(ssh::backup_bound("ssh-authority/../../etc/shadow"), None);
}

#[test]
fn offline_preview_never_creates_identity_or_probes_a_host_service() {
    let dir = tempfile::tempdir().unwrap();
    let p = policy();
    ssh::prepare(dir.path(), &p, false).unwrap();
    let value = ssh::status(dir.path(), &p, false).unwrap();
    assert_eq!(value["host_key"]["available"], false);
    assert_eq!(value["service"]["state"], "not_observed");
    assert!(!dir.path().join("ssh-authority").exists());
}

#[test]
fn password_authentication_refuses_bootstrap_or_missing_shared_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = Policy::example();
    p.management.ssh_enabled = true;
    p.management.ssh.password_authentication = true;
    assert!(ssh::prepare(dir.path(), &p, false).is_err());
    fs::write(
        dir.path().join("console-password.hash"),
        format!("$6$rounds=100000$test${}\n", "A".repeat(86)),
    )
    .unwrap();
    fs::write(dir.path().join("admin-default-password"), b"1\n").unwrap();
    assert!(!ssh::password_ready(dir.path(), false).unwrap());
    assert!(ssh::prepare(dir.path(), &p, false).is_err());
    fs::remove_file(dir.path().join("admin-default-password")).unwrap();
    assert!(ssh::password_ready(dir.path(), false).unwrap());
    // This is only offline credential-format/rotation metadata validation.
    // The native gate must separately prove the real synchronized shadow login.
    ssh::prepare(dir.path(), &p, false).unwrap();
}

#[test]
fn coordinated_service_change_detection_includes_ssh_without_optional_services() {
    let previous = Policy::example();
    let mut next = previous.clone();
    next.management.https_port = 9443;
    assert!(!aegis::extensions::operational_services_changed(&previous, &next).unwrap());
    let enabled = policy();
    assert!(aegis::extensions::operational_services_changed(&previous, &enabled).unwrap());
    let mut changed = enabled.clone();
    changed.management.networks.push("198.51.100.0/24".into());
    assert!(aegis::extensions::operational_services_changed(&enabled, &changed).unwrap());
    changed = enabled.clone();
    changed.management.ssh_enabled = false;
    assert!(aegis::extensions::operational_services_changed(&enabled, &changed).unwrap());
    assert_eq!(
        aegis::extensions::backup_bound(ssh::HOST_PRIVATE),
        Some(ssh::MAX_HOST_KEY_BYTES)
    );
    assert_eq!(
        aegis::extensions::backup_bound("ssh-authority/arbitrary"),
        None
    );
}

#[cfg(unix)]
#[test]
fn host_identity_refuses_exposed_or_hard_linked_private_material() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, _) = key();
    let private = dir.path().join(ssh::HOST_PRIVATE);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(ssh::ensure_host_identity(dir.path()).is_err());
    assert!(ssh::export_backup(dir.path(), &Policy::example()).is_err());
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = dir.path().join("unexpected-key-alias");
    fs::hard_link(&private, &alias).unwrap();
    assert!(ssh::ensure_host_identity(dir.path()).is_err());
    fs::remove_file(alias).unwrap();
    fs::set_permissions(private.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ssh::ensure_host_identity(dir.path()).is_err());
    fs::set_permissions(private.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    ssh::ensure_host_identity(dir.path()).unwrap();
}
