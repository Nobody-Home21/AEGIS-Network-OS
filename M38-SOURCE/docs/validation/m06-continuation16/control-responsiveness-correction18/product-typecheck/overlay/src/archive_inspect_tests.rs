use super::*;
use flate2::{
    write::{DeflateEncoder, GzEncoder},
    Compression,
};

fn config() -> AntivirusConfig {
    AntivirusConfig {
        max_object_bytes: 16 * 1024,
        max_expanded_bytes: 64 * 1024,
        max_archive_depth: 4,
        max_archive_files: 16,
        ..AntivirusConfig::default()
    }
}
fn run(
    bytes: &[u8],
    config: &AntivirusConfig,
) -> (tempfile::TempDir, UtmPaths, Checked<Inspection>) {
    let root = tempfile::tempdir().unwrap();
    let paths = UtmPaths::new(root.path());
    crate::utm::prepare_paths(&paths).unwrap();
    let object = root.path().join("original");
    fs::write(&object, bytes).unwrap();
    let result = check(config, &paths, File::open(object).unwrap());
    (root, paths, result)
}
fn word(out: &mut Vec<u8>, value: u16) {
    out.extend(value.to_le_bytes());
}
fn dword(out: &mut Vec<u8>, value: u32) {
    out.extend(value.to_le_bytes());
}
fn zip(entries: &[(&str, &[u8])], deflate: bool, descriptor: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, bytes) in entries {
        let mut crc = Crc::new();
        crc.update(bytes);
        let body = if deflate {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        } else {
            bytes.to_vec()
        };
        let offset = out.len() as u32;
        let flags = if descriptor { 8 } else { 0 };
        let method = if deflate { 8 } else { 0 };
        out.extend(b"PK\x03\x04");
        word(&mut out, 20);
        word(&mut out, flags);
        word(&mut out, method);
        dword(&mut out, 0);
        dword(&mut out, if descriptor { 0 } else { crc.sum() });
        dword(&mut out, if descriptor { 0 } else { body.len() as u32 });
        dword(&mut out, if descriptor { 0 } else { bytes.len() as u32 });
        word(&mut out, name.len() as u16);
        word(&mut out, 0);
        out.extend(name.as_bytes());
        out.extend(&body);
        if descriptor {
            out.extend(b"PK\x07\x08");
            dword(&mut out, crc.sum());
            dword(&mut out, body.len() as u32);
            dword(&mut out, bytes.len() as u32);
        }
        central.extend(b"PK\x01\x02");
        word(&mut central, 20);
        word(&mut central, 20);
        word(&mut central, flags);
        word(&mut central, method);
        dword(&mut central, 0);
        dword(&mut central, crc.sum());
        dword(&mut central, body.len() as u32);
        dword(&mut central, bytes.len() as u32);
        word(&mut central, name.len() as u16);
        word(&mut central, 0);
        word(&mut central, 0);
        word(&mut central, 0);
        word(&mut central, 0);
        dword(&mut central, 0);
        dword(&mut central, offset);
        central.extend(name.as_bytes());
    }
    let offset = out.len() as u32;
    let length = central.len() as u32;
    out.extend(central);
    out.extend(b"PK\x05\x06");
    word(&mut out, 0);
    word(&mut out, 0);
    word(&mut out, entries.len() as u16);
    word(&mut out, entries.len() as u16);
    dword(&mut out, length);
    dword(&mut out, offset);
    word(&mut out, 0);
    out
}
fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}
fn tar(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut out = header.to_vec();
    out.extend(bytes);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out.resize(out.len() + 1024, 0);
    out
}
fn verdict(result: Checked<Inspection>) -> Verdict {
    result
        .err()
        .expect("unsafe archive unexpectedly accepted")
        .verdict
}

#[test]
fn stored_deflate_and_descriptor_members_are_complete_and_cleaned() {
    for deflate in [false, true] {
        for descriptor in [false, true] {
            let body = vec![b'A'; 12_000];
            let bytes = zip(&[("harmless.txt", &body)], deflate, descriptor);
            let (_root, paths, result) = run(&bytes, &config());
            let inspection = result.unwrap();
            assert_eq!(inspection.members.len(), 1);
            let member = &inspection.members[0];
            assert_eq!(member.bytes, body.len() as u64);
            let mut output = Vec::new();
            member.open().unwrap().read_to_end(&mut output).unwrap();
            assert_eq!(output, body);
            assert_eq!(member.sha256, hex::encode(Sha256::digest(&body)));
            drop(inspection);
            assert_eq!(fs::read_dir(paths.spool()).unwrap().count(), 0);
        }
    }
}
#[test]
fn actual_zip_expansion_rejects_truthful_and_forged_sizes() {
    let body = vec![b'A'; 128 * 1024];
    let mut bytes = zip(&[("large.txt", &body)], true, false);
    assert_eq!(verdict(run(&bytes, &config()).2), Verdict::LimitExceeded);
    let central = bytes.windows(4).position(|v| v == b"PK\x01\x02").unwrap();
    bytes[22..26].copy_from_slice(&1u32.to_le_bytes());
    bytes[central + 24..central + 28].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(verdict(run(&bytes, &config()).2), Verdict::LimitExceeded);
}
#[test]
fn aggregate_expansion_counts_nested_material_not_just_final_leaves() {
    let inner = zip(&[("a.txt", &vec![b'A'; 6000])], false, false);
    let outer = zip(&[("inner.zip", &inner)], true, false);
    let mut limits = config();
    limits.max_object_bytes = 8192;
    limits.max_expanded_bytes = 9000;
    assert_eq!(verdict(run(&outer, &limits).2), Verdict::LimitExceeded);
}
#[test]
fn nested_archives_obey_depth_and_entry_limits() {
    let inner = zip(&[("a.txt", b"harmless")], false, false);
    let outer = zip(&[("inner.zip", &inner)], true, false);
    let (_root, _, result) = run(&outer, &config());
    assert_eq!(result.unwrap().members.len(), 2);
    let mut limits = config();
    limits.max_archive_depth = 1;
    assert_eq!(verdict(run(&outer, &limits).2), Verdict::LimitExceeded);
    limits = config();
    limits.max_archive_files = 2;
    assert_eq!(verdict(run(&outer, &limits).2), Verdict::LimitExceeded);
}
#[test]
fn gzip_counts_actual_bytes_and_validates_crc_trailer_and_concatenation() {
    let bytes = gz(&vec![b'A'; 12_000]);
    let (_root, _, result) = run(&bytes, &config());
    assert_eq!(result.unwrap().members[0].bytes, 12_000);
    assert_eq!(
        verdict(run(&gz(&vec![b'A'; 128 * 1024]), &config()).2),
        Verdict::LimitExceeded
    );
    let mut corrupt = bytes.clone();
    let end = corrupt.len();
    corrupt[end - 8] ^= 1;
    assert_eq!(verdict(run(&corrupt, &config()).2), Verdict::Unscannable);
    assert_eq!(
        verdict(run(&bytes[..bytes.len() - 2], &config()).2),
        Verdict::Unscannable
    );
    let mut both = gz(b"first");
    both.extend(gz(b"second"));
    let (_root, _, result) = run(&both, &config());
    let inspection = result.unwrap();
    let mut actual = Vec::new();
    inspection.members[0]
        .open()
        .unwrap()
        .read_to_end(&mut actual)
        .unwrap();
    assert_eq!(actual, b"firstsecond");
    both.push(1);
    assert_eq!(verdict(run(&both, &config()).2), Verdict::Unscannable);
}
#[test]
fn tar_and_gzip_tar_scan_members_and_reject_hidden_padding() {
    let archive = tar("harmless.txt", b"harmless");
    let (_root, _, result) = run(&archive, &config());
    assert_eq!(result.unwrap().members.len(), 1);
    let (_root, _, result) = run(&gz(&archive), &config());
    assert_eq!(result.unwrap().members.len(), 2);
    let mut corrupt = archive.clone();
    corrupt[512 + 8] = 1;
    assert_eq!(verdict(run(&corrupt, &config()).2), Verdict::Unscannable);
    assert_eq!(
        verdict(run(&archive[..archive.len() - 512], &config()).2),
        Verdict::Unscannable
    );
}
#[test]
fn encrypted_unsupported_and_prefixed_archives_never_inherit_clean() {
    let mut encrypted = zip(&[("file", b"harmless")], true, false);
    let central = encrypted
        .windows(4)
        .position(|v| v == b"PK\x01\x02")
        .unwrap();
    encrypted[6] |= 1;
    encrypted[central + 8] |= 1;
    assert_eq!(verdict(run(&encrypted, &config()).2), Verdict::Unscannable);
    for magic in [
        b"7z\xbc\xaf\x27\x1c".as_slice(),
        b"Rar!\x1a\x07",
        b"MSCF",
        b"\xfd7zXZ\0",
        b"BZh9",
    ] {
        assert_eq!(verdict(run(magic, &config()).2), Verdict::Unscannable);
    }
    let mut prefix = b"MZself-extracting prefix".to_vec();
    prefix.extend(zip(&[("file", b"harmless")], false, false));
    assert_eq!(verdict(run(&prefix, &config()).2), Verdict::Unscannable);
}
#[test]
fn local_central_crc_and_compressed_extent_must_agree() {
    let original = zip(&[("file", b"harmless")], true, false);
    let central = original
        .windows(4)
        .position(|v| v == b"PK\x01\x02")
        .unwrap();
    for index in [8, 14, 18, 22, 30, central + 16, central + 42] {
        let mut bytes = original.clone();
        bytes[index] ^= 1;
        assert_eq!(
            verdict(run(&bytes, &config()).2),
            Verdict::Unscannable,
            "mutation at{index}"
        );
    }
}
#[test]
fn truncated_zip_and_gzip_prefixes_cannot_panic_or_pass() {
    let bytes = zip(&[("file", b"harmless")], true, false);
    for end in 4..bytes.len() {
        assert!(run(&bytes[..end], &config()).2.is_err(), "ZIP cut at{end}");
    }
    let bytes = gz(b"harmless");
    for end in 2..bytes.len() {
        assert!(run(&bytes[..end], &config()).2.is_err(), "gzip cut at{end}");
    }
}
#[test]
fn unsafe_names_duplicates_and_links_are_blocking_outcomes() {
    for name in [
        "../escape",
        "/absolute",
        "C:stream",
        "safe/../escape",
        "safe\\..\\escape",
    ] {
        assert_eq!(
            verdict(run(&zip(&[(name, b"data")], false, false), &config()).2),
            Verdict::Unscannable
        );
    }
    assert_eq!(
        verdict(
            run(
                &zip(&[("a", b"one"), ("A", b"two")], false, false),
                &config()
            )
            .2
        ),
        Verdict::Unscannable
    );
    let mut link = zip(&[("link", b"target")], false, false);
    let central = link.windows(4).position(|v| v == b"PK\x01\x02").unwrap();
    link[central + 38..central + 42].copy_from_slice(&(0xa1ffu32 << 16).to_le_bytes());
    assert_eq!(verdict(run(&link, &config()).2), Verdict::Unscannable);
}
#[test]
fn staging_is_removed_after_error_and_cannot_reopen_a_symlink() {
    let body = vec![b'A'; 128 * 1024];
    let bytes = zip(&[("large", &body)], true, false);
    let (_root, paths, result) = run(&bytes, &config());
    assert!(result.is_err());
    assert_eq!(fs::read_dir(paths.spool()).unwrap().count(), 0);
    let (_root, _, result) = run(&zip(&[("clean", b"data")], false, false), &config());
    let inspection = result.unwrap();
    let member = &inspection.members[0];
    fs::remove_file(&member.path).unwrap();
    std::os::unix::fs::symlink("/dev/null", &member.path).unwrap();
    assert!(member.open().is_err());
}
#[test]
fn eicar_bytes_are_preserved_as_a_separate_complete_member() {
    let eicar = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let (_root, _, result) = run(&zip(&[("test.txt", eicar)], true, true), &config());
    let inspection = result.unwrap();
    let mut bytes = Vec::new();
    inspection.members[0]
        .open()
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, eicar);
}
