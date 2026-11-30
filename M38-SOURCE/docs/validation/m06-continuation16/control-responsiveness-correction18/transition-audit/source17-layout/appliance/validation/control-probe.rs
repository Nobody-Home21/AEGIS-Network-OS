//! Guest-only privilege/IPC gate. Compile with rustc; never run on a workstation.
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    time::Duration,
};
unsafe extern "C" {
    fn geteuid() -> u32;
    fn setgroups(n: usize, groups: *const u32) -> i32;
    fn setresgid(a: u32, b: u32, c: u32) -> i32;
    fn setresuid(a: u32, b: u32, c: u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, address: *const std::ffi::c_void, length: u32) -> i32;
    fn setsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *const std::ffi::c_void,
        length: u32,
    ) -> i32;
    fn sendto(
        fd: i32,
        bytes: *const u8,
        length: usize,
        flags: i32,
        address: *const std::ffi::c_void,
        address_length: u32,
    ) -> isize;
    fn recvfrom(
        fd: i32,
        bytes: *mut u8,
        length: usize,
        flags: i32,
        address: *mut std::ffi::c_void,
        address_length: *mut u32,
    ) -> isize;
}
#[repr(C)]
struct NetlinkAddress {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}
#[repr(C)]
struct SocketTimeout {
    seconds: i64,
    microseconds: i64,
}
fn firewall_permission_probe() {
    // Linux 6.12 UAPI: AF_NETLINK=16, SOCK_RAW=3, SOCK_CLOEXEC=0x80000,
    // NETLINK_NETFILTER=12; NFNL_SUBSYS_NFTABLES=10, NFT_MSG_GETTABLE=1.
    // nfnetlink_rcv() rejects a peer without CAP_NET_ADMIN with NLMSG_ERROR
    // -EPERM before dispatch. This tests that kernel boundary directly rather
    // than depending on a shell, executable loader or Command's null stdin.
    let raw = unsafe { socket(16, 3 | 0x80000, 12) };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        assert!(
            matches!(error.raw_os_error(), Some(1 | 13)),
            "unexpected netfilter socket error: {error}"
        );
        println!("BOUNDARY PASS: kernel denies frontend netfilter socket access ({error})");
        return;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let address = NetlinkAddress {
        family: 16,
        pad: 0,
        pid: 0,
        groups: 0,
    };
    let address_length = std::mem::size_of::<NetlinkAddress>() as u32;
    assert_eq!(
        unsafe {
            bind(
                fd.as_raw_fd(),
                (&address as *const NetlinkAddress).cast(),
                address_length,
            )
        },
        0,
        "bind netfilter socket: {}",
        std::io::Error::last_os_error()
    );
    let timeout = SocketTimeout {
        seconds: 3,
        microseconds: 0,
    };
    for option in [20, 21] {
        // x86_64 SOL_SOCKET=1, SO_RCVTIMEO=20, SO_SNDTIMEO=21.
        assert_eq!(
            unsafe {
                setsockopt(
                    fd.as_raw_fd(),
                    1,
                    option,
                    (&timeout as *const SocketTimeout).cast(),
                    std::mem::size_of::<SocketTimeout>() as u32,
                )
            },
            0,
            "bound netfilter socket wait: {}",
            std::io::Error::last_os_error()
        );
    }
    let sequence = 0x41454749u32;
    let request_type = (10u16 << 8) | 1;
    let mut request = [0u8; 20]; // nlmsghdr(16) + nfgenmsg(4).
    request[0..4].copy_from_slice(&20u32.to_ne_bytes());
    request[4..6].copy_from_slice(&request_type.to_ne_bytes());
    request[6..8].copy_from_slice(&0x305u16.to_ne_bytes()); // REQUEST|ACK|DUMP.
    request[8..12].copy_from_slice(&sequence.to_ne_bytes());
    // nlmsg_pid=0; AF_UNSPEC, NFNETLINK_V0 and res_id=0 require no attributes.
    let sent = unsafe {
        sendto(
            fd.as_raw_fd(),
            request.as_ptr(),
            request.len(),
            0,
            (&address as *const NetlinkAddress).cast(),
            address_length,
        )
    };
    if sent < 0 {
        let error = std::io::Error::last_os_error();
        assert!(
            matches!(error.raw_os_error(), Some(1 | 13)),
            "unexpected netfilter send error: {error}"
        );
        println!("BOUNDARY PASS: kernel denies frontend netfilter request ({error})");
        return;
    }
    assert_eq!(sent, request.len() as isize, "short netfilter request");
    let mut response = [0u8; 4096];
    let mut sender = NetlinkAddress {
        family: 0,
        pad: 0,
        pid: u32::MAX,
        groups: u32::MAX,
    };
    let mut sender_length = address_length;
    let received = unsafe {
        recvfrom(
            fd.as_raw_fd(),
            response.as_mut_ptr(),
            response.len(),
            0,
            (&mut sender as *mut NetlinkAddress).cast(),
            &mut sender_length,
        )
    };
    assert!(
        received >= 36,
        "missing bounded netfilter error response: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(sender_length, address_length);
    assert!(
        sender.family == 16 && sender.pid == 0 && sender.groups == 0,
        "netfilter reply was not from kernel"
    );
    let length = u32::from_ne_bytes(response[0..4].try_into().unwrap()) as usize;
    assert!(
        (36..=received as usize).contains(&length),
        "invalid netfilter reply length"
    );
    assert_eq!(
        u16::from_ne_bytes(response[4..6].try_into().unwrap()),
        2,
        "expected NLMSG_ERROR"
    );
    assert_eq!(
        u32::from_ne_bytes(response[8..12].try_into().unwrap()),
        sequence,
        "unexpected reply sequence"
    );
    assert_eq!(
        i32::from_ne_bytes(response[16..20].try_into().unwrap()),
        -1,
        "kernel must reject NFT_MSG_GETTABLE with EPERM"
    );
    assert_eq!(
        u16::from_ne_bytes(response[24..26].try_into().unwrap()),
        request_type,
        "error did not refer to our nftables request"
    );
    assert_eq!(
        u32::from_ne_bytes(response[28..32].try_into().unwrap()),
        sequence,
        "error did not refer to our request sequence"
    );
    println!(
        "BOUNDARY PASS: UID65531 NFT_MSG_GETTABLE receives kernel EPERM without CAP_NET_ADMIN"
    );
}
fn nft_subprocess_diagnostic() {
    let null = fs::symlink_metadata("/dev/null").expect("inspect null device");
    let readable = fs::File::open("/dev/null")
        .err()
        .and_then(|error| error.raw_os_error());
    println!(
        "BOUNDARY DIAGNOSTIC: /dev/null char={} mode={:o} uid={} gid={} rdev={} read_errno={readable:?}",
        null.file_type().is_char_device(),
        null.mode() & 0o7777,
        null.uid(),
        null.gid(),
        null.rdev()
    );
    match std::process::Command::new("/usr/sbin/nft")
        .args(["list", "ruleset"])
        .output()
    {
        Ok(result) => assert!(
            !result.status.success(),
            "unprivileged nft unexpectedly read kernel rules"
        ),
        Err(error) => {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "unexpected nft launch failure: {error}"
            );
            println!(
                "BOUNDARY DIAGNOSTIC: original nft Command.output launch denied ({error}); kernel permission is checked directly"
            );
        }
    }
    // A bad null node is a real product defect, even if kernel isolation works.
    // BusyBox's history-on-exit may replace HISTFILE=/dev/null with a regular
    // 0600 file; do not hide that regression behind the direct capability test.
    assert!(
        null.file_type().is_char_device()
            && null.mode() & 0o777 == 0o666
            && null.rdev() == 259
            && readable.is_none(),
        "/dev/null must remain readable character device 1:3 mode0666 after console login/logout"
    );
}
fn frame(raw: &str) -> String {
    let mut s = UnixStream::connect("/run/aegis-control/control.sock")
        .expect("permitted web peer connects");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut n = [0; 4];
    s.read_exact(&mut n).unwrap();
    let n = u32::from_be_bytes(n) as usize;
    assert!(n < 65536);
    let mut b = vec![0; n];
    s.read_exact(&mut b).unwrap();
    String::from_utf8(b).unwrap()
}
fn observe_validator() {
    assert_eq!(unsafe { geteuid() }, 0);
    let directory = std::path::Path::new("/run/aegis-detection-test");
    fs::write(directory.join("observer-ready"), b"ready\n").unwrap();
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(35) {
        for entry in fs::read_dir("/proc").unwrap().flatten() {
            if !entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|v| v.is_ascii_digit())
            {
                continue;
            }
            let path = entry.path();
            let Ok(cmdline) = fs::read(path.join("cmdline")) else {
                continue;
            };
            let arguments: Vec<&[u8]> = cmdline.split(|v| *v == 0).collect();
            if !arguments.first().is_some_and(|a| a.ends_with(b"/suricata"))
                || !arguments.contains(&b"-T".as_slice())
            {
                continue;
            }
            let Ok(status) = fs::read_to_string(path.join("status")) else {
                continue;
            };
            let uids: Vec<&str> = status
                .lines()
                .find(|v| v.starts_with("Uid:"))
                .unwrap()
                .split_whitespace()
                .skip(1)
                .collect();
            if uids != ["65533", "65533", "65533", "65533"] {
                continue;
            }
            fs::write(directory.join("validator-identity"), status).unwrap();
            println!("BOUNDARY OBSERVED: actual Suricata -T process runs with UID65533");
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("no live UID65533 Suricata validator was observed within35s");
}
fn main() {
    assert_eq!(
        fs::read_to_string("/etc/aegis/appliance").unwrap().trim(),
        "AEGIS-DEDICATED-APPLIANCE"
    );
    let mode = std::env::args().nth(1).unwrap();
    if mode == "validator" {
        observe_validator();
        return;
    }
    assert!(mode == "web" || mode == "worker");
    let uid = if mode == "web" { 65531 } else { 65532 };
    unsafe {
        assert_eq!(geteuid(), 0);
        assert_eq!(setgroups(0, std::ptr::null()), 0);
        assert_eq!(setresgid(uid, uid, uid), 0);
        assert_eq!(setresuid(uid, uid, uid), 0);
        assert_eq!(prctl(38, 1, 0, 0, 0), 0);
        assert_eq!(geteuid(), uid);
    }
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for field in ["CapEff:", "CapPrm:", "CapAmb:"] {
        let value = status
            .lines()
            .find(|v| v.starts_with(field))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap();
        assert!(value.bytes().all(|b| b == b'0'));
    }
    for file in [
        "token",
        "console-password.hash",
        "state.json",
        "network.json",
        "tls/server.key",
    ] {
        assert!(
            fs::read(format!("/var/lib/aegis/controller/{file}")).is_err(),
            "private state readable: {file}"
        );
    }
    println!(
        "BOUNDARY PASS: UID{uid} cannot read administrator credentials or authoritative state"
    );
    assert!(
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open("/etc/aegis/forbidden-web-write")
            .is_err()
    );
    println!("BOUNDARY PASS: UID{uid} cannot modify system configuration");
    if mode == "worker" {
        assert!(UnixStream::connect("/run/aegis-control/control.sock").is_err());
        println!("BOUNDARY PASS: inference UID65532 cannot connect to privileged IPC");
        return;
    }
    let denied = frame(
        r#"{"version":1,"credential":"","client_ip":"127.0.0.1","operation":{"kind":"status"},"body":{}}"#,
    );
    assert!(denied.contains("\"status\":401"));
    println!(
        "BOUNDARY PASS: permitted IPC peer still needs independent administrator authentication"
    );
    let forged = frame(
        r#"{"version":1,"credential":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_ip":"127.0.0.1","operation":{"kind":"freeze"},"body":{"frozen":true}}"#,
    );
    assert!(forged.contains("\"status\":401"));
    println!("BOUNDARY PASS: forged administrator credential cannot mutate policy");
    let command = frame(
        r#"{"version":1,"credential":"","client_ip":"127.0.0.1","operation":{"kind":"status","command":"id"},"body":{}}"#,
    );
    assert!(command.contains("\"status\":422"));
    println!("BOUNDARY PASS: unknown command and operation fields are rejected");
    let mut stream = UnixStream::connect("/run/aegis-control/control.sock").unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(&(4u32 * 1024 * 1024 + 1).to_be_bytes())
        .unwrap();
    let mut n = [0; 4];
    stream.read_exact(&mut n).unwrap();
    let n = u32::from_be_bytes(n) as usize;
    assert!(n < 4096);
    let mut b = vec![0; n];
    stream.read_exact(&mut b).unwrap();
    assert!(String::from_utf8(b).unwrap().contains("\"status\":422"));
    println!("BOUNDARY PASS: oversized IPC frame is rejected before allocation");
    firewall_permission_probe();
    nft_subprocess_diagnostic();
}
