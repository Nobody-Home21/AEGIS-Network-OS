//! Disposable-guest diagnostic helper; never part of the installed appliance.
//! All destinations and packets are fixed synthetic fixture values.
use std::{
    fs, io,
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};

fn guard() {
    assert_eq!(
        fs::read_to_string("/etc/aegis/appliance").unwrap().trim(),
        "AEGIS-DEDICATED-APPLIANCE"
    );
    assert_eq!(
        fs::read_to_string("/run/aegis-services-probe-authorized")
            .unwrap()
            .trim(),
        "disposable-qemu-service-namespace-only"
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap(),
        "diagnostic requires a child network namespace"
    );
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn skip_name(bytes: &[u8], position: &mut usize) {
    for _ in 0..128 {
        let value = *bytes.get(*position).expect("truncated DNS name");
        *position += 1;
        if value == 0 {
            return;
        }
        if value & 0xc0 == 0xc0 {
            assert!(*position < bytes.len(), "truncated DNS pointer");
            *position += 1;
            return;
        }
        assert!(value <= 63, "invalid DNS label");
        *position += value as usize;
        assert!(*position <= bytes.len(), "truncated DNS label");
    }
    panic!("DNS name limit exceeded");
}

fn query(server: &str, name: &str, kind: u16) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.connect((server, 53))?;
    let mut packet = vec![0xae, 0x04, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    socket.send(&packet)?;
    let mut response = [0u8; 4096];
    let size = socket.recv(&mut response)?;
    Ok(response[..size].to_vec())
}

fn assert_answer(
    server: &str,
    name: &str,
    kind: u16,
    expected: &[u8],
    ttl_max: u32,
    authoritative: bool,
) {
    let bytes = query(server, name, kind).expect("DNS query failed");
    assert!(bytes.len() >= 12, "truncated DNS header");
    assert_eq!(u16_at(&bytes, 0), 0xae04, "DNS transaction mismatch");
    let flags = u16_at(&bytes, 2);
    assert_eq!(flags & 0x820f, 0x8000, "DNS error or truncated response");
    if authoritative {
        assert_ne!(flags & 0x0400, 0, "local DNS answer must be authoritative");
    }
    assert_eq!(u16_at(&bytes, 4), 1);
    let mut position = 12usize;
    skip_name(&bytes, &mut position);
    assert_eq!(u16_at(&bytes, position), kind);
    position += 4;
    let mut found = false;
    let mut observed_ttl = 0;
    for _ in 0..u16_at(&bytes, 6) {
        skip_name(&bytes, &mut position);
        assert!(position + 10 <= bytes.len());
        let answer_type = u16_at(&bytes, position);
        let class = u16_at(&bytes, position + 2);
        let ttl = u32::from_be_bytes(bytes[position + 4..position + 8].try_into().unwrap());
        let length = u16_at(&bytes, position + 8) as usize;
        position += 10;
        assert!(position + length <= bytes.len());
        if answer_type == kind && class == 1 && &bytes[position..position + length] == expected {
            assert!(ttl > 0 && ttl <= ttl_max, "unexpected answer TTL {ttl}");
            if authoritative {
                assert_eq!(ttl, ttl_max);
            }
            found = true;
            observed_ttl = ttl;
        }
        position += length;
    }
    assert!(found, "expected DNS address missing");
    println!(
        "DNS_PROBE_PASS name={name} type={kind} ttl={observed_ttl} authoritative={authoritative}"
    );
}

#[repr(C)]
struct SocketAddress {
    family: u16,
    port: u16,
    address: u32,
    zero: [u8; 8],
}
unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn sendto(
        fd: i32,
        bytes: *const u8,
        length: usize,
        flags: i32,
        address: *const std::ffi::c_void,
        address_length: u32,
    ) -> isize;
}

fn protocols() {
    // A single inert payload for each allowlisted IP protocol number is dropped
    // in the router's raw hook. This tests classification, not protocol sessions.
    let address = SocketAddress {
        family: 2,
        port: 0,
        address: u32::from_ne_bytes([192, 0, 2, 2]),
        zero: [0; 8],
    };
    for (name, number) in [
        ("igmp", 2),
        ("gre", 47),
        ("esp", 50),
        ("ah", 51),
        ("sctp", 132),
        ("udplite", 136),
        ("ipip", 4),
        ("ipv6", 41),
        ("ospf", 89),
        ("pim", 103),
        ("vrrp", 112),
    ] {
        // Linux AF_INET, SOCK_RAW | SOCK_CLOEXEC; fixed loopback-isolated fixture.
        let descriptor = unsafe { socket(2, 3 | 0x80000, number) };
        assert!(
            descriptor >= 0,
            "raw fixture socket {name}: {}",
            io::Error::last_os_error()
        );
        let owned = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let payload = [0u8; 64];
        let sent = unsafe {
            sendto(
                owned.as_raw_fd(),
                payload.as_ptr(),
                payload.len(),
                0,
                &address as *const _ as *const _,
                std::mem::size_of::<SocketAddress>() as u32,
            )
        };
        assert_eq!(
            sent,
            payload.len() as isize,
            "raw fixture send {name}: {}",
            io::Error::last_os_error()
        );
        println!("PROTOCOL_PROBE_SENT name={name} number={number}");
    }
}

fn main() {
    guard();
    match std::env::args().nth(1).as_deref() {
        Some("local") | Some("redirect") => {
            let redirect = std::env::args().nth(1).as_deref() == Some("redirect");
            let server = if redirect {
                "198.51.100.53"
            } else {
                "192.168.50.1"
            };
            assert_answer(
                server,
                "printer.home.arpa",
                1,
                &Ipv4Addr::new(192, 168, 50, 20).octets(),
                300,
                true,
            );
            assert_answer(
                server,
                "printer.home.arpa",
                28,
                &"2001:db8::20".parse::<Ipv6Addr>().unwrap().octets(),
                300,
                true,
            );
        }
        Some("cache") => assert_answer(
            "192.168.50.1",
            "cache.fixture.example",
            1,
            // Comparison-only DNS answer; no connection is made to this IP.
            // TEST-NET answers intentionally trigger production rebind guards.
            &Ipv4Addr::new(8, 8, 4, 4).octets(),
            120,
            false,
        ),
        Some("rebind-upstream") => assert_answer(
            "192.0.2.2",
            "rebind.fixture.example",
            1,
            &Ipv4Addr::new(198, 51, 100, 20).octets(),
            120,
            true,
        ),
        Some("rebind-denied") => {
            let bytes = query("192.168.50.1", "rebind.fixture.example", 1)
                .expect("bounded rebind rejection query failed");
            assert!(bytes.len() >= 12, "truncated DNS rejection");
            assert_eq!(u16_at(&bytes, 0), 0xae04, "DNS transaction mismatch");
            assert_eq!(u16_at(&bytes, 2) & 0x820f, 0x8000, "DNS error or truncation");
            assert_eq!(u16_at(&bytes, 4), 1, "unexpected DNS question count");
            assert_eq!(u16_at(&bytes, 6), 0, "upstream TEST-NET answer escaped rebind protection");
            println!("DNS_REBIND_DENIED name=rebind.fixture.example address=198.51.100.20");
        }
        Some("wan-denied") => {
            let error = query("192.0.2.1", "printer.home.arpa", 1)
                .expect_err("WAN DNS query unexpectedly answered");
            assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionRefused
                ),
                "unexpected WAN probe failure: {error}"
            );
            println!("DNS_WAN_DENIED");
        }
        Some("protocols") => protocols(),
        _ => panic!("expected local, redirect, cache, rebind-upstream, rebind-denied, wan-denied or protocols fixture mode"),
    }
}
