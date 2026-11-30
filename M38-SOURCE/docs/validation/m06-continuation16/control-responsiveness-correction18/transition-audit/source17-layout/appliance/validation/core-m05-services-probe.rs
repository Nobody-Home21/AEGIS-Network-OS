//! Diagnostic media only. Fixed synthetic DNS/DHCP traffic in a disposable
//! appliance child namespace; this helper is not installed in the product.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

const ROUTER: &str = "192.168.50.1";
const PEER: &str = "192.168.50.9";
const MAC: [u8; 6] = [2, 17, 34, 51, 68, 85];
const DNS_ID: u16 = 0xae05;
const DHCP_ID: [u8; 4] = [0xae, 0x05, 0x12, 0x21];

fn guard() {
    assert_eq!(
        fs::read_to_string("/etc/aegis/appliance").unwrap().trim(),
        "AEGIS-DEDICATED-APPLIANCE"
    );
    assert_eq!(
        fs::read_to_string("/run/aegis-core-m05-services-probe-authorized")
            .unwrap()
            .trim(),
        "disposable-qemu-core-services-namespace-only"
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap(),
        "diagnostic requires an isolated child network namespace"
    );
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(
        data.get(at..at + 2)
            .expect("truncated number")
            .try_into()
            .unwrap(),
    )
}

fn dns_name(data: &[u8], at: &mut usize) -> String {
    let mut cursor = *at;
    let mut consumed = None;
    let mut seen = BTreeSet::new();
    let mut labels = Vec::new();
    for _ in 0..128 {
        assert!(seen.insert(cursor), "DNS compression cycle");
        let count = *data.get(cursor).expect("truncated DNS name");
        if count & 0xc0 == 0xc0 {
            let pointer = (u16_at(data, cursor) & 0x3fff) as usize;
            consumed.get_or_insert(cursor + 2);
            cursor = pointer;
        } else if count == 0 {
            *at = consumed.unwrap_or(cursor + 1);
            let name = labels.join(".");
            assert!(name.len() <= 253, "DNS name exceeds bound");
            return name;
        } else {
            assert!(count <= 63, "invalid DNS label");
            cursor += 1;
            let label = data
                .get(cursor..cursor + count as usize)
                .expect("truncated DNS label");
            assert!(
                label.iter().all(|b| b.is_ascii()),
                "non-ASCII fixture DNS name"
            );
            labels.push(std::str::from_utf8(label).unwrap().to_ascii_lowercase());
            cursor += count as usize;
        }
    }
    panic!("DNS name traversal exceeds bound");
}

fn request(name: &str, kind: u16) -> Vec<u8> {
    let mut data = vec![0xae, 0x05, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        assert!(!label.is_empty() && label.len() <= 63);
        data.push(label.len() as u8);
        data.extend_from_slice(label.as_bytes());
    }
    data.push(0);
    data.extend_from_slice(&kind.to_be_bytes());
    data.extend_from_slice(&1u16.to_be_bytes());
    data
}

fn query(server: &str, name: &str, kind: u16, tcp: bool) -> io::Result<Vec<u8>> {
    assert!(
        ["127.0.0.1", ROUTER, PEER].contains(&server),
        "fixed fixture destination required"
    );
    let data = request(name, kind);
    if tcp {
        let address: SocketAddr = format!("{server}:53").parse().unwrap();
        let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(&(data.len() as u16).to_be_bytes())?;
        socket.write_all(&data)?;
        let mut size = [0u8; 2];
        socket.read_exact(&mut size)?;
        let count = u16::from_be_bytes(size) as usize;
        assert!(
            (12..=4096).contains(&count),
            "DNS TCP reply size exceeds fixture bound"
        );
        let mut answer = vec![0u8; count];
        socket.read_exact(&mut answer)?;
        Ok(answer)
    } else {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.connect((server, 53))?;
        socket.send(&data)?;
        let mut answer = [0u8; 4096];
        let count = socket.recv(&mut answer)?;
        Ok(answer[..count].to_vec())
    }
}

#[derive(Debug)]
struct Answer {
    name: String,
    kind: u16,
    ttl: u32,
    start: usize,
    end: usize,
}

fn answers(data: &[u8], name: &str, kind: u16, allow_nxdomain: bool) -> Vec<Answer> {
    assert!(data.len() >= 12, "truncated DNS header");
    assert_eq!(u16_at(data, 0), DNS_ID, "DNS transaction mismatch");
    let flags = u16_at(data, 2);
    assert_eq!(flags & 0x8200, 0x8000, "DNS answer missing QR or truncated");
    assert!(
        flags & 15 == 0 || (allow_nxdomain && flags & 15 == 3),
        "DNS error {flags:04x}"
    );
    assert_eq!(u16_at(data, 4), 1, "one DNS question required");
    let mut at = 12;
    assert_eq!(dns_name(data, &mut at), name.to_ascii_lowercase());
    assert_eq!(u16_at(data, at), kind);
    assert_eq!(u16_at(data, at + 2), 1);
    at += 4;
    let count = u16_at(data, 6);
    assert!(count <= 32, "DNS answer count exceeds fixture bound");
    let mut result = Vec::new();
    for _ in 0..count {
        let name = dns_name(data, &mut at);
        let kind = u16_at(data, at);
        assert_eq!(u16_at(data, at + 2), 1, "DNS answer class must be IN");
        let ttl = u32::from_be_bytes(
            data.get(at + 4..at + 8)
                .expect("truncated TTL")
                .try_into()
                .unwrap(),
        );
        let size = u16_at(data, at + 8) as usize;
        at += 10;
        assert!(at + size <= data.len(), "truncated answer data");
        result.push(Answer {
            name,
            kind,
            ttl,
            start: at,
            end: at + size,
        });
        at += size;
    }
    result
}

fn address_answer(server: &str, name: &str, expected: Ipv4Addr, tcp: bool, ttl: Option<u32>) {
    let data = query(server, name, 1, tcp).expect("bounded DNS address query failed");
    let records = answers(&data, name, 1, false);
    let item = records
        .iter()
        .find(|r| r.name == name && r.kind == 1 && data[r.start..r.end] == expected.octets())
        .expect("expected DNS A answer missing");
    if let Some(ttl) = ttl {
        assert_eq!(item.ttl, ttl, "unexpected local TTL");
    }
    println!(
        "CORE_DNS_A_PASS server={server} name={name} address={expected} transport={}",
        if tcp { "tcp" } else { "udp" }
    );
}

fn local_records(server: &str) {
    address_answer(
        server,
        "aegis.home.arpa",
        ROUTER.parse().unwrap(),
        false,
        Some(300),
    );
    address_answer(
        server,
        "aegis.home.arpa",
        ROUTER.parse().unwrap(),
        true,
        Some(300),
    );
    let data = query(server, "aegis.home.arpa", 28, false).unwrap();
    let records = answers(&data, "aegis.home.arpa", 28, false);
    let ipv6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
    assert!(records.iter().any(|r| r.kind == 28
        && r.name == "aegis.home.arpa"
        && data[r.start..r.end] == ipv6.octets()));
    let data = query(server, "gateway.home.arpa", 1, false).unwrap();
    let records = answers(&data, "gateway.home.arpa", 1, false);
    for (owner, target) in [
        ("gateway.home.arpa", "router.home.arpa"),
        ("router.home.arpa", "aegis.home.arpa"),
    ] {
        let record = records
            .iter()
            .find(|r| r.name == owner && r.kind == 5)
            .expect("CNAME chain link missing");
        let mut at = record.start;
        assert_eq!(dns_name(&data, &mut at), target);
        assert_eq!(at, record.end);
    }
    assert!(records.iter().any(|r| r.name == "aegis.home.arpa"
        && r.kind == 1
        && data[r.start..r.end] == [192, 168, 50, 1]));
    for name in [
        "9.50.168.192.in-addr.arpa",
        "9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
    ] {
        let data = query(server, name, 12, false).unwrap();
        let records = answers(&data, name, 12, false);
        let record = records
            .iter()
            .find(|r| r.name == name && r.kind == 12)
            .expect("PTR answer missing");
        let mut at = record.start;
        assert_eq!(dns_name(&data, &mut at), "upstream.home.arpa");
        assert_eq!(at, record.end);
    }
    let name = "_sip._tcp.home.arpa";
    let data = query(server, name, 33, false).unwrap();
    let records = answers(&data, name, 33, false);
    let record = records
        .iter()
        .find(|r| r.name == name && r.kind == 33)
        .expect("SRV answer missing");
    assert!(record.end >= record.start + 7);
    assert_eq!(u16_at(&data, record.start), 10);
    assert_eq!(u16_at(&data, record.start + 2), 20);
    assert_eq!(u16_at(&data, record.start + 4), 5060);
    let mut at = record.start + 6;
    assert_eq!(dns_name(&data, &mut at), "aegis.home.arpa");
    assert_eq!(at, record.end);
    let name = "_dmarc.home.arpa";
    let data = query(server, name, 16, false).unwrap();
    let records = answers(&data, name, 16, false);
    let record = records
        .iter()
        .find(|r| r.name == name && r.kind == 16)
        .expect("TXT answer missing");
    let mut at = record.start;
    let mut text = Vec::new();
    while at < record.end {
        let count = data[at] as usize;
        at += 1;
        assert!(at + count <= record.end, "truncated TXT character string");
        text.extend_from_slice(&data[at..at + count]);
        at += count;
    }
    assert_eq!(text, b"v=DMARC1; note=\"private, #1\"; path=C:\\dns");
    println!("CORE_DNS_RECORDS_PASS server={server} types=A,AAAA,CNAME,PTR,SRV,TXT");
}

fn denied(server: &str) {
    for tcp in [false, true] {
        let error =
            query(server, "aegis.home.arpa", 1, tcp).expect_err("disabled DNS listener answered");
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::ConnectionRefused
            ),
            "unexpected denial observation: {error}"
        );
    }
    println!("CORE_DNS_LISTENER_DENIED server={server} transports=udp,tcp");
}

fn forwarding(server: &str) {
    address_answer(
        server,
        "private.corp.example",
        "10.66.0.9".parse().unwrap(),
        false,
        None,
    );
    let name = "private.public.example";
    let data = query(server, name, 1, false).expect("bounded rebind query failed");
    assert!(
        answers(&data, name, 1, false).is_empty(),
        "private answer escaped its scoped rebind exception"
    );
    println!("CORE_DNS_FORWARDING_PASS allowed=corp.example denied=public.example");
}

unsafe extern "C" {
    fn setsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *const std::ffi::c_void,
        length: u32,
    ) -> i32;
}

fn dhcp_packet(kind: u8, requested: Option<[u8; 4]>) -> Vec<u8> {
    let mut packet = vec![0u8; 240];
    packet[0..3].copy_from_slice(&[1, 1, 6]);
    packet[4..8].copy_from_slice(&DHCP_ID);
    packet[10] = 0x80; // BOOTP broadcast flag: this diagnostic never installs a lease.
    packet[28..34].copy_from_slice(&MAC);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend([53, 1, kind, 61, 7, 1]);
    packet.extend(MAC);
    if let Some(address) = requested {
        packet.extend([50, 4]);
        packet.extend(address);
        packet.extend([54, 4, 192, 168, 50, 1]);
    }
    packet.extend([12, 13]);
    packet.extend(b"dynamic-probe");
    packet.extend([55, 8, 1, 3, 6, 15, 42, 51, 54, 121, 255]);
    packet.resize(packet.len().max(300), 0);
    packet
}

fn dhcp_options(data: &[u8]) -> BTreeMap<u8, Vec<u8>> {
    assert!(data.len() >= 240, "truncated DHCP reply");
    assert_eq!(&data[..3], &[2, 1, 6]);
    assert_eq!(&data[4..8], &DHCP_ID);
    assert_eq!(&data[28..34], &MAC);
    assert_eq!(&data[236..240], &[99, 130, 83, 99]);
    let mut options = BTreeMap::new();
    let mut at = 240;
    while at < data.len() {
        let code = data[at];
        at += 1;
        if code == 255 {
            return options;
        }
        if code == 0 {
            continue;
        }
        let count = *data.get(at).expect("truncated DHCP option length") as usize;
        at += 1;
        let value = data
            .get(at..at + count)
            .expect("truncated DHCP option")
            .to_vec();
        assert!(
            options.insert(code, value).is_none(),
            "duplicate short DHCP fixture option"
        );
        at += count;
    }
    panic!("DHCP option end marker missing");
}

fn dhcp_exchange(
    socket: &UdpSocket,
    packet: &[u8],
    reply_kind: u8,
) -> (Vec<u8>, BTreeMap<u8, Vec<u8>>) {
    for _ in 0..3 {
        socket
            .send_to(packet, "255.255.255.255:67")
            .expect("DHCP broadcast send");
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            socket
                .set_read_timeout(Some(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                ))
                .unwrap();
            let mut response = [0u8; 2048];
            match socket.recv_from(&mut response) {
                Ok((size, peer)) => {
                    if peer != "192.168.50.1:67".parse::<SocketAddr>().unwrap()
                        || size < 240
                        || response[4..8] != DHCP_ID
                    {
                        continue;
                    }
                    let options = dhcp_options(&response[..size]);
                    if options.get(&53).map(Vec::as_slice) == Some(&[reply_kind]) {
                        return (response[..size].to_vec(), options);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    break
                }
                Err(error) => panic!("DHCP receive failed: {error}"),
            }
        }
    }
    panic!("DHCP reply {reply_kind} did not arrive after three bounded attempts");
}

fn dhcp() {
    let socket = UdpSocket::bind("0.0.0.0:68").expect("exclusive DHCP client fixture socket");
    socket.set_broadcast(true).unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // Linux SOL_SOCKET / SO_BINDTODEVICE: fixed synthetic peer only.
    let device = b"client0\0";
    assert_eq!(
        unsafe {
            setsockopt(
                socket.as_raw_fd(),
                1,
                25,
                device.as_ptr().cast(),
                device.len() as u32,
            )
        },
        0,
        "bind DHCP probe to client0: {}",
        io::Error::last_os_error()
    );
    let (offer, offer_options) = dhcp_exchange(&socket, &dhcp_packet(1, None), 2);
    assert_eq!(offer_options[&54], [192, 168, 50, 1]);
    let offered: [u8; 4] = offer[16..20].try_into().unwrap();
    assert_eq!(&offered[..3], &[192, 168, 50]);
    assert!(
        (100..=199).contains(&offered[3]),
        "offer must belong to dynamic fixture pool"
    );
    let (ack, options) = dhcp_exchange(&socket, &dhcp_packet(3, Some(offered)), 5);
    assert_eq!(&ack[16..20], &offered);
    for (code, expected) in [
        (1, vec![255, 255, 255, 0]),
        (3, vec![192, 168, 50, 1]),
        (6, vec![192, 168, 50, 1]),
        (15, b"home.arpa".to_vec()),
        (42, vec![192, 168, 50, 2]),
        (51, 43200u32.to_be_bytes().to_vec()),
        (54, vec![192, 168, 50, 1]),
        (121, vec![16, 10, 20, 192, 168, 50, 2, 0, 192, 168, 50, 1]),
    ] {
        assert_eq!(
            options.get(&code),
            Some(&expected),
            "DHCP ACK option {code} mismatch"
        );
    }
    println!("DHCP_LEASE_ADDRESS={}", Ipv4Addr::from(offered));
    println!("CORE_DHCP_WIRE_PASS options=1,3,6,15,42,51,54,121 route=10.20.0.0/16@192.168.50.2 default=192.168.50.1 hostname=dynamic-probe");
}

fn main() {
    guard();
    let args: Vec<String> = std::env::args().collect();
    assert!(
        (2..=3).contains(&args.len()),
        "fixed diagnostic mode required"
    );
    match args[1].as_str() {
        "loopback-records" => local_records("127.0.0.1"),
        "lan-records" => local_records(ROUTER),
        "loopback-denied" => denied("127.0.0.1"),
        "lan-denied" => denied(ROUTER),
        "loopback-forwarding" => forwarding("127.0.0.1"),
        "lan-forwarding" => forwarding(ROUTER),
        "upstream-control" => address_answer(
            PEER,
            "private.public.example",
            "10.77.0.9".parse().unwrap(),
            false,
            Some(120),
        ),
        "dhcp" => dhcp(),
        "loopback-lease" | "lan-lease" => {
            let expected: Ipv4Addr = args
                .get(2)
                .expect("observed DHCP lease required")
                .parse()
                .unwrap();
            let octets = expected.octets();
            assert_eq!(&octets[..3], &[192, 168, 50]);
            assert!((100..=199).contains(&octets[3]));
            let server = if args[1] == "loopback-lease" {
                "127.0.0.1"
            } else {
                ROUTER
            };
            address_answer(server, "dynamic-probe.home.arpa", expected, false, None);
        }
        "dedicated-lease-unshared" => {
            let name = "dynamic-probe.home.arpa";
            let data = query("127.0.0.1", name, 1, false).unwrap();
            assert!(
                answers(&data, name, 1, true).is_empty(),
                "dedicated resolver unexpectedly claimed dynamic lease sharing"
            );
            println!("CORE_DEDICATED_LEASE_LIMITATION_CONFIRMED dynamic_name_not_shared=1");
        }
        _ => panic!("unknown fixed diagnostic mode"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_dns_names_are_bounded_and_cycles_are_rejected() {
        let data = b"\x04home\x04arpa\0\x03www\xc0\x00";
        let mut at = 11;
        assert_eq!(dns_name(data, &mut at), "www.home.arpa");
        assert_eq!(at, data.len());
        assert!(std::panic::catch_unwind(|| dns_name(&[0xc0, 0], &mut 0)).is_err());
        assert!(std::panic::catch_unwind(|| dns_name(&[3, b'a'], &mut 0)).is_err());
    }

    #[test]
    fn dhcp_options_require_an_end_marker_and_reject_truncation() {
        let mut data = dhcp_packet(5, None);
        data[0] = 2;
        let options = dhcp_options(&data);
        assert_eq!(options[&53], [5]);
        assert_eq!(options[&12], b"dynamic-probe");
        data.truncate(242);
        assert!(std::panic::catch_unwind(|| dhcp_options(&data)).is_err());
    }
}
