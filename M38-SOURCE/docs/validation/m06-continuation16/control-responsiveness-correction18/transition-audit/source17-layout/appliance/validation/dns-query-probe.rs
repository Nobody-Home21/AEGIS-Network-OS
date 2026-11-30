//! Diagnostic media only: bounded UDP DNS observation inside a disposable AEGIS guest.
//! This helper is never part of the installed appliance.
use std::{
    env, fs, io,
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    time::Duration,
};

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("truncated DNS number"),
    )
}
fn skip_name(bytes: &[u8], at: &mut usize) {
    for _ in 0..128 {
        let length = *bytes.get(*at).expect("truncated DNS name");
        *at += 1;
        if length == 0 {
            return;
        }
        if length & 0xc0 == 0xc0 {
            assert!(*at < bytes.len(), "truncated DNS pointer");
            *at += 1;
            return;
        }
        assert!(length <= 63, "invalid DNS label");
        *at += length as usize;
        assert!(*at <= bytes.len(), "truncated DNS label");
    }
    panic!("DNS name exceeds bounded parser");
}

fn validate_name(name: &str) {
    assert!(
        name.len() <= 253
            && name.split('.').all(|label| !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || v == b'-')),
        "invalid DNS name"
    );
}

fn unavailable(error: io::Error) {
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ),
        "DNS unavailability requires refusal or a bounded timeout, got {error}"
    );
}

fn expect_loopback_unavailable(name: &str) {
    validate_name(name);
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback UDP socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .connect(server)
        .expect("fixed loopback DNS destination");
    let mut request = vec![0xae, 0x45, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        request.push(label.len() as u8);
        request.extend_from_slice(label.as_bytes());
    }
    request.extend([0, 0, 1, 0, 1]);
    assert_eq!(
        socket
            .send(&request)
            .expect("bounded loopback UDP DNS query send"),
        request.len(),
        "short DNS query send"
    );
    let mut response = [0u8; 4096];
    match socket.recv(&mut response) {
        // Any packet proves a UDP listener, including NXDOMAIN, malformed DNS
        // or a zero-byte datagram. A failed positive-answer parser is not
        // evidence that the loopback listener is excluded.
        Ok(size) => panic!("loopback UDP DNS unexpectedly returned {size} bytes"),
        Err(error) => unavailable(error),
    }
    match TcpStream::connect_timeout(&server, Duration::from_secs(2)) {
        Ok(_) => panic!("loopback TCP DNS unexpectedly accepted a connection"),
        Err(error) => unavailable(error),
    }
    println!("DNS_LOOPBACK_UNAVAILABLE_PASS udp=no_response tcp=no_listener");
}

fn main() {
    assert_eq!(
        fs::read_to_string("/etc/aegis/appliance")
            .expect("dedicated appliance marker required")
            .trim(),
        "AEGIS-DEDICATED-APPLIANCE"
    );
    let args: Vec<String> = env::args().collect();
    if args
        .get(1)
        .is_some_and(|arg| arg == "--expect-loopback-unavailable")
    {
        assert_eq!(
            args.len(),
            3,
            "usage: dns-query-probe --expect-loopback-unavailable NAME"
        );
        expect_loopback_unavailable(&args[2]);
        return;
    }
    assert_eq!(
        args.len(),
        5,
        "usage: dns-query-probe SERVER NAME EXPECTED_IPV4 TTL"
    );
    let server: Ipv4Addr = args[1].parse().expect("IPv4 DNS server required");
    assert!(
        [Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 168, 77, 10)].contains(&server),
        "only fixed disposable-guest DNS destinations are permitted"
    );
    let name = &args[2];
    validate_name(name);
    let expected: Ipv4Addr = args[3].parse().expect("expected IPv4 answer required");
    assert_eq!(
        &expected.octets()[..3],
        &[198, 51, 100],
        "synthetic documentation answer required"
    );
    let expected_ttl: u32 = args[4].parse().expect("numeric TTL required");
    assert!(expected_ttl <= 86400, "TTL exceeds diagnostic bound");
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("UDP socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.connect((server, 53)).expect("UDP DNS destination");
    let mut request = vec![0xae, 0x44, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        request.push(label.len() as u8);
        request.extend_from_slice(label.as_bytes());
    }
    request.extend([0, 0, 1, 0, 1]);
    socket.send(&request).expect("UDP DNS send");
    let mut buffer = [0u8; 4096];
    let size = socket
        .recv(&mut buffer)
        .expect("UDP DNS response within two seconds");
    let data = &buffer[..size];
    assert!(size >= 12, "truncated DNS header");
    assert_eq!(u16_at(data, 0), 0xae44, "DNS transaction mismatch");
    let flags = u16_at(data, 2);
    assert_eq!(flags & 0x820f, 0x8000, "DNS error or truncated response");
    assert_ne!(flags & 0x0400, 0, "local record must be authoritative");
    assert_eq!(u16_at(data, 4), 1, "unexpected DNS question count");
    let mut at = 12;
    skip_name(data, &mut at);
    assert!(at + 4 <= size, "truncated DNS question");
    assert_eq!(u16_at(data, at), 1, "DNS question must be A");
    assert_eq!(u16_at(data, at + 2), 1, "DNS question class must be IN");
    at += 4;
    let answers = u16_at(data, 6);
    assert!(
        answers > 0 && answers <= 32,
        "DNS answer count exceeds diagnostic bound"
    );
    let mut matched = false;
    for _ in 0..answers {
        skip_name(data, &mut at);
        assert!(at + 10 <= size, "truncated DNS answer");
        let kind = u16_at(data, at);
        let class = u16_at(data, at + 2);
        let ttl = u32::from_be_bytes(data[at + 4..at + 8].try_into().unwrap());
        let length = u16_at(data, at + 8) as usize;
        at += 10;
        assert!(at + length <= size, "truncated DNS answer data");
        if kind == 1 && class == 1 && length == 4 && data[at..at + 4] == expected.octets() {
            assert_eq!(ttl, expected_ttl, "unexpected local DNS TTL");
            matched = true;
        }
        at += length;
    }
    assert!(matched, "expected local A record missing");
    println!(
        "DNS_UDP_QUERY_PASS source={} server={} name={} address={} ttl={}",
        socket.local_addr().unwrap().ip(),
        server,
        name,
        expected,
        expected_ttl
    );
}
