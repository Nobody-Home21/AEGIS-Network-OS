#!/usr/bin/env python3
"""Prepare the approved diagnostic-only addition, without editing held Rust."""
from pathlib import Path
import difflib
import hashlib
import json
import subprocess

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
SOURCE = ROOT / 'tests/native_advanced_services.rs'
FORMATTER = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-tools/rust/bin/rustfmt')

HELPERS = r'''
// RFC 8415 sections 16.10/18.3.6 and RFC 3646 section 3. This is a
// bounded diagnostic response checker, not a production DHCP client.
fn validate_information_reply(
    packet: &[u8],
    transaction: &[u8; 3],
    client_id: &[u8],
    expected_dns: &[Ipv6Addr],
) -> Result<()> {
    ensure!(packet.len() >= 4 && packet.len() <= 4096, "invalid information reply size");
    ensure!(packet[0] == 7 && packet[1..4] == *transaction, "uncorrelated information reply");
    let options = v6_options(&packet[4..])?;
    let mut unique = BTreeSet::new();
    let mut offset = 4;
    while offset < packet.len() {
        let kind = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let size = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        if matches!(kind, 1 | 2 | 13 | 23) {
            ensure!(unique.insert(kind), "duplicate information reply identity or option");
        }
        offset += 4 + size;
    }
    ensure!(options.get(&1).map(Vec::as_slice) == Some(client_id), "information reply client identity differs");
    ensure!(options.get(&2).is_some_and(|value| value.len() >= 4), "information reply has no server identity");
    ensure!(![3, 4, 25].iter().any(|kind| options.contains_key(kind)), "information reply unexpectedly contains an address or prefix IA");
    if let Some(status) = options.get(&13) {
        ensure!(status.len() >= 2 && status[..2] == [0, 0], "information reply has non-success status");
    }
    ensure!(!expected_dns.is_empty(), "information-only fixture needs an explicit DNS server");
    let expected: Vec<u8> = expected_dns.iter().flat_map(|address| address.octets()).collect();
    ensure!(options.get(&23).map(Vec::as_slice) == Some(expected.as_slice()), "information reply DNS option differs from configured IPv6 servers");
    Ok(())
}

fn dhcp6_information(ns: &str, dns_servers: &[String]) -> Result<()> {
    let ns = ns.to_string();
    let expected_dns = dns_servers.iter().map(|value| value.parse()).collect::<std::result::Result<Vec<Ipv6Addr>, _>>()?;
    thread::spawn(move || -> Result<()> {
        enter(&ns)?;
        let socket = UdpSocket::bind("[::]:546")?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        bind_device(socket.as_raw_fd(), "plan")?;
        let interface = std::ffi::CString::new("plan")?;
        let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
        ensure!(index != 0, "information client interface is absent");
        let destination = SocketAddrV6::new("ff02::1:2".parse()?, 547, 0, index);
        let transaction = rand::random::<[u8; 3]>();
        let client_id = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 0x19];
        // One isolated diagnostic client, with the standard initial-delay range
        // and exponentially increasing retransmission intervals. Stop after
        // four requests / twelve seconds instead of an unbounded client loop.
        thread::sleep(Duration::from_millis(u64::from(rand::random::<u16>()) % 1001));
        let started = Instant::now();
        let deadline = started + Duration::from_secs(12);
        let mut next_send = started;
        let mut interval_ms = 1000u64;
        let mut attempts = 0;
        let mut received = 0;
        while Instant::now() < deadline {
            let now = Instant::now();
            if now >= next_send && attempts < 4 {
                let mut request = vec![11];
                request.extend_from_slice(&transaction);
                v6_option(&mut request, 1, &client_id);
                v6_option(&mut request, 6, &23u16.to_be_bytes());
                let elapsed = (started.elapsed().as_millis() / 10).min(u128::from(u16::MAX)) as u16;
                v6_option(&mut request, 8, &elapsed.to_be_bytes());
                socket.send_to(&request, destination)?;
                attempts += 1;
                let jitter = 900 + u64::from(rand::random::<u16>()) % 201;
                next_send = now + Duration::from_millis(interval_ms * jitter / 1000);
                interval_ms *= 2;
            }
            // One sentinel byte makes an oversized UDP datagram fail validation
            // even when recv_from truncates its remaining payload.
            let mut packet = [0u8; 4097];
            let (size, source) = match socket.recv_from(&mut packet) {
                Ok(value) => value,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
                Err(error) => return Err(error.into()),
            };
            received += 1;
            ensure!(received <= 64, "information reply observation bound exceeded");
            if source.port() != 547 || !source.is_ipv6() || size < 4 || packet[1..4] != transaction {
                continue;
            }
            validate_information_reply(&packet[..size], &transaction, &client_id, &expected_dns)?;
            println!("PASS actual stateless DHCPv6 INFORMATION-REQUEST/REPLY with exact DNS option/client identity, server identifier present and no IA; attempts={attempts}");
            return Ok(());
        }
        bail!("deadline waiting for correlated stateless DHCPv6 information reply after {attempts} requests")
    }).join().map_err(|_| anyhow::anyhow!("DHCPv6 information client thread failed"))?
}

#[test]
fn information_reply_validation_requires_identity_dns_and_no_address_allocation() {
    // Pure bounded wire-parser controls. This test opens no socket or namespace.
    let transaction = [0xae, 0x61, 0x19];
    let client = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 0x19];
    let server = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 0x20];
    let dns: Ipv6Addr = "2001:db8:50::1".parse().unwrap();
    let reply = |with_server: bool, dns_bytes: &[u8]| {
        let mut packet = vec![7];
        packet.extend_from_slice(&transaction);
        v6_option(&mut packet, 1, &client);
        if with_server { v6_option(&mut packet, 2, &server); }
        v6_option(&mut packet, 23, dns_bytes);
        packet
    };
    let valid = reply(true, &dns.octets());
    assert!(validate_information_reply(&valid, &transaction, &client, &[dns]).is_ok());
    let rejected = |packet: &[u8]| assert!(validate_information_reply(packet, &transaction, &client, &[dns]).is_err());
    let mut wrong_transaction = valid.clone(); wrong_transaction[3] ^= 1; rejected(&wrong_transaction);
    let mut advertise = valid.clone(); advertise[0] = 2; rejected(&advertise);
    let mut wrong_client = valid.clone(); wrong_client[8] ^= 1; rejected(&wrong_client);
    rejected(&reply(false, &dns.octets()));
    rejected(&reply(true, &dns.octets()[..15]));
    rejected(&reply(true, &"2001:db8:50::2".parse::<Ipv6Addr>().unwrap().octets()));
    rejected(&valid[..valid.len() - 1]);
    let mut oversized = vec![0u8; 4097]; oversized[..valid.len()].copy_from_slice(&valid); rejected(&oversized);
    for kind in [3, 4, 25] { let mut packet = valid.clone(); v6_option(&mut packet, kind, &[0; 12]); rejected(&packet); }
    for (kind, value) in [(1, client.to_vec()), (2, server.to_vec()), (23, dns.octets().to_vec()), (13, vec![0, 2])] {
        let mut packet = valid.clone(); v6_option(&mut packet, kind, &value); rejected(&packet);
    }
}

'''

STAGE = r'''
    p.advanced.ipv6[0].mode = RaMode::Stateless;
    let information_only = start_dnsmasq(f, &p, "families-stateless-without-ra")?;
    require_family_listeners(f, &information_only, false, true, false)?;
    dhcp6_information(client, &p.advanced.ipv6[0].dns_servers)
        .context("stateless DHCPv6 information without router advertisements")?;
    require_no_router_advertisement(client)?;
    stop_dnsmasq(f, &information_only)?;
    p.advanced.ipv6[0].mode = RaMode::Stateful;

'''


def main():
    before = SOURCE.read_bytes()
    assert hashlib.sha256(before).hexdigest() == 'ed7347c26a06381a4955a3d034e4310ec8e959ed187d96109bd4b2150740ab55'
    text = before.decode()
    text = text.replace('//! Explicit guest-only interoperability gates. No test in this file may run in\n//! the initial network namespace or without the dedicated appliance marker.\n',
                        '//! Explicit guest-only interoperability gates. Native network cases may not run\n//! in the initial network namespace or without the dedicated appliance marker.\n//! Pure wire-parser tests below perform no native/network operation.\n',1)
    assert text.count('\nstruct RawSocket(i32);') == 1
    text = text.replace('\nstruct RawSocket(i32);', '\n'+HELPERS+'struct RawSocket(i32);',1)
    needle = '    stop_dnsmasq(f, &without_ra)?;\n\n'
    assert text.count(needle) == 1
    text = text.replace(needle, needle+STAGE,1)
    needle = 'independent_family_switches=1 ra_only_no_udp547=1'
    assert text.count(needle) == 1
    text = text.replace(needle,needle+' stateless_no_ra_information=1',1)
    (OUT/'before-native_advanced_services.rs').write_bytes(before)
    proposed = OUT/'proposed-native_advanced_services.rs'
    proposed.write_text(text)
    subprocess.run([str(FORMATTER),'--edition','2021',str(proposed)],check=True)
    after=proposed.read_bytes()
    assert SOURCE.read_bytes()==before
    (OUT/'proposed.diff').write_text(''.join(difflib.unified_diff(before.decode().splitlines(True),after.decode().splitlines(True),fromfile='a/tests/native_advanced_services.rs',tofile='b/tests/native_advanced_services.rs')))
    result={'schema':1,'status':'PREPARED_NOT_APPLIED_OR_COMPILED','before_sha256':hashlib.sha256(before).hexdigest(),'proposed_sha256':hashlib.sha256(after).hexdigest(),'proposed_bytes':len(after),'production_unchanged':True,'held_fixture_unchanged':True,'new_ordinary_parser_test_count':1,'new_ignored_case_count':0,'scope':['Bounded actual INFORMATION-REQUEST/REPLY on stateless-without-RA config','Exact transaction/client/server identity, DNS server option, absent IA_NA/IA_TA/IA_PD','Owned UDP547 and solicited-RA absence','Existing retained Stateful mode restored before later RA-only/disable/re-enable assertions'],'wire_limits':{'datagram_bytes':4096,'received_datagrams':64,'requests':4,'positive_window_seconds':12,'first_delay_milliseconds_max':1000,'negative_RA_window':'existing bounded helper unchanged'},'mutating_operation_retries':False,'sources':[{'url':'https://www.rfc-editor.org/rfc/rfc8415.html','sections':['16.10','18.2.6','18.3.6'],'used_for':'Information-request/reply message and identity rules; diagnostic uses a deliberately bounded retry window.'},{'url':'https://www.rfc-editor.org/rfc/rfc3646.html','section':'3','used_for':'DNS recursive server option23 consists of16-byte IPv6 addresses.'}],'checks':['Pinned rustfmt edition2021 parse/format on external proposed copy'],'limits':['No Cargo, native case or guest executed','Existing single ignored Advanced case still requires a full new matching-image run','The pure parser test is not packet enforcement proof']}
    result['revision'] = 2
    result['wire_limits']['receive_buffer_bytes'] = 4097
    result['review_refinements'] = ['4097-byte receive buffer followed by <=4096 validation prevents truncation hiding trailing options', 'Server identifier presence is required; no comparison to a pre-known server DUID or authenticated server identity is claimed']
    result['scope'][1] = 'Exact transaction/client identity, server identifier presence, exact DNS option, absent IA_NA/IA_TA/IA_PD'
    (OUT/'PROPOSAL.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'path':str(OUT/'PROPOSAL.json'),'sha256':hashlib.sha256((OUT/'PROPOSAL.json').read_bytes()).hexdigest(),'fixture_sha256':result['proposed_sha256']}))


if __name__=='__main__':
    main()
