//! Builds the pcap fixtures in `tests/fixtures/` byte for byte.
//!
//! The fixtures are hand-made so that every expected count is known, and so that no third-party
//! traffic ever lands in the repository. Addresses come from the documentation ranges
//! (RFC 5737 and RFC 3849) and MAC addresses are locally administered.

use std::path::PathBuf;
use std::time::Duration;

use etherparse::{IpNumber, PacketBuilder};
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::{DataLink, Endianness};

const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const BROADCAST_MAC: [u8; 6] = [0xff; 6];

const CLIENT_V4: [u8; 4] = [192, 0, 2, 10];
const SERVER_V4: [u8; 4] = [192, 0, 2, 20];
const RESOLVER_V4: [u8; 4] = [192, 0, 2, 53];

const CLIENT_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
const SERVER_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
];

const BASE_TIME: Duration = Duration::from_secs(1_700_000_000);

pub const TCP_HANDSHAKE_AND_DNS: &str = "tcp_handshake_and_dns.pcap";
pub const MIXED_V6_ARP: &str = "mixed_v6_arp.pcap";

pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

/// Every committed fixture with the bytes it must contain.
pub fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            TCP_HANDSHAKE_AND_DNS,
            pcap(DataLink::ETHERNET, &tcp_handshake_and_dns_frames()),
        ),
        (
            MIXED_V6_ARP,
            pcap(DataLink::ETHERNET, &mixed_v6_arp_frames()),
        ),
    ]
}

/// Wraps frames in a little-endian, microsecond pcap, one millisecond apart.
///
/// The endianness is fixed so that the output does not depend on the machine running the tests.
pub fn pcap(datalink: DataLink, frames: &[Vec<u8>]) -> Vec<u8> {
    let header = PcapHeader {
        datalink,
        endianness: Endianness::Little,
        ..Default::default()
    };
    let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
    for (index, frame) in frames.iter().enumerate() {
        let timestamp = BASE_TIME + Duration::from_millis(index as u64);
        let length = u32::try_from(frame.len()).unwrap();
        let packet = PcapPacket::new(timestamp, length, frame.as_slice()).unwrap();
        writer.write_packet(&packet).unwrap();
    }
    writer.into_inner()
}

/// One TCP three-way handshake and one DNS query with its answer: 5 packets, 1 TCP flow,
/// 1 UDP flow.
pub fn tcp_handshake_and_dns_frames() -> Vec<Vec<u8>> {
    let dns_question = [
        &[7][..],
        b"example",
        &[3],
        b"com",
        &[0],
        &[0, 1], // type A
        &[0, 1], // class IN
    ]
    .concat();
    let dns_query = [
        &[0x1a, 0x2b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
        &dns_question,
    ]
    .concat();
    let dns_response = [
        &[0x1a, 0x2b, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0][..],
        &dns_question,
        &[0xc0, 0x0c],  // name: pointer to the question
        &[0, 1, 0, 1],  // type A, class IN
        &[0, 0, 0, 60], // TTL
        &[0, 4],        // RDLENGTH
        &[192, 0, 2, 80],
    ]
    .concat();

    vec![
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, SERVER_V4, 64)
                .tcp(49152, 443, 1000, 64240)
                .syn()
                .write(out, &[])
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(SERVER_MAC, CLIENT_MAC)
                .ipv4(SERVER_V4, CLIENT_V4, 64)
                .tcp(443, 49152, 5000, 65160)
                .syn()
                .ack(1001)
                .write(out, &[])
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, SERVER_V4, 64)
                .tcp(49152, 443, 1001, 64240)
                .ack(5001)
                .write(out, &[])
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, RESOLVER_V4, 64)
                .udp(53124, 53)
                .write(out, &dns_query)
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(SERVER_MAC, CLIENT_MAC)
                .ipv4(RESOLVER_V4, CLIENT_V4, 64)
                .udp(53, 53124)
                .write(out, &dns_response)
                .unwrap();
        }),
    ]
}

/// ARP, IPv6 UDP, ICMP echo, two TCP flows to the same port, two well-formed frames luminol does
/// not decode, and two broken frames: 12 packets, 2 TCP flows, 1 UDP flow, 2 unsupported,
/// 2 malformed.
pub fn mixed_v6_arp_frames() -> Vec<Vec<u8>> {
    let arp_request = [
        &BROADCAST_MAC[..],
        &CLIENT_MAC,
        &[0x08, 0x06], // EtherType ARP
        &[0, 1],       // hardware type Ethernet
        &[0x08, 0x00], // protocol type IPv4
        &[6, 4],       // address lengths
        &[0, 1],       // operation: request
        &CLIENT_MAC,
        &CLIENT_V4,
        &[0; 6],
        &SERVER_V4,
    ]
    .concat();

    vec![
        arp_request,
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv6(CLIENT_V6, SERVER_V6, 64)
                .udp(40000, 5683)
                .write(out, b"ping")
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(SERVER_MAC, CLIENT_MAC)
                .ipv6(SERVER_V6, CLIENT_V6, 64)
                .udp(5683, 40000)
                .write(out, b"pong")
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, SERVER_V4, 64)
                .icmpv4_echo_request(7, 1)
                .write(out, b"luminol")
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(SERVER_MAC, CLIENT_MAC)
                .ipv4(SERVER_V4, CLIENT_V4, 64)
                .icmpv4_echo_reply(7, 1)
                .write(out, b"luminol")
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, SERVER_V4, 64)
                .tcp(49200, 22, 2000, 64240)
                .syn()
                .write(out, &[])
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(SERVER_MAC, CLIENT_MAC)
                .ipv4(SERVER_V4, CLIENT_V4, 64)
                .tcp(22, 49200, 0, 0)
                .rst()
                .ack(2001)
                .write(out, &[])
                .unwrap();
        }),
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, SERVER_V4, 64)
                .tcp(49201, 22, 3000, 64240)
                .syn()
                .write(out, &[])
                .unwrap();
        }),
        lldp_frame(),
        gre_frame(),
        runt_frame(),
        cut_ipv4_frame(),
    ]
}

/// A well-formed Ethernet frame with an EtherType luminol does not decode (LLDP).
pub fn lldp_frame() -> Vec<u8> {
    let end_of_lldpdu = [0, 0];
    [
        &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e][..],
        &CLIENT_MAC,
        &[0x88, 0xcc],
        &end_of_lldpdu,
    ]
    .concat()
}

/// A well-formed IPv4 packet carrying an IP protocol luminol does not decode (GRE).
pub fn gre_frame() -> Vec<u8> {
    build(|out| {
        PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
            .ipv4(CLIENT_V4, SERVER_V4, 64)
            .write(out, IpNumber(47), &[0, 0, 0x08, 0x00])
            .unwrap();
    })
}

/// An Ethernet frame too short to hold its header.
pub fn runt_frame() -> Vec<u8> {
    vec![0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3, 4]
}

/// A valid Ethernet header announcing IPv4, followed by too few bytes for an IPv4 header.
pub fn cut_ipv4_frame() -> Vec<u8> {
    [
        &SERVER_MAC[..],
        &CLIENT_MAC,
        &[0x08, 0x00],
        &[0x45, 0, 0, 40, 0, 0],
    ]
    .concat()
}

fn build(write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut frame = Vec::new();
    write(&mut frame);
    frame
}
