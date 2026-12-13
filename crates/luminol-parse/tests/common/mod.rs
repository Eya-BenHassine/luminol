//! Builds the pcap fixtures in `tests/fixtures/` byte for byte.
//!
//! The fixtures are hand-made so that every expected count is known, and so that no third-party
//! traffic ever lands in the repository. Addresses come from the documentation ranges
//! (RFC 5737 and RFC 3849) and MAC addresses are locally administered.

// Each test binary includes this module and uses a different part of it.
#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;

use etherparse::{IpNumber, PacketBuilder};
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;
use pcap_file::pcapng::blocks::unknown::UnknownBlock;
use pcap_file::{DataLink, Endianness};

const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const BROADCAST_MAC: [u8; 6] = [0xff; 6];

pub const CLIENT_V4: [u8; 4] = [192, 0, 2, 10];
pub const SERVER_V4: [u8; 4] = [192, 0, 2, 20];
pub const RESOLVER_V4: [u8; 4] = [192, 0, 2, 53];

const CLIENT_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
const SERVER_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
];

const BASE_TIME: Duration = Duration::from_secs(1_700_000_000);

pub const TCP_HANDSHAKE_AND_DNS: &str = "tcp_handshake_and_dns.pcap";
pub const MIXED_V6_ARP: &str = "mixed_v6_arp.pcap";
pub const MULTI_IFACE: &str = "multi_iface.pcapng";
pub const SLL: &str = "sll.pcap";
pub const IP_FRAGMENTS: &str = "ip_fragments.pcap";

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
        (MULTI_IFACE, pcapng(&multi_iface_blocks())),
        (SLL, pcap(DataLink::LINUX_SLL, &sll_frames())),
        (
            IP_FRAGMENTS,
            pcap(DataLink::ETHERNET, &ip_fragment_frames()),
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

fn dns_question() -> Vec<u8> {
    [
        &[7][..],
        b"example",
        &[3],
        b"com",
        &[0],
        &[0, 1], // type A
        &[0, 1], // class IN
    ]
    .concat()
}

/// A query for the A record of example.com.
pub fn dns_query() -> Vec<u8> {
    [
        &[0x1a, 0x2b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
        &dns_question(),
    ]
    .concat()
}

/// A UDP datagram from the client to the resolver, in an Ethernet frame.
pub fn udp_frame(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    build(|out| {
        PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
            .ipv4(CLIENT_V4, RESOLVER_V4, 64)
            .udp(source_port, destination_port)
            .write(out, payload)
            .unwrap();
    })
}

/// A TCP segment between two IPv4 endpoints, in an Ethernet frame. `flags` lists the flags to
/// set by their initials: S, A, F, R.
pub fn tcp_frame(
    from: ([u8; 4], u16),
    to: ([u8; 4], u16),
    sequence: u32,
    flags: &str,
    payload: &[u8],
) -> Vec<u8> {
    let (source_mac, destination_mac) = if from.0 == CLIENT_V4 {
        (CLIENT_MAC, SERVER_MAC)
    } else {
        (SERVER_MAC, CLIENT_MAC)
    };
    let mut builder = PacketBuilder::ethernet2(source_mac, destination_mac)
        .ipv4(from.0, to.0, 64)
        .tcp(from.1, to.1, sequence, 64240);
    if flags.contains('S') {
        builder = builder.syn();
    }
    if flags.contains('A') {
        builder = builder.ack(1);
    }
    if flags.contains('F') {
        builder = builder.fin();
    }
    if flags.contains('R') {
        builder = builder.rst();
    }
    build(|out| builder.write(out, payload).unwrap())
}

/// One TCP three-way handshake and one DNS query with its answer: 5 packets, 1 TCP flow,
/// 1 UDP flow.
pub fn tcp_handshake_and_dns_frames() -> Vec<Vec<u8>> {
    let dns_question = dns_question();
    let dns_query = dns_query();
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

/// One block of a pcapng section, in the order it is written.
pub enum NgBlock {
    Interface {
        link: DataLink,
        nanoseconds: bool,
    },
    Packet {
        interface: u32,
        frame: Vec<u8>,
    },
    SimplePacket(Vec<u8>),
    /// Written with the given type and body, whatever they are.
    Raw {
        block_type: u32,
        body: Vec<u8>,
    },
}

/// A block type from the range reserved for local use, which no reader knows.
pub const LOCAL_USE_BLOCK: u32 = 0x8000_0001;

/// Writes a little-endian pcapng section. Packets are one millisecond apart; those on a
/// nanosecond interface get 7 ns added so that the finer resolution is visible.
pub fn pcapng(blocks: &[NgBlock]) -> Vec<u8> {
    pcapng_with(Endianness::Little, blocks)
}

/// Same as [`pcapng`], in the given byte order.
pub fn pcapng_with(endianness: Endianness, blocks: &[NgBlock]) -> Vec<u8> {
    let mut writer = PcapNgWriter::with_endianness(Vec::new(), endianness).unwrap();
    let mut nanosecond_interfaces = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        match block {
            NgBlock::Interface { link, nanoseconds } => {
                let mut interface = InterfaceDescriptionBlock::new(*link, 65535);
                if *nanoseconds {
                    interface
                        .options
                        .push(InterfaceDescriptionOption::IfTsResol(
                            InterfaceTsResolution::NANO,
                        ));
                }
                nanosecond_interfaces.push(*nanoseconds);
                writer.write_pcapng_block(interface).unwrap();
            }
            NgBlock::Packet { interface, frame } => {
                let mut timestamp = BASE_TIME + Duration::from_millis(index as u64);
                if nanosecond_interfaces[*interface as usize] {
                    timestamp += Duration::from_nanos(7);
                }
                writer
                    .write_pcapng_block(EnhancedPacketBlock {
                        interface_id: *interface,
                        timestamp,
                        original_len: u32::try_from(frame.len()).unwrap(),
                        data: frame.into(),
                        options: vec![],
                    })
                    .unwrap();
            }
            NgBlock::SimplePacket(frame) => {
                writer
                    .write_pcapng_block(SimplePacketBlock {
                        original_len: u32::try_from(frame.len()).unwrap(),
                        data: frame.into(),
                    })
                    .unwrap();
            }
            NgBlock::Raw { block_type, body } => {
                let length = u32::try_from(body.len() + 12).unwrap();
                writer
                    .write_pcapng_block(UnknownBlock::new(*block_type, length, body))
                    .unwrap();
            }
        }
    }
    writer.into_inner()
}

/// Two interfaces with different link types and timestamp resolutions, a simple packet block
/// and a block of unknown type: 4 packets, 2 of them on the Linux cooked v2 interface.
pub fn multi_iface_blocks() -> Vec<NgBlock> {
    let frames = mixed_v6_arp_frames();
    vec![
        NgBlock::Interface {
            link: DataLink::ETHERNET,
            nanoseconds: false,
        },
        NgBlock::Interface {
            link: DataLink::LINUX_SLL2,
            nanoseconds: true,
        },
        // TCP SYN.
        NgBlock::Packet {
            interface: 0,
            frame: frames[5].clone(),
        },
        NgBlock::Packet {
            interface: 1,
            frame: sll2_udp_frame(CLIENT_V4, SERVER_V4, 40000, 5683, b"ping"),
        },
        NgBlock::Raw {
            block_type: LOCAL_USE_BLOCK,
            body: b"luminol!".to_vec(),
        },
        // ARP request, on the first interface as every simple packet is.
        NgBlock::SimplePacket(frames[0].clone()),
        NgBlock::Packet {
            interface: 1,
            frame: sll2_udp_frame(SERVER_V4, CLIENT_V4, 5683, 40000, b"pong"),
        },
    ]
}

/// A UDP packet behind a Linux cooked capture v2 header (LINKTYPE_LINUX_SLL2).
pub fn sll2_udp_frame(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = [
        &[0x08, 0x00][..], // protocol type: IPv4
        &[0, 0],           // reserved
        &[0, 0, 0, 2],     // interface index
        &[0, 1],           // ARPHRD type: Ethernet
        &[0],              // packet type: sent to us
        &[6],              // link-layer address length
        &CLIENT_MAC,
        &[0, 0],
    ]
    .concat();
    PacketBuilder::ipv4(source, destination, 64)
        .udp(source_port, destination_port)
        .write(&mut frame, payload)
        .unwrap();
    frame
}

/// A Linux cooked capture v1 header (LINKTYPE_LINUX_SLL) in front of `payload`.
pub fn sll_frame(arphrd: u16, protocol: u16, payload: &[u8]) -> Vec<u8> {
    [
        &[0, 0][..], // packet type: sent to us
        &arphrd.to_be_bytes(),
        &[0, 6], // link-layer address length
        &CLIENT_MAC,
        &[0, 0],
        &protocol.to_be_bytes(),
        payload,
    ]
    .concat()
}

/// A classic pcap of cooked frames: a UDP exchange over IPv4 and a TCP SYN over IPv6.
/// 3 packets, 1 TCP flow, 1 UDP flow.
pub fn sll_frames() -> Vec<Vec<u8>> {
    const ARPHRD_ETHER: u16 = 1;
    vec![
        sll_frame(
            ARPHRD_ETHER,
            0x0800,
            &build(|out| {
                PacketBuilder::ipv4(CLIENT_V4, SERVER_V4, 64)
                    .udp(40000, 5683)
                    .write(out, b"ping")
                    .unwrap();
            }),
        ),
        sll_frame(
            ARPHRD_ETHER,
            0x0800,
            &build(|out| {
                PacketBuilder::ipv4(SERVER_V4, CLIENT_V4, 64)
                    .udp(5683, 40000)
                    .write(out, b"pong")
                    .unwrap();
            }),
        ),
        sll_frame(
            ARPHRD_ETHER,
            0x86dd,
            &build(|out| {
                PacketBuilder::ipv6(CLIENT_V6, SERVER_V6, 64)
                    .tcp(49300, 443, 4000, 64240)
                    .syn()
                    .write(out, &[])
                    .unwrap();
            }),
        ),
    ]
}

/// One UDP datagram over IPv4 cut into two fragments, then one unfragmented datagram of the
/// same conversation: 3 packets, 2 of them fragments.
///
/// The fragments are made by editing the IPv4 header of complete packets. Their header
/// checksums are therefore wrong, which luminol does not verify.
pub fn ip_fragment_frames() -> Vec<Vec<u8>> {
    // Offsets in an Ethernet frame of the IPv4 flags and fragment offset field.
    const FLAGS: usize = 14 + 6;
    const MORE_FRAGMENTS: u8 = 0x20;

    let datagram = |payload: &[u8]| {
        build(|out| {
            PacketBuilder::ethernet2(CLIENT_MAC, SERVER_MAC)
                .ipv4(CLIENT_V4, SERVER_V4, 64)
                .udp(40000, 5683)
                .write(out, payload)
                .unwrap();
        })
    };

    let mut first = datagram(&[0x11; 16]);
    first[FLAGS] |= MORE_FRAGMENTS;

    // Fragment offset 3, in units of eight bytes: the 24 bytes after the UDP header and data
    // of the first fragment. What follows the IPv4 header here is data, not a UDP header.
    let mut second = datagram(&[0x22; 8]);
    second[FLAGS] = 0;
    second[FLAGS + 1] = 3;

    vec![first, second, datagram(b"whole")]
}
