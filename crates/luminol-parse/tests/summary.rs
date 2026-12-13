#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeMap;
use std::fs;

use common::NgBlock;
use luminol_parse::{
    MAX_BLOCK_LEN, MAX_RECORD_LEN, Options, OversizedRecord, ParseError, PcapSummary, Protocol,
    summarise, summarise_file, summarise_with,
};
use pcap_file::{DataLink, Endianness};
use proptest::prelude::*;

/// Set to rewrite `tests/fixtures/` from the generator instead of checking it.
const REGENERATE: &str = "LUMINOL_REGEN_FIXTURES";

fn counts(entries: &[(Protocol, u64)]) -> BTreeMap<Protocol, u64> {
    entries.iter().copied().collect()
}

#[test]
fn committed_fixtures_match_the_generator() {
    for (name, expected) in common::fixtures() {
        let path = common::fixture_path(name);
        if std::env::var_os(REGENERATE).is_some() {
            fs::write(&path, &expected).unwrap();
        }
        let committed = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert!(
            committed == expected,
            "{name} differs from the generator; rerun with {REGENERATE}=1 if the change is meant"
        );
    }
}

#[test]
fn summarises_tcp_handshake_and_dns() {
    let summary = summarise_file(
        &common::fixture_path(common::TCP_HANDSHAKE_AND_DNS),
        &Options::default(),
    )
    .unwrap();

    assert_eq!(
        summary,
        PcapSummary {
            packets: 5,
            malformed: 0,
            unsupported: 0,
            protocols: counts(&[
                (Protocol::Ethernet, 5),
                (Protocol::Ipv4, 5),
                (Protocol::Tcp, 3),
                (Protocol::Udp, 2),
            ]),
            tcp_flows: 1,
            udp_flows: 1,
            flow_packets_dropped: 0,
            untimed_packets: 0,
            dns_events: 2,
            dns_unparsed: 0,
            tls_client_hello_events: 0,
            tls_server_hello_events: 0,
            tls_incomplete_events: 0,
            tls_hello_segments_untracked: 0,
            blocks_skipped: 0,
            truncated: false,
            oversized: None,
        }
    );
}

#[test]
fn summarises_mixed_traffic_with_unsupported_and_malformed_frames() {
    let summary = summarise_file(
        &common::fixture_path(common::MIXED_V6_ARP),
        &Options::default(),
    )
    .unwrap();

    assert_eq!(
        summary,
        PcapSummary {
            packets: 12,
            malformed: 2,
            unsupported: 2,
            protocols: counts(&[
                (Protocol::Ethernet, 11),
                (Protocol::Arp, 1),
                (Protocol::Ipv4, 6),
                (Protocol::Ipv6, 2),
                (Protocol::Icmpv4, 2),
                (Protocol::Tcp, 3),
                (Protocol::Udp, 2),
            ]),
            tcp_flows: 2,
            udp_flows: 1,
            flow_packets_dropped: 0,
            untimed_packets: 0,
            dns_events: 0,
            dns_unparsed: 0,
            tls_client_hello_events: 0,
            tls_server_hello_events: 0,
            tls_incomplete_events: 0,
            tls_hello_segments_untracked: 0,
            blocks_skipped: 0,
            truncated: false,
            oversized: None,
        }
    );
}

#[test]
fn prints_a_stable_report() {
    let summary = summarise_file(
        &common::fixture_path(common::MIXED_V6_ARP),
        &Options::default(),
    )
    .unwrap();

    assert_eq!(
        summary.to_string(),
        "\
packets:     12
malformed:   2
unsupported: 2
protocols:
  Ethernet 11
  ARP      1
  IPv4     6
  IPv6     2
  ICMPv4   2
  TCP      3
  UDP      2
flows:
  TCP      2
  UDP      1
events:
  dns              0
  tcp_flow         2
  tls_client_hello 0
  tls_server_hello 0
  tls_incomplete   0
"
    );
}

#[test]
fn notes_say_what_was_left_out_and_nothing_otherwise() {
    assert_eq!(PcapSummary::default().notes().to_string(), "");

    let summary = PcapSummary {
        flow_packets_dropped: 4,
        tls_hello_segments_untracked: 2,
        untimed_packets: 3,
        dns_unparsed: 5,
        blocks_skipped: 1,
        ..PcapSummary::default()
    };
    assert_eq!(
        summary.notes().to_string(),
        "\
flow table full: 4 packets belonged to flows that were not tracked; flow counts are a lower bound
tls hellos not read: 2 segments started a hello in a flow that was not tracked
untimed packets: 3 have no capture time; their events are left out of time-window rules
dns not parsed: 5 payloads on port 53 are not DNS messages
blocks skipped: 1
"
    );
    assert!(summary.to_string().ends_with(&summary.notes().to_string()));
}

fn summarise_frames(frames: &[Vec<u8>]) -> PcapSummary {
    summarise(common::pcap(DataLink::ETHERNET, frames).as_slice()).unwrap()
}

#[test]
fn counts_a_frame_shorter_than_its_ethernet_header_as_malformed() {
    let summary = summarise_frames(&[common::runt_frame()]);

    assert_eq!((summary.malformed, summary.unsupported), (1, 0));
    assert!(summary.protocols.is_empty());
}

#[test]
fn counts_a_cut_ip_header_as_malformed_and_keeps_the_ethernet_count() {
    let summary = summarise_frames(&[common::cut_ipv4_frame()]);

    assert_eq!((summary.malformed, summary.unsupported), (1, 0));
    assert_eq!(summary.protocols, counts(&[(Protocol::Ethernet, 1)]));
}

#[test]
fn counts_an_unknown_ethertype_as_unsupported() {
    let summary = summarise_frames(&[common::lldp_frame()]);

    assert_eq!((summary.malformed, summary.unsupported), (0, 1));
    assert_eq!(summary.protocols, counts(&[(Protocol::Ethernet, 1)]));
}

#[test]
fn counts_an_unknown_ip_protocol_as_unsupported() {
    let summary = summarise_frames(&[common::gre_frame()]);

    assert_eq!((summary.malformed, summary.unsupported), (0, 1));
    assert_eq!(
        summary.protocols,
        counts(&[(Protocol::Ethernet, 1), (Protocol::Ipv4, 1)])
    );
    assert_eq!(summary.tcp_flows + summary.udp_flows, 0);
}

#[test]
fn counts_decoded_arp_as_neither_malformed_nor_unsupported() {
    let frames = common::mixed_v6_arp_frames();
    let summary = summarise_frames(&frames[..1]);

    assert_eq!((summary.malformed, summary.unsupported), (0, 0));
    assert_eq!(
        summary.protocols,
        counts(&[(Protocol::Ethernet, 1), (Protocol::Arp, 1)])
    );
}

#[test]
fn reports_a_truncated_final_record() {
    let mut bytes = common::pcap(DataLink::ETHERNET, &common::tcp_handshake_and_dns_frames());
    bytes.truncate(bytes.len() - 5);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!(summary.packets, 4);
    assert!(summary.truncated);
}

#[test]
fn accepts_a_capture_without_packets() {
    let bytes = common::pcap(DataLink::ETHERNET, &[]);

    assert_eq!(summarise(bytes.as_slice()).unwrap(), PcapSummary::default());
}

#[test]
fn summarises_pcapng_with_several_interfaces() {
    let summary = summarise_file(
        &common::fixture_path(common::MULTI_IFACE),
        &Options::default(),
    )
    .unwrap();

    assert_eq!(
        summary,
        PcapSummary {
            packets: 4,
            malformed: 0,
            unsupported: 0,
            protocols: counts(&[
                (Protocol::Ethernet, 2),
                (Protocol::Sll2, 2),
                (Protocol::Arp, 1),
                (Protocol::Ipv4, 3),
                (Protocol::Tcp, 1),
                (Protocol::Udp, 2),
            ]),
            tcp_flows: 1,
            udp_flows: 1,
            flow_packets_dropped: 0,
            untimed_packets: 1,
            dns_events: 0,
            dns_unparsed: 0,
            tls_client_hello_events: 0,
            tls_server_hello_events: 0,
            tls_incomplete_events: 0,
            tls_hello_segments_untracked: 0,
            blocks_skipped: 1,
            truncated: false,
            oversized: None,
        }
    );
}

#[test]
fn counts_a_pcapng_packet_on_an_undeclared_interface_as_malformed() {
    let mut body = 9u32.to_le_bytes().to_vec(); // interface 9 of 1
    body.extend_from_slice(&[0; 16]); // timestamp, captured length, original length
    let bytes = common::pcapng(&[
        NgBlock::Interface {
            link: DataLink::ETHERNET,
            nanoseconds: false,
        },
        NgBlock::Raw {
            block_type: 6,
            body,
        },
        NgBlock::SimplePacket(common::lldp_frame()),
    ]);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!((summary.packets, summary.malformed), (2, 1));
    assert_eq!(summary.unsupported, 1);
    assert!(!summary.truncated);
}

#[test]
fn reports_a_truncated_pcapng_block() {
    let mut bytes = common::pcapng(&common::multi_iface_blocks());
    bytes.truncate(bytes.len() - 5);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!(summary.packets, 3);
    assert!(summary.truncated);
}

#[test]
fn summarises_linux_cooked_capture_v1() {
    let summary = summarise_file(&common::fixture_path(common::SLL), &Options::default()).unwrap();

    assert_eq!(
        summary,
        PcapSummary {
            packets: 3,
            malformed: 0,
            unsupported: 0,
            protocols: counts(&[
                (Protocol::Sll, 3),
                (Protocol::Ipv4, 2),
                (Protocol::Ipv6, 1),
                (Protocol::Tcp, 1),
                (Protocol::Udp, 2),
            ]),
            tcp_flows: 1,
            udp_flows: 1,
            flow_packets_dropped: 0,
            untimed_packets: 0,
            dns_events: 0,
            dns_unparsed: 0,
            tls_client_hello_events: 0,
            tls_server_hello_events: 0,
            tls_incomplete_events: 0,
            tls_hello_segments_untracked: 0,
            blocks_skipped: 0,
            truncated: false,
            oversized: None,
        }
    );
}

#[test]
fn counts_a_cooked_frame_that_is_not_a_network_packet_as_unsupported() {
    const ARPHRD_NETLINK: u16 = 824;
    let netlink = common::sll_frame(ARPHRD_NETLINK, 0, &[0; 16]);
    let all_protocols = common::sll_frame(1, 0x0003, &[0; 16]);
    let bytes = common::pcap(DataLink::LINUX_SLL, &[netlink, all_protocols]);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!((summary.malformed, summary.unsupported), (0, 2));
    assert_eq!(summary.protocols, counts(&[(Protocol::Sll, 2)]));
}

#[test]
fn counts_a_cut_cooked_header_as_malformed() {
    let v1 = common::pcap(DataLink::LINUX_SLL, &[vec![0; 15]]);
    let v2 = common::pcap(DataLink::LINUX_SLL2, &[vec![0; 19]]);

    for bytes in [v1, v2] {
        let summary = summarise(bytes.as_slice()).unwrap();
        assert_eq!((summary.malformed, summary.unsupported), (1, 0));
        assert!(summary.protocols.is_empty());
    }
}

#[test]
fn counts_packets_on_a_pcapng_interface_with_an_unread_link_type_as_unsupported() {
    let bytes = common::pcapng(&[
        NgBlock::Interface {
            link: DataLink::IEEE802_11,
            nanoseconds: false,
        },
        NgBlock::Packet {
            interface: 0,
            frame: vec![0; 32],
        },
    ]);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!((summary.packets, summary.unsupported), (1, 1));
    assert!(summary.protocols.is_empty());
}

/// A little-endian pcap record header claiming `captured` bytes of data.
fn record_header(captured: u32, original: u32) -> Vec<u8> {
    [
        [0; 4],
        [0; 4],
        captured.to_le_bytes(),
        original.to_le_bytes(),
    ]
    .concat()
}

#[test]
fn reports_an_oversized_pcap_record_with_its_offset_and_the_bytes_left_unread() {
    let mut bytes = common::pcap(DataLink::ETHERNET, &common::tcp_handshake_and_dns_frames());
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(&record_header(MAX_RECORD_LEN + 1, MAX_RECORD_LEN + 1));
    bytes.extend_from_slice(&[0xaa; 100]);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!(summary.packets, 5);
    assert!(!summary.truncated);
    assert_eq!(
        summary.oversized,
        Some(OversizedRecord {
            offset,
            claimed_len: u64::from(MAX_RECORD_LEN) + 1,
            bytes_unread: 116,
        })
    );
}

#[test]
fn reads_a_pcap_record_of_the_largest_accepted_size() {
    let frame = vec![0; MAX_RECORD_LEN as usize];
    let header = pcap_file::pcap::PcapHeader {
        snaplen: MAX_RECORD_LEN,
        endianness: Endianness::Little,
        ..Default::default()
    };
    let mut bytes = Vec::new();
    header.write_to(&mut bytes).unwrap();
    bytes.extend_from_slice(&record_header(MAX_RECORD_LEN, MAX_RECORD_LEN));
    bytes.extend_from_slice(&frame);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!((summary.packets, summary.oversized), (1, None));
    assert!(!summary.truncated);
}

#[test]
fn counts_a_pcap_record_with_inconsistent_lengths_as_malformed_and_reads_on() {
    let mut bytes = common::pcap(DataLink::ETHERNET, &[]);
    bytes.extend_from_slice(&record_header(4, 2));
    bytes.extend_from_slice(&[0; 4]);
    let lldp = common::lldp_frame();
    let len = u32::try_from(lldp.len()).unwrap();
    bytes.extend_from_slice(&record_header(len, len));
    bytes.extend_from_slice(&lldp);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!(
        (summary.packets, summary.malformed, summary.unsupported),
        (2, 1, 1)
    );
    assert!(!summary.truncated);
}

#[test]
fn reports_an_oversized_pcapng_packet_block() {
    let mut bytes = common::pcapng(&[NgBlock::Interface {
        link: DataLink::ETHERNET,
        nanoseconds: false,
    }]);
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(&6u32.to_le_bytes());
    bytes.extend_from_slice(&(MAX_BLOCK_LEN + 4).to_le_bytes());
    bytes.extend_from_slice(&[0; 40]);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!(
        summary.oversized,
        Some(OversizedRecord {
            offset,
            claimed_len: u64::from(MAX_BLOCK_LEN) + 4,
            bytes_unread: 48,
        })
    );
}

#[test]
fn skips_a_large_pcapng_block_that_carries_no_packet() {
    let bytes = common::pcapng(&[
        NgBlock::Interface {
            link: DataLink::ETHERNET,
            nanoseconds: false,
        },
        NgBlock::Raw {
            block_type: common::LOCAL_USE_BLOCK,
            body: vec![0x55; 2 * MAX_BLOCK_LEN as usize],
        },
        NgBlock::SimplePacket(common::lldp_frame()),
    ]);

    let summary = summarise(bytes.as_slice()).unwrap();

    assert_eq!((summary.packets, summary.blocks_skipped), (1, 1));
    assert_eq!(summary.oversized, None);
    assert!(!summary.truncated);
}

#[test]
fn reads_big_endian_pcapng() {
    let little = common::pcapng(&common::multi_iface_blocks());
    let big = common::pcapng_with(Endianness::Big, &common::multi_iface_blocks());

    assert_ne!(little, big);
    assert_eq!(
        summarise(big.as_slice()).unwrap(),
        summarise(little.as_slice()).unwrap()
    );
}

#[test]
fn stops_tracking_new_flows_when_the_flow_table_is_full() {
    // Three flows: the UDP exchange (2 packets), then two TCP flows (2 packets and 1 packet).
    let frames = common::mixed_v6_arp_frames();
    let bytes = common::pcap(DataLink::ETHERNET, &frames);

    let capped = summarise_with(
        bytes.as_slice(),
        &Options {
            max_flows: 2,
            ..Options::default()
        },
    )
    .unwrap();
    let uncapped = summarise(bytes.as_slice()).unwrap();

    assert_eq!((capped.udp_flows, capped.tcp_flows), (1, 1));
    assert_eq!(capped.flow_packets_dropped, 1);
    assert_eq!((uncapped.udp_flows, uncapped.tcp_flows), (1, 2));
    assert_eq!(uncapped.flow_packets_dropped, 0);
    // The cap changes flow tracking only.
    assert_eq!(capped.protocols, uncapped.protocols);
    assert!(capped.to_string().contains("flow table full: 1 packets"));
}

#[test]
fn keeps_counting_packets_of_flows_tracked_before_the_table_filled() {
    let bytes = common::pcap(DataLink::ETHERNET, &common::tcp_handshake_and_dns_frames());

    let summary = summarise_with(
        bytes.as_slice(),
        &Options {
            max_flows: 1,
            ..Options::default()
        },
    )
    .unwrap();

    // The TCP handshake is tracked; both DNS packets belong to the flow that did not fit.
    assert_eq!((summary.tcp_flows, summary.udp_flows), (1, 0));
    assert_eq!(summary.flow_packets_dropped, 2);
}

#[test]
fn counts_ip_fragments_as_unsupported_and_keeps_them_out_of_flows() {
    let fragments = common::ip_fragment_frames();
    let both = summarise_frames(&fragments[..2]);

    // Neither the first fragment, which holds the UDP header, nor the second is given a
    // transport protocol or a flow: luminol does not reassemble.
    assert_eq!((both.packets, both.malformed, both.unsupported), (2, 0, 2));
    assert_eq!(
        both.protocols,
        counts(&[(Protocol::Ethernet, 2), (Protocol::Ipv4, 2)])
    );
    assert_eq!(both.tcp_flows + both.udp_flows, 0);

    let summary = summarise_file(
        &common::fixture_path(common::IP_FRAGMENTS),
        &Options::default(),
    )
    .unwrap();
    assert_eq!((summary.packets, summary.unsupported), (3, 2));
    assert_eq!(summary.protocols.get(&Protocol::Udp), Some(&1));
    assert_eq!(summary.udp_flows, 1);
}

#[test]
fn rejects_pcapng_with_an_invalid_section_header() {
    let mut bytes = vec![0x0a, 0x0d, 0x0d, 0x0a];
    bytes.extend_from_slice(&[0; 28]);

    assert!(matches!(
        summarise(bytes.as_slice()),
        Err(ParseError::InvalidHeader(_))
    ));
}

#[test]
fn rejects_a_pcap_whose_link_type_is_not_read() {
    let bytes = common::pcap(DataLink::IEEE802_11, &[]);

    let err = summarise(bytes.as_slice()).unwrap_err();

    assert!(
        matches!(&err, ParseError::UnsupportedLinkType(name) if name == "IEEE802_11"),
        "{err}"
    );
}

#[test]
fn rejects_input_that_is_not_a_pcap() {
    for bytes in [&b""[..], &b"short"[..], &[0x42; 64][..]] {
        assert!(matches!(
            summarise(bytes),
            Err(ParseError::InvalidHeader(_))
        ));
    }
}

#[test]
fn reports_a_missing_file_as_an_io_error() {
    let err = summarise_file(
        &common::fixture_path("does_not_exist.pcap"),
        &Options::default(),
    )
    .unwrap_err();

    assert!(matches!(err, ParseError::Io(_)));
}

/// A valid frame from the fixtures with some bytes overwritten and the tail cut off, so that the
/// input reaches the inner header parsers instead of failing at the first length check.
fn damaged_frame() -> impl Strategy<Value = Vec<u8>> {
    let frames: Vec<Vec<u8>> = common::tcp_handshake_and_dns_frames()
        .into_iter()
        .chain(common::mixed_v6_arp_frames())
        .collect();

    (
        prop::sample::select(frames),
        prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        any::<prop::sample::Index>(),
    )
        .prop_map(|(mut frame, edits, cut)| {
            for (position, value) in edits {
                let position = position.index(frame.len());
                frame[position] = value;
            }
            frame.truncate(cut.index(frame.len() + 1));
            frame
        })
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = summarise(bytes.as_slice());
    }

    #[test]
    fn arbitrary_pcapng_bodies_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut file = vec![0x0a, 0x0d, 0x0d, 0x0a];
        file.extend_from_slice(&bytes);
        let _ = summarise(file.as_slice());
    }

    #[test]
    fn damaged_pcapng_never_panics(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut file = common::pcapng(&common::multi_iface_blocks());
        for (position, value) in edits {
            let position = position.index(file.len());
            file[position] = value;
        }
        file.truncate(cut.index(file.len() + 1));
        let _ = summarise(file.as_slice());
    }

    #[test]
    fn arbitrary_cooked_frames_never_panic_and_are_all_counted(
        frames in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..96), 0..16),
        v2 in any::<bool>(),
    ) {
        let link = if v2 { DataLink::LINUX_SLL2 } else { DataLink::LINUX_SLL };
        let summary = summarise(common::pcap(link, &frames).as_slice()).unwrap();

        prop_assert_eq!(summary.packets, frames.len() as u64);
        prop_assert!(summary.malformed + summary.unsupported <= summary.packets);
    }

    #[test]
    fn the_flow_cap_is_never_exceeded(
        frames in prop::collection::vec(damaged_frame(), 0..24),
        max_flows in 0usize..4,
    ) {
        let bytes = common::pcap(DataLink::ETHERNET, &frames);
        let summary = summarise_with(bytes.as_slice(), &Options {
            max_flows,
            ..Options::default()
        }).unwrap();

        prop_assert!(summary.tcp_flows + summary.udp_flows <= max_flows as u64);
    }

    #[test]
    fn arbitrary_frames_never_panic_and_are_all_counted(
        frames in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..128), 0..16),
    ) {
        let summary = summarise(common::pcap(DataLink::ETHERNET, &frames).as_slice()).unwrap();

        prop_assert_eq!(summary.packets, frames.len() as u64);
        prop_assert!(!summary.truncated);
    }

    #[test]
    fn damaged_frames_never_panic_and_are_all_counted(
        frames in prop::collection::vec(damaged_frame(), 0..16),
    ) {
        let summary = summarise(common::pcap(DataLink::ETHERNET, &frames).as_slice()).unwrap();

        prop_assert_eq!(summary.packets, frames.len() as u64);
        prop_assert!(summary.malformed + summary.unsupported <= summary.packets);
        prop_assert!(summary.tcp_flows + summary.udp_flows <= summary.packets);
        prop_assert_eq!(summary.flow_packets_dropped, 0);
    }
}
