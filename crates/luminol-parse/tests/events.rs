#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::NgBlock;
use luminol_core::write_jsonl;
use luminol_parse::{Options, PcapSummary, analyse, analyse_file};
use pcap_file::DataLink;
use proptest::prelude::*;

/// Analyses a capture held in memory and returns the summary with the event lines.
fn events(capture: &[u8], options: &Options) -> (PcapSummary, Vec<String>) {
    let mut out = Vec::new();
    let summary = analyse(capture, options, |record| {
        write_jsonl(&mut out, record).unwrap();
    })
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    (summary, text.lines().map(str::to_owned).collect())
}

const QUERY_FIELDS: &str = concat!(
    r#""id":6699,"response":false,"opcode":0,"rcode":0,"qdcount":1,"ancount":0,"#,
    r#""questions":[{"name":"example.com","qtype":"A"}],"answers":[]}"#,
);

#[test]
fn emits_a_dns_event_for_the_query_and_one_for_its_answer() {
    let mut out = Vec::new();
    let summary = analyse_file(
        &common::fixture_path(common::TCP_HANDSHAKE_AND_DNS),
        &Options::default(),
        |record| write_jsonl(&mut out, record).unwrap(),
    )
    .unwrap();

    assert_eq!(
        String::from_utf8(out).unwrap(),
        [
            concat!(
                r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.003000000Z","kind":"dns","#,
                r#""iface":0,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"#,
            ),
            QUERY_FIELDS,
            "\n",
            concat!(
                r#"{"v":1,"seq":1,"ts":"2023-11-14T22:13:20.004000000Z","kind":"dns","#,
                r#""iface":0,"src":"192.0.2.53","sport":53,"dst":"192.0.2.10","dport":53124,"#,
                r#""id":6699,"response":true,"opcode":0,"rcode":0,"qdcount":1,"ancount":1,"#,
                r#""questions":[{"name":"example.com","qtype":"A"}],"#,
                r#""answers":[{"name":"example.com","rtype":"A","ttl":60,"data":"192.0.2.80"}]}"#,
            ),
            "\n",
        ]
        .concat()
    );
    assert_eq!((summary.dns_events, summary.dns_unparsed), (2, 0));
    assert_eq!(summary.untimed_packets, 0);
}

#[test]
fn counts_a_port_53_payload_that_is_not_dns_and_emits_nothing() {
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[common::udp_frame(53124, 53, b"not dns")],
    );

    let (summary, lines) = events(&capture, &Options::default());

    assert!(lines.is_empty());
    assert_eq!((summary.dns_events, summary.dns_unparsed), (0, 1));
    assert_eq!(summary.packets, 1);
}

#[test]
fn does_not_read_udp_on_other_ports_as_dns() {
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[common::udp_frame(53124, 5353, &common::dns_query())],
    );

    let (summary, lines) = events(&capture, &Options::default());

    assert!(lines.is_empty());
    assert_eq!((summary.dns_events, summary.dns_unparsed), (0, 0));
}

#[test]
fn a_packet_without_a_timestamp_gives_an_event_with_a_null_ts_and_is_counted() {
    let capture = common::pcapng(&[
        NgBlock::Interface {
            link: DataLink::ETHERNET,
            nanoseconds: false,
        },
        NgBlock::SimplePacket(common::udp_frame(53124, 53, &common::dns_query())),
    ]);

    let (summary, lines) = events(&capture, &Options::default());

    assert_eq!(
        lines,
        [[
            concat!(
                r#"{"v":1,"seq":0,"ts":null,"kind":"dns","#,
                r#""iface":0,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"#,
            ),
            QUERY_FIELDS,
        ]
        .concat()]
    );
    assert_eq!(summary.untimed_packets, 1);
}

#[test]
fn reports_the_interface_and_the_nanosecond_time_of_a_pcapng_packet() {
    let capture = common::pcapng(&[
        NgBlock::Interface {
            link: DataLink::ETHERNET,
            nanoseconds: false,
        },
        NgBlock::Interface {
            link: DataLink::LINUX_SLL2,
            nanoseconds: true,
        },
        NgBlock::Packet {
            interface: 1,
            frame: common::sll2_udp_frame(
                common::CLIENT_V4,
                common::RESOLVER_V4,
                53124,
                53,
                &common::dns_query(),
            ),
        },
    ]);

    let (summary, lines) = events(&capture, &Options::default());

    assert_eq!(
        lines,
        [[
            concat!(
                r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.002000007Z","kind":"dns","#,
                r#""iface":1,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"#,
            ),
            QUERY_FIELDS,
        ]
        .concat()]
    );
    assert_eq!(summary.untimed_packets, 0);
}

#[test]
fn reads_the_time_of_a_nanosecond_pcap() {
    // The same file as a microsecond pcap except for the magic number, so the fraction of
    // 3,000 is read as nanoseconds.
    let frames = [
        common::udp_frame(1, 2, b""),
        common::udp_frame(1, 2, b""),
        common::udp_frame(1, 2, b""),
        common::udp_frame(53124, 53, &common::dns_query()),
    ];
    let mut capture = common::pcap(DataLink::ETHERNET, &frames);
    capture[..4].copy_from_slice(&0xa1b2_3c4d_u32.to_le_bytes());

    let (_, lines) = events(&capture, &Options::default());

    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains(r#""ts":"2023-11-14T22:13:20.000003000Z""#));
}

#[test]
fn still_reports_dns_when_the_flow_table_is_full() {
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[common::udp_frame(53124, 53, &common::dns_query())],
    );

    let (summary, lines) = events(&capture, &Options { max_flows: 0 });

    assert_eq!(lines.len(), 1);
    assert_eq!(summary.flow_packets_dropped, 1);
    assert_eq!(summary.udp_flows, 0);
}

#[test]
fn a_hostile_name_stays_one_line_of_printable_ascii() {
    let label = b"\"}\n{\"kind\":\"alert\"}\\\x1b[2J";
    let message = [
        &[0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
        &[u8::try_from(label.len()).unwrap()],
        label,
        &[0, 0, 1, 0, 1],
    ]
    .concat();
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[common::udp_frame(53124, 53, &message)],
    );

    let (_, lines) = events(&capture, &Options::default());

    assert_eq!(lines.len(), 1);
    assert!(lines[0].bytes().all(|byte| matches!(byte, b' '..=b'~')));
    assert!(lines[0].contains(r#""name":"\"}\\x0A{\"kind\":\"alert\"}\\x5C\\x1B[2J","#));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn arbitrary_port_53_payloads_are_all_counted_and_give_one_clean_line_each(
        payloads in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..120), 1..8),
    ) {
        let frames: Vec<_> = payloads
            .iter()
            .map(|payload| common::udp_frame(53124, 53, payload))
            .collect();
        let capture = common::pcap(DataLink::ETHERNET, &frames);

        let (summary, lines) = events(&capture, &Options::default());

        prop_assert_eq!(summary.dns_events + summary.dns_unparsed, payloads.len() as u64);
        prop_assert_eq!(lines.len() as u64, summary.dns_events);
        for (seq, line) in lines.iter().enumerate() {
            prop_assert!(line.bytes().all(|byte| matches!(byte, b' '..=b'~')));
            let prefix = format!(r#"{{"v":1,"seq":{seq},"#);
            prop_assert!(line.starts_with(&prefix));
        }
    }
}
