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
fn emits_dns_events_as_they_are_read_and_the_tcp_flow_at_the_end() {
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
            // The flow began before the DNS messages: `seq` is the order of emission.
            concat!(
                r#"{"v":1,"seq":2,"ts":"2023-11-14T22:13:20.000000000Z","kind":"tcp_flow","#,
                r#""iface":0,"src":"192.0.2.10","sport":49152,"dst":"192.0.2.20","dport":443,"#,
                r#""end":"2023-11-14T22:13:20.002000000Z","end_reason":"capture_ended","#,
                r#""src_packets":2,"dst_packets":1,"src_bytes":0,"dst_bytes":0,"#,
                r#""syn":true,"syn_ack":true,"established":true,"fin":false,"rst":null,"#,
                r#""ssh_banner":null}"#,
            ),
            "\n",
        ]
        .concat()
    );
    assert_eq!((summary.dns_events, summary.dns_unparsed), (2, 0));
    assert_eq!(summary.untimed_packets, 0);
    assert_eq!(summary.tcp_flows, 1);
}

const CLIENT: [u8; 4] = common::CLIENT_V4;
const SERVER: [u8; 4] = common::SERVER_V4;

/// The values of one field in every `tcp_flow` line, as written.
fn flow_field<'a>(lines: &'a [String], field: &str) -> Vec<&'a str> {
    let key = format!(r#""{field}":"#);
    lines
        .iter()
        .filter(|line| line.contains(r#""kind":"tcp_flow""#))
        .map(|line| {
            let rest = &line[line.find(&key).unwrap() + key.len()..];
            &rest[..rest.find([',', '}']).unwrap()]
        })
        .collect()
}

#[test]
fn reports_an_ssh_connection_with_its_banner_and_its_close() {
    let client = (CLIENT, 40000);
    let server = (SERVER, 22);
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[
            common::tcp_frame(client, server, 100, "S", b""),
            common::tcp_frame(server, client, 900, "SA", b""),
            common::tcp_frame(client, server, 101, "A", b""),
            common::tcp_frame(client, server, 101, "A", b"SSH-2.0-OpenSSH_9.6\r\n"),
            common::tcp_frame(server, client, 901, "A", b"SSH-2.0-OpenSSH_9.6\r\n"),
            common::tcp_frame(client, server, 122, "FA", b""),
            common::tcp_frame(server, client, 922, "FA", b""),
        ],
    );

    let (_, lines) = events(&capture, &Options::default());

    assert_eq!(
        lines,
        [concat!(
            r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.000000000Z","kind":"tcp_flow","#,
            r#""iface":0,"src":"192.0.2.10","sport":40000,"dst":"192.0.2.20","dport":22,"#,
            r#""end":"2023-11-14T22:13:20.006000000Z","end_reason":"fin","#,
            r#""src_packets":4,"dst_packets":3,"src_bytes":21,"dst_bytes":21,"#,
            r#""syn":true,"syn_ack":true,"established":true,"fin":true,"rst":null,"#,
            r#""ssh_banner":"SSH-2.0-OpenSSH_9.6"}"#,
        )]
    );
}

#[test]
fn reports_flows_in_the_order_their_first_packets_were_read() {
    // Three probes: one refused, one left unanswered, one accepted and then reset.
    let scanner = |port| (CLIENT, port);
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[
            common::tcp_frame(scanner(50001), (SERVER, 23), 1, "S", b""),
            common::tcp_frame(scanner(50002), (SERVER, 25), 1, "S", b""),
            common::tcp_frame((SERVER, 23), scanner(50001), 0, "RA", b""),
            common::tcp_frame(scanner(50003), (SERVER, 80), 1, "S", b""),
            common::tcp_frame((SERVER, 80), scanner(50003), 7, "SA", b""),
            common::tcp_frame(scanner(50003), (SERVER, 80), 2, "R", b""),
        ],
    );

    let (summary, lines) = events(&capture, &Options::default());

    assert_eq!(summary.tcp_flows, 3);
    assert_eq!(flow_field(&lines, "dport"), ["23", "25", "80"]);
    assert_eq!(flow_field(&lines, "syn"), ["true", "true", "true"]);
    assert_eq!(flow_field(&lines, "syn_ack"), ["false", "false", "true"]);
    assert_eq!(
        flow_field(&lines, "established"),
        ["false", "false", "false"]
    );
    assert_eq!(flow_field(&lines, "rst"), [r#""dst""#, "null", r#""src""#]);
    assert_eq!(
        flow_field(&lines, "end_reason"),
        [r#""rst""#, r#""capture_ended""#, r#""rst""#]
    );
}

#[test]
fn a_flow_that_was_not_tracked_gives_no_event() {
    let capture = common::pcap(
        DataLink::ETHERNET,
        &[
            common::tcp_frame((CLIENT, 50001), (SERVER, 23), 1, "S", b""),
            common::tcp_frame((CLIENT, 50002), (SERVER, 25), 1, "S", b""),
        ],
    );

    let (summary, lines) = events(
        &capture,
        &Options {
            max_flows: 1,
            ..Options::default()
        },
    );

    assert_eq!(flow_field(&lines, "dport"), ["23"]);
    assert_eq!((summary.tcp_flows, summary.flow_packets_dropped), (1, 1));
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

    let (summary, lines) = events(
        &capture,
        &Options {
            max_flows: 0,
            ..Options::default()
        },
    );

    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains(r#""kind":"dns""#));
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
    fn every_tracked_tcp_flow_gives_exactly_one_event(
        segments in prop::collection::vec(
            (any::<bool>(), 0u16..4, 0u16..3, 0u8..16, prop::collection::vec(any::<u8>(), 0..12)),
            0..40,
        ),
        max_flows in 0usize..8,
    ) {
        let frames: Vec<_> = segments
            .iter()
            .map(|(from_client, client_port, server_port, flags, payload)| {
                let client = (CLIENT, 50000 + client_port);
                let server = (SERVER, 20 + server_port);
                let (from, to) = if *from_client { (client, server) } else { (server, client) };
                let flags: String = "SAFR"
                    .chars()
                    .enumerate()
                    .filter(|(bit, _)| flags & (1 << bit) != 0)
                    .map(|(_, flag)| flag)
                    .collect();
                common::tcp_frame(from, to, 1, &flags, payload)
            })
            .collect();
        let capture = common::pcap(DataLink::ETHERNET, &frames);

        let (summary, lines) = events(&capture, &Options {
            max_flows,
            ..Options::default()
        });

        prop_assert_eq!(lines.len() as u64, summary.tcp_flows);
        prop_assert!(summary.tcp_flows <= max_flows as u64);
        let mut packets = 0;
        for (seq, line) in lines.iter().enumerate() {
            prop_assert!(line.bytes().all(|byte| matches!(byte, b' '..=b'~')));
            let prefix = format!(r#"{{"v":1,"seq":{seq},"#);
            prop_assert!(line.starts_with(&prefix));
            prop_assert!(line.contains(r#""kind":"tcp_flow""#));
        }
        for field in ["src_packets", "dst_packets"] {
            for count in flow_field(&lines, field) {
                packets += count.parse::<u64>().unwrap();
            }
        }
        // Every packet belongs to one tracked flow or is counted as dropped.
        prop_assert_eq!(packets + summary.flow_packets_dropped, frames.len() as u64);
    }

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
            prop_assert!(line.contains(r#""kind":"dns""#));
            prop_assert!(line.bytes().all(|byte| matches!(byte, b' '..=b'~')));
            let prefix = format!(r#"{{"v":1,"seq":{seq},"#);
            prop_assert!(line.starts_with(&prefix));
        }
    }
}
