#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;

use common::{
    ClientHelloSpec, Conversation, MAX_FRAGMENT, RECORD_HANDSHAKE, SECP256R1, TLS12, TLS13, X25519,
    X25519_SHARE,
};
use luminol_core::write_jsonl;
use luminol_parse::{
    MAX_HANDSHAKE_BYTES, MAX_PENDING_SEGMENTS, MAX_TLS_LIST_ENTRIES, Options, PcapSummary, analyse,
};
use pcap_file::DataLink;
use proptest::prelude::*;

fn events_with(capture: &[u8], options: &Options) -> (PcapSummary, Vec<String>) {
    let mut out = Vec::new();
    let summary = analyse(capture, options, |record| {
        write_jsonl(&mut out, record).unwrap();
    })
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    (summary, text.lines().map(str::to_owned).collect())
}

fn events(frames: &[Vec<u8>]) -> (PcapSummary, Vec<String>) {
    events_with(
        &common::pcap(DataLink::ETHERNET, frames),
        &Options::default(),
    )
}

fn fixture_events(name: &str) -> (PcapSummary, Vec<String>) {
    let capture = fs::read(common::fixture_path(name)).unwrap();
    events_with(&capture, &Options::default())
}

/// The lines of one kind.
fn of_kind<'a>(lines: &'a [String], kind: &str) -> Vec<&'a str> {
    let marker = format!(r#""kind":"{kind}""#);
    lines
        .iter()
        .filter(|line| line.contains(&marker))
        .map(String::as_str)
        .collect()
}

/// The TLS lines, whatever their kind.
fn tls(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter(|line| line.contains(r#""kind":"tls_"#))
        .map(String::as_str)
        .collect()
}

/// A line from the field `from` on, which leaves out the sequence number and the time.
fn tail<'a>(line: &'a str, from: &str) -> &'a str {
    &line[line.find(&format!(r#""{from}":"#)).unwrap()..]
}

fn tails<'a>(lines: &[&'a str], from: &str) -> Vec<&'a str> {
    lines.iter().map(|line| tail(line, from)).collect()
}

fn printable(lines: &[String]) -> bool {
    lines
        .iter()
        .all(|line| line.bytes().all(|byte| matches!(byte, b' '..=b'~')))
}

fn records(message: &[u8]) -> Vec<u8> {
    common::tls_records(RECORD_HANDSHAKE, message, MAX_FRAGMENT)
}

const PQ_OFFER: &str = concat!(
    r#""supported_groups":[{"id":4588,"name":"X25519MLKEM768"},{"id":29,"name":"x25519"},"#,
    r#"{"id":23,"name":"secp256r1"}],"#,
);

#[test]
fn reads_a_post_quantum_hello_split_across_two_segments() {
    let (summary, lines) = fixture_events(common::TLS13_PQ_SPLIT);

    assert_eq!(
        lines[..2],
        [
            [
                r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.004000000Z","kind":"tls_client_hello","#,
                r#""iface":0,"src":"192.0.2.10","sport":49200,"dst":"192.0.2.20","dport":443,"#,
                r#""legacy_version":"TLS1.2","supported_versions":["TLS1.3","TLS1.2"],"#,
                r#""sni":"pq.example.com","#,
                PQ_OFFER,
                r#""key_share_groups":[{"id":4588,"name":"X25519MLKEM768"},"#,
                r#"{"id":29,"name":"x25519"}],"segments":2}"#,
            ]
            .concat(),
            [
                r#"{"v":1,"seq":1,"ts":"2023-11-14T22:13:20.005000000Z","kind":"tls_server_hello","#,
                r#""iface":0,"src":"192.0.2.20","sport":443,"dst":"192.0.2.10","dport":49200,"#,
                r#""version":"TLS1.3","hello_retry_request":false,"#,
                r#""selected_group":{"id":4588,"name":"X25519MLKEM768"}}"#,
            ]
            .concat(),
        ]
    );
    assert_eq!(lines.len(), 3);
    assert!(lines[2].contains(r#""kind":"tcp_flow""#));
    assert_eq!(
        (
            summary.tls_client_hello_events,
            summary.tls_server_hello_events,
            summary.tls_incomplete_events
        ),
        (1, 1, 0)
    );
}

#[test]
fn reads_a_classical_handshake() {
    let (_, lines) = fixture_events(common::TLS13_CLASSICAL);

    assert_eq!(
        tails(&tls(&lines), "kind"),
        [
            concat!(
                r#""kind":"tls_client_hello","#,
                r#""iface":0,"src":"192.0.2.10","sport":49201,"dst":"192.0.2.20","dport":443,"#,
                r#""legacy_version":"TLS1.2","supported_versions":["TLS1.3","TLS1.2"],"#,
                r#""sni":"classical.example.com","#,
                r#""supported_groups":[{"id":29,"name":"x25519"},{"id":23,"name":"secp256r1"}],"#,
                r#""key_share_groups":[{"id":29,"name":"x25519"}],"segments":1}"#,
            ),
            concat!(
                r#""kind":"tls_server_hello","#,
                r#""iface":0,"src":"192.0.2.20","sport":443,"dst":"192.0.2.10","dport":49201,"#,
                r#""version":"TLS1.3","hello_retry_request":false,"#,
                r#""selected_group":{"id":29,"name":"x25519"}}"#,
            ),
        ]
    );
}

#[test]
fn reads_both_rounds_of_a_hello_retry_request() {
    let (summary, lines) = fixture_events(common::TLS13_HRR);

    let client = concat!(
        r#""kind":"tls_client_hello","#,
        r#""iface":0,"src":"192.0.2.10","sport":49202,"dst":"192.0.2.20","dport":443,"#,
        r#""legacy_version":"TLS1.2","supported_versions":["TLS1.3","TLS1.2"],"#,
        r#""sni":"hrr.example.com","#,
    );
    let server = concat!(
        r#""kind":"tls_server_hello","#,
        r#""iface":0,"src":"192.0.2.20","sport":443,"dst":"192.0.2.10","dport":49202,"#,
        r#""version":"TLS1.3","#,
    );
    assert_eq!(
        tails(&tls(&lines), "kind"),
        [
            [
                client,
                PQ_OFFER,
                r#""key_share_groups":[{"id":29,"name":"x25519"}],"segments":1}"#
            ]
            .concat(),
            [
                server,
                r#""hello_retry_request":true,"selected_group":{"id":23,"name":"secp256r1"}}"#
            ]
            .concat(),
            [
                client,
                PQ_OFFER,
                r#""key_share_groups":[{"id":23,"name":"secp256r1"}],"segments":1}"#
            ]
            .concat(),
            [
                server,
                r#""hello_retry_request":false,"selected_group":{"id":23,"name":"secp256r1"}}"#
            ]
            .concat(),
        ]
    );
    // In the order they were sent, with the flow after them.
    assert!(lines[4].contains(r#""seq":4,"#) && lines[4].contains(r#""kind":"tcp_flow""#));
    assert_eq!(
        (
            summary.tls_client_hello_events,
            summary.tls_server_hello_events
        ),
        (2, 2)
    );
}

#[test]
fn reads_a_retry_that_moves_to_a_post_quantum_group() {
    let (_, lines) = fixture_events(common::TLS13_HRR_PQ);

    let client = concat!(
        r#""kind":"tls_client_hello","#,
        r#""iface":0,"src":"192.0.2.10","sport":49205,"dst":"192.0.2.20","dport":443,"#,
        r#""legacy_version":"TLS1.2","supported_versions":["TLS1.3","TLS1.2"],"#,
        r#""sni":"hrr-pq.example.com","#,
    );
    let server = concat!(
        r#""kind":"tls_server_hello","#,
        r#""iface":0,"src":"192.0.2.20","sport":443,"dst":"192.0.2.10","dport":49205,"#,
        r#""version":"TLS1.3","#,
    );
    let pq = r#"{"id":4588,"name":"X25519MLKEM768"}"#;
    assert_eq!(
        tails(&tls(&lines), "kind"),
        [
            [
                client,
                PQ_OFFER,
                r#""key_share_groups":[{"id":29,"name":"x25519"}],"segments":1}"#
            ]
            .concat(),
            [
                server,
                r#""hello_retry_request":true,"selected_group":"#,
                pq,
                "}"
            ]
            .concat(),
            [
                client,
                PQ_OFFER,
                r#""key_share_groups":["#,
                pq,
                r#"],"segments":2}"#
            ]
            .concat(),
            [
                server,
                r#""hello_retry_request":false,"selected_group":"#,
                pq,
                "}"
            ]
            .concat(),
        ]
    );
}

#[test]
fn reports_a_hello_with_a_missing_segment_as_incomplete() {
    let (summary, lines) = fixture_events(common::TLS_INCOMPLETE);

    // Stamped with the last packet of the flow: only at the end is the hello given up.
    assert_eq!(
        lines[0],
        concat!(
            r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.004000000Z","kind":"tls_incomplete","#,
            r#""iface":0,"src":"192.0.2.10","sport":49203,"dst":"192.0.2.20","dport":443,"#,
            r#""direction":"client_to_server","reason":"gap","bytes_buffered":495}"#,
        )
    );
    assert_eq!(lines.len(), 2);
    assert_eq!(
        (
            summary.tls_client_hello_events,
            summary.tls_incomplete_events
        ),
        (0, 1)
    );
}

#[test]
fn reads_a_hello_spread_over_several_tls_records() {
    let (_, lines) = fixture_events(common::TLS13_RECORD_FRAGMENTS);

    let hellos = of_kind(&lines, "tls_client_hello");
    assert_eq!(hellos.len(), 1);
    assert_eq!(
        tail(hellos[0], "sni"),
        [
            r#""sni":"fragments.example.com","#,
            PQ_OFFER,
            r#""key_share_groups":[{"id":4588,"name":"X25519MLKEM768"},"#,
            r#"{"id":29,"name":"x25519"}],"segments":2}"#,
        ]
        .concat()
    );
    assert_eq!(of_kind(&lines, "tls_server_hello").len(), 1);
}

/// The ClientHello of the split fixture, as TLS records.
fn pq_hello() -> Vec<u8> {
    records(&common::pq_client_hello(b"pq.example.com"))
}

/// What the hello of [`pq_hello`] reads as, whatever way it arrives.
fn pq_hello_fields() -> String {
    let (_, lines) = fixture_events(common::TLS13_PQ_SPLIT);
    let line = of_kind(&lines, "tls_client_hello")[0];
    let fields = tail(line, "legacy_version");
    fields[..fields.find(r#""segments""#).unwrap()].to_owned()
}

#[test]
fn puts_segments_that_arrive_out_of_order_back_in_order() {
    let hello = pq_hello();
    let mut conversation = Conversation::open(49200, 443);
    conversation.client_segments(&hello, &[300, 600, 900]);
    // The handshake, then the four parts in the order 4, 2, 1, 3.
    let frames = &conversation.frames;
    let shuffled = [
        frames[0].clone(),
        frames[1].clone(),
        frames[2].clone(),
        frames[6].clone(),
        frames[4].clone(),
        frames[3].clone(),
        frames[5].clone(),
    ];

    let (summary, lines) = events(&shuffled);

    let hellos = of_kind(&lines, "tls_client_hello");
    assert_eq!(hellos.len(), 1);
    assert!(tail(hellos[0], "legacy_version").starts_with(&pq_hello_fields()));
    assert!(hellos[0].ends_with(r#""segments":4}"#));
    assert_eq!(summary.tls_incomplete_events, 0);
}

#[test]
fn reads_retransmitted_and_overlapping_segments_once() {
    let hello = pq_hello();
    let mut conversation = Conversation::open(49200, 443);
    conversation.client(&hello[..400]);
    let retransmission = conversation.frames.last().unwrap().clone();
    conversation.frames.push(retransmission);
    // Starts 100 bytes back: only what follows the first 400 bytes is new.
    conversation.frames.push(common::tcp_frame(
        conversation.client,
        conversation.server,
        1300,
        "A",
        &hello[300..],
    ));

    let (summary, lines) = events(&conversation.frames);

    let hellos = of_kind(&lines, "tls_client_hello");
    assert_eq!(hellos.len(), 1);
    assert!(tail(hellos[0], "legacy_version").starts_with(&pq_hello_fields()));
    assert_eq!(summary.tls_incomplete_events, 0);
}

#[test]
fn finds_tls_on_any_port_and_in_a_flow_met_midway() {
    let mut conversation = Conversation::midway(49200, 8443);
    conversation.client(&pq_hello());

    let (_, lines) = events(&conversation.frames);

    assert_eq!(of_kind(&lines, "tls_client_hello").len(), 1);
    assert!(lines[0].contains(r#""dport":8443,"#));
}

#[test]
fn a_stream_that_does_not_open_with_a_hello_gives_no_tls_event() {
    let finished = common::handshake(20, &[0; 12]);
    for opening in [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        // STARTTLS: the hello comes after clear text, where luminol does not look.
        [&b"EHLO example.com\r\n"[..], &pq_hello()].concat(),
        // A handshake record that carries another message than a hello.
        records(&finished),
        // Version numbers that TLS does not use.
        vec![22, 2, 0, 0, 5, 1, 0, 0, 1, 0],
        vec![22, 3, 9, 0, 5, 1, 0, 0, 1, 0],
        // A handshake record with no body.
        vec![22, 3, 3, 0, 0],
        // Too short to tell.
        vec![22, 3, 3],
    ] {
        let mut conversation = Conversation::open(49200, 443);
        conversation.client(&opening);

        let (_, lines) = events(&conversation.frames);

        assert!(tls(&lines).is_empty(), "{opening:?}");
        assert_eq!(of_kind(&lines, "tcp_flow").len(), 1);
    }
}

#[test]
fn reports_a_hello_that_does_not_parse() {
    let with_extension = |kind: u16, data: Vec<u8>| {
        common::client_hello(&ClientHelloSpec {
            extra: &[(kind, data)],
            ..Default::default()
        })[4..]
            .to_vec()
    };
    for (body, why) in [
        (vec![], "no body"),
        (vec![3, 3, 1, 2, 3], "cut inside the random value"),
        (
            with_extension(10, vec![0, 3, 0, 29, 0]),
            "a group list with half a group",
        ),
        (
            with_extension(51, vec![0, 6, 0, 29, 0, 32, 1, 2]),
            "a key share shorter than it claims",
        ),
    ] {
        let mut conversation = Conversation::open(49200, 443);
        conversation.client(&records(&common::handshake(1, &body)));

        let (_, lines) = events(&conversation.frames);

        let expected = format!(
            r#""direction":"client_to_server","reason":"parse_error","bytes_buffered":{}}}"#,
            body.len() + 4
        );
        assert_eq!(tls(&lines).len(), 1, "{why}");
        assert!(lines[0].ends_with(&expected), "{why}: {}", lines[0]);
    }
}

#[test]
fn reports_a_server_hello_that_does_not_parse_as_going_to_the_client() {
    let mut conversation = Conversation::open(49200, 443);
    conversation.server(&records(&common::handshake(2, &[3, 3])));

    let (_, lines) = events(&conversation.frames);

    assert!(lines[0].contains(r#""kind":"tls_incomplete""#));
    assert!(lines[0].contains(r#""src":"192.0.2.20","sport":443,"#));
    assert!(lines[0].contains(r#""direction":"server_to_client","reason":"parse_error""#));
}

#[test]
fn reports_a_hello_cut_by_another_record_type_as_not_parsing() {
    let hello = common::pq_client_hello(b"pq.example.com");
    let stream = [
        common::tls_records(RECORD_HANDSHAKE, &hello[..100], MAX_FRAGMENT),
        common::change_cipher_spec(),
        common::tls_records(RECORD_HANDSHAKE, &hello[100..], MAX_FRAGMENT),
    ]
    .concat();
    let mut conversation = Conversation::open(49200, 443);
    conversation.client(&stream);

    let (_, lines) = events(&conversation.frames);

    assert_eq!(tls(&lines).len(), 1);
    assert!(lines[0].ends_with(r#""reason":"parse_error","bytes_buffered":100}"#));
}

/// A ClientHello whose handshake message, header included, is exactly `total` bytes long.
fn hello_of(total: usize) -> Vec<u8> {
    let padded = |padding: usize| {
        common::client_hello(&ClientHelloSpec {
            sni: Some(b"big.example.com"),
            groups: &[X25519],
            extra: &[(21, vec![0; padding])],
            ..Default::default()
        })
    };
    let hello = padded(total - padded(0).len());
    assert_eq!(hello.len(), total);
    hello
}

#[test]
fn reads_a_hello_of_exactly_the_largest_size() {
    let mut conversation = Conversation::open(49200, 443);
    let stream = records(&hello_of(MAX_HANDSHAKE_BYTES));
    let cuts: Vec<usize> = (1..=stream.len() / 1400).map(|part| part * 1400).collect();
    conversation.client_segments(&stream, &cuts);

    let (summary, lines) = events(&conversation.frames);

    let hellos = of_kind(&lines, "tls_client_hello");
    assert_eq!(hellos.len(), 1);
    assert!(hellos[0].contains(r#""sni":"big.example.com","#));
    assert!(hellos[0].ends_with(&format!(r#""segments":{}}}"#, cuts.len() + 1)));
    assert_eq!(summary.tls_incomplete_events, 0);
}

#[test]
fn reports_a_hello_one_byte_over_the_largest_size_without_buffering_it() {
    let mut conversation = Conversation::open(49200, 443);
    let stream = records(&hello_of(MAX_HANDSHAKE_BYTES + 1));
    conversation.client_segments(&stream, &[1400, 2800]);

    let (_, lines) = events(&conversation.frames);

    // Known from the four-byte header, in the first segment: nothing else was kept.
    assert_eq!(tls(&lines).len(), 1);
    assert!(lines[0].contains(r#""ts":"2023-11-14T22:13:20.003000000Z""#));
    assert!(lines[0].ends_with(
        r#""direction":"client_to_server","reason":"cap_exceeded","bytes_buffered":4}"#
    ));
}

#[test]
fn reports_a_hello_the_capture_holds_only_the_start_of() {
    let mut conversation = Conversation::open(49200, 443);
    conversation.client(&pq_hello()[..700]);

    let (_, lines) = events(&conversation.frames);

    assert_eq!(tls(&lines).len(), 1);
    assert!(lines[0].ends_with(
        r#""direction":"client_to_server","reason":"capture_ended","bytes_buffered":695}"#
    ));
}

#[test]
fn gives_up_on_a_gap_once_too_many_segments_wait_behind_it() {
    let hello = pq_hello();
    let mut conversation = Conversation::open(49200, 443);
    conversation.client(&hello[..100]).skip_client(10);
    let mut start = 110;
    for _ in 0..=MAX_PENDING_SEGMENTS {
        conversation.client(&hello[start..start + 10]);
        start += 10;
    }
    let last = conversation.frames.len() - 1;

    let (_, lines) = events(&conversation.frames);

    assert_eq!(tls(&lines).len(), 1);
    // Reported when the last of them arrived, not at the end of the capture.
    assert!(lines[0].contains(&format!(r#""ts":"2023-11-14T22:13:20.{last:03}000000Z""#)));
    assert!(lines[0].ends_with(r#""reason":"gap","bytes_buffered":95}"#));
}

#[test]
fn counts_hellos_in_flows_that_are_not_tracked_without_an_event() {
    let client_hello = pq_hello();
    let mut conversation = Conversation::midway(49200, 443);
    conversation
        .client(&client_hello)
        // Sent twice and counted twice: one event per segment would repeat the same way.
        .client(&client_hello)
        .server(&records(&common::server_hello(X25519, X25519_SHARE)))
        .server(b"not a hello");

    let (summary, lines) = events_with(
        &common::pcap(DataLink::ETHERNET, &conversation.frames),
        &Options {
            max_flows: 0,
            ..Options::default()
        },
    );

    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(summary.flow_packets_dropped, 4);
    assert_eq!(summary.tls_hello_segments_untracked, 3);
    assert_eq!(summary.tls_incomplete_events, 0);
}

#[test]
fn stops_buffering_when_the_memory_for_reassembly_is_used_up() {
    let hello = pq_hello();
    let mut frames = Vec::new();
    for port in [49200, 49201, 49202] {
        let mut conversation = Conversation::open(port, 443);
        conversation.client(&hello[..505]);
        frames.extend(conversation.frames);
    }

    let (_, lines) = events_with(
        &common::pcap(DataLink::ETHERNET, &frames),
        &Options {
            max_reassembly_bytes: 1200,
            ..Options::default()
        },
    );

    // Two hellos of 500 bytes fit. The third is refused as soon as it asks for more than is
    // left; the first two wait until the capture ends.
    assert_eq!(
        tails(&tls(&lines), "sport"),
        [
            concat!(
                r#""sport":49202,"dst":"192.0.2.20","dport":443,"#,
                r#""direction":"client_to_server","reason":"memory_cap","bytes_buffered":4}"#
            ),
            concat!(
                r#""sport":49200,"dst":"192.0.2.20","dport":443,"#,
                r#""direction":"client_to_server","reason":"capture_ended","bytes_buffered":500}"#
            ),
            concat!(
                r#""sport":49201,"dst":"192.0.2.20","dport":443,"#,
                r#""direction":"client_to_server","reason":"capture_ended","bytes_buffered":500}"#
            ),
        ]
    );
}

#[test]
fn memory_freed_by_a_finished_hello_is_available_to_the_next() {
    let hello = pq_hello();
    let mut frames = Vec::new();
    for port in [49200, 49201, 49202] {
        let mut conversation = Conversation::open(port, 443);
        conversation.client_segments(&hello, &[700]);
        frames.extend(conversation.frames);
    }

    let (summary, _) = events_with(
        &common::pcap(DataLink::ETHERNET, &frames),
        &Options {
            max_reassembly_bytes: hello.len(),
            ..Options::default()
        },
    );

    assert_eq!(
        (
            summary.tls_client_hello_events,
            summary.tls_incomplete_events
        ),
        (3, 0)
    );
}

#[test]
fn escapes_a_hostile_server_name_and_cuts_a_long_one() {
    let hostile = b"a\"}\n{\"kind\":\"alert\"}\\\x1b[2J";
    let long = [b'a'; 300];
    let mut frames = Vec::new();
    for (port, name) in [(49200, &hostile[..]), (49201, &long[..])] {
        let mut conversation = Conversation::open(port, 443);
        conversation.client(&records(&common::client_hello(&ClientHelloSpec {
            sni: Some(name),
            ..Default::default()
        })));
        frames.extend(conversation.frames);
    }

    let (_, lines) = events(&frames);

    assert!(printable(&lines));
    assert!(lines[0].contains(r#""sni":"a\"}\\x0A{\"kind\":\"alert\"}\\x5C\\x1B[2J","#));
    let cut = format!(r#""sni":"{}","sni_truncated":true,"#, "a".repeat(255));
    assert!(lines[1].contains(&cut));
}

#[test]
fn reads_a_hello_without_extensions_and_one_without_a_server_name() {
    let mut frames = Vec::new();
    for (port, spec) in [
        (
            49200,
            ClientHelloSpec {
                no_extensions: true,
                ..Default::default()
            },
        ),
        (
            49201,
            ClientHelloSpec {
                groups: &[SECP256R1],
                ..Default::default()
            },
        ),
    ] {
        let mut conversation = Conversation::open(port, 443);
        conversation.client(&records(&common::client_hello(&spec)));
        frames.extend(conversation.frames);
    }

    let (_, lines) = events(&frames);

    assert_eq!(
        tails(&of_kind(&lines, "tls_client_hello"), "legacy_version"),
        [
            concat!(
                r#""legacy_version":"TLS1.2","supported_versions":[],"sni":null,"#,
                r#""supported_groups":[],"key_share_groups":[],"segments":1}"#
            ),
            concat!(
                r#""legacy_version":"TLS1.2","supported_versions":[],"sni":null,"#,
                r#""supported_groups":[{"id":23,"name":"secp256r1"}],"key_share_groups":[],"#,
                r#""segments":1}"#
            ),
        ]
    );
}

#[test]
fn reads_an_extension_sent_twice_the_first_time_only() {
    let mut conversation = Conversation::open(49200, 443);
    conversation.client(&records(&common::client_hello(&ClientHelloSpec {
        groups: &[X25519],
        key_shares: &[(X25519, X25519_SHARE)],
        versions: &[TLS13],
        extra: &[
            (10, vec![0, 2, 0x11, 0xec]),
            (43, vec![2, 3, 3]),
            (51, vec![0, 4, 0x11, 0xec, 0, 0]),
        ],
        ..Default::default()
    })));

    let (_, lines) = events(&conversation.frames);

    assert_eq!(
        tail(&lines[0], "supported_versions"),
        concat!(
            r#""supported_versions":["TLS1.3"],"sni":null,"#,
            r#""supported_groups":[{"id":29,"name":"x25519"}],"#,
            r#""key_share_groups":[{"id":29,"name":"x25519"}],"segments":1}"#
        )
    );
}

#[test]
fn reports_only_the_start_of_a_very_long_list_and_says_so() {
    // Codepoints the registry leaves unassigned, so each is written with a null name.
    let groups: Vec<u16> = (0..MAX_TLS_LIST_ENTRIES as u16 + 6)
        .map(|n| 0x4000 + n)
        .collect();
    let mut conversation = Conversation::open(49200, 443);
    conversation.client(&records(&common::client_hello(&ClientHelloSpec {
        groups: &groups,
        ..Default::default()
    })));

    let (_, lines) = events(&conversation.frames);

    assert_eq!(
        lines[0].matches(r#""name":null"#).count(),
        MAX_TLS_LIST_ENTRIES
    );
    assert!(lines[0].contains(r#""key_share_groups":[],"lists_truncated":true,"segments":1}"#));
}

#[test]
fn reads_a_tls_1_2_server_hello_that_shares_its_record_with_other_messages() {
    // No supported_versions and no key_share: before TLS 1.3 the group travels later.
    let body = [
        &TLS12.to_be_bytes()[..],
        &common::filler(32, 7),
        &[0],          // empty session id
        &[0xc0, 0x2f], // cipher suite
        &[0],          // compression: none
    ]
    .concat();
    let flight = [
        common::handshake(2, &body),
        common::handshake(11, &[0; 40]),
        common::handshake(14, &[]),
    ]
    .concat();
    let mut conversation = Conversation::open(49200, 443);
    conversation
        .client(&pq_hello())
        .server(&records(&flight))
        // A ClientKeyExchange: handshake records go on after the hellos and are not hellos.
        .client(&records(&common::handshake(16, &[0; 33])));

    let (summary, lines) = events(&conversation.frames);

    assert_eq!(
        tail(of_kind(&lines, "tls_server_hello")[0], "version"),
        r#""version":"TLS1.2","hello_retry_request":false,"selected_group":null}"#
    );
    assert_eq!(tls(&lines).len(), 2);
    assert_eq!(summary.tls_incomplete_events, 0);
}

/// Cuts a stream into segments at the given offsets and returns them with their sequence
/// numbers, for a connection opened by [`Conversation::open`].
fn cut(stream: &[u8], cuts: &[usize]) -> Vec<(u32, Vec<u8>)> {
    let mut ends: Vec<usize> = cuts
        .iter()
        .map(|cut| cut % stream.len())
        .filter(|cut| *cut > 0)
        .collect();
    ends.push(stream.len());
    ends.sort_unstable();
    ends.dedup();
    let mut start = 0;
    ends.into_iter()
        .map(|end| {
            let segment = (1000 + start as u32, stream[start..end].to_vec());
            start = end;
            segment
        })
        .collect()
}

fn client_frames(conversation: &mut Conversation, segments: &[(u32, Vec<u8>)]) {
    for (sequence, payload) in segments {
        conversation.frames.push(common::tcp_frame(
            conversation.client,
            conversation.server,
            *sequence,
            "A",
            payload,
        ));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn a_hello_reads_the_same_however_it_is_cut_reordered_and_repeated(
        cuts in prop::collection::vec(1usize..2000, 0..12),
        swaps in prop::collection::vec(0usize..12, 0..12),
        repeats in prop::collection::vec(0usize..12, 0..4),
        fragment in prop_oneof![Just(MAX_FRAGMENT), 1usize..600],
    ) {
        let stream = common::tls_records(
            RECORD_HANDSHAKE,
            &common::pq_client_hello(b"pq.example.com"),
            fragment,
        );
        let mut segments = cut(&stream, &cuts);
        for index in repeats {
            let repeated = segments[index % segments.len()].clone();
            segments.push(repeated);
        }
        for index in swaps {
            let index = index % segments.len();
            if index + 1 < segments.len() {
                segments.swap(index, index + 1);
            }
        }
        let mut conversation = Conversation::open(49200, 443);
        client_frames(&mut conversation, &segments);

        let (summary, lines) = events(&conversation.frames);

        let hellos = of_kind(&lines, "tls_client_hello");
        prop_assert_eq!(hellos.len(), 1);
        prop_assert!(tail(hellos[0], "legacy_version").starts_with(&pq_hello_fields()));
        prop_assert_eq!(summary.tls_incomplete_events, 0);
    }

    #[test]
    fn arbitrary_streams_never_panic_and_every_event_is_counted(
        client in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..80), 0..8),
        server in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..80), 0..8),
        // Random streams are dropped at their first bytes, so some are made to open like TLS.
        opening in prop::option::of((1u8..3, 0u16..300)),
    ) {
        let mut conversation = Conversation::open(49200, 443);
        if let Some((kind, length)) = opening {
            let [high, low] = length.to_be_bytes();
            conversation.client(&[22, 3, 1, 1, 0, kind, 0, high, low]);
            conversation.server(&[22, 3, 3, 1, 0, 3 - kind, 0, high, low]);
        }
        for index in 0..client.len().max(server.len()) {
            if let Some(payload) = client.get(index) {
                conversation.client(payload);
            }
            if let Some(payload) = server.get(index) {
                conversation.server(payload);
            }
        }

        let (summary, lines) = events(&conversation.frames);

        prop_assert!(printable(&lines));
        prop_assert_eq!(
            of_kind(&lines, "tls_client_hello").len() as u64,
            summary.tls_client_hello_events
        );
        prop_assert_eq!(
            of_kind(&lines, "tls_server_hello").len() as u64,
            summary.tls_server_hello_events
        );
        prop_assert_eq!(
            of_kind(&lines, "tls_incomplete").len() as u64,
            summary.tls_incomplete_events
        );
        // Two hellos at most each way, and a hello that starts ends as exactly one event.
        prop_assert!(tls(&lines).len() <= 4);
        prop_assert_eq!(of_kind(&lines, "tcp_flow").len(), 1);
    }

    #[test]
    fn a_damaged_handshake_never_panics(
        flips in prop::collection::vec((0usize..3000, any::<u8>()), 1..6),
        cuts in prop::collection::vec(1usize..1500, 0..4),
    ) {
        let mut client = pq_hello();
        let mut server = records(&common::hello_retry_request(SECP256R1));
        server.extend(records(&common::server_hello(SECP256R1, 65)));
        for (index, value) in flips {
            let stream = if index % 2 == 0 { &mut client } else { &mut server };
            let index = (index / 2) % stream.len();
            stream[index] = value;
        }
        let mut conversation = Conversation::open(49200, 443);
        client_frames(&mut conversation, &cut(&client, &cuts));
        conversation.server(&server);

        let (_, lines) = events(&conversation.frames);

        prop_assert!(printable(&lines));
        prop_assert!(tls(&lines).len() <= 4);
    }
}
