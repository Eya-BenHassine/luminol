#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The shipped rules: their files, and the two captures each one comes with, one that makes it
//! fire and one just under its threshold.

#[path = "../../luminol-parse/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::PathBuf;

use common::{
    CLIENT_V4, ClientHelloSpec, Conversation, MAX_FRAGMENT, RECORD_HANDSHAKE, SECP256R1, SERVER_V4,
    TLS12, TLS13, X25519, X25519_MLKEM768, X25519_MLKEM768_CLIENT_SHARE,
    X25519_MLKEM768_SERVER_SHARE, X25519_SHARE,
};
use luminol_core::{Record, write_jsonl};
use luminol_detect::{Coverage, Engine, RuleError, builtin_rules, load_rules};
use luminol_parse::{Options, analyse};
use pcap_file::DataLink;

/// Set to rewrite the rule fixtures from the generators instead of checking them.
const REGENERATE: &str = "LUMINOL_REGEN_FIXTURES";

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let pcap = |frames: Vec<Vec<u8>>| common::pcap(DataLink::ETHERNET, &frames);
    vec![
        ("port_scan/fires.pcap", pcap(port_scan(50, false))),
        ("port_scan/quiet.pcap", pcap(port_scan(49, true))),
        ("ssh_connections/fires.pcap", pcap(ssh_connections(10))),
        ("ssh_connections/quiet.pcap", pcap(ssh_connections(9))),
        (
            "suspicious_dns/fires.pcap",
            pcap(dns_queries(&[LONG_LABEL, RANDOM_LABEL, LONG_LABEL])),
        ),
        (
            "suspicious_dns/quiet.pcap",
            pcap(dns_queries(&[
                ALMOST_LONG_LABEL,
                REPETITIVE_LABEL,
                SHORT_RANDOM_LABEL,
            ])),
        ),
        ("pq_readiness/servers.pcap", pcap(pq_servers())),
    ]
}

const X25519_KYBER768_DRAFT: u16 = 25497;
const MLKEM768: u16 = 513;
const MLKEM768_CLIENT_SHARE: usize = 1184;
const MLKEM768_SERVER_SHARE: usize = 1088;

/// A TCP connection from the client to `server` port 443, handshake done.
fn connection_to(server: [u8; 4], client_port: u16) -> Conversation {
    let mut conversation = Conversation::midway(client_port, 443);
    conversation.server = (server, 443);
    let (client, server) = (conversation.client, conversation.server);
    conversation.frames = vec![
        common::tcp_frame(client, server, 999, "S", b""),
        common::tcp_frame(server, client, 4999, "SA", b""),
        common::tcp_frame(client, server, 1000, "A", b""),
    ];
    conversation
}

/// One handshake: the client offers `groups` with key shares for `shares`, and the server, if
/// it answers, selects `selected`.
fn handshake(
    server: [u8; 4],
    client_port: u16,
    name: &str,
    groups: &[u16],
    shares: &[(u16, usize)],
    selected: Option<(u16, usize)>,
) -> Vec<Vec<u8>> {
    let hello = common::tls_records(
        RECORD_HANDSHAKE,
        &common::client_hello(&ClientHelloSpec {
            sni: Some(name.as_bytes()),
            groups,
            key_shares: shares,
            versions: &[TLS13, TLS12],
            ..Default::default()
        }),
        MAX_FRAGMENT,
    );
    let cuts: &[usize] = if hello.len() > 1200 { &[1200] } else { &[] };
    let mut conversation = connection_to(server, client_port);
    conversation.client_segments(&hello, cuts);
    if let Some((group, share)) = selected {
        conversation.server(&common::tls_records(
            RECORD_HANDSHAKE,
            &common::server_hello(group, share),
            MAX_FRAGMENT,
        ));
    }
    conversation.frames
}

/// One server per readiness category, at 192.0.2.21 to 192.0.2.26. The first server is also
/// reached by a client that offers no post-quantum group, which does not lower its category.
fn pq_servers() -> Vec<Vec<u8>> {
    let hybrid_offer = [X25519_MLKEM768, X25519, SECP256R1];
    let hybrid_shares = [
        (X25519_MLKEM768, X25519_MLKEM768_CLIENT_SHARE),
        (X25519, X25519_SHARE),
    ];
    let classical_offer = [X25519, SECP256R1];
    let classical_shares = [(X25519, X25519_SHARE)];
    [
        handshake(
            [192, 0, 2, 21],
            49301,
            "hybrid.example.com",
            &hybrid_offer,
            &hybrid_shares,
            Some((X25519_MLKEM768, X25519_MLKEM768_SERVER_SHARE)),
        ),
        handshake(
            [192, 0, 2, 21],
            49302,
            "hybrid.example.com",
            &classical_offer,
            &classical_shares,
            Some((X25519, X25519_SHARE)),
        ),
        handshake(
            [192, 0, 2, 22],
            49303,
            "draft.example.com",
            &[X25519_KYBER768_DRAFT, X25519],
            &[
                (X25519_KYBER768_DRAFT, X25519_MLKEM768_CLIENT_SHARE),
                (X25519, X25519_SHARE),
            ],
            Some((X25519_KYBER768_DRAFT, X25519_MLKEM768_SERVER_SHARE)),
        ),
        handshake(
            [192, 0, 2, 23],
            49304,
            "mlkem.example.com",
            &[MLKEM768, X25519],
            &[(MLKEM768, MLKEM768_CLIENT_SHARE), (X25519, X25519_SHARE)],
            Some((MLKEM768, MLKEM768_SERVER_SHARE)),
        ),
        handshake(
            [192, 0, 2, 24],
            49305,
            "declined.example.com",
            &hybrid_offer,
            &hybrid_shares,
            Some((X25519, X25519_SHARE)),
        ),
        handshake(
            [192, 0, 2, 25],
            49306,
            "legacy-client.example.com",
            &classical_offer,
            &classical_shares,
            Some((X25519, X25519_SHARE)),
        ),
        handshake(
            [192, 0, 2, 26],
            49307,
            "silent.example.com",
            &hybrid_offer,
            &hybrid_shares,
            None,
        ),
    ]
    .concat()
}

/// SYNs from the client to `ports` ports of the server. Even ports answer with a RST, odd ones
/// do not answer. With `busy`, the client also makes ordinary connections, some of which it
/// resets once established, as browsers do; those must not count.
fn port_scan(ports: u16, busy: bool) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for port in 1..=ports {
        let client = (CLIENT_V4, 40_000 + port);
        let server = (SERVER_V4, port);
        frames.push(common::tcp_frame(client, server, 999, "S", b""));
        if port % 2 == 0 {
            frames.push(common::tcp_frame(server, client, 0, "RA", b""));
        }
    }
    if busy {
        for index in 0..30 {
            let mut conversation = Conversation::open(50_000 + index, 443);
            conversation.client(b"hello").server(b"world");
            let close = if index % 2 == 0 { "R" } else { "FA" };
            let (client, server) = (conversation.client, conversation.server);
            conversation
                .frames
                .push(common::tcp_frame(client, server, 1005, close, b""));
            frames.extend(conversation.frames);
        }
    }
    frames
}

/// `count` SSH connections from the client to the server, each closed after the banners.
fn ssh_connections(count: u16) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for index in 0..count {
        let mut conversation = Conversation::open(41_000 + index, 22);
        conversation
            .client(b"SSH-2.0-OpenSSH_9.6\r\n")
            .server(b"SSH-2.0-OpenSSH_9.6\r\n");
        let (client, server) = (conversation.client, conversation.server);
        conversation
            .frames
            .push(common::tcp_frame(client, server, 1021, "FA", b""));
        frames.extend(conversation.frames);
    }
    frames
}

/// Forty bytes: the long-label threshold.
const LONG_LABEL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// Thirty-nine bytes.
const ALMOST_LONG_LABEL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// Twenty distinct bytes: log2(20), about 4.32 bits per byte.
const RANDOM_LABEL: &str = "k3x9q7zp2m8w4v6t1b5n";
/// Nineteen distinct bytes, one short of the entropy rule's minimum length.
const SHORT_RANDOM_LABEL: &str = "k3x9q7zp2m8w4v6t1b5";
/// Twenty bytes, four distinct: 2 bits per byte.
const REPETITIVE_LABEL: &str = "abcdabcdabcdabcdabcd";

/// One query for `<label>.example.com` per label.
fn dns_queries(labels: &[&str]) -> Vec<Vec<u8>> {
    labels
        .iter()
        .zip(0_u16..)
        .map(|(label, index)| {
            let mut message = [&index.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]].concat();
            for part in [*label, "example", "com"] {
                message.push(u8::try_from(part.len()).unwrap());
                message.extend(part.as_bytes());
            }
            message.extend([0, 0, 1, 0, 1]);
            common::udp_frame(53_000 + index, 53, &message)
        })
        .collect()
}

fn fixture_path(name: &str) -> PathBuf {
    rules_dir().join(name)
}

#[test]
fn committed_fixtures_match_the_generator() {
    for (name, expected) in fixtures() {
        let path = fixture_path(name);
        if std::env::var_os(REGENERATE).is_some() {
            fs::write(&path, &expected).unwrap();
        }
        let committed = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert!(
            committed == expected,
            "{name} differs from its generator; run with {REGENERATE}=1 to rewrite it"
        );
    }
}

/// The lines the shipped rules write for a capture, alerts then report.
fn rule_output(capture: &[u8]) -> Vec<String> {
    let mut engine = Engine::new(builtin_rules().unwrap());
    let summary = analyse(capture, &Options::default(), |record| {
        engine.observe(record);
    })
    .unwrap();
    engine
        .finish(Coverage {
            flow_packets_dropped: summary.flow_packets_dropped,
        })
        .into_iter()
        .map(|(ts, event)| {
            let mut out = Vec::new();
            write_jsonl(&mut out, &Record::new(0, ts, event)).unwrap();
            String::from_utf8(out).unwrap().trim_end().to_owned()
        })
        .collect()
}

fn of_kind(lines: Vec<String>, kind: &str) -> Vec<String> {
    let marker = format!(r#""kind":"{kind}""#);
    lines
        .into_iter()
        .filter(|line| line.contains(&marker))
        .collect()
}

/// The alert lines the shipped rules write for a rule fixture.
fn alerts(name: &str) -> Vec<String> {
    of_kind(rule_output(&fs::read(fixture_path(name)).unwrap()), "alert")
}

/// The readiness report for a capture, one line per server.
fn report(path: &PathBuf) -> String {
    of_kind(rule_output(&fs::read(path).unwrap()), "pq_readiness").join("\n")
}

#[test]
fn the_readiness_report_names_every_category() {
    insta::assert_snapshot!(report(&fixture_path("pq_readiness/servers.pcap")));
}

#[test]
fn the_readiness_report_reads_the_tls_fixtures() {
    for name in [
        common::TLS13_PQ_SPLIT,
        common::TLS13_CLASSICAL,
        common::TLS13_HRR,
        common::TLS13_HRR_PQ,
        common::TLS_INCOMPLETE,
        common::TLS13_RECORD_FRAGMENTS,
    ] {
        insta::assert_snapshot!(name, report(&common::fixture_path(name)));
    }
}

#[test]
fn a_retry_to_a_hybrid_group_is_ready_and_a_retry_to_a_classical_one_is_declined() {
    let category = |name| {
        let report = report(&common::fixture_path(name));
        let start = report.find(r#""category":""#).unwrap() + 12;
        report[start..start + report[start..].find('"').unwrap()].to_owned()
    };
    assert_eq!(category(common::TLS13_HRR_PQ), "pq_hybrid");
    assert_eq!(category(common::TLS13_HRR), "classical_server_declined");
}

#[test]
fn port_scan_fires_at_fifty_targets() {
    assert_eq!(
        alerts("port_scan/fires.pcap"),
        [concat!(
            r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.073000000Z","kind":"alert","#,
            r#""rule":"port-scan","title":"TCP port scan","level":"medium","attack":["T1046"],"#,
            r#""subject":"192.0.2.10","evidence":{"targets":50,"min_targets":50,"#,
            r#""window":{"seconds":60,"start":"2023-11-14T22:13:20.000000000Z","#,
            r#""end":"2023-11-14T22:13:20.073000000Z"},"#,
            r#""sample_targets":["192.0.2.20:1","192.0.2.20:2","192.0.2.20:3","192.0.2.20:4","#,
            r#""192.0.2.20:5","192.0.2.20:6","192.0.2.20:7","192.0.2.20:8","192.0.2.20:9","#,
            r#""192.0.2.20:10"]}}"#,
        )]
    );
}

#[test]
fn port_scan_stays_quiet_below_the_threshold_and_ignores_reset_connections() {
    assert_eq!(alerts("port_scan/quiet.pcap"), Vec::<String>::new());
}

#[test]
fn ssh_connections_fires_at_ten_connections() {
    assert_eq!(
        alerts("ssh_connections/fires.pcap"),
        [concat!(
            r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.054000000Z","kind":"alert","#,
            r#""rule":"ssh-connections","title":"Many SSH connections from one client to one server","#,
            r#""level":"medium","attack":["T1110"],"subject":"192.0.2.10 -> 192.0.2.20:22","#,
            r#""evidence":{"connections":10,"min_connections":10,"#,
            r#""window":{"seconds":60,"start":"2023-11-14T22:13:20.000000000Z","#,
            r#""end":"2023-11-14T22:13:20.054000000Z"}}}"#,
        )]
    );
}

#[test]
fn ssh_connections_stays_quiet_at_nine() {
    assert_eq!(alerts("ssh_connections/quiet.pcap"), Vec::<String>::new());
}

#[test]
fn suspicious_dns_fires_once_per_name() {
    let common = concat!(
        r#""kind":"alert","rule":"suspicious-dns","#,
        r#""title":"DNS name with a long or random-looking label","level":"low","#,
        r#""attack":["T1071.004","T1568.002"],"#,
    );
    let thresholds = r#""min_label_bytes":40,"min_entropy_label_bytes":20,"min_entropy":3.8}}"#;
    assert_eq!(
        alerts("suspicious_dns/fires.pcap"),
        [
            [
                r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.000000000Z","#,
                common,
                r#""subject":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com","#,
                r#""evidence":{"client":"192.0.2.10","#,
                r#""label":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","label_bytes":40,"#,
                r#""entropy":0.0,"reason":"long_label","#,
                thresholds,
            ]
            .concat(),
            [
                r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.001000000Z","#,
                common,
                r#""subject":"k3x9q7zp2m8w4v6t1b5n.example.com","#,
                r#""evidence":{"client":"192.0.2.10","#,
                r#""label":"k3x9q7zp2m8w4v6t1b5n","label_bytes":20,"#,
                r#""entropy":4.32,"reason":"high_entropy_label","#,
                thresholds,
            ]
            .concat(),
        ]
    );
}

#[test]
fn suspicious_dns_stays_quiet_just_under_both_thresholds() {
    assert_eq!(alerts("suspicious_dns/quiet.pcap"), Vec::<String>::new());
}

#[test]
fn the_rule_files_load_and_match_the_built_in_rules() {
    let builtin = builtin_rules().unwrap();
    assert_eq!(load_rules(&rules_dir()).unwrap(), builtin);
    let ids: Vec<&str> = builtin.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "port-scan",
            "pq-readiness",
            "ssh-connections",
            "suspicious-dns"
        ]
    );
    for rule in &builtin {
        assert!(!rule.attack().is_empty(), "{} maps to ATT&CK", rule.id);
        assert!(
            !rule.falsepositives.is_empty(),
            "{} lists false positives",
            rule.id
        );
    }
}

const VALID: &str = r"
title: Test rule
id: test-rule
status: experimental
description: A rule for tests.
author: Eya Ben Hassine
date: 2026-12-13
tags: [attack.t1046]
level: low
detection:
  detector: port_scan
  parameters: {min_targets: 5, window_seconds: 10}
";

fn parse(text: &str) -> Result<luminol_detect::Rule, RuleError> {
    luminol_detect::Rule::parse("test.yml", text)
}

fn rejected(text: &str) -> String {
    match parse(text) {
        Err(RuleError::Invalid { origin, message }) => {
            assert_eq!(origin, "test.yml");
            message
        }
        other => panic!("expected an invalid rule, got {other:?}"),
    }
}

#[test]
fn reads_a_minimal_rule() {
    let rule = parse(VALID).unwrap();
    assert_eq!(rule.attack(), ["T1046"]);
    assert_eq!(
        rule.detection,
        luminol_detect::Detection::PortScan(luminol_detect::PortScanParameters {
            min_targets: 5,
            window_seconds: 10
        })
    );
}

#[test]
fn rejects_unknown_fields_detectors_and_parameters() {
    rejected(&format!("{VALID}extra: 1\n"));
    rejected(&VALID.replace("detector: port_scan", "detector: sigma"));
    rejected(&VALID.replace("window_seconds: 10", "window_seconds: 10, typo: 3"));
    rejected(&VALID.replace("min_targets: 5, ", ""));
}

#[test]
fn rejects_a_rule_without_an_attack_mapping() {
    let message = rejected(&VALID.replace("[attack.t1046]", "[attack.discovery]"));
    assert!(message.contains("ATT&CK"), "{message}");
    rejected(&VALID.replace("attack.t1046", "attack.tx"));
}

#[test]
fn rejects_thresholds_out_of_range() {
    rejected(&VALID.replace("min_targets: 5", "min_targets: 0"));
    rejected(&VALID.replace("min_targets: 5", "min_targets: -1"));
    rejected(&VALID.replace("window_seconds: 10", "window_seconds: 0"));
    rejected(&VALID.replace("window_seconds: 10", "window_seconds: 86401"));
    let dns = VALID.replace(
        "detector: port_scan\n  parameters: {min_targets: 5, window_seconds: 10}",
        "detector: suspicious_dns\n  parameters: {min_label_bytes: 40, min_entropy_label_bytes: 20, min_entropy: 9}",
    );
    rejected(&dns);
    parse(&dns.replace("min_entropy: 9", "min_entropy: 3.8")).unwrap();
}

#[test]
fn rejects_bad_ids() {
    rejected(&VALID.replace("id: test-rule", "id: Test Rule"));
    rejected(&VALID.replace("id: test-rule", "id: ''"));
}

#[test]
fn a_rules_directory_with_a_duplicate_id_is_refused() {
    let dir = std::env::temp_dir().join(format!("luminol-rules-{}", std::process::id()));
    for name in ["a", "b"] {
        fs::create_dir_all(dir.join(name)).unwrap();
        fs::write(dir.join(name).join("rule.yml"), VALID).unwrap();
    }
    let result = load_rules(&dir);
    fs::remove_dir_all(&dir).unwrap();

    match result {
        Err(RuleError::Invalid { message, .. }) => assert!(message.contains("share")),
        other => panic!("expected a duplicate id error, got {other:?}"),
    }
}
