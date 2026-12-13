#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The detectors on events built by hand, to reach cases a capture makes awkward: windows
//! longer than a fixture, events without a time, a full flow table.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use luminol_core::{
    Alert, Dns, DnsQuestion, EndReason, Endpoints, Event, Evidence, Group, HelloDirection,
    Incomplete, IncompleteReason, PqCategory, PqReadiness, Record, TcpFlow, Timestamp,
    TlsClientHello, TlsIncomplete, TlsServerHello,
};
use luminol_detect::{Coverage, Engine, MAX_REPORTED_NAMES, MAX_SAMPLE_TARGETS, builtin_rules};
use proptest::prelude::*;

const SCANNER: [u8; 4] = [198, 51, 100, 7];
const OTHER: [u8; 4] = [198, 51, 100, 8];
const SERVER: [u8; 4] = [203, 0, 113, 22];

fn ip(octets: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(octets))
}

fn at(millis: u64) -> Option<Timestamp> {
    Timestamp::from_unix(Duration::from_secs(1_700_000_000) + Duration::from_millis(millis))
}

/// A flow from `src` to `dst:dport`, with the given handshake flags.
fn flow(src: [u8; 4], dst: [u8; 4], dport: u16, flags: &str) -> TcpFlow {
    TcpFlow {
        endpoints: Endpoints {
            iface: 0,
            src: ip(src),
            sport: 40_000,
            dst: ip(dst),
            dport,
        },
        end: None,
        end_reason: EndReason::CaptureEnded,
        src_packets: 1,
        dst_packets: 0,
        src_bytes: 0,
        dst_bytes: 0,
        syn: flags.contains('S'),
        syn_ack: flags.contains('K'),
        established: flags.contains('E'),
        fin: false,
        rst: flags.contains('R'),
        ssh_banner: None,
        ssh_banner_truncated: false,
    }
}

fn ssh(src: [u8; 4], dst: [u8; 4]) -> TcpFlow {
    let mut flow = flow(src, dst, 22, "SKE");
    flow.ssh_banner = Some("SSH-2.0-client".to_owned());
    flow
}

fn query(names: &[&str], response: bool) -> Dns {
    Dns {
        endpoints: Endpoints {
            iface: 0,
            src: ip(if response { SERVER } else { SCANNER }),
            sport: 53,
            dst: ip(if response { SCANNER } else { SERVER }),
            dport: 53,
        },
        id: 1,
        response,
        opcode: 0,
        rcode: 0,
        qdcount: 1,
        ancount: 0,
        questions: names
            .iter()
            .map(|name| DnsQuestion {
                name: (*name).to_owned(),
                truncated: false,
                qtype: "A".to_owned(),
            })
            .collect(),
        answers: Vec::new(),
    }
}

struct Run {
    alerts: Vec<(Option<Timestamp>, Alert)>,
    reports: Vec<(Option<Timestamp>, PqReadiness)>,
    untimed: u64,
}

fn run(events: Vec<(Option<Timestamp>, Event)>, flow_packets_dropped: u64) -> Run {
    let mut engine = Engine::new(builtin_rules().unwrap());
    for (seq, (ts, event)) in (0..).zip(events) {
        engine.observe(&Record::new(seq, ts, event));
    }
    let untimed = engine.untimed_events_excluded();
    let mut alerts = Vec::new();
    let mut reports = Vec::new();
    for (ts, event) in engine.finish(Coverage {
        flow_packets_dropped,
    }) {
        match event {
            Event::Alert(alert) => alerts.push((ts, alert)),
            Event::PqReadiness(report) => reports.push((ts, report)),
            other => panic!("the rules write alerts and reports only, got {other:?}"),
        }
    }
    Run {
        alerts,
        reports,
        untimed,
    }
}

fn rules(run: &Run) -> Vec<&str> {
    run.alerts
        .iter()
        .map(|(_, alert)| alert.rule.as_str())
        .collect()
}

/// Probes from `src` to `count` ports of the server, `step` milliseconds apart.
fn probes(src: [u8; 4], count: u16, step: u64, flags: &str) -> Vec<(Option<Timestamp>, Event)> {
    (0..count)
        .map(|port| {
            (
                at(u64::from(port) * step),
                Event::TcpFlow(flow(src, SERVER, port + 1, flags)),
            )
        })
        .collect()
}

#[test]
fn a_scan_counts_unanswered_syns_and_syns_reset_before_the_handshake() {
    let mut events = probes(SCANNER, 25, 10, "S");
    events.extend(probes(SCANNER, 50, 10, "SKR").into_iter().skip(25));
    assert_eq!(rules(&run(events, 0)), ["port-scan"]);
}

#[test]
fn established_connections_do_not_count_even_when_reset() {
    let mut events = probes(SCANNER, 49, 10, "S");
    events.extend(probes(SCANNER, 200, 10, "SKER").into_iter().skip(49));
    events.extend(probes(SCANNER, 200, 10, "SKE").into_iter().skip(49));
    assert_eq!(rules(&run(events, 0)), Vec::<&str>::new());
}

#[test]
fn a_flow_met_midway_is_no_probe() {
    // No SYN seen: the capture started after the connection did.
    assert_eq!(
        rules(&run(probes(SCANNER, 60, 10, "R"), 0)),
        Vec::<&str>::new()
    );
}

#[test]
fn a_scan_slower_than_the_window_is_missed() {
    // Fifty ports 1.25 s apart: at most 48 fit in any 60 s window.
    let events = probes(SCANNER, 50, 1250, "S");
    assert_eq!(rules(&run(events, 0)), Vec::<&str>::new());

    let events = probes(SCANNER, 50, 1200, "S");
    assert_eq!(rules(&run(events, 0)), ["port-scan"]);
}

#[test]
fn the_same_target_probed_again_counts_once_and_sources_count_apart() {
    let mut events = probes(SCANNER, 49, 10, "S");
    events.extend(probes(SCANNER, 49, 10, "S"));
    events.extend(probes(OTHER, 49, 10, "S"));
    assert_eq!(rules(&run(events, 0)), Vec::<&str>::new());
}

#[test]
fn a_port_scan_alert_lists_at_most_ten_targets_and_its_busiest_window() {
    let run = run(probes(SCANNER, 120, 10, "S"), 0);
    let [(ts, alert)] = run.alerts.as_slice() else {
        panic!("one alert expected, got {:?}", run.alerts);
    };
    let Evidence::PortScan(evidence) = &alert.evidence else {
        panic!("port scan evidence expected");
    };
    assert_eq!(alert.subject, "198.51.100.7");
    assert_eq!(evidence.targets, 120);
    assert_eq!(evidence.sample_targets.len(), MAX_SAMPLE_TARGETS);
    assert_eq!(evidence.sample_targets[0], "203.0.113.22:1");
    assert_eq!(
        (evidence.window.start, Some(evidence.window.end)),
        (at(0).unwrap(), at(1190))
    );
    assert_eq!(*ts, at(1190));
    assert_eq!(evidence.incomplete, None);
}

#[test]
fn untimed_flows_are_left_out_of_windows_and_counted() {
    let mut events = probes(SCANNER, 49, 10, "S");
    events.push((None, Event::TcpFlow(flow(SCANNER, SERVER, 9999, "S"))));
    events.push((None, Event::TcpFlow(ssh(SCANNER, SERVER))));
    // Not a probe and no banner: no windowed rule wanted it.
    events.push((None, Event::TcpFlow(flow(SCANNER, SERVER, 80, "SKE"))));

    let run = run(events, 0);

    assert_eq!(rules(&run), Vec::<&str>::new());
    assert_eq!(run.untimed, 2);
}

#[test]
fn a_full_flow_table_is_said_on_flow_alerts() {
    let mut events = probes(SCANNER, 50, 10, "S");
    events.extend((0..10).map(|index| (at(index), Event::TcpFlow(ssh(OTHER, SERVER)))));

    let run = run(events, 7);

    let expected = Incomplete::from_dropped(7);
    assert!(expected.is_some());
    for (_, alert) in &run.alerts {
        let incomplete = match &alert.evidence {
            Evidence::PortScan(evidence) => &evidence.incomplete,
            Evidence::SshConnections(evidence) => &evidence.incomplete,
            Evidence::SuspiciousDns(_) => panic!("no DNS event was given"),
        };
        assert_eq!(*incomplete, expected);
    }
    assert_eq!(rules(&run), ["ssh-connections", "port-scan"]);
}

#[test]
fn ssh_counts_connections_per_client_and_server_inside_the_window() {
    let ten = |src, step: u64| -> Vec<_> {
        (0..10)
            .map(|index| (at(index * step), Event::TcpFlow(ssh(src, SERVER))))
            .collect()
    };
    assert_eq!(rules(&run(ten(SCANNER, 6000), 0)), ["ssh-connections"]);
    // The tenth connection comes 63 s after the first.
    assert_eq!(rules(&run(ten(SCANNER, 7000), 0)), Vec::<&str>::new());

    let mut split = ten(SCANNER, 10);
    for (index, (_, event)) in split.iter_mut().enumerate() {
        if index % 2 == 0
            && let Event::TcpFlow(flow) = event
        {
            flow.endpoints.src = ip(OTHER);
        }
    }
    assert_eq!(rules(&run(split, 0)), Vec::<&str>::new());

    let mut no_banner = ten(SCANNER, 10);
    if let (_, Event::TcpFlow(flow)) = &mut no_banner[0] {
        flow.ssh_banner = None;
    }
    assert_eq!(rules(&run(no_banner, 0)), Vec::<&str>::new());
}

fn dns_alerts(events: Vec<(Option<Timestamp>, Event)>) -> Vec<Alert> {
    run(events, 0)
        .alerts
        .into_iter()
        .map(|(_, alert)| alert)
        .collect()
}

#[test]
fn dns_label_length_counts_bytes_not_escaped_text() {
    // Thirteen escaped bytes are 52 characters of text but 13 bytes of label.
    let escaped = "\\x00".repeat(13);
    let alerts = dns_alerts(vec![(at(0), Event::Dns(query(&[&escaped], false)))]);
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn an_escaped_dot_does_not_split_a_label() {
    let name = format!("{}\\x2E{}.example", "a".repeat(20), "b".repeat(20));
    let alerts = dns_alerts(vec![(at(0), Event::Dns(query(&[&name], false)))]);
    let [alert] = alerts.as_slice() else {
        panic!("one alert expected, got {alerts:?}");
    };
    let Evidence::SuspiciousDns(evidence) = &alert.evidence else {
        panic!("DNS evidence expected");
    };
    assert_eq!(evidence.label_bytes, 41);
}

#[test]
fn a_name_is_reported_once_and_the_client_is_the_side_that_asked() {
    let name = "a".repeat(45);
    let alerts = dns_alerts(vec![
        (None, Event::Dns(query(&[&name], true))),
        (at(5), Event::Dns(query(&[&name], false))),
    ]);
    let [alert] = alerts.as_slice() else {
        panic!("one alert expected, got {alerts:?}");
    };
    let Evidence::SuspiciousDns(evidence) = &alert.evidence else {
        panic!("DNS evidence expected");
    };
    // A response: the client is its destination. A DNS alert needs no time.
    assert_eq!(evidence.client, ip(SCANNER));
}

#[test]
fn a_dns_event_without_a_time_is_not_counted_as_excluded() {
    let run = run(vec![(None, Event::Dns(query(&["example"], false)))], 0);
    assert_eq!(run.untimed, 0);
}

const CLIENT: [u8; 4] = [192, 0, 2, 10];
const X25519: u16 = 29;
const X25519_MLKEM768: u16 = 4588;

fn endpoints(src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Endpoints {
    Endpoints {
        iface: 0,
        src: ip(src.0),
        sport: src.1,
        dst: ip(dst.0),
        dport: dst.1,
    }
}

fn client_hello(port: u16, name: &str, groups: &[u16]) -> Event {
    let groups: Vec<Group> = groups.iter().copied().map(Group::from_id).collect();
    Event::TlsClientHello(TlsClientHello {
        endpoints: endpoints((CLIENT, port), (SERVER, 443)),
        legacy_version: "TLS1.2".to_owned(),
        supported_versions: vec!["TLS1.3".to_owned()],
        sni: Some(name.to_owned()),
        sni_truncated: false,
        supported_groups: groups.clone(),
        key_share_groups: groups,
        lists_truncated: false,
        segments: 1,
    })
}

fn server_hello(port: u16, group: Option<u16>, retry: bool) -> Event {
    Event::TlsServerHello(TlsServerHello {
        endpoints: endpoints((SERVER, 443), (CLIENT, port)),
        version: if group.is_some() { "TLS1.3" } else { "TLS1.2" }.to_owned(),
        hello_retry_request: retry,
        selected_group: group.map(Group::from_id),
    })
}

fn report(events: Vec<Event>, flow_packets_dropped: u64) -> PqReadiness {
    let run = run(
        events.into_iter().map(|event| (at(0), event)).collect(),
        flow_packets_dropped,
    );
    let [(_, report)] = <[_; 1]>::try_from(run.reports).unwrap();
    report
}

#[test]
fn a_server_without_a_group_in_its_hello_is_classical() {
    // Before TLS 1.3 the ServerHello names no group.
    let report = report(
        vec![
            client_hello(1, "a.example", &[X25519_MLKEM768, X25519]),
            server_hello(1, None, false),
        ],
        0,
    );
    assert_eq!(report.category, PqCategory::ClassicalServerDeclined);
    assert!(report.selected_groups.is_empty());
}

#[test]
fn a_group_the_registry_does_not_name_is_unknown() {
    let report = report(
        vec![
            client_hello(1, "a.example", &[X25519_MLKEM768, X25519]),
            server_hello(1, Some(0x2a2a), false),
        ],
        0,
    );
    assert_eq!(report.category, PqCategory::Unknown);
}

#[test]
fn a_server_hello_without_its_client_hello_is_ready_only_if_post_quantum() {
    let classical = report(vec![server_hello(1, Some(X25519), false)], 0);
    assert_eq!(classical.category, PqCategory::Unknown);
    let hybrid = report(vec![server_hello(1, Some(X25519_MLKEM768), false)], 0);
    assert_eq!(hybrid.category, PqCategory::PqHybrid);
}

#[test]
fn a_retry_request_counts_until_the_hello_after_it() {
    let offer = || client_hello(1, "a.example", &[X25519_MLKEM768, X25519]);
    let retry_only = report(
        vec![offer(), server_hello(1, Some(X25519_MLKEM768), true)],
        0,
    );
    assert_eq!(retry_only.category, PqCategory::PqHybrid);

    let completed = report(
        vec![
            offer(),
            server_hello(1, Some(X25519_MLKEM768), true),
            offer(),
            server_hello(1, Some(X25519_MLKEM768), false),
        ],
        0,
    );
    assert_eq!(completed.category, PqCategory::PqHybrid);
    assert_eq!(completed.connections.pq_hybrid, 1);
}

#[test]
fn an_incomplete_hello_is_an_unknown_handshake() {
    let incomplete = Event::TlsIncomplete(TlsIncomplete {
        endpoints: endpoints((SERVER, 443), (CLIENT, 1)),
        direction: HelloDirection::ServerToClient,
        reason: IncompleteReason::Gap,
        bytes_buffered: 10,
    });
    let report = report(vec![client_hello(1, "a.example", &[X25519]), incomplete], 0);
    assert_eq!(report.category, PqCategory::Unknown);
    assert_eq!(report.connections.unknown, 1);
}

#[test]
fn server_names_are_listed_once_up_to_the_cap_and_a_full_table_is_said() {
    let mut events = Vec::new();
    for port in 0..10_u16 {
        events.push(client_hello(
            port,
            &format!("n{}.example", port % 9),
            &[X25519],
        ));
        events.push(server_hello(port, Some(X25519), false));
    }
    let report = report(events, 3);
    assert_eq!(report.names.len(), MAX_REPORTED_NAMES);
    assert!(report.names_truncated);
    assert_eq!(report.connections.classical_client_no_pq, 10);
    assert_eq!(report.incomplete, Incomplete::from_dropped(3));
}

proptest! {
    #[test]
    fn dns_alerts_never_outnumber_questions_and_never_panic(
        names in prop::collection::vec("[a-z0-9.\\\\x]{0,90}", 0..6),
        response in any::<bool>(),
    ) {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let alerts = dns_alerts(vec![(at(0), Event::Dns(query(&refs, response)))]);
        prop_assert!(alerts.len() <= names.len());
    }
}
