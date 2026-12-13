#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

fn luminol_events(file: &PathBuf) -> Output {
    Command::new(env!("CARGO_BIN_EXE_luminol"))
        .arg("events")
        .arg(file)
        .output()
        .unwrap()
}

#[test]
fn events_prints_one_json_object_per_line() {
    let output = luminol_events(&fixture("tcp_handshake_and_dns.pcap"));

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines[0],
        concat!(
            r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.003000000Z","kind":"dns","#,
            r#""iface":0,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"#,
            r#""id":6699,"response":false,"opcode":0,"rcode":0,"qdcount":1,"ancount":0,"#,
            r#""questions":[{"name":"example.com","qtype":"A"}],"answers":[]}"#,
        )
    );
    assert!(lines[1].starts_with(r#"{"v":1,"seq":1,"#));
    assert!(lines[2].contains(r#""kind":"tcp_flow""#));
    assert!(stdout.ends_with('\n'));
    assert!(output.stderr.is_empty());
}

#[test]
fn events_fails_with_a_message_when_the_file_is_missing() {
    let output = luminol_events(&fixture("does_not_exist.pcap"));

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("error: ")
    );
}

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

#[test]
fn alerts_follow_the_events_and_continue_their_sequence() {
    let output = luminol_events(&rules_dir().join("port_scan/fires.pcap"));

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    // Fifty probes, each one flow, then one alert.
    assert_eq!(lines.len(), 51);
    assert!(
        lines[..50]
            .iter()
            .all(|line| line.contains(r#""kind":"tcp_flow""#))
    );
    assert!(lines[50].starts_with(r#"{"v":1,"seq":50,"#));
    assert!(lines[50].contains(r#""kind":"alert","rule":"port-scan""#));
}

#[test]
fn a_rules_directory_replaces_the_built_in_rules() {
    let output = Command::new(env!("CARGO_BIN_EXE_luminol"))
        .arg("events")
        .arg(rules_dir().join("port_scan/fires.pcap"))
        .arg("--rules")
        .arg(rules_dir())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains(r#""kind":"alert""#)
    );

    let output = Command::new(env!("CARGO_BIN_EXE_luminol"))
        .arg("events")
        .arg(fixture("tcp_handshake_and_dns.pcap"))
        .arg("--rules")
        .arg(fixture("does_not_exist"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("error: rules: cannot read ")
    );
}
