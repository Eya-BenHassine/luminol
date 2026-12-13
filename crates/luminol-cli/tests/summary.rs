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

fn luminol_summary(file: &PathBuf) -> Output {
    luminol_summary_with(file, &[])
}

fn luminol_summary_with(file: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_luminol"))
        .arg("summary")
        .arg(file)
        .args(args)
        .output()
        .unwrap()
}

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

/// The lines of the output that follow the counts.
fn notes(output: &Output) -> Vec<String> {
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let start = stdout.find("  unknown").unwrap();
    stdout[start..].lines().skip(1).map(str::to_owned).collect()
}

#[test]
fn summary_prints_counts_for_a_capture() {
    let output = luminol_summary(&fixture("tcp_handshake_and_dns.pcap"));

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "\
packets:     5
malformed:   0
unsupported: 0
protocols:
  Ethernet 5
  IPv4     5
  TCP      3
  UDP      2
flows:
  TCP      1
  UDP      1
events:
  dns              2
  tcp_flow         1
  tls_client_hello 0
  tls_server_hello 0
  tls_incomplete   0
alerts:
  port-scan        0
  ssh-connections  0
  suspicious-dns   0
pq readiness, servers by category:
  pq_hybrid                 0
  pq_only                   0
  pq_hybrid_draft           0
  classical_server_declined 0
  classical_client_no_pq    0
  unknown                   0
"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn summary_counts_alerts_per_rule_and_servers_per_category() {
    let output = luminol_summary(&rules_dir().join("suspicious_dns/fires.pcap"));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("  suspicious-dns   2\n"), "{stdout}");

    let output = luminol_summary(&rules_dir().join("pq_readiness/servers.pcap"));
    let stdout = String::from_utf8(output.stdout).unwrap();
    for category in [
        "pq_hybrid",
        "pq_only",
        "pq_hybrid_draft",
        "classical_server_declined",
        "classical_client_no_pq",
        "unknown",
    ] {
        assert!(
            stdout.contains(&format!("  {category:<26}1\n")),
            "{category}: {stdout}"
        );
    }
}

#[test]
fn summary_says_what_was_left_out() {
    let output = luminol_summary(&fixture("multi_iface.pcapng"));
    assert_eq!(
        notes(&output),
        [
            "untimed packets: 1 have no capture time; their events are left out of time-window rules",
            "blocks skipped: 1",
        ]
    );

    let output = luminol_summary_with(
        &rules_dir().join("port_scan/fires.pcap"),
        &["--max-flows", "10"],
    );
    assert_eq!(
        notes(&output),
        [
            "flow table full: 60 packets belonged to flows that were not tracked; flow counts are a lower bound",
            "rule results may be incomplete: the flow table was full",
        ]
    );
}

#[test]
fn summary_fails_with_a_message_when_the_file_is_missing() {
    let output = luminol_summary(&fixture("does_not_exist.pcap"));

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("error: ")
    );
}
