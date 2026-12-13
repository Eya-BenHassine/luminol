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
    Command::new(env!("CARGO_BIN_EXE_luminol"))
        .arg("summary")
        .arg(file)
        .output()
        .unwrap()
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
"
    );
    assert!(output.stderr.is_empty());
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
