//! What a rule reports when it fires.

use std::net::IpAddr;

use serde::{Serialize, Serializer};

use crate::timestamp::Timestamp;

/// A rule fired. Alerts follow every other event in the stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alert {
    /// The `id` of the rule file.
    pub rule: String,
    pub title: String,
    pub level: String,
    /// MITRE ATT&CK technique ids, taken from the rule's tags.
    pub attack: Vec<String>,
    /// What the alert is about: a source address, a client and server pair, or a DNS name. A DNS
    /// name is attacker-controlled text, escaped as in the event it came from.
    pub subject: String,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Evidence {
    PortScan(PortScanEvidence),
    SshConnections(SshConnectionsEvidence),
    SuspiciousDns(SuspiciousDnsEvidence),
}

/// The stretch of capture time a count was taken over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Window {
    /// Length of the sliding window, from the rule.
    pub seconds: u32,
    /// Times of the first and last events counted.
    pub start: Timestamp,
    pub end: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortScanEvidence {
    /// Distinct (host, port) pairs probed in the busiest window, counting only SYNs that got no
    /// SYN-ACK or got a RST before the connection was established.
    pub targets: u32,
    pub min_targets: u32,
    pub window: Window,
    /// Up to ten of those targets, in the order they were first probed.
    pub sample_targets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<Incomplete>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshConnectionsEvidence {
    /// Connections in the busiest window whose client opened with an `SSH-` banner.
    pub connections: u32,
    pub min_connections: u32,
    pub window: Window,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<Incomplete>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SuspiciousDnsEvidence {
    /// The side that asked: the source of a query, the destination of a response.
    pub client: IpAddr,
    /// The label that matched, escaped.
    pub label: String,
    pub label_bytes: u32,
    pub entropy: Entropy,
    pub reason: DnsReason,
    pub min_label_bytes: u32,
    pub min_entropy_label_bytes: u32,
    pub min_entropy: Entropy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsReason {
    LongLabel,
    HighEntropyLabel,
}

/// Shannon entropy in bits per byte, held in hundredths (rounded down) so that alerts can be
/// compared for equality. It is written as a number with up to two decimals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entropy(pub u32);

impl Entropy {
    #[must_use]
    pub fn from_bits(bits: f64) -> Self {
        // A float to integer cast saturates, so no value can wrap.
        Self((bits * 100.0).floor() as u32)
    }
}

impl Serialize for Entropy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(f64::from(self.0) / 100.0)
    }
}

/// Said on every alert of a rule that counts TCP flows when the flow table filled up: flows
/// that were not tracked produced no event, so a count may be too low and a rule that did not
/// fire might have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Incomplete {
    pub flow_packets_dropped: u64,
    pub note: &'static str,
}

impl Incomplete {
    pub const NOTE: &'static str = "the flow table was full, so rule results may be incomplete";

    /// `None` when no packet was dropped.
    #[must_use]
    pub fn from_dropped(flow_packets_dropped: u64) -> Option<Self> {
        (flow_packets_dropped > 0).then_some(Self {
            flow_packets_dropped,
            note: Self::NOTE,
        })
    }
}
