//! The built-in detectors. Each one takes events as they are emitted and reports its findings
//! once the capture has been read, since flows are only emitted when the capture ends.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use luminol_core::{
    DnsReason, Entropy, Event, Evidence, Incomplete, PortScanEvidence, Record,
    SshConnectionsEvidence, SuspiciousDnsEvidence, TcpFlow, Timestamp, Window, unescape,
};

use crate::rule::{PortScanParameters, SshConnectionsParameters, SuspiciousDnsParameters};
use crate::window::{Busiest, busiest};

/// Targets listed in a port scan alert, to keep the alert one short line.
pub const MAX_SAMPLE_TARGETS: usize = 10;

/// Distinct DNS names remembered to report each one once. Past this many, a name may be
/// reported again; the number of DNS alerts still never exceeds the number of DNS events.
pub const MAX_REMEMBERED_NAMES: usize = 65_536;

/// What a detector made of one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seen {
    Ignored,
    Taken,
    /// The event matters to a rule that counts inside a time window, but it has no time.
    Untimed,
}

pub(crate) struct Finding {
    pub ts: Option<Timestamp>,
    pub subject: String,
    pub evidence: Evidence,
}

/// Context known only once the whole capture has been read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Coverage {
    /// From the parser's summary: packets of flows the full flow table did not track.
    pub flow_packets_dropped: u64,
}

fn window(seconds: u32, best: Busiest) -> Window {
    Window {
        seconds,
        start: best.start,
        end: best.end,
    }
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// SYNs from one source that never became connections, to many (host, port) pairs.
pub(crate) struct PortScan {
    parameters: PortScanParameters,
    probes: Vec<(IpAddr, Timestamp, SocketAddr)>,
}

impl PortScan {
    pub(crate) fn new(parameters: PortScanParameters) -> Self {
        Self {
            parameters,
            probes: Vec::new(),
        }
    }

    /// A SYN counts when it got no SYN-ACK, or got a RST before the connection was
    /// established. An established connection that is later reset, as browsers do, does not.
    fn is_probe(flow: &TcpFlow) -> bool {
        flow.syn && !flow.established && (!flow.syn_ack || flow.rst)
    }

    pub(crate) fn observe(&mut self, record: &Record) -> Seen {
        let Event::TcpFlow(flow) = &record.event else {
            return Seen::Ignored;
        };
        if !Self::is_probe(flow) {
            return Seen::Ignored;
        }
        let Some(ts) = record.ts else {
            return Seen::Untimed;
        };
        let target = SocketAddr::new(flow.endpoints.dst, flow.endpoints.dport);
        self.probes.push((flow.endpoints.src, ts, target));
        Seen::Taken
    }

    pub(crate) fn finish(mut self, coverage: Coverage) -> Vec<Finding> {
        self.probes.sort();
        let span = Duration::from_secs(u64::from(self.parameters.window_seconds));
        let mut findings = Vec::new();
        for probes in self.probes.chunk_by(|a, b| a.0 == b.0) {
            let Some(&(source, _, _)) = probes.first() else {
                continue;
            };
            let events: Vec<(Timestamp, SocketAddr)> = probes
                .iter()
                .map(|&(_, time, target)| (time, target))
                .collect();
            let Some(best) = busiest(&events, span) else {
                continue;
            };
            if count(best.distinct) < self.parameters.min_targets {
                continue;
            }
            let window = window(self.parameters.window_seconds, best);
            let mut sample = Vec::new();
            for &(_, target) in events.get(best.first..=best.last).unwrap_or_default() {
                if sample.len() == MAX_SAMPLE_TARGETS {
                    break;
                }
                if !sample.contains(&target) {
                    sample.push(target);
                }
            }
            findings.push(Finding {
                ts: Some(window.end),
                subject: source.to_string(),
                evidence: Evidence::PortScan(PortScanEvidence {
                    targets: count(best.distinct),
                    min_targets: self.parameters.min_targets,
                    window,
                    sample_targets: sample.iter().map(ToString::to_string).collect(),
                    incomplete: Incomplete::from_dropped(coverage.flow_packets_dropped),
                }),
            });
        }
        findings
    }
}

/// Connections from one client to one server that opened with an SSH banner.
pub(crate) struct SshConnections {
    parameters: SshConnectionsParameters,
    connections: Vec<(IpAddr, SocketAddr, Timestamp)>,
}

impl SshConnections {
    pub(crate) fn new(parameters: SshConnectionsParameters) -> Self {
        Self {
            parameters,
            connections: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, record: &Record) -> Seen {
        let Event::TcpFlow(flow) = &record.event else {
            return Seen::Ignored;
        };
        if flow.ssh_banner.is_none() {
            return Seen::Ignored;
        }
        let Some(ts) = record.ts else {
            return Seen::Untimed;
        };
        let server = SocketAddr::new(flow.endpoints.dst, flow.endpoints.dport);
        self.connections.push((flow.endpoints.src, server, ts));
        Seen::Taken
    }

    pub(crate) fn finish(mut self, coverage: Coverage) -> Vec<Finding> {
        self.connections.sort();
        let span = Duration::from_secs(u64::from(self.parameters.window_seconds));
        let mut findings = Vec::new();
        for connections in self.connections.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
            let Some(&(client, server, _)) = connections.first() else {
                continue;
            };
            // Every connection is its own value: they are counted, not deduplicated.
            let events: Vec<(Timestamp, usize)> = connections
                .iter()
                .enumerate()
                .map(|(index, &(_, _, time))| (time, index))
                .collect();
            let Some(best) = busiest(&events, span) else {
                continue;
            };
            if count(best.distinct) < self.parameters.min_connections {
                continue;
            }
            let window = window(self.parameters.window_seconds, best);
            findings.push(Finding {
                ts: Some(window.end),
                subject: format!("{client} -> {server}"),
                evidence: Evidence::SshConnections(SshConnectionsEvidence {
                    connections: count(best.distinct),
                    min_connections: self.parameters.min_connections,
                    window,
                    incomplete: Incomplete::from_dropped(coverage.flow_packets_dropped),
                }),
            });
        }
        findings
    }
}

/// DNS questions with a long label, or a long enough label that looks random.
pub(crate) struct SuspiciousDns {
    parameters: SuspiciousDnsParameters,
    reported: HashSet<String>,
    findings: Vec<Finding>,
}

impl SuspiciousDns {
    pub(crate) fn new(parameters: SuspiciousDnsParameters) -> Self {
        Self {
            parameters,
            reported: HashSet::new(),
            findings: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, record: &Record) -> Seen {
        let Event::Dns(dns) = &record.event else {
            return Seen::Ignored;
        };
        let client = if dns.response {
            dns.endpoints.dst
        } else {
            dns.endpoints.src
        };
        for question in &dns.questions {
            if self.reported.contains(&question.name) {
                continue;
            }
            let Some(evidence) = self.check(&question.name, client) else {
                continue;
            };
            if self.reported.len() < MAX_REMEMBERED_NAMES {
                self.reported.insert(question.name.clone());
            }
            self.findings.push(Finding {
                ts: record.ts,
                subject: question.name.clone(),
                evidence: Evidence::SuspiciousDns(evidence),
            });
        }
        Seen::Taken
    }

    /// The first label of `name` that matches. Labels are separated by plain dots: a dot inside
    /// a label was escaped when the name was written.
    fn check(&self, name: &str, client: IpAddr) -> Option<SuspiciousDnsEvidence> {
        let parameters = &self.parameters;
        name.split('.').find_map(|label| {
            let bytes = unescape(label);
            let length = count(bytes.len());
            let entropy = entropy(&bytes);
            let reason = if length >= parameters.min_label_bytes {
                DnsReason::LongLabel
            } else if length >= parameters.min_entropy_label_bytes
                && entropy >= parameters.min_entropy
            {
                DnsReason::HighEntropyLabel
            } else {
                return None;
            };
            Some(SuspiciousDnsEvidence {
                client,
                label: label.to_owned(),
                label_bytes: length,
                entropy: Entropy::from_bits(entropy),
                reason,
                min_label_bytes: parameters.min_label_bytes,
                min_entropy_label_bytes: parameters.min_entropy_label_bytes,
                min_entropy: Entropy::from_bits(parameters.min_entropy),
            })
        })
    }

    pub(crate) fn finish(self) -> Vec<Finding> {
        self.findings
    }
}

/// Shannon entropy of the bytes, in bits per byte.
pub(crate) fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0_u32; 256];
    for &byte in bytes {
        if let Some(count) = counts.get_mut(usize::from(byte)) {
            *count += 1;
        }
    }
    let total = f64::from(count(bytes.len()));
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let share = f64::from(count) / total;
            -share * share.log2()
        })
        .sum()
}
