use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use etherparse::{LaxLinkExtSlice, LaxNetSlice, TransportSlice};
use luminol_core::{Endpoints, Event, Record, Timestamp};
use pcap_file::DataLink;

use crate::capture::{End, Item, OversizedRecord, read_capture};
use crate::dns;
use crate::error::ParseError;
use crate::flow::{Endpoint, Segment, TcpState};
use crate::link::{self, Frame};
use crate::tls::{self, Budget};

/// A protocol header that was decoded in at least one packet.
///
/// Only headers that were actually parsed are reported. Nothing is inferred from port numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Ethernet,
    /// Linux cooked capture, version 1.
    Sll,
    /// Linux cooked capture, version 2.
    Sll2,
    Vlan,
    Macsec,
    Arp,
    Ipv4,
    Ipv6,
    Icmpv4,
    Icmpv6,
    Igmp,
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Ethernet => "Ethernet",
            Self::Sll => "SLL",
            Self::Sll2 => "SLL2",
            Self::Vlan => "VLAN",
            Self::Macsec => "MACsec",
            Self::Arp => "ARP",
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
            Self::Icmpv4 => "ICMPv4",
            Self::Icmpv6 => "ICMPv6",
            Self::Igmp => "IGMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

/// Limits applied while reading a capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Most TCP and UDP flows tracked at once. Each tracked flow costs memory for the whole
    /// run, so this bounds what a capture made of many tiny flows can make luminol allocate.
    pub max_flows: usize,
    /// Most bytes held at once, over all flows, to put TCP segments back in order and collect
    /// TLS hellos. One flow can hold about 64 KiB, so without this a capture of many unfinished
    /// handshakes could claim that much for each tracked flow.
    pub max_reassembly_bytes: usize,
}

impl Options {
    pub const DEFAULT_MAX_FLOWS: usize = 1_000_000;
    pub const DEFAULT_MAX_REASSEMBLY_BYTES: usize = 64 * 1024 * 1024;
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_flows: Self::DEFAULT_MAX_FLOWS,
            max_reassembly_bytes: Self::DEFAULT_MAX_REASSEMBLY_BYTES,
        }
    }
}

/// Counts taken over one capture file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcapSummary {
    /// Packet records read from the file.
    pub packets: u64,
    /// Packets whose bytes do not parse: a header is cut short or carries an invalid value.
    /// Headers decoded before the error still count in `protocols`.
    pub malformed: u64,
    /// Well-formed packets carrying something luminol does not decode yet: an unknown EtherType,
    /// an IP protocol other than TCP, UDP, ICMP or IGMP, an IP fragment, a cooked capture payload that is not
    /// a network packet, or a pcapng interface whose link type luminol does not read. A packet is never both malformed and unsupported.
    pub unsupported: u64,
    /// Number of packets in which each protocol header was decoded.
    pub protocols: BTreeMap<Protocol, u64>,
    /// Distinct TCP conversations. Both directions of a conversation count as one flow, and
    /// each is reported as one `tcp_flow` event.
    pub tcp_flows: u64,
    /// Distinct UDP conversations, counted the same way.
    pub udp_flows: u64,
    /// TCP and UDP packets that belonged to no tracked flow because the flow table was full.
    /// This counts packets, not flows: telling the dropped flows apart would need the very
    /// memory the cap protects. When it is not zero, the flow counts are a lower bound and the
    /// TCP flows that were not tracked produce no event.
    pub flow_packets_dropped: u64,
    /// Packets with no usable capture time: pcapng simple packet blocks, which carry none, and
    /// times past the year 9999. Their events have a null `ts` and are left out of every rule
    /// that counts inside a time window.
    pub untimed_packets: u64,
    /// DNS messages reported as events.
    pub dns_events: u64,
    /// UDP payloads to or from port 53 that do not parse as a DNS message. They are counted
    /// here and produce no event.
    pub dns_unparsed: u64,
    /// TLS ClientHello messages reported as events.
    pub tls_client_hello_events: u64,
    /// TLS ServerHello messages reported as events, HelloRetryRequests included.
    pub tls_server_hello_events: u64,
    /// TLS hellos that started and could not be read in full. Each is reported as a
    /// `tls_incomplete` event with its reason.
    pub tls_incomplete_events: u64,
    /// Segments of untracked TCP flows (see `flow_packets_dropped`) whose payload starts a TLS
    /// hello. They produce no event: a retransmission or a flood of them would multiply the
    /// output, while a count stays one line.
    pub tls_hello_segments_untracked: u64,
    /// Well-framed pcapng blocks that carry no packet luminol reads: name resolution, interface
    /// statistics, custom blocks and block types it does not know.
    pub blocks_skipped: u64,
    /// The file ended inside a record or block, or held one that breaks the file format. The
    /// counts cover what came before that point only.
    pub truncated: bool,
    /// A record or block claimed a length larger than luminol reads. Reading stopped there and
    /// the counts cover what came before it only.
    pub oversized: Option<OversizedRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    transport: Transport,
    low: Endpoint,
    high: Endpoint,
}

impl FlowKey {
    /// Orders the endpoints so that both directions of a conversation give the same key.
    fn new(transport: Transport, a: Endpoint, b: Endpoint) -> Self {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        Self {
            transport,
            low,
            high,
        }
    }
}

/// Reads a capture, classic pcap or pcapng, and counts its packets, protocols and flows.
///
/// # Errors
///
/// Returns an error if the stream is neither a pcap nor a pcapng file, if it is a classic pcap
/// with a link type luminol does not read, or if reading fails. Malformed packets and a truncated
/// file are reported in the summary instead.
pub fn summarise<R: Read>(reader: R) -> Result<PcapSummary, ParseError> {
    summarise_with(reader, &Options::default())
}

/// Same as [`summarise`], with explicit limits.
///
/// # Errors
///
/// See [`summarise`].
pub fn summarise_with<R: Read>(reader: R, options: &Options) -> Result<PcapSummary, ParseError> {
    analyse(reader, options, |_| {})
}

/// Opens `path` and summarises it with [`summarise`].
///
/// # Errors
///
/// Returns an error if the file cannot be opened, or for any reason [`summarise`] would.
pub fn summarise_file(path: &Path, options: &Options) -> Result<PcapSummary, ParseError> {
    summarise_with(BufReader::new(File::open(path)?), options)
}

/// Reads a capture like [`summarise_with`] and also hands every event found in it to `sink`,
/// in order of sequence number.
///
/// # Errors
///
/// See [`summarise`].
pub fn analyse<R: Read>(
    reader: R,
    options: &Options,
    sink: impl FnMut(&Record),
) -> Result<PcapSummary, ParseError> {
    let mut analyser = Analyser {
        summary: PcapSummary::default(),
        flows: HashMap::new(),
        max_flows: options.max_flows,
        budget: Budget::new(options.max_reassembly_bytes),
        found: Vec::new(),
        next_seq: 0,
        sink,
    };

    let end = read_capture(reader, |item| match item {
        Item::Packet {
            link,
            iface,
            ts,
            data,
        } => analyser.packet(link, iface, ts, data),
        Item::MalformedPacket => {
            analyser.summary.packets += 1;
            analyser.summary.malformed += 1;
        }
        Item::SkippedBlock => analyser.summary.blocks_skipped += 1,
    })?;

    let mut summary = analyser.finish();
    match end {
        End::Complete => {}
        End::Truncated => summary.truncated = true,
        End::Oversized(record) => summary.oversized = Some(record),
    }
    Ok(summary)
}

/// Opens `path` and analyses it with [`analyse`].
///
/// # Errors
///
/// Returns an error if the file cannot be opened, or for any reason [`summarise`] would.
pub fn analyse_file(
    path: &Path,
    options: &Options,
    sink: impl FnMut(&Record),
) -> Result<PcapSummary, ParseError> {
    analyse(BufReader::new(File::open(path)?), options, sink)
}

/// The port DNS servers listen on. A UDP payload is read as DNS only when one end uses it;
/// multicast DNS and LLMNR, on other ports, are not read.
const DNS_PORT: u16 = 53;

enum FlowState {
    Udp,
    Tcp(TcpState),
}

struct Analyser<S> {
    summary: PcapSummary,
    flows: HashMap<FlowKey, FlowState>,
    max_flows: usize,
    budget: Budget,
    /// TLS events completed by the segment being read, kept to reuse the allocation.
    found: Vec<Event>,
    next_seq: u64,
    sink: S,
}

impl<S: FnMut(&Record)> Analyser<S> {
    fn emit(&mut self, ts: Option<Timestamp>, event: Event) {
        match &event {
            Event::Dns(_) => self.summary.dns_events += 1,
            Event::TlsClientHello(_) => self.summary.tls_client_hello_events += 1,
            Event::TlsServerHello(_) => self.summary.tls_server_hello_events += 1,
            Event::TlsIncomplete(_) => self.summary.tls_incomplete_events += 1,
            // Counted as `tcp_flows` when the flow was opened. Alerts come from the rules,
            // never from the parser.
            Event::TcpFlow(_) | Event::Alert(_) | Event::PqReadiness(_) => {}
        }
        let record = Record::new(self.next_seq, ts, event);
        self.next_seq += 1;
        (self.sink)(&record);
    }

    fn packet(&mut self, link: DataLink, iface: u32, ts: Option<Duration>, frame: &[u8]) {
        let summary = &mut self.summary;
        summary.packets += 1;
        let ts = ts.and_then(Timestamp::from_unix);
        if ts.is_none() {
            summary.untimed_packets += 1;
        }

        // pcapng interfaces each have their own link type, so this is decided per packet.
        let (link, packet) = match link::decode(link, frame) {
            Frame::Sliced { link, packet } => (link, packet),
            Frame::Opaque { link } => {
                summary.seen(link);
                summary.unsupported += 1;
                return;
            }
            Frame::Cut => {
                summary.malformed += 1;
                return;
            }
            Frame::UnsupportedLink => {
                summary.unsupported += 1;
                return;
            }
        };
        if packet.stop_err.is_some() {
            summary.malformed += 1;
        } else if match (&packet.net, &packet.transport) {
            (None, _) => true,
            (Some(LaxNetSlice::Ipv4(_) | LaxNetSlice::Ipv6(_)), None) => true,
            (Some(_), _) => false,
        } {
            summary.unsupported += 1;
        }

        summary.seen(link);
        // A packet counts once per protocol, however many tags it carries.
        if packet
            .link_exts
            .iter()
            .any(|ext| matches!(ext, LaxLinkExtSlice::Vlan(_)))
        {
            summary.seen(Protocol::Vlan);
        }
        if packet
            .link_exts
            .iter()
            .any(|ext| matches!(ext, LaxLinkExtSlice::Macsec(_)))
        {
            summary.seen(Protocol::Macsec);
        }

        let addresses = match &packet.net {
            Some(LaxNetSlice::Ipv4(ip)) => {
                summary.seen(Protocol::Ipv4);
                let header = ip.header();
                Some((
                    IpAddr::V4(header.source_addr()),
                    IpAddr::V4(header.destination_addr()),
                ))
            }
            Some(LaxNetSlice::Ipv6(ip)) => {
                summary.seen(Protocol::Ipv6);
                let header = ip.header();
                Some((
                    IpAddr::V6(header.source_addr()),
                    IpAddr::V6(header.destination_addr()),
                ))
            }
            Some(LaxNetSlice::Arp(_)) => {
                summary.seen(Protocol::Arp);
                None
            }
            None => None,
        };

        match &packet.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                summary.seen(Protocol::Tcp);
                if let Some((source, destination)) = addresses {
                    self.tcp(
                        iface,
                        ts,
                        &Segment {
                            from: (source, tcp.source_port()),
                            to: (destination, tcp.destination_port()),
                            sequence: tcp.sequence_number(),
                            syn: tcp.syn(),
                            ack: tcp.ack(),
                            fin: tcp.fin(),
                            rst: tcp.rst(),
                            payload: tcp.payload(),
                        },
                    );
                }
            }
            Some(TransportSlice::Udp(udp)) => {
                summary.seen(Protocol::Udp);
                if let Some((source, destination)) = addresses {
                    self.udp(
                        iface,
                        ts,
                        (source, udp.source_port()),
                        (destination, udp.destination_port()),
                        udp.payload(),
                    );
                }
            }
            Some(TransportSlice::Icmpv4(_)) => summary.seen(Protocol::Icmpv4),
            Some(TransportSlice::Icmpv6(_)) => summary.seen(Protocol::Icmpv6),
            Some(TransportSlice::Igmp(_)) => summary.seen(Protocol::Igmp),
            None => {}
        }
    }

    fn tcp(&mut self, iface: u32, ts: Option<Timestamp>, segment: &Segment<'_>) {
        let tracked = self.flows.len();
        match self
            .flows
            .entry(FlowKey::new(Transport::Tcp, segment.from, segment.to))
        {
            Entry::Occupied(mut entry) => {
                if let FlowState::Tcp(state) = entry.get_mut() {
                    state.update(ts, segment, &mut self.budget, &mut self.found);
                }
            }
            Entry::Vacant(entry) if tracked < self.max_flows => {
                let order = self.summary.packets;
                entry.insert(FlowState::Tcp(TcpState::open(
                    order,
                    iface,
                    ts,
                    segment,
                    &mut self.budget,
                    &mut self.found,
                )));
                self.summary.tcp_flows += 1;
            }
            Entry::Vacant(_) => {
                self.summary.flow_packets_dropped += 1;
                if tls::starts_hello(segment.payload) {
                    self.summary.tls_hello_segments_untracked += 1;
                }
            }
        }

        let mut found = std::mem::take(&mut self.found);
        for event in found.drain(..) {
            self.emit(ts, event);
        }
        self.found = found;
    }

    fn udp(
        &mut self,
        iface: u32,
        ts: Option<Timestamp>,
        from: Endpoint,
        to: Endpoint,
        payload: &[u8],
    ) {
        let tracked = self.flows.len();
        match self.flows.entry(FlowKey::new(Transport::Udp, from, to)) {
            Entry::Occupied(_) => {}
            Entry::Vacant(entry) if tracked < self.max_flows => {
                entry.insert(FlowState::Udp);
                self.summary.udp_flows += 1;
            }
            Entry::Vacant(_) => self.summary.flow_packets_dropped += 1,
        }

        // A DNS message is read on its own, so it is reported even when the flow table is full.
        if from.1 == DNS_PORT || to.1 == DNS_PORT {
            let endpoints = Endpoints {
                iface,
                src: from.0,
                sport: from.1,
                dst: to.0,
                dport: to.1,
            };
            match dns::parse(endpoints, payload) {
                Some(dns) => self.emit(ts, Event::Dns(dns)),
                None => self.summary.dns_unparsed += 1,
            }
        }
    }

    /// Reports every TCP flow, in the order their first packets were read, each preceded by
    /// the hellos it left unfinished.
    fn finish(mut self) -> PcapSummary {
        let mut flows: Vec<TcpState> = std::mem::take(&mut self.flows)
            .into_values()
            .filter_map(|state| match state {
                FlowState::Tcp(state) => Some(state),
                FlowState::Udp => None,
            })
            .collect();
        flows.sort_by_key(TcpState::order);
        let mut events = Vec::new();
        for state in flows {
            state.finish(&mut events);
            for (ts, event) in events.drain(..) {
                self.emit(ts, event);
            }
        }
        self.summary
    }
}

impl PcapSummary {
    fn seen(&mut self, protocol: Protocol) {
        *self.protocols.entry(protocol).or_insert(0) += 1;
    }
}

impl PcapSummary {
    /// The counts part of the report: packets, protocols, flows and events.
    #[must_use]
    pub fn counts(&self) -> impl fmt::Display + '_ {
        Counts(self)
    }

    /// The notes part of the report: one line for each thing that was left out or not read,
    /// and nothing when everything was read.
    #[must_use]
    pub fn notes(&self) -> impl fmt::Display + '_ {
        Notes(self)
    }
}

struct Counts<'a>(&'a PcapSummary);

impl fmt::Display for Counts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = self.0;
        writeln!(f, "packets:     {}", summary.packets)?;
        writeln!(f, "malformed:   {}", summary.malformed)?;
        writeln!(f, "unsupported: {}", summary.unsupported)?;
        writeln!(f, "protocols:")?;
        for (protocol, count) in &summary.protocols {
            writeln!(f, "  {protocol:<9}{count}")?;
        }
        writeln!(f, "flows:")?;
        writeln!(f, "  {:<9}{}", Protocol::Tcp, summary.tcp_flows)?;
        writeln!(f, "  {:<9}{}", Protocol::Udp, summary.udp_flows)?;
        writeln!(f, "events:")?;
        for (kind, count) in [
            ("dns", summary.dns_events),
            ("tcp_flow", summary.tcp_flows),
            ("tls_client_hello", summary.tls_client_hello_events),
            ("tls_server_hello", summary.tls_server_hello_events),
            ("tls_incomplete", summary.tls_incomplete_events),
        ] {
            writeln!(f, "  {kind:<17}{count}")?;
        }
        Ok(())
    }
}

struct Notes<'a>(&'a PcapSummary);

impl fmt::Display for Notes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = self.0;
        if summary.flow_packets_dropped > 0 {
            writeln!(
                f,
                "flow table full: {} packets belonged to flows that were not tracked; \
                 flow counts are a lower bound",
                summary.flow_packets_dropped
            )?;
        }
        if summary.tls_hello_segments_untracked > 0 {
            writeln!(
                f,
                "tls hellos not read: {} segments started a hello in a flow that was not tracked",
                summary.tls_hello_segments_untracked
            )?;
        }
        if summary.untimed_packets > 0 {
            writeln!(
                f,
                "untimed packets: {} have no capture time; their events are left out of \
                 time-window rules",
                summary.untimed_packets
            )?;
        }
        if summary.dns_unparsed > 0 {
            writeln!(
                f,
                "dns not parsed: {} payloads on port 53 are not DNS messages",
                summary.dns_unparsed
            )?;
        }
        if summary.blocks_skipped > 0 {
            writeln!(f, "blocks skipped: {}", summary.blocks_skipped)?;
        }
        Ok(())
    }
}

impl fmt::Display for PcapSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.counts(), self.notes())
    }
}
