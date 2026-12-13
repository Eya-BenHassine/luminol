use std::collections::{BTreeMap, HashSet};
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
use crate::link::{self, Frame};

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
}

impl Options {
    pub const DEFAULT_MAX_FLOWS: usize = 1_000_000;
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_flows: Self::DEFAULT_MAX_FLOWS,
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
    /// Distinct TCP conversations. Both directions of a conversation count as one flow.
    pub tcp_flows: u64,
    /// Distinct UDP conversations, counted the same way.
    pub udp_flows: u64,
    /// TCP and UDP packets that belonged to no tracked flow because the flow table was full.
    /// This counts packets, not flows: telling the dropped flows apart would need the very
    /// memory the cap protects. When it is not zero, the flow counts are a lower bound.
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

type Endpoint = (IpAddr, u16);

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
        flows: HashSet::new(),
        max_flows: options.max_flows,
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

    let mut summary = analyser.summary;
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

struct Analyser<S> {
    summary: PcapSummary,
    flows: HashSet<FlowKey>,
    max_flows: usize,
    next_seq: u64,
    sink: S,
}

impl<S: FnMut(&Record)> Analyser<S> {
    fn emit(&mut self, ts: Option<Timestamp>, event: Event) {
        let record = Record::new(self.next_seq, ts, event);
        self.next_seq += 1;
        (self.sink)(&record);
    }

    fn packet(&mut self, link: DataLink, iface: u32, ts: Option<Duration>, frame: &[u8]) {
        let ts = ts.and_then(Timestamp::from_unix);
        if ts.is_none() {
            self.summary.untimed_packets += 1;
        }

        if let Some((endpoints, message)) =
            self.summary
                .record(link, frame, &mut self.flows, self.max_flows, iface)
        {
            match dns::parse(endpoints, message) {
                Some(dns) => {
                    self.summary.dns_events += 1;
                    self.emit(ts, Event::Dns(dns));
                }
                None => self.summary.dns_unparsed += 1,
            }
        }
    }
}

impl PcapSummary {
    /// Counts one packet, and returns its payload when it is a UDP datagram to read as DNS.
    fn record<'a>(
        &mut self,
        link: DataLink,
        frame: &'a [u8],
        flows: &mut HashSet<FlowKey>,
        max_flows: usize,
        iface: u32,
    ) -> Option<(Endpoints, &'a [u8])> {
        self.packets += 1;

        // pcapng interfaces each have their own link type, so this is decided per packet.
        let (link, packet) = match link::decode(link, frame) {
            Frame::Sliced { link, packet } => (link, packet),
            Frame::Opaque { link } => {
                *self.protocols.entry(link).or_insert(0) += 1;
                self.unsupported += 1;
                return None;
            }
            Frame::Cut => {
                self.malformed += 1;
                return None;
            }
            Frame::UnsupportedLink => {
                self.unsupported += 1;
                return None;
            }
        };
        if packet.stop_err.is_some() {
            self.malformed += 1;
        } else if match (&packet.net, &packet.transport) {
            (None, _) => true,
            (Some(LaxNetSlice::Ipv4(_) | LaxNetSlice::Ipv6(_)), None) => true,
            (Some(_), _) => false,
        } {
            self.unsupported += 1;
        }

        let mut seen = |protocol| *self.protocols.entry(protocol).or_insert(0) += 1;

        seen(link);
        // A packet counts once per protocol, however many tags it carries.
        if packet
            .link_exts
            .iter()
            .any(|ext| matches!(ext, LaxLinkExtSlice::Vlan(_)))
        {
            seen(Protocol::Vlan);
        }
        if packet
            .link_exts
            .iter()
            .any(|ext| matches!(ext, LaxLinkExtSlice::Macsec(_)))
        {
            seen(Protocol::Macsec);
        }

        let addresses = match &packet.net {
            Some(LaxNetSlice::Ipv4(ip)) => {
                seen(Protocol::Ipv4);
                let header = ip.header();
                Some((
                    IpAddr::V4(header.source_addr()),
                    IpAddr::V4(header.destination_addr()),
                ))
            }
            Some(LaxNetSlice::Ipv6(ip)) => {
                seen(Protocol::Ipv6);
                let header = ip.header();
                Some((
                    IpAddr::V6(header.source_addr()),
                    IpAddr::V6(header.destination_addr()),
                ))
            }
            Some(LaxNetSlice::Arp(_)) => {
                seen(Protocol::Arp);
                None
            }
            None => None,
        };

        let mut dns_message = None;
        let ports = match &packet.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                seen(Protocol::Tcp);
                Some((Transport::Tcp, tcp.source_port(), tcp.destination_port()))
            }
            Some(TransportSlice::Udp(udp)) => {
                seen(Protocol::Udp);
                if udp.source_port() == DNS_PORT || udp.destination_port() == DNS_PORT {
                    dns_message = Some(udp.payload());
                }
                Some((Transport::Udp, udp.source_port(), udp.destination_port()))
            }
            Some(TransportSlice::Icmpv4(_)) => {
                seen(Protocol::Icmpv4);
                None
            }
            Some(TransportSlice::Icmpv6(_)) => {
                seen(Protocol::Icmpv6);
                None
            }
            Some(TransportSlice::Igmp(_)) => {
                seen(Protocol::Igmp);
                None
            }
            None => None,
        };

        let (Some((source, destination)), Some((transport, source_port, destination_port))) =
            (addresses, ports)
        else {
            return None;
        };
        {
            let key = FlowKey::new(
                transport,
                (source, source_port),
                (destination, destination_port),
            );
            if flows.contains(&key) {
                // Already tracked.
            } else if flows.len() < max_flows {
                flows.insert(key);
                match transport {
                    Transport::Tcp => self.tcp_flows += 1,
                    Transport::Udp => self.udp_flows += 1,
                }
            } else {
                self.flow_packets_dropped += 1;
            }
        }

        // A DNS message is read on its own, so it is reported even when the flow table is full.
        dns_message.map(|message| {
            (
                Endpoints {
                    iface,
                    src: source,
                    sport: source_port,
                    dst: destination,
                    dport: destination_port,
                },
                message,
            )
        })
    }
}

impl fmt::Display for PcapSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "packets:     {}", self.packets)?;
        writeln!(f, "malformed:   {}", self.malformed)?;
        writeln!(f, "unsupported: {}", self.unsupported)?;
        writeln!(f, "protocols:")?;
        for (protocol, count) in &self.protocols {
            writeln!(f, "  {protocol:<9}{count}")?;
        }
        writeln!(f, "flows:")?;
        writeln!(f, "  {:<9}{}", Protocol::Tcp, self.tcp_flows)?;
        writeln!(f, "  {:<9}{}", Protocol::Udp, self.udp_flows)?;
        if self.flow_packets_dropped > 0 {
            writeln!(
                f,
                "flow table full: {} packets belonged to flows that were not tracked; \
                 flow counts are a lower bound",
                self.flow_packets_dropped
            )?;
        }
        if self.blocks_skipped > 0 {
            writeln!(f, "blocks skipped: {}", self.blocks_skipped)?;
        }
        Ok(())
    }
}
