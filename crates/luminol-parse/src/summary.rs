use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::IpAddr;
use std::path::Path;

use etherparse::{LaxLinkExtSlice, LaxNetSlice, LaxSlicedPacket, TransportSlice};
use pcap_file::DataLink;

use crate::capture::{End, Item, read_capture};
use crate::error::ParseError;

/// A protocol header that was decoded in at least one packet.
///
/// Only headers that were actually parsed are reported. Nothing is inferred from port numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Ethernet,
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

/// Counts taken over one capture file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcapSummary {
    /// Packet records read from the file.
    pub packets: u64,
    /// Packets whose bytes do not parse: a header is cut short or carries an invalid value.
    /// Headers decoded before the error still count in `protocols`.
    pub malformed: u64,
    /// Well-formed packets carrying something luminol does not decode yet: an unknown EtherType,
    /// an IP protocol other than TCP, UDP, ICMP or IGMP, an IP fragment, or a pcapng interface
    /// whose link type is not Ethernet. A packet is never both malformed and unsupported.
    pub unsupported: u64,
    /// Number of packets in which each protocol header was decoded.
    pub protocols: BTreeMap<Protocol, u64>,
    /// Distinct TCP conversations. Both directions of a conversation count as one flow.
    pub tcp_flows: u64,
    /// Distinct UDP conversations, counted the same way.
    pub udp_flows: u64,
    /// Well-framed pcapng blocks that carry no packet luminol reads: name resolution, interface
    /// statistics, custom blocks and block types it does not know.
    pub blocks_skipped: u64,
    /// The file ended inside a record or block, or held one that breaks the file format. The
    /// counts cover what came before that point only.
    pub truncated: bool,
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
/// with a link type other than Ethernet, or if reading fails. Malformed packets and a truncated
/// file are reported in the summary instead.
pub fn summarise<R: Read>(reader: R) -> Result<PcapSummary, ParseError> {
    let mut summary = PcapSummary::default();
    let mut flows = HashSet::new();

    let end = read_capture(reader, |item| match item {
        Item::Packet { link, data } => summary.record(link, data, &mut flows),
        Item::MalformedPacket => {
            summary.packets += 1;
            summary.malformed += 1;
        }
        Item::SkippedBlock => summary.blocks_skipped += 1,
    })?;
    summary.truncated = matches!(end, End::Truncated);

    Ok(summary)
}

/// Opens `path` and summarises it with [`summarise`].
///
/// # Errors
///
/// Returns an error if the file cannot be opened, or for any reason [`summarise`] would.
pub fn summarise_file(path: &Path) -> Result<PcapSummary, ParseError> {
    summarise(BufReader::new(File::open(path)?))
}

impl PcapSummary {
    fn record(&mut self, link: DataLink, frame: &[u8], flows: &mut HashSet<FlowKey>) {
        self.packets += 1;

        // pcapng interfaces each have their own link type, so this is decided per packet.
        if link != DataLink::ETHERNET {
            self.unsupported += 1;
            return;
        }

        let Ok(packet) = LaxSlicedPacket::from_ethernet(frame) else {
            self.malformed += 1;
            return;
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

        seen(Protocol::Ethernet);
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

        let ports = match &packet.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                seen(Protocol::Tcp);
                Some((Transport::Tcp, tcp.source_port(), tcp.destination_port()))
            }
            Some(TransportSlice::Udp(udp)) => {
                seen(Protocol::Udp);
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

        if let (Some((source, destination)), Some((transport, source_port, destination_port))) =
            (addresses, ports)
        {
            let key = FlowKey::new(
                transport,
                (source, source_port),
                (destination, destination_port),
            );
            if flows.insert(key) {
                match transport {
                    Transport::Tcp => self.tcp_flows += 1,
                    Transport::Udp => self.udp_flows += 1,
                }
            }
        }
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
        if self.blocks_skipped > 0 {
            writeln!(f, "blocks skipped: {}", self.blocks_skipped)?;
        }
        Ok(())
    }
}
