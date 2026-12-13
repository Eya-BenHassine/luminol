//! The events luminol writes, one JSON object per line.
//!
//! Every string that comes from a packet has been through [`crate::escape`], so it is printable
//! ASCII. It is still attacker-controlled text: readers must treat it as data.

use std::io::{self, Write};
use std::net::IpAddr;

use serde::Serialize;

use crate::groups::Group;
use crate::timestamp::Timestamp;

/// Bumped whenever a field changes meaning or disappears, so that a reader can refuse lines it
/// does not understand.
pub const SCHEMA_VERSION: u32 = 1;

/// One line of the event stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Record {
    pub v: u32,
    /// Position in the stream, from zero and without gaps, in the order events were emitted.
    /// That order is not time order: a flow is reported when it ends, stamped with its start.
    pub seq: u64,
    /// When the packet that the event describes was captured. `None` when the capture gives no
    /// usable time, as pcapng simple packet blocks do; such events are never used by rules that
    /// count inside a time window.
    pub ts: Option<Timestamp>,
    #[serde(flatten)]
    pub event: Event,
}

impl Record {
    #[must_use]
    pub fn new(seq: u64, ts: Option<Timestamp>, event: Event) -> Self {
        Self {
            v: SCHEMA_VERSION,
            seq,
            ts,
            event,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    Dns(Dns),
    TlsClientHello(TlsClientHello),
    TlsServerHello(TlsServerHello),
    TlsIncomplete(TlsIncomplete),
    TcpFlow(TcpFlow),
}

/// Who sent what to whom. `src` is the sender of the packet or stream the event describes; for
/// a flow it is the side that opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Endpoints {
    /// Capture interface: the pcapng interface id, or zero for a classic pcap file.
    pub iface: u32,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
}

/// A DNS message carried over UDP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dns {
    #[serde(flatten)]
    pub endpoints: Endpoints,
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub rcode: u8,
    /// Entries the header announces in the question and answer sections. `questions` and
    /// `answers` hold fewer when luminol's limit on entries per message cut them, and
    /// `answers` also when the capture holds only the start of the message.
    pub qdcount: u16,
    pub ancount: u16,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsQuestion {
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// See [`dns_type_name`].
    pub qtype: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsAnswer {
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// See [`dns_type_name`].
    pub rtype: String,
    pub ttl: u32,
    /// The record data when it is an address or a name, otherwise `None`.
    pub data: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub data_truncated: bool,
}

/// What a TLS client offers. All of it travels in clear text, TLS 1.3 included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsClientHello {
    #[serde(flatten)]
    pub endpoints: Endpoints,
    /// See [`tls_version_name`].
    pub legacy_version: String,
    /// The `supported_versions` extension, empty when the client did not send it.
    pub supported_versions: Vec<String>,
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub sni_truncated: bool,
    /// The `supported_groups` extension, in the client's order of preference.
    pub supported_groups: Vec<Group>,
    /// Groups the client sent a key share for.
    pub key_share_groups: Vec<Group>,
    /// One of the three lists above was longer than luminol reports and holds only its start.
    #[serde(skip_serializing_if = "is_false")]
    pub lists_truncated: bool,
    /// TCP segments the hello was spread over.
    pub segments: u32,
}

/// What a TLS server chose. `src` is the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsServerHello {
    #[serde(flatten)]
    pub endpoints: Endpoints,
    /// The version from `supported_versions` when present, otherwise the legacy field.
    pub version: String,
    /// A HelloRetryRequest: the server names the group it wants and the client starts again.
    pub hello_retry_request: bool,
    /// The key exchange group from the `key_share` extension. `None` before TLS 1.3, where the
    /// group travels in a later message.
    pub selected_group: Option<Group>,
}

/// A stream that started a TLS handshake whose hello could not be read in full. `src` is the
/// sender of that stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsIncomplete {
    #[serde(flatten)]
    pub endpoints: Endpoints,
    pub direction: HelloDirection,
    pub reason: IncompleteReason,
    /// Handshake bytes collected before giving up.
    pub bytes_buffered: u32,
}

/// Which hello a stream was carrying, going by the type of the message that was cut:
/// `client_to_server` for a ClientHello, `server_to_client` for a ServerHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    /// A segment is missing from the capture and nothing after it can be placed.
    Gap,
    /// The hello is longer than luminol agrees to buffer.
    CapExceeded,
    /// The capture holds no more bytes of the hello: it stops there, or the connection was
    /// closed first.
    CaptureEnded,
    /// The flow table was full, so the stream was not followed.
    FlowDropped,
    /// The bytes were all there and are not a well-formed hello.
    ParseError,
    /// The memory luminol allows for reassembly, over all connections, was in use.
    MemoryCap,
}

/// One TCP connection, reported when the capture ends. The record's `ts` is its first packet,
/// so there is no separate start field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TcpFlow {
    #[serde(flatten)]
    pub endpoints: Endpoints,
    /// Time of the last packet.
    pub end: Option<Timestamp>,
    pub end_reason: EndReason,
    pub src_packets: u64,
    pub dst_packets: u64,
    /// TCP payload bytes, retransmissions included.
    pub src_bytes: u64,
    pub dst_bytes: u64,
    /// `src` sent a SYN. `false` means the capture starts in the middle of the connection and
    /// `src` is only the side seen first.
    pub syn: bool,
    /// `dst` answered with a SYN-ACK.
    pub syn_ack: bool,
    /// `src` acknowledged the SYN-ACK.
    pub established: bool,
    pub fin: bool,
    /// Which side sent the first RST, if any.
    pub rst: Option<Direction>,
    /// The identification line `src` opened with, when it starts with `SSH-`.
    pub ssh_banner: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub ssh_banner_truncated: bool,
}

/// Why luminol stopped following a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// A FIN was seen and no RST.
    Fin,
    Rst,
    /// The capture stops while the connection is still open.
    CaptureEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Src,
    Dst,
}

// Serde hands the field over by reference.
#[expect(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Name of a TLS protocol version, or its codepoint in hexadecimal when it has none (draft
/// versions and GREASE values).
#[must_use]
pub fn tls_version_name(version: u16) -> String {
    match version {
        0x0300 => "SSL3.0".to_owned(),
        0x0301 => "TLS1.0".to_owned(),
        0x0302 => "TLS1.1".to_owned(),
        0x0303 => "TLS1.2".to_owned(),
        0x0304 => "TLS1.3".to_owned(),
        other => format!("0x{other:04X}"),
    }
}

/// Mnemonic of a DNS record type, or the `TYPE<n>` form of RFC 3597 for the ones this short
/// list leaves out.
#[must_use]
pub fn dns_type_name(rtype: u16) -> String {
    let name = match rtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        other => return format!("TYPE{other}"),
    };
    name.to_owned()
}

/// Writes one record as one line.
///
/// # Errors
///
/// Returns the error of the underlying writer.
pub fn write_jsonl<W: Write>(mut writer: W, record: &Record) -> io::Result<()> {
    serde_json::to_writer(&mut writer, record)?;
    writer.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::*;
    use crate::text::{MAX_NAME_BYTES, escape};

    fn line(record: &Record) -> String {
        let mut out = Vec::new();
        write_jsonl(&mut out, record).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn ts(secs: u64, nanos: u32) -> Option<Timestamp> {
        Timestamp::from_unix(Duration::new(secs, nanos))
    }

    fn v4(iface: u32, src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Endpoints {
        Endpoints {
            iface,
            src: IpAddr::V4(Ipv4Addr::from(src)),
            sport,
            dst: IpAddr::V4(Ipv4Addr::from(dst)),
            dport,
        }
    }

    fn client_hello(sni: &[u8]) -> TlsClientHello {
        let sni = escape(sni, MAX_NAME_BYTES);
        TlsClientHello {
            endpoints: v4(0, [192, 0, 2, 10], 50000, [192, 0, 2, 20], 443),
            legacy_version: tls_version_name(0x0303),
            supported_versions: vec![tls_version_name(0x0a0a), tls_version_name(0x0304)],
            sni: Some(sni.text),
            sni_truncated: sni.truncated,
            supported_groups: vec![
                Group::from_id(0x0a0a),
                Group::from_id(4588),
                Group::from_id(29),
            ],
            key_share_groups: vec![Group::from_id(4588)],
            lists_truncated: false,
            segments: 2,
        }
    }

    #[test]
    fn dns_line() {
        let record = Record::new(
            0,
            ts(1_700_000_000, 7),
            Event::Dns(Dns {
                endpoints: v4(0, [192, 0, 2, 10], 53124, [192, 0, 2, 53], 53),
                id: 0x1234,
                response: true,
                opcode: 0,
                rcode: 0,
                qdcount: 1,
                ancount: 2,
                questions: vec![DnsQuestion {
                    name: "example.com".to_owned(),
                    truncated: false,
                    qtype: dns_type_name(1),
                }],
                answers: vec![
                    DnsAnswer {
                        name: "example.com".to_owned(),
                        truncated: false,
                        rtype: dns_type_name(1),
                        ttl: 300,
                        data: Some("192.0.2.80".to_owned()),
                        data_truncated: false,
                    },
                    DnsAnswer {
                        name: "example.com".to_owned(),
                        truncated: false,
                        rtype: dns_type_name(65),
                        ttl: 60,
                        data: None,
                        data_truncated: false,
                    },
                ],
            }),
        );

        assert_eq!(
            line(&record),
            concat!(
                r#"{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.000000007Z","kind":"dns","#,
                r#""iface":0,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"#,
                r#""id":4660,"response":true,"opcode":0,"rcode":0,"qdcount":1,"ancount":2,"#,
                r#""questions":[{"name":"example.com","qtype":"A"}],"#,
                r#""answers":[{"name":"example.com","rtype":"A","ttl":300,"data":"192.0.2.80"},"#,
                r#"{"name":"example.com","rtype":"HTTPS","ttl":60,"data":null}]}"#,
                "\n"
            )
        );
    }

    #[test]
    fn tls_client_hello_line() {
        let record = Record::new(
            3,
            ts(1_700_000_000, 0),
            Event::TlsClientHello(client_hello(b"example.com")),
        );

        assert_eq!(
            line(&record),
            concat!(
                r#"{"v":1,"seq":3,"ts":"2023-11-14T22:13:20.000000000Z","kind":"tls_client_hello","#,
                r#""iface":0,"src":"192.0.2.10","sport":50000,"dst":"192.0.2.20","dport":443,"#,
                r#""legacy_version":"TLS1.2","supported_versions":["0x0A0A","TLS1.3"],"#,
                r#""sni":"example.com","#,
                r#""supported_groups":[{"id":2570,"name":null},{"id":4588,"name":"X25519MLKEM768"},"#,
                r#"{"id":29,"name":"x25519"}],"#,
                r#""key_share_groups":[{"id":4588,"name":"X25519MLKEM768"}],"segments":2}"#,
                "\n"
            )
        );
    }

    #[test]
    fn tls_server_hello_line_over_ipv6_from_a_second_interface() {
        let record = Record::new(
            4,
            None,
            Event::TlsServerHello(TlsServerHello {
                endpoints: Endpoints {
                    iface: 1,
                    src: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20)),
                    sport: 443,
                    dst: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
                    dport: 50000,
                },
                version: tls_version_name(0x0304),
                hello_retry_request: true,
                selected_group: Some(Group::from_id(23)),
            }),
        );

        assert_eq!(
            line(&record),
            concat!(
                r#"{"v":1,"seq":4,"ts":null,"kind":"tls_server_hello","#,
                r#""iface":1,"src":"2001:db8::20","sport":443,"dst":"2001:db8::10","dport":50000,"#,
                r#""version":"TLS1.3","hello_retry_request":true,"#,
                r#""selected_group":{"id":23,"name":"secp256r1"}}"#,
                "\n"
            )
        );
    }

    #[test]
    fn tls_incomplete_line() {
        let record = Record::new(
            5,
            ts(1, 0),
            Event::TlsIncomplete(TlsIncomplete {
                endpoints: v4(0, [192, 0, 2, 10], 50000, [192, 0, 2, 20], 443),
                direction: HelloDirection::ClientToServer,
                reason: IncompleteReason::CapExceeded,
                bytes_buffered: 16384,
            }),
        );

        assert_eq!(
            line(&record),
            concat!(
                r#"{"v":1,"seq":5,"ts":"1970-01-01T00:00:01.000000000Z","kind":"tls_incomplete","#,
                r#""iface":0,"src":"192.0.2.10","sport":50000,"dst":"192.0.2.20","dport":443,"#,
                r#""direction":"client_to_server","reason":"cap_exceeded","bytes_buffered":16384}"#,
                "\n"
            )
        );
    }

    #[test]
    fn every_incomplete_reason_has_a_snake_case_name() {
        let names: Vec<String> = [
            IncompleteReason::Gap,
            IncompleteReason::CapExceeded,
            IncompleteReason::CaptureEnded,
            IncompleteReason::FlowDropped,
            IncompleteReason::ParseError,
            IncompleteReason::MemoryCap,
        ]
        .iter()
        .map(|reason| serde_json::to_string(reason).unwrap())
        .collect();

        assert_eq!(
            names,
            [
                r#""gap""#,
                r#""cap_exceeded""#,
                r#""capture_ended""#,
                r#""flow_dropped""#,
                r#""parse_error""#,
                r#""memory_cap""#
            ]
        );
    }

    #[test]
    fn tcp_flow_line() {
        let banner = escape(b"SSH-2.0-OpenSSH_9.6", MAX_NAME_BYTES);
        let record = Record::new(
            6,
            ts(10, 0),
            Event::TcpFlow(TcpFlow {
                endpoints: v4(0, [192, 0, 2, 10], 40000, [192, 0, 2, 22], 22),
                end: ts(12, 500_000_000),
                end_reason: EndReason::Rst,
                src_packets: 6,
                dst_packets: 5,
                src_bytes: 21,
                dst_bytes: 41,
                syn: true,
                syn_ack: true,
                established: true,
                fin: false,
                rst: Some(Direction::Dst),
                ssh_banner: Some(banner.text),
                ssh_banner_truncated: banner.truncated,
            }),
        );

        assert_eq!(
            line(&record),
            concat!(
                r#"{"v":1,"seq":6,"ts":"1970-01-01T00:00:10.000000000Z","kind":"tcp_flow","#,
                r#""iface":0,"src":"192.0.2.10","sport":40000,"dst":"192.0.2.22","dport":22,"#,
                r#""end":"1970-01-01T00:00:12.500000000Z","end_reason":"rst","#,
                r#""src_packets":6,"dst_packets":5,"src_bytes":21,"dst_bytes":41,"#,
                r#""syn":true,"syn_ack":true,"established":true,"fin":false,"rst":"dst","#,
                r#""ssh_banner":"SSH-2.0-OpenSSH_9.6"}"#,
                "\n"
            )
        );
    }

    #[test]
    fn a_hostile_name_stays_on_one_line_and_cannot_close_the_json_string() {
        let record = Record::new(
            0,
            None,
            Event::TlsClientHello(client_hello(b"a\"}\n{\"kind\":\"alert\"}\\")),
        );

        let text = line(&record);

        assert_eq!(text.matches('\n').count(), 1);
        assert!(text.ends_with('\n'));
        assert!(text.contains(r#""sni":"a\"}\\x0A{\"kind\":\"alert\"}\\x5C","#));
        assert!(text.is_ascii());
    }

    #[test]
    fn a_long_name_is_cut_and_flagged() {
        let mut hello = client_hello(&[b'a'; 300]);
        hello.supported_groups.clear();
        hello.key_share_groups.clear();

        let text = line(&Record::new(0, None, Event::TlsClientHello(hello)));

        let expected = format!(r#""sni":"{}","sni_truncated":true,"#, "a".repeat(255));
        assert!(text.contains(&expected));
    }

    #[test]
    fn names_versions_and_record_types() {
        assert_eq!(tls_version_name(0x0301), "TLS1.0");
        assert_eq!(tls_version_name(0x7f1c), "0x7F1C");
        assert_eq!(dns_type_name(28), "AAAA");
        assert_eq!(dns_type_name(65), "HTTPS");
        assert_eq!(dns_type_name(4242), "TYPE4242");
    }
}
