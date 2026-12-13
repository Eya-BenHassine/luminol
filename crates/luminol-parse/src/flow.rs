//! Follows a TCP connection from the first packet luminol sees of it to the end of the capture.

use std::net::IpAddr;

use luminol_core::{
    Direction, EndReason, Endpoints, Event, TcpFlow, Timestamp, TlsClientHello, TlsIncomplete,
    TlsServerHello, Untrusted, escape,
};

use crate::tls::{Budget, Found, HelloStream};

/// Longest SSH identification line, CR and LF included (RFC 4253, section 4.2).
pub const MAX_SSH_BANNER_BYTES: usize = 255;

pub(crate) type Endpoint = (IpAddr, u16);

/// The parts of a TCP segment that flow tracking looks at.
pub(crate) struct Segment<'a> {
    pub from: Endpoint,
    pub to: Endpoint,
    pub sequence: u32,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    /// The payload bytes the capture holds, which a short snapshot length makes fewer than
    /// were sent.
    pub payload: &'a [u8],
}

pub(crate) struct TcpState {
    /// Number of the packet that opened the flow, to report flows in the order they began.
    order: u64,
    start: Option<Timestamp>,
    /// `src` has sent payload, so its first bytes have been looked at.
    src_spoke: bool,
    flow: TcpFlow,
    /// The stream from `src` and the stream from `dst`, for as long as either may still carry
    /// a TLS hello.
    tls: Option<Box<[HelloStream; 2]>>,
}

impl TcpState {
    pub(crate) fn open(
        order: u64,
        iface: u32,
        ts: Option<Timestamp>,
        segment: &Segment<'_>,
        budget: &mut Budget,
        events: &mut Vec<Event>,
    ) -> Self {
        // A SYN-ACK seen first means the capture missed the SYN: its sender is the side that
        // was connected to. In every other case the side seen first is taken as the opener.
        let (src, dst) = if segment.syn && segment.ack {
            (segment.to, segment.from)
        } else {
            (segment.from, segment.to)
        };
        let mut state = Self {
            order,
            start: ts,
            src_spoke: false,
            flow: TcpFlow {
                endpoints: Endpoints {
                    iface,
                    src: src.0,
                    sport: src.1,
                    dst: dst.0,
                    dport: dst.1,
                },
                end: None,
                end_reason: EndReason::CaptureEnded,
                src_packets: 0,
                dst_packets: 0,
                src_bytes: 0,
                dst_bytes: 0,
                syn: false,
                syn_ack: false,
                established: false,
                fin: false,
                rst: None,
                ssh_banner: None,
                ssh_banner_truncated: false,
            },
            tls: Some(Box::new([HelloStream::new(), HelloStream::new()])),
        };
        state.update(ts, segment, budget, events);
        state
    }

    /// Takes one segment of the flow. TLS events it completes are added to `events`.
    pub(crate) fn update(
        &mut self,
        ts: Option<Timestamp>,
        segment: &Segment<'_>,
        budget: &mut Budget,
        events: &mut Vec<Event>,
    ) {
        let flow = &mut self.flow;
        if ts.is_some() {
            flow.end = ts;
        }

        let bytes = segment.payload.len() as u64;
        let from_src = segment.from == (flow.endpoints.src, flow.endpoints.sport);
        let direction = if from_src {
            flow.src_packets += 1;
            flow.src_bytes += bytes;
            if segment.syn && !segment.ack {
                flow.syn = true;
            } else if segment.ack && !segment.syn && !segment.rst && flow.syn_ack {
                flow.established = true;
            }
            if !self.src_spoke && !segment.payload.is_empty() {
                self.src_spoke = true;
                if let Some(banner) = ssh_banner(segment.payload) {
                    flow.ssh_banner = Some(banner.text);
                    flow.ssh_banner_truncated = banner.truncated;
                }
            }
            Direction::Src
        } else {
            flow.dst_packets += 1;
            flow.dst_bytes += bytes;
            if segment.syn && segment.ack {
                flow.syn_ack = true;
            }
            Direction::Dst
        };

        if segment.fin {
            flow.fin = true;
        }
        if segment.rst {
            flow.rst.get_or_insert(direction);
        }

        let Some(streams) = self.tls.as_deref_mut() else {
            return;
        };
        let [from_src_stream, from_dst_stream] = streams;
        let (mine, other) = if from_src {
            (from_src_stream, from_dst_stream)
        } else {
            (from_dst_stream, from_src_stream)
        };

        let mut data_sequence = segment.sequence;
        if segment.syn {
            mine.syn(segment.sequence);
            // A SYN takes one sequence number, so data sent with it starts one further.
            data_sequence = data_sequence.wrapping_add(1);
        }
        let mut found = Vec::new();
        mine.data(data_sequence, segment.payload, budget, &mut found);

        let sender = Endpoints {
            iface: flow.endpoints.iface,
            src: segment.from.0,
            sport: segment.from.1,
            dst: segment.to.0,
            dport: segment.to.1,
        };
        for found in found {
            // A ServerHello that is not a retry request ends the exchange of hellos.
            if matches!(&found, Found::ServerHello(hello) if !hello.hello_retry_request) {
                mine.stop_between_hellos(budget);
                other.stop_between_hellos(budget);
            }
            events.push(tls_event(sender, found));
        }
        if mine.is_done() && other.is_done() {
            self.tls = None;
        }
    }

    pub(crate) fn order(&self) -> u64 {
        self.order
    }

    /// The capture is over. Adds an event for each hello left unfinished, stamped with the
    /// flow's last packet, then the flow itself, stamped with its first.
    pub(crate) fn finish(self, events: &mut Vec<(Option<Timestamp>, Event)>) {
        let mut flow = self.flow;
        flow.end_reason = if flow.rst.is_some() {
            EndReason::Rst
        } else if flow.fin {
            EndReason::Fin
        } else {
            EndReason::CaptureEnded
        };

        if let Some(streams) = self.tls {
            let [mut from_src, mut from_dst] = *streams;
            let to_dst = flow.endpoints;
            let to_src = Endpoints {
                iface: to_dst.iface,
                src: to_dst.dst,
                sport: to_dst.dport,
                dst: to_dst.src,
                dport: to_dst.sport,
            };
            for (stream, sender) in [(&mut from_src, to_dst), (&mut from_dst, to_src)] {
                let mut found = Vec::new();
                stream.end(&mut found);
                events.extend(
                    found
                        .into_iter()
                        .map(|found| (flow.end, tls_event(sender, found))),
                );
            }
        }
        events.push((self.start, Event::TcpFlow(flow)));
    }
}

/// Turns what a stream turned up into an event. `sender` is the side the stream came from.
pub(crate) fn tls_event(sender: Endpoints, found: Found) -> Event {
    match found {
        Found::ClientHello(hello) => Event::TlsClientHello(TlsClientHello {
            endpoints: sender,
            legacy_version: hello.legacy_version,
            supported_versions: hello.supported_versions,
            sni: hello.sni,
            sni_truncated: hello.sni_truncated,
            supported_groups: hello.supported_groups,
            key_share_groups: hello.key_share_groups,
            lists_truncated: hello.lists_truncated,
            segments: hello.segments,
        }),
        Found::ServerHello(hello) => Event::TlsServerHello(TlsServerHello {
            endpoints: sender,
            version: hello.version,
            hello_retry_request: hello.hello_retry_request,
            selected_group: hello.selected_group,
        }),
        Found::Incomplete {
            direction,
            reason,
            bytes_buffered,
        } => Event::TlsIncomplete(TlsIncomplete {
            endpoints: sender,
            direction,
            reason,
            bytes_buffered,
        }),
    }
}

/// The SSH identification line at the start of `payload`, without its line ending, when the
/// payload starts with `SSH-`. Only this one segment is looked at.
fn ssh_banner(payload: &[u8]) -> Option<Untrusted> {
    if !payload.starts_with(b"SSH-") {
        return None;
    }
    let line = payload
        .split(|byte| matches!(byte, b'\r' | b'\n'))
        .next()
        .unwrap_or(payload);
    Some(escape(line, MAX_SSH_BANNER_BYTES))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;

    const CLIENT: Endpoint = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 40000);
    const SERVER: Endpoint = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)), 22);

    fn segment<'a>(from: Endpoint, flags: &str, payload: &'a [u8]) -> Segment<'a> {
        Segment {
            from,
            to: if from == CLIENT { SERVER } else { CLIENT },
            sequence: 0,
            syn: flags.contains('S'),
            ack: flags.contains('A'),
            fin: flags.contains('F'),
            rst: flags.contains('R'),
            payload,
        }
    }

    fn ts(secs: u64) -> Option<Timestamp> {
        Timestamp::from_unix(Duration::from_secs(secs))
    }

    /// Runs segments one second apart and returns the finished flow.
    fn follow(segments: &[Segment<'_>]) -> (Option<Timestamp>, TcpFlow) {
        let mut budget = Budget::new(usize::MAX);
        let mut events = Vec::new();
        let mut state = TcpState::open(1, 0, ts(100), &segments[0], &mut budget, &mut events);
        for (index, segment) in segments.iter().enumerate().skip(1) {
            state.update(ts(100 + index as u64), segment, &mut budget, &mut events);
        }
        finished(state)
    }

    fn finished(state: TcpState) -> (Option<Timestamp>, TcpFlow) {
        let mut events = Vec::new();
        state.finish(&mut events);
        match events.pop() {
            Some((start, Event::TcpFlow(flow))) => (start, flow),
            other => panic!("the flow comes last, got {other:?}"),
        }
    }

    #[test]
    fn follows_a_handshake_some_data_and_a_close() {
        let (start, flow) = follow(&[
            segment(CLIENT, "S", b""),
            segment(SERVER, "SA", b""),
            segment(CLIENT, "A", b""),
            segment(SERVER, "A", b"SSH-2.0-server\r\n"),
            segment(CLIENT, "A", b"SSH-2.0-client_1.0 comment\r\nmore"),
            segment(CLIENT, "FA", b""),
            segment(SERVER, "FA", b""),
        ]);

        assert_eq!(start, ts(100));
        assert_eq!(flow.end, ts(106));
        assert_eq!((flow.endpoints.src, flow.endpoints.sport), CLIENT);
        assert_eq!((flow.endpoints.dst, flow.endpoints.dport), SERVER);
        assert_eq!((flow.src_packets, flow.dst_packets), (4, 3));
        assert_eq!((flow.src_bytes, flow.dst_bytes), (32, 16));
        assert!(flow.syn && flow.syn_ack && flow.established && flow.fin);
        assert_eq!(flow.rst, None);
        assert_eq!(flow.end_reason, EndReason::Fin);
        assert_eq!(
            flow.ssh_banner.as_deref(),
            Some("SSH-2.0-client_1.0 comment")
        );
        assert!(!flow.ssh_banner_truncated);
    }

    #[test]
    fn a_syn_answered_by_a_reset_is_not_established() {
        let (_, flow) = follow(&[segment(CLIENT, "S", b""), segment(SERVER, "RA", b"")]);

        assert!(flow.syn && !flow.syn_ack && !flow.established);
        assert_eq!(flow.rst, Some(Direction::Dst));
        assert_eq!(flow.end_reason, EndReason::Rst);
    }

    #[test]
    fn a_half_open_scan_is_not_established() {
        // SYN, SYN-ACK, then the scanner resets instead of acknowledging.
        let (_, flow) = follow(&[
            segment(CLIENT, "S", b""),
            segment(SERVER, "SA", b""),
            segment(CLIENT, "R", b""),
        ]);

        assert!(flow.syn && flow.syn_ack && !flow.established);
        assert_eq!(flow.rst, Some(Direction::Src));
    }

    #[test]
    fn an_unanswered_syn_ends_with_the_capture() {
        let (_, flow) = follow(&[segment(CLIENT, "S", b""), segment(CLIENT, "S", b"")]);

        assert!(flow.syn && !flow.syn_ack);
        assert_eq!(flow.src_packets, 2);
        assert_eq!(flow.end_reason, EndReason::CaptureEnded);
    }

    #[test]
    fn a_syn_ack_seen_first_names_its_receiver_as_the_opener() {
        let (_, flow) = follow(&[segment(SERVER, "SA", b""), segment(CLIENT, "A", b"")]);

        assert_eq!((flow.endpoints.src, flow.endpoints.sport), CLIENT);
        assert!(!flow.syn && flow.syn_ack && flow.established);
        assert_eq!((flow.src_packets, flow.dst_packets), (1, 1));
    }

    #[test]
    fn a_flow_met_midway_takes_the_side_seen_first_as_src_and_reports_no_syn() {
        let (_, flow) = follow(&[segment(SERVER, "A", b"data"), segment(CLIENT, "A", b"")]);

        assert_eq!((flow.endpoints.src, flow.endpoints.sport), SERVER);
        assert!(!flow.syn && !flow.syn_ack && !flow.established);
        assert_eq!(flow.src_bytes, 4);
    }

    #[test]
    fn the_first_reset_decides_who_reset() {
        let (_, flow) = follow(&[
            segment(CLIENT, "S", b""),
            segment(SERVER, "R", b""),
            segment(CLIENT, "R", b""),
        ]);

        assert_eq!(flow.rst, Some(Direction::Dst));
    }

    #[test]
    fn only_the_first_payload_of_src_is_read_as_a_banner() {
        let (_, flow) = follow(&[
            segment(CLIENT, "S", b""),
            segment(CLIENT, "A", b"GET / HTTP/1.1\r\n"),
            segment(CLIENT, "A", b"SSH-2.0-late\r\n"),
            segment(SERVER, "A", b"SSH-2.0-server\r\n"),
        ]);

        assert_eq!(flow.ssh_banner, None);
    }

    #[test]
    fn a_hostile_banner_is_escaped_and_cut_at_the_cap() {
        let (_, flow) = follow(&[segment(CLIENT, "A", b"SSH-2.0-\x1b[2J\"\\ x\n")]);
        assert_eq!(
            flow.ssh_banner.as_deref(),
            Some("SSH-2.0-\\x1B[2J\"\\x5C x")
        );

        let long = [&b"SSH-"[..], &[b'a'; 300]].concat();
        let (_, flow) = follow(&[segment(CLIENT, "A", &long)]);
        assert_eq!(flow.ssh_banner.unwrap().len(), MAX_SSH_BANNER_BYTES);
        assert!(flow.ssh_banner_truncated);
    }

    #[test]
    fn a_packet_without_a_time_does_not_move_the_end() {
        let mut budget = Budget::new(usize::MAX);
        let mut events = Vec::new();
        let mut state = TcpState::open(
            1,
            0,
            ts(100),
            &segment(CLIENT, "S", b""),
            &mut budget,
            &mut events,
        );
        state.update(None, &segment(SERVER, "SA", b""), &mut budget, &mut events);

        let (start, flow) = finished(state);

        assert_eq!((start, flow.end), (ts(100), ts(100)));
    }
}
