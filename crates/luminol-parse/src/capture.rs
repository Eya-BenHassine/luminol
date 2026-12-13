//! Reads capture files, classic pcap or pcapng, and hands their packets to a sink.

use std::io::{self, Cursor, Read};

use pcap_file::DataLink;
use pcap_file::pcap::{PcapReadError, PcapReader};
use pcap_file::pcapng::blocks::{
    ENHANCED_PACKET_BLOCK, INTERFACE_DESCRIPTION_BLOCK, SECTION_HEADER_BLOCK, SIMPLE_PACKET_BLOCK,
};
use pcap_file::pcapng::{Block, PcapNgReadError, PcapNgReader};

use crate::error::ParseError;
use crate::link;

/// A pcapng file starts with a section header block, whose type is this palindrome.
const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

pub(crate) enum Item<'a> {
    Packet {
        link: DataLink,
        data: &'a [u8],
    },
    /// A packet block whose own fields are invalid, for example an unknown interface.
    MalformedPacket,
    /// A well-framed pcapng block that carries no packet luminol reads.
    SkippedBlock,
}

pub(crate) enum End {
    Complete,
    /// The file ended inside a record or block, or held one that breaks the format. The reader
    /// cannot step over it, so everything after it is lost.
    Truncated,
}

pub(crate) fn read_capture<R: Read>(
    mut reader: R,
    sink: impl FnMut(Item<'_>),
) -> Result<End, ParseError> {
    let mut magic = [0; 4];
    let mut filled = 0;
    while let Some(rest) = magic.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) => {
                return Err(ParseError::InvalidHeader(
                    "file is shorter than a capture header".to_owned(),
                ));
            }
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(ParseError::Io(err)),
        }
    }

    let reader = Cursor::new(magic).chain(reader);
    if magic == PCAPNG_MAGIC {
        read_pcapng(reader, sink)
    } else {
        read_pcap(reader, sink)
    }
}

fn read_pcap<R: Read>(reader: R, mut sink: impl FnMut(Item<'_>)) -> Result<End, ParseError> {
    let mut pcap = PcapReader::new(reader).map_err(|err| match err {
        PcapReadError::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            ParseError::InvalidHeader("file is shorter than a pcap header".to_owned())
        }
        PcapReadError::Io(err) => ParseError::Io(err),
        PcapReadError::Validation(err) => ParseError::InvalidHeader(err.to_string()),
    })?;

    let link = pcap.header().datalink;
    if !link::is_supported(link) {
        return Err(ParseError::UnsupportedLinkType(format!("{link:?}")));
    }

    while let Some(record) = pcap.next_packet() {
        match record {
            Ok(packet) => sink(Item::Packet {
                link,
                data: packet.data(),
            }),
            Err(PcapReadError::Io(err)) if err.kind() != io::ErrorKind::UnexpectedEof => {
                return Err(ParseError::Io(err));
            }
            Err(_) => return Ok(End::Truncated),
        }
    }
    Ok(End::Complete)
}

fn read_pcapng<R: Read>(reader: R, mut sink: impl FnMut(Item<'_>)) -> Result<End, ParseError> {
    let mut pcapng = PcapNgReader::new(reader).map_err(|err| match err {
        PcapNgReadError::Io(err) if err.kind() != io::ErrorKind::UnexpectedEof => {
            ParseError::Io(err)
        }
        err => ParseError::InvalidHeader(format!("invalid pcapng section header: {err}")),
    })?;

    // Raw blocks are read first because the reader always steps over a well-framed block, even
    // when its content turns out to be invalid.
    while let Some(block) = pcapng.next_raw_block() {
        let (raw, state) = match block {
            Ok(block) => block,
            Err(PcapNgReadError::Io(err)) if err.kind() != io::ErrorKind::UnexpectedEof => {
                return Err(ParseError::Io(err));
            }
            Err(_) => return Ok(End::Truncated),
        };

        match raw.type_ {
            SECTION_HEADER_BLOCK | INTERFACE_DESCRIPTION_BLOCK => {}
            ENHANCED_PACKET_BLOCK | SIMPLE_PACKET_BLOCK => {
                let block = raw.try_into_block(state);
                let interface = match &block {
                    Ok(Block::EnhancedPacket(packet)) => usize::try_from(packet.interface_id).ok(),
                    // A simple packet block always belongs to the first interface.
                    Ok(Block::SimplePacket(_)) => Some(0),
                    _ => None,
                };
                let link = interface
                    .and_then(|index| state.interfaces().get(index))
                    .map(|interface| interface.linktype);
                match (&block, link) {
                    (Ok(Block::EnhancedPacket(packet)), Some(link)) => sink(Item::Packet {
                        link,
                        data: &packet.data,
                    }),
                    (Ok(Block::SimplePacket(packet)), Some(link)) => sink(Item::Packet {
                        link,
                        data: &packet.data,
                    }),
                    _ => sink(Item::MalformedPacket),
                }
            }
            _ => sink(Item::SkippedBlock),
        }
    }
    Ok(End::Complete)
}
