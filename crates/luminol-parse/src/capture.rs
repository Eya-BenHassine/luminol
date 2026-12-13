//! Reads capture files, classic pcap or pcapng, and hands their packets to a sink.
//!
//! Records and blocks are framed here, one at a time into a bounded buffer, so that the file
//! offset of each is known and no length field read from the file can make luminol allocate
//! more than [`MAX_BLOCK_LEN`] bytes. `pcap-file` then parses the content of each block.

use std::io::{self, Read};
use std::time::Duration;

use pcap_file::pcap::{PcapHeader, PcapTsResolution};
use pcap_file::pcapng::blocks::{
    ENHANCED_PACKET_BLOCK, INTERFACE_DESCRIPTION_BLOCK, SECTION_HEADER_BLOCK, SIMPLE_PACKET_BLOCK,
};
use pcap_file::pcapng::{Block, PcapNgParser};
use pcap_file::{DataLink, Endianness};

use crate::error::ParseError;
use crate::link;

/// Largest packet luminol reads. This is libpcap's `MAXIMUM_SNAPLEN`, the largest snapshot
/// length tcpdump accepts for the link types luminol decodes.
pub const MAX_RECORD_LEN: u32 = 262_144;

/// Largest pcapng block luminol buffers: one packet of [`MAX_RECORD_LEN`] plus room for the
/// block's fields and options. Blocks that carry no packet are skipped without being buffered,
/// whatever their size.
pub const MAX_BLOCK_LEN: u32 = MAX_RECORD_LEN + 65_536;

/// A pcapng file starts with a section header block, whose type is this palindrome.
const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// Byte-order magic of a section header block, as written by a big-endian machine.
const BYTE_ORDER_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];

pub(crate) enum Item<'a> {
    Packet {
        link: DataLink,
        /// The pcapng interface the packet was captured on; zero in a classic pcap.
        iface: u32,
        /// Time since the Unix epoch. A pcapng simple packet block carries none.
        ts: Option<Duration>,
        data: &'a [u8],
    },
    /// A packet whose record or block fields are invalid, for example an unknown interface.
    MalformedPacket,
    /// A well-framed pcapng block that carries no packet luminol reads.
    SkippedBlock,
}

/// A record or block that claims to be larger than luminol reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OversizedRecord {
    /// Offset in the file of the first byte of the record or block.
    pub offset: u64,
    /// Length the record or block claims, in bytes.
    pub claimed_len: u64,
    /// Bytes from `offset` to the end of the file, none of which were interpreted.
    pub bytes_unread: u64,
}

pub(crate) enum End {
    Complete,
    /// The file ended inside a record or block, or held one that breaks the file format.
    /// Nothing after that point can be located, so reading stops there.
    Truncated,
    /// A length field is larger than luminol reads. It may be genuine or corrupt; either way
    /// the next record cannot be located reliably, so reading stops there.
    Oversized(OversizedRecord),
}

pub(crate) fn read_capture<R: Read>(
    reader: R,
    sink: impl FnMut(Item<'_>),
) -> Result<End, ParseError> {
    let mut source = Source { reader, offset: 0 };

    let mut magic = [0; 4];
    if source.fill(&mut magic)? < magic.len() {
        return Err(ParseError::InvalidHeader(
            "file is shorter than a capture header".to_owned(),
        ));
    }

    if magic == PCAPNG_MAGIC {
        read_pcapng(source, sink)
    } else {
        read_pcap(source, magic, sink)
    }
}

struct Source<R> {
    reader: R,
    /// Bytes taken from `reader` so far.
    offset: u64,
}

impl<R: Read> Source<R> {
    /// Fills `buffer` completely unless the input ends first, and returns the bytes read.
    fn fill(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0;
        while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            match self.reader.read(rest) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        self.offset += filled as u64;
        Ok(filled)
    }

    /// Reads and discards up to `len` bytes, and returns how many there were.
    fn skip(&mut self, len: u64) -> io::Result<u64> {
        let mut scratch = [0; 8192];
        let mut skipped = 0;
        while skipped < len {
            let want = usize::try_from(len - skipped).map_or(scratch.len(), |left| left.min(8192));
            let Some(chunk) = scratch.get_mut(..want) else {
                break;
            };
            let read = self.fill(chunk)?;
            skipped += read as u64;
            if read < want {
                break;
            }
        }
        Ok(skipped)
    }

    fn oversized(&mut self, offset: u64, claimed_len: u64) -> io::Result<End> {
        self.skip(u64::MAX)?;
        Ok(End::Oversized(OversizedRecord {
            offset,
            claimed_len,
            bytes_unread: self.offset - offset,
        }))
    }
}

fn u32_at(bytes: &[u8], offset: usize, endianness: Endianness) -> Option<u32> {
    let word = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(match endianness {
        Endianness::Big => u32::from_be_bytes(word),
        Endianness::Little => u32::from_le_bytes(word),
    })
}

fn read_pcap<R: Read>(
    mut source: Source<R>,
    magic: [u8; 4],
    mut sink: impl FnMut(Item<'_>),
) -> Result<End, ParseError> {
    let mut file_header = [0; 24];
    let (start, rest) = file_header.split_at_mut(magic.len());
    start.copy_from_slice(&magic);
    if source.fill(rest)? < rest.len() {
        return Err(ParseError::InvalidHeader(
            "file is shorter than a pcap header".to_owned(),
        ));
    }
    let header = match PcapHeader::from_slice(&file_header) {
        Ok((_, header)) => header,
        Err(err) => return Err(ParseError::InvalidHeader(err.to_string())),
    };

    let link = header.datalink;
    if !link::is_supported(link) {
        return Err(ParseError::UnsupportedLinkType(format!("{link:?}")));
    }

    let mut data = Vec::new();
    loop {
        let record_offset = source.offset;
        let mut record_header = [0; 16];
        match source.fill(&mut record_header)? {
            0 => return Ok(End::Complete),
            16 => {}
            _ => return Ok(End::Truncated),
        }
        let (Some(seconds), Some(fraction), Some(captured_len), Some(original_len)) = (
            u32_at(&record_header, 0, header.endianness),
            u32_at(&record_header, 4, header.endianness),
            u32_at(&record_header, 8, header.endianness),
            u32_at(&record_header, 12, header.endianness),
        ) else {
            return Ok(End::Truncated);
        };
        let ts = Duration::from_secs(u64::from(seconds))
            + match header.ts_resolution {
                PcapTsResolution::MicroSecond => Duration::from_micros(u64::from(fraction)),
                PcapTsResolution::NanoSecond => Duration::from_nanos(u64::from(fraction)),
            };

        if captured_len > MAX_RECORD_LEN {
            return Ok(source.oversized(record_offset, u64::from(captured_len))?);
        }
        data.resize(captured_len as usize, 0);
        if source.fill(&mut data)? < data.len() {
            return Ok(End::Truncated);
        }

        // The record is consumed, so an inconsistent header costs one packet, not the file.
        if original_len < captured_len {
            sink(Item::MalformedPacket);
        } else {
            sink(Item::Packet {
                link,
                iface: 0,
                ts: Some(ts),
                data: &data,
            });
        }
    }
}

fn read_pcapng<R: Read>(
    mut source: Source<R>,
    mut sink: impl FnMut(Item<'_>),
) -> Result<End, ParseError> {
    let invalid =
        |reason: &str| ParseError::InvalidHeader(format!("invalid pcapng file: {reason}"));

    let mut block = Vec::new();
    let mut parser: Option<PcapNgParser> = None;
    let mut endianness = Endianness::Little;
    // The four bytes of the first block's type were consumed while detecting the format.
    let mut block_type = PCAPNG_MAGIC;
    let mut block_offset = 0;

    loop {
        let first = parser.is_none();
        let mut len_bytes = [0; 4];
        if source.fill(&mut len_bytes)? < len_bytes.len() {
            return if first {
                Err(invalid("the section header is cut short"))
            } else {
                Ok(End::Truncated)
            };
        }

        block.clear();
        block.extend_from_slice(&block_type);
        block.extend_from_slice(&len_bytes);

        // A section header carries the byte order of everything that follows it, including
        // its own length, so it has to be looked at before the length can be read.
        if block_type == PCAPNG_MAGIC {
            let mut byte_order = [0; 4];
            let filled = source.fill(&mut byte_order)?;
            let mut reversed = BYTE_ORDER_MAGIC;
            reversed.reverse();
            endianness = if filled == byte_order.len() && byte_order == BYTE_ORDER_MAGIC {
                Endianness::Big
            } else if filled == byte_order.len() && byte_order == reversed {
                Endianness::Little
            } else if first {
                return Err(invalid("the section header has no byte-order magic"));
            } else {
                return Ok(End::Truncated);
            };
            block.extend_from_slice(&byte_order);
        }

        let total_len = match endianness {
            Endianness::Big => u32::from_be_bytes(len_bytes),
            Endianness::Little => u32::from_le_bytes(len_bytes),
        };
        let header_len = block.len() as u64;
        // Type, length, and the length repeated at the end, on a four-byte boundary.
        if u64::from(total_len) < header_len + 4 || total_len % 4 != 0 {
            return if first {
                Err(invalid("the section header has an invalid length"))
            } else {
                Ok(End::Truncated)
            };
        }
        let remaining = u64::from(total_len) - header_len;

        let word = match endianness {
            Endianness::Big => u32::from_be_bytes(block_type),
            Endianness::Little => u32::from_le_bytes(block_type),
        };
        let buffered = matches!(
            word,
            SECTION_HEADER_BLOCK
                | INTERFACE_DESCRIPTION_BLOCK
                | ENHANCED_PACKET_BLOCK
                | SIMPLE_PACKET_BLOCK
        );

        if !buffered {
            // Only the framing is checked: the body is discarded without being held in memory.
            let body = remaining - 4;
            let mut trailer = [0; 4];
            if source.skip(body)? < body
                || source.fill(&mut trailer)? < trailer.len()
                || trailer != len_bytes
            {
                return Ok(End::Truncated);
            }
            sink(Item::SkippedBlock);
        } else if total_len > MAX_BLOCK_LEN {
            return Ok(source.oversized(block_offset, u64::from(total_len))?);
        } else {
            let start = block.len();
            block.resize(total_len as usize, 0);
            let Some(rest) = block.get_mut(start..) else {
                return Ok(End::Truncated);
            };
            let wanted = rest.len();
            if source.fill(rest)? < wanted {
                return if first {
                    Err(invalid("the section header is cut short"))
                } else {
                    Ok(End::Truncated)
                };
            }

            match parser.as_mut() {
                None => match PcapNgParser::new(&block) {
                    Ok((_, new)) => parser = Some(new),
                    Err(err) => return Err(invalid(&err.to_string())),
                },
                Some(parser) => {
                    // A block that fails here breaks the format or the interface table, and
                    // the blocks after it cannot be interpreted.
                    let Ok((_, raw)) = parser.next_raw_block(&block) else {
                        return Ok(End::Truncated);
                    };
                    if matches!(word, ENHANCED_PACKET_BLOCK | SIMPLE_PACKET_BLOCK) {
                        let state = parser.state();
                        let packet = raw.try_into_block(state);
                        let interface = match &packet {
                            Ok(Block::EnhancedPacket(packet)) => {
                                usize::try_from(packet.interface_id).ok()
                            }
                            // A simple packet block always belongs to the first interface.
                            Ok(Block::SimplePacket(_)) => Some(0),
                            _ => None,
                        };
                        let link = interface
                            .and_then(|index| state.interfaces().get(index))
                            .map(|interface| interface.linktype);
                        match (&packet, link) {
                            (Ok(Block::EnhancedPacket(packet)), Some(link)) => {
                                sink(Item::Packet {
                                    link,
                                    iface: packet.interface_id,
                                    ts: Some(packet.timestamp),
                                    data: &packet.data,
                                });
                            }
                            (Ok(Block::SimplePacket(packet)), Some(link)) => {
                                sink(Item::Packet {
                                    link,
                                    iface: 0,
                                    ts: None,
                                    data: &packet.data,
                                });
                            }
                            // The block is consumed, so this costs one packet, not the file.
                            _ => sink(Item::MalformedPacket),
                        }
                    }
                }
            }
        }

        block_offset = source.offset;
        match source.fill(&mut block_type)? {
            0 => return Ok(End::Complete),
            4 => {}
            _ => return Ok(End::Truncated),
        }
    }
}
