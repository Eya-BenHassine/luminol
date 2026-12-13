//! Strips the link-layer header of a frame, whatever the capture's link type.

use etherparse::{EtherType, LaxSlicedPacket};
use pcap_file::DataLink;

use crate::summary::Protocol;

/// `ARPHRD_NETLINK`: the cooked payload is a netlink message, not a network packet.
const ARPHRD_NETLINK: u16 = 824;

/// Smallest value of the protocol field that is an EtherType. Below it, a cooked header carries
/// Linux-internal codes such as "802.3 frame" or "every protocol".
const FIRST_ETHER_TYPE: u16 = 0x0600;

// One value lives on the stack per packet; boxing the large variant would allocate per packet.
#[expect(clippy::large_enum_variant)]
pub(crate) enum Frame<'a> {
    /// The link header was read and the packet behind it was sliced.
    Sliced {
        link: Protocol,
        packet: LaxSlicedPacket<'a>,
    },
    /// The link header was read, but what follows it is not identified by an EtherType.
    Opaque { link: Protocol },
    /// The frame is too short to hold its link header.
    Cut,
    /// luminol does not read this link type.
    UnsupportedLink,
}

/// Whether [`decode`] reads frames of this link type.
pub(crate) fn is_supported(link: DataLink) -> bool {
    matches!(
        link,
        DataLink::ETHERNET | DataLink::LINUX_SLL | DataLink::LINUX_SLL2
    )
}

pub(crate) fn decode(link: DataLink, frame: &[u8]) -> Frame<'_> {
    match link {
        DataLink::ETHERNET => match LaxSlicedPacket::from_ethernet(frame) {
            Ok(packet) => Frame::Sliced {
                link: Protocol::Ethernet,
                packet,
            },
            Err(_) => Frame::Cut,
        },
        // Layouts from the tcpdump link-layer header type pages for LINKTYPE_LINUX_SLL (16
        // bytes, protocol last) and LINKTYPE_LINUX_SLL2 (20 bytes, protocol first).
        DataLink::LINUX_SLL => cooked(Protocol::Sll, frame, 16, 14, 2),
        DataLink::LINUX_SLL2 => cooked(Protocol::Sll2, frame, 20, 0, 8),
        _ => Frame::UnsupportedLink,
    }
}

fn cooked(
    link: Protocol,
    frame: &[u8],
    header_len: usize,
    protocol_at: usize,
    arphrd_at: usize,
) -> Frame<'_> {
    let (Some(protocol), Some(arphrd), Some(payload)) = (
        u16_at(frame, protocol_at),
        u16_at(frame, arphrd_at),
        frame.get(header_len..),
    ) else {
        return Frame::Cut;
    };

    if arphrd == ARPHRD_NETLINK || protocol < FIRST_ETHER_TYPE {
        return Frame::Opaque { link };
    }
    Frame::Sliced {
        link,
        packet: LaxSlicedPacket::from_ether_type(EtherType(protocol), payload),
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let pair = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes(pair.try_into().ok()?))
}
