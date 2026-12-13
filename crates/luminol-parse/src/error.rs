use std::io;

use thiserror::Error;

/// Reasons a capture cannot be read at all.
///
/// Problems inside individual packets are not errors: they are counted in
/// [`PcapSummary::malformed`](crate::PcapSummary::malformed) and
/// [`PcapSummary::unsupported`](crate::PcapSummary::unsupported).
#[derive(Debug, Error)]
pub enum ParseError {
    #[error("cannot read capture: {0}")]
    Io(#[from] io::Error),

    #[error("pcapng captures are not supported yet; only classic pcap files can be read")]
    PcapNgUnsupported,

    #[error("not a valid pcap file: {0}")]
    InvalidHeader(String),

    #[error("unsupported link type {0}; only Ethernet captures can be read for now")]
    UnsupportedLinkType(String),
}
