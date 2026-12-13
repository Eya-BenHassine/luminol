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

    #[error("not a valid capture file: {0}")]
    InvalidHeader(String),

    #[error("unsupported link type {0}; luminol reads Ethernet and Linux cooked captures")]
    UnsupportedLinkType(String),
}
