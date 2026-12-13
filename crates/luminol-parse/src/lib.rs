//! Offline pcap parsing: packets, flows and events.

mod capture;
mod dns;
mod error;
mod link;
mod summary;

pub use capture::{MAX_BLOCK_LEN, MAX_RECORD_LEN, OversizedRecord};
pub use dns::{MAX_DNS_ANSWERS, MAX_DNS_QUESTIONS};
pub use error::ParseError;
pub use summary::{
    Options, PcapSummary, Protocol, analyse, analyse_file, summarise, summarise_file,
    summarise_with,
};
