//! Shared types and events for the luminol pipeline.

mod alert;
mod event;
mod groups;
mod text;
mod timestamp;

pub use alert::{
    Alert, DnsReason, Entropy, Evidence, Incomplete, PortScanEvidence, SshConnectionsEvidence,
    SuspiciousDnsEvidence, Window,
};
pub use event::{
    Dns, DnsAnswer, DnsQuestion, EndReason, Endpoints, Event, HelloDirection, IncompleteReason,
    Record, SCHEMA_VERSION, TcpFlow, TlsClientHello, TlsIncomplete, TlsServerHello, dns_type_name,
    tls_version_name, write_jsonl,
};
pub use groups::{Group, GroupKind};
pub use text::{MAX_NAME_BYTES, Untrusted, escape, push_escaped, unescape};
pub use timestamp::Timestamp;
