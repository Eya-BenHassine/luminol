//! Append-only, hash-chained event log.

mod format;

pub use format::{
    Batch, Envelope, FORMAT, Header, HeaderError, MAX_LINE_BYTES, RecordHash, RecordType, StoreId,
    envelope, event_line, event_record, is_json_object, parse_envelope, parse_hex, record_hash,
};
