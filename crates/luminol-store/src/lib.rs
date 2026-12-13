//! Append-only, hash-chained event log.

mod checkpoint;
mod format;
mod verify;
mod writer;

pub use checkpoint::{CHECKPOINT_FORMAT, Checkpoint};
pub use format::{
    Batch, Envelope, FORMAT, Header, HeaderError, MAX_LINE_BYTES, RecordHash, RecordType, StoreId,
    envelope, event_line, event_record, is_json_object, parse_envelope, parse_hex, record_hash,
    sha256_file,
};
pub use verify::{Broken, Outcome, Reason, Verified, verify};
pub use writer::{
    DEFAULT_BATCH_EVENTS, DEFAULT_SEGMENT_RECORDS, StoreOptions, Writer, segment_name,
};
