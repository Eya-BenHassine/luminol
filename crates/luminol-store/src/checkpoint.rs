//! The checkpoint: the head of a store, to be kept away from the host that wrote it.

use crate::format::{RecordHash, StoreId};

/// Value of the checkpoint's `format` field.
pub const CHECKPOINT_FORMAT: &str = "luminol-checkpoint/1";

/// The store, the seq of a record in it and that record's hash. Whoever holds a checkpoint
/// can tell whether the store still holds that record unchanged, and so everything before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub store_id: StoreId,
    pub seq: u64,
    pub head: RecordHash,
}

impl Checkpoint {
    /// The checkpoint as one JSON line, newline included.
    #[must_use]
    pub fn to_line(&self) -> String {
        format!(
            "{{\"format\":\"{CHECKPOINT_FORMAT}\",\"store_id\":\"{}\",\"seq\":{},\"head\":\"{}\"}}\n",
            self.store_id, self.seq, self.head
        )
    }
}
