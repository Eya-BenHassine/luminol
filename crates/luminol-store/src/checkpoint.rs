//! The checkpoint: the head of a store, to be kept away from the host that wrote it.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;

use crate::format::{RecordHash, StoreId, parse_hex};

/// Value of the checkpoint's `format` field.
pub const CHECKPOINT_FORMAT: &str = "luminol-checkpoint/1";

/// A checkpoint file is one short line; anything longer is not one.
const MAX_CHECKPOINT_BYTES: u64 = 4096;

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

    /// Reads a checkpoint written by [`Checkpoint::to_line`]. The line may have lost its
    /// newline or gained a carriage return in transit; nothing else may differ.
    pub fn parse(text: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            format: String,
            store_id: String,
            seq: u64,
            head: String,
        }

        let line = text
            .strip_suffix(b"\r\n")
            .or_else(|| text.strip_suffix(b"\n"))
            .unwrap_or(text);
        let fields: Fields =
            serde_json::from_slice(line).map_err(|err| format!("not a checkpoint: {err}"))?;
        if fields.format != CHECKPOINT_FORMAT {
            return Err(format!("not a {CHECKPOINT_FORMAT} checkpoint"));
        }
        let checkpoint = Self {
            store_id: StoreId(parse_hex(&fields.store_id).ok_or("store_id is not 32 hex")?),
            seq: fields.seq,
            head: RecordHash(parse_hex(&fields.head).ok_or("head is not 64 hex")?),
        };
        if checkpoint.to_line().as_bytes().strip_suffix(b"\n") != Some(line) {
            return Err("the checkpoint is not written in its one canonical form".into());
        }
        Ok(checkpoint)
    }

    /// Reads the checkpoint file at `path`.
    pub fn read(path: &Path) -> Result<Self, String> {
        let describe = |err: io::Error| format!("{}: {err}", path.display());
        let mut text = Vec::new();
        File::open(path)
            .map_err(describe)?
            .take(MAX_CHECKPOINT_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(describe)?;
        if text.len() as u64 > MAX_CHECKPOINT_BYTES {
            return Err(format!(
                "{}: longer than a checkpoint can be",
                path.display()
            ));
        }
        Self::parse(&text).map_err(|err| format!("{}: {err}", path.display()))
    }
}
