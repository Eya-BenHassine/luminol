//! Writing a new store.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::checkpoint::Checkpoint;
use crate::format::{
    Batch, Header, MAX_LINE_BYTES, RecordHash, StoreId, event_line, is_json_object, record_hash,
};

/// Events per batch unless told otherwise.
pub const DEFAULT_BATCH_EVENTS: u32 = 1024;
/// Records per segment file unless told otherwise. A segment is closed only after a batch.
pub const DEFAULT_SEGMENT_RECORDS: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreOptions {
    pub batch_events: u32,
    pub segment_records: u64,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            batch_events: DEFAULT_BATCH_EVENTS,
            segment_records: DEFAULT_SEGMENT_RECORDS,
        }
    }
}

/// Name of the segment whose first record is `first_seq`.
#[must_use]
pub fn segment_name(first_seq: u64) -> String {
    format!("seg-{first_seq:020}.jsonl")
}

/// Appends records to a new store. The store is complete only once [`Writer::finish`] has
/// written the final batch; a store left without one fails verification.
pub struct Writer {
    dir: PathBuf,
    store_id: StoreId,
    options: StoreOptions,
    /// The open segment; `None` after a batch closed one, until the next line opens another,
    /// so that a writer stopped between segments leaves no empty file.
    segment: Option<BufWriter<File>>,
    segment_records: u64,
    /// Seq of the next record.
    seq: u64,
    prev: RecordHash,
    batch_first: Option<u64>,
    batch_count: u64,
    last_batch: RecordHash,
    events: u64,
    batches: u64,
}

impl Writer {
    /// Creates a store with a random id in `dir`, which must not exist or be empty.
    pub fn create(
        dir: &Path,
        source_sha256: [u8; 32],
        created: &str,
        options: StoreOptions,
    ) -> io::Result<Self> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(io::Error::other)?;
        Self::create_with_id(dir, StoreId(id), source_sha256, created, options)
    }

    /// Like [`Writer::create`] with a given id, so that tests can produce the same bytes twice.
    pub fn create_with_id(
        dir: &Path,
        store_id: StoreId,
        source_sha256: [u8; 32],
        created: &str,
        options: StoreOptions,
    ) -> io::Result<Self> {
        if options.batch_events == 0 || options.segment_records == 0 {
            return Err(invalid("batch and segment sizes must be at least 1"));
        }
        let header = Header {
            store_id,
            batch_events: options.batch_events,
            luminol: env!("CARGO_PKG_VERSION").to_owned(),
            source_sha256,
            created: created.to_owned(),
        };
        let header_line = header
            .line()
            .ok_or_else(|| invalid("the creation time must be printable ASCII"))?;

        fs::create_dir_all(dir)?;
        if fs::read_dir(dir)?.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} is not empty", dir.display()),
            ));
        }
        let mut writer = Self {
            dir: dir.to_owned(),
            store_id,
            options,
            segment: None,
            segment_records: 0,
            seq: 0,
            prev: RecordHash::ZERO,
            batch_first: None,
            batch_count: 0,
            last_batch: RecordHash::ZERO,
            events: 0,
            batches: 0,
        };
        writer.last_batch = writer.write_line(header_line.as_bytes())?;
        Ok(writer)
    }

    #[must_use]
    pub fn store_id(&self) -> StoreId {
        self.store_id
    }

    #[must_use]
    pub fn events(&self) -> u64 {
        self.events
    }

    #[must_use]
    pub fn batches(&self) -> u64 {
        self.batches
    }

    /// Appends one event. `record` is its JSON line without the newline, kept byte for byte.
    pub fn append_event(&mut self, record: &[u8]) -> io::Result<()> {
        if !is_json_object(record) || record.contains(&b'\n') {
            return Err(invalid("an event must be one JSON object on one line"));
        }
        let line = event_line(self.seq, self.prev, record);
        if line.len() > MAX_LINE_BYTES {
            return Err(invalid("the event is longer than a record line may be"));
        }
        self.batch_first.get_or_insert(self.seq);
        self.write_line(&line)?;
        self.batch_count += 1;
        self.events += 1;
        if self.batch_count == u64::from(self.options.batch_events) {
            self.write_batch(false)?;
        }
        Ok(())
    }

    /// Writes the final batch, syncs the segment to disk and returns the checkpoint of the
    /// store's last record.
    pub fn finish(mut self) -> io::Result<Checkpoint> {
        self.write_batch(true)?;
        Ok(Checkpoint {
            store_id: self.store_id,
            seq: self.seq - 1,
            head: self.prev,
        })
    }

    fn write_batch(&mut self, last: bool) -> io::Result<()> {
        let batch = Batch {
            store_id: self.store_id,
            events: self.batch_first.map(|first| (first, self.seq - 1)),
            count: self.batch_count,
            head: self.prev,
            prev_batch: self.last_batch,
            last,
        };
        let line = batch.line(self.seq, self.prev);
        self.last_batch = self.write_line(line.as_bytes())?;
        self.batch_first = None;
        self.batch_count = 0;
        self.batches += 1;

        if let Some(segment) = &mut self.segment {
            segment.flush()?;
            segment.get_ref().sync_data()?;
        }
        if !last && self.segment_records >= self.options.segment_records {
            self.segment = None;
            self.segment_records = 0;
        }
        Ok(())
    }

    fn write_line(&mut self, line: &[u8]) -> io::Result<RecordHash> {
        let segment = match &mut self.segment {
            Some(segment) => segment,
            None => self.segment.insert(open_segment(&self.dir, self.seq)?),
        };
        segment.write_all(line)?;
        segment.write_all(b"\n")?;
        let hash = record_hash(self.store_id, line);
        self.prev = hash;
        self.seq += 1;
        self.segment_records += 1;
        Ok(hash)
    }
}

fn open_segment(dir: &Path, first_seq: u64) -> io::Result<BufWriter<File>> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(segment_name(first_seq)))?;
    Ok(BufWriter::new(file))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
