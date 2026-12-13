//! Checking a store offline.
//!
//! The files of a store may have been written by an attacker, so the verifier reads them the
//! way the parser reads a capture: one line at a time, each at most [`MAX_LINE_BYTES`], and it
//! stops at the first problem. Its memory does not grow with the size of the store.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use crate::checkpoint::Checkpoint;
use crate::format::{
    Batch, Header, HeaderError, MAX_LINE_BYTES, RecordHash, RecordType, StoreId, event_record,
    parse_envelope, record_hash,
};
use crate::writer::segment_name;

/// Why a store failed verification. The codes are stable: scripts may match on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The directory holds no segment file.
    NoSegments,
    /// A segment file is missing from where the chain continues, or one is not part of it.
    SegmentName,
    /// A segment file holds no record.
    EmptySegment,
    LineTooLong,
    /// A line is not UTF-8, does not start with the record envelope, or its body is not what
    /// its type requires.
    MalformedLine,
    /// The last line of a segment has no newline: the file was cut short.
    MissingNewline,
    BadHeader,
    UnsupportedFormat,
    /// A record does not carry the seq that follows the one before it.
    SeqMismatch,
    /// A record's `prev` is not the hash of the record before it.
    PrevMismatch,
    /// A batch record is not the one the records before it call for.
    BatchMismatch,
    /// The store ends with events that no batch covers.
    UnbatchedEvents,
    /// The store ends without its final batch.
    NotFinal,
    /// Something follows the final batch.
    DataAfterFinal,
    /// The checkpoint names another store.
    CheckpointOtherStore,
    /// The store ends before the record the checkpoint names.
    ShorterThanCheckpoint,
    /// The record the checkpoint names has another hash.
    CheckpointMismatch,
}

impl Reason {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::NoSegments => "no-segments",
            Self::SegmentName => "segment-name",
            Self::EmptySegment => "empty-segment",
            Self::LineTooLong => "line-too-long",
            Self::MalformedLine => "malformed-line",
            Self::MissingNewline => "missing-newline",
            Self::BadHeader => "bad-header",
            Self::UnsupportedFormat => "unsupported-format",
            Self::SeqMismatch => "seq-mismatch",
            Self::PrevMismatch => "prev-mismatch",
            Self::BatchMismatch => "batch-mismatch",
            Self::UnbatchedEvents => "unbatched-events",
            Self::NotFinal => "not-final",
            Self::DataAfterFinal => "data-after-final",
            Self::CheckpointOtherStore => "checkpoint-other-store",
            Self::ShorterThanCheckpoint => "shorter-than-checkpoint",
            Self::CheckpointMismatch => "checkpoint-mismatch",
        }
    }
}

/// The first problem found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    /// The seq at which the store stops being what it should be: the record that is wrong, or
    /// the first one that is missing.
    pub seq: u64,
    pub reason: Reason,
    pub detail: String,
    /// The segment file being read, if any.
    pub segment: Option<String>,
}

/// What a store that verifies holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    pub store_id: StoreId,
    /// All records, header and batches included.
    pub records: u64,
    pub events: u64,
    pub batches: u64,
    pub segments: u64,
    /// The last record, which is the final batch.
    pub head: Checkpoint,
    /// True when a checkpoint was given and the store holds its record unchanged.
    pub checkpoint_matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Intact(Verified),
    Broken(Broken),
}

/// Verifies the store in `dir`, and that it holds the record `checkpoint` names. An error is
/// returned only when the files cannot be read; everything the files say is an [`Outcome`].
pub fn verify(dir: &Path, checkpoint: Option<&Checkpoint>) -> io::Result<Outcome> {
    let mut state = State::new(checkpoint.copied());
    let mut line = Vec::new();
    loop {
        let name = segment_name(state.expected);
        let file = match File::open(dir.join(&name)) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if state.segments == 0 {
                    return missing_first_segment(dir);
                }
                break;
            }
            Err(err) => return Err(err),
        };
        state.segment = Some(name);
        state.segments += 1;
        if state.finished {
            return Ok(state.broken(Reason::DataAfterFinal, "a segment follows the final batch"));
        }

        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut lines_read = 0_u64;
        loop {
            match read_line(&mut reader, &mut line)? {
                Line::Complete => {}
                Line::End if lines_read == 0 => {
                    return Ok(state.broken(Reason::EmptySegment, "the segment holds no record"));
                }
                Line::End => break,
                Line::Unterminated => {
                    return Ok(state.broken(
                        Reason::MissingNewline,
                        "the segment ends inside a line: it was cut short",
                    ));
                }
                Line::TooLong => {
                    return Ok(state.broken(
                        Reason::LineTooLong,
                        &format!("a line is longer than {MAX_LINE_BYTES} bytes"),
                    ));
                }
            }
            lines_read += 1;
            if let Some(broken) = state.record(&line) {
                return Ok(Outcome::Broken(broken));
            }
        }
    }
    state.segment = None;
    // A segment that was renamed both ends the chain early and leaves a stray file; the stray
    // file is the better explanation, so it is checked first.
    if let Some(broken) = stray_segments(dir, &state)? {
        return Ok(Outcome::Broken(broken));
    }
    if let Some(broken) = state.end() {
        return Ok(Outcome::Broken(broken));
    }
    Ok(Outcome::Intact(state.verified()))
}

enum Line {
    Complete,
    End,
    Unterminated,
    TooLong,
}

/// Reads up to the next newline into `line`, without it. Never holds more than
/// [`MAX_LINE_BYTES`] plus one buffer.
fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Line> {
    line.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if line.is_empty() {
                Line::End
            } else {
                Line::Unterminated
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let (chunk, used) = match newline {
            Some(at) => (available.get(..at).unwrap_or_default(), at + 1),
            None => (available, available.len()),
        };
        if line.len() + chunk.len() > MAX_LINE_BYTES {
            return Ok(Line::TooLong);
        }
        line.extend_from_slice(chunk);
        reader.consume(used);
        if newline.is_some() {
            return Ok(Line::Complete);
        }
    }
}

/// Where the chain stands after the records read so far.
struct State {
    checkpoint: Option<Checkpoint>,
    /// Seq of the next record.
    expected: u64,
    prev: RecordHash,
    store: Option<(StoreId, u32)>,
    batch_first: Option<u64>,
    batch_count: u64,
    last_batch: RecordHash,
    finished: bool,
    events: u64,
    batches: u64,
    segments: u64,
    segment: Option<String>,
    checkpoint_matched: bool,
}

impl State {
    fn new(checkpoint: Option<Checkpoint>) -> Self {
        Self {
            checkpoint,
            expected: 0,
            prev: RecordHash::ZERO,
            store: None,
            batch_first: None,
            batch_count: 0,
            last_batch: RecordHash::ZERO,
            finished: false,
            events: 0,
            batches: 0,
            segments: 0,
            segment: None,
            checkpoint_matched: false,
        }
    }

    fn broken(&self, reason: Reason, detail: &str) -> Outcome {
        Outcome::Broken(self.problem(reason, detail))
    }

    fn problem(&self, reason: Reason, detail: &str) -> Broken {
        Broken {
            seq: self.expected,
            reason,
            detail: detail.to_owned(),
            segment: self.segment.clone(),
        }
    }

    /// Checks one record and moves past it, or says what is wrong with it.
    fn record(&mut self, line: &[u8]) -> Option<Broken> {
        if self.finished {
            return Some(self.problem(Reason::DataAfterFinal, "a record follows the final batch"));
        }
        if std::str::from_utf8(line).is_err() {
            return Some(self.problem(Reason::MalformedLine, "the line is not UTF-8"));
        }
        let Some(envelope) = parse_envelope(line) else {
            return Some(self.problem(
                Reason::MalformedLine,
                "the line does not start with the record envelope",
            ));
        };
        if envelope.seq != self.expected {
            return Some(self.problem(
                Reason::SeqMismatch,
                &format!(
                    "found seq {} where seq {} belongs",
                    envelope.seq, self.expected
                ),
            ));
        }
        if envelope.prev != self.prev {
            let detail = match self.expected.checked_sub(1) {
                Some(before) => format!("prev is not the hash of record {before}"),
                None => "the header's prev is not zero".to_owned(),
            };
            return Some(self.problem(Reason::PrevMismatch, &detail));
        }

        let (store_id, batch_events) = match (self.store, envelope.record_type) {
            (None, RecordType::Header) => match Header::parse(line, envelope.body) {
                Ok(header) => {
                    self.store = Some((header.store_id, header.batch_events));
                    (header.store_id, header.batch_events)
                }
                Err(HeaderError::Malformed(detail)) => {
                    return Some(self.problem(Reason::BadHeader, &detail));
                }
                Err(HeaderError::UnsupportedFormat(detail)) => {
                    return Some(self.problem(Reason::UnsupportedFormat, &detail));
                }
            },
            (None, _) => {
                return Some(self.problem(Reason::BadHeader, "the first record is not a header"));
            }
            (Some(_), RecordType::Header) => {
                return Some(self.problem(Reason::BadHeader, "a second header"));
            }
            (Some(store), _) => store,
        };
        let hash = record_hash(store_id, line);

        match envelope.record_type {
            RecordType::Header => {
                if let Some(checkpoint) = self.checkpoint
                    && checkpoint.store_id != store_id
                {
                    return Some(self.problem(
                        Reason::CheckpointOtherStore,
                        &format!(
                            "the checkpoint is for store {}, this is store {store_id}",
                            checkpoint.store_id
                        ),
                    ));
                }
                self.last_batch = hash;
            }
            RecordType::Event => {
                if event_record(envelope.body).is_none() {
                    return Some(self.problem(
                        Reason::MalformedLine,
                        "an event record must hold one JSON object as \"record\"",
                    ));
                }
                if self.batch_count >= u64::from(batch_events) {
                    return Some(self.problem(
                        Reason::BatchMismatch,
                        &format!("a batch record must follow every {batch_events} events"),
                    ));
                }
                self.batch_first.get_or_insert(self.expected);
                self.batch_count += 1;
                self.events += 1;
            }
            RecordType::Batch => {
                let batch = Batch {
                    store_id,
                    events: self
                        .batch_first
                        .map(|first| (first, self.expected.saturating_sub(1))),
                    count: self.batch_count,
                    head: self.prev,
                    prev_batch: self.last_batch,
                    last: true,
                };
                let not_last = Batch {
                    last: false,
                    ..batch
                };
                let last = if batch.line(self.expected, self.prev).as_bytes() == line {
                    true
                } else if not_last.line(self.expected, self.prev).as_bytes() == line {
                    false
                } else {
                    return Some(self.problem(
                        Reason::BatchMismatch,
                        "the batch does not describe the records before it",
                    ));
                };
                if !last && self.batch_count != u64::from(batch_events) {
                    return Some(self.problem(
                        Reason::BatchMismatch,
                        &format!("only the final batch may hold fewer than {batch_events} events"),
                    ));
                }
                self.finished = last;
                self.last_batch = hash;
                self.batch_first = None;
                self.batch_count = 0;
                self.batches += 1;
            }
        }

        if let Some(checkpoint) = self.checkpoint
            && checkpoint.seq == self.expected
        {
            if checkpoint.head != hash {
                return Some(self.problem(
                    Reason::CheckpointMismatch,
                    "the record differs from the one the checkpoint names",
                ));
            }
            self.checkpoint_matched = true;
        }
        self.prev = hash;
        self.expected = self.expected.saturating_add(1);
        None
    }

    /// Checks how the store ends, once every segment has been read.
    fn end(&self) -> Option<Broken> {
        if let Some(checkpoint) = self.checkpoint
            && checkpoint.seq >= self.expected
        {
            return Some(self.problem(
                Reason::ShorterThanCheckpoint,
                &format!(
                    "the store ends before seq {}, which the checkpoint names",
                    checkpoint.seq
                ),
            ));
        }
        if self.finished {
            return None;
        }
        Some(if self.batch_count > 0 {
            self.problem(
                Reason::UnbatchedEvents,
                &format!(
                    "the store ends with {} events no batch covers",
                    self.batch_count
                ),
            )
        } else {
            self.problem(Reason::NotFinal, "the store ends without its final batch")
        })
    }

    fn verified(&self) -> Verified {
        Verified {
            store_id: self.store.map_or(StoreId([0; 16]), |(id, _)| id),
            records: self.expected,
            events: self.events,
            batches: self.batches,
            segments: self.segments,
            head: Checkpoint {
                store_id: self.store.map_or(StoreId([0; 16]), |(id, _)| id),
                seq: self.expected.saturating_sub(1),
                head: self.prev,
            },
            checkpoint_matched: self.checkpoint_matched,
        }
    }
}

fn missing_first_segment(dir: &Path) -> io::Result<Outcome> {
    let (reason, detail) = if count_segment_files(dir)? == 0 {
        (Reason::NoSegments, "the directory holds no segment file")
    } else {
        (
            Reason::SegmentName,
            "the first segment is missing, or segments were renamed",
        )
    };
    Ok(Outcome::Broken(Broken {
        seq: 0,
        reason,
        detail: format!("{detail} (expected {})", segment_name(0)),
        segment: None,
    }))
}

/// A file named like a segment that the chain did not lead to.
fn stray_segments(dir: &Path, state: &State) -> io::Result<Option<Broken>> {
    let found = count_segment_files(dir)?;
    Ok((found != state.segments).then(|| {
        state.problem(
            Reason::SegmentName,
            &format!(
                "{} files are named like segments but the chain runs through {}",
                found, state.segments
            ),
        )
    }))
}

fn count_segment_files(dir: &Path) -> io::Result<u64> {
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        if entry?.file_name().to_string_lossy().starts_with("seg-") {
            count += 1;
        }
    }
    Ok(count)
}
