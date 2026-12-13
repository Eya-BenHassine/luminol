//! The bytes of a store: record lines and the hash that chains them.
//!
//! A record is one line of a segment file. Every line starts with the same envelope,
//! `{"seq":N,"prev":"<64 hex>","type":"<type>",`, which is read byte by byte rather than by a
//! JSON parser, so a duplicated key cannot make two readers see different values. The hash of
//! a record covers the exact bytes of its line, so there is no canonical form to get wrong.

use std::fmt;

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Value of the header's `format` field.
pub const FORMAT: &str = "luminol-store/1";

/// Prefix of every record hash. The NUL ends it, so no store id can extend it.
const RECORD_DOMAIN: &[u8] = b"luminol-store/v1/record\0";

/// Longest record line, newline excluded. The writer refuses longer lines and the verifier
/// stops at the first one, so neither ever buffers more.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Random identifier of a store, bound into the hash of each of its records so that a record
/// cannot be moved from one store to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StoreId(pub [u8; 16]);

/// SHA-256 of a record, as defined by [`record_hash`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordHash(pub [u8; 32]);

impl RecordHash {
    /// The `prev` of the header, which has no record before it.
    pub const ZERO: Self = Self([0; 32]);
}

impl fmt::Display for StoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Display for RecordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}

/// Reads exactly `N` bytes written as lowercase hex. Uppercase is refused: each value has one
/// spelling, so a line that verifies has one form.
#[must_use]
pub fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let [high, low] = pair else { return None };
        *byte = hex_digit(*high)? << 4 | hex_digit(*low)?;
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// SHA-256 of a file, read in pieces: a capture can be larger than memory.
pub fn sha256_file(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        let Some(piece) = buffer.get(..read).filter(|piece| !piece.is_empty()) else {
            break;
        };
        hasher.update(piece);
    }
    Ok(hasher.finalize().into())
}

/// `SHA-256("luminol-store/v1/record" || 0x00 || store_id || line)`, where `line` is the
/// record's bytes on disk without the newline that ends them.
#[must_use]
pub fn record_hash(store_id: StoreId, line: &[u8]) -> RecordHash {
    let mut hasher = Sha256::new();
    hasher.update(RECORD_DOMAIN);
    hasher.update(store_id.0);
    hasher.update(line);
    RecordHash(hasher.finalize().into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    Header,
    Event,
    Batch,
}

impl RecordType {
    const ALL: [Self; 3] = [Self::Header, Self::Event, Self::Batch];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Event => "event",
            Self::Batch => "batch",
        }
    }
}

/// The fields every record starts with, and the rest of its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub seq: u64,
    pub prev: RecordHash,
    pub record_type: RecordType,
    /// The bytes after the envelope, up to and including the closing brace.
    pub body: &'a [u8],
}

/// `{"seq":N,"prev":"<hex>","type":"<type>",`, the start of every record line.
#[must_use]
pub fn envelope(seq: u64, prev: RecordHash, record_type: RecordType) -> String {
    format!(
        r#"{{"seq":{seq},"prev":"{prev}","type":"{}","#,
        record_type.as_str()
    )
}

/// Reads the envelope of a line. Returns `None` unless the line starts exactly as
/// [`envelope`] writes it and ends with a closing brace.
#[must_use]
pub fn parse_envelope(line: &[u8]) -> Option<Envelope<'_>> {
    let rest = line.strip_prefix(br#"{"seq":"#)?;
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (number, rest) = rest.split_at_checked(digits)?;
    if number.is_empty() || (number.len() > 1 && number.first() == Some(&b'0')) {
        return None;
    }
    let seq = std::str::from_utf8(number).ok()?.parse().ok()?;

    let rest = rest.strip_prefix(br#","prev":""#)?;
    let (hex, rest) = rest.split_at_checked(64)?;
    let prev = RecordHash(parse_hex(std::str::from_utf8(hex).ok()?)?);

    let rest = rest.strip_prefix(br#"","type":""#)?;
    let (record_type, body) = RecordType::ALL.into_iter().find_map(|record_type| {
        let body = rest
            .strip_prefix(record_type.as_str().as_bytes())?
            .strip_prefix(br#"","#)?;
        Some((record_type, body))
    })?;
    if body.last() != Some(&b'}') {
        return None;
    }
    Some(Envelope {
        seq,
        prev,
        record_type,
        body,
    })
}

/// The first record of a store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub store_id: StoreId,
    /// Events per batch; only the final batch may hold fewer.
    pub batch_events: u32,
    /// Version of luminol that wrote the store.
    pub luminol: String,
    /// SHA-256 of the capture file the events come from. It identifies the file; it does not
    /// prove the file is genuine.
    pub source_sha256: [u8; 32],
    /// When the store was created, by the clock of the host that wrote it.
    pub created: String,
}

/// Why a header line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderError {
    Malformed(String),
    UnsupportedFormat(String),
}

impl Header {
    /// The header's line, newline excluded, or `None` if a text field holds a character that
    /// would need escaping in JSON.
    #[must_use]
    pub fn line(&self) -> Option<String> {
        if !is_plain(&self.luminol) || !is_plain(&self.created) {
            return None;
        }
        Some(format!(
            r#"{}"format":"{FORMAT}","store_id":"{}","batch_events":{},"luminol":"{}","source_sha256":"{}","created":"{}"}}"#,
            envelope(0, RecordHash::ZERO, RecordType::Header),
            self.store_id,
            self.batch_events,
            self.luminol,
            RecordHash(self.source_sha256),
            self.created,
        ))
    }

    /// Reads a header from the body of its envelope. `line` is the whole line, which must be
    /// exactly what [`Header::line`] writes for the values read.
    pub fn parse(line: &[u8], body: &[u8]) -> Result<Self, HeaderError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            format: String,
            store_id: String,
            batch_events: u32,
            luminol: String,
            source_sha256: String,
            created: String,
        }

        let mut object = Vec::with_capacity(body.len() + 1);
        object.push(b'{');
        object.extend_from_slice(body);
        let fields: Fields = serde_json::from_slice(&object)
            .map_err(|err| HeaderError::Malformed(format!("not a valid header: {err}")))?;
        if fields.format != FORMAT {
            return Err(HeaderError::UnsupportedFormat(format!(
                "format {:?} is not {FORMAT}",
                fields.format.escape_debug().to_string()
            )));
        }
        let header = Self {
            store_id: StoreId(
                parse_hex(&fields.store_id)
                    .ok_or_else(|| HeaderError::Malformed("store_id is not 32 hex".into()))?,
            ),
            batch_events: fields.batch_events,
            luminol: fields.luminol,
            source_sha256: parse_hex(&fields.source_sha256)
                .ok_or_else(|| HeaderError::Malformed("source_sha256 is not 64 hex".into()))?,
            created: fields.created,
        };
        if header.batch_events == 0 {
            return Err(HeaderError::Malformed("batch_events is 0".into()));
        }
        if header.line().as_deref().map(str::as_bytes) != Some(line) {
            return Err(HeaderError::Malformed(
                "the header is not written in its one canonical form".into(),
            ));
        }
        Ok(header)
    }
}

/// Printable ASCII other than the quote and the backslash: text JSON writes as it is.
fn is_plain(text: &str) -> bool {
    text.bytes()
        .all(|byte| (0x20..0x7f).contains(&byte) && byte != b'"' && byte != b'\\')
}

/// A batch record: it closes a run of events and links to the batch before it. In a later
/// version each batch line is signed, so this is the record a signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Batch {
    pub store_id: StoreId,
    /// First and last event of the batch; `None` for a final batch with no events.
    pub events: Option<(u64, u64)>,
    pub count: u64,
    /// Hash of the record before the batch: the last event, or for an empty batch whatever
    /// came before it.
    pub head: RecordHash,
    /// Hash of the previous batch record, or of the header for the first batch.
    pub prev_batch: RecordHash,
    /// The last record of the store.
    pub last: bool,
}

impl Batch {
    /// The batch's line at `seq`, newline excluded.
    #[must_use]
    pub fn line(&self, seq: u64, prev: RecordHash) -> String {
        let (first, last) = match self.events {
            Some((first, last)) => (first.to_string(), last.to_string()),
            None => ("null".to_owned(), "null".to_owned()),
        };
        format!(
            r#"{}"store_id":"{}","first_seq":{first},"last_seq":{last},"count":{},"head":"{}","prev_batch":"{}","final":{}}}"#,
            envelope(seq, prev, RecordType::Batch),
            self.store_id,
            self.count,
            self.head,
            self.prev_batch,
            self.last,
        )
    }
}

/// An event's line at `seq`, newline excluded: the envelope, then the event's own JSON line,
/// byte for byte, as `record`.
#[must_use]
pub fn event_line(seq: u64, prev: RecordHash, record: &[u8]) -> Vec<u8> {
    let envelope = envelope(seq, prev, RecordType::Event);
    let mut line = Vec::with_capacity(envelope.len() + record.len() + 11);
    line.extend_from_slice(envelope.as_bytes());
    line.extend_from_slice(br#""record":"#);
    line.extend_from_slice(record);
    line.push(b'}');
    line
}

/// The event's own JSON line inside an event record's body, if the body is `"record":` and a
/// JSON object, then the closing brace.
#[must_use]
pub fn event_record(body: &[u8]) -> Option<&[u8]> {
    let record = body.strip_prefix(br#""record":"#)?.strip_suffix(b"}")?;
    is_json_object(record).then_some(record)
}

/// True if `bytes` is one JSON object and nothing else. Checked without building it.
#[must_use]
pub fn is_json_object(bytes: &[u8]) -> bool {
    bytes.first() == Some(&b'{') && serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: StoreId = StoreId([0x11; 16]);

    #[test]
    fn the_hash_is_pinned() {
        // Computed independently: sha256(b"luminol-store/v1/record\0" + b"\x11" * 16 + b"{}").
        assert_eq!(
            record_hash(STORE, b"{}").to_string(),
            "900fee54f279e018b248873bb40039fcd88b3410f1dcf10402973661a8333969"
        );
    }

    #[test]
    fn the_store_id_changes_the_hash() {
        assert_ne!(
            record_hash(STORE, b"{}"),
            record_hash(StoreId([0x12; 16]), b"{}")
        );
    }

    #[test]
    fn an_envelope_reads_back() {
        let prev = RecordHash([0xab; 32]);
        let line = event_line(42, prev, br#"{"v":1}"#);
        let parsed = parse_envelope(&line).unwrap();
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.prev, prev);
        assert_eq!(parsed.record_type, RecordType::Event);
        assert_eq!(event_record(parsed.body), Some(&br#"{"v":1}"#[..]));
    }

    #[test]
    fn envelopes_with_another_spelling_are_refused() {
        let zero = "0".repeat(64);
        for line in [
            format!(r#"{{"seq":01,"prev":"{zero}","type":"event","record":{{}}}}"#),
            format!(r#"{{"seq":-1,"prev":"{zero}","type":"event","record":{{}}}}"#),
            format!(
                r#"{{"seq":18446744073709551616,"prev":"{zero}","type":"event","record":{{}}}}"#
            ),
            format!(
                r#"{{"seq":1,"prev":"{}","type":"event","record":{{}}}}"#,
                "A".repeat(64)
            ),
            format!(r#"{{"seq":1,"prev":"{zero}0","type":"event","record":{{}}}}"#),
            format!(r#"{{ "seq":1,"prev":"{zero}","type":"event","record":{{}}}}"#),
            format!(r#"{{"seq":1,"prev":"{zero}","type":"alert","record":{{}}}}"#),
        ] {
            assert_eq!(parse_envelope(line.as_bytes()), None, "{line}");
        }
    }

    #[test]
    fn an_event_body_must_hold_one_object() {
        assert!(event_record(br#""record":{"a":1}}"#).is_some());
        for body in [
            &br#""record":[1]}"#[..],
            br#""record":{"a":1},"prev":"x"}"#,
            br#""prev":"x","record":{}}"#,
            br#""record":{"a":}}"#,
            br#""record":{}"#,
        ] {
            assert_eq!(event_record(body), None);
        }
    }

    fn header() -> Header {
        Header {
            store_id: STORE,
            batch_events: 4,
            luminol: "0.1.0".into(),
            source_sha256: [0x22; 32],
            created: "2026-12-13T10:00:00.000000000Z".into(),
        }
    }

    #[test]
    fn a_header_line_is_pinned_and_reads_back() {
        let line = header().line().unwrap();
        assert_eq!(
            line,
            format!(
                concat!(
                    r#"{{"seq":0,"prev":"{zero}","type":"header","format":"luminol-store/1","#,
                    r#""store_id":"11111111111111111111111111111111","batch_events":4,"#,
                    r#""luminol":"0.1.0","source_sha256":"{source}","#,
                    r#""created":"2026-12-13T10:00:00.000000000Z"}}"#
                ),
                zero = "0".repeat(64),
                source = "22".repeat(32)
            )
        );
        let envelope = parse_envelope(line.as_bytes()).unwrap();
        assert_eq!(Header::parse(line.as_bytes(), envelope.body), Ok(header()));
    }

    #[test]
    fn a_header_in_another_form_is_refused() {
        let line = header().line().unwrap();
        let respaced = line.replace(r#""batch_events":4"#, r#""batch_events": 4"#);
        let escaped = line.replace("0.1.0", "\\u0030.1.0");
        let reordered = line.replace(
            r#""batch_events":4,"luminol":"0.1.0""#,
            r#""luminol":"0.1.0","batch_events":4"#,
        );
        for text in [respaced, escaped, reordered] {
            let envelope = parse_envelope(text.as_bytes()).unwrap();
            assert!(matches!(
                Header::parse(text.as_bytes(), envelope.body),
                Err(HeaderError::Malformed(_))
            ));
        }

        let other = line.replace(FORMAT, "luminol-store/2");
        let envelope = parse_envelope(other.as_bytes()).unwrap();
        assert!(matches!(
            Header::parse(other.as_bytes(), envelope.body),
            Err(HeaderError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn text_that_needs_escaping_gives_no_header() {
        let mut quoted = header();
        quoted.luminol = "0.1\"".into();
        assert_eq!(quoted.line(), None);
    }

    #[test]
    fn a_batch_line_is_pinned() {
        let batch = Batch {
            store_id: STORE,
            events: Some((1, 4)),
            count: 4,
            head: RecordHash([0x33; 32]),
            prev_batch: RecordHash([0x44; 32]),
            last: false,
        };
        let line = batch.line(5, RecordHash([0x33; 32]));
        assert_eq!(
            line,
            format!(
                concat!(
                    r#"{{"seq":5,"prev":"{head}","type":"batch","#,
                    r#""store_id":"11111111111111111111111111111111","first_seq":1,"last_seq":4,"#,
                    r#""count":4,"head":"{head}","prev_batch":"{prev}","final":false}}"#
                ),
                head = "33".repeat(32),
                prev = "44".repeat(32)
            )
        );
        let empty = Batch {
            events: None,
            count: 0,
            last: true,
            ..batch
        };
        assert!(
            empty
                .line(5, RecordHash([0x33; 32]))
                .contains(r#""first_seq":null,"last_seq":null,"count":0,"#)
        );
    }
}
