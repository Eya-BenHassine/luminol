//! Finds TLS hello messages in a TCP stream and reads what they say in clear text.
//!
//! Nothing here decrypts anything: ClientHello and ServerHello travel unencrypted, in TLS 1.3
//! as in earlier versions. The bytes come from whoever sent them, so every buffer has a cap and
//! every loop is bounded by the bytes it consumes.

use luminol_core::{
    Group, HelloDirection, IncompleteReason, MAX_NAME_BYTES, escape, tls_version_name,
};

/// Most bytes of one hello message that luminol buffers, the four-byte handshake header
/// included and TLS record headers not counted. A longer hello is reported as incomplete.
pub const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Most out-of-order TCP segments kept per direction while an earlier one is awaited.
pub const MAX_PENDING_SEGMENTS: usize = 32;

/// Most bytes of out-of-order segments kept per direction.
pub const MAX_PENDING_BYTES: usize = MAX_HANDSHAKE_BYTES;

/// Most entries reported from each list of a ClientHello: supported groups, key shares and
/// supported versions.
pub const MAX_TLS_LIST_ENTRIES: usize = 64;

/// A ClientHello and, after a HelloRetryRequest, a second one; likewise for the server.
const MAX_HELLOS: u8 = 2;

const RECORD_HEADER_LEN: usize = 5;
const HANDSHAKE_HEADER_LEN: usize = 4;

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

/// Largest plaintext record (RFC 8446, section 5.1).
const MAX_PLAINTEXT_BYTES: usize = 1 << 14;
/// Largest protected record: TLS 1.2 allows 2048 bytes on top of the plaintext (RFC 5246,
/// section 6.2.3), which is more than TLS 1.3 does.
const MAX_RECORD_BYTES: usize = MAX_PLAINTEXT_BYTES + 2048;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;

/// The random value that marks a ServerHello as a HelloRetryRequest: the SHA-256 digest of
/// "HelloRetryRequest" (RFC 8446, section 4.1.3).
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Memory left for reassembly over every connection of a capture.
pub(crate) struct Budget {
    left: usize,
}

impl Budget {
    pub(crate) fn new(bytes: usize) -> Self {
        Self { left: bytes }
    }

    fn take(&mut self, bytes: usize) -> bool {
        match self.left.checked_sub(bytes) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }

    fn give(&mut self, bytes: usize) {
        self.left = self.left.saturating_add(bytes);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub legacy_version: String,
    pub supported_versions: Vec<String>,
    pub sni: Option<String>,
    pub sni_truncated: bool,
    pub supported_groups: Vec<Group>,
    pub key_share_groups: Vec<Group>,
    pub lists_truncated: bool,
    pub segments: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerHello {
    pub version: String,
    pub hello_retry_request: bool,
    pub selected_group: Option<Group>,
}

/// What reading one direction of a connection turned up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    Incomplete {
        direction: HelloDirection,
        reason: IncompleteReason,
        bytes_buffered: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Nothing read yet: the stream is followed only if it opens with a hello.
    Sniffing,
    /// A hello has started and its bytes are being kept. From here on, the hello ends as an
    /// event: the hello itself, or the reason it could not be read.
    Collecting,
    /// Between hellos: records are stepped over by their length and nothing is kept.
    Skipping,
    Done,
}

/// Reads TLS records from bytes that arrive in order, and collects hello messages, which may
/// be spread over several records.
struct Reader {
    state: State,
    header: [u8; RECORD_HEADER_LEN],
    header_len: usize,
    /// Bytes of the current record's body still to come.
    record_left: usize,
    record_is_handshake: bool,
    /// The hello being collected, from its handshake header on.
    message: Vec<u8>,
    /// TCP segments that brought bytes of `message`.
    segments: u32,
    hellos: u8,
}

impl Reader {
    fn new() -> Self {
        Self {
            state: State::Sniffing,
            header: [0; RECORD_HEADER_LEN],
            header_len: 0,
            record_left: 0,
            record_is_handshake: false,
            message: Vec::new(),
            segments: 0,
            hellos: 0,
        }
    }

    /// Takes the payload of one TCP segment, or the part of it that is new.
    fn feed(&mut self, mut bytes: &[u8], budget: &mut Budget, out: &mut Vec<Found>) {
        // A segment counts once for each hello it brings bytes of.
        let mut counted = false;
        while !bytes.is_empty() && self.state != State::Done {
            if self.record_left == 0 {
                let wanted = RECORD_HEADER_LEN - self.header_len;
                let Some((taken, rest)) = bytes.split_at_checked(wanted.min(bytes.len())) else {
                    return;
                };
                let end = self.header_len + taken.len();
                if let Some(slot) = self.header.get_mut(self.header_len..end) {
                    slot.copy_from_slice(taken);
                }
                self.header_len = end;
                bytes = rest;
                if self.header_len == RECORD_HEADER_LEN {
                    self.header_len = 0;
                    self.start_record(budget, out);
                }
                continue;
            }

            let Some((body, rest)) = bytes.split_at_checked(self.record_left.min(bytes.len()))
            else {
                return;
            };
            self.record_left -= body.len();
            bytes = rest;
            if self.record_is_handshake {
                self.handshake(body, &mut counted, budget, out);
            }
        }
    }

    fn start_record(&mut self, budget: &mut Budget, out: &mut Vec<Found>) {
        let [kind, major, minor, high, low] = self.header;
        let length = usize::from(u16::from_be_bytes([high, low]));
        // Every TLS version writes 3 here, and at most 4 as the minor number.
        let framed = major == 3 && minor <= 4 && length <= MAX_RECORD_BYTES;
        let handshake = kind == HANDSHAKE && framed && (1..=MAX_PLAINTEXT_BYTES).contains(&length);

        match self.state {
            // No port is assumed: a stream is taken for TLS when it opens like TLS.
            State::Sniffing if !handshake => self.state = State::Done,
            // A handshake message cannot be interleaved with records of another type.
            State::Collecting if !handshake => {
                self.fail(IncompleteReason::ParseError, budget, out);
            }
            State::Skipping
                if !framed || !(CHANGE_CIPHER_SPEC..=APPLICATION_DATA).contains(&kind) =>
            {
                self.state = State::Done;
            }
            State::Done => {}
            State::Sniffing | State::Collecting | State::Skipping => {
                self.record_left = length;
                self.record_is_handshake = kind == HANDSHAKE;
            }
        }
    }

    /// Takes bytes from the body of a handshake record.
    fn handshake(
        &mut self,
        mut bytes: &[u8],
        counted: &mut bool,
        budget: &mut Budget,
        out: &mut Vec<Found>,
    ) {
        while let Some(&first) = bytes.first() {
            match self.state {
                State::Done => return,
                State::Collecting => {}
                // The first byte of a handshake message is its type. Any other message than a
                // hello means the hellos are over, or that this was never a hello.
                State::Sniffing | State::Skipping => {
                    if !matches!(first, CLIENT_HELLO | SERVER_HELLO) {
                        self.state = State::Done;
                        return;
                    }
                    self.state = State::Collecting;
                    self.segments = 0;
                    *counted = false;
                }
            }

            let wanted = self
                .message_len()
                .unwrap_or(HANDSHAKE_HEADER_LEN)
                .saturating_sub(self.message.len());
            let Some((taken, rest)) = bytes.split_at_checked(wanted.min(bytes.len())) else {
                return;
            };
            if !budget.take(taken.len()) {
                return self.fail(IncompleteReason::MemoryCap, budget, out);
            }
            self.message.extend_from_slice(taken);
            bytes = rest;
            if !*counted {
                *counted = true;
                self.segments += 1;
            }

            match self.message_len() {
                // Known as soon as the header is, so an oversized hello is never buffered.
                Some(total) if total > MAX_HANDSHAKE_BYTES => {
                    return self.fail(IncompleteReason::CapExceeded, budget, out);
                }
                Some(total) if self.message.len() == total => self.complete(budget, out),
                _ => {}
            }
        }
    }

    /// Length of the message being collected, header included, once the header is whole.
    fn message_len(&self) -> Option<usize> {
        match self.message.get(..HANDSHAKE_HEADER_LEN)? {
            [_, high, middle, low] => Some(
                HANDSHAKE_HEADER_LEN
                    + (usize::from(*high) << 16 | usize::from(*middle) << 8 | usize::from(*low)),
            ),
            _ => None,
        }
    }

    fn complete(&mut self, budget: &mut Budget, out: &mut Vec<Found>) {
        let body = self.message.get(HANDSHAKE_HEADER_LEN..).unwrap_or_default();
        let found = if self.message.first() == Some(&CLIENT_HELLO) {
            parse_client_hello(body, self.segments).map(Found::ClientHello)
        } else {
            parse_server_hello(body).map(Found::ServerHello)
        };
        let Some(found) = found else {
            return self.fail(IncompleteReason::ParseError, budget, out);
        };

        out.push(found);
        self.release(budget);
        self.hellos += 1;
        self.state = if self.hellos < MAX_HELLOS {
            State::Skipping
        } else {
            State::Done
        };
    }

    fn fail(&mut self, reason: IncompleteReason, budget: &mut Budget, out: &mut Vec<Found>) {
        out.push(self.incomplete(reason));
        self.release(budget);
        self.state = State::Done;
    }

    fn incomplete(&self, reason: IncompleteReason) -> Found {
        Found::Incomplete {
            direction: if self.message.first() == Some(&SERVER_HELLO) {
                HelloDirection::ServerToClient
            } else {
                HelloDirection::ClientToServer
            },
            reason,
            bytes_buffered: u32::try_from(self.message.len()).unwrap_or(u32::MAX),
        }
    }

    fn release(&mut self, budget: &mut Budget) {
        budget.give(self.message.len());
        self.message = Vec::new();
    }
}

/// One direction of a TCP connection: puts its segments back in order and reads the hellos.
pub(crate) struct HelloStream {
    /// Sequence number of the next byte to read. Unknown until a SYN or the first data is seen.
    next_sequence: Option<u32>,
    /// Segments that arrived ahead of a missing one.
    pending: Vec<(u32, Vec<u8>)>,
    pending_bytes: usize,
    reader: Reader,
}

impl HelloStream {
    pub(crate) fn new() -> Self {
        Self {
            next_sequence: None,
            pending: Vec::new(),
            pending_bytes: 0,
            reader: Reader::new(),
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        self.reader.state == State::Done
    }

    /// A SYN was seen: the stream starts one past its sequence number.
    pub(crate) fn syn(&mut self, sequence: u32) {
        self.next_sequence.get_or_insert(sequence.wrapping_add(1));
    }

    /// Takes the payload of a segment whose first byte has the given sequence number.
    ///
    /// When no SYN was seen, the first payload seen is taken as the start of the stream.
    pub(crate) fn data(
        &mut self,
        sequence: u32,
        payload: &[u8],
        budget: &mut Budget,
        out: &mut Vec<Found>,
    ) {
        if self.is_done() || payload.is_empty() {
            return;
        }
        let next = *self.next_sequence.get_or_insert(sequence);

        if is_ahead(sequence, next) {
            let known = self
                .pending
                .iter()
                .any(|(start, held)| *start == sequence && held.len() >= payload.len());
            if known {
                return;
            }
            let fits = self.pending.len() < MAX_PENDING_SEGMENTS
                && self.pending_bytes + payload.len() <= MAX_PENDING_BYTES;
            if !fits {
                return self.give_up(IncompleteReason::Gap, budget, out);
            }
            if !budget.take(payload.len()) {
                return self.give_up(IncompleteReason::MemoryCap, budget, out);
            }
            self.pending_bytes += payload.len();
            self.pending.push((sequence, payload.to_vec()));
            return;
        }

        self.deliver(sequence, payload, budget, out);
        // A segment that filled a gap may make held ones readable, one after the other.
        while !self.is_done() {
            let Some(next) = self.next_sequence else {
                break;
            };
            let Some(index) = self
                .pending
                .iter()
                .position(|(start, _)| !is_ahead(*start, next))
            else {
                break;
            };
            let (start, held) = self.pending.swap_remove(index);
            self.pending_bytes -= held.len();
            budget.give(held.len());
            self.deliver(start, &held, budget, out);
        }
        if self.is_done() {
            self.drop_pending(budget);
        }
    }

    /// Reads the part of a segment that lies at or after the next byte expected, if any: a
    /// retransmission brings nothing new, or only its tail.
    fn deliver(
        &mut self,
        sequence: u32,
        payload: &[u8],
        budget: &mut Budget,
        out: &mut Vec<Found>,
    ) {
        let Some(next) = self.next_sequence else {
            return;
        };
        let already_read = next.wrapping_sub(sequence) as usize;
        let Some(fresh) = payload
            .get(already_read..)
            .filter(|fresh| !fresh.is_empty())
        else {
            return;
        };
        self.next_sequence = Some(next.wrapping_add(fresh.len() as u32));
        self.reader.feed(fresh, budget, out);
    }

    /// Stops following the stream. A hello that was being collected is reported as incomplete.
    fn give_up(&mut self, reason: IncompleteReason, budget: &mut Budget, out: &mut Vec<Found>) {
        if self.reader.state == State::Collecting {
            self.reader.fail(reason, budget, out);
        }
        self.reader.state = State::Done;
        self.drop_pending(budget);
    }

    /// Stops following the stream unless a hello is being collected, which is left to finish.
    pub(crate) fn stop_between_hellos(&mut self, budget: &mut Budget) {
        if self.reader.state != State::Collecting {
            self.reader.state = State::Done;
            self.drop_pending(budget);
        }
    }

    /// The capture is over: a hello still being collected is reported as incomplete.
    pub(crate) fn end(&mut self, out: &mut Vec<Found>) {
        if self.reader.state == State::Collecting {
            out.push(self.reader.incomplete(if self.pending.is_empty() {
                IncompleteReason::CaptureEnded
            } else {
                IncompleteReason::Gap
            }));
        }
        self.reader.state = State::Done;
    }

    fn drop_pending(&mut self, budget: &mut Budget) {
        budget.give(self.pending_bytes);
        self.pending_bytes = 0;
        self.pending = Vec::new();
    }
}

/// Whether `sequence` lies after `next`, in sequence-number arithmetic (RFC 9293, 3.4).
fn is_ahead(sequence: u32, next: u32) -> bool {
    let distance = sequence.wrapping_sub(next);
    distance != 0 && distance < 1 << 31
}

/// Whether a TCP payload opens with a TLS record that starts a hello, and which one.
///
/// This is for a segment of a flow that is not being followed, where one segment is all there
/// is to go by.
pub(crate) fn hello_start(payload: &[u8]) -> Option<HelloDirection> {
    let &[kind, major, minor, high, low, message, ..] = payload else {
        return None;
    };
    let length = usize::from(u16::from_be_bytes([high, low]));
    if kind != HANDSHAKE || major != 3 || minor > 4 || !(1..=MAX_PLAINTEXT_BYTES).contains(&length)
    {
        return None;
    }
    match message {
        CLIENT_HELLO => Some(HelloDirection::ClientToServer),
        SERVER_HELLO => Some(HelloDirection::ServerToClient),
        _ => None,
    }
}

/// Reads fields off the front of a byte slice.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    /// A field preceded by its length on one byte.
    fn prefixed8(&mut self) -> Option<Fields<'a>> {
        let len = usize::from(self.u8()?);
        self.take(len).map(Fields)
    }

    /// A field preceded by its length on two bytes.
    fn prefixed16(&mut self) -> Option<Fields<'a>> {
        let len = usize::from(self.u16()?);
        self.take(len).map(Fields)
    }
}

/// Appends to `list` unless it is full, in which case the entry is dropped and flagged.
fn push_capped<T>(list: &mut Vec<T>, entry: T, truncated: &mut bool) {
    if list.len() < MAX_TLS_LIST_ENTRIES {
        list.push(entry);
    } else {
        *truncated = true;
    }
}

/// Parses the body of a ClientHello (RFC 8446, section 4.1.2; the layout is the same in
/// earlier versions). An extension that appears twice is read the first time only.
fn parse_client_hello(body: &[u8], segments: u32) -> Option<ClientHello> {
    let mut body = Fields(body);
    let legacy_version = body.u16()?;
    body.take(32)?; // random
    body.prefixed8()?; // session id
    body.prefixed16()?; // cipher suites
    body.prefixed8()?; // compression methods

    let mut hello = ClientHello {
        legacy_version: tls_version_name(legacy_version),
        supported_versions: Vec::new(),
        sni: None,
        sni_truncated: false,
        supported_groups: Vec::new(),
        key_share_groups: Vec::new(),
        lists_truncated: false,
        segments,
    };
    // Before TLS 1.2 a hello could end here, with no extensions at all.
    if body.is_empty() {
        return Some(hello);
    }

    let mut extensions = body.prefixed16()?;
    let (mut groups_seen, mut versions_seen, mut shares_seen) = (false, false, false);
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut data = extensions.prefixed16()?;
        match kind {
            EXT_SERVER_NAME if hello.sni.is_none() => {
                let mut names = data.prefixed16()?;
                while !names.is_empty() {
                    let name_type = names.u8()?;
                    let name = names.prefixed16()?;
                    // Type 0 is a host name, the only type ever defined.
                    if name_type == 0 {
                        let name = escape(name.0, MAX_NAME_BYTES);
                        hello.sni = Some(name.text);
                        hello.sni_truncated = name.truncated;
                        break;
                    }
                }
            }
            EXT_SUPPORTED_GROUPS if !groups_seen => {
                groups_seen = true;
                let mut groups = data.prefixed16()?;
                while !groups.is_empty() {
                    let group = Group::from_id(groups.u16()?);
                    push_capped(
                        &mut hello.supported_groups,
                        group,
                        &mut hello.lists_truncated,
                    );
                }
            }
            EXT_SUPPORTED_VERSIONS if !versions_seen => {
                versions_seen = true;
                let mut versions = data.prefixed8()?;
                while !versions.is_empty() {
                    let version = tls_version_name(versions.u16()?);
                    push_capped(
                        &mut hello.supported_versions,
                        version,
                        &mut hello.lists_truncated,
                    );
                }
            }
            EXT_KEY_SHARE if !shares_seen => {
                shares_seen = true;
                let mut shares = data.prefixed16()?;
                while !shares.is_empty() {
                    let group = Group::from_id(shares.u16()?);
                    shares.prefixed16()?; // the key itself
                    push_capped(
                        &mut hello.key_share_groups,
                        group,
                        &mut hello.lists_truncated,
                    );
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

/// Parses the body of a ServerHello or HelloRetryRequest (RFC 8446, sections 4.1.3 and 4.1.4).
fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut body = Fields(body);
    let legacy_version = body.u16()?;
    let random = body.take(32)?;
    body.prefixed8()?; // session id
    body.u16()?; // cipher suite
    body.u8()?; // compression method

    let mut version = legacy_version;
    let mut selected_group = None;
    if !body.is_empty() {
        let mut extensions = body.prefixed16()?;
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let mut data = extensions.prefixed16()?;
            match kind {
                EXT_SUPPORTED_VERSIONS => version = data.u16()?,
                // A ServerHello carries the group and a key; a HelloRetryRequest only the
                // group it asks for. Either way the group comes first.
                EXT_KEY_SHARE if selected_group.is_none() => {
                    selected_group = Some(Group::from_id(data.u16()?));
                }
                _ => {}
            }
        }
    }

    Some(ServerHello {
        version: tls_version_name(version),
        hello_retry_request: random == HELLO_RETRY_REQUEST_RANDOM,
        selected_group,
    })
}
