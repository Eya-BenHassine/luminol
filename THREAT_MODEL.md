# Threat model

It states what luminol intends to protect and against whom, so that later milestones can be
checked against it. The parser and rule defences against A3 exist as of v0.1. Against A1, the
hash chain, the checkpoint and the verifier exist as of v0.2 part 1; the signatures (part 2) and
everything for A2 are planned.

## Asset

**The log.** The stored events and alerts are the record of what happened on the network. Their
value is their integrity and completeness: an investigator must be able to trust that the log
shows everything luminol recorded, unmodified and in order.

The signing keys are a supporting asset: whoever holds them can produce logs that verify.

## Adversaries

### A1: an attacker with root who wants to erase traces

The attacker has compromised the machine that runs luminol, has root, and wants to remove or
rewrite the events that show the intrusion (MITRE ATT&CK T1070, indicator removal). They can read
and write every file on the host, including the log segments.

### A2: malicious log content aimed at an AI assistant

The attacker never touches the host. They send traffic whose fields (DNS names, TLS SNI, HTTP user
agents) contain text written as instructions, hoping that an AI assistant querying the log through
the MCP server will read that text and follow it. This is a prompt-injection attack delivered
through the log.

### A3: a crafted capture file aimed at the parser

The attacker controls the bytes of a capture luminol reads: a pcap from an untrusted source, or
traffic shaped to produce odd frames. Their goal is to make luminol crash, hang, or exhaust
memory, so that events are lost or the analyst stops trusting the tool.

## Implemented defences

These are true of the code today. All but the two store items are against A3.

- **Unsafe code is forbidden in every luminol crate.** `unsafe_code = "forbid"` is set in
  `[workspace.lints.rust]` in the root `Cargo.toml`, and every crate inherits it with
  `[lints] workspace = true`. The compiler rejects any violation.
- **`unwrap`, `expect`, `panic!` and slice indexing are denied outside tests.** The clippy lints
  `unwrap_used`, `expect_used`, `panic` and `indexing_slicing` are set to deny in
  `[workspace.lints.clippy]`; `clippy.toml` allows them in tests only. CI runs clippy with
  `-D warnings`.
- **The flow table is capped.** At most `--max-flows` TCP and UDP flows are tracked (1,000,000
  by default); packets of further flows are counted and reported instead of growing the table.
  This is in `crates/luminol-parse/src/summary.rs`.
- **Bad frames are counted, not fatal.** A frame that does not parse is counted as malformed and
  a well-formed frame luminol does not decode is counted as unsupported; reading continues with
  the next record. A file that ends inside a record, or holds a record that breaks the pcap
  format, yields the counts up to that point with the `truncated` flag set. A record that claims
  more bytes than luminol reads is reported separately, with its offset. A file that is
  neither a pcap nor a pcapng capture returns a typed error. This is in
  `crates/luminol-parse/src/capture.rs` and `summary.rs`.
- **The DNS parser is bounded.** Every loop in `crates/luminol-parse/src/dns.rs` is limited by
  the length of the message, by a number of entries (4 questions and 32 answers are reported)
  or by a number of compression jumps (32 per name). A compression pointer must lead to before
  the labels being read, which makes a pointer loop impossible. A message that breaks these
  rules produces no event and is counted.
- **TCP reassembly for TLS is bounded.** A stream is followed only if it opens with a TLS hello.
  Per direction luminol keeps at most one hello of 16 KiB, known to be too long from its
  four-byte header and then not buffered at all, and at most 32 out-of-order segments or 16 KiB
  of them. Over all connections it keeps at most 64 MiB; past that, a hello is reported as
  incomplete with the reason `memory_cap`. Buffers are freed once the hellos are read. At most
  two hellos are read per direction and each list in a ClientHello is cut at 64 entries. A
  hello that starts always ends as an event, the hello or the reason it could not be read.
  This is in `crates/luminol-parse/src/tls.rs`.
- **Text from packets is escaped before it is written.** DNS names, TLS server names and SSH banners
  are cut to 255 bytes and written as printable ASCII: every other byte, the backslash and a dot
  inside a label become `\xNN` (`crates/luminol-core/src/text.rs`). One event is always one line,
  and no name can forge an escape or a label boundary. This protects the format of the log. It does
  not stop a name from reading like an instruction; that is A2 and is addressed in v0.3.
- **Rules keep bounded state.** The port scan and SSH rules keep one small entry per TCP flow they
  count, and the readiness report one per TCP connection that carried a hello, so the flow table
  bounds them; a report line lists at most 8 server names. The DNS rule keeps one alert per
  distinct name and remembers at most 65,536 names; past that a name may be reported twice, and
  DNS alerts never outnumber DNS events. Rule files are read at start, at most 64 KiB each, and a
  file with an unknown field, detector or parameter, an out-of-range threshold or no ATT&CK tag is
  refused (`crates/luminol-detect/src/rule.rs`).
- **Property tests on the parser.** They run with `cargo test`, locally and in CI.
  `crates/luminol-parse/tests/summary.rs` holds seven: arbitrary bytes as a pcap or as a pcapng file
  never panic; arbitrary bytes as Ethernet or cooked frames never panic and every frame is counted;
  valid frames, and a valid pcapng file, with random bytes overwritten and the tail cut off never
  panic; the flow cap is never exceeded. `crates/luminol-parse/src/dns.rs` holds two: arbitrary
  bytes, and a valid response with bytes overwritten and the tail cut off, never panic and give
  bounded, printable output. `crates/luminol-parse/tests/events.rs` holds two: arbitrary payloads on
  port 53 are all counted and each event is one line of printable ASCII; arbitrary TCP segments give
  exactly one event per tracked flow, and every segment is in a tracked flow or counted as dropped.
  `crates/luminol-parse/tests/tls.rs` holds three: a ClientHello reads the same however its bytes
  are cut into TLS records and TCP segments, reordered and repeated; arbitrary streams never panic
  and every TLS event is counted; a valid handshake with bytes overwritten never panics.
  `crates/luminol-core/src/text.rs` holds two: escaping is reversible and its output is printable,
  and unescaping arbitrary text never panics. `crates/luminol-detect/tests/detectors.rs` holds
  one: arbitrary DNS events never make the DNS rule panic or raise more alerts than there are
  questions. Inputs are randomly generated, 256 cases per property per run (64 for those in
  `events.rs` and `tls.rs`). They are not a proof and not coverage-guided.
- **Memory per input is tested.** `crates/luminol-parse/tests/allocation.rs` counts every
  allocation and runs 512 hostile inputs per run through the whole parser: arbitrary bytes, pcap
  and pcapng headers followed by arbitrary records, records that claim lengths up to the cap and
  past it, and TLS streams whose record and message lengths are arbitrary. For each, the peak
  memory luminol allocates must stay under 1 MiB. With the limit lowered to 200 KiB the test
  fails, so it does measure what it claims. It covers inputs of the sizes it generates, a few
  KiB; it says nothing about the memory a large capture with many flows takes.

- **The store is a hash chain, pinned by a checkpoint kept off the host (A1).** Each record's
  `prev` is the SHA-256 of a fixed prefix, the store's random id and the exact bytes of the
  record before it, so editing, deleting, inserting or reordering a record, or moving one in
  from another store, breaks the chain. Batch records link to each other and are rebuilt byte
  for byte by the verifier. `luminol store` prints a checkpoint (store id, last seq, its hash);
  `luminol verify --checkpoint` reports a store that is another one, shorter, or different at
  that seq. On its own the chain proves nothing against A1, who can rebuild it; the checkpoint
  is what A1 cannot rebuild, as long as A1 cannot reach it. This is in
  `crates/luminol-store/`.
- **The verifier is hardened like the parser (A1 and A3).** The store's files are attacker
  input. The verifier reads one line at a time, at most 1 MiB each, keeps no state that grows
  with the store and stops at the first problem, reporting its seq and a stable reason code. It
  is under the same lints as the parser. `crates/luminol-store/tests/tamper.rs` holds one test
  per kind of change, each pinned to its reason and seq, and four properties: flipping or
  deleting any single byte of a store is always detected, and arbitrary or damaged segment files
  never panic. With the `prev` check disabled the flip property fails at once.
  `crates/luminol-store/tests/allocation.rs` checks that the peak memory of a verification stays
  under 256 KiB for stores of 10 and 20,000 events (measured: about 66 KiB, the read buffer)
  and under 2.25 MiB for 64 hostile segment files, among them lines up to 3 MiB. Both limits
  fail when lowered.

## Planned defences

### v0.2 part 2: signed batches (against A1)

- Each batch line is signed with hybridsig v1: ECDSA (secp256k1, SHA-256, RFC 6979, low-S)
  and ML-DSA-65, both over the same payload, which binds both public keys and a context string.
  A forger has to break both schemes. `luminol verify` will accept a batch only if both legs are
  valid, so stripping one does not help. Signatures go in separate files, so the chain format
  does not change.
- The Rust implementation must reproduce hybridsig's committed test vectors byte for byte. It
  will be pinned only to a hybridsig commit that is public and tagged.
- The signing seed is kept outside the repository, encrypted with a key derived from a
  passphrase (Argon2id, XChaCha20-Poly1305).
- Dependencies, stated as their own documentation states them: the `ml-dsa` crate says it has
  never been independently audited. The NCC Group audit of `k256` covered an older release, not
  the 0.14 series luminol would use.

Tamper-evident means detection, not prevention: an attacker with root can still destroy the log.
The claim is that they cannot alter it unnoticed.

### v0.3: MCP server hardened against log poisoning (against A2)

- The server is read-only: no tool writes to the store or to the host.
- Tools return structured data, never free text assembled from log fields.
- Every string that comes from a log is marked as untrusted data.
- A test suite replays poisoned logs that try to inject instructions.

## Known limits and open questions

These are stated now so they are not forgotten. Each needs a decision, and a line in this
document, before the matching milestone is called done.

### Parser (A3)

- **A full flow table hides new flows.** The flow table is capped (`--max-flows`, 1,000,000 by
  default) and never evicts. Once it is full, packets of flows it does not hold are counted in
  `flow_packets_dropped` and take no part in flow counts; that counter is packets, not flows,
  because telling the dropped flows apart would need the memory the cap protects. A crafted capture
  with more flows than the cap therefore makes later flows invisible, and the summary says so. A
  tracked TCP flow holds its addresses, counters, flags, at most one escaped SSH banner (up to 1,020
  characters) and, while it may still carry a TLS hello, the reassembly state described above;
  memory used per tracked flow has not been measured yet. The other state is bounded: one record
  buffer of at most 327,680 bytes and one counter per protocol luminol decodes.
- **Record length is capped, and an oversized record ends the read.** luminol frames records
  itself and buffers one at a time: a packet record may hold at most 262,144 bytes (libpcap's
  maximum snapshot length) and a pcapng block that luminol parses at most 327,680 bytes (the
  same plus 65,536 for the block's header and options). Blocks that carry no packet are skipped
  without being buffered. `pcap-file` is still a dependency, for its file header and pcapng block
  parsers and its list of link types; its readers are not used, so the 8,000,000-byte buffer
  limit of those readers plays no part. A record that claims more is reported
  with its offset, its claimed length and the number of bytes left unread, and reading stops
  there: the length may be corrupt, so the next record cannot be located reliably. An attacker
  who can insert such a record hides everything after it from luminol, though not silently.
- **A flood of DNS messages is a flood of events.** Each DNS message becomes one event of
  bounded size, and nothing limits how many a capture may hold. TCP flow events are bounded by
  the flow table.
- **The first copy of a byte wins.** When two segments carry different bytes for the same
  sequence numbers, luminol keeps the ones it read first and does not notice the conflict. The
  receiving host may keep the others. An attacker who controls the traffic can use this to show
  luminol a different hello from the one the server acts on.
- **TLS coverage stops at TCP.** QUIC and HTTP/3, DTLS and STARTTLS are not read, and with
  Encrypted Client Hello only the outer hello is. A readiness map built on these events says
  nothing about connections luminol did not read, and must say so.
- **A full flow table costs TLS events too.** A hello in a flow that is not tracked is not read
  and gives no event. Segments that start one are only counted (`tls_hello_segments_untracked`
  in the summary), so a flood of them cannot multiply the output.
- **Reassembly memory can be used up.** Over all connections, at most 64 MiB is held for hellos
  being reassembled. A capture with many connections that each send part of a hello and stop can
  fill it; until buffers are freed, every new hello is reported as incomplete with the reason
  `memory_cap` instead of being read. Their connections count as `unknown` in the readiness
  report, unless the ServerHello was still read and selected a post-quantum group, so the loss is
  visible, but those servers are not classified.
- **Rules see what the traffic shows, forged or not.** A port scan alert names the source
  address of the SYNs, which an attacker can spoof to blame another host. A scan slower than 50
  targets a minute, or spread over several source addresses, stays under the threshold, and so
  do SSH guesses made over fewer than 10 connections a minute or from many clients. DNS names in
  alerts are attacker-chosen text, escaped as in events. The readiness report believes the
  hellos it reads: whoever controls the traffic can make a server look ready or not. Rule files
  are trusted configuration: whoever can change them can turn rules off.
- **Rules hold their state and alerts until the capture ends.** The rules engine does not keep
  events, but it reports nothing before the capture ends: until then it holds one entry per TCP
  flow the port scan and SSH rules count and per TLS connection the readiness report reads, and
  every alert it will write. The flow table bounds the entries. It does not bound DNS alerts: one
  is held per suspicious name, and past 65,536 remembered names a name can be reported again, so
  a capture full of suspicious DNS questions makes this memory grow with their number. How much
  memory this takes has not been measured yet. Streaming the detectors, so that they report as
  events arrive, is planned for a later milestone and will remove this limit.
- **Flow tracking trusts the segments it sees.** Sequence numbers are not checked and flows
  never time out, so a forged segment (a RST from a third party, for example) changes what a
  `tcp_flow` event reports, and two connections that reuse an address and port pair are
  reported as one.
- **Dependencies are trusted.** The lints above cover luminol's own crates. `pcap-file` and
  `etherparse` do the byte-level decoding and are not covered by them; neither are `serde`,
  `serde_json` and `time`, which write the events and contain `unsafe` code of their own, nor
  `serde-saphyr` and its dependencies, which read the rule files (`serde-saphyr` forbids `unsafe`
  code; `encoding_rs`, `smallvec`, `arraydeque` and `simdutf8` under it do not). In
  `pcap-file` 3.0.0 the only `unsafe` code is in its buffered readers, which luminol does not call:
  it frames records itself and uses the crate's header and block parsers. A panic or memory-safety
  bug in a dependency is in scope for a report but is not prevented by anything luminol does today,
  beyond what the property tests happen to reach.
- **No time limit.** Reading is a single pass over the file and no input is known to make it
  loop, but nothing enforces an upper bound on run time.

### Store (A1)

- **Without a checkpoint, a rebuilt chain verifies.** Every hash can be recomputed by whoever can
  write the store, so a store changed and rebuilt, cut short with a new final batch, or replaced
  outright passes `luminol verify` unless a checkpoint is given. Until part 2, the store alone
  catches only accidental damage and changes that do not rebuild the chain.
- **Nothing after the checkpoint is pinned.** A checkpoint pins the record it names and everything
  before it. Records after it can be rewritten, cut off or added by A1 unnoticed. In v0.2 a store
  is written once and its checkpoint names its last record; a store that grows (live capture)
  will need checkpoints taken as it grows.
- **The checkpoint must really be away from the host.** A copy that A1 can change protects
  nothing: A1 rebuilds the store and writes a matching checkpoint.
- **Deletion.** Nothing stops A1 from deleting the store. Verify reports it missing; nothing
  restores it.
- **The header is the host's word.** `source_sha256` identifies the capture the store was written
  from but does not prove the capture genuine, and `created` comes from the host's clock.
- **SHA-256.** The chain assumes SHA-256 resists collisions and second preimages.
- **Stolen signing key (part 2).** If A1 can use the signing key (for example because it sits
  unlocked on the compromised host), they can rewrite the log and sign it again.
- **Events never recorded.** luminol cannot attest to traffic it did not see, or to events dropped
  before they reached the store.

### MCP server (A2)

- **The assistant itself.** Marking data as untrusted lowers the risk of prompt injection but
  cannot guarantee that a given model ignores it. The v0.3 tests measure what the server returns,
  not how every possible client behaves.

### Out of scope for now

- **Availability of the host.** Denial of service against the machine or the capture itself,
  as opposed to a crafted file handed to the parser, is not addressed.
