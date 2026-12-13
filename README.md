# luminol

luminol is a small SIEM pipeline written in Rust. It is designed to read network traffic, extract
events, run detection rules over them, and store the results in a log that cannot be quietly edited
afterwards. The name comes from the chemical that reveals traces at a crime scene: the goal is to
reveal traces in network traffic and to make sure nobody can wipe them later.

Pipeline: **capture → parse → detect → store (tamper-evident) → query (MCP)**.

> **Status: v0.1, the offline pipeline, is done; v0.2 is in progress.** luminol can read a
> capture file, count its packets, protocols and flows, report the DNS messages, TCP connections
> and TLS hellos in it as events, run three detection rules over them and report the post-quantum
> readiness of each TLS server. It can write those events to a hash-chained store and verify the
> store against a checkpoint kept off the host. The store is not signed yet, so without that
> checkpoint it only catches accidental damage and edits that do not rebuild the chain. The MCP
> server does not exist yet. Detection rate, false positives and throughput are not measured yet.
> See [What works today](#what-works-today) and [Milestones](#milestones).

## What it is designed to do

The first is half built: the hash chain, the checkpoint and the offline verifier exist (see
[Store and verify](#store-and-verify)), the signatures do not. The second exists as a per-server
report (see [Post-quantum readiness](#post-quantum-readiness)). The third is not built yet; the
milestones say when each lands.

1. **Tamper-evident storage.** Every event is appended to a hash-chained log, and each batch will
   be signed with a hybrid signature: ECDSA (secp256k1, SHA-256) together with ML-DSA-65. Until
   the signatures exist, the chain is only tamper-evident against someone who cannot also change
   the checkpoint you keep elsewhere. What the verifier cannot detect is listed in
   [THREAT_MODEL.md](THREAT_MODEL.md). Attackers erase logs
   ([MITRE ATT&CK T1070](https://attack.mitre.org/techniques/T1070/)); the log should notice.
2. **Post-quantum readiness map.** The TLS 1.3 ClientHello and ServerHello are readable without
   decrypting anything. luminol records which key exchange each connection negotiates and marks
   classical-only connections, which are exposed to "harvest now, decrypt later". Hybrid groups
   such as X25519MLKEM768 count as post-quantum ready.
3. **An MCP server hardened against log poisoning.** Log fields hold attacker-controlled text: DNS
   names, SNI, user agents. The MCP server will be read-only, will return structured data, will
   mark every log-derived string as untrusted, and will be tested with poisoned logs that try to
   inject instructions.

## Legal capture only

luminol reads **offline PCAP files** by default: public research datasets, or captures from
machines you own. Live capture is planned as an opt-in feature, to be used only on networks you own
or are authorised to monitor. luminol does not and will not include features for capturing other
people's traffic, bypassing encryption, or attacking hosts.

## What works today

### Summary

`luminol summary` reads a capture file, classic pcap or pcapng, and prints how many packets it
holds, which protocol headers were decoded, how many TCP and UDP flows it contains, how many
events of each kind it produced, how many alerts each rule raised and how many TLS servers fall
in each post-quantum readiness category:

```console
$ cargo run -p luminol-cli -- summary tests/fixtures/tcp_handshake_and_dns.pcap
packets:     5
malformed:   0
unsupported: 0
protocols:
  Ethernet 5
  IPv4     5
  TCP      3
  UDP      2
flows:
  TCP      1
  UDP      1
events:
  dns              2
  tcp_flow         1
  tls_client_hello 0
  tls_server_hello 0
  tls_incomplete   0
alerts:
  port-scan        0
  ssh-connections  0
  suspicious-dns   0
pq readiness, servers by category:
  pq_hybrid                 0
  pq_only                   0
  pq_hybrid_draft           0
  classical_server_declined 0
  classical_client_no_pq    0
  unknown                   0
```

How the counts are defined:

- A protocol is counted only when its header was actually decoded: Ethernet, SLL, SLL2, VLAN,
  MACsec, ARP, IPv4, IPv6, ICMPv4, ICMPv6, IGMP, TCP, UDP. These counts guess nothing from port
  numbers.
- A flow is a TCP or UDP conversation between two address and port pairs. Both directions count
  as one flow.
- A packet is **malformed** when its bytes do not parse: a header is cut short or carries an
  invalid value. Headers decoded before the error are still counted.
- A packet is **unsupported** when it is well formed but carries something luminol does not
  decode yet: an unknown EtherType, an IP protocol other than TCP, UDP, ICMP or IGMP, an IP
  fragment, or a cooked-capture payload that is not a network packet. A packet is never both
  malformed and unsupported.
- If the file ends inside a record, luminol prints a warning, reports the records before it and
  stops there.
- If a record claims more than 262,144 bytes of packet data, luminol prints a warning with the
  record's offset, the length it claims and how many bytes of the file were left unread, reports
  the records before it and stops there.
- In a pcapng file, blocks that carry no packet (name resolution, statistics, custom and unknown
  block types) are skipped and counted on a `blocks skipped` line. A packet block that names an
  interface the file never declared counts as malformed.
- `--rules <dir>` takes the rules from a directory instead of the built-in ones (see
  [Rules](#rules)); the `alerts` section then lists those rules.

After the counts, a note is printed for each thing that was left out, and only when it happened:

| Note | Meaning |
|---|---|
| `flow table full: N packets belonged to flows that were not tracked; flow counts are a lower bound` | The flow table reached `--max-flows`; N counts packets, not flows. |
| `tls hellos not read: N segments started a hello in a flow that was not tracked` | Those hellos produced no TLS event. |
| `untimed packets: N have no capture time; their events are left out of time-window rules` | Packets from pcapng simple packet blocks. |
| `dns not parsed: N payloads on port 53 are not DNS messages` | No event was produced for them. |
| `untimed events: M left out of time-window rules` | Events the rules skipped because they carry no time. |
| `rule results may be incomplete: the flow table was full` | Rules that read TCP flows may have missed some. |

### Events

`luminol events` prints what it found in the capture as JSON, one object per line: DNS messages,
TCP connections and TLS hellos, then the alerts of the detection rules (see [Rules](#rules)) and
the post-quantum readiness of each TLS server.

```console
$ cargo run -p luminol-cli -- events tests/fixtures/tcp_handshake_and_dns.pcap
{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.003000000Z","kind":"dns","iface":0,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"id":6699,"response":false,"opcode":0,"rcode":0,"qdcount":1,"ancount":0,"questions":[{"name":"example.com","qtype":"A"}],"answers":[]}
{"v":1,"seq":1,"ts":"2023-11-14T22:13:20.004000000Z","kind":"dns","iface":0,"src":"192.0.2.53","sport":53,"dst":"192.0.2.10","dport":53124,"id":6699,"response":true,"opcode":0,"rcode":0,"qdcount":1,"ancount":1,"questions":[{"name":"example.com","qtype":"A"}],"answers":[{"name":"example.com","rtype":"A","ttl":60,"data":"192.0.2.80"}]}
{"v":1,"seq":2,"ts":"2023-11-14T22:13:20.000000000Z","kind":"tcp_flow","iface":0,"src":"192.0.2.10","sport":49152,"dst":"192.0.2.20","dport":443,"end":"2023-11-14T22:13:20.002000000Z","end_reason":"capture_ended","src_packets":2,"dst_packets":1,"src_bytes":0,"dst_bytes":0,"syn":true,"syn_ack":true,"established":true,"fin":false,"rst":false,"ssh_banner":null}
```

Every line carries:

- `v`, the schema version, and `seq`, the position of the line in the output, from zero and
  without gaps. `seq` is the order in which lines are written, not time order, so `ts` can go
  backwards from one line to the next: a DNS message is written when it is read, a TCP connection
  when it ends (at the end of the capture, in v0.1) but with the time of its first packet, and
  alerts and readiness lines after every event, with the times described below.
- `ts`, the capture time of the packet in UTC with nanoseconds. It is `null` when the capture
  gives no time, as pcapng simple packet blocks do.
- `kind`, then `iface` (the pcapng interface, zero in a classic pcap), `src`, `sport`, `dst` and
  `dport`.

How a `dns` event is produced:

- A UDP payload is read as DNS when one of its ports is 53. A payload on that port that does not
  parse produces no event and is counted on the `dns not parsed` line of `luminol summary`.
- `questions` holds at most 4 entries and `answers` at most 32. `qdcount` and `ancount` are the
  numbers the message announces, so a shorter list is visible. When the capture holds only the
  start of a message, the answers that are whole are reported.
- `data` is filled for A, AAAA, NS, CNAME and PTR records and is `null` for the others. Record
  types outside a short list of names are written as `TYPE<number>`. The authority and
  additional sections are not read.

A TLS handshake gives one line per hello. This capture holds a ClientHello that offers the
hybrid post-quantum group X25519MLKEM768 and is too long for one TCP segment, and the ServerHello
that selects the group (the `tcp_flow` and `pq_readiness` lines that follow them are left out
here):

```console
$ cargo run -p luminol-cli -- events tests/fixtures/tls13_pq_split.pcap | head -n 2
{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.004000000Z","kind":"tls_client_hello","iface":0,"src":"192.0.2.10","sport":49200,"dst":"192.0.2.20","dport":443,"legacy_version":"TLS1.2","supported_versions":["TLS1.3","TLS1.2"],"sni":"pq.example.com","supported_groups":[{"id":4588,"name":"X25519MLKEM768"},{"id":29,"name":"x25519"},{"id":23,"name":"secp256r1"}],"key_share_groups":[{"id":4588,"name":"X25519MLKEM768"},{"id":29,"name":"x25519"}],"segments":2}
{"v":1,"seq":1,"ts":"2023-11-14T22:13:20.005000000Z","kind":"tls_server_hello","iface":0,"src":"192.0.2.20","sport":443,"dst":"192.0.2.10","dport":49200,"version":"TLS1.3","hello_retry_request":false,"selected_group":{"id":4588,"name":"X25519MLKEM768"}}
```

How the TLS events are produced:

- Nothing is decrypted. ClientHello and ServerHello travel in clear text in every TLS version,
  and luminol reads only those two messages.
- No port is assumed. A TCP stream is followed when its first bytes are a TLS handshake record
  that starts a ClientHello or a ServerHello. TLS that starts after clear text (STARTTLS) is
  therefore not seen.
- Segments are put back in order first, retransmissions included, and a hello may be spread
  over several TCP segments (`segments` says how many) and several TLS records.
- A `tls_client_hello` reports the legacy version, the `supported_versions`, the server name,
  the `supported_groups` and the groups a key share was sent for. A group is written as its
  codepoint and its name in the IANA TLS Supported Groups registry (as of 2026-11-05); a
  codepoint the registry does not name, GREASE values included, has `"name": null`.
- A `tls_server_hello` reports the version and the group the server selected. A
  HelloRetryRequest is a server's choice too: it is reported with
  `"hello_retry_request": true`, and the second ClientHello and the ServerHello that follow are
  reported as well. Before TLS 1.3 the group travels in a later message and `selected_group` is
  `null`.
- Each list of a ClientHello is cut at 64 entries, and the event then carries
  `"lists_truncated": true`.

A hello that starts and cannot be read in full is never dropped silently: it becomes a
`tls_incomplete` event with the `direction` of the hello, the handshake bytes collected so far
(`bytes_buffered`) and a `reason`:

| `reason` | Meaning |
|---|---|
| `gap` | A segment is missing from the capture: more than 32 segments or 16 KiB arrived behind the hole, or the capture ended with the hole still open. |
| `cap_exceeded` | The hello is longer than 16 KiB (16,384 bytes of handshake message, TLS record headers not counted). It is reported as soon as its length is known and is not buffered. |
| `capture_ended` | The capture holds no more bytes of the hello: it stops there, or the connection was closed first. |
| `parse_error` | The bytes were all there and are not a well-formed hello. |
| `memory_cap` | The memory for reassembly, 64 MiB over all connections, was in use. |

How a `tcp_flow` event is produced:

- There is one per tracked TCP flow, in the order the flows began. `ts` is the first packet of
  the flow and `end` the last.
- `src` is the side that sent the SYN. When the capture starts after the connection did, `syn`
  is `false` and `src` is the side seen first, or the receiver of a SYN-ACK seen first.
- `syn_ack` says the other side answered with a SYN-ACK, and `established` that `src` then
  acknowledged it. `fin` and `rst` say either side sent one. These five are always `true` or
  `false`, never `null`. `end_reason` is `rst` if a RST was seen, otherwise `fin` if a FIN
  was seen, otherwise `capture_ended`.
- `src_bytes` and `dst_bytes` count the TCP payload bytes the capture holds. Retransmitted
  bytes count again, and a short snapshot length makes the numbers smaller than what was sent.
- `ssh_banner` is the first line `src` sent when it starts with `SSH-`, cut at 255 bytes
  (`"ssh_banner_truncated": true`). Only the first segment with payload is looked at, and no
  port is assumed. luminol sees that an SSH connection was opened; it cannot see whether a login
  succeeded, because everything after the banner exchange is encrypted.

Names, server names and banners come from the packet, so whoever sent the packet chose them.
luminol treats them as data:

- Only printable ASCII is kept. Every other byte, the backslash itself, and a dot inside a DNS
  label are written as `\xNN`. An event is therefore always one line, the original bytes can be
  recovered, and a dot in a name is always a label boundary.
- A name longer than 255 bytes is cut there and the entry gains `"truncated": true` (or
  `"data_truncated": true` for a name in `data`, `"sni_truncated": true` for a server name).

Escaping keeps the log well formed. It does not make the text trustworthy: a name can still read
like an instruction, and anything that reads the log must treat it as data.

The captures in `tests/fixtures/` and `rules/*/` are hand-made by the test suite, which also
checks that the committed files match what it generates. They contain no real traffic.

### Rules

Each rule is a directory under [`rules/`](rules/) holding a `rule.yml` and the captures it is
tested on: for a detection rule, one that makes it fire and one just under its threshold. A rule
file carries Sigma-style metadata (title, id, status, ATT&CK tags, level, false positives) and
names a detector written in Rust, with its thresholds. It is not Sigma: luminol does not evaluate
Sigma detection logic. The rules are built into the binary; `--rules <dir>`, on `luminol events`
and `luminol summary`, reads another directory instead.

| Rule | ATT&CK | Fires when |
|---|---|---|
| `port-scan` | T1046 | one source sent SYNs to at least 50 distinct (host, port) pairs within 60 s, counting only connections that were never established: no SYN-ACK came back, or a RST came before the handshake completed |
| `ssh-connections` | T1110 | one client opened at least 10 connections to one server within 60 s, each starting with an `SSH-` banner |
| `suspicious-dns` | T1071.004, T1568.002 | a DNS question has a label of at least 40 bytes, or of at least 20 bytes with a Shannon entropy of at least 3.8 bits per byte |
| `pq-readiness` | T1040, a related threat, not a detection | never: it reports every TLS server instead (see below) |

Alerts are written after every event, with `"kind": "alert"`:

```console
$ cargo run -p luminol-cli -- events rules/port_scan/fires.pcap | tail -n 1
{"v":1,"seq":50,"ts":"2023-11-14T22:13:20.073000000Z","kind":"alert","rule":"port-scan","title":"TCP port scan","level":"medium","attack":["T1046"],"subject":"192.0.2.10","evidence":{"targets":50,"min_targets":50,"window":{"seconds":60,"start":"2023-11-14T22:13:20.000000000Z","end":"2023-11-14T22:13:20.073000000Z"},"sample_targets":["192.0.2.20:1","192.0.2.20:2","192.0.2.20:3","192.0.2.20:4","192.0.2.20:5","192.0.2.20:6","192.0.2.20:7","192.0.2.20:8","192.0.2.20:9","192.0.2.20:10"]}}
```

- The thresholds are heuristics, explained in each rule file. Detection rate and false positive
  rate are not measured yet (see [Numbers](#numbers)).
- Windows slide over capture timestamps, never the clock of the machine running luminol. A
  window holds events less than its length apart, and an alert reports the busiest window.
- Events with no capture time (`"ts": null`) are left out of the port scan and SSH rules.
- The SSH rule sees a pattern of many SSH connections, as password guessing tools make.
  luminol cannot see failed logins: the traffic is encrypted.
- A port scan or SSH alert is one per source (or client and server pair) per capture, and its
  `ts` is the end of the busiest window. A DNS alert is one per distinct name, with the `ts` of
  the first message that carries it.
- When the flow table was full, flows that were not tracked produced no event, so port scan and
  SSH alerts carry `"incomplete": {"flow_packets_dropped": N, "note": "the flow table was full,
  so rule results may be incomplete"}`. N counts packets of untracked flows, not flows. DNS
  messages are read whether their flow is tracked or not, so DNS alerts do not carry it.
- An alert's `subject` can be a DNS name, which is attacker-controlled text, escaped like every
  name in an event.

### Post-quantum readiness

After the alerts, `luminol events` writes one `pq_readiness` line per TLS server (address and
port), built from the hellos only. Each handshake falls in one category, and the server takes the
first category, in this order, that any of its handshakes falls in:

| `category` | The handshake shows |
|---|---|
| `pq_hybrid` | the server selected a hybrid group, such as X25519MLKEM768 |
| `pq_only` | the server selected ML-KEM on its own |
| `pq_hybrid_draft` | the server selected a pre-standard draft group, such as X25519Kyber768Draft00 |
| `classical_server_declined` | the client offered a post-quantum group and the server chose a classical one |
| `classical_client_no_pq` | the client offered no post-quantum group, so the server's readiness is unknown |
| `unknown` | no ServerHello was seen, or a classical choice was seen without its ClientHello, or the server chose a codepoint the registry does not name |

```console
$ cargo run -p luminol-cli -- events tests/fixtures/tls13_hrr_pq.pcap | tail -n 1
{"v":1,"seq":5,"ts":"2023-11-14T22:13:20.003000000Z","kind":"pq_readiness","rule":"pq-readiness","attack":["T1040"],"attack_note":"related threat, not a detection","server":"192.0.2.20","port":443,"names":["hrr-pq.example.com"],"category":"pq_hybrid","selected_groups":[{"id":4588,"name":"X25519MLKEM768"}],"connections":{"pq_hybrid":1}}
```

- A HelloRetryRequest is the server's choice. In this capture the client offers X25519MLKEM768
  but sends a key share for x25519 only; the server asks for X25519MLKEM768 and the second round
  completes with it. Reading only the first round would wrongly call the connection classical.
- A ServerHello before TLS 1.3 names no group, and no post-quantum group is defined for those
  versions, so it counts as a classical choice.
- `connections` counts the handshakes per category, `names` lists up to 8 server names the
  clients asked for (`"names_truncated": true` past that), and `selected_groups` the groups the
  server chose. `ts` is the first handshake with the server.
- When the flow table was full, the line carries the same `incomplete` note as flow alerts.
- Only TLS over TCP is read: servers reached over QUIC, DTLS or STARTTLS do not appear, and a
  server luminol saw no handshake with says nothing about its readiness.
- Group names and codepoints come from the IANA "TLS Supported Groups" registry (retrieved
  2026-12-13). Of its post-quantum groups, X25519MLKEM768 is the only one IANA marks
  Recommended. The two Kyber draft groups, X25519Kyber768Draft00 and SecP256r1Kyber768Draft00,
  are marked OBSOLETE in the registry; luminol still names them, because servers that select
  them are what `pq_hybrid_draft` is meant to find.
- `rules/pq_readiness/servers.pcap` holds one server per category; the report on it and on every
  TLS fixture is checked against snapshots.

### Store and verify

`luminol store` writes the lines `luminol events` prints, byte for byte, to a new directory as a
hash chain, and prints a checkpoint: the store's id, the seq of its last record and that
record's hash. `luminol verify` checks the store offline.

**What this is, and what it is not yet.** It is a hash chain plus a checkpoint that you keep off
the host. Without the checkpoint, verify only catches accidental damage and edits by someone who
does not rebuild the chain: anyone who can write the store can recompute every hash, and the
result verifies. With the checkpoint, everything up to the record it names is pinned. Signed
batches, which make a rebuilt chain fail without the signing key, are part 2 of v0.2 and do not
exist yet.

```text
$ cargo run -p luminol-cli -- store capture.pcap --out store --checkpoint-out checkpoint.json
{"format":"luminol-checkpoint/1","store_id":"<random>","seq":<last seq>,"head":"<its hash>"}
```

Copy the checkpoint somewhere the host cannot write: another machine, removable media, paper.
`tests/fixtures/store` was written with a fixed id and time, so verifying it gives the same
output every time:

```console
$ cargo run -p luminol-cli -- verify tests/fixtures/store --checkpoint tests/fixtures/store.checkpoint.json
ok: store 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
records:    5
events:     3
batches:    1
segments:   1
head:       seq 4 e31553a6344add934fd59b92736d2c8799a5f3ee6af9a3722a1bd0f4dcf3e7c5
checkpoint: matched at seq 4
```

How the store is written:

- A header, then one record per event, with the event's JSON line kept byte for byte as
  `record`, a batch record after every 1024 events, and a final batch. Segment files hold up to
  65,536 records, close only after a batch, and are named after their first seq
  (`seg-00000000000000000000.jsonl`). Data is synced to disk at every batch.
- Every line starts `{"seq":N,"prev":"<hash>","type":"…",`. `prev` is the SHA-256 of
  `luminol-store/v1/record`, a zero byte, the store's random 16-byte id and the exact bytes of
  the line before. Because the id is in every hash, a record cannot be moved from one store to
  another.
- A batch names its first and last event, their count, the hash of its last event and the hash
  of the batch before it. Part 2 will sign exactly this line.
- The header records the luminol version, the SHA-256 of the capture (which identifies the file
  but does not prove it genuine) and the creation time by the host's clock. It records no path
  and no host name.
- `luminol store` makes a new store and refuses a directory that is not empty. It cannot add
  to an existing store yet.

How `luminol verify` reports:

- Exit status 0 if the store verifies, 1 if it does not, 2 if it cannot be read (or the
  checkpoint file is not a checkpoint). `--json` prints one object instead of text.
- A store that fails is reported as `broken at seq N: <code>: <detail>`, with the segment file,
  where N is the first record that is wrong or missing. The codes are stable:

| Code | Meaning |
|---|---|
| `no-segments` | the directory holds no segment file |
| `segment-name` | a segment is missing where the chain continues, or a file named like one is outside it |
| `empty-segment` | a segment file holds no record |
| `line-too-long` | a line is longer than 1 MiB |
| `malformed-line` | a line is not UTF-8, does not start with the envelope, or its body is wrong for its type |
| `missing-newline` | a segment ends inside a line |
| `bad-header` | the first record is not a valid header, or a second header appears |
| `unsupported-format` | the header names a format other than `luminol-store/1` |
| `seq-mismatch` | a record does not carry the next seq |
| `prev-mismatch` | a record's `prev` is not the hash of the record before it |
| `batch-mismatch` | a batch does not describe the records before it, or one is missing |
| `unbatched-events` | the store ends with events no batch covers |
| `not-final` | the store ends without its final batch |
| `data-after-final` | something follows the final batch |
| `checkpoint-other-store` | the checkpoint names another store |
| `shorter-than-checkpoint` | the store ends before the record the checkpoint names |
| `checkpoint-mismatch` | the record the checkpoint names has another hash |

- `tools/ref_store.py` is a second implementation of the format, in Python with the standard
  library only, written from this description rather than from the Rust code. `python3
  tools/ref_store.py chain tests/fixtures/store` recomputes the fixture's chain and prints the
  head shown above; `python3 tools/ref_store.py build 10 4 6` prints the head the store tests
  pin.
- The verifier reads one line at a time, stops at the first problem and keeps no state that
  grows with the store. `crates/luminol-store/tests/allocation.rs` checks that its peak memory
  stays under 256 KiB for stores of 10 and 20,000 events, and under 2.25 MiB for hostile files.

What the chain detects, and what it does not:

- Without a checkpoint: an edited, deleted, inserted or reordered record, a store cut inside a
  line or before its final batch, segments swapped, renamed, emptied or added, and records taken
  from another store, unless whoever made the change also rebuilt the chain.
- With a checkpoint, also: a store replaced by another, a store cut short even with a new final
  batch, and any rebuilt chain, up to the seq the checkpoint names.
- Never: changes after the checkpoint's seq by someone who rebuilds the chain, a store deleted
  outright (verify reports it, nothing restores it), events luminol never recorded, and a
  capture altered before it was stored.

What does not work yet:

- **Link types** other than Ethernet and Linux cooked capture (SLL and SLL2, as written by
  `tcpdump -i any`) are not decoded. A classic pcap with such a link type is rejected; in a
  pcapng file, where each interface has its own link type, the packets of such an interface
  count as unsupported.
- In pcapng files, the obsolete packet block (type 2) is skipped rather than read.
- Flows have no timeouts: a reused address and port pair counts as the same flow, so two
  connections that reuse a pair are reported as one `tcp_flow`. Sequence numbers are not
  checked, so a stray or forged segment changes a flow's flags and counts.
- At most `--max-flows` flows are tracked (1,000,000 by default). Past that, packets of new
  flows are counted on a `flow table full` line, the flow counts become a lower bound, and the
  TCP flows that were not tracked produce no event, TLS hellos included: segments that start a
  hello in such a flow are only counted (`tls_hello_segments_untracked`).
- IP fragments are counted as IPv4 or IPv6 and as unsupported; they are not reassembled.
- DNS over TCP, multicast DNS (port 5353) and LLMNR (port 5355) are not read yet.
- **QUIC and HTTP/3 are not read.** Their handshake travels over UDP and its first packets are
  encrypted with keys derived from the packet itself, which luminol does not attempt. TLS seen
  by luminol is TLS over TCP only, so anything built on these events misses every connection
  that uses QUIC.
- DTLS, and TLS that starts after clear text (STARTTLS), are not read.
- With Encrypted Client Hello, luminol reads the outer hello: the server name it reports is the
  public one.
- The limits on reassembly (16 KiB per hello, 64 MiB in all) are fixed; there is no flag for
  them yet.
- The store is not signed yet (part 2 of v0.2), and `luminol store` cannot add to an existing
  store.
- The rules engine holds its state and every alert until the capture ends. The flow table bounds
  the state but not DNS alerts, so memory grows with the number of suspicious DNS questions. It
  is not measured yet; streaming the detectors in a later milestone will fix it.

## Milestones

| Version | Scope | Status |
|---|---|---|
| v0.1 | Offline pipeline: pcap → events (DNS, TLS handshake metadata, TCP flags and flows) → four rules (port scan, SSH brute-force pattern, suspicious DNS, PQ-readiness report) → JSONL → CLI summary | done |
| v0.2 | Tamper-evident store: hash chain, hybrid-signed batches, `luminol verify` | in progress: chain, batches, checkpoint and verify done; signatures pending |
| v0.3 | MCP server with a log-poisoning test suite and a short write-up | not started |
| v0.4 | Benchmarks on public datasets, committed in `bench/` | not started |
| v0.5 | Opt-in live capture on Raspberry Pi 5 (Linux) | not started |
| v0.6 | WASM build of the parser for an in-browser demo (files never uploaded) | not started |

## Numbers

Every number in this README will come from a benchmark script committed in `bench/`, with its
dataset source and the exact command to reproduce it.

| Metric | Value |
|---|---|
| Detection rate | not measured yet |
| False positives | not measured yet |
| Throughput | not measured yet |

## Building

Requires Rust (the toolchain version is pinned in `rust-toolchain.toml`).

```sh
cargo build --workspace
cargo test --workspace
```

The checks run in CI are:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and
[THREAT_MODEL.md](THREAT_MODEL.md) for what luminol does and does not defend against.

## Licence

MIT. See [LICENSE](LICENSE).
