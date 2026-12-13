# luminol

luminol is a small SIEM pipeline written in Rust. It is designed to read network traffic, extract
events, run detection rules over them, and store the results in a log that cannot be quietly edited
afterwards. The name comes from the chemical that reveals traces at a crime scene: the goal is to
reveal traces in network traffic and to make sure nobody can wipe them later.

Pipeline: **capture → parse → detect → store (tamper-evident) → query (MCP)**.

> **Status: early work in progress.** luminol can read a capture file, count its packets,
> protocols and flows, and report the DNS messages and TCP connections in it as events. TLS
> events, detection rules, the tamper-evident store and the MCP server do not exist yet.
> See [What works today](#what-works-today) and [Milestones](#milestones).

## What it is designed to do

None of the three is built yet; the milestones say when each lands.

1. **Tamper-evident storage.** Every event will be appended to a hash-chained log, and each batch
   will be signed with a hybrid signature: ECDSA (secp256k1, SHA-256) together with ML-DSA-65. An
   offline verifier will detect edited, deleted or reordered events; what it cannot detect, such
   as a log cut short, is listed in [THREAT_MODEL.md](THREAT_MODEL.md). Attackers erase logs
   ([MITRE ATT&CK T1070](https://attack.mitre.org/techniques/T1070/)); the log should notice.
2. **Post-quantum readiness map.** The TLS 1.3 ClientHello and ServerHello are readable without
   decrypting anything. luminol will record which key exchange each connection negotiates and
   flag classical-only connections as exposed to "harvest now, decrypt later". Hybrid groups such
   as X25519MLKEM768 will count as post-quantum ready.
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
holds, which protocol headers were decoded, and how many TCP and UDP flows it contains:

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

### Events

`luminol events` prints what it found in the capture as JSON, one object per line. Today that is
DNS messages and TCP connections:

```console
$ cargo run -p luminol-cli -- events tests/fixtures/tcp_handshake_and_dns.pcap
{"v":1,"seq":0,"ts":"2023-11-14T22:13:20.003000000Z","kind":"dns","iface":0,"src":"192.0.2.10","sport":53124,"dst":"192.0.2.53","dport":53,"id":6699,"response":false,"opcode":0,"rcode":0,"qdcount":1,"ancount":0,"questions":[{"name":"example.com","qtype":"A"}],"answers":[]}
{"v":1,"seq":1,"ts":"2023-11-14T22:13:20.004000000Z","kind":"dns","iface":0,"src":"192.0.2.53","sport":53,"dst":"192.0.2.10","dport":53124,"id":6699,"response":true,"opcode":0,"rcode":0,"qdcount":1,"ancount":1,"questions":[{"name":"example.com","qtype":"A"}],"answers":[{"name":"example.com","rtype":"A","ttl":60,"data":"192.0.2.80"}]}
{"v":1,"seq":2,"ts":"2023-11-14T22:13:20.000000000Z","kind":"tcp_flow","iface":0,"src":"192.0.2.10","sport":49152,"dst":"192.0.2.20","dport":443,"end":"2023-11-14T22:13:20.002000000Z","end_reason":"capture_ended","src_packets":2,"dst_packets":1,"src_bytes":0,"dst_bytes":0,"syn":true,"syn_ack":true,"established":true,"fin":false,"rst":null,"ssh_banner":null}
```

Every line carries:

- `v`, the schema version, and `seq`, the position of the line in the output, from zero and
  without gaps. Lines are not in time order: a DNS message is written when it is read, and TCP
  connections are written at the end of the capture, each with the time of its first packet.
- `ts`, the capture time of the packet in UTC with nanoseconds. It is `null` when the capture
  gives no time, as pcapng simple packet blocks do.
- `kind`, then `iface` (the pcapng interface, zero in a classic pcap), `src`, `sport`, `dst` and
  `dport`.

How a `dns` event is produced:

- A UDP payload is read as DNS when one of its ports is 53. A payload on that port that does not
  parse produces no event and is counted (the count is not printed by `luminol summary` yet).
- `questions` holds at most 4 entries and `answers` at most 32. `qdcount` and `ancount` are the
  numbers the message announces, so a shorter list is visible. When the capture holds only the
  start of a message, the answers that are whole are reported.
- `data` is filled for A, AAAA, NS, CNAME and PTR records and is `null` for the others. Record
  types outside a short list of names are written as `TYPE<number>`. The authority and
  additional sections are not read.

How a `tcp_flow` event is produced:

- There is one per tracked TCP flow, in the order the flows began. `ts` is the first packet of
  the flow and `end` the last.
- `src` is the side that sent the SYN. When the capture starts after the connection did, `syn`
  is `false` and `src` is the side seen first, or the receiver of a SYN-ACK seen first.
- `syn_ack` says the other side answered with a SYN-ACK, and `established` that `src` then
  acknowledged it. `rst` names the side that sent the first RST. `end_reason` is `rst` if a RST
  was seen, otherwise `fin` if a FIN was seen, otherwise `capture_ended`.
- `src_bytes` and `dst_bytes` count the TCP payload bytes the capture holds. Retransmitted
  bytes count again, and a short snapshot length makes the numbers smaller than what was sent.
- `ssh_banner` is the first line `src` sent when it starts with `SSH-`, cut at 255 bytes
  (`"ssh_banner_truncated": true`). Only the first segment with payload is looked at, and no
  port is assumed. luminol sees that an SSH connection was opened; it cannot see whether a login
  succeeded, because everything after the banner exchange is encrypted.

Names and banners come from the packet, so whoever sent the packet chose them. luminol treats
them as data:

- Only printable ASCII is kept. Every other byte, the backslash itself, and a dot inside a DNS
  label are written as `\xNN`. An event is therefore always one line, the original bytes can be
  recovered, and a dot in a name is always a label boundary.
- A name longer than 255 bytes is cut there and the entry gains `"truncated": true` (or
  `"data_truncated": true` for a name in `data`).

Escaping keeps the log well formed. It does not make the text trustworthy: a name can still read
like an instruction, and anything that reads the log must treat it as data.

The captures in `tests/fixtures/` are hand-made by the test suite, which also checks that the
committed files match what it generates. They contain no real traffic.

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
  TCP flows that were not tracked produce no event.
- IP fragments are counted as IPv4 or IPv6 and as unsupported; they are not reassembled.
- DNS over TCP, multicast DNS (port 5353) and LLMNR (port 5355) are not read yet.
- TLS handshakes produce no events yet.
- No detection rules run.

## Milestones

| Version | Scope | Status |
|---|---|---|
| v0.1 | Offline pipeline: pcap → events (DNS, TLS handshake metadata, TCP flags and flows) → four rules (port scan, SSH brute-force pattern, suspicious DNS, PQ-readiness report) → JSONL → CLI summary | in progress: pcap and pcapng reading, packet, protocol and flow counts, and DNS and TCP flow events are done |
| v0.2 | Tamper-evident store: hash chain, hybrid-signed batches, `luminol verify` | not started |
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
