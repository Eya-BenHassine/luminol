# luminol

luminol is a small SIEM pipeline written in Rust. It is designed to read network traffic, extract
events, run detection rules over them, and store the results in a log that cannot be quietly edited
afterwards. The name comes from the chemical that reveals traces at a crime scene: the goal is to
reveal traces in network traffic and to make sure nobody can wipe them later.

Pipeline: **capture → parse → detect → store (tamper-evident) → query (MCP)**.

> **Status: early work in progress.** luminol can read a pcap file and count its packets, protocols
> and flows. Events, detection rules, the tamper-evident store and the MCP server do not exist yet.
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

`luminol summary` reads a capture file, classic pcap or pcapng, and prints how many packets it holds, which protocol
headers were decoded, and how many TCP and UDP flows it contains:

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
  MACsec, ARP, IPv4, IPv6, ICMPv4, ICMPv6, IGMP, TCP, UDP. Nothing is guessed from port numbers.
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

The captures in `tests/fixtures/` are hand-made by the test suite, which also checks that the
committed files match what it generates. They contain no real traffic.

What does not work yet:

- **Link types** other than Ethernet and Linux cooked capture (SLL and SLL2, as written by
  `tcpdump -i any`) are not decoded. A classic pcap with such a link type is rejected; in a
  pcapng file, where each interface has its own link type, the packets of such an interface
  count as unsupported.
- In pcapng files, the obsolete packet block (type 2) is skipped rather than read.
- Flows have no timeouts and no TCP state tracking: a reused address and port pair counts as the
  same flow.
- At most `--max-flows` flows are tracked (1,000,000 by default). Past that, packets of new
  flows are counted on a `flow table full` line and the flow counts become a lower bound.
- IP fragments are counted as IPv4 or IPv6 and as unsupported; they are not reassembled.
- No events are produced and no detection rules run.

## Milestones

| Version | Scope | Status |
|---|---|---|
| v0.1 | Offline pipeline: pcap → events (DNS, TLS handshake metadata, TCP flags and flows) → four rules (port scan, SSH brute-force pattern, suspicious DNS, PQ-readiness report) → JSONL → CLI summary | in progress: pcap and pcapng reading and packet, protocol and flow counts are done |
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
