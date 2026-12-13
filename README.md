# luminol

luminol is a small, honest SIEM pipeline. It reads network traffic, extracts events, runs detection
rules over them, and stores the results in a log that cannot be quietly edited afterwards. The name
comes from the chemical that reveals traces at a crime scene: the goal is to reveal traces in
network traffic and to make sure nobody can wipe them later.

Pipeline: **capture → parse → detect → store (tamper-evident) → query (MCP)**.

> **Status: early work in progress.** The workspace is set up and nothing below is implemented yet.
> See [Milestones](#milestones) for what exists today.

## What makes it different

1. **Tamper-evident storage.** Every event is appended to a hash-chained log, and each batch is
   signed with a hybrid signature: ECDSA (secp256k1, SHA-256) together with ML-DSA-65. An offline
   verifier proves that nothing was deleted or edited. Attackers erase logs
   ([MITRE ATT&CK T1070](https://attack.mitre.org/techniques/T1070/)); the log should notice.
2. **Post-quantum readiness map.** The TLS 1.3 ClientHello and ServerHello are readable without
   decrypting anything. luminol records which key exchange each connection negotiates and flags
   classical-only connections as exposed to "harvest now, decrypt later". Hybrid groups such as
   X25519MLKEM768 count as post-quantum ready.
3. **An MCP server hardened against log poisoning.** Log fields hold attacker-controlled text: DNS
   names, SNI, user agents. The MCP server is read-only, returns structured data, marks every
   log-derived string as untrusted, and is tested with poisoned logs that try to inject
   instructions.

## Legal capture only

luminol reads **offline PCAP files** by default: public research datasets, or captures from
machines you own. Live capture is planned as an opt-in feature, to be used only on networks you own
or are authorised to monitor. luminol does not and will not include features for capturing other
people's traffic, bypassing encryption, or attacking hosts.

## Milestones

| Version | Scope | Status |
|---|---|---|
| v0.1 | Offline pipeline: pcap → events (DNS, TLS handshake metadata, TCP flags and flows) → four rules (port scan, SSH brute-force pattern, suspicious DNS, PQ-readiness report) → JSONL → CLI summary | in progress |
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
