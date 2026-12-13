# Threat model

This is a stub. It states what luminol intends to protect and against whom, so that later
milestones can be checked against it. Nothing described here is implemented yet.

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

## Planned defences

### v0.2: tamper-evident store (against A1)

- Each event is chained to the previous one by hash, so editing, deleting, or reordering an event
  breaks every later link.
- Each batch is signed with a hybrid signature, ECDSA (secp256k1, SHA-256) and ML-DSA-65. A forger
  has to break both schemes.
- `luminol verify` checks the chain and the signatures offline, without trusting the host that
  produced the log.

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

- **Stolen signing key.** If A1 can use the signing key (for example because it sits unlocked on
  the compromised host), they can rewrite the log and sign it again. Where the key lives and when
  it is unlocked is a v0.2 design decision.
- **Truncation and total deletion.** A hash chain alone does not reveal that the newest events were
  cut off, or that the whole log was replaced by a shorter valid one. Detecting this needs the
  latest signed state to be kept somewhere the attacker cannot reach.
- **Events never recorded.** luminol cannot attest to traffic it did not see, or to events dropped
  before they reached the store.
- **The assistant itself.** Marking data as untrusted lowers the risk of prompt injection but
  cannot guarantee that a given model ignores it. The v0.3 tests measure what the server returns,
  not how every possible client behaves.
- **Availability.** Denial of service against the host or the capture is out of scope for now.
