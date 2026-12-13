# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
[Report a vulnerability](https://github.com/Eya-BenHassine/luminol/security/advisories/new)
(repository **Security** tab → **Report a vulnerability**).

Do not open a public issue for a security problem.

A useful report includes:

- what you found and why it matters,
- the commit or version you tested,
- steps to reproduce, ideally with a minimal input file (a small pcap, a log segment, or an MCP
  request).

luminol is maintained by one person, so replies are best effort. You will get an acknowledgement,
and a fix or an explanation once the report has been assessed.

## Supported versions

luminol is pre-1.0. Only the latest commit on `main` is supported.

## What counts as a vulnerability

luminol parses untrusted input and makes integrity claims, so the following are in scope:

- a crafted capture file that makes the parser crash, hang, or use unbounded memory,
- any way to edit, delete, or reorder stored events that `luminol verify` fails to detect,
  within the limits stated in [THREAT_MODEL.md](THREAT_MODEL.md) (until signatures exist, a
  chain rebuilt without a checkpoint is one of those limits), and any store file that makes the
  verifier crash, hang, or use unbounded memory,
- once the MCP server exists (v0.3): any way for log content to be returned as anything other than
  marked, untrusted data, or any way to write through the server.

Out of scope: detection rules that miss an attack (please open a normal issue), and attacks that
need a capability the threat model already grants the attacker.
