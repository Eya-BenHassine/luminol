#!/usr/bin/env python3
"""Second implementation of the luminol-store/1 format, standard library only.

It is written from the format's description, not from the Rust code, so that the
hashes the Rust tests pin can be checked by something that does not share their bugs.

    python3 tools/ref_store.py build 10 4 6
        Builds, in memory, the store the Rust tests write (store id 11..11, source 22..22,
        events {"v":1,"seq":i}) with that many events, events per batch and records per
        segment, and prints its segments and the seq and hash of its last record.

    python3 tools/ref_store.py chain tests/fixtures/store
        Recomputes the chain of a store on disk: every seq and prev, in segment order, and the
        hash of the last record. It checks the links only; `luminol verify` checks the rest.
"""

import hashlib
import json
import pathlib
import sys

DOMAIN = b"luminol-store/v1/record\x00"
ZERO = "0" * 64


def record_hash(store_id: bytes, line: bytes) -> str:
    return hashlib.sha256(DOMAIN + store_id + line).hexdigest()


def envelope(seq: int, prev: str, kind: str) -> str:
    return '{"seq":%d,"prev":"%s","type":"%s",' % (seq, prev, kind)


def build(events: int, batch_events: int, segment_records: int):
    store_id = bytes([0x11] * 16)
    segments = {0: []}
    current = 0
    in_segment = 0
    seq = 0
    prev = ZERO

    def put(line: str) -> None:
        nonlocal seq, prev, in_segment
        segments[current].append(line)
        prev = record_hash(store_id, line.encode())
        seq += 1
        in_segment += 1

    put(
        envelope(0, ZERO, "header")
        + '"format":"luminol-store/1","store_id":"%s","batch_events":%d,"luminol":"0.1.0",'
        '"source_sha256":"%s","created":"2026-12-13T10:00:00.000000000Z"}'
        % (store_id.hex(), batch_events, "22" * 32)
    )
    last_batch = prev
    first = None
    count = 0

    def close_batch(final: bool) -> None:
        nonlocal last_batch, first, count, current, in_segment
        first_seq, last_seq = (str(first), str(seq - 1)) if count else ("null", "null")
        put(
            envelope(seq, prev, "batch")
            + '"store_id":"%s","first_seq":%s,"last_seq":%s,"count":%d,"head":"%s",'
            '"prev_batch":"%s","final":%s}'
            % (store_id.hex(), first_seq, last_seq, count, prev, last_batch,
               "true" if final else "false")
        )
        last_batch = prev
        first = None
        count = 0
        if not final and in_segment >= segment_records:
            current = seq
            segments[current] = []
            in_segment = 0

    for i in range(events):
        if first is None:
            first = seq
        put(envelope(seq, prev, "event") + '"record":{"v":1,"seq":%d}}' % i)
        count += 1
        if count == batch_events:
            close_batch(False)
    close_batch(True)
    return segments, seq - 1, prev


def chain(directory: pathlib.Path):
    segments = sorted(directory.glob("seg-*.jsonl"))
    if not segments:
        sys.exit("no segment files in %s" % directory)
    store_id = None
    seq = 0
    prev = ZERO
    for segment in segments:
        data = segment.read_bytes()
        if not data.endswith(b"\n"):
            sys.exit("%s: does not end with a newline" % segment.name)
        if int(segment.name[4:24]) != seq:
            sys.exit("%s: expected the segment starting at seq %d" % (segment.name, seq))
        for line in data[:-1].split(b"\n"):
            record = json.loads(line)
            if record["seq"] != seq or record["prev"] != prev:
                sys.exit("broken at seq %d" % seq)
            if store_id is None:
                store_id = bytes.fromhex(record["store_id"])
            prev = record_hash(store_id, line)
            seq += 1
    return seq - 1, prev


def main() -> None:
    if len(sys.argv) == 5 and sys.argv[1] == "build":
        segments, last, head = build(*map(int, sys.argv[2:5]))
        for first, lines in segments.items():
            print("seg-%020d.jsonl %d records" % (first, len(lines)))
        print("last seq %d head %s" % (last, head))
    elif len(sys.argv) == 3 and sys.argv[1] == "chain":
        last, head = chain(pathlib.Path(sys.argv[2]))
        print("last seq %d head %s" % (last, head))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
