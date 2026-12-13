#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Measures the memory the verifier allocates. The allocator counts for the whole process, so
//! this binary holds a single test: no other test can run beside it and add to the peak.

mod common;

use std::fs;

use common::{CREATED, SOURCE, STORE, event, segment};
use luminol_store::{MAX_LINE_BYTES, StoreOptions, Writer, verify};
use peak_alloc::PeakAlloc;
use proptest::prelude::*;

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

/// Most memory one verification may take at its peak, whatever the files hold: one line of
/// at most `MAX_LINE_BYTES` (its buffer can briefly exist twice while it grows), one 64 KiB
/// read buffer, and small fixed state.
const PEAK_LIMIT: usize = 2 * MAX_LINE_BYTES + 256 * 1024;

/// Peak for a store of ordinary records: far below the limit, and the same for any number of
/// records.
const SMALL_PEAK_LIMIT: usize = 256 * 1024;

fn peak_of_verify(dir: &std::path::Path) -> usize {
    let before = ALLOCATOR.current_usage();
    ALLOCATOR.reset_peak_usage();
    let _ = verify(dir, None).unwrap();
    ALLOCATOR.peak_usage().saturating_sub(before)
}

/// One segment holding `lines` lines of `length` bytes each, or one unterminated run of bytes.
fn hostile_segment() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..4096),
        (0..3 * MAX_LINE_BYTES, any::<bool>()).prop_map(|(length, newline)| {
            let mut bytes = vec![b'a'; length];
            if newline {
                bytes.push(b'\n');
            }
            bytes
        }),
        (1..64_usize, 0..64 * 1024_usize).prop_map(|(lines, length)| {
            [vec![b'{'; length], vec![b'\n']].concat().repeat(lines)
        }),
    ]
}

#[test]
fn memory_does_not_grow_with_the_store_and_stays_bounded_for_hostile_files() {
    for events in [10, 20_000] {
        let dir = tempfile::tempdir().unwrap();
        let mut writer =
            Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, StoreOptions::default())
                .unwrap();
        for i in 0..events {
            writer.append_event(event(i).as_bytes()).unwrap();
        }
        writer.finish().unwrap();
        let peak = peak_of_verify(dir.path());
        assert!(
            peak <= SMALL_PEAK_LIMIT,
            "peak {peak} bytes for {events} events"
        );
    }

    proptest!(ProptestConfig::with_cases(64), |(bytes in hostile_segment())| {
        let dir = tempfile::tempdir().unwrap();
        fs::write(segment(dir.path(), 0), &bytes).unwrap();
        let peak = peak_of_verify(dir.path());
        prop_assert!(peak <= PEAK_LIMIT, "peak {peak} bytes for {} bytes", bytes.len());
    });
}
