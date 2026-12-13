#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Every way of changing a store that the verifier is meant to catch, each with the reason and
//! seq it must report. The store has 10 events, 4 per batch, and two segments:
//! `seg-0` holds seq 0 (header), 1 to 4 (events) and 5 (batch); `seg-6` holds 6 to 9
//! (events), 10 (batch), 11 and 12 (events) and 13 (final batch).

mod common;

use std::fs;
use std::path::Path;

use common::{OTHER_STORE, STORE, event, lines, segment, write_lines, write_store};
use luminol_store::{
    Broken, MAX_LINE_BYTES, Outcome, Reason, RecordHash, envelope, parse_envelope, record_hash,
    verify,
};
use proptest::prelude::*;

fn store() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_store(dir.path(), STORE, 10);
    dir
}

fn broken(dir: &Path) -> Broken {
    match verify(dir, None).unwrap() {
        Outcome::Broken(broken) => broken,
        Outcome::Intact(verified) => panic!("verified: {verified:?}"),
    }
}

fn assert_broken(dir: &Path, reason: Reason, seq: u64) {
    let broken = broken(dir);
    assert_eq!((broken.reason, broken.seq), (reason, seq), "{broken:?}");
}

/// Applies `change` to the lines of the segment that starts at `first_seq`.
fn edit(dir: &Path, first_seq: u64, change: impl FnOnce(&mut Vec<String>)) {
    let path = segment(dir, first_seq);
    let mut all = lines(&path);
    change(&mut all);
    write_lines(&path, &all);
}

/// Rewrites seq and prev of every line so that the chain links again, as someone who can
/// write the store would. Batch lines keep their old contents.
fn rechain(dir: &Path) {
    let mut prev = RecordHash::ZERO;
    let mut seq = 0;
    for first in [0, 6] {
        let path = segment(dir, first);
        if !path.exists() {
            continue;
        }
        let rebuilt: Vec<String> = lines(&path)
            .iter()
            .map(|line| {
                let old = parse_envelope(line.as_bytes()).unwrap();
                let body = std::str::from_utf8(old.body).unwrap();
                let line = format!("{}{body}", envelope(seq, prev, old.record_type));
                prev = record_hash(STORE, line.as_bytes());
                seq += 1;
                line
            })
            .collect();
        write_lines(&path, &rebuilt);
    }
}

#[test]
fn an_edited_event() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all[2] = all[2].replace(&event(1), &event(5))
    });
    assert_broken(dir.path(), Reason::PrevMismatch, 3);
}

#[test]
fn an_edited_event_just_before_a_batch() {
    let dir = store();
    edit(dir.path(), 6, |all| {
        all[6] = all[6].replace(&event(9), &event(1))
    });
    assert_broken(dir.path(), Reason::PrevMismatch, 13);
}

#[test]
fn an_edited_header() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all[0] = all[0].replace("2026-12-13", "2026-12-12")
    });
    assert_broken(dir.path(), Reason::PrevMismatch, 1);
}

#[test]
fn an_edited_final_batch() {
    let dir = store();
    edit(dir.path(), 6, |all| {
        all[7] = all[7].replace(r#""count":2"#, r#""count":3"#);
    });
    assert_broken(dir.path(), Reason::BatchMismatch, 13);
}

#[test]
fn a_deleted_record() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all.remove(3);
    });
    let broken = broken(dir.path());
    assert_eq!((broken.reason, broken.seq), (Reason::SeqMismatch, 3));
    assert_eq!(broken.detail, "found seq 4 where seq 3 belongs");
}

#[test]
fn a_deleted_record_with_the_chain_rebuilt() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all.remove(3);
    });
    rechain(dir.path());
    assert_broken(dir.path(), Reason::BatchMismatch, 4);
}

#[test]
fn an_inserted_record() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        let copy = all[2].clone();
        all.insert(3, copy);
    });
    assert_broken(dir.path(), Reason::SeqMismatch, 3);
}

#[test]
fn an_inserted_event_with_the_chain_rebuilt() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        let copy = all[2].clone();
        all.insert(3, copy);
    });
    rechain(dir.path());
    assert_broken(dir.path(), Reason::BatchMismatch, 5);
}

#[test]
fn two_records_swapped() {
    let dir = store();
    edit(dir.path(), 0, |all| all.swap(2, 3));
    assert_broken(dir.path(), Reason::SeqMismatch, 2);
}

#[test]
fn the_final_batch_cut_off() {
    let dir = store();
    edit(dir.path(), 6, |all| {
        all.pop();
    });
    assert_broken(dir.path(), Reason::UnbatchedEvents, 13);
}

#[test]
fn the_tail_cut_at_a_batch() {
    let dir = store();
    edit(dir.path(), 6, |all| all.truncate(5));
    assert_broken(dir.path(), Reason::NotFinal, 11);
}

#[test]
fn the_tail_cut_inside_a_line() {
    let dir = store();
    let path = segment(dir.path(), 6);
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, &bytes[..bytes.len() - 10]).unwrap();
    assert_broken(dir.path(), Reason::MissingNewline, 13);
}

#[test]
fn the_last_segment_deleted() {
    let dir = store();
    fs::remove_file(segment(dir.path(), 6)).unwrap();
    assert_broken(dir.path(), Reason::NotFinal, 6);
}

#[test]
fn the_whole_store_replaced_verifies_without_a_checkpoint() {
    // This is the limit the checkpoint exists for: a store written from scratch, by anyone,
    // is a valid store. The checkpoint tests show the checkpoint catching it.
    let dir = store();
    for entry in fs::read_dir(dir.path()).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    write_store(dir.path(), OTHER_STORE, 3);
    assert!(matches!(
        verify(dir.path(), None).unwrap(),
        Outcome::Intact(_)
    ));
}

#[test]
fn segments_swapped() {
    let dir = store();
    let (first, second) = (segment(dir.path(), 0), segment(dir.path(), 6));
    let parked = dir.path().join("parked");
    fs::rename(&first, &parked).unwrap();
    fs::rename(&second, &first).unwrap();
    fs::rename(&parked, &second).unwrap();
    assert_broken(dir.path(), Reason::SeqMismatch, 0);
}

#[test]
fn a_segment_renamed() {
    let dir = store();
    fs::rename(
        segment(dir.path(), 6),
        dir.path().join("seg-00000000000000000007.jsonl"),
    )
    .unwrap();
    assert_broken(dir.path(), Reason::SegmentName, 6);
}

#[test]
fn the_first_segment_renamed() {
    let dir = store();
    fs::rename(segment(dir.path(), 0), dir.path().join("seg-0.jsonl")).unwrap();
    assert_broken(dir.path(), Reason::SegmentName, 0);
}

#[test]
fn an_extra_segment_file() {
    let dir = store();
    fs::write(dir.path().join("seg-00000000000000000099.jsonl"), "").unwrap();
    assert_broken(dir.path(), Reason::SegmentName, 14);
}

#[test]
fn a_segment_after_the_final_batch() {
    let dir = store();
    fs::copy(segment(dir.path(), 6), segment(dir.path(), 14)).unwrap();
    assert_broken(dir.path(), Reason::DataAfterFinal, 14);
}

#[test]
fn an_empty_segment() {
    let dir = store();
    fs::write(segment(dir.path(), 6), "").unwrap();
    assert_broken(dir.path(), Reason::EmptySegment, 6);
}

#[test]
fn a_record_after_the_final_batch() {
    let dir = store();
    edit(dir.path(), 6, |all| {
        let copy = all[0].clone();
        all.push(copy);
    });
    assert_broken(dir.path(), Reason::DataAfterFinal, 14);
}

#[test]
fn a_record_moved_from_another_store() {
    let dir = store();
    let other = tempfile::tempdir().unwrap();
    write_store(other.path(), OTHER_STORE, 10);
    let foreign = lines(&segment(other.path(), 0))[2].clone();
    edit(dir.path(), 0, |all| all[2] = foreign);
    assert_broken(dir.path(), Reason::PrevMismatch, 2);
}

#[test]
fn a_segment_moved_from_another_store() {
    let dir = store();
    let other = tempfile::tempdir().unwrap();
    write_store(other.path(), OTHER_STORE, 10);
    fs::copy(segment(other.path(), 6), segment(dir.path(), 6)).unwrap();
    assert_broken(dir.path(), Reason::PrevMismatch, 6);
}

#[test]
fn the_header_of_another_store() {
    // Same bytes everywhere except the id: the header verifies on its own, but every hash
    // after it was computed with the other id.
    let dir = store();
    let other = tempfile::tempdir().unwrap();
    write_store(other.path(), OTHER_STORE, 10);
    let header = lines(&segment(other.path(), 0))[0].clone();
    edit(dir.path(), 0, |all| all[0] = header);
    assert_broken(dir.path(), Reason::PrevMismatch, 1);
}

#[test]
fn a_line_that_is_not_utf8() {
    let dir = store();
    let path = segment(dir.path(), 0);
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes.windows(7).position(|w| w == b"\"seq\":1").unwrap();
    bytes.insert(at + 20, 0xff);
    fs::write(&path, bytes).unwrap();
    assert_broken(dir.path(), Reason::MalformedLine, 1);
}

#[test]
fn a_line_without_the_envelope() {
    let dir = store();
    edit(dir.path(), 0, |all| all[1] = "hello".into());
    assert_broken(dir.path(), Reason::MalformedLine, 1);
}

#[test]
fn a_second_prev_key() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all[1] = all[1].replace(
            r#""type":"event","#,
            &format!(r#""type":"event","prev":"{}","#, "0".repeat(64)),
        );
    });
    assert_broken(dir.path(), Reason::MalformedLine, 1);
}

#[test]
fn a_line_too_long() {
    let dir = store();
    edit(dir.path(), 0, |all| all[1] = "x".repeat(MAX_LINE_BYTES + 1));
    assert_broken(dir.path(), Reason::LineTooLong, 1);
}

#[test]
fn another_format() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all[0] = all[0].replace("luminol-store/1", "luminol-store/9");
    });
    assert_broken(dir.path(), Reason::UnsupportedFormat, 0);
}

#[test]
fn a_store_that_does_not_start_with_a_header() {
    let dir = store();
    edit(dir.path(), 0, |all| {
        all.remove(0);
    });
    rechain(dir.path());
    assert_broken(dir.path(), Reason::BadHeader, 0);
}

fn store_files(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    [0, 6]
        .iter()
        .map(|first| {
            let path = segment(dir, *first);
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

proptest! {
    #[test]
    fn flipping_any_byte_is_detected(
        file in 0..2_usize,
        at in any::<prop::sample::Index>(),
        mask in 1..=255_u8,
    ) {
        let dir = store();
        let (path, mut bytes) = store_files(dir.path()).swap_remove(file);
        let at = at.index(bytes.len());
        bytes[at] ^= mask;
        fs::write(&path, &bytes).unwrap();
        prop_assert!(matches!(verify(dir.path(), None).unwrap(), Outcome::Broken(_)));
    }

    #[test]
    fn deleting_any_byte_is_detected(file in 0..2_usize, at in any::<prop::sample::Index>()) {
        let dir = store();
        let (path, mut bytes) = store_files(dir.path()).swap_remove(file);
        bytes.remove(at.index(bytes.len()));
        fs::write(&path, &bytes).unwrap();
        prop_assert!(matches!(verify(dir.path(), None).unwrap(), Outcome::Broken(_)));
    }

    #[test]
    fn arbitrary_segments_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..2048),
        second in prop::option::of(prop::collection::vec(any::<u8>(), 0..2048)),
    ) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(segment(dir.path(), 0), &first).unwrap();
        if let Some(second) = second {
            fs::write(segment(dir.path(), 6), &second).unwrap();
        }
        prop_assert!(matches!(verify(dir.path(), None).unwrap(), Outcome::Broken(_)));
    }

    #[test]
    fn a_damaged_store_never_panics(
        start in any::<prop::sample::Index>(),
        junk in prop::collection::vec(any::<u8>(), 1..64),
        cut in any::<prop::sample::Index>(),
    ) {
        let dir = store();
        let (path, mut bytes) = store_files(dir.path()).swap_remove(1);
        let start = start.index(bytes.len());
        for (offset, byte) in junk.iter().enumerate() {
            if let Some(slot) = bytes.get_mut(start + offset) {
                *slot = *byte;
            }
        }
        bytes.truncate(cut.index(bytes.len() + 1));
        fs::write(&path, &bytes).unwrap();
        let _ = verify(dir.path(), None).unwrap();
    }
}
