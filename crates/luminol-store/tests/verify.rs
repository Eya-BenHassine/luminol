#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::Path;

use common::{CREATED, SMALL, SOURCE, STORE, event, lines, segment, write_lines, write_store};
use luminol_store::{Broken, Outcome, Reason, Verified, Writer, verify};

fn intact(dir: &Path) -> Verified {
    match verify(dir, None).unwrap() {
        Outcome::Intact(verified) => verified,
        Outcome::Broken(broken) => panic!("{broken:?}"),
    }
}

fn broken_at(dir: &Path) -> Broken {
    match verify(dir, None).unwrap() {
        Outcome::Broken(broken) => broken,
        Outcome::Intact(verified) => panic!("verified: {verified:?}"),
    }
}

#[test]
fn a_store_as_written_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);

    let verified = intact(dir.path());
    assert_eq!(verified.store_id, STORE);
    assert_eq!(verified.records, 14);
    assert_eq!(verified.events, 10);
    assert_eq!(verified.batches, 3);
    assert_eq!(verified.segments, 2);
    assert_eq!(verified.head, checkpoint);
    assert!(!verified.checkpoint_matched);
}

#[test]
fn stores_of_every_small_size_verify() {
    for events in 0..=13 {
        let dir = tempfile::tempdir().unwrap();
        let checkpoint = write_store(dir.path(), STORE, events);
        assert_eq!(intact(dir.path()).head, checkpoint, "{events} events");
    }
}

#[test]
fn a_changed_event_breaks_the_link_after_it() {
    let dir = tempfile::tempdir().unwrap();
    write_store(dir.path(), STORE, 10);
    let path = segment(dir.path(), 0);
    let mut all = lines(&path);
    all[2] = all[2].replace(&event(1), &event(7));
    write_lines(&path, &all);

    let broken = broken_at(dir.path());
    assert_eq!(broken.reason, Reason::PrevMismatch);
    assert_eq!(broken.seq, 3);
    assert_eq!(broken.detail, "prev is not the hash of record 2");
    assert_eq!(
        broken.segment.as_deref(),
        Some("seg-00000000000000000000.jsonl")
    );
}

#[test]
fn a_store_whose_writer_never_finished_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, SMALL).unwrap();
    for i in 0..4 {
        writer.append_event(event(i).as_bytes()).unwrap();
    }
    drop(writer);
    let broken = broken_at(dir.path());
    assert_eq!(broken.reason, Reason::NotFinal);
    assert_eq!(broken.seq, 6);

    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, SMALL).unwrap();
    for i in 0..2 {
        writer.append_event(event(i).as_bytes()).unwrap();
    }
    drop(writer);
    let broken = broken_at(dir.path());
    assert_eq!(broken.reason, Reason::UnbatchedEvents);
    assert_eq!(broken.seq, 3);
}

#[test]
fn an_empty_directory_has_no_segments() {
    let dir = tempfile::tempdir().unwrap();
    let broken = broken_at(dir.path());
    assert_eq!(broken.reason, Reason::NoSegments);
    assert_eq!(broken.seq, 0);
}

#[test]
fn a_missing_directory_is_an_error_not_an_outcome() {
    let dir = tempfile::tempdir().unwrap();
    assert!(verify(&dir.path().join("absent"), None).is_err());
}

#[test]
fn reason_codes_are_distinct_and_kebab_case() {
    let reasons = [
        Reason::NoSegments,
        Reason::SegmentName,
        Reason::EmptySegment,
        Reason::LineTooLong,
        Reason::MalformedLine,
        Reason::MissingNewline,
        Reason::BadHeader,
        Reason::UnsupportedFormat,
        Reason::SeqMismatch,
        Reason::PrevMismatch,
        Reason::BatchMismatch,
        Reason::UnbatchedEvents,
        Reason::NotFinal,
        Reason::DataAfterFinal,
        Reason::CheckpointOtherStore,
        Reason::ShorterThanCheckpoint,
        Reason::CheckpointMismatch,
    ];
    let mut codes: Vec<&str> = reasons.iter().map(|reason| reason.code()).collect();
    assert!(
        codes
            .iter()
            .all(|code| code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
    );
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), reasons.len());
}
