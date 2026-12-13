#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;

use common::{CREATED, SMALL, SOURCE, STORE, event, lines, segment, write_store};
use luminol_store::{
    RecordHash, RecordType, StoreOptions, Writer, parse_envelope, record_hash, segment_name,
};

// Heads computed by tools/ref_store.py, a second implementation of the format written from its
// description, not from this code: `python3 tools/ref_store.py build 10 4 6` and `... build 8 4 6`
// write the same stores as these tests.
const HEAD_OF_10_EVENTS: &str = "940cac9d7fe8e68f5253b5eeda464d79e0f15bbaba177d8083769cfd1b1c99b6";
const HEAD_OF_8_EVENTS: &str = "87e864c69e970ef7688ac1651c738063772f28b9f45f5189471cdbfbcf1183ac";

fn segment_files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_store_matches_the_reference_implementation() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);

    assert_eq!(checkpoint.store_id, STORE);
    assert_eq!(checkpoint.seq, 13);
    assert_eq!(checkpoint.head.to_string(), HEAD_OF_10_EVENTS);
    assert_eq!(
        segment_files(dir.path()),
        [segment_name(0), segment_name(6)]
    );
    assert_eq!(lines(&segment(dir.path(), 0)).len(), 6);
    assert_eq!(lines(&segment(dir.path(), 6)).len(), 8);
}

#[test]
fn a_store_whose_events_fill_the_last_batch_ends_with_an_empty_one() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 8);

    assert_eq!(checkpoint.seq, 11);
    assert_eq!(checkpoint.head.to_string(), HEAD_OF_8_EVENTS);
    let last = lines(&segment(dir.path(), 6)).pop().unwrap();
    assert!(last.contains(r#""first_seq":null,"last_seq":null,"count":0,"#));
    assert!(last.ends_with(r#""final":true}"#));
}

#[test]
fn every_record_links_to_the_one_before_and_batches_link_to_each_other() {
    let dir = tempfile::tempdir().unwrap();
    write_store(dir.path(), STORE, 10);
    let all: Vec<String> = [0, 6]
        .iter()
        .flat_map(|first| lines(&segment(dir.path(), *first)))
        .collect();

    let mut prev = RecordHash::ZERO;
    let mut last_batch = None;
    for (seq, line) in all.iter().enumerate() {
        let envelope = parse_envelope(line.as_bytes()).unwrap();
        assert_eq!(envelope.seq, seq as u64);
        assert_eq!(envelope.prev, prev);
        let hash = record_hash(STORE, line.as_bytes());
        match envelope.record_type {
            RecordType::Header => last_batch = Some(hash),
            RecordType::Batch => {
                let expected = format!(r#""prev_batch":"{}""#, last_batch.unwrap());
                assert!(line.contains(&expected), "{line}");
                last_batch = Some(hash);
            }
            RecordType::Event => {}
        }
        prev = hash;
    }
    assert!(all[1].ends_with(&format!(r#""record":{}}}"#, event(0))));
}

#[test]
fn a_directory_that_is_not_empty_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("notes.txt"), "keep").unwrap();
    let err = Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, SMALL)
        .err()
        .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read_to_string(dir.path().join("notes.txt")).unwrap(),
        "keep"
    );
}

#[test]
fn a_missing_directory_is_created() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("a").join("store");
    write_store(&store, STORE, 1);
    assert!(segment(&store, 0).is_file());
}

#[test]
fn events_that_are_not_one_json_object_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, SMALL).unwrap();
    for record in [
        &b""[..],
        b"[1]",
        b"{\"a\":1}\n",
        b"{\"a\":1} {}",
        b"{\"a\":",
    ] {
        let err = writer.append_event(record).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
    assert_eq!(writer.events(), 0);
}

#[test]
fn an_event_too_long_for_a_line_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, SMALL).unwrap();
    let long = format!(r#"{{"a":"{}"}}"#, "x".repeat(luminol_store::MAX_LINE_BYTES));
    assert!(writer.append_event(long.as_bytes()).is_err());
}

#[test]
fn sizes_of_zero_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for options in [
        StoreOptions {
            batch_events: 0,
            ..SMALL
        },
        StoreOptions {
            segment_records: 0,
            ..SMALL
        },
    ] {
        assert!(Writer::create_with_id(dir.path(), STORE, SOURCE, CREATED, options).is_err());
    }
}

#[test]
fn a_checkpoint_is_one_line() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);
    assert_eq!(
        checkpoint.to_line(),
        format!(
            concat!(
                r#"{{"format":"luminol-checkpoint/1","store_id":"11111111111111111111111111111111","#,
                r#""seq":13,"head":"{}"}}"#,
                "\n"
            ),
            HEAD_OF_10_EVENTS
        )
    );
}
