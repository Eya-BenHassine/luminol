#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;

use common::{OTHER_STORE, STORE, event, lines, segment, write_lines, write_store};
use luminol_store::{Checkpoint, Outcome, Reason, RecordHash, verify};

#[test]
fn a_checkpoint_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);
    let line = checkpoint.to_line();

    assert_eq!(Checkpoint::parse(line.as_bytes()), Ok(checkpoint));
    let bare = line.trim_end();
    assert_eq!(Checkpoint::parse(bare.as_bytes()), Ok(checkpoint));
    let crlf = format!("{bare}\r\n");
    assert_eq!(Checkpoint::parse(crlf.as_bytes()), Ok(checkpoint));

    let path = dir.path().join("checkpoint.json");
    fs::write(&path, &line).unwrap();
    assert_eq!(Checkpoint::read(&path), Ok(checkpoint));
}

#[test]
fn a_checkpoint_in_another_form_is_refused() {
    let line = Checkpoint {
        store_id: STORE,
        seq: 13,
        head: RecordHash([0xab; 32]),
    }
    .to_line();
    for text in [
        line.replace(r#""seq":13"#, r#""seq": 13"#),
        line.replace("ab", "AB"),
        line.replace("luminol-checkpoint/1", "luminol-checkpoint/2"),
        line.replace(r#""seq":13,"#, r#""seq":13,"extra":1,"#),
        format!("{line}\n"),
        String::new(),
    ] {
        assert!(Checkpoint::parse(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn a_file_too_long_to_be_a_checkpoint_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("checkpoint.json");
    fs::write(&path, " ".repeat(10_000)).unwrap();
    assert!(Checkpoint::read(&path).unwrap_err().contains("longer than"));
}

#[test]
fn the_store_matches_its_own_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);
    let Outcome::Intact(verified) = verify(dir.path(), Some(&checkpoint)).unwrap() else {
        panic!("broken");
    };
    assert!(verified.checkpoint_matched);
}

#[test]
fn a_checkpoint_of_an_earlier_record_also_matches() {
    let dir = tempfile::tempdir().unwrap();
    write_store(dir.path(), STORE, 10);
    let all = lines(&segment(dir.path(), 0));
    let at_seq_4 = Checkpoint {
        store_id: STORE,
        seq: 4,
        head: luminol_store::record_hash(STORE, all[4].as_bytes()),
    };
    let Outcome::Intact(verified) = verify(dir.path(), Some(&at_seq_4)).unwrap() else {
        panic!("broken");
    };
    assert!(verified.checkpoint_matched);
}

#[test]
fn another_store_is_caught_by_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);
    let replaced = tempfile::tempdir().unwrap();
    write_store(replaced.path(), OTHER_STORE, 10);

    let Outcome::Broken(broken) = verify(replaced.path(), Some(&checkpoint)).unwrap() else {
        panic!("verified");
    };
    assert_eq!(broken.reason, Reason::CheckpointOtherStore);
    assert_eq!(broken.seq, 0);
}

#[test]
fn a_shorter_store_is_caught_by_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);
    let short = tempfile::tempdir().unwrap();
    write_store(short.path(), STORE, 6);

    let Outcome::Broken(broken) = verify(short.path(), Some(&checkpoint)).unwrap() else {
        panic!("verified");
    };
    assert_eq!(broken.reason, Reason::ShorterThanCheckpoint);
    // Six events end at seq 8, so seq 9 is the first record missing.
    assert_eq!(broken.seq, 9);
}

#[test]
fn a_rebuilt_store_is_caught_by_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);

    // The same id and length, but one event changed and every hash after it rebuilt.
    let rebuilt = tempfile::tempdir().unwrap();
    let mut writer = luminol_store::Writer::create_with_id(
        rebuilt.path(),
        STORE,
        common::SOURCE,
        common::CREATED,
        common::SMALL,
    )
    .unwrap();
    for i in 0..10 {
        let i = if i == 7 { 70 } else { i };
        writer.append_event(event(i).as_bytes()).unwrap();
    }
    writer.finish().unwrap();
    assert!(matches!(
        verify(rebuilt.path(), None).unwrap(),
        Outcome::Intact(_)
    ));

    let Outcome::Broken(broken) = verify(rebuilt.path(), Some(&checkpoint)).unwrap() else {
        panic!("verified");
    };
    assert_eq!(broken.reason, Reason::CheckpointMismatch);
    assert_eq!(broken.seq, 13);
}

#[test]
fn a_change_before_the_checkpoint_is_reported_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = write_store(dir.path(), STORE, 10);
    let path = segment(dir.path(), 0);
    let mut all = lines(&path);
    all[1] = all[1].replace(&event(0), &event(9));
    write_lines(&path, &all);

    let Outcome::Broken(broken) = verify(dir.path(), Some(&checkpoint)).unwrap() else {
        panic!("verified");
    };
    assert_eq!(broken.reason, Reason::PrevMismatch);
    assert_eq!(broken.seq, 2);
}
