#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use luminol_store::{Checkpoint, StoreId, StoreOptions, Writer, segment_name};

pub const STORE: StoreId = StoreId([0x11; 16]);
pub const OTHER_STORE: StoreId = StoreId([0x12; 16]);
pub const CREATED: &str = "2026-12-13T10:00:00.000000000Z";
pub const SOURCE: [u8; 32] = [0x22; 32];

/// Small batches and segments, so that a few events give several of each.
pub const SMALL: StoreOptions = StoreOptions {
    batch_events: 4,
    segment_records: 6,
};

pub fn event(i: u64) -> String {
    format!(r#"{{"v":1,"seq":{i}}}"#)
}

/// A store of `events` events `{"v":1,"seq":i}` in `dir`.
pub fn write_store(dir: &Path, store_id: StoreId, events: u64) -> Checkpoint {
    let mut writer = Writer::create_with_id(dir, store_id, SOURCE, CREATED, SMALL).unwrap();
    for i in 0..events {
        writer.append_event(event(i).as_bytes()).unwrap();
    }
    writer.finish().unwrap()
}

pub fn segment(dir: &Path, first_seq: u64) -> PathBuf {
    dir.join(segment_name(first_seq))
}

/// The lines of a segment, newlines removed.
pub fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

pub fn write_lines(path: &Path, lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    fs::write(path, text).unwrap();
}
