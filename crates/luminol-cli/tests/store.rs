#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use luminol_store::{
    Checkpoint, StoreId, StoreOptions, Writer, event_record, parse_envelope, sha256_file,
};

/// Set to rewrite the store fixture instead of checking it.
const REGENERATE: &str = "LUMINOL_REGEN_FIXTURES";

/// The store fixture has a fixed id and creation time, so that it is the same bytes on every
/// run. `luminol store` picks a random id and reads the clock.
const FIXTURE_ID: StoreId = StoreId([0x5a; 16]);
const FIXTURE_CREATED: &str = "2026-12-13T10:00:00.000000000Z";
const CAPTURE: &str = "tests/fixtures/tcp_handshake_and_dns.pcap";
const STORE: &str = "tests/fixtures/store";
const CHECKPOINT: &str = "tests/fixtures/store.checkpoint.json";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn luminol(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_luminol"))
        .args(args)
        .current_dir(repo())
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn event_lines(capture: &str) -> Vec<String> {
    let output = luminol(&["events", capture]);
    assert!(output.status.success());
    stdout(&output).lines().map(str::to_owned).collect()
}

/// The lines `luminol events` prints, read back out of a store.
fn stored_events(dir: &Path) -> Vec<String> {
    let mut names: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    names
        .iter()
        .flat_map(|path| {
            fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter_map(|line| {
            let envelope = parse_envelope(line.as_bytes())?;
            let record = event_record(envelope.body)?;
            Some(String::from_utf8(record.to_vec()).unwrap())
        })
        .collect()
}

#[test]
fn committed_store_matches_the_writer() {
    let built = tempfile::tempdir().unwrap();
    let mut writer = Writer::create_with_id(
        built.path(),
        FIXTURE_ID,
        sha256_file(&repo().join(CAPTURE)).unwrap(),
        FIXTURE_CREATED,
        StoreOptions::default(),
    )
    .unwrap();
    for line in event_lines(CAPTURE) {
        writer.append_event(line.as_bytes()).unwrap();
    }
    let checkpoint = writer.finish().unwrap().to_line();

    let store = repo().join(STORE);
    if std::env::var_os(REGENERATE).is_some() {
        let _ = fs::remove_dir_all(&store);
        fs::create_dir_all(&store).unwrap();
        for entry in fs::read_dir(built.path()).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), store.join(entry.file_name())).unwrap();
        }
        fs::write(repo().join(CHECKPOINT), &checkpoint).unwrap();
    }

    let mut built_files: Vec<_> = fs::read_dir(built.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    built_files.sort();
    let mut committed_files: Vec<_> = fs::read_dir(&store)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    committed_files.sort();
    assert_eq!(built_files, committed_files, "rerun with {REGENERATE}=1");
    for name in built_files {
        assert_eq!(
            fs::read(built.path().join(&name)).unwrap(),
            fs::read(store.join(&name)).unwrap(),
            "{name:?} differs; rerun with {REGENERATE}=1"
        );
    }
    assert_eq!(
        fs::read_to_string(repo().join(CHECKPOINT)).unwrap(),
        checkpoint
    );
}

#[test]
fn store_keeps_what_events_prints_and_prints_its_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("store");
    let checkpoint_file = dir.path().join("checkpoint.json");
    let output = luminol(&[
        "store",
        "rules/port_scan/fires.pcap",
        "--out",
        out.to_str().unwrap(),
        "--checkpoint-out",
        checkpoint_file.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");

    let printed = stdout(&output);
    let checkpoint = Checkpoint::parse(printed.as_bytes()).unwrap();
    assert_eq!(fs::read_to_string(&checkpoint_file).unwrap(), printed);
    // 50 flows and one alert, one batch, the header.
    assert_eq!(checkpoint.seq, 52);
    assert_eq!(
        stored_events(&out),
        event_lines("rules/port_scan/fires.pcap")
    );
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("stored 51 events in")
    );

    let verified = luminol(&[
        "verify",
        out.to_str().unwrap(),
        "--checkpoint",
        checkpoint_file.to_str().unwrap(),
    ]);
    assert!(verified.status.success());
    assert!(stdout(&verified).ends_with("checkpoint: matched at seq 52\n"));
}

#[test]
fn two_stores_of_one_capture_have_different_ids() {
    let dir = tempfile::tempdir().unwrap();
    let mut ids = Vec::new();
    for name in ["a", "b"] {
        let out = dir.path().join(name);
        let output = luminol(&["store", CAPTURE, "--out", out.to_str().unwrap()]);
        assert!(output.status.success());
        ids.push(Checkpoint::parse(&output.stdout).unwrap().store_id);
    }
    assert_ne!(ids[0], ids[1]);
}

// The head is also what `python3 tools/ref_store.py chain tests/fixtures/store` computes.
#[test]
fn verify_reports_the_committed_store() {
    let output = luminol(&["verify", STORE, "--checkpoint", CHECKPOINT]);
    assert!(output.status.success());
    assert_eq!(
        stdout(&output),
        "\
ok: store 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
records:    5
events:     3
batches:    1
segments:   1
head:       seq 4 e31553a6344add934fd59b92736d2c8799a5f3ee6af9a3722a1bd0f4dcf3e7c5
checkpoint: matched at seq 4
"
    );
    assert!(output.stderr.is_empty());

    let output = luminol(&["verify", STORE, "--json"]);
    assert!(output.status.success());
    assert_eq!(
        stdout(&output),
        concat!(
            r#"{"ok":true,"store_id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","records":5,"events":3,"#,
            r#""batches":1,"segments":1,"head_seq":4,"#,
            r#""head":"e31553a6344add934fd59b92736d2c8799a5f3ee6af9a3722a1bd0f4dcf3e7c5","#,
            r#""checkpoint":"none"}"#,
            "\n"
        )
    );
}

fn copy_of_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for entry in fs::read_dir(repo().join(STORE)).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
    }
    dir
}

#[test]
fn verify_exits_1_with_the_first_broken_seq() {
    let dir = copy_of_fixture();
    let segment = dir.path().join("seg-00000000000000000000.jsonl");
    let text = fs::read_to_string(&segment).unwrap();
    fs::write(&segment, text.replacen("example.com", "exbmple.com", 1)).unwrap();

    let output = luminol(&["verify", dir.path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stdout(&output),
        "broken at seq 2: prev-mismatch: prev is not the hash of record 1\n\
         segment:    seg-00000000000000000000.jsonl\n"
    );

    let output = luminol(&["verify", dir.path().to_str().unwrap(), "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stdout(&output),
        concat!(
            r#"{"ok":false,"seq":2,"reason":"prev-mismatch","#,
            r#""detail":"prev is not the hash of record 1","#,
            r#""segment":"seg-00000000000000000000.jsonl"}"#,
            "\n"
        )
    );
}

#[test]
fn verify_exits_2_when_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let output = luminol(&["verify", dir.path().join("absent").to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());

    let bad = dir.path().join("checkpoint.json");
    fs::write(&bad, "{}").unwrap();
    let output = luminol(&["verify", STORE, "--checkpoint", bad.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("error: ")
    );
}

#[test]
fn store_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("keep.txt"), "keep").unwrap();
    let output = luminol(&["store", CAPTURE, "--out", dir.path().to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    let out = dir.path().join("store");
    let existing = dir.path().join("keep.txt");
    let output = luminol(&[
        "store",
        CAPTURE,
        "--out",
        out.to_str().unwrap(),
        "--checkpoint-out",
        existing.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(&existing).unwrap(), "keep");
}

#[test]
fn store_fails_before_creating_anything_when_the_capture_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("store");
    let output = luminol(&[
        "store",
        "tests/fixtures/does_not_exist.pcap",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(!out.exists());
}
