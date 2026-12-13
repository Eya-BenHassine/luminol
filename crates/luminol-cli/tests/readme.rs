#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Runs every console example in the README and compares its output with what is written there.

use std::path::PathBuf;
use std::process::Command;

const PROMPT: &str = "$ cargo run -p luminol-cli -- ";

enum Keep {
    All,
    Head(usize),
    Tail(usize),
}

struct Example {
    line: usize,
    args: Vec<String>,
    keep: Keep,
    expected: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn examples(readme: &str) -> Vec<Example> {
    let mut examples = Vec::new();
    let mut lines = readme.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        if line != "```console" {
            continue;
        }
        let (_, command) = lines.next().unwrap();
        let command = command.strip_prefix(PROMPT).unwrap_or_else(|| {
            panic!(
                "README line {}: a console example must start with `{PROMPT}`",
                index + 2
            )
        });
        let (command, keep) = if let Some((command, count)) = command.split_once(" | head -n ") {
            (command, Keep::Head(count.parse().unwrap()))
        } else if let Some((command, count)) = command.split_once(" | tail -n ") {
            (command, Keep::Tail(count.parse().unwrap()))
        } else {
            (command, Keep::All)
        };
        let mut expected = String::new();
        for (_, line) in lines.by_ref() {
            if line == "```" {
                break;
            }
            expected.push_str(line);
            expected.push('\n');
        }
        examples.push(Example {
            line: index + 2,
            args: command.split(' ').map(str::to_owned).collect(),
            keep,
            expected,
        });
    }
    examples
}

#[test]
fn readme_examples_match_the_output() {
    let readme = std::fs::read_to_string(repo_root().join("README.md")).unwrap();
    let examples = examples(&readme.replace("\r\n", "\n"));
    assert!(
        examples.len() >= 5,
        "found {} console examples",
        examples.len()
    );

    for example in examples {
        let output = Command::new(env!("CARGO_BIN_EXE_luminol"))
            .args(&example.args)
            .current_dir(repo_root())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "README line {}: luminol failed",
            example.line
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        let kept = match example.keep {
            Keep::All => &lines[..],
            Keep::Head(count) => &lines[..count.min(lines.len())],
            Keep::Tail(count) => &lines[lines.len().saturating_sub(count)..],
        };
        let actual: String = kept.iter().map(|line| format!("{line}\n")).collect();
        assert_eq!(
            actual, example.expected,
            "README line {}: the example no longer matches the output",
            example.line
        );
    }
}
