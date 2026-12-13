use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use luminol_core::{Event, PqCategory, Record, Timestamp};
use luminol_detect::{Coverage, Detection, Engine, Rule};
use luminol_parse::{Options, PcapSummary};
use luminol_store::{Checkpoint, Outcome, StoreOptions, Writer};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "luminol",
    version,
    about = "Reveal hidden traces in network traffic"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print packet, protocol, flow, event and alert counts for a capture file
    Summary(Input),
    /// Print the events found in a capture file, then the alerts and the post-quantum readiness
    /// of each TLS server, one JSON object per line
    Events(Input),
    /// Write what `events` prints to a new hash-chained store, and print its checkpoint
    Store(StoreArgs),
    /// Check a store's hash chain, batches and segments, and that it holds the record a
    /// checkpoint names. Exits 0 if it verifies, 1 if it does not, 2 if it cannot be read
    Verify(VerifyArgs),
}

#[derive(Args)]
struct StoreArgs {
    #[command(flatten)]
    input: Input,
    /// Directory for the new store; it must not exist or must be empty
    #[arg(long)]
    out: PathBuf,
    /// Also write the checkpoint to this file, which must not exist yet. Keep a copy away from
    /// the host that holds the store
    #[arg(long)]
    checkpoint_out: Option<PathBuf>,
}

#[derive(Args)]
struct VerifyArgs {
    /// Store directory
    dir: PathBuf,
    /// Checkpoint file kept away from the host that wrote the store
    #[arg(long)]
    checkpoint: Option<PathBuf>,
    /// Print the result as one JSON object
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Input {
    /// Capture file, classic pcap or pcapng
    file: PathBuf,
    /// Most TCP and UDP flows tracked at once; packets of further flows are counted as dropped
    #[arg(long, default_value_t = Options::DEFAULT_MAX_FLOWS)]
    max_flows: usize,
    /// Directory of rules, one subdirectory with a rule.yml per rule, instead of the rules
    /// built into luminol
    #[arg(long)]
    rules: Option<PathBuf>,
}

fn main() -> ExitCode {
    let (input, result) = match Cli::parse().command {
        Command::Summary(input) => {
            let result = summary(&input);
            (input, result)
        }
        Command::Events(input) => {
            let result = events(&input);
            (input, result)
        }
        Command::Store(args) => {
            let result = store(&args);
            (args.input, result)
        }
        Command::Verify(args) => return verify(&args),
    };

    match result {
        Ok(summary) => {
            warn_about_unread_parts(&input.file, &summary);
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// One pass of the parser and the rules over a capture.
struct Run {
    summary: PcapSummary,
    rules: Vec<Rule>,
    /// Alerts, then the readiness report, in the order they are written.
    results: Vec<(Option<Timestamp>, Event)>,
    untimed_events_excluded: u64,
    /// Sequence number of the first result.
    next_seq: u64,
}

fn run(input: &Input, mut sink: impl FnMut(&Record)) -> Result<Run, String> {
    let rules = match &input.rules {
        Some(dir) => luminol_detect::load_rules(dir),
        None => luminol_detect::builtin_rules(),
    }
    .map_err(|err| format!("rules: {err}"))?;
    let mut engine = Engine::new(rules.clone());
    let options = Options {
        max_flows: input.max_flows,
        ..Options::default()
    };

    let mut next_seq = 0;
    let summary = luminol_parse::analyse_file(&input.file, &options, |record| {
        engine.observe(record);
        next_seq = record.seq + 1;
        sink(record);
    })
    .map_err(|err| format!("{}: {err}", input.file.display()))?;

    let untimed_events_excluded = engine.untimed_events_excluded();
    let results = engine.finish(Coverage {
        flow_packets_dropped: summary.flow_packets_dropped,
    });
    Ok(Run {
        summary,
        rules,
        results,
        untimed_events_excluded,
        next_seq,
    })
}

fn events(input: &Input) -> Result<PcapSummary, String> {
    let mut out = BufWriter::new(io::stdout().lock());
    let mut failure = None;

    let run = run(input, |record| {
        if failure.is_none() {
            failure = luminol_core::write_jsonl(&mut out, record).err();
        }
    })?;
    for (seq, (ts, event)) in (run.next_seq..).zip(run.results) {
        if failure.is_some() {
            break;
        }
        failure = luminol_core::write_jsonl(&mut out, &Record::new(seq, ts, event)).err();
    }

    match failure.or_else(|| out.flush().err()) {
        None => Ok(run.summary),
        // The reader went away, as `head` does: there is nobody left to tell.
        Some(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(run.summary),
        Some(err) => Err(format!("cannot write the events: {err}")),
    }
}

fn store(args: &StoreArgs) -> Result<PcapSummary, String> {
    let input = &args.input;
    let out = args.out.display();
    let source = luminol_store::sha256_file(&input.file)
        .map_err(|err| format!("{}: {err}", input.file.display()))?;
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(Timestamp::from_unix)
        .ok_or("the system clock is set before 1970 or after 9999")?
        .to_string();
    let mut writer = Writer::create(&args.out, source, &created, StoreOptions::default())
        .map_err(|err| format!("{out}: {err}"))?;

    let mut line = Vec::new();
    let mut failure = None;
    let run = run(input, |record| {
        if failure.is_none() {
            failure = append(&mut writer, &mut line, record).err();
        }
    })
    .map_err(|err| format!("{err}; the store in {out} is incomplete"))?;
    for (seq, (ts, event)) in (run.next_seq..).zip(run.results) {
        if failure.is_some() {
            break;
        }
        failure = append(&mut writer, &mut line, &Record::new(seq, ts, event)).err();
    }
    if let Some(err) = failure {
        return Err(format!("{out}: {err}; the store is incomplete"));
    }

    let events = writer.events();
    let checkpoint = writer
        .finish()
        .map_err(|err| format!("{out}: {err}; the store is incomplete"))?;
    let checkpoint_line = checkpoint.to_line();
    if let Some(path) = &args.checkpoint_out {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(checkpoint_line.as_bytes()))
            .map_err(|err| format!("{}: {err}", path.display()))?;
    }
    print!("{checkpoint_line}");
    eprintln!("stored {events} events in {out}; keep the checkpoint away from this host");
    Ok(run.summary)
}

/// Adds one record to the store, as the same JSON line `events` prints.
fn append(writer: &mut Writer, line: &mut Vec<u8>, record: &Record) -> io::Result<()> {
    line.clear();
    luminol_core::write_jsonl(&mut *line, record)?;
    line.pop();
    writer.append_event(line)
}

#[derive(Serialize)]
struct IntactJson {
    ok: bool,
    store_id: String,
    records: u64,
    events: u64,
    batches: u64,
    segments: u64,
    head_seq: u64,
    head: String,
    checkpoint: &'static str,
}

#[derive(Serialize)]
struct BrokenJson<'a> {
    ok: bool,
    seq: u64,
    reason: &'static str,
    detail: &'a str,
    segment: Option<&'a str>,
}

fn verify(args: &VerifyArgs) -> ExitCode {
    let checkpoint = match args.checkpoint.as_deref().map(Checkpoint::read).transpose() {
        Ok(checkpoint) => checkpoint,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
    };
    let outcome = match luminol_store::verify(&args.dir, checkpoint.as_ref()) {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("error: {}: {err}", args.dir.display());
            return ExitCode::from(2);
        }
    };

    let (text, code) = match &outcome {
        Outcome::Intact(verified) => {
            let text = if args.json {
                to_json(&IntactJson {
                    ok: true,
                    store_id: verified.store_id.to_string(),
                    records: verified.records,
                    events: verified.events,
                    batches: verified.batches,
                    segments: verified.segments,
                    head_seq: verified.head.seq,
                    head: verified.head.head.to_string(),
                    checkpoint: if verified.checkpoint_matched {
                        "matched"
                    } else {
                        "none"
                    },
                })
            } else {
                let mut text = format!(
                    "ok: store {}\nrecords:    {}\nevents:     {}\nbatches:    {}\nsegments:   {}\nhead:       seq {} {}\n",
                    verified.store_id,
                    verified.records,
                    verified.events,
                    verified.batches,
                    verified.segments,
                    verified.head.seq,
                    verified.head.head
                );
                match &checkpoint {
                    Some(checkpoint) if verified.checkpoint_matched => {
                        let _ = writeln!(text, "checkpoint: matched at seq {}", checkpoint.seq);
                    }
                    _ => text.push_str(
                        "checkpoint: none given, so a chain rebuilt by whoever can write the \
                         store would also verify\n",
                    ),
                }
                text
            };
            (text, 0)
        }
        Outcome::Broken(broken) => {
            let text = if args.json {
                to_json(&BrokenJson {
                    ok: false,
                    seq: broken.seq,
                    reason: broken.reason.code(),
                    detail: &broken.detail,
                    segment: broken.segment.as_deref(),
                })
            } else {
                let mut text = format!(
                    "broken at seq {}: {}: {}\n",
                    broken.seq,
                    broken.reason.code(),
                    broken.detail
                );
                if let Some(segment) = &broken.segment {
                    let _ = writeln!(text, "segment:    {segment}");
                }
                text
            };
            (text, 1)
        }
    };
    print!("{text}");
    ExitCode::from(code)
}

fn to_json(value: &impl Serialize) -> String {
    let mut text = serde_json::to_string(value).unwrap_or_default();
    text.push('\n');
    text
}

fn summary(input: &Input) -> Result<PcapSummary, String> {
    let run = run(input, |_| {})?;
    print!("{}", report(&run));
    Ok(run.summary)
}

/// The text `luminol summary` prints: counts, then notes on what was left out.
fn report(run: &Run) -> String {
    let mut out = run.summary.counts().to_string();

    let detections: Vec<&str> = run
        .rules
        .iter()
        .filter(|rule| rule.detection != Detection::PqReadiness)
        .map(|rule| rule.id.as_str())
        .collect();
    let width = detections
        .iter()
        .map(|id| id.len() + 1)
        .fold(17, usize::max);
    // Writing to a String cannot fail.
    let _ = writeln!(out, "alerts:");
    for id in &detections {
        let count = run
            .results
            .iter()
            .filter(|(_, event)| matches!(event, Event::Alert(alert) if alert.rule == *id))
            .count();
        let _ = writeln!(out, "  {id:<width$}{count}");
    }

    if run
        .rules
        .iter()
        .any(|rule| rule.detection == Detection::PqReadiness)
    {
        let _ = writeln!(out, "pq readiness, servers by category:");
        for category in PqCategory::ALL {
            let count = run
                .results
                .iter()
                .filter(|(_, event)| {
                    matches!(event, Event::PqReadiness(report) if report.category == category)
                })
                .count();
            let _ = writeln!(out, "  {:<26}{count}", category.as_str());
        }
    }

    let _ = write!(out, "{}", run.summary.notes());
    if run.untimed_events_excluded > 0 {
        let _ = writeln!(
            out,
            "untimed events: {} left out of time-window rules",
            run.untimed_events_excluded
        );
    }
    if run.summary.flow_packets_dropped > 0 {
        let _ = writeln!(
            out,
            "rule results may be incomplete: the flow table was full"
        );
    }
    out
}

fn warn_about_unread_parts(file: &Path, summary: &PcapSummary) {
    if let Some(record) = summary.oversized {
        eprintln!(
            "warning: {}: the record at offset {} claims {} bytes, more than luminol reads; the \
             last {} bytes of the file were not read",
            file.display(),
            record.offset,
            record.claimed_len,
            record.bytes_unread
        );
    }
    if summary.truncated {
        eprintln!(
            "warning: {}: the capture ends with a truncated or invalid record; counts cover the \
             records before it",
            file.display()
        );
    }
}
