use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use luminol_core::{Event, PqCategory, Record, Timestamp};
use luminol_detect::{Coverage, Detection, Engine, Rule};
use luminol_parse::{Options, PcapSummary};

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
